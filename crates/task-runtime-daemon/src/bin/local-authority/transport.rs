use super::*;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
    Request, Response,
};
use hyper_util::rt::TokioIo;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    convert::Infallible,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

fn invalid(_: impl std::fmt::Display) -> io::Error {
    io::Error::other("invalid authority configuration")
}
fn trusted_owner(uid: u32, effective: u32) -> bool {
    uid == 0 || uid == effective
}
fn read(path: &Path, private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    let mask = if private { 0o077 | 0o222 } else { 0o022 };
    if !meta.is_file()
        || meta.mode() & mask != 0
        || !trusted_owner(meta.uid(), rustix::process::geteuid().as_raw())
    {
        return Err(invalid("permissions"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(1048577).read_to_end(&mut bytes)?;
    if bytes.len() > 1048576 {
        return Err(invalid("size"));
    }
    Ok(bytes)
}
fn tls(args: &Args) -> io::Result<TlsAcceptor> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&read(&args.client_ca, false)?) {
        roots.add(cert.map_err(invalid)?).map_err(invalid)?;
    }
    // Use the workspace AWS-LC provider for TLS 1.3.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(invalid)?;
    let chain = CertificateDer::pem_slice_iter(&read(&args.cert, false)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(invalid)?;
    let key = PrivateKeyDer::from_pem_slice(&read(&args.key, true)?).map_err(invalid)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(invalid)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(invalid)?;
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(TlsAcceptor::from(Arc::new(config)))
}
// Each connection carries one newline-terminated JSON record. The receiver
// must deduplicate by key and return OK only after applying the record.
async fn acknowledged(stream: &mut UnixStream) -> io::Result<()> {
    let mut ack = [0; 3];
    stream.read_exact(&mut ack).await?;
    if &ack != b"OK\n" {
        return Err(invalid("ack"));
    }
    Ok(())
}
async fn stop_session(path: Arc<PathBuf>, key: LeaseKey, service: Arc<Service>) {
    let Ok(encoded) = serde_json::to_string(&key) else {
        return;
    };
    loop {
        let attempt = async {
            let mut stream = UnixStream::connect(&*path).await?;
            let mut data = serde_json::to_vec(&key)?;
            data.push(b'\n');
            stream.write_all(&data).await?;
            acknowledged(&mut stream).await
        };
        if matches!(timeout(Duration::from_secs(1), attempt).await, Ok(Ok(()))) {
            let mut state = service.lock();
            if state.ledger.stopped(&key.jti, &encoded).is_ok() {
                state.stopping.retain(|k| *k != key);
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
async fn teardown_worker(service: Arc<Service>, path: PathBuf) {
    let path = Arc::new(path);
    let notify = service.lock().stop_requested.clone();
    let mut workers = std::collections::HashMap::new();
    loop {
        {
            let state = service.lock();
            workers.retain(|_, h: &mut tokio::task::JoinHandle<()>| !h.is_finished());
            for k in &state.stopping {
                workers.entry(k.lease_generation).or_insert_with(|| {
                    tokio::spawn(stop_session(path.clone(), k.clone(), service.clone()))
                });
            }
        }
        let _ = timeout(Duration::from_secs(1), notify.notified()).await;
    }
}
async fn task_worker(service: Arc<Service>, path: PathBuf) {
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let next = {
            let mut state = service.lock();
            state
                .workspace
                .ready(&policy(&service.policy).unwrap_or_default())
        };
        let Some((task, sealed)) = next else { continue };
        let attempt = async {
            let mut stream = UnixStream::connect(&path).await?;
            let bytes = serde_json::to_vec(&(&task, &*sealed))?;
            stream.write_all(&bytes).await?;
            // Withhold the record delimiter until the grant and feed match again.
            {
                let mut state = service.lock();
                if !state
                    .workspace
                    .begin_delivery(&policy(&service.policy)?, &task, &sealed)
                {
                    return Err(invalid("withdrawn"));
                }
                if stream.try_write(b"\n")? != 1 {
                    return Err(invalid("incomplete"));
                }
            }
            acknowledged(&mut stream).await
        };
        let ack = matches!(timeout(Duration::from_secs(3), attempt).await, Ok(Ok(())));
        let mut state = service.lock();
        let State {
            workspace, ledger, ..
        } = &mut *state;
        workspace.finish_delivery(ack, ledger);
    }
}
struct Service {
    state: Mutex<State>,
    policy: PathBuf,
}
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
fn policy(path: &Path) -> io::Result<Policy> {
    serde_json::from_slice(&read(path, false)?).map_err(invalid)
}
struct Upload<'a> {
    service: &'a Service,
    id: String,
    relay: &'a str,
}
impl Drop for Upload<'_> {
    fn drop(&mut self) {
        self.service.lock().workspace.release(&self.id, self.relay);
    }
}
impl Service {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A poisoned authority cannot safely continue serving leases.
        self.state.lock().unwrap_or_else(|_| std::process::abort())
    }
    async fn handle(
        &self,
        relay: &str,
        req: Request<Incoming>,
        routes: &Routes,
        routed: &AtomicBool,
    ) -> Result<Value> {
        ensure(
            req.method() == hyper::Method::POST,
            StatusCode::METHOD_NOT_ALLOWED,
        )?;
        let path = req
            .uri()
            .path()
            .strip_prefix("/v1/local/")
            .ok_or(MISSING)?
            .to_owned();
        // Keep incomplete control bodies evictable. Only complete requests
        // can use a reserved control slot.
        let mut permit = match path.as_str() {
            "takeover/heartbeat" | "takeover/end" => None,
            "workspace/commit" => Some(routes.uploads.try_acquire().map_err(|_| BUSY)?),
            _ => Some(routes.general.try_acquire().map_err(|_| BUSY)?),
        };
        routed.store(permit.is_some(), Ordering::Relaxed);
        let upload = if path == "workspace/commit" {
            let id = req
                .headers()
                .get("x-reservation-id")
                .and_then(|v| v.to_str().ok())
                .ok_or(BAD)?
                .to_owned();
            digest(&id)?;
            {
                let mut state = self.lock();
                state.tick(
                    &policy(&self.policy).unwrap_or_default(),
                    clock(),
                    Instant::now(),
                );
                ensure(state.workspace.owns(&id, relay), DENIED)?;
            }
            Some(Upload {
                service: self,
                id,
                relay,
            })
        } else {
            None
        };
        let cap = if upload.is_some() {
            8 * 1024 * 1024 + 16384
        } else {
            16384
        };
        let bytes = Limited::new(req.into_body(), cap)
            .collect()
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
            .to_bytes();
        if permit.is_none() {
            permit = Some(routes.control.try_acquire().map_err(|_| BUSY)?);
            routed.store(true, Ordering::Relaxed);
        }
        let _permit = permit;
        if let Some(ref guard) = upload {
            let c: workspace::Commit = parse(&bytes)?;
            ensure(c.reservation_id == guard.id, BAD)?;
            c.validate()?;
            let mut state = self.lock();
            let p = policy(&self.policy).unwrap_or_default();
            let t = Instant::now();
            let now = clock();
            state.tick(&p, now, t);
            ensure(now >= state.high_water && now <= MAX_SAFE_JSON_INT, BUSY)?;
            let State {
                workspace, ledger, ..
            } = &mut *state;
            return workspace.commit(&p, relay, c, t, ledger);
        }
        let mut state = self.lock();
        let p = policy(&self.policy).unwrap_or_default();
        state.request(&p, relay, &path, &bytes, clock(), Instant::now())
    }
}
fn response(result: Result<Value>) -> Response<Full<Bytes>> {
    match result {
        Ok(v) => {
            let mut r = Response::new(Full::new(Bytes::from(v.to_string())));
            r.headers_mut().insert(
                "content-type",
                hyper::header::HeaderValue::from_static("application/json"),
            );
            r
        }
        Err(code) => {
            let mut r = Response::new(Full::new(Bytes::new()));
            *r.status_mut() = code;
            r
        }
    }
}
pub(super) async fn serve(args: Args) -> io::Result<()> {
    let acceptor = tls(&args)?;
    let seed = read(&args.signing_seed, true)?;
    let key = SigningKey::from_bytes(seed.as_slice().try_into().map_err(invalid)?);
    policy(&args.policy)?;
    if !args.ledger.is_absolute() {
        return Err(invalid("ledger path"));
    }
    let ledger = AuthorityLedger::open(&args.ledger).map_err(invalid)?;
    let service = Arc::new(Service {
        state: Mutex::new(State::new(key, ledger)?),
        policy: args.policy,
    });
    let listener = TcpListener::bind(&args.bind).await?;
    tokio::spawn(teardown_worker(service.clone(), args.teardown_socket));
    tokio::spawn(task_worker(service.clone(), args.task_socket));
    let watcher = service.clone();
    std::thread::spawn(move || loop {
        let wait = {
            let mut state = watcher.lock();
            let p = policy(&watcher.policy).unwrap_or_default();
            state.tick(&p, clock(), Instant::now());
            let now = Instant::now();
            state
                .leases
                .values()
                .map(|l| l.deadline.saturating_duration_since(now))
                .fold(Duration::from_millis(50), Duration::min)
        };
        std::thread::sleep(wait);
    });
    listen(listener, acceptor, service).await
}

struct Routes {
    uploads: Semaphore,
    general: Semaphore,
    control: Semaphore,
}
async fn listen(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    service: Arc<Service>,
) -> io::Result<()> {
    let routes = Arc::new(Routes {
        uploads: Semaphore::new(4),
        general: Semaphore::new(16),
        control: Semaphore::new(8),
    });
    // The path is unknown until TLS and HTTP headers complete. Displace the
    // oldest unclassified connection instead of refusing a new control request.
    let mut waiting = VecDeque::<tokio::sync::oneshot::Sender<()>>::new();
    loop {
        let (stream, _) = listener.accept().await?;
        waiting.retain(|tx| !tx.is_closed());
        if waiting.len() >= 32 {
            waiting.pop_front();
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        waiting.push_back(tx);
        let acceptor = acceptor.clone();
        let service = service.clone();
        let routes = routes.clone();
        tokio::spawn(async move {
            let routed = AtomicBool::new(false);
            let connection = async {
                let stream = timeout(Duration::from_secs(5), acceptor.accept(stream))
                    .await
                    .map_err(invalid)??;
                let cert = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .ok_or_else(|| invalid("peer"))?;
                let relay = hex::encode(Sha256::digest(cert.as_ref()));
                http1::Builder::new()
                    .keep_alive(false)
                    .max_buf_size(16384)
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req: Request<Incoming>| async {
                            let result = service.handle(&relay, req, &routes, &routed).await;
                            Ok::<_, Infallible>(response(result))
                        }),
                    )
                    .await
                    .map_err(invalid)
            };
            let connection = timeout(Duration::from_secs(15), connection);
            tokio::pin!(connection);
            tokio::select! {
                _ = &mut connection => {},
                _ = rx => {
                    if routed.load(Ordering::Relaxed) {
                        let _=connection.await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tokio_rustls::TlsConnector;

    #[test]
    fn file_modes_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"test").unwrap();
        for (mode, secret, public) in [
            (0o400, true, true),
            (0o444, false, true),
            (0o600, false, true),
            (0o440, false, true),
            (0o422, false, false),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(read(&path, true).is_ok(), secret);
            assert_eq!(read(&path, false).is_ok(), public);
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(read(&link, true).unwrap().as_slice(), b"test");
        assert!(read(dir.path(), false).is_err());
        assert!(trusted_owner(0, 501));
        assert!(trusted_owner(501, 501));
        assert!(!trusted_owner(502, 501));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o422)).unwrap();
        assert!(read(&link, false).is_err());
    }
    #[tokio::test]
    async fn tls_requires_trusted_client_and_version_13() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["task-runtime".into()]).unwrap();
        let leaf = params.clone().signed_by(&key, &ca, &ca_key).unwrap();
        let other = params.self_signed(&key).unwrap();
        let args = Args {
            bind: String::new(),
            cert: path.join("cert"),
            key: path.join("key"),
            client_ca: path.join("ca"),
            ledger: PathBuf::new(),
            signing_seed: PathBuf::new(),
            task_socket: PathBuf::new(),
            teardown_socket: PathBuf::new(),
            policy: PathBuf::new(),
        };
        fs::write(&args.cert, leaf.pem()).unwrap();
        fs::write(&args.client_ca, ca.pem()).unwrap();
        fs::write(&args.key, key.serialize_pem()).unwrap();
        fs::set_permissions(&args.key, fs::Permissions::from_mode(0o400)).unwrap();
        let accept = tls(&args).unwrap();
        // Send a TLS 1.2 ClientHello without supported_versions. The server
        // must send a fatal protocol_version alert before authentication.
        let (server, mut peer) = tokio::io::duplex(1024);
        let mut hello = vec![22, 3, 1, 0, 55, 1, 0, 0, 51, 3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0xc0, 0x2b, 1, 0]);
        hello.extend([0, 8, 0, 13, 0, 4, 0, 2, 4, 3]); // signature_algorithms
        peer.write_all(&hello).await.unwrap();
        peer.shutdown().await.unwrap();
        assert!(accept.accept(server).await.is_err());
        let mut alert = [0; 7];
        peer.read_exact(&mut alert).await.unwrap();
        assert_eq!(&alert[5..], &[2, 70]);
        for (identity, ok) in [(Some(&leaf), true), (None, false), (Some(&other), false)] {
            let mut roots = RootCertStore::empty();
            roots.add(ca.der().clone()).unwrap();
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
            let mut config = match identity {
                None => builder.with_no_client_auth(),
                Some(cert) => builder
                    .with_client_auth_cert(
                        vec![cert.der().clone()],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                    )
                    .unwrap(),
            };
            config.resumption = rustls::client::Resumption::disabled();
            let connector = TlsConnector::from(Arc::new(config));
            let (a, b) = tokio::io::duplex(65536);
            let (server, _) = tokio::join!(
                accept.accept(a),
                connector.connect(ServerName::try_from("task-runtime").unwrap(), b)
            );
            assert_eq!(server.is_ok(), ok);
            if ok {
                controls_with_idle_connections(path, accept.clone(), connector, leaf.der()).await;
            }
        }
    }
    async fn controls_with_idle_connections(
        dir: &Path,
        accept: TlsAcceptor,
        connector: TlsConnector,
        cert: &CertificateDer<'_>,
    ) {
        use super::super::tests::{policy_json, redeem_at, setup};
        use tokio::net::TcpStream;
        let (mut state, _) = setup();
        let relay = hex::encode(Sha256::digest(cert.as_ref()));
        let mut snapshot = policy_json(&state.key);
        snapshot["relays"][0]["relay_cert_sha256"] = json!(relay);
        let path = dir.join("policy");
        fs::write(&path, snapshot.to_string()).unwrap();
        let now = clock();
        let d = redeem_at(&state, now);
        state
            .request(
                &policy(&path).unwrap(),
                &relay,
                "takeover/redeem",
                &serde_json::to_vec(&d).unwrap(),
                now,
                Instant::now(),
            )
            .unwrap();
        let body = serde_json::to_string(&state.leases["unique"].key).unwrap();
        let service = Arc::new(Service {
            state: Mutex::new(state),
            policy: path,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(listen(listener, accept, service));
        let mut idle = Vec::new();
        for _ in 0..32 {
            idle.push(TcpStream::connect(addr).await.unwrap());
        }
        for (route, status) in [("heartbeat", "active"), ("end", "terminated")] {
            timeout(Duration::from_secs(2),async {
                let tcp=TcpStream::connect(addr).await.unwrap();
                let mut tls=connector.connect(ServerName::try_from("task-runtime").unwrap(),tcp).await.unwrap();
                let request=format!("POST /v1/local/takeover/{route} HTTP/1.1\r\nHost: task-runtime\r\nContent-Length: {}\r\n\r\n{body}",body.len());
                tls.write_all(request.as_bytes()).await.unwrap();
                let mut reply=String::new();
                tls.read_to_string(&mut reply).await.unwrap();
                assert!(reply.starts_with("HTTP/1.1 200"));
                assert!(reply.ends_with(&json!({"status":status}).to_string()));
            }).await.unwrap();
        }
        server.abort();
    }
    #[test]
    fn aborted_body_releases_only_the_owners_reservation() {
        let (mut state, p) = super::super::tests::setup();
        let r = state
            .request(
                &p,
                "relay",
                "workspace/admit",
                &serde_json::to_vec(&super::super::tests::task()).unwrap(),
                1,
                Instant::now(),
            )
            .unwrap();
        let id = r["reservation_id"].as_str().unwrap().to_owned();
        let service = Service {
            state: Mutex::new(state),
            policy: PathBuf::new(),
        };
        for (relay, retained) in [("other", true), ("relay", false)] {
            drop(Upload {
                service: &service,
                id: id.clone(),
                relay,
            });
            assert_eq!(
                service.state.lock().unwrap().workspace.owns(&id, "relay"),
                retained
            );
        }
    }
    #[tokio::test]
    async fn hidden_approval_has_no_detail_bytes() {
        let r = response(Err(MISSING));
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
    }

    #[tokio::test]
    async fn unavailable_host_cannot_extend_a_lease() {
        let (mut state, p) = super::super::tests::setup();
        let d = super::super::tests::redeem(&state);
        let now = d["descriptor"]["issued_at_unix"].as_u64().unwrap();
        let t = Instant::now();
        state
            .request(
                &p,
                "relay",
                "takeover/redeem",
                &serde_json::to_vec(&d).unwrap(),
                now,
                t,
            )
            .unwrap();
        let service = Arc::new(Service {
            state: Mutex::new(state),
            policy: PathBuf::new(),
        });
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("offline");
        let worker = tokio::spawn(teardown_worker(service.clone(), socket));
        let later = t + Duration::from_secs(10);
        service.state.lock().unwrap().tick(&p, now + 10, later);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut state = service.state.try_lock().unwrap();
        assert!(state.leases.is_empty());
        assert_eq!(state.ledger.outstanding().unwrap().len(), 1);
        let key = serde_json::to_vec(&state.stopping[0]).unwrap();
        assert_eq!(
            state
                .request(&p, "relay", "takeover/heartbeat", &key, now + 10, later)
                .unwrap()["status"],
            "terminated"
        );
        worker.abort();
    }
}
