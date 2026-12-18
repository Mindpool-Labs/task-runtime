//! The enclave workspace: the configuration, the HTTP client, the line channel, the start and stop
//! contract, and the admission observations.

#![cfg(unix)]

mod support;

use async_trait::async_trait;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{at, id, instance, lease};
use task_runtime_adapters::capabilities::{Capabilities, Capability};
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_adapters::reference::workspace_enclave::{
    base64_decode, base64_encode, parse_attestation, AttestationEnvelope, CreateError,
    CreateWorkspaceRequest, CreatedWorkspace, EnclaveAdmissionEvidence, EnclaveClient,
    EnclaveEndpoint, EnclaveLineChannel, EnclaveSendBridge, EnclaveSendChannel, EnclaveWorkspace,
    EnclaveWorkspaceConfig, ExecEvent, ExecEventStream, ExecRequest, HttpEnclaveClient,
    RuntimeCapabilities, ATTESTATION_EVIDENCE_TYPE, CAPABILITIES_EVIDENCE_TYPE,
};
use task_runtime_adapters::traits::{
    AdmissionEvidenceSource, Channel, Secret, StopOutcome, TrustedTime, WorkspaceAdapter,
    WorkspaceSpec,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::{AssuranceOrigin, Observation};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const KERNEL: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ROOTFS: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const TOKEN: &str = "enclave-test-token";
const NOW: &str = "2026-10-12T12:00:00.000+00:00";

/// One change that a table-driven case applies to a fixture.
type Mutation<T> = Box<dyn Fn(&mut T)>;

fn now_unix() -> i64 {
    time::macros::datetime!(2026-10-12 12:00 UTC).unix_timestamp()
}

fn test_clock() -> Arc<TestClock> {
    let clock = TestClock::new(at(NOW), 1_000);
    clock.set(at(NOW), 0, 9);
    Arc::new(clock)
}

fn clock() -> Arc<dyn TrustedTime> {
    test_clock()
}

/// The fixture instance at the boot generation of the test clock.
fn current_instance() -> task_runtime_core::profile::InstanceIdentity {
    let mut identity = instance();
    identity.boot_generation = 9;
    identity
}

fn config(endpoint: EnclaveEndpoint) -> EnclaveWorkspaceConfig {
    EnclaveWorkspaceConfig {
        endpoint,
        api_key_ref: None,
        kernel_sha256: KERNEL.to_owned(),
        rootfs_sha256: ROOTFS.to_owned(),
        rootfs_read_only: true,
        vcpu_count: 1,
        mem_size_mib: 256,
        guest_vsock_cid: 3,
        request_timeout_ms: 2_000,
        stop_grace_ms: 200,
        instance: instance(),
    }
}

fn unix_config() -> EnclaveWorkspaceConfig {
    config(EnclaveEndpoint::UnixSocket(PathBuf::from(
        "/run/enclave.sock",
    )))
}

fn spec(harness: &[&str]) -> WorkspaceSpec {
    WorkspaceSpec {
        task_id: id("task_0123456789abcdef0123456789abcdef"),
        run_epoch: 3,
        lease: lease(),
        workspace_dir: PathBuf::from("/var/empty"),
        harness_command: harness.iter().map(|part| (*part).to_owned()).collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// A fake client
// ---------------------------------------------------------------------------------------------

/// An event stream fed through a queue. The queue read is cancel-safe.
struct QueueStream(mpsc::UnboundedReceiver<Result<ExecEvent, ReasonCode>>);

#[async_trait]
impl ExecEventStream for QueueStream {
    async fn next_event(&mut self) -> Result<Option<ExecEvent>, ReasonCode> {
        match self.0.recv().await {
            Some(Ok(event)) => Ok(Some(event)),
            Some(Err(reason)) => Err(reason),
            None => Ok(None),
        }
    }
}

fn queue() -> (
    mpsc::UnboundedSender<Result<ExecEvent, ReasonCode>>,
    Box<dyn ExecEventStream>,
) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (sender, Box::new(QueueStream(receiver)))
}

fn stdout(seq: u64, text: &str) -> Result<ExecEvent, ReasonCode> {
    Ok(ExecEvent::Stdout {
        seq,
        data: text.as_bytes().to_vec(),
    })
}

fn completed(seq: u64, exit_code: i32) -> Result<ExecEvent, ReasonCode> {
    completed_for(seq, "ws", exit_code, false)
}

fn completed_for(
    seq: u64,
    workspace_id: &str,
    exit_code: i32,
    truncated: bool,
) -> Result<ExecEvent, ReasonCode> {
    Ok(ExecEvent::Completed {
        seq,
        workspace_id: workspace_id.to_owned(),
        exit_code,
        elapsed_ms: 5,
        truncated,
    })
}

type AttestFn =
    Box<dyn Fn(&str, &[u8]) -> Result<AttestationEnvelope, ReasonCode> + Send + Sync + 'static>;

type CreateHook = Box<dyn Fn() + Send + Sync + 'static>;

#[derive(Default)]
struct Calls {
    creates: Vec<CreateWorkspaceRequest>,
    destroys: Vec<(String, u32)>,
    execs: Vec<(String, ExecRequest)>,
}

struct FakeClient {
    calls: Mutex<Calls>,
    create_error: Option<CreateError>,
    /// The identifier that a successful create reports, in place of the requested one.
    created_id: Option<String>,
    /// While set, a create records its request and then never completes.
    stall_creates: AtomicBool,
    /// Runs inside each create, after the request is recorded.
    on_create: Option<CreateHook>,
    exec_error: Option<ReasonCode>,
    stream: Mutex<Option<Box<dyn ExecEventStream>>>,
    attest: AttestFn,
    capabilities: Result<RuntimeCapabilities, ReasonCode>,
}

impl FakeClient {
    fn new(stream: Option<Box<dyn ExecEventStream>>) -> Self {
        Self {
            calls: Mutex::new(Calls::default()),
            create_error: None,
            created_id: None,
            stall_creates: AtomicBool::new(false),
            on_create: None,
            exec_error: None,
            stream: Mutex::new(stream),
            attest: Box::new(|workspace_id, nonce| Ok(envelope(workspace_id, nonce, now_unix()))),
            capabilities: Ok(capabilities()),
        }
    }

    fn destroys(&self) -> Vec<(String, u32)> {
        self.calls.lock().expect("lock").destroys.clone()
    }

    fn creates(&self) -> usize {
        self.calls.lock().expect("lock").creates.len()
    }

    fn created_ids(&self) -> Vec<String> {
        self.calls
            .lock()
            .expect("lock")
            .creates
            .iter()
            .map(|request| request.workspace_id.clone())
            .collect()
    }

    fn execs(&self) -> Vec<(String, ExecRequest)> {
        self.calls.lock().expect("lock").execs.clone()
    }

    fn destroyed_ids(&self) -> Vec<String> {
        self.destroys().into_iter().map(|(id, _)| id).collect()
    }

    /// Waits up to one second for at least `count` destroys.
    async fn wait_for_destroys(&self, count: usize) -> Vec<String> {
        for _ in 0..100 {
            if self.destroys().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.destroyed_ids()
    }
}

#[async_trait]
impl EnclaveClient for FakeClient {
    async fn create_workspace(
        &self,
        request: &CreateWorkspaceRequest,
    ) -> Result<CreatedWorkspace, CreateError> {
        self.calls
            .lock()
            .expect("lock")
            .creates
            .push(request.clone());
        if let Some(hook) = &self.on_create {
            hook();
        }
        if self.stall_creates.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some(error) = self.create_error {
            return Err(error);
        }
        Ok(CreatedWorkspace {
            workspace_id: self
                .created_id
                .clone()
                .unwrap_or_else(|| request.workspace_id.clone()),
            vsock_host_socket: "/run/v.sock".to_owned(),
        })
    }

    async fn destroy_workspace(
        &self,
        workspace_id: &str,
        grace_period_ms: u32,
    ) -> Result<(), ReasonCode> {
        self.calls
            .lock()
            .expect("lock")
            .destroys
            .push((workspace_id.to_owned(), grace_period_ms));
        Ok(())
    }

    async fn exec_stream(
        &self,
        workspace_id: &str,
        request: &ExecRequest,
    ) -> Result<Box<dyn ExecEventStream>, ReasonCode> {
        self.calls
            .lock()
            .expect("lock")
            .execs
            .push((workspace_id.to_owned(), request.clone()));
        if let Some(reason) = self.exec_error {
            return Err(reason);
        }
        self.stream
            .lock()
            .expect("lock")
            .take()
            .ok_or(ReasonCode::DependencyUnavailable)
    }

    async fn attestation(
        &self,
        workspace_id: &str,
        nonce: &[u8],
    ) -> Result<AttestationEnvelope, ReasonCode> {
        (self.attest)(workspace_id, nonce)
    }

    async fn runtime_capabilities(&self) -> Result<RuntimeCapabilities, ReasonCode> {
        self.capabilities.clone()
    }
}

fn envelope(workspace_id: &str, nonce: &[u8], issued_at: i64) -> AttestationEnvelope {
    AttestationEnvelope {
        schema_version: 1,
        provider: "software".to_owned(),
        proof_type: "software".to_owned(),
        workspace_id: workspace_id.to_owned(),
        workspace_measurement: vec![0xab; 32],
        nonce: nonce.to_vec(),
        issued_at,
        report_data: vec![1, 2, 3],
        response_digest: Digest::sha256(b"envelope"),
    }
}

fn capabilities() -> RuntimeCapabilities {
    RuntimeCapabilities {
        runtime_version: "0.4.0".to_owned(),
        execution_profile: "standard".to_owned(),
        execution_backend: "firecracker".to_owned(),
        attestation_backend: "software".to_owned(),
        supported_operations: vec!["create".to_owned(), "attest".to_owned()],
        evidence_schema_version: 1,
        response_digest: Digest::sha256(b"capabilities"),
    }
}

fn workspace(client: &Arc<FakeClient>, stop_grace_ms: u64) -> EnclaveWorkspace {
    let mut settings = unix_config();
    settings.stop_grace_ms = stop_grace_ms;
    let handle: Arc<dyn EnclaveClient> = client.clone();
    EnclaveWorkspace::new(settings, handle, clock()).expect("the configuration is valid")
}

// ---------------------------------------------------------------------------------------------
// A fake HTTP server on a Unix socket or a loopback port
// ---------------------------------------------------------------------------------------------

/// One request that the fake server read.
#[derive(Clone, Debug)]
struct Recorded {
    head: String,
    body: Vec<u8>,
}

impl Recorded {
    fn request_line(&self) -> &str {
        self.head.lines().next().unwrap_or("")
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("the request body is JSON")
    }
}

/// The handler returns the parts of the response, written with a short pause between them.
/// `None`, or an empty part, keeps the connection open and silent.
type Handler = Arc<dyn Fn(&Recorded) -> Option<Vec<Vec<u8>>> + Send + Sync>;

async fn read_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Recorded> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let end = loop {
        if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8(raw[..end].to_vec()).ok()?;
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(|value| value.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    let mut body = raw[end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Some(Recorded { head, body })
}

async fn serve_connection<S>(mut stream: S, handler: Handler, log: Arc<Mutex<Vec<Recorded>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    log.lock().expect("lock").push(request.clone());
    match handler(&request) {
        Some(parts) => {
            for part in parts {
                if part.is_empty() {
                    // An empty part keeps the connection open and silent.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                if stream.write_all(&part).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = stream.shutdown().await;
        }
        None => tokio::time::sleep(Duration::from_secs(30)).await,
    }
}

struct UnixServer {
    _dir: TempDir,
    path: PathBuf,
    log: Arc<Mutex<Vec<Recorded>>>,
}

impl UnixServer {
    fn start(handler: Handler) -> Self {
        let dir = TempDir::new().expect("a temporary directory");
        let path = dir.path().join("e.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket binds");
        let log = Arc::new(Mutex::new(Vec::new()));
        let task_log = log.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_connection(stream, handler.clone(), task_log.clone()));
            }
        });
        Self {
            _dir: dir,
            path,
            log,
        }
    }

    fn endpoint(&self) -> EnclaveEndpoint {
        EnclaveEndpoint::UnixSocket(self.path.clone())
    }

    fn requests(&self) -> Vec<Recorded> {
        self.log.lock().expect("lock").clone()
    }
}

fn json_response(status: &str, body: &Value) -> Vec<Vec<u8>> {
    let body = body.to_string();
    vec![format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()]
}

fn chunk(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn sse(name: &str, data: &Value) -> Vec<u8> {
    format!("event: {name}\ndata: {data}\n\n").into_bytes()
}

fn output(seq: u64, text: &str) -> Value {
    json!({ "seq": seq, "data_b64": base64_encode(text.as_bytes()) })
}

fn created_body(workspace_id: &str) -> Value {
    json!({
        "workspace_id": workspace_id,
        "firecracker_pid": 42,
        "vsock_host_socket": "/srv/jail/v.sock",
        "jailer_chroot": "/srv/jail",
        "network": null,
    })
}

fn capabilities_body() -> Value {
    json!({
        "runtime_version": "0.4.0",
        "execution_profile": "standard",
        "execution_backend": "firecracker",
        "attestation_backend": "software",
        "supported_operations": ["create", "destroy", "execute", "attest"],
        "hard_workspace_capacity": null,
        "confidential_snapshot_supported": false,
        "evidence_schema_version": 1,
    })
}

fn attestation_body(workspace_id: &str, nonce_b64: &str, issued_at: i64) -> Value {
    json!({
        "schema_version": 1,
        "provider": "software",
        "workspace_id": workspace_id,
        "workspace_measurement": base64_encode(&[0xcd; 32]),
        "nonce": nonce_b64,
        "issued_at": issued_at,
        "report_data": base64_encode(&[7; 64]),
        "proof": {
            "proof_type": "software",
            "signature": base64_encode(&[1; 64]),
            "signer_pubkey": base64_encode(&[2; 32]),
        },
    })
}

fn http_client(endpoint: EnclaveEndpoint, timeout_ms: u64) -> HttpEnclaveClient {
    HttpEnclaveClient::new(
        endpoint,
        Some(Secret::new(TOKEN.as_bytes().to_vec())),
        timeout_ms,
    )
    .expect("the client settings are valid")
}

// ---------------------------------------------------------------------------------------------
// Base64 and configuration
// ---------------------------------------------------------------------------------------------

#[test]
fn base64_round_trips_and_refuses_non_canonical_text() {
    for length in 0..20 {
        let bytes: Vec<u8> = (0..length).map(|value| (value * 37 + 11) as u8).collect();
        let text = base64_encode(&bytes);
        assert_eq!(base64_decode(&text), Ok(bytes));
    }
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"f"), "Zg==");
    for bad in [
        "Zg",
        "Zg=",
        "Zh==",
        "Zm9=",
        "Zg==Zg==",
        "Z===",
        "Zm9v YmFy",
        "Zm9v-mFy",
        "Zm9v_mFy",
        "====",
    ] {
        assert_eq!(
            base64_decode(bad),
            Err(ReasonCode::InputAmbiguous),
            "{bad:?} is refused"
        );
    }
}

#[test]
fn the_configuration_refuses_each_value_outside_its_range() {
    let client: Arc<dyn EnclaveClient> = Arc::new(FakeClient::new(None));
    let mut cases: Vec<Mutation<EnclaveWorkspaceConfig>> = vec![
        Box::new(|c| c.endpoint = EnclaveEndpoint::UnixSocket(PathBuf::from("run/e.sock"))),
        Box::new(|c| c.endpoint = EnclaveEndpoint::LoopbackHttp { port: 0 }),
        Box::new(|c| c.api_key_ref = Some("../escape".to_owned())),
        Box::new(|c| c.kernel_sha256 = "A".repeat(64)),
        Box::new(|c| c.rootfs_sha256 = ROOTFS[1..].to_owned()),
        Box::new(|c| c.vcpu_count = 0),
        Box::new(|c| c.mem_size_mib = 63),
        Box::new(|c| c.guest_vsock_cid = 2),
        Box::new(|c| c.request_timeout_ms = 0),
        Box::new(|c| c.request_timeout_ms = 120_001),
        Box::new(|c| c.stop_grace_ms = 0),
        Box::new(|c| c.stop_grace_ms = 60_001),
    ];
    for (index, change) in cases.drain(..).enumerate() {
        let mut settings = unix_config();
        change(&mut settings);
        assert_eq!(
            EnclaveWorkspace::new(settings, client.clone(), clock()).err(),
            Some(ReasonCode::InputAmbiguous),
            "case {index} is refused"
        );
    }
    let mut settings = config(EnclaveEndpoint::LoopbackHttp { port: 8080 });
    settings.api_key_ref = Some("enclave-key".to_owned());
    assert!(EnclaveWorkspace::new(settings, client, clock()).is_ok());

    for credential in ["", "has space", "line\nbreak"] {
        assert_eq!(
            HttpEnclaveClient::new(
                EnclaveEndpoint::LoopbackHttp { port: 1 },
                Some(Secret::new(credential.as_bytes().to_vec())),
                1_000,
            )
            .err(),
            Some(ReasonCode::InputAmbiguous)
        );
    }
}

#[tokio::test]
async fn a_credential_reference_without_a_secret_source_is_refused() {
    let mut settings = unix_config();
    settings.api_key_ref = Some("enclave-key".to_owned());
    assert_eq!(
        HttpEnclaveClient::from_config(&settings, None).await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
}

#[test]
fn the_adapter_declares_workspace_start_and_reports_the_clock_boot_generation() {
    let client = Arc::new(FakeClient::new(None));
    let adapter = workspace(&client, 200);
    assert_eq!(
        adapter.capabilities(),
        Capabilities::of(&[Capability::WorkspaceStart])
    );
    let reported = adapter.instance().expect("the clock reads");
    assert_eq!(reported.boot_generation, 9);
    assert_eq!(reported.host_subject, instance().host_subject);
}

// ---------------------------------------------------------------------------------------------
// The HTTP client
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_http_client_creates_a_zero_egress_workspace_with_the_bearer_credential() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        let workspace_id = request.json()["workspace_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        Some(json_response("201 Created", &created_body(&workspace_id)))
    }));
    let client = http_client(server.endpoint(), 2_000);
    let debug = format!("{client:?}");
    assert!(
        !debug.contains(TOKEN),
        "the Debug form hides the credential"
    );
    assert!(debug.contains("<redacted>"));

    let created = client
        .create_workspace(&CreateWorkspaceRequest {
            data_drive: None,
            workspace_id: "ws-1".to_owned(),
            kernel_sha256: KERNEL.to_owned(),
            rootfs_sha256: ROOTFS.to_owned(),
            rootfs_read_only: true,
            vcpu_count: 2,
            mem_size_mib: 512,
            guest_vsock_cid: 3,
        })
        .await
        .expect("the workspace is created");
    assert_eq!(
        created,
        CreatedWorkspace {
            workspace_id: "ws-1".to_owned(),
            vsock_host_socket: "/srv/jail/v.sock".to_owned(),
        }
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.request_line(), "POST /v1/workspaces HTTP/1.1");
    assert!(request.head.contains("\r\nConnection: close"));
    assert!(request.head.contains("\r\nHost: localhost"));
    assert!(request
        .head
        .contains(&format!("\r\nAuthorization: Bearer {TOKEN}")));
    assert_eq!(
        request.json(),
        json!({
            "workspace_id": "ws-1",
            "kernel_sha256": KERNEL,
            "rootfs_sha256": ROOTFS,
            "rootfs_read_only": true,
            "vcpu_count": 2,
            "mem_size_mib": 512,
            "guest_vsock_cid": 3,
            "network": { "enable_egress": false, "allow_cidrs": [], "allow_hostnames": [] },
        })
    );
}

#[tokio::test]
async fn the_http_client_refuses_error_statuses_oversized_responses_and_bad_framing() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        let target = request.request_line().split(' ').nth(1).unwrap_or("");
        let path = target.split('?').next().unwrap_or("");
        Some(match path {
            "/v1/workspaces/gone" => json_response("404 Not Found", &json!({})),
            "/v1/workspaces/conflict" => json_response("409 Conflict", &json!({"error": {}})),
            "/v1/workspaces/big-head" => {
                let filler = "a".repeat(17 * 1024);
                vec![format!("HTTP/1.1 200 OK\r\nX-Filler: {filler}\r\n\r\n").into_bytes()]
            }
            "/v1/workspaces/big-body" => {
                vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n{}".to_vec()]
            }
            "/v1/workspaces/both-framings" => vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}"
                    .to_vec(),
            ],
            "/v1/workspaces/short-body" => {
                vec![b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{}".to_vec()]
            }
            "/v1/workspaces/bad-chunk" => vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n"
                    .to_vec(),
            ],
            "/v1/workspaces/not-http" => vec![b"SSH-2.0-OpenSSH\r\n\r\n".to_vec()],
            _ => json_response("200 OK", &json!({ "workspace_id": "ok" })),
        })
    }));
    let client = http_client(server.endpoint(), 2_000);
    assert_eq!(client.destroy_workspace("ok", 0).await, Ok(()));
    assert_eq!(client.destroy_workspace("gone", 0).await, Ok(()));
    for workspace_id in [
        "conflict",
        "big-head",
        "big-body",
        "both-framings",
        "short-body",
        "bad-chunk",
        "not-http",
    ] {
        assert_eq!(
            client.destroy_workspace(workspace_id, 0).await,
            Err(ReasonCode::DependencyUnavailable),
            "{workspace_id} is refused"
        );
    }
    let before = server.requests().len();
    for unsafe_id in ["x?y", "../x", "a b", "", &"a".repeat(65)] {
        assert_eq!(
            client.destroy_workspace(unsafe_id, 0).await,
            Err(ReasonCode::InputAmbiguous),
            "an unsafe identifier is never placed in a path"
        );
    }
    assert_eq!(server.requests().len(), before, "nothing is sent");
}

#[tokio::test]
async fn the_http_client_times_out_a_silent_runtime_and_refuses_an_absent_one() {
    let server = UnixServer::start(Arc::new(|_: &Recorded| None));
    let client = http_client(server.endpoint(), 200);
    let started = std::time::Instant::now();
    assert_eq!(
        client.runtime_capabilities().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    let absent = http_client(
        EnclaveEndpoint::UnixSocket(PathBuf::from("/nonexistent/enclave.sock")),
        200,
    );
    assert_eq!(
        absent.runtime_capabilities().await,
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn a_loopback_endpoint_reads_the_runtime_capabilities() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port binds");
    let port = listener.local_addr().expect("the address is known").port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let handler: Handler =
        Arc::new(|_: &Recorded| Some(json_response("200 OK", &capabilities_body())));
    let task_log = log.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_connection(stream, handler.clone(), task_log.clone()));
        }
    });
    let client = http_client(EnclaveEndpoint::LoopbackHttp { port }, 2_000);
    let read = client
        .runtime_capabilities()
        .await
        .expect("the capabilities are read");
    assert_eq!(read.execution_profile, "standard");
    assert_eq!(read.supported_operations.len(), 4);
    assert_eq!(
        read.response_digest,
        Digest::sha256(capabilities_body().to_string().as_bytes())
    );
    let requests: Vec<Recorded> = log.lock().expect("lock").clone();
    assert_eq!(
        requests[0].request_line(),
        "GET /v1/runtime/capabilities HTTP/1.1"
    );
    assert!(requests[0]
        .head
        .contains(&format!("\r\nHost: 127.0.0.1:{port}")));
}

// ---------------------------------------------------------------------------------------------
// Start, stream, and stop over HTTP
// ---------------------------------------------------------------------------------------------

/// The text that a streaming handler replaces with the identifier of the requested workspace.
const WORKSPACE_MARK: &str = "WORKSPACE-MARK";

fn streaming_handler(events: Vec<Vec<u8>>) -> Handler {
    streaming_handler_with(events, true)
}

/// Serves create, exec, and destroy. With `close` false, the exec response stays open after its
/// events.
fn streaming_handler_with(events: Vec<Vec<u8>>, close: bool) -> Handler {
    Arc::new(move |request: &Recorded| {
        let line = request.request_line().to_owned();
        if line.starts_with("POST /v1/workspaces HTTP/1.1") {
            let workspace_id = request.json()["workspace_id"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            return Some(json_response("201 Created", &created_body(&workspace_id)));
        }
        if line.starts_with("POST ") && line.contains("/exec/stream ") {
            let workspace_id = line
                .strip_prefix("POST /v1/workspaces/")
                .and_then(|rest| rest.split('/').next())
                .unwrap_or("")
                .to_owned();
            let mut parts = vec![b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()];
            parts.extend(events.iter().map(|event| {
                let text = String::from_utf8_lossy(event).replace(WORKSPACE_MARK, &workspace_id);
                chunk(text.as_bytes())
            }));
            if close {
                parts.push(b"0\r\n\r\n".to_vec());
            } else {
                parts.push(Vec::new());
            }
            return Some(parts);
        }
        if line.starts_with("DELETE ") {
            return Some(json_response("200 OK", &json!({ "workspace_id": "x" })));
        }
        Some(json_response("404 Not Found", &json!({ "error": {} })))
    })
}

#[tokio::test]
async fn the_workspace_streams_lines_over_http_and_stops_with_the_exit_code() {
    let mut split_event = sse("stdout", &output(2, "lo\nwor"));
    let tail = split_event.split_off(10);
    let server = UnixServer::start(streaming_handler(vec![
        b": keep-alive\n\n".to_vec(),
        sse("stdout", &output(1, "hel")),
        split_event,
        tail,
        sse("stderr", &output(3, "ignored\n")),
        sse("stdout", &output(4, "ld\n")),
        sse(
            "completed",
            &json!({"seq": 5, "workspace_id": WORKSPACE_MARK, "exit_code": 3, "elapsed_ms": 9, "truncated": false}),
        ),
    ]));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");

    let mut handle = adapter
        .start(spec(&["/bin/harness", "--mode", "run"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.instance().boot_generation, 9);
    let channel = handle.channel();
    assert_eq!(channel.recv().await, Ok(Some(b"hello".to_vec())));
    assert_eq!(channel.recv().await, Ok(Some(b"world".to_vec())));
    assert_eq!(channel.recv().await, Ok(None));
    assert_eq!(
        channel.send(b"input").await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Exited(Some(3))));

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    let workspace_id = requests[0].json()["workspace_id"]
        .as_str()
        .expect("the create names the workspace")
        .to_owned();
    assert!(workspace_id.starts_with("tr-") && workspace_id.len() <= 64);
    assert_eq!(
        requests[1].request_line(),
        format!("POST /v1/workspaces/{workspace_id}/exec/stream HTTP/1.1")
    );
    assert!(requests[1].head.contains("\r\nAccept: text/event-stream"));
    assert_eq!(
        requests[1].json(),
        json!({ "command": "/bin/harness", "args": ["--mode", "run"], "timeout_ms": 300_000 })
    );
    assert_eq!(
        requests[2].request_line(),
        format!("DELETE /v1/workspaces/{workspace_id}?grace_period_ms=200 HTTP/1.1")
    );
}

#[tokio::test]
async fn an_error_event_over_http_stops_as_killed() {
    let server = UnixServer::start(streaming_handler(vec![
        sse("stdout", &output(1, "partial line")),
        sse(
            "error",
            &json!({"code": "GUEST_UNREACHABLE", "message": "lost"}),
        ),
    ]));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");
    let mut handle = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
    assert_eq!(server.requests().len(), 3, "the workspace is destroyed");
}

#[tokio::test]
async fn a_stream_that_repeats_a_sequence_number_fails_closed() {
    let server = UnixServer::start(streaming_handler(vec![
        sse("stdout", &output(1, "a\n")),
        sse("stdout", &output(1, "b\n")),
    ]));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");
    let mut handle = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.channel().recv().await, Ok(Some(b"a".to_vec())));
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
}

// ---------------------------------------------------------------------------------------------
// Start and stop with a fake client
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_abrupt_end_of_the_stream_stops_as_killed() {
    let (sender, stream) = queue();
    sender.send(stdout(1, "line\n")).expect("queued");
    drop(sender);
    let client = Arc::new(FakeClient::new(Some(stream)));
    let mut handle = workspace(&client, 200)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.channel().recv().await, Ok(Some(b"line".to_vec())));
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
    assert_eq!(client.destroys().len(), 1);
}

#[tokio::test]
async fn a_stop_after_the_grace_reports_killed_and_destroys_the_workspace() {
    let (_sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let handle = workspace(&client, 50)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    let started = std::time::Instant::now();
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
    assert!(started.elapsed() >= Duration::from_millis(50));
    let destroys = client.destroys();
    assert_eq!(destroys.len(), 1);
    assert_eq!(destroys[0].1, 50);
}

#[tokio::test]
async fn a_stop_waits_for_a_completion_that_arrives_within_the_grace() {
    let (sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let handle = workspace(&client, 2_000)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    let workspace_id = client.execs()[0].0.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = sender.send(stdout(1, "unread\n"));
        let _ = sender.send(completed_for(2, &workspace_id, 0, false));
    });
    assert_eq!(handle.stop().await, Ok(StopOutcome::Exited(Some(0))));
}

#[tokio::test]
async fn a_failed_exec_destroys_the_created_workspace() {
    let mut fake = FakeClient::new(None);
    fake.exec_error = Some(ReasonCode::DependencyUnavailable);
    let client = Arc::new(fake);
    let result = workspace(&client, 200).start(spec(&["/bin/harness"])).await;
    assert_eq!(result.err(), Some(ReasonCode::DependencyUnavailable));
    let destroys = client.destroys();
    assert_eq!(destroys.len(), 1);
    assert!(destroys[0].0.starts_with("tr-"));
}

#[tokio::test]
async fn a_refused_create_destroys_nothing() {
    let mut fake = FakeClient::new(None);
    fake.create_error = Some(CreateError::Refused(ReasonCode::DependencyUnavailable));
    let client = Arc::new(fake);
    let result = workspace(&client, 200).start(spec(&["/bin/harness"])).await;
    assert_eq!(result.err(), Some(ReasonCode::DependencyUnavailable));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(client.destroys().is_empty());
}

#[tokio::test]
async fn an_empty_harness_and_an_expired_lease_are_refused_before_any_call() {
    let client = Arc::new(FakeClient::new(None));
    let adapter = workspace(&client, 200);
    assert_eq!(
        adapter.start(spec(&[])).await.err(),
        Some(ReasonCode::InputAmbiguous)
    );
    let mut expired = spec(&["/bin/harness"]);
    expired.lease.not_after = at(NOW);
    assert_eq!(
        adapter.start(expired).await.err(),
        Some(ReasonCode::ExecutionLeaseExpired)
    );
    assert_eq!(client.creates(), 0);
}

#[tokio::test]
async fn a_handle_dropped_without_a_stop_schedules_the_destroy() {
    let (_sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let handle = workspace(&client, 200)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    drop(handle);
    for _ in 0..50 {
        if !client.destroys().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let destroys = client.destroys();
    assert_eq!(destroys.len(), 1);
    assert_eq!(destroys[0].1, 0);
}

#[tokio::test]
async fn each_start_of_the_same_run_names_a_distinct_workspace() {
    let (_first, first_stream) = queue();
    let first = Arc::new(FakeClient::new(Some(first_stream)));
    let (_second, second_stream) = queue();
    let second = Arc::new(FakeClient::new(Some(second_stream)));
    let one = workspace(&first, 50)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    let two = workspace(&second, 50)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    let _ = one.stop().await;
    let _ = two.stop().await;
    assert_ne!(first.destroys()[0].0, second.destroys()[0].0);
    assert_eq!(first.created_ids(), first.destroyed_ids());
    assert_eq!(second.created_ids(), second.destroyed_ids());
}

// ---------------------------------------------------------------------------------------------
// The line channel
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_dropped_recv_keeps_its_bytes() {
    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, None);
    sender.send(stdout(1, "par")).expect("queued");
    let pending = tokio::time::timeout(Duration::from_millis(30), channel.recv()).await;
    assert!(pending.is_err(), "the read waits for the rest of the line");
    sender.send(stdout(2, "tial\nnext")).expect("queued");
    sender.send(stdout(3, "\n")).expect("queued");
    sender.send(completed(4, 0)).expect("queued");
    assert_eq!(channel.recv().await, Ok(Some(b"partial".to_vec())));
    assert_eq!(channel.recv().await, Ok(Some(b"next".to_vec())));
    assert_eq!(channel.recv().await, Ok(None));
    assert_eq!(channel.outcome(), Some(StopOutcome::Exited(Some(0))));
}

#[tokio::test]
async fn a_partial_last_line_and_an_oversized_line_are_refused() {
    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, None);
    sender.send(stdout(1, "no line break")).expect("queued");
    sender.send(completed(2, 0)).expect("queued");
    assert_eq!(channel.recv().await, Err(ReasonCode::InputAmbiguous));
    assert_eq!(channel.recv().await, Err(ReasonCode::DependencyUnavailable));

    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, None);
    let block = "x".repeat(64 * 1024);
    for seq in 0..17 {
        sender.send(stdout(seq, &block)).expect("queued");
    }
    assert_eq!(channel.recv().await, Err(ReasonCode::InputAmbiguous));
}

struct RecordingSink(Arc<Mutex<Vec<u8>>>);

#[async_trait]
impl EnclaveSendChannel for RecordingSink {
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ReasonCode> {
        self.0.lock().expect("lock").extend_from_slice(bytes);
        Ok(())
    }
}

struct StalledSink;

#[async_trait]
impl EnclaveSendChannel for StalledSink {
    async fn write_all(&mut self, _bytes: &[u8]) -> Result<(), ReasonCode> {
        std::future::pending::<()>().await;
        Ok(())
    }
}

#[tokio::test]
async fn a_send_without_a_bridge_fails_closed_and_line_breaks_are_refused() {
    let (_sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, None);
    assert_eq!(
        channel.send(b"hello").await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(channel.send(b"a\nb").await, Err(ReasonCode::InputAmbiguous));
    assert_eq!(channel.send(b"a\rb").await, Err(ReasonCode::InputAmbiguous));
}

#[tokio::test]
async fn a_send_through_the_bridge_appends_the_line_break() {
    let written = Arc::new(Mutex::new(Vec::new()));
    let (_sender, stream) = queue();
    let mut channel =
        EnclaveLineChannel::new(stream, Some(Box::new(RecordingSink(written.clone()))));
    channel.send(b"one").await.expect("the line is written");
    channel.send(b"two").await.expect("the line is written");
    assert_eq!(written.lock().expect("lock").as_slice(), b"one\ntwo\n");
}

#[tokio::test]
async fn a_dropped_send_poisons_the_channel() {
    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, Some(Box::new(StalledSink)));
    let dropped = tokio::time::timeout(Duration::from_millis(20), channel.send(b"line")).await;
    assert!(dropped.is_err(), "the send is dropped mid-write");
    sender.send(stdout(1, "ready\n")).expect("queued");
    assert_eq!(
        channel.send(b"again").await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(channel.recv().await, Err(ReasonCode::DependencyUnavailable));
}

struct RecordingBridge {
    opened: Arc<Mutex<Vec<CreatedWorkspace>>>,
    written: Arc<Mutex<Vec<u8>>>,
}

#[async_trait]
impl EnclaveSendBridge for RecordingBridge {
    async fn open(
        &self,
        workspace: &CreatedWorkspace,
    ) -> Result<Box<dyn EnclaveSendChannel>, ReasonCode> {
        self.opened.lock().expect("lock").push(workspace.clone());
        Ok(Box::new(RecordingSink(self.written.clone())))
    }
}

#[tokio::test]
async fn a_configured_bridge_carries_the_lines_of_a_started_workspace() {
    let (_sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let opened = Arc::new(Mutex::new(Vec::new()));
    let written = Arc::new(Mutex::new(Vec::new()));
    let adapter = workspace(&client, 20).with_send_bridge(Arc::new(RecordingBridge {
        opened: opened.clone(),
        written: written.clone(),
    }));
    let mut handle = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    handle
        .channel()
        .send(b"hi")
        .await
        .expect("the line is sent");
    assert_eq!(written.lock().expect("lock").as_slice(), b"hi\n");
    assert_eq!(
        opened.lock().expect("lock")[0].vsock_host_socket,
        "/run/v.sock"
    );
    let _ = handle.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Admission evidence
// ---------------------------------------------------------------------------------------------

fn roundtrip(observation: &Observation) -> Observation {
    let text = serde_json::to_string(observation).expect("the observation serializes");
    serde_json::from_str(&text).expect("the observation is a valid record")
}

#[tokio::test]
async fn the_admission_source_maps_capabilities_and_a_nonce_bound_attestation() {
    let nonces = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = nonces.clone();
    let mut fake = FakeClient::new(None);
    fake.attest = Box::new(move |workspace_id, nonce| {
        seen.lock().expect("lock").push(nonce.to_vec());
        Ok(envelope(workspace_id, nonce, now_unix() - 10))
    });
    let client: Arc<dyn EnclaveClient> = Arc::new(fake);
    let source = EnclaveAdmissionEvidence::new(client, clock(), instance(), 600)
        .expect("the validity is in range")
        .with_attested_workspace("ws-7")
        .expect("the identifier is valid");
    assert_eq!(
        source.capabilities(),
        Capabilities::of(&[Capability::AdmissionEvidence])
    );

    let observations = source
        .observations(&current_instance())
        .await
        .expect("the observations are read");
    assert_eq!(observations.len(), 2);

    let runtime = &observations[0];
    assert_eq!(runtime.evidence_type, CAPABILITIES_EVIDENCE_TYPE);
    assert_eq!(runtime.source, "enclave-api");
    assert_eq!(runtime.subject, "standard/firecracker/software");
    assert_eq!(runtime.digest, Some(Digest::sha256(b"capabilities")));
    assert_eq!(runtime.observed_at, at(NOW));
    assert_eq!(runtime.valid_until, at("2026-10-12T12:10:00.000+00:00"));
    assert_eq!(runtime.verifier_result, "pass");
    assert_eq!(
        runtime.assurance_origin,
        AssuranceOrigin::TrustedOperatorReport
    );
    assert_eq!(&roundtrip(runtime), runtime);

    let attestation = &observations[1];
    assert_eq!(attestation.evidence_type, ATTESTATION_EVIDENCE_TYPE);
    assert_eq!(attestation.subject, "ab".repeat(32));
    assert_eq!(attestation.evidence_ref, "enclave-attestation:ws-7");
    assert_eq!(attestation.digest, Some(Digest::sha256(b"envelope")));
    assert_eq!(
        attestation.assurance_origin,
        AssuranceOrigin::TrustedOperatorReport
    );
    let value = attestation.value.as_ref().expect("the value is stored");
    assert_eq!(value.as_value()["provider"], "software");
    assert_eq!(value.as_value()["workspace_id"], "ws-7");
    assert_eq!(&roundtrip(attestation), attestation);

    let second = source.attest("ws-7").await.expect("a second attestation");
    assert_eq!(second.subject, attestation.subject);
    let nonces = nonces.lock().expect("lock");
    assert_eq!(nonces.len(), 2);
    assert_eq!(nonces[0].len(), 32);
    assert_ne!(nonces[0], nonces[1], "each call sends a fresh nonce");
}

#[tokio::test]
async fn the_admission_source_refuses_a_mismatched_or_stale_attestation() {
    type Mutate = fn(&mut AttestationEnvelope);
    let cases: [Mutate; 4] = [
        |envelope| envelope.nonce[0] ^= 1,
        |envelope| envelope.workspace_id = "ws-other".to_owned(),
        |envelope| envelope.issued_at -= 301,
        |envelope| envelope.issued_at += 301,
    ];
    for (index, mutate) in cases.into_iter().enumerate() {
        let mut fake = FakeClient::new(None);
        fake.attest = Box::new(move |workspace_id, nonce| {
            let mut answer = envelope(workspace_id, nonce, now_unix());
            mutate(&mut answer);
            Ok(answer)
        });
        let client: Arc<dyn EnclaveClient> = Arc::new(fake);
        let source = EnclaveAdmissionEvidence::new(client, clock(), instance(), 600)
            .expect("the validity is in range")
            .with_attested_workspace("ws-7")
            .expect("the identifier is valid");
        assert_eq!(
            source.observations(&current_instance()).await,
            Err(ReasonCode::DependencyUnavailable),
            "case {index} is refused"
        );
    }

    let mut fake = FakeClient::new(None);
    fake.capabilities = Err(ReasonCode::InputAmbiguous);
    let client: Arc<dyn EnclaveClient> = Arc::new(fake);
    let source = EnclaveAdmissionEvidence::new(client.clone(), clock(), instance(), 600)
        .expect("the validity is in range");
    assert_eq!(
        source.observations(&current_instance()).await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(
        EnclaveAdmissionEvidence::new(client, clock(), instance(), 0).err(),
        Some(ReasonCode::InputAmbiguous)
    );
}

#[tokio::test]
async fn the_admission_source_reads_a_nonce_bound_attestation_over_http() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        let line = request.request_line();
        if line.starts_with("GET /v1/runtime/capabilities ") {
            return Some(json_response("200 OK", &capabilities_body()));
        }
        if line.starts_with("POST /v1/workspaces/ws-9/attestation ") {
            let nonce = request.json()["nonce"].as_str().unwrap_or("").to_owned();
            return Some(json_response(
                "200 OK",
                &attestation_body("ws-9", &nonce, now_unix()),
            ));
        }
        Some(json_response("404 Not Found", &json!({ "error": {} })))
    }));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let source = EnclaveAdmissionEvidence::new(client, clock(), instance(), 60)
        .expect("the validity is in range")
        .with_attested_workspace("ws-9")
        .expect("the identifier is valid");
    let observations = source
        .observations(&current_instance())
        .await
        .expect("the observations are read");
    assert_eq!(observations.len(), 2);
    assert_eq!(observations[1].subject, "cd".repeat(32));

    let requests = server.requests();
    let nonce = requests[1].json()["nonce"]
        .as_str()
        .expect("the nonce is text")
        .to_owned();
    assert_eq!(base64_decode(&nonce).map(|bytes| bytes.len()), Ok(32));
}

#[tokio::test]
async fn the_admission_source_refuses_an_echo_of_another_nonce_over_http() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        if request.request_line().starts_with("GET ") {
            return Some(json_response("200 OK", &capabilities_body()));
        }
        Some(json_response(
            "200 OK",
            &attestation_body("ws-9", &base64_encode(&[9; 32]), now_unix()),
        ))
    }));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let source = EnclaveAdmissionEvidence::new(client, clock(), instance(), 60)
        .expect("the validity is in range")
        .with_attested_workspace("ws-9")
        .expect("the identifier is valid");
    assert_eq!(
        source.observations(&current_instance()).await,
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[test]
fn a_malformed_attestation_body_is_refused() {
    let good = attestation_body("ws-1", &base64_encode(&[5; 16]), 1);
    assert!(parse_attestation(good.to_string().as_bytes()).is_ok());
    let mutations: Vec<Mutation<Value>> = vec![
        Box::new(|body| body["schema_version"] = json!(2)),
        Box::new(|body| body["provider"] = json!("unknown")),
        Box::new(|body| body["proof"]["proof_type"] = json!("sev_snp_direct")),
        Box::new(|body| body["workspace_measurement"] = json!(base64_encode(&[1; 31]))),
        Box::new(|body| body["nonce"] = json!(base64_encode(&[1; 15]))),
        Box::new(|body| body["nonce"] = json!(base64_encode(&[1; 65]))),
        Box::new(|body| body["nonce"] = json!("not base64!")),
        Box::new(|body| body["workspace_id"] = json!("bad/id")),
        Box::new(|body| {
            if let Some(object) = body.as_object_mut() {
                object.remove("report_data");
            }
        }),
    ];
    for (index, mutate) in mutations.iter().enumerate() {
        let mut body = good.clone();
        mutate(&mut body);
        assert_eq!(
            parse_attestation(body.to_string().as_bytes()),
            Err(ReasonCode::DependencyUnavailable),
            "case {index} is refused"
        );
    }
    assert_eq!(
        parse_attestation(b"not json"),
        Err(ReasonCode::DependencyUnavailable)
    );
}

// ---------------------------------------------------------------------------------------------
// Workspace ownership and ambiguous creates
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_cancelled_start_destroys_only_its_own_workspace() {
    let (_sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let adapter = workspace(&client, 50);
    let live = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the first start succeeds");
    client.stall_creates.store(true, Ordering::SeqCst);
    let cancelled = tokio::time::timeout(
        Duration::from_millis(50),
        adapter.start(spec(&["/bin/harness"])),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the second start is cancelled mid-create"
    );

    let created = client.created_ids();
    assert_eq!(created.len(), 2);
    assert_ne!(created[0], created[1], "the two starts never share a name");
    assert_eq!(
        client.wait_for_destroys(1).await,
        vec![created[1].clone()],
        "only the cancelled start's own workspace is destroyed"
    );

    assert_eq!(live.stop().await, Ok(StopOutcome::Killed));
    assert_eq!(
        client.destroyed_ids(),
        vec![created[1].clone(), created[0].clone()]
    );
}

#[tokio::test]
async fn an_ambiguous_create_destroys_the_requested_workspace() {
    let mut fake = FakeClient::new(None);
    fake.create_error = Some(CreateError::Ambiguous(ReasonCode::DependencyUnavailable));
    let client = Arc::new(fake);
    let result = workspace(&client, 200).start(spec(&["/bin/harness"])).await;
    assert_eq!(result.err(), Some(ReasonCode::DependencyUnavailable));
    assert_eq!(client.destroyed_ids(), client.created_ids());
    assert!(client.execs().is_empty());
}

#[tokio::test]
async fn a_create_that_names_another_workspace_destroys_only_the_requested_one() {
    let mut fake = FakeClient::new(None);
    fake.created_id = Some("tr-another-start".to_owned());
    let client = Arc::new(fake);
    let result = workspace(&client, 200).start(spec(&["/bin/harness"])).await;
    assert_eq!(result.err(), Some(ReasonCode::DependencyUnavailable));
    let destroyed = client.destroyed_ids();
    assert_eq!(destroyed, client.created_ids());
    assert!(!destroyed.contains(&"tr-another-start".to_owned()));
    assert!(client.execs().is_empty());
}

fn create_request(workspace_id: &str) -> CreateWorkspaceRequest {
    CreateWorkspaceRequest {
        data_drive: None,
        workspace_id: workspace_id.to_owned(),
        kernel_sha256: KERNEL.to_owned(),
        rootfs_sha256: ROOTFS.to_owned(),
        rootfs_read_only: true,
        vcpu_count: 1,
        mem_size_mib: 256,
        guest_vsock_cid: 3,
    }
}

#[tokio::test]
async fn the_http_client_tells_a_definite_refusal_from_an_ambiguous_create() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        let workspace_id = request.json()["workspace_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let error = json!({ "error": {} });
        match workspace_id.as_str() {
            "silent" => None,
            "malformed" => Some(vec![
                b"HTTP/1.1 201 Created\r\nContent-Length: 9\r\n\r\n{not json".to_vec(),
            ]),
            "other" => Some(json_response("201 Created", &created_body("someone-else"))),
            "cut-off" => Some(vec![
                b"HTTP/1.1 201 Created\r\nContent-Length: 200\r\n\r\n{".to_vec(),
            ]),
            status => Some(json_response(
                &format!("{} Status", status.trim_start_matches('s')),
                &error,
            )),
        }
    }));
    let client = http_client(server.endpoint(), 300);
    for status in ["s400", "s401", "s403", "s404", "s409", "s422"] {
        assert_eq!(
            client.create_workspace(&create_request(status)).await,
            Err(CreateError::Refused(ReasonCode::DependencyUnavailable)),
            "{status} is a definite refusal"
        );
    }
    for case in [
        "s500",
        "s502",
        "s503",
        "s429",
        "s408",
        "malformed",
        "other",
        "cut-off",
        "silent",
    ] {
        assert_eq!(
            client.create_workspace(&create_request(case)).await,
            Err(CreateError::Ambiguous(ReasonCode::DependencyUnavailable)),
            "{case} is ambiguous"
        );
    }
    assert_eq!(
        client.create_workspace(&create_request("bad/id")).await,
        Err(CreateError::Refused(ReasonCode::InputAmbiguous))
    );
}

#[tokio::test]
async fn an_ambiguous_http_create_destroys_the_requested_workspace() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        let line = request.request_line();
        if line.starts_with("POST /v1/workspaces HTTP/1.1") {
            return Some(json_response(
                "503 Service Unavailable",
                &json!({ "error": {} }),
            ));
        }
        Some(json_response("200 OK", &json!({ "workspace_id": "x" })))
    }));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");
    assert_eq!(
        adapter.start(spec(&["/bin/harness"])).await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    let requested = requests[0].json()["workspace_id"]
        .as_str()
        .expect("the create names the workspace")
        .to_owned();
    assert_eq!(
        requests[1].request_line(),
        format!("DELETE /v1/workspaces/{requested}?grace_period_ms=200 HTTP/1.1")
    );
}

// ---------------------------------------------------------------------------------------------
// The lease after the create, and the lease deadline
// ---------------------------------------------------------------------------------------------

fn workspace_on(client: &Arc<FakeClient>, clock: Arc<TestClock>) -> EnclaveWorkspace {
    let handle: Arc<dyn EnclaveClient> = client.clone();
    EnclaveWorkspace::new(unix_config(), handle, clock).expect("the configuration is valid")
}

#[tokio::test]
async fn a_lease_that_expires_during_the_create_destroys_the_workspace() {
    let clock = test_clock();
    let advance = clock.clone();
    let mut fake = FakeClient::new(None);
    fake.on_create = Some(Box::new(move || {
        advance.set(at("2026-10-12T12:05:00.000+00:00"), 300_000, 9);
    }));
    let client = Arc::new(fake);
    let result = workspace_on(&client, clock)
        .start(spec(&["/bin/harness"]))
        .await;
    assert_eq!(result.err(), Some(ReasonCode::ExecutionLeaseExpired));
    assert_eq!(client.destroyed_ids(), client.created_ids());
    assert!(client.execs().is_empty(), "no exec is sent");
}

#[tokio::test]
async fn the_exec_timeout_is_the_lease_time_left_after_the_create() {
    let clock = test_clock();
    let advance = clock.clone();
    let (_sender, stream) = queue();
    let mut fake = FakeClient::new(Some(stream));
    fake.on_create = Some(Box::new(move || {
        advance.set(at("2026-10-12T12:02:00.000+00:00"), 120_000, 9);
    }));
    let client = Arc::new(fake);
    let handle = workspace_on(&client, clock)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    assert_eq!(client.execs()[0].1.timeout_ms, 180_000);
    let _ = handle.stop().await;
}

struct StalledBridge;

#[async_trait]
impl EnclaveSendBridge for StalledBridge {
    async fn open(
        &self,
        _workspace: &CreatedWorkspace,
    ) -> Result<Box<dyn EnclaveSendChannel>, ReasonCode> {
        std::future::pending::<()>().await;
        Err(ReasonCode::DependencyUnavailable)
    }
}

fn one_second_spec() -> WorkspaceSpec {
    let mut short = spec(&["/bin/harness"]);
    short.lease.not_after = at("2026-10-12T12:00:01.000+00:00");
    short
}

#[tokio::test]
async fn a_bridge_that_does_not_open_within_the_lease_destroys_the_workspace() {
    let (_sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let adapter = workspace(&client, 50).with_send_bridge(Arc::new(StalledBridge));
    let result = tokio::time::timeout(Duration::from_secs(5), adapter.start(one_second_spec()))
        .await
        .expect("the lease bounds the bridge");
    assert_eq!(result.err(), Some(ReasonCode::ExecutionLeaseExpired));
    assert_eq!(client.destroyed_ids(), client.created_ids());
}

#[tokio::test]
async fn a_read_of_a_started_workspace_ends_at_the_lease_deadline() {
    let (_sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let mut handle = workspace(&client, 50)
        .start(one_second_spec())
        .await
        .expect("the workspace starts");
    let read = tokio::time::timeout(Duration::from_secs(5), handle.channel().recv())
        .await
        .expect("the lease bounds the read");
    assert_eq!(read, Err(ReasonCode::ExecutionLeaseExpired));
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
}

#[tokio::test]
async fn a_write_past_the_lease_deadline_poisons_the_channel() {
    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, Some(Box::new(StalledSink)))
        .with_lease_deadline(tokio::time::Instant::now() + Duration::from_millis(50));
    assert_eq!(
        channel.send(b"line").await,
        Err(ReasonCode::ExecutionLeaseExpired)
    );
    sender.send(stdout(1, "ready\n")).expect("queued");
    assert_eq!(
        channel.send(b"again").await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(channel.recv().await, Err(ReasonCode::DependencyUnavailable));
}

#[tokio::test]
async fn a_read_past_the_lease_deadline_poisons_the_channel() {
    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, None)
        .with_lease_deadline(tokio::time::Instant::now() + Duration::from_millis(50));
    assert_eq!(channel.recv().await, Err(ReasonCode::ExecutionLeaseExpired));
    sender.send(stdout(1, "late\n")).expect("queued");
    assert_eq!(channel.recv().await, Err(ReasonCode::DependencyUnavailable));
}

// ---------------------------------------------------------------------------------------------
// The stream: buffered bytes, the workspace binding, and dropped output
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_head_and_a_first_event_in_one_write_reach_the_reader_while_the_stream_stays_open() {
    let server = UnixServer::start(Arc::new(|request: &Recorded| {
        let line = request.request_line().to_owned();
        if line.starts_with("POST /v1/workspaces HTTP/1.1") {
            let workspace_id = request.json()["workspace_id"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            return Some(json_response("201 Created", &created_body(&workspace_id)));
        }
        if line.contains("/exec/stream ") {
            let mut blob = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            blob.extend(chunk(&sse("stdout", &output(1, "ready\n"))));
            return Some(vec![blob, Vec::new()]);
        }
        Some(json_response("200 OK", &json!({ "workspace_id": "x" })))
    }));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");
    let mut handle = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    let read = tokio::time::timeout(Duration::from_secs(2), handle.channel().recv())
        .await
        .expect("the buffered event is read without another socket read");
    assert_eq!(read, Ok(Some(b"ready".to_vec())));
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
}

#[tokio::test]
async fn a_completion_over_http_for_another_workspace_fails_closed() {
    let server = UnixServer::start(streaming_handler_with(
        vec![
            sse("stdout", &output(1, "a\n")),
            sse(
                "completed",
                &json!({"seq": 2, "workspace_id": "someone-else", "exit_code": 0, "elapsed_ms": 1, "truncated": false}),
            ),
        ],
        true,
    ));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");
    let mut handle = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.channel().recv().await, Ok(Some(b"a".to_vec())));
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
}

#[tokio::test]
async fn a_completion_for_another_workspace_fails_the_channel() {
    let (sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let mut handle = workspace(&client, 200)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    sender
        .send(completed_for(1, "tr-another-start", 0, false))
        .expect("queued");
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Killed));
}

#[tokio::test]
async fn a_truncated_completion_fails_the_reader_and_keeps_the_exit_code() {
    let (sender, stream) = queue();
    let client = Arc::new(FakeClient::new(Some(stream)));
    let mut handle = workspace(&client, 200)
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    let workspace_id = client.execs()[0].0.clone();
    sender.send(stdout(1, "a\n")).expect("queued");
    sender
        .send(completed_for(2, &workspace_id, 4, true))
        .expect("queued");
    assert_eq!(handle.channel().recv().await, Ok(Some(b"a".to_vec())));
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable),
        "dropped output is never a clean end"
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Exited(Some(4))));
}

#[tokio::test]
async fn a_truncated_completion_over_http_fails_the_reader_and_keeps_the_exit_code() {
    let server = UnixServer::start(streaming_handler(vec![
        sse("stdout", &output(1, "a\n")),
        sse(
            "completed",
            &json!({"seq": 2, "workspace_id": WORKSPACE_MARK, "exit_code": 4, "elapsed_ms": 1, "truncated": true}),
        ),
    ]));
    let client: Arc<dyn EnclaveClient> = Arc::new(http_client(server.endpoint(), 2_000));
    let adapter = EnclaveWorkspace::new(config(server.endpoint()), client, clock())
        .expect("the configuration is valid");
    let mut handle = adapter
        .start(spec(&["/bin/harness"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.channel().recv().await, Ok(Some(b"a".to_vec())));
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(handle.stop().await, Ok(StopOutcome::Exited(Some(4))));
}

// ---------------------------------------------------------------------------------------------
// The send order and the scan of fragmented output
// ---------------------------------------------------------------------------------------------

const MAX_LINE_BYTES: usize = 1 << 20;

#[tokio::test]
async fn a_poisoned_channel_refuses_a_send_before_it_checks_the_line() {
    let (_sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, Some(Box::new(StalledSink)));
    let dropped = tokio::time::timeout(Duration::from_millis(20), channel.send(b"line")).await;
    assert!(dropped.is_err(), "the send is dropped mid-write");
    assert_eq!(
        channel.send(b"a\nb").await,
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(
        channel.send(&vec![b'a'; MAX_LINE_BYTES + 1]).await,
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn a_send_longer_than_the_line_limit_is_refused() {
    let written = Arc::new(Mutex::new(Vec::new()));
    let (_sender, stream) = queue();
    let mut channel =
        EnclaveLineChannel::new(stream, Some(Box::new(RecordingSink(written.clone()))));
    let mut oversized = vec![b'a'; MAX_LINE_BYTES + 1];
    oversized[0] = b'\n';
    assert_eq!(
        channel.send(&oversized).await,
        Err(ReasonCode::InputAmbiguous)
    );
    assert!(written.lock().expect("lock").is_empty());
    channel
        .send(&vec![b'a'; MAX_LINE_BYTES])
        .await
        .expect("a line at the limit is written");
    assert_eq!(written.lock().expect("lock").len(), MAX_LINE_BYTES + 1);
}

#[tokio::test]
async fn a_line_in_many_small_pieces_is_read_in_linear_time() {
    let (sender, stream) = queue();
    let mut channel = EnclaveLineChannel::new(stream, None);
    let piece = "p".repeat(50);
    for seq in 0..20_000 {
        sender.send(stdout(seq, &piece)).expect("queued");
    }
    sender.send(stdout(20_000, "\n")).expect("queued");
    sender.send(completed(20_001, 0)).expect("queued");
    let line = tokio::time::timeout(Duration::from_secs(10), channel.recv())
        .await
        .expect("the fragmented line is scanned once");
    assert_eq!(
        line.map(|line| line.map(|bytes| bytes.len())),
        Ok(Some(1_000_000))
    );
    assert_eq!(channel.recv().await, Ok(None));
}

// ---------------------------------------------------------------------------------------------
// Attestation proof material and the instance binding
// ---------------------------------------------------------------------------------------------

fn snp_proof(provider: &str) -> Value {
    let mut proof = json!({
        "proof_type": provider,
        "report": base64_encode(&[3; 1184]),
        "vcek_cert_chain": base64_encode(&[4; 900]),
    });
    if provider == "sev_snp_azure" {
        for field in ["var_data", "ak_pub_tpm2b", "quote_msg", "quote_sig"] {
            proof[field] = json!(base64_encode(&[5; 40]));
        }
    }
    proof
}

#[test]
fn an_attestation_proof_must_carry_its_provider_material() {
    for provider in ["sev_snp_direct", "sev_snp_azure"] {
        let mut body = attestation_body("ws-1", &base64_encode(&[5; 16]), 1);
        body["provider"] = json!(provider);
        body["proof"] = snp_proof(provider);
        let parsed = parse_attestation(body.to_string().as_bytes())
            .unwrap_or_else(|reason| panic!("{provider} parses: {reason:?}"));
        assert_eq!(parsed.proof_type, provider);
    }

    let mutations: Vec<Mutation<Value>> = vec![
        Box::new(|body| body["proof"] = json!({ "proof_type": "software" })),
        Box::new(|body| body["proof"]["signature"] = json!("")),
        Box::new(|body| body["proof"]["signer_pubkey"] = json!("")),
        Box::new(|body| body["proof"]["signature"] = json!("not base64!")),
        Box::new(|body| {
            if let Some(proof) = body["proof"].as_object_mut() {
                proof.remove("signer_pubkey");
            }
        }),
        Box::new(|body| body["proof"] = json!("software")),
        Box::new(|body| {
            body["provider"] = json!("sev_snp_direct");
            body["proof"] = json!({ "proof_type": "sev_snp_direct" });
        }),
        Box::new(|body| {
            body["provider"] = json!("sev_snp_direct");
            body["proof"] = snp_proof("sev_snp_direct");
            body["proof"]["vcek_cert_chain"] = json!("");
        }),
        Box::new(|body| {
            body["provider"] = json!("sev_snp_azure");
            body["proof"] = snp_proof("sev_snp_azure");
            body["proof"]["quote_sig"] = json!("");
        }),
        Box::new(|body| {
            body["provider"] = json!("sev_snp_azure");
            body["proof"] = snp_proof("sev_snp_direct");
        }),
    ];
    let good = attestation_body("ws-1", &base64_encode(&[5; 16]), 1);
    for (index, mutate) in mutations.iter().enumerate() {
        let mut body = good.clone();
        mutate(&mut body);
        assert_eq!(
            parse_attestation(body.to_string().as_bytes()),
            Err(ReasonCode::DependencyUnavailable),
            "case {index} is refused"
        );
    }
}

#[tokio::test]
async fn the_admission_source_refuses_another_instance_before_any_call() {
    let calls = Arc::new(Mutex::new(0_usize));
    let seen = calls.clone();
    let mut fake = FakeClient::new(None);
    fake.attest = Box::new(move |workspace_id, nonce| {
        *seen.lock().expect("lock") += 1;
        Ok(envelope(workspace_id, nonce, now_unix()))
    });
    let client: Arc<dyn EnclaveClient> = Arc::new(fake);
    let source = EnclaveAdmissionEvidence::new(client, clock(), instance(), 600)
        .expect("the validity is in range")
        .with_attested_workspace("ws-7")
        .expect("the identifier is valid");

    let mut other_host = current_instance();
    other_host.host_subject = "local:host-2".to_owned();
    let mut other_configuration = current_instance();
    other_configuration.configuration_generation += 1;
    for (index, requested) in [instance(), other_host, other_configuration]
        .iter()
        .enumerate()
    {
        assert_eq!(
            source.observations(requested).await,
            Err(ReasonCode::InputAmbiguous),
            "case {index} is refused"
        );
    }
    assert_eq!(*calls.lock().expect("lock"), 0, "the runtime is not called");

    let observations = source
        .observations(&current_instance())
        .await
        .expect("the bound instance is read");
    assert_eq!(observations.len(), 2);
    assert_eq!(*calls.lock().expect("lock"), 1);
}

#[tokio::test]
async fn critic_create_binds_the_published_read_only_image() {
    use std::os::unix::fs::PermissionsExt;
    use task_runtime_adapters::traits::ReadOnlyDrive;
    let root = TempDir::new().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let client = Arc::new(FakeClient::new(None));
    let adapter = workspace(&client, 100).with_data_root(dir.clone()).unwrap();
    let child = id("critic_00112233445566778899aabbccddeeff");
    let bytes = vec![0; 1024];
    let digest = Digest::sha256(&bytes);
    let mut drive = ReadOnlyDrive {
        child_id: child.clone(),
        snapshot_sha256: digest.clone(),
        bytes,
    };
    drive.bytes[0] = 1;
    assert!(adapter.launch_critic(drive.clone()).await.is_err());
    assert_eq!(client.creates(), 0);
    drive.bytes[0] = 0;
    adapter.launch_critic(drive).await.unwrap();
    let request = client.calls.lock().unwrap().creates[0].clone();
    assert_eq!(request.data_drive.as_ref(), Some(&digest));
    assert!(request.rootfs_read_only);
    let image = dir.join(format!("data-{}.img", &digest.to_string()[8..]));
    assert_eq!(
        image.metadata().unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert_eq!(Digest::sha256(&std::fs::read(image).unwrap()), digest);
    adapter.stop_critic(&child).await.unwrap();
    assert_eq!(client.destroys(), vec![(child.to_string(), 0)]);
}
