// SPDX-License-Identifier: Apache-2.0
//! Synchronous oags-browser-v1 operator for one trusted, already connected guard.
//! The caller authenticates the peer and protects the socket and checkpoint directory.
//! A checkpoint carries only ledger pins. The guard must serialize requests and
//! recheck the held action and its deadlines before dispatch.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream},
    path::Path,
    time::{Duration, Instant},
};
use task_runtime_core::ed25519::SigningKey;
use task_runtime_core::{
    browser_authority::HardwareAssertionEnvelope,
    browser_guard_v1::*,
    digest::Digest,
    reason::ReasonCode::{self, *},
    strict_json::{self, StrictMode},
};
use time::OffsetDateTime;

type Result<T> = std::result::Result<T, ReasonCode>;
const LIMIT: usize = 131072;
const TIMEOUT: Duration = Duration::from_secs(15);

/// Exclusive append-only checkpoint file for one new session.
pub struct CheckpointFile(File);
impl CheckpointFile {
    /// Create a private file in a trusted directory and sync its directory entry.
    /// Never reopen or truncate an old session after a restart.
    pub fn create(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or(InputAmbiguous)?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| DependencyUnavailable)?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| DependencyUnavailable)?;
        Ok(Self(file))
    }
}
impl CheckpointStore for CheckpointFile {
    fn append_and_sync(&mut self, r: &IntentCheckpointRecord) -> Result<()> {
        let mut bytes = serde_json::to_vec(r).map_err(|_| InputAmbiguous)?;
        bytes.push(b'\n');
        self.0
            .write_all(&bytes)
            .and_then(|()| self.0.sync_all())
            .map_err(|_| DependencyUnavailable)
    }
}

/// Untrusted request shown to the operator. The guard computes the action digest
/// from the original bytes, which cannot be recovered from the preview.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldRequest {
    /// Session-local guard handle.
    pub pause_handle: String,
    /// Digest committed by the guard.
    pub action_digest: Digest,
    /// Held HTTP method.
    pub method: String,
    /// Exact destination, including query.
    pub full_url_with_query: String,
    /// Method overrides, content type and authorization presence.
    pub semantic_headers: SemanticHeaders,
    /// Untrusted structured data for operator inspection.
    pub structured_body_preview: Value,
}

fn nullable<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::deserialize(d)
}
/// All four keys must be present, even for absent headers.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticHeaders {
    /// Content-Type.
    #[serde(deserialize_with = "nullable")]
    pub content_type: Option<String>,
    /// X-HTTP-Method-Override.
    #[serde(deserialize_with = "nullable")]
    pub x_http_method_override: Option<String>,
    /// X-Method-Override.
    #[serde(deserialize_with = "nullable")]
    pub x_method_override: Option<String>,
    /// Only presence is disclosed.
    pub has_authorization_header: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    #[serde(rename = "type")]
    kind: String,
    request: HeldRequest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    #[serde(rename = "type")]
    kind: String,
    receipt_seq: u64,
    head_digest: Digest,
}

fn sample(start: Instant) -> Result<BrowserTime> {
    Ok(BrowserTime {
        unix: OffsetDateTime::now_utc()
            .unix_timestamp()
            .try_into()
            .map_err(|_| ApprovalExpired)?,
        monotonic_ms: start
            .elapsed()
            .as_millis()
            .try_into()
            .map_err(|_| ApprovalExpired)?,
    })
}

struct Channel(BufReader<UnixStream>);
impl Channel {
    // Between mutations the guard may be idle for the remainder of its grant.
    // Start the per-frame timeout only when the next message arrives.
    fn wait_for_review(&mut self, remaining: Duration) -> Result<bool> {
        self.0
            .get_ref()
            .set_read_timeout(Some(remaining))
            .map_err(|_| DependencyUnavailable)?;
        Ok(!self
            .0
            .fill_buf()
            .map_err(|_| DependencyUnavailable)?
            .is_empty())
    }

    fn read<T: DeserializeOwned>(&mut self, mode: StrictMode) -> Result<Option<T>> {
        let mut frame = Vec::new();
        let start = Instant::now();
        loop {
            let left = TIMEOUT
                .checked_sub(start.elapsed())
                .ok_or(DependencyUnavailable)?;
            self.0
                .get_ref()
                .set_read_timeout(Some(left))
                .map_err(|_| DependencyUnavailable)?;
            let buf = self.0.fill_buf().map_err(|_| DependencyUnavailable)?;
            if buf.is_empty() {
                return if frame.is_empty() {
                    Ok(None)
                } else {
                    Err(InputAmbiguous)
                };
            }
            let newline = buf.iter().position(|b| *b == b'\n');
            let n = newline.map_or(buf.len(), |i| i + 1);
            if frame.len() + n > LIMIT {
                return Err(InputAmbiguous);
            }
            frame.extend_from_slice(&buf[..n]);
            self.0.consume(n);
            if newline.is_some() {
                return strict_json::from_slice(&frame, mode).map(Some);
            }
        }
    }
    fn reply(&mut self, value: &impl Serialize) -> Result<()> {
        let mut bytes = serde_json::to_vec(value).map_err(|_| InputAmbiguous)?;
        bytes.push(b'\n');
        if bytes.len() > LIMIT {
            return Err(InputAmbiguous);
        }
        self.0
            .get_mut()
            .write_all(&bytes)
            .map_err(|_| DependencyUnavailable)
    }
}

/// Verify that a connected Unix domain socket peer matches the expected UID
/// (`SO_PEERCRED` / `getpeereid`) before any `oags-browser-v1` protocol bytes are read.
pub fn verify_unix_peer_uid(stream: &tokio::net::UnixStream, expected_uid: u32) -> Result<()> {
    let cred = stream.peer_cred().map_err(|_| DependencyUnavailable)?;
    if cred.uid() != expected_uid {
        return Err(AuthPeerUnmapped);
    }
    Ok(())
}

/// Authenticate the connected Unix peer UID fail-closed, switch the socket to
/// blocking mode, and serve one `oags-browser-v1` operator session.
pub fn serve_browser_operator_verified(
    stream: tokio::net::UnixStream,
    expected_peer_uid: u32,
    policy: GrantPolicy,
    issuer: &SigningKey,
    operator: &Approver,
    store: &mut impl CheckpointStore,
    review: impl FnMut(&HeldRequest, &BrowserApprovalV1) -> Result<HardwareAssertionEnvelope>,
) -> Result<()> {
    verify_unix_peer_uid(&stream, expected_peer_uid)?;
    let std_stream = stream.into_std().map_err(|_| DependencyUnavailable)?;
    std_stream
        .set_nonblocking(false)
        .map_err(|_| DependencyUnavailable)?;
    serve_browser_operator(std_stream, policy, issuer, operator, store, review)
}

/// Serve a fresh session until clean EOF. Any error closes the channel.
/// Prefer [`serve_browser_operator_verified`] when accepting connections so peer UID
/// authentication is enforced fail-closed before reading any hello frame.
/// The review callback must obtain a hardware assertion for the draft challenge.
/// Return an error on refusal. No approval or ack is sent on failure.
pub fn serve_browser_operator(
    stream: UnixStream,
    policy: GrantPolicy,
    issuer: &SigningKey,
    operator: &Approver,
    store: &mut impl CheckpointStore,
    mut review: impl FnMut(&HeldRequest, &BrowserApprovalV1) -> Result<HardwareAssertionEnvelope>,
) -> Result<()> {
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|_| DependencyUnavailable)?;
    let mut channel = Channel(BufReader::new(stream));
    let start = Instant::now();
    let hello = channel
        .read::<BrowserHello>(StrictMode::NoFloats)?
        .ok_or(InputAmbiguous)?;
    let kid = policy.issuer_kid.clone();
    let grant = mint_browser_grant(&hello, policy, issuer)?;
    let mut log = IntentCheckpointLog::accept(
        grant.clone(),
        &hello,
        &kid,
        issuer.verifying_key(),
        sample(start)?,
    )?;
    channel.reply(&grant)?;
    while channel.wait_for_review(Duration::from_millis(log.remaining_ms(sample(start)?)?))? {
        let message = channel
            .read::<Review>(StrictMode::FloatsAllowed)?
            .ok_or(InputAmbiguous)?;
        let r = message.request;
        if message.kind != "ApprovalRequired"
            || !matches!(r.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
            || !grant.allowed_origins.iter().any(|o| {
                r.full_url_with_query
                    .strip_prefix(o)
                    .is_some_and(|tail| tail.is_empty() || tail.starts_with(['/', '?']))
            })
            || !r.structured_body_preview.is_object()
            || serde_json::to_vec(&r.structured_body_preview)
                .map_err(|_| InputAmbiguous)?
                .len()
                > 8192
        {
            return Err(InputAmbiguous);
        }
        let now = sample(start)?;
        let draft = log.prepare(
            ApprovalRequest {
                approval_id: hex::encode(rand::random::<[u8; 16]>()),
                nonce: hex::encode(rand::random::<[u8; 32]>()),
                pause_handle: r.pause_handle.clone(),
                action_digest: r.action_digest.clone(),
                approved_at_unix: now.unix,
                expires_at_unix: grant.expires_at_unix.min(now.unix.saturating_add(60)),
            },
            now,
        )?;
        let proof = review(&r, &draft)?;
        let approval =
            mint_browser_approval(&mut log, draft, operator, &proof, issuer, sample(start)?)?;
        channel.reply(&approval)?;
        let c = channel
            .read::<Checkpoint>(StrictMode::NoFloats)?
            .ok_or(ApprovalRequired)?;
        if c.kind != "checkpoint" {
            return Err(InputAmbiguous);
        }
        let record = log.checkpoint(c.receipt_seq, c.head_digest, store, || sample(start))?;
        channel.reply(&json!({
            "type":"ack",
            "durable":true,
            "receipt_seq":record.receipt_seq,
            "head_digest":record.head_digest
        }))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Shutdown, thread};
    use task_runtime_core::ed25519::Signer;
    use task_runtime_core::{base64::standard_encode, browser_authority::HardwareAssertionPurpose};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn policy() -> GrantPolicy {
        GrantPolicy {
            grant_id: "session-grant".into(),
            issuer_kid: "issuer".into(),
            allowed_origins: vec!["https://example.org".into()],
            allowed_subresource_origins: vec![],
            allowed_read_path_prefixes: vec!["/".into()],
            allowed_ip_cidrs: vec![],
            allowed_actions: vec!["browser.submit".into()],
            max_tool_calls: 5,
            max_navigations: 1,
            max_mutations: 2,
            max_snapshot_bytes: 65536,
            issued_at_unix: sample(Instant::now()).unwrap().unix,
            max_session_duration_secs: 300,
            allow_screenshots: false,
        }
    }
    fn start(store: CheckpointFile) -> (Channel, thread::JoinHandle<Result<()>>) {
        let (client, server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let mut store = store;
            let operator = Approver {
                principal_id: "alice".into(),
                key: key(3).verifying_key(),
            };
            serve_browser_operator(
                server,
                policy(),
                &key(1),
                &operator,
                &mut store,
                |request, draft| {
                    assert_eq!(
                        request.structured_body_preview,
                        json!({"json":{"value":1.25}})
                    );
                    let mut proof = HardwareAssertionEnvelope {
                        purpose: HardwareAssertionPurpose::HeldMutationApproval,
                        principal_id: "alice".into(),
                        unit_id: "session-grant".into(),
                        target_id: request.pause_handle.clone(),
                        challenge: draft.challenge()?,
                        exp_unix: draft.expires_at_unix,
                        user_verified: true,
                        signature_base64: String::new(),
                    };
                    proof.signature_base64 =
                        standard_encode(&key(3).sign(&proof.signing_bytes()).to_bytes());
                    Ok(proof)
                },
            )
        });
        (Channel(BufReader::new(client)), handle)
    }
    fn handshake(client: &mut Channel) -> IntentCheckpointLog {
        let hello = BrowserHello::new(&key(2).verifying_key(), [4; 16]);
        client.reply(&hello).unwrap();
        let grant = client
            .read::<BrowserGrantV1>(StrictMode::NoFloats)
            .unwrap()
            .unwrap();
        IntentCheckpointLog::accept(
            grant,
            &hello,
            "issuer",
            key(1).verifying_key(),
            sample(Instant::now()).unwrap(),
        )
        .unwrap()
    }
    fn request() -> Value {
        json!({"type":"ApprovalRequired","request":{"pause_handle":"pause-1","action_digest":Digest::sha256(b"action"),"method":"POST","full_url_with_query":"https://example.org/save?q=1","semantic_headers":{"content_type":"application/json","x_http_method_override":null,"x_method_override":null,"has_authorization_header":true},"structured_body_preview":{"json":{"value":1.25}}}})
    }
    fn checkpoint() -> Value {
        json!({"type":"checkpoint","receipt_seq":2,"head_digest":Digest::sha256(b"intent")})
    }

    #[test]
    #[ignore = "uses a real 15-second idle interval"]
    fn idle_session_can_request_approval_after_frame_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let (mut client, server) =
            start(CheckpointFile::create(&dir.path().join("intents")).unwrap());
        handshake(&mut client);
        thread::sleep(TIMEOUT + Duration::from_millis(250));
        client.reply(&request()).unwrap();
        assert!(client
            .read::<BrowserApprovalV1>(StrictMode::NoFloats)
            .unwrap()
            .is_some());
        client.reply(&checkpoint()).unwrap();
        let ack = client.read::<Value>(StrictMode::NoFloats).unwrap().unwrap();
        assert_eq!(ack["durable"], true);
        client.0.get_ref().shutdown(Shutdown::Write).unwrap();
        server.join().unwrap().unwrap();
    }

    #[test]
    fn socket_echoes_pins_after_sync_and_refuses_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("intents");
        let (mut client, server) = start(CheckpointFile::create(&path).unwrap());
        let mut log = handshake(&mut client);
        client.reply(&request()).unwrap();
        let a = client
            .read::<BrowserApprovalV1>(StrictMode::NoFloats)
            .unwrap()
            .unwrap();
        log.authorize(
            &a,
            "pause-1",
            &Digest::sha256(b"action"),
            sample(Instant::now()).unwrap(),
        )
        .unwrap();
        client.reply(&checkpoint()).unwrap();
        let ack = client.read::<Value>(StrictMode::NoFloats).unwrap().unwrap();
        assert_eq!(
            ack,
            json!({"type":"ack","durable":true,"receipt_seq":2,"head_digest":Digest::sha256(b"intent")})
        );
        let record: IntentCheckpointRecord =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(record.approval_nonce, a.nonce);
        assert_eq!(record.head_digest, Digest::sha256(b"intent"));
        assert_eq!(record.action_hash, a.action_digest);
        assert!(CheckpointFile::create(&path).is_err());
        client.reply(&checkpoint()).unwrap();
        assert!(server.join().unwrap().is_err());
        assert!(client.0.fill_buf().unwrap().is_empty());
    }
    #[test]
    fn unapproved_incomplete_and_ambiguous_requests_close_without_ack() {
        for case in [
            "unapproved",
            "missing header",
            "missing checkpoint",
            "wrong audience",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("intents");
            let (mut client, server) = start(CheckpointFile::create(&path).unwrap());
            if case == "wrong audience" {
                let mut h = BrowserHello::new(&key(2).verifying_key(), [4; 16]);
                h.audience_sha256 = Digest::sha256(b"wrong");
                client.reply(&h).unwrap();
            } else {
                handshake(&mut client);
                match case {
                    "unapproved" => client.reply(&checkpoint()).unwrap(),
                    "missing header" => {
                        let mut r = request();
                        r["request"]["semantic_headers"]
                            .as_object_mut()
                            .unwrap()
                            .remove("x_method_override");
                        client.reply(&r).unwrap();
                    }
                    _ => {
                        client.reply(&request()).unwrap();
                        assert!(client
                            .read::<BrowserApprovalV1>(StrictMode::NoFloats)
                            .unwrap()
                            .is_some());
                        client.0.get_ref().shutdown(Shutdown::Write).unwrap();
                    }
                }
            }
            assert!(server.join().unwrap().is_err(), "{case}");
            assert!(client.0.fill_buf().unwrap().is_empty());
            assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
        }
    }

    #[tokio::test]
    async fn verified_operator_rejects_mismatched_peer_uid_before_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("operator.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let client_fut = tokio::net::UnixStream::connect(&sock_path);
        let (server_res, client_res) = tokio::join!(listener.accept(), client_fut);
        let (server_stream, _) = server_res.unwrap();
        let _client_stream = client_res.unwrap();
        let actual_uid = server_stream.peer_cred().unwrap().uid();
        assert!(verify_unix_peer_uid(&server_stream, actual_uid).is_ok());
        let wrong_uid = actual_uid.wrapping_add(1);
        let path = dir.path().join("intents");
        let mut store = CheckpointFile::create(&path).unwrap();
        let operator = Approver {
            principal_id: "alice".into(),
            key: key(3).verifying_key(),
        };
        let res = serve_browser_operator_verified(
            server_stream,
            wrong_uid,
            policy(),
            &key(1),
            &operator,
            &mut store,
            |_, _| Err(AuthRoleDenied),
        );
        assert_eq!(res, Err(AuthPeerUnmapped));
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
    }
}
