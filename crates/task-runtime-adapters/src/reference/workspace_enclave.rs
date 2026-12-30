//! The enclave workspace. A local enclave runtime starts each workspace as a microVM, and the
//! runtime reaches it through the public enclave REST contract on a Unix socket or on a loopback
//! TCP port. The adapter never connects to a host that is not on the local machine.
//!
//! Each start creates one workspace with a new, unique identifier and a network policy that
//! allows no egress. The adapter destroys only the identifier that the start itself requested.
//! It runs the harness through the streaming exec call, and it reads the standard output of the
//! harness as newline-ended lines. The lease bound limits the create, the exec, the bridge, and
//! every read and write of the line channel. A stop waits a bounded time for the harness to end,
//! closes the stream, and destroys the workspace. A handle that is dropped without a stop
//! schedules the destroy on the current Tokio runtime.
//!
//! The admission source reads the runtime capabilities and, when a workspace is named, a fresh
//! attestation envelope that is bound to a nonce that the source chose. The source checks the
//! nonce binding, the envelope shape, and the presence of the provider-specific proof material.
//! It does not verify the cryptographic proof, so every observation it returns is a report of the
//! local operator's enclave runtime, not a verified measurement.

use crate::capabilities::{Capabilities, Capability};
use crate::reference::secrets::valid_reference;
use crate::traits::{
    AdmissionEvidenceSource, Channel, Secret, SecretSource, StopOutcome, TrustedTime,
    WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::{AssuranceOrigin, Observation};
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::BoundedValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// The longest line that the channel reads, in bytes, not counting its line break.
const MAX_LINE_BYTES: usize = 1 << 20;

/// The largest response head that the HTTP client reads, in bytes, with its final empty line.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// The largest JSON response body that the HTTP client reads, in bytes.
const MAX_JSON_BODY_BYTES: usize = 1 << 20;

/// The largest server-sent event that the stream reads, in bytes. One output chunk holds at most
/// 64 KiB of raw bytes, which is about 88 KiB of base64 text.
const MAX_EVENT_BYTES: usize = 256 * 1024;

/// The largest decoded output chunk of one `stdout` or `stderr` event, in bytes.
const MAX_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

/// The longest base64 text of one output chunk, in bytes.
const MAX_OUTPUT_CHUNK_B64_BYTES: usize = MAX_OUTPUT_CHUNK_BYTES.div_ceil(3) * 4;

/// The longest chunk-size line or trailer line of a chunked body, in bytes, not counting its
/// line break.
const MAX_CHUNK_LINE_BYTES: usize = 1024;

/// The largest trailer section of a chunked body, in bytes, with its line breaks.
const MAX_TRAILER_BYTES: usize = 8 * 1024;

/// The size of each read from the socket, in bytes.
const READ_BYTES: usize = 8 * 1024;

/// The length of the attestation nonce, in bytes. The contract accepts 16 to 64.
const NONCE_BYTES: usize = 32;

/// The largest distance between the issue time of an attestation and trusted time, in seconds.
const MAX_ISSUED_SKEW_SECONDS: i64 = 300;

/// The longest workspace identifier that the enclave runtime accepts, in bytes.
const MAX_WORKSPACE_ID_BYTES: usize = 64;

/// The public evidence-envelope schema version that this adapter reads.
const EVIDENCE_SCHEMA_VERSION: u32 = 1;

/// The source name of every observation of the admission source.
const OBSERVATION_SOURCE: &str = "enclave-api";

/// The evidence type of the runtime capabilities observation.
pub const CAPABILITIES_EVIDENCE_TYPE: &str = "enclave-runtime";

/// The evidence type of the attestation observation.
pub const ATTESTATION_EVIDENCE_TYPE: &str = "enclave-attestation";

// ---------------------------------------------------------------------------------------------
// Base64
// ---------------------------------------------------------------------------------------------

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes bytes as RFC 4648 standard base64 text, with padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let first = group[0];
        let second = group.get(1).copied().unwrap_or(0);
        let third = group.get(2).copied().unwrap_or(0);
        let joined = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        let symbols = [
            (joined >> 18) & 0x3f,
            (joined >> 12) & 0x3f,
            (joined >> 6) & 0x3f,
            joined & 0x3f,
        ];
        for (index, symbol) in symbols.iter().enumerate() {
            if index <= group.len() {
                out.push(char::from(BASE64_ALPHABET[*symbol as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_value(symbol: u8) -> Option<u32> {
    match symbol {
        b'A'..=b'Z' => Some(u32::from(symbol - b'A')),
        b'a'..=b'z' => Some(u32::from(symbol - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(symbol - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes RFC 4648 standard base64 text, with padding.
///
/// The decoder is strict: the length is a multiple of four, padding appears only at the end, no
/// white space or URL-safe symbol is accepted, and the unused bits of the last symbol are zero.
/// Any other text is refused with `INPUT_AMBIGUOUS`.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, ReasonCode> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let groups = bytes.len() / 4;
    let mut out = Vec::with_capacity(groups * 3);
    for (index, group) in bytes.chunks(4).enumerate() {
        let last = index + 1 == groups;
        let padding = group
            .iter()
            .rev()
            .take_while(|symbol| **symbol == b'=')
            .count();
        if padding > 2 || (padding > 0 && !last) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let mut joined = 0_u32;
        for (position, symbol) in group.iter().enumerate() {
            let value = if position >= 4 - padding {
                0
            } else {
                base64_value(*symbol).ok_or(ReasonCode::InputAmbiguous)?
            };
            joined = (joined << 6) | value;
        }
        let decoded = [(joined >> 16) as u8, (joined >> 8) as u8, joined as u8];
        match padding {
            0 => out.extend_from_slice(&decoded),
            1 => {
                if decoded[2] != 0 {
                    return Err(ReasonCode::InputAmbiguous);
                }
                out.extend_from_slice(&decoded[..2]);
            }
            _ => {
                if decoded[1] != 0 || decoded[2] != 0 {
                    return Err(ReasonCode::InputAmbiguous);
                }
                out.push(decoded[0]);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// The local address of the enclave runtime API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnclaveEndpoint {
    /// A Unix socket, named by an absolute path.
    UnixSocket(PathBuf),
    /// A TCP port on `127.0.0.1`. The port is not zero.
    LoopbackHttp {
        /// The TCP port.
        port: u16,
    },
}

impl EnclaveEndpoint {
    /// Checks the endpoint. A relative socket path and port zero are refused with
    /// `INPUT_AMBIGUOUS`.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        match self {
            Self::UnixSocket(path) if path.is_absolute() => Ok(()),
            Self::LoopbackHttp { port } if *port != 0 => Ok(()),
            _ => Err(ReasonCode::InputAmbiguous),
        }
    }

    fn host_header(&self) -> String {
        match self {
            Self::UnixSocket(_) => "localhost".to_owned(),
            Self::LoopbackHttp { port } => format!("127.0.0.1:{port}"),
        }
    }
}

/// The settings of an enclave workspace.
///
/// The boot generation of `instance` is replaced at each call with the boot generation of the
/// trusted clock, so the configured value does not decide it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveWorkspaceConfig {
    /// The local address of the enclave runtime API.
    pub endpoint: EnclaveEndpoint,
    /// The reference of the bearer credential of the API, when the API requires one. The
    /// reference is resolved through a secret source.
    pub api_key_ref: Option<String>,
    /// The SHA-256 digest of the guest kernel, as 64 lowercase hexadecimal characters.
    pub kernel_sha256: String,
    /// The SHA-256 digest of the guest root file system, as 64 lowercase hexadecimal characters.
    pub rootfs_sha256: String,
    /// Whether the guest mounts its root file system read-only.
    pub rootfs_read_only: bool,
    /// The number of virtual CPUs, at least one.
    pub vcpu_count: u32,
    /// The guest memory in MiB, at least 64.
    pub mem_size_mib: u32,
    /// The guest vsock context identifier, at least 3.
    pub guest_vsock_cid: u32,
    /// The deadline of each unary API request, from 1 to 120 000 milliseconds.
    pub request_timeout_ms: u64,
    /// The time that a stop waits for the harness to end, from 1 to 60 000 milliseconds.
    pub stop_grace_ms: u64,
    /// The instance that every workspace of this adapter reports.
    pub instance: InstanceIdentity,
}

fn is_lower_hex_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl EnclaveWorkspaceConfig {
    /// Checks every setting. A value outside its stated range is refused with `INPUT_AMBIGUOUS`.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        self.endpoint.validate()?;
        let valid = self.api_key_ref.as_deref().is_none_or(valid_reference)
            && is_lower_hex_sha256(&self.kernel_sha256)
            && is_lower_hex_sha256(&self.rootfs_sha256)
            && self.vcpu_count >= 1
            && self.mem_size_mib >= 64
            && self.guest_vsock_cid >= 3
            && (1..=120_000).contains(&self.request_timeout_ms)
            && (1..=60_000).contains(&self.stop_grace_ms);
        if valid {
            Ok(())
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }
}

/// Returns whether a workspace identifier is 1 to 64 bytes of ASCII letters, digits, `-`, and
/// `_`. Only such an identifier is placed in a request path.
fn valid_workspace_id(workspace_id: &str) -> bool {
    (1..=MAX_WORKSPACE_ID_BYTES).contains(&workspace_id.len())
        && workspace_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Counts the fresh digests that this process has made.
static FRESH_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns a fresh 32-byte digest. The digest covers the domain, the parts, the randomly keyed
/// hash state of the standard library, the process identifier, a process-wide counter, and the
/// system time, so no two calls return the same digest.
fn fresh_digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let count = FRESH_COUNT.fetch_add(1, Ordering::SeqCst);
    let keyed = |salt: u64| {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(salt);
        hasher.write_u64(count);
        hasher.finish()
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(keyed(1).to_be_bytes());
    hasher.update(keyed(2).to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hasher.update(count.to_be_bytes());
    hasher.update(nanos.to_be_bytes());
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Returns a new workspace identifier for one start of a run: `tr-` and 40 lowercase
/// hexadecimal characters. Each call returns a different identifier, also for the same task and
/// run epoch, so two starts never share a workspace and the teardown of one start never reaches
/// the workspace of another.
fn fresh_workspace_id(task_id: &Id, run_epoch: u64) -> String {
    let task = task_id.to_string();
    let digest = fresh_digest(
        b"task-runtime.enclave-workspace\0",
        &[task.as_bytes(), &run_epoch.to_be_bytes()],
    );
    format!("tr-{}", &hex::encode(digest)[..40])
}

/// Returns the exec timeout in milliseconds: the time from `now` to the stop bound of the lease.
/// A lease at or past its bound is refused with `EXECUTION_LEASE_EXPIRED`.
fn lease_timeout_ms(lease: &ExecutionLease, now: Instant) -> Result<u32, ReasonCode> {
    let seconds = now
        .seconds_until(lease.not_after)
        .filter(|seconds| *seconds > 0)
        .ok_or(ReasonCode::ExecutionLeaseExpired)?;
    Ok(u32::try_from(seconds.saturating_mul(1000)).unwrap_or(u32::MAX))
}

/// Returns the local deadline that is `timeout_ms` from now.
fn deadline_after(timeout_ms: u32) -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_millis(u64::from(timeout_ms))
}

// ---------------------------------------------------------------------------------------------
// The client contract
// ---------------------------------------------------------------------------------------------

/// The request that creates one workspace.
///
/// A client always sends the network policy that allows no egress: `enable_egress` is false and
/// both allow lists are empty. The request has no member that can change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateWorkspaceRequest {
    /// Optional digest of the secondary read-only block image.
    pub data_drive: Option<Digest>,
    /// The identifier that the workspace takes.
    pub workspace_id: String,
    /// The SHA-256 digest of the guest kernel.
    pub kernel_sha256: String,
    /// The SHA-256 digest of the guest root file system.
    pub rootfs_sha256: String,
    /// Whether the guest mounts its root file system read-only.
    pub rootfs_read_only: bool,
    /// The number of virtual CPUs.
    pub vcpu_count: u32,
    /// The guest memory in MiB.
    pub mem_size_mib: u32,
    /// The guest vsock context identifier.
    pub guest_vsock_cid: u32,
}

/// Why a create did not return a workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateError {
    /// The runtime refused the request with a definite status (400, 401, 403, 404, 409, or
    /// 422), or the client did not send it. No workspace exists for the request.
    Refused(ReasonCode),
    /// The result is not known: the request timed out or was cut off, the runtime answered with
    /// another status, or a success response was malformed or named another workspace. The
    /// requested workspace may exist.
    Ambiguous(ReasonCode),
}

impl CreateError {
    /// Returns the reason code of the failure.
    pub fn reason(self) -> ReasonCode {
        match self {
            Self::Refused(reason) | Self::Ambiguous(reason) => reason,
        }
    }
}

/// Returns whether a create status is a definite refusal, after which no workspace exists.
fn is_definite_create_refusal(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 409 | 422)
}

/// A workspace that the enclave runtime created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedWorkspace {
    /// The identifier of the workspace.
    pub workspace_id: String,
    /// The host path of the vsock socket of the workspace.
    pub vsock_host_socket: String,
}

/// The request that runs one command in a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecRequest {
    /// The program.
    pub command: String,
    /// The arguments of the program.
    pub args: Vec<String>,
    /// The bound on the run time of the command, in milliseconds.
    pub timeout_ms: u32,
}

/// One event of a streaming exec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecEvent {
    /// Bytes from the standard output of the command.
    Stdout {
        /// The sequence number of the event.
        seq: u64,
        /// The decoded bytes.
        data: Vec<u8>,
    },
    /// Bytes from the standard error of the command.
    Stderr {
        /// The sequence number of the event.
        seq: u64,
        /// The decoded bytes.
        data: Vec<u8>,
    },
    /// The command ended. This is the last event.
    Completed {
        /// The sequence number of the event.
        seq: u64,
        /// The identifier of the workspace.
        workspace_id: String,
        /// The exit code of the command.
        exit_code: i32,
        /// The run time of the command, in milliseconds.
        elapsed_ms: u64,
        /// Whether the runtime dropped output.
        truncated: bool,
    },
    /// The stream failed. This is the last event.
    Error {
        /// The error code.
        code: String,
        /// The error text.
        message: String,
    },
}

/// The events of one streaming exec.
#[async_trait]
pub trait ExecEventStream: Send {
    /// Returns the next event, or `None` when the stream ended.
    ///
    /// This method is cancel-safe: a call that is dropped before it completes loses no bytes,
    /// and the next call returns the event that the dropped call would have returned.
    async fn next_event(&mut self) -> Result<Option<ExecEvent>, ReasonCode>;
}

/// A runtime attestation envelope, after the shape checks of [`parse_attestation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationEnvelope {
    /// The public evidence schema version.
    pub schema_version: u32,
    /// The provider that generated the evidence.
    pub provider: String,
    /// The proof type of the provider-specific proof.
    pub proof_type: String,
    /// The workspace identifier bound into the evidence.
    pub workspace_id: String,
    /// The launch measurement of the workspace, 32 bytes.
    pub workspace_measurement: Vec<u8>,
    /// The caller nonce, 16 to 64 bytes.
    pub nonce: Vec<u8>,
    /// The Unix time in seconds when the evidence was issued.
    pub issued_at: i64,
    /// The report data that the proof covers.
    pub report_data: Vec<u8>,
    /// The SHA-256 digest of the exact response body.
    pub response_digest: Digest,
}

/// The capabilities of the enclave runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    /// The runtime version.
    pub runtime_version: String,
    /// The selected execution profile.
    pub execution_profile: String,
    /// The execution backend.
    pub execution_backend: String,
    /// The attestation backend.
    pub attestation_backend: String,
    /// The operations that the selected profile accepts.
    pub supported_operations: Vec<String>,
    /// The public evidence-envelope schema version.
    pub evidence_schema_version: u32,
    /// The SHA-256 digest of the exact response body.
    pub response_digest: Digest,
}

/// The calls of the public enclave runtime API that the adapter uses.
#[async_trait]
pub trait EnclaveClient: Send + Sync {
    /// `POST /v1/workspaces`: creates a workspace with the network policy that allows no egress.
    /// A returned workspace names the requested identifier. A failure tells whether the
    /// requested workspace may exist.
    async fn create_workspace(
        &self,
        request: &CreateWorkspaceRequest,
    ) -> Result<CreatedWorkspace, CreateError>;
    /// `DELETE /v1/workspaces/{workspace_id}`: destroys a workspace.
    async fn destroy_workspace(
        &self,
        workspace_id: &str,
        grace_period_ms: u32,
    ) -> Result<(), ReasonCode>;
    /// `POST /v1/workspaces/{workspace_id}/exec/stream`: runs a command and streams its events.
    async fn exec_stream(
        &self,
        workspace_id: &str,
        request: &ExecRequest,
    ) -> Result<Box<dyn ExecEventStream>, ReasonCode>;
    /// `POST /v1/workspaces/{workspace_id}/attestation`: returns a fresh attestation envelope
    /// for the nonce.
    async fn attestation(
        &self,
        workspace_id: &str,
        nonce: &[u8],
    ) -> Result<AttestationEnvelope, ReasonCode>;
    /// `GET /v1/runtime/capabilities`: returns the capabilities of the runtime.
    async fn runtime_capabilities(&self) -> Result<RuntimeCapabilities, ReasonCode>;
}

// ---------------------------------------------------------------------------------------------
// Response parsing
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct NetworkWire {
    enable_egress: bool,
    allow_cidrs: [String; 0],
    allow_hostnames: [String; 0],
}

#[derive(Serialize)]
struct CreateWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    data_drive: Option<serde_json::Value>,
    workspace_id: &'a str,
    kernel_sha256: &'a str,
    rootfs_sha256: &'a str,
    rootfs_read_only: bool,
    vcpu_count: u32,
    mem_size_mib: u32,
    guest_vsock_cid: u32,
    network: NetworkWire,
}

#[derive(Deserialize)]
struct CreatedWire {
    workspace_id: String,
    vsock_host_socket: String,
}

#[derive(Serialize)]
struct ExecWire<'a> {
    command: &'a str,
    args: &'a [String],
    timeout_ms: u32,
}

#[derive(Deserialize)]
struct OutputWire {
    seq: u64,
    data_b64: String,
}

#[derive(Deserialize)]
struct CompletedWire {
    seq: u64,
    workspace_id: String,
    exit_code: i32,
    elapsed_ms: u64,
    truncated: bool,
}

#[derive(Deserialize)]
struct ErrorWire {
    code: String,
    message: String,
}

/// The provider-specific proof. Each byte field is strict base64 text.
#[derive(Deserialize)]
#[serde(tag = "proof_type", rename_all = "snake_case")]
enum ProofWire {
    Software {
        signature: String,
        signer_pubkey: String,
    },
    SevSnpDirect {
        report: String,
        vcek_cert_chain: String,
    },
    SevSnpAzure {
        report: String,
        vcek_cert_chain: String,
        var_data: String,
        ak_pub_tpm2b: String,
        quote_msg: String,
        quote_sig: String,
    },
}

impl ProofWire {
    /// Returns the proof type, and checks that every byte field is strict base64 text of at
    /// least one byte.
    fn check(&self) -> Result<&'static str, ReasonCode> {
        let (proof_type, fields): (&'static str, Vec<&str>) = match self {
            Self::Software {
                signature,
                signer_pubkey,
            } => ("software", vec![signature, signer_pubkey]),
            Self::SevSnpDirect {
                report,
                vcek_cert_chain,
            } => ("sev_snp_direct", vec![report, vcek_cert_chain]),
            Self::SevSnpAzure {
                report,
                vcek_cert_chain,
                var_data,
                ak_pub_tpm2b,
                quote_msg,
                quote_sig,
            } => (
                "sev_snp_azure",
                vec![
                    report,
                    vcek_cert_chain,
                    var_data,
                    ak_pub_tpm2b,
                    quote_msg,
                    quote_sig,
                ],
            ),
        };
        for field in fields {
            let bytes = base64_decode(field).map_err(|_| ReasonCode::DependencyUnavailable)?;
            if bytes.is_empty() {
                return Err(ReasonCode::DependencyUnavailable);
            }
        }
        Ok(proof_type)
    }
}

#[derive(Deserialize)]
struct AttestationWire {
    schema_version: u32,
    provider: String,
    workspace_id: String,
    workspace_measurement: String,
    nonce: String,
    issued_at: i64,
    report_data: String,
    proof: ProofWire,
}

#[derive(Deserialize)]
struct CapabilitiesWire {
    runtime_version: String,
    execution_profile: String,
    execution_backend: String,
    attestation_backend: String,
    supported_operations: Vec<String>,
    evidence_schema_version: u32,
}

fn parse_json<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, ReasonCode> {
    serde_json::from_slice(body).map_err(|_| ReasonCode::DependencyUnavailable)
}

/// Returns whether a name is 1 to 64 bytes of `a-z`, `0-9`, `.`, `_`, and `-`.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// Parses and checks an attestation response body.
///
/// The schema version must be 1, the provider must be a known provider whose proof type matches
/// it, the proof must carry every byte field of its type with at least one byte, the measurement
/// must be 32 bytes, the nonce 16 to 64 bytes, and every byte field strict base64. Any other body
/// is refused with `DEPENDENCY_UNAVAILABLE`. The proof itself is not verified.
pub fn parse_attestation(body: &[u8]) -> Result<AttestationEnvelope, ReasonCode> {
    let wire: AttestationWire = parse_json(body)?;
    let unavailable = |_| ReasonCode::DependencyUnavailable;
    let workspace_measurement = base64_decode(&wire.workspace_measurement).map_err(unavailable)?;
    let nonce = base64_decode(&wire.nonce).map_err(unavailable)?;
    let report_data = base64_decode(&wire.report_data).map_err(unavailable)?;
    let proof_type = wire.proof.check()?;
    if wire.schema_version != EVIDENCE_SCHEMA_VERSION
        || proof_type != wire.provider
        || !valid_workspace_id(&wire.workspace_id)
        || workspace_measurement.len() != 32
        || !(16..=64).contains(&nonce.len())
        || report_data.is_empty()
    {
        return Err(ReasonCode::DependencyUnavailable);
    }
    Ok(AttestationEnvelope {
        schema_version: wire.schema_version,
        provider: wire.provider,
        proof_type: proof_type.to_owned(),
        workspace_id: wire.workspace_id,
        workspace_measurement,
        nonce,
        issued_at: wire.issued_at,
        report_data,
        response_digest: Digest::sha256(body),
    })
}

/// Parses and checks a runtime capabilities response body.
///
/// Every name must be 1 to 64 bytes of `a-z`, `0-9`, `.`, `_`, and `-`, and the list of
/// operations holds at most 64 names. Any other body is refused with `DEPENDENCY_UNAVAILABLE`.
pub fn parse_capabilities(body: &[u8]) -> Result<RuntimeCapabilities, ReasonCode> {
    let wire: CapabilitiesWire = parse_json(body)?;
    let names_valid = valid_name(&wire.runtime_version)
        && valid_name(&wire.execution_profile)
        && valid_name(&wire.execution_backend)
        && valid_name(&wire.attestation_backend)
        && wire.supported_operations.len() <= 64
        && wire
            .supported_operations
            .iter()
            .all(|operation| valid_name(operation));
    if !names_valid {
        return Err(ReasonCode::DependencyUnavailable);
    }
    Ok(RuntimeCapabilities {
        runtime_version: wire.runtime_version,
        execution_profile: wire.execution_profile,
        execution_backend: wire.execution_backend,
        attestation_backend: wire.attestation_backend,
        supported_operations: wire.supported_operations,
        evidence_schema_version: wire.evidence_schema_version,
        response_digest: Digest::sha256(body),
    })
}

/// Parses one server-sent event of a streaming exec.
fn parse_exec_event(name: &str, data: &[u8]) -> Result<ExecEvent, ReasonCode> {
    let unavailable = |_| ReasonCode::DependencyUnavailable;
    match name {
        "stdout" | "stderr" => {
            let wire: OutputWire = parse_json(data)?;
            if wire.data_b64.len() > MAX_OUTPUT_CHUNK_B64_BYTES {
                return Err(ReasonCode::DependencyUnavailable);
            }
            let bytes = base64_decode(&wire.data_b64).map_err(unavailable)?;
            if bytes.len() > MAX_OUTPUT_CHUNK_BYTES {
                return Err(ReasonCode::DependencyUnavailable);
            }
            Ok(if name == "stdout" {
                ExecEvent::Stdout {
                    seq: wire.seq,
                    data: bytes,
                }
            } else {
                ExecEvent::Stderr {
                    seq: wire.seq,
                    data: bytes,
                }
            })
        }
        "completed" => {
            let wire: CompletedWire = parse_json(data)?;
            Ok(ExecEvent::Completed {
                seq: wire.seq,
                workspace_id: wire.workspace_id,
                exit_code: wire.exit_code,
                elapsed_ms: wire.elapsed_ms,
                truncated: wire.truncated,
            })
        }
        "error" => {
            let wire: ErrorWire = parse_json(data)?;
            Ok(ExecEvent::Error {
                code: wire.code,
                message: wire.message,
            })
        }
        _ => Err(ReasonCode::DependencyUnavailable),
    }
}

// ---------------------------------------------------------------------------------------------
// The HTTP/1.1 client
// ---------------------------------------------------------------------------------------------

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// How the body of a response is framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked,
    Close,
}

/// The status and the framing of one response.
struct ResponseHead {
    status: u16,
    framing: Framing,
    event_stream: bool,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parses a response head, without its final empty line.
fn parse_head(head: &[u8]) -> Result<ResponseHead, ReasonCode> {
    let unavailable = ReasonCode::DependencyUnavailable;
    let text = std::str::from_utf8(head).map_err(|_| unavailable)?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(unavailable)?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or(unavailable)?;
    let code = rest.get(..3).ok_or(unavailable)?;
    if !code.bytes().all(|byte| byte.is_ascii_digit())
        || !(rest.len() == 3 || rest.as_bytes().get(3) == Some(&b' '))
    {
        return Err(unavailable);
    }
    let status: u16 = code.parse().map_err(|_| unavailable)?;
    if !(200..=599).contains(&status) {
        return Err(unavailable);
    }
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut event_stream = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(unavailable)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(unavailable);
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(unavailable);
            }
            let parsed: u64 = value.parse().map_err(|_| unavailable)?;
            if length.is_some_and(|known| known != parsed) {
                return Err(unavailable);
            }
            length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") || chunked {
                return Err(unavailable);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            event_stream = value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/event-stream"));
        }
    }
    let framing = match (chunked, length) {
        (true, Some(_)) => return Err(unavailable),
        (true, None) => Framing::Chunked,
        (false, Some(length)) => Framing::Length(length),
        (false, None) if status == 204 || status == 304 => Framing::Length(0),
        (false, None) => Framing::Close,
    };
    Ok(ResponseHead {
        status,
        framing,
        event_stream,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    Size,
    Data(u64),
    DataEnd,
    Trailer,
    Done,
}

/// Finds the end of one CRLF-ended line of at most `limit` bytes at the start of `raw`, and
/// scans at most `limit + 2` bytes. Returns `Ok(None)` when more bytes are needed, and refuses a
/// longer line with `DEPENDENCY_UNAVAILABLE`, also when its line break is already in `raw`.
fn bounded_crlf_line(raw: &[u8], limit: usize) -> Result<Option<usize>, ReasonCode> {
    let window = &raw[..raw.len().min(limit + 2)];
    match find(window, b"\r\n") {
        Some(end) if end <= limit => Ok(Some(end)),
        Some(_) => Err(ReasonCode::DependencyUnavailable),
        None if window.len() >= limit + 2 => Err(ReasonCode::DependencyUnavailable),
        None => Ok(None),
    }
}

/// Decodes the body framing. Every step is synchronous, so a caller that is cancelled between
/// two reads loses nothing.
struct BodyDecoder {
    framing: Framing,
    remaining: u64,
    chunk: ChunkState,
    trailer_bytes: usize,
}

impl BodyDecoder {
    fn new(framing: Framing) -> Self {
        let remaining = match framing {
            Framing::Length(length) => length,
            _ => 0,
        };
        Self {
            framing,
            remaining,
            chunk: ChunkState::Size,
            trailer_bytes: 0,
        }
    }

    fn done(&self) -> bool {
        match self.framing {
            Framing::Length(_) => self.remaining == 0,
            Framing::Chunked => self.chunk == ChunkState::Done,
            Framing::Close => false,
        }
    }

    /// Moves the decoded bytes of `raw` to `out`, as far as the bytes in `raw` allow.
    fn decode(&mut self, raw: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<(), ReasonCode> {
        let unavailable = ReasonCode::DependencyUnavailable;
        match self.framing {
            Framing::Length(_) => {
                let take = usize::try_from(self.remaining)
                    .unwrap_or(usize::MAX)
                    .min(raw.len());
                out.extend(raw.drain(..take));
                self.remaining -= take as u64;
                raw.clear();
                Ok(())
            }
            Framing::Close => {
                out.append(raw);
                Ok(())
            }
            Framing::Chunked => loop {
                match self.chunk {
                    ChunkState::Size => {
                        let Some(end) = bounded_crlf_line(raw, MAX_CHUNK_LINE_BYTES)? else {
                            return Ok(());
                        };
                        let line = std::str::from_utf8(&raw[..end]).map_err(|_| unavailable)?;
                        let size = line.split(';').next().unwrap_or("").trim();
                        if size.is_empty()
                            || size.len() > 16
                            || !size.bytes().all(|byte| byte.is_ascii_hexdigit())
                        {
                            return Err(unavailable);
                        }
                        let size = u64::from_str_radix(size, 16).map_err(|_| unavailable)?;
                        raw.drain(..end + 2);
                        self.chunk = if size == 0 {
                            ChunkState::Trailer
                        } else {
                            ChunkState::Data(size)
                        };
                    }
                    ChunkState::Data(left) => {
                        if raw.is_empty() {
                            return Ok(());
                        }
                        let take = usize::try_from(left).unwrap_or(usize::MAX).min(raw.len());
                        out.extend(raw.drain(..take));
                        let left = left - take as u64;
                        self.chunk = if left == 0 {
                            ChunkState::DataEnd
                        } else {
                            ChunkState::Data(left)
                        };
                    }
                    ChunkState::DataEnd => {
                        if raw.len() < 2 {
                            return Ok(());
                        }
                        if &raw[..2] != b"\r\n" {
                            return Err(unavailable);
                        }
                        raw.drain(..2);
                        self.chunk = ChunkState::Size;
                    }
                    ChunkState::Trailer => {
                        let Some(end) = bounded_crlf_line(raw, MAX_CHUNK_LINE_BYTES)? else {
                            return Ok(());
                        };
                        self.trailer_bytes += end + 2;
                        if self.trailer_bytes > MAX_TRAILER_BYTES {
                            return Err(unavailable);
                        }
                        raw.drain(..end + 2);
                        if end == 0 {
                            self.chunk = ChunkState::Done;
                        }
                    }
                    ChunkState::Done => {
                        raw.clear();
                        return Ok(());
                    }
                }
            },
        }
    }

    /// Checks that the body is complete at the end of the connection.
    fn finish(&self) -> Result<(), ReasonCode> {
        match self.framing {
            Framing::Close => Ok(()),
            _ if self.done() => Ok(()),
            _ => Err(ReasonCode::DependencyUnavailable),
        }
    }
}

/// Reads a response head of at most 16 KiB, with its final empty line. Returns the head and the
/// bytes that followed it.
async fn read_head(io: &mut Box<dyn Io>) -> Result<(ResponseHead, Vec<u8>), ReasonCode> {
    let mut raw = Vec::new();
    let mut chunk = vec![0_u8; READ_BYTES];
    loop {
        let window = &raw[..raw.len().min(MAX_HEADER_BYTES)];
        if let Some(end) = find(window, b"\r\n\r\n") {
            let head = parse_head(&raw[..end])?;
            raw.drain(..end + 4);
            return Ok((head, raw));
        }
        if window.len() >= MAX_HEADER_BYTES {
            return Err(ReasonCode::DependencyUnavailable);
        }
        let read = io
            .read(&mut chunk)
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        if read == 0 {
            return Err(ReasonCode::DependencyUnavailable);
        }
        raw.extend_from_slice(&chunk[..read]);
    }
}

/// Reads a whole body of at most `limit` decoded bytes.
async fn read_body(
    io: &mut Box<dyn Io>,
    framing: Framing,
    mut raw: Vec<u8>,
    limit: usize,
) -> Result<Vec<u8>, ReasonCode> {
    if let Framing::Length(length) = framing {
        if length > limit as u64 {
            return Err(ReasonCode::DependencyUnavailable);
        }
    }
    let mut decoder = BodyDecoder::new(framing);
    let mut body = Vec::new();
    let mut chunk = vec![0_u8; READ_BYTES];
    loop {
        decoder.decode(&mut raw, &mut body)?;
        if body.len() > limit {
            return Err(ReasonCode::DependencyUnavailable);
        }
        if decoder.done() {
            return Ok(body);
        }
        let read = io
            .read(&mut chunk)
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        if read == 0 {
            decoder.finish()?;
            return Ok(body);
        }
        raw.extend_from_slice(&chunk[..read]);
    }
}

/// A client of the enclave runtime API over HTTP/1.1, on a Unix socket or a loopback TCP port.
///
/// Each request uses a new connection with `Connection: close`. The response head may hold at
/// most 16 KiB, and a JSON body at most 1 MiB. Each unary request, and the head of a streaming
/// request, must complete within the request deadline. The bearer credential, when one is set,
/// is sent only in the `Authorization` header, and the `Debug` form never shows it.
pub struct HttpEnclaveClient {
    endpoint: EnclaveEndpoint,
    credential: Option<Secret>,
    request_timeout: Duration,
}

impl fmt::Debug for HttpEnclaveClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpEnclaveClient")
            .field("endpoint", &self.endpoint)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "<redacted>"),
            )
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl HttpEnclaveClient {
    /// Builds the client.
    ///
    /// The endpoint must be valid, the deadline from 1 to 120 000 milliseconds, and a credential,
    /// when one is given, 1 to 4096 bytes of visible ASCII. Any other value is refused with
    /// `INPUT_AMBIGUOUS`.
    pub fn new(
        endpoint: EnclaveEndpoint,
        credential: Option<Secret>,
        request_timeout_ms: u64,
    ) -> Result<Self, ReasonCode> {
        endpoint.validate()?;
        if !(1..=120_000).contains(&request_timeout_ms) {
            return Err(ReasonCode::InputAmbiguous);
        }
        if let Some(secret) = &credential {
            let bytes = secret.expose();
            if bytes.is_empty()
                || bytes.len() > 4096
                || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
            {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
        Ok(Self {
            endpoint,
            credential,
            request_timeout: Duration::from_millis(request_timeout_ms),
        })
    }

    /// Builds the client from the workspace settings. The credential reference, when one is set,
    /// is resolved through `secrets`. A reference without a secret source is refused with
    /// `DEPENDENCY_UNAVAILABLE`.
    pub async fn from_config(
        config: &EnclaveWorkspaceConfig,
        secrets: Option<&dyn SecretSource>,
    ) -> Result<Self, ReasonCode> {
        config.validate()?;
        let credential = match (&config.api_key_ref, secrets) {
            (None, _) => None,
            (Some(reference), Some(secrets)) => Some(secrets.resolve(reference).await?),
            (Some(_), None) => return Err(ReasonCode::DependencyUnavailable),
        };
        Self::new(
            config.endpoint.clone(),
            credential,
            config.request_timeout_ms,
        )
    }

    async fn connect(&self) -> Result<Box<dyn Io>, ReasonCode> {
        match &self.endpoint {
            #[cfg(unix)]
            EnclaveEndpoint::UnixSocket(path) => tokio::net::UnixStream::connect(path)
                .await
                .map(|stream| Box::new(stream) as Box<dyn Io>)
                .map_err(|_| ReasonCode::DependencyUnavailable),
            #[cfg(not(unix))]
            EnclaveEndpoint::UnixSocket(_) => Err(ReasonCode::DependencyUnavailable),
            EnclaveEndpoint::LoopbackHttp { port } => {
                let address = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
                tokio::net::TcpStream::connect(address)
                    .await
                    .map(|stream| Box::new(stream) as Box<dyn Io>)
                    .map_err(|_| ReasonCode::DependencyUnavailable)
            }
        }
    }

    /// Builds the request bytes. The buffer holds the credential, so it is zeroed on drop.
    ///
    /// The exact length is computed first, with checked arithmetic, and the buffer is allocated
    /// once with that capacity before the credential is copied in. The buffer therefore never
    /// grows, and no copy of the credential stays behind in freed memory. A length that does not
    /// fit is refused with `INPUT_AMBIGUOUS`.
    fn request_bytes(
        &self,
        method: &str,
        path: &str,
        accept: &str,
        body: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, ReasonCode> {
        const AUTHORIZATION: &[u8] = b"Authorization: Bearer ";
        const LINE_END: &[u8] = b"\r\n";
        let start = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: {accept}\r\nUser-Agent: task-runtime\r\n",
            self.endpoint.host_header()
        );
        let content = body.map(|body| {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
        });
        let credential = self.credential.as_ref().map(Secret::expose);
        let parts = [
            start.len(),
            credential.map_or(0, |secret| {
                AUTHORIZATION.len() + secret.len() + LINE_END.len()
            }),
            content.as_ref().map_or(0, String::len),
            LINE_END.len(),
            body.map_or(0, <[u8]>::len),
        ];
        let exact = parts
            .iter()
            .try_fold(0_usize, |total, part| total.checked_add(*part))
            .ok_or(ReasonCode::InputAmbiguous)?;
        let mut request = Zeroizing::new(Vec::with_capacity(exact));
        request.extend_from_slice(start.as_bytes());
        if let Some(secret) = credential {
            request.extend_from_slice(AUTHORIZATION);
            request.extend_from_slice(secret);
            request.extend_from_slice(LINE_END);
        }
        if let Some(content) = &content {
            request.extend_from_slice(content.as_bytes());
        }
        request.extend_from_slice(LINE_END);
        if let Some(body) = body {
            request.extend_from_slice(body);
        }
        debug_assert_eq!(request.len(), exact);
        Ok(request)
    }

    /// Opens a connection, sends one request, and reads the response head.
    async fn send(
        &self,
        method: &str,
        path: &str,
        accept: &str,
        body: Option<&[u8]>,
    ) -> Result<(Box<dyn Io>, ResponseHead, Vec<u8>), ReasonCode> {
        let request = self.request_bytes(method, path, accept, body)?;
        let mut io = self.connect().await?;
        let written = io.write_all(&request).await;
        drop(request);
        written.map_err(|_| ReasonCode::DependencyUnavailable)?;
        io.flush()
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let (head, rest) = read_head(&mut io).await?;
        Ok((io, head, rest))
    }

    /// Sends one unary request within the deadline, and returns the body of a 2xx response.
    /// Every other status is refused with `DEPENDENCY_UNAVAILABLE`.
    async fn unary(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ReasonCode> {
        let exchange = async {
            let (mut io, head, rest) = self
                .send(method, path, "application/json", body.as_deref())
                .await?;
            let body = read_body(&mut io, head.framing, rest, MAX_JSON_BODY_BYTES).await?;
            if (200..300).contains(&head.status) || (method == "DELETE" && head.status == 404) {
                Ok(body)
            } else {
                Err(ReasonCode::DependencyUnavailable)
            }
        };
        tokio::time::timeout(self.request_timeout, exchange)
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?
    }
}

#[async_trait]
impl EnclaveClient for HttpEnclaveClient {
    async fn create_workspace(
        &self,
        request: &CreateWorkspaceRequest,
    ) -> Result<CreatedWorkspace, CreateError> {
        if !valid_workspace_id(&request.workspace_id) {
            return Err(CreateError::Refused(ReasonCode::InputAmbiguous));
        }
        let wire = CreateWire {
            data_drive: request
                .data_drive
                .as_ref()
                .map(|d| json!({"image_digest":&d.to_string()[8..]})),
            workspace_id: &request.workspace_id,
            kernel_sha256: &request.kernel_sha256,
            rootfs_sha256: &request.rootfs_sha256,
            rootfs_read_only: request.rootfs_read_only,
            vcpu_count: request.vcpu_count,
            mem_size_mib: request.mem_size_mib,
            guest_vsock_cid: request.guest_vsock_cid,
            network: NetworkWire {
                enable_egress: false,
                allow_cidrs: [],
                allow_hostnames: [],
            },
        };
        let body = serde_json::to_vec(&wire)
            .map_err(|_| CreateError::Refused(ReasonCode::InputAmbiguous))?;
        let ambiguous = CreateError::Ambiguous;
        let exchange = async {
            let (mut io, head, rest) = self
                .send("POST", "/v1/workspaces", "application/json", Some(&body))
                .await
                .map_err(ambiguous)?;
            if is_definite_create_refusal(head.status) {
                return Err(CreateError::Refused(ReasonCode::DependencyUnavailable));
            }
            if !(200..300).contains(&head.status) {
                return Err(ambiguous(ReasonCode::DependencyUnavailable));
            }
            let response = read_body(&mut io, head.framing, rest, MAX_JSON_BODY_BYTES)
                .await
                .map_err(ambiguous)?;
            let created: CreatedWire = parse_json(&response).map_err(ambiguous)?;
            if created.vsock_host_socket.is_empty() || created.workspace_id != request.workspace_id
            {
                return Err(ambiguous(ReasonCode::DependencyUnavailable));
            }
            Ok(CreatedWorkspace {
                workspace_id: created.workspace_id,
                vsock_host_socket: created.vsock_host_socket,
            })
        };
        tokio::time::timeout(self.request_timeout, exchange)
            .await
            .map_err(|_| ambiguous(ReasonCode::DependencyUnavailable))?
    }

    async fn destroy_workspace(
        &self,
        workspace_id: &str,
        grace_period_ms: u32,
    ) -> Result<(), ReasonCode> {
        if !valid_workspace_id(workspace_id) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let path = format!("/v1/workspaces/{workspace_id}?grace_period_ms={grace_period_ms}");
        self.unary("DELETE", &path, None).await.map(|_| ())
    }

    async fn exec_stream(
        &self,
        workspace_id: &str,
        request: &ExecRequest,
    ) -> Result<Box<dyn ExecEventStream>, ReasonCode> {
        if !valid_workspace_id(workspace_id) || request.command.is_empty() {
            return Err(ReasonCode::InputAmbiguous);
        }
        let wire = ExecWire {
            command: &request.command,
            args: &request.args,
            timeout_ms: request.timeout_ms,
        };
        let body = serde_json::to_vec(&wire).map_err(|_| ReasonCode::InputAmbiguous)?;
        let path = format!("/v1/workspaces/{workspace_id}/exec/stream");
        let opened = async {
            let (io, head, rest) = self
                .send("POST", &path, "text/event-stream", Some(&body))
                .await?;
            if !(200..300).contains(&head.status) || !head.event_stream {
                return Err(ReasonCode::DependencyUnavailable);
            }
            Ok((io, head, rest))
        };
        let (io, head, rest) = tokio::time::timeout(self.request_timeout, opened)
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)??;
        Ok(Box::new(HttpExecStream::new(
            io,
            head.framing,
            rest,
            workspace_id,
        )))
    }

    async fn attestation(
        &self,
        workspace_id: &str,
        nonce: &[u8],
    ) -> Result<AttestationEnvelope, ReasonCode> {
        if !valid_workspace_id(workspace_id) || !(16..=64).contains(&nonce.len()) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let body = serde_json::to_vec(&json!({ "nonce": base64_encode(nonce) }))
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        let path = format!("/v1/workspaces/{workspace_id}/attestation");
        let response = self.unary("POST", &path, Some(body)).await?;
        parse_attestation(&response)
    }

    async fn runtime_capabilities(&self) -> Result<RuntimeCapabilities, ReasonCode> {
        let response = self.unary("GET", "/v1/runtime/capabilities", None).await?;
        parse_capabilities(&response)
    }
}

/// Parses server-sent events from decoded body bytes. Every step is synchronous.
///
/// One event, with every line and line break on the wire, may hold at most 256 KiB. A longer
/// line or event is refused with `DEPENDENCY_UNAVAILABLE`, also when its line break is already
/// in the buffer.
#[derive(Default)]
struct SseParser {
    event: Option<String>,
    data: Vec<u8>,
    has_data: bool,
    wire_bytes: usize,
}

impl SseParser {
    /// Returns the next complete event in `buffer`, and removes its lines from the buffer.
    fn next(&mut self, buffer: &mut Vec<u8>) -> Result<Option<ExecEvent>, ReasonCode> {
        loop {
            let budget = MAX_EVENT_BYTES - self.wire_bytes;
            let window = &buffer[..buffer.len().min(budget)];
            let Some(end) = window.iter().position(|byte| *byte == b'\n') else {
                return if window.len() >= budget {
                    Err(ReasonCode::DependencyUnavailable)
                } else {
                    Ok(None)
                };
            };
            self.wire_bytes += end + 1;
            let mut line: Vec<u8> = buffer.drain(..=end).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                self.wire_bytes = 0;
                if let Some(event) = self.dispatch()? {
                    return Ok(Some(event));
                }
                continue;
            }
            if line[0] == b':' {
                continue;
            }
            let (field, value) = match line.iter().position(|byte| *byte == b':') {
                Some(colon) => {
                    let value = &line[colon + 1..];
                    (&line[..colon], value.strip_prefix(b" ").unwrap_or(value))
                }
                None => (&line[..], &[][..]),
            };
            match field {
                b"event" => {
                    let name = std::str::from_utf8(value)
                        .map_err(|_| ReasonCode::DependencyUnavailable)?;
                    self.event = Some(name.to_owned());
                }
                b"data" => {
                    if self.has_data {
                        self.data.push(b'\n');
                    }
                    self.data.extend_from_slice(value);
                    self.has_data = true;
                    if self.data.len() > MAX_EVENT_BYTES {
                        return Err(ReasonCode::DependencyUnavailable);
                    }
                }
                _ => {}
            }
        }
    }

    fn dispatch(&mut self) -> Result<Option<ExecEvent>, ReasonCode> {
        let name = self.event.take();
        let data = std::mem::take(&mut self.data);
        if !std::mem::replace(&mut self.has_data, false) {
            return Ok(None);
        }
        parse_exec_event(name.as_deref().unwrap_or("message"), &data).map(Some)
    }
}

/// The event stream of one streaming exec over HTTP. The stream is bound to the workspace of
/// the exec, and a `completed` event that names another workspace fails it.
struct HttpExecStream {
    io: Box<dyn Io>,
    decoder: BodyDecoder,
    raw: Vec<u8>,
    decoded: Vec<u8>,
    parser: SseParser,
    workspace_id: String,
    last_seq: Option<u64>,
    ended: bool,
    failed: bool,
}

impl HttpExecStream {
    /// Builds the stream. `raw` holds the body bytes that arrived with the response head.
    fn new(io: Box<dyn Io>, framing: Framing, raw: Vec<u8>, workspace_id: &str) -> Self {
        Self {
            io,
            decoder: BodyDecoder::new(framing),
            raw,
            decoded: Vec::new(),
            parser: SseParser::default(),
            workspace_id: workspace_id.to_owned(),
            last_seq: None,
            ended: false,
            failed: false,
        }
    }

    /// Checks that sequence numbers increase strictly and that a `completed` event names the
    /// bound workspace, and marks the end after a last event.
    fn accept(&mut self, event: ExecEvent) -> Result<ExecEvent, ReasonCode> {
        if let ExecEvent::Completed { workspace_id, .. } = &event {
            if *workspace_id != self.workspace_id {
                return Err(ReasonCode::DependencyUnavailable);
            }
        }
        let seq = match &event {
            ExecEvent::Stdout { seq, .. }
            | ExecEvent::Stderr { seq, .. }
            | ExecEvent::Completed { seq, .. } => Some(*seq),
            ExecEvent::Error { .. } => None,
        };
        if let Some(seq) = seq {
            if self.last_seq.is_some_and(|last| seq <= last) {
                return Err(ReasonCode::DependencyUnavailable);
            }
            self.last_seq = Some(seq);
        }
        if matches!(event, ExecEvent::Completed { .. } | ExecEvent::Error { .. }) {
            self.ended = true;
        }
        Ok(event)
    }

    async fn next_inner(&mut self) -> Result<Option<ExecEvent>, ReasonCode> {
        let mut chunk = [0_u8; READ_BYTES];
        loop {
            if self.ended {
                return Ok(None);
            }
            // The bytes that arrived with the response head, or with an earlier read, are decoded
            // before the next read, so a complete event never waits for more bytes.
            self.decoder.decode(&mut self.raw, &mut self.decoded)?;
            if let Some(event) = self.parser.next(&mut self.decoded)? {
                return self.accept(event).map(Some);
            }
            if self.decoder.done() {
                self.ended = true;
                return Ok(None);
            }
            // The read is cancel-safe, and the bytes join the buffer only after it returns.
            let read = self
                .io
                .read(&mut chunk)
                .await
                .map_err(|_| ReasonCode::DependencyUnavailable)?;
            if read == 0 {
                self.decoder.finish()?;
                self.ended = true;
                return Ok(None);
            }
            self.raw.extend_from_slice(&chunk[..read]);
        }
    }
}

#[async_trait]
impl ExecEventStream for HttpExecStream {
    async fn next_event(&mut self) -> Result<Option<ExecEvent>, ReasonCode> {
        if self.failed {
            return Err(ReasonCode::DependencyUnavailable);
        }
        let result = self.next_inner().await;
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

// ---------------------------------------------------------------------------------------------
// The line channel
// ---------------------------------------------------------------------------------------------

/// The outbound half of an interactive bridge into a workspace.
#[async_trait]
pub trait EnclaveSendChannel: Send {
    /// Writes all the bytes. This method need not be cancel-safe: the channel poisons itself
    /// when a write is dropped before it completes.
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ReasonCode>;
}

/// Opens the outbound half of an interactive bridge for a created workspace.
#[async_trait]
pub trait EnclaveSendBridge: Send + Sync {
    /// Opens the bridge into the workspace.
    async fn open(
        &self,
        workspace: &CreatedWorkspace,
    ) -> Result<Box<dyn EnclaveSendChannel>, ReasonCode>;
}

/// How the exec of a workspace ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminal {
    Completed(i32),
    Failed,
}

/// The line channel of an enclave workspace.
///
/// Reads come from the standard output of the exec stream, split at each `\n`; the line break is
/// not returned, and a line may hold at most 1 MiB. Standard error is discarded. Sends go to the
/// outbound bridge, when one is open; without one, every send is refused with
/// `DEPENDENCY_UNAVAILABLE`.
///
/// `recv` is cancel-safe. `send` is not: a send that is dropped during its write poisons the
/// channel, and every later send and read then fails with `DEPENDENCY_UNAVAILABLE`.
///
/// A `completed` event that reports dropped output fails the next read with
/// `DEPENDENCY_UNAVAILABLE`, so a lost transcript never reads as a clean end; the exit code is
/// still kept for the outcome. When the channel is bound to a workspace, a `completed` event
/// that names another workspace fails the channel. When the channel has a lease deadline, a read
/// or a write that passes it fails with `EXECUTION_LEASE_EXPIRED` and poisons the channel.
pub struct EnclaveLineChannel {
    events: Option<Box<dyn ExecEventStream>>,
    sink: Option<Box<dyn EnclaveSendChannel>>,
    /// The output bytes that no read has returned yet. A read that is dropped keeps them here.
    pending: Vec<u8>,
    /// The length of the start of `pending` that holds no line break.
    scan_offset: usize,
    terminal: Option<Terminal>,
    truncated: bool,
    workspace_id: Option<String>,
    deadline: Option<tokio::time::Instant>,
    poisoned: bool,
    writing: bool,
}

impl EnclaveLineChannel {
    /// Builds the channel over an exec stream and an optional outbound bridge.
    pub fn new(
        events: Box<dyn ExecEventStream>,
        sink: Option<Box<dyn EnclaveSendChannel>>,
    ) -> Self {
        Self {
            events: Some(events),
            sink,
            pending: Vec::new(),
            scan_offset: 0,
            terminal: None,
            truncated: false,
            workspace_id: None,
            deadline: None,
            poisoned: false,
            writing: false,
        }
    }

    /// Binds the channel to a workspace: a `completed` event that names another workspace fails
    /// the channel with `DEPENDENCY_UNAVAILABLE`.
    pub fn with_workspace(mut self, workspace_id: &str) -> Self {
        self.workspace_id = Some(workspace_id.to_owned());
        self
    }

    /// Sets the lease deadline of every read and write.
    pub fn with_lease_deadline(mut self, deadline: tokio::time::Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Returns how the exec ended, when the channel has seen its last event: `Exited` with the
    /// exit code after a `completed` event, and `Killed` after an `error` event or an end of the
    /// stream without a last event.
    pub fn outcome(&self) -> Option<StopOutcome> {
        self.terminal.map(|terminal| match terminal {
            Terminal::Completed(code) => StopOutcome::Exited(Some(code)),
            Terminal::Failed => StopOutcome::Killed,
        })
    }

    /// Takes one event from the stream and records its effect. Output joins `pending` with no
    /// await point after the event arrives.
    async fn pull(&mut self, keep_output: bool) -> Result<(), ReasonCode> {
        let events = self
            .events
            .as_mut()
            .ok_or(ReasonCode::DependencyUnavailable)?;
        match events.next_event().await {
            Ok(Some(ExecEvent::Stdout { data, .. })) => {
                if keep_output {
                    self.pending.extend_from_slice(&data);
                }
            }
            Ok(Some(ExecEvent::Stderr { .. })) => {}
            Ok(Some(ExecEvent::Completed {
                workspace_id,
                exit_code,
                truncated,
                ..
            })) => {
                if self
                    .workspace_id
                    .as_ref()
                    .is_some_and(|bound| *bound != workspace_id)
                {
                    self.terminal = Some(Terminal::Failed);
                    return Err(ReasonCode::DependencyUnavailable);
                }
                self.terminal = Some(Terminal::Completed(exit_code));
                self.truncated = truncated;
            }
            Ok(Some(ExecEvent::Error { .. })) | Ok(None) => {
                self.terminal = Some(Terminal::Failed);
            }
            Err(reason) => {
                self.terminal = Some(Terminal::Failed);
                return Err(reason);
            }
        }
        Ok(())
    }

    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        loop {
            if self.truncated {
                return Err(ReasonCode::DependencyUnavailable);
            }
            // Only the bytes after `scan_offset` are new, so a line that arrives in many small
            // pieces is scanned once.
            let unscanned = &self.pending[self.scan_offset..];
            if let Some(offset) = unscanned.iter().position(|byte| *byte == b'\n') {
                let index = self.scan_offset + offset;
                self.scan_offset = 0;
                if index > MAX_LINE_BYTES {
                    return Err(ReasonCode::InputAmbiguous);
                }
                let mut line: Vec<u8> = self.pending.drain(..=index).collect();
                line.pop();
                return Ok(Some(line));
            }
            self.scan_offset = self.pending.len();
            if self.pending.len() > MAX_LINE_BYTES {
                return Err(ReasonCode::InputAmbiguous);
            }
            match self.terminal {
                Some(Terminal::Completed(_)) => {
                    return if self.pending.is_empty() {
                        Ok(None)
                    } else {
                        Err(ReasonCode::InputAmbiguous)
                    };
                }
                Some(Terminal::Failed) => return Err(ReasonCode::DependencyUnavailable),
                None => self.pull(true).await?,
            }
        }
    }

    /// Reads and discards events until the last one, or until the limit passes.
    async fn drain(&mut self, limit: Duration) {
        let drain = async {
            while self.terminal.is_none() {
                if self.pull(false).await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(limit, drain).await;
    }
}

#[async_trait]
impl Channel for EnclaveLineChannel {
    /// Reads one line. This method is cancel-safe: a read that is dropped keeps the bytes it took.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        if self.poisoned || self.writing {
            self.poisoned = true;
            return Err(ReasonCode::DependencyUnavailable);
        }
        let result = match self.deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, self.read_line())
                .await
                .unwrap_or(Err(ReasonCode::ExecutionLeaseExpired)),
            None => self.read_line().await,
        };
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Writes one line and its line break. This method is not cancel-safe: a send that is dropped
    /// during its write poisons the channel, so no later send joins its partial line.
    ///
    /// A poisoned channel is refused first, with `DEPENDENCY_UNAVAILABLE`. A line longer than
    /// 1 MiB, or one that holds `\r` or `\n`, is then refused with `INPUT_AMBIGUOUS`.
    async fn send(&mut self, line: &[u8]) -> Result<(), ReasonCode> {
        if self.poisoned || self.writing {
            self.poisoned = true;
            return Err(ReasonCode::DependencyUnavailable);
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(ReasonCode::InputAmbiguous);
        }
        if line.iter().any(|byte| *byte == b'\n' || *byte == b'\r') {
            return Err(ReasonCode::InputAmbiguous);
        }
        let deadline = self.deadline;
        let sink = self
            .sink
            .as_mut()
            .ok_or(ReasonCode::DependencyUnavailable)?;
        let mut buffer = Vec::with_capacity(line.len() + 1);
        buffer.extend_from_slice(line);
        buffer.push(b'\n');
        self.writing = true;
        let written = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, sink.write_all(&buffer))
                .await
                .map_err(|_| ReasonCode::ExecutionLeaseExpired)
                .and_then(|result| result.map_err(|_| ReasonCode::DependencyUnavailable)),
            None => sink
                .write_all(&buffer)
                .await
                .map_err(|_| ReasonCode::DependencyUnavailable),
        };
        match written {
            Ok(()) => {
                self.writing = false;
                Ok(())
            }
            Err(reason) => {
                // A write that failed or passed the deadline may have sent part of the line.
                self.poisoned = true;
                Err(reason)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The workspace adapter
// ---------------------------------------------------------------------------------------------

/// Owns the teardown of one created workspace. Dropping an armed guard schedules the destroy on
/// the current Tokio runtime and does not wait for it.
struct Teardown {
    client: Arc<dyn EnclaveClient>,
    workspace_id: String,
    grace_period_ms: u32,
    deadline: Duration,
    armed: bool,
}

impl Teardown {
    /// Destroys the workspace within the deadline, and disarms the guard when the destroy
    /// succeeded.
    async fn destroy_now(&mut self) -> Result<(), ReasonCode> {
        let result = tokio::time::timeout(
            self.deadline,
            self.client
                .destroy_workspace(&self.workspace_id, self.grace_period_ms),
        )
        .await
        .map_err(|_| ReasonCode::DependencyUnavailable)
        .and_then(|result| result);
        if result.is_ok() {
            self.armed = false;
        }
        result
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let client = Arc::clone(&self.client);
            let workspace_id = std::mem::take(&mut self.workspace_id);
            let deadline = self.deadline;
            runtime.spawn(async move {
                let _ = tokio::time::timeout(deadline, client.destroy_workspace(&workspace_id, 0))
                    .await;
            });
        }
    }
}

/// A workspace adapter that runs each harness in a workspace of a local enclave runtime.
///
/// The workspace directory of the spec names a host path, and the guest has no access to it, so
/// the adapter does not use it.
pub struct EnclaveWorkspace {
    data_root: Option<PathBuf>,
    config: EnclaveWorkspaceConfig,
    client: Arc<dyn EnclaveClient>,
    clock: Arc<dyn TrustedTime>,
    bridge: Option<Arc<dyn EnclaveSendBridge>>,
}

impl EnclaveWorkspace {
    /// Builds the adapter. Every setting is checked, and a value outside its range is refused
    /// with `INPUT_AMBIGUOUS`.
    pub fn new(
        config: EnclaveWorkspaceConfig,
        client: Arc<dyn EnclaveClient>,
        clock: Arc<dyn TrustedTime>,
    ) -> Result<Self, ReasonCode> {
        config.validate()?;
        Ok(Self {
            config,
            client,
            clock,
            data_root: None,
            bridge: None,
        })
    }

    /// Selects the host-owned enclave image store for read-only review drives.
    pub fn with_data_root(mut self, root: PathBuf) -> Result<Self, ReasonCode> {
        if !root.is_absolute() || !root.is_dir() || root.canonicalize().ok().as_ref() != Some(&root)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.data_root = Some(root);
        Ok(self)
    }

    /// Sets the bridge that each started workspace opens for its outbound lines.
    pub fn with_send_bridge(mut self, bridge: Arc<dyn EnclaveSendBridge>) -> Self {
        self.bridge = Some(bridge);
        self
    }

    fn teardown(&self, workspace_id: String) -> Teardown {
        Teardown {
            client: Arc::clone(&self.client),
            workspace_id,
            grace_period_ms: u32::try_from(self.config.stop_grace_ms).unwrap_or(u32::MAX),
            deadline: Duration::from_millis(self.config.request_timeout_ms),
            armed: true,
        }
    }
}

#[async_trait]
impl WorkspaceAdapter for EnclaveWorkspace {
    async fn launch_critic(&self, drive: crate::traits::ReadOnlyDrive) -> Result<(), ReasonCode> {
        self.stage_critic(&drive).await?;
        self.launch_staged_critic(drive).await
    }
    async fn stage_critic(&self, drive: &crate::traits::ReadOnlyDrive) -> Result<(), ReasonCode> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let root = self
            .data_root
            .as_ref()
            .ok_or(ReasonCode::DependencyUnavailable)?;
        if Digest::sha256(&drive.bytes) != drive.snapshot_sha256 {
            return Err(ReasonCode::InputAmbiguous);
        }
        let hex = hex::encode(Sha256::digest(&drive.bytes));
        let path = root.join(format!("data-{hex}.img"));
        let staging = root.join(format!(".{}.tmp", drive.child_id));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&staging)
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let publish = (|| -> std::io::Result<()> {
            file.write_all(&drive.bytes)?;
            file.sync_all()?;
            drop(file);
            match std::fs::hard_link(&staging, &path) {
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !path.symlink_metadata()?.is_file() || std::fs::read(&path)? != drive.bytes {
                        return Err(err);
                    }
                }
                other => other?,
            }
            Ok(())
        })();
        std::fs::remove_file(staging).map_err(|_| ReasonCode::DependencyUnavailable)?;
        publish.map_err(|_| ReasonCode::DependencyUnavailable)
    }
    async fn launch_staged_critic(
        &self,
        drive: crate::traits::ReadOnlyDrive,
    ) -> Result<(), ReasonCode> {
        let request = CreateWorkspaceRequest {
            data_drive: Some(drive.snapshot_sha256),
            workspace_id: drive.child_id.to_string(),
            kernel_sha256: self.config.kernel_sha256.clone(),
            rootfs_sha256: self.config.rootfs_sha256.clone(),
            rootfs_read_only: true,
            vcpu_count: self.config.vcpu_count,
            mem_size_mib: self.config.mem_size_mib,
            guest_vsock_cid: self.config.guest_vsock_cid,
        };
        let created = self
            .client
            .create_workspace(&request)
            .await
            .map_err(CreateError::reason)?;
        if created.workspace_id != request.workspace_id {
            return Err(ReasonCode::DependencyUnavailable);
        }
        Ok(())
    }
    async fn stop_critic(&self, child: &Id) -> Result<(), ReasonCode> {
        self.client.destroy_workspace(child.as_str(), 0).await
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        let reading = self.clock.now()?;
        let mut identity = self.config.instance.clone();
        identity.boot_generation = reading.boot_generation;
        Ok(identity)
    }

    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        let Some((command, args)) = spec.harness_command.split_first() else {
            return Err(ReasonCode::InputAmbiguous);
        };
        if command.is_empty() {
            return Err(ReasonCode::InputAmbiguous);
        }
        let reading = self.clock.now()?;
        let mut instance = self.config.instance.clone();
        instance.boot_generation = reading.boot_generation;
        let create_deadline = deadline_after(lease_timeout_ms(&spec.lease, reading.instant)?);

        let workspace_id = fresh_workspace_id(&spec.task_id, spec.run_epoch);
        let request = CreateWorkspaceRequest {
            data_drive: None,
            workspace_id: workspace_id.clone(),
            kernel_sha256: self.config.kernel_sha256.clone(),
            rootfs_sha256: self.config.rootfs_sha256.clone(),
            rootfs_read_only: self.config.rootfs_read_only,
            vcpu_count: self.config.vcpu_count,
            mem_size_mib: self.config.mem_size_mib,
            guest_vsock_cid: self.config.guest_vsock_cid,
        };
        // The identifier is new for this start, so the guard owns it before the call. A start
        // that is dropped while the create is in flight cannot know whether the workspace exists,
        // and the armed guard then schedules its destroy; no other start uses the name.
        let mut teardown = self.teardown(workspace_id.clone());
        let created =
            match tokio::time::timeout_at(create_deadline, self.client.create_workspace(&request))
                .await
            {
                Ok(Ok(created)) if created.workspace_id == workspace_id => created,
                Ok(Ok(_)) => {
                    // The response names another workspace. Only the requested name belongs to
                    // this start, so only the requested name is destroyed.
                    let _ = teardown.destroy_now().await;
                    return Err(ReasonCode::DependencyUnavailable);
                }
                Ok(Err(CreateError::Refused(reason))) => {
                    teardown.armed = false;
                    return Err(reason);
                }
                Ok(Err(CreateError::Ambiguous(reason))) => {
                    let _ = teardown.destroy_now().await;
                    return Err(reason);
                }
                Err(_) => {
                    let _ = teardown.destroy_now().await;
                    return Err(ReasonCode::ExecutionLeaseExpired);
                }
            };

        // The create can take a large part of the lease, so the remaining time is read again
        // before the exec starts.
        let timeout_ms = match self
            .clock
            .now()
            .and_then(|reading| lease_timeout_ms(&spec.lease, reading.instant))
        {
            Ok(timeout_ms) => timeout_ms,
            Err(reason) => {
                let _ = teardown.destroy_now().await;
                return Err(reason);
            }
        };
        let deadline = deadline_after(timeout_ms);
        let exec = ExecRequest {
            command: command.clone(),
            args: args.to_vec(),
            timeout_ms,
        };
        let events =
            match tokio::time::timeout_at(deadline, self.client.exec_stream(&workspace_id, &exec))
                .await
            {
                Ok(Ok(events)) => events,
                Ok(Err(reason)) => {
                    let _ = teardown.destroy_now().await;
                    return Err(reason);
                }
                Err(_) => {
                    let _ = teardown.destroy_now().await;
                    return Err(ReasonCode::ExecutionLeaseExpired);
                }
            };
        let sink = match &self.bridge {
            None => None,
            Some(bridge) => match tokio::time::timeout_at(deadline, bridge.open(&created)).await {
                Ok(Ok(sink)) => Some(sink),
                Ok(Err(reason)) => {
                    drop(events);
                    let _ = teardown.destroy_now().await;
                    return Err(reason);
                }
                Err(_) => {
                    drop(events);
                    let _ = teardown.destroy_now().await;
                    return Err(ReasonCode::ExecutionLeaseExpired);
                }
            },
        };
        let channel = EnclaveLineChannel::new(events, sink)
            .with_workspace(&workspace_id)
            .with_lease_deadline(deadline);
        Ok(Box::new(EnclaveWorkspaceHandle {
            instance,
            channel,
            stop_grace: Duration::from_millis(self.config.stop_grace_ms),
            teardown,
        }))
    }
}

/// A running enclave workspace.
///
/// A stop closes the outbound bridge, waits up to the stop grace for the exec to end, closes the
/// stream, and destroys the workspace. It reports `Exited` with the exit code when the exec
/// completed, and `Killed` when the exec failed, the stream ended without a last event, or the
/// grace passed. A failed destroy is an error, and the handle then schedules another destroy as
/// it is dropped. A handle that is dropped without a stop schedules the destroy.
pub struct EnclaveWorkspaceHandle {
    instance: InstanceIdentity,
    channel: EnclaveLineChannel,
    stop_grace: Duration,
    teardown: Teardown,
}

impl EnclaveWorkspaceHandle {
    /// Returns the identifier of the enclave workspace.
    pub fn workspace_id(&self) -> &str {
        &self.teardown.workspace_id
    }
}

#[async_trait]
impl WorkspaceHandle for EnclaveWorkspaceHandle {
    fn instance(&self) -> &InstanceIdentity {
        &self.instance
    }

    fn channel(&mut self) -> &mut dyn Channel {
        &mut self.channel
    }

    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        let mut this = self;
        drop(this.channel.sink.take());
        this.channel.drain(this.stop_grace).await;
        let outcome = this.channel.outcome().unwrap_or(StopOutcome::Killed);
        // Closing the connection stops a command that is still running.
        drop(this.channel.events.take());
        this.teardown.destroy_now().await?;
        Ok(outcome)
    }
}

// ---------------------------------------------------------------------------------------------
// Admission evidence
// ---------------------------------------------------------------------------------------------

/// Returns a fresh 32-byte nonce for an attestation of the workspace. No two calls return the
/// same nonce.
fn fresh_nonce(workspace_id: &str) -> [u8; NONCE_BYTES] {
    fresh_digest(
        b"task-runtime.enclave-attestation-nonce\0",
        &[workspace_id.as_bytes()],
    )
}

/// Returns the Unix time in seconds of an instant.
fn unix_seconds(instant: Instant) -> Result<i64, ReasonCode> {
    time::OffsetDateTime::parse(
        &instant.to_string(),
        &time::format_description::well_known::Rfc3339,
    )
    .map(|parsed| parsed.unix_timestamp())
    .map_err(|_| ReasonCode::DependencyUnavailable)
}

/// The admission observations of a local enclave runtime.
///
/// Each call reads `GET /v1/runtime/capabilities`. When a workspace is named, the call also sends
/// a fresh nonce to `POST /v1/workspaces/{id}/attestation` and checks that the envelope carries
/// the same nonce and workspace, and that it was issued within five minutes of trusted time.
///
/// Every observation has the source `enclave-api`, the verifier result `pass`, and the origin
/// `trusted_operator_report`: the source checks the nonce binding and the shape of the envelope,
/// but it does not verify the cryptographic proof. A profile that requires a verified measurement
/// therefore does not accept these observations. Each observation records the digest of the exact
/// response body, so a verifier can check the envelope later. An unreachable runtime, a malformed
/// response, and a nonce that does not match are refused with `DEPENDENCY_UNAVAILABLE`.
///
/// The source is bound to one instance. The boot generation of that instance is replaced at each
/// call with the boot generation of the trusted clock, as the workspace adapter does. A request
/// for any other instance is refused with `INPUT_AMBIGUOUS` before the runtime is called.
pub struct EnclaveAdmissionEvidence {
    client: Arc<dyn EnclaveClient>,
    clock: Arc<dyn TrustedTime>,
    instance: InstanceIdentity,
    validity_seconds: u64,
    workspace_id: Option<String>,
}

impl EnclaveAdmissionEvidence {
    /// Builds the source for one instance. Each observation is valid for `validity_seconds`,
    /// from 1 to 86 400; another value is refused with `INPUT_AMBIGUOUS`.
    pub fn new(
        client: Arc<dyn EnclaveClient>,
        clock: Arc<dyn TrustedTime>,
        instance: InstanceIdentity,
        validity_seconds: u64,
    ) -> Result<Self, ReasonCode> {
        if !(1..=86_400).contains(&validity_seconds) {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self {
            client,
            clock,
            instance,
            validity_seconds,
            workspace_id: None,
        })
    }

    /// Checks that the requested instance is the bound instance at the current boot generation.
    fn check_instance(&self, requested: &InstanceIdentity) -> Result<(), ReasonCode> {
        let mut expected = self.instance.clone();
        expected.boot_generation = self.clock.now()?.boot_generation;
        if *requested == expected {
            Ok(())
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }

    /// Names the workspace whose attestation each call reads. An identifier that is not 1 to 64
    /// bytes of ASCII letters, digits, `-`, and `_` is refused with `INPUT_AMBIGUOUS`.
    pub fn with_attested_workspace(mut self, workspace_id: &str) -> Result<Self, ReasonCode> {
        if !valid_workspace_id(workspace_id) {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.workspace_id = Some(workspace_id.to_owned());
        Ok(self)
    }

    fn observation(
        &self,
        evidence_type: &str,
        subject: String,
        value: serde_json::Value,
        digest: Digest,
        evidence_ref: String,
        now: Instant,
    ) -> Result<Observation, ReasonCode> {
        let value = BoundedValue::new(value).map_err(|_| ReasonCode::DependencyUnavailable)?;
        if subject.is_empty() || subject.len() > 256 || evidence_ref.len() > 256 {
            return Err(ReasonCode::DependencyUnavailable);
        }
        Ok(Observation {
            evidence_type: evidence_type.to_owned(),
            source: OBSERVATION_SOURCE.to_owned(),
            subject,
            observed_at: now,
            valid_from: now,
            valid_until: now.plus_seconds(self.validity_seconds),
            value: Some(value),
            digest: Some(digest),
            verifier_result: "pass".to_owned(),
            evidence_ref,
            assurance_origin: AssuranceOrigin::TrustedOperatorReport,
        })
    }

    /// Reads a fresh attestation of one workspace and returns its observation.
    ///
    /// The subject is the hexadecimal launch measurement. The value names the provider, the
    /// workspace, the issue time, and the digests of the nonce and the report data.
    pub async fn attest(&self, workspace_id: &str) -> Result<Observation, ReasonCode> {
        if !valid_workspace_id(workspace_id) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let nonce = fresh_nonce(workspace_id);
        let envelope = self
            .client
            .attestation(workspace_id, &nonce)
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let now = self.clock.now()?.instant;
        let skew = unix_seconds(now)?.abs_diff(envelope.issued_at);
        if envelope.nonce != nonce
            || envelope.workspace_id != workspace_id
            || envelope.schema_version != EVIDENCE_SCHEMA_VERSION
            || envelope.workspace_measurement.len() != 32
            || skew > MAX_ISSUED_SKEW_SECONDS.unsigned_abs()
        {
            return Err(ReasonCode::DependencyUnavailable);
        }
        let value = json!({
            "schema_version": envelope.schema_version,
            "provider": envelope.provider,
            "proof_type": envelope.proof_type,
            "workspace_id": envelope.workspace_id,
            "issued_at": envelope.issued_at,
            "nonce_sha256": hex::encode(Sha256::digest(&envelope.nonce)),
            "report_data_sha256": hex::encode(Sha256::digest(&envelope.report_data)),
        });
        self.observation(
            ATTESTATION_EVIDENCE_TYPE,
            hex::encode(&envelope.workspace_measurement),
            value,
            envelope.response_digest,
            format!("enclave-attestation:{workspace_id}"),
            now,
        )
    }

    /// Reads the runtime capabilities and returns their observation.
    ///
    /// The subject is `<execution_profile>/<execution_backend>/<attestation_backend>`. The value
    /// holds the runtime version, the three names, the evidence schema version, and the list of
    /// operations.
    pub async fn runtime(&self) -> Result<Observation, ReasonCode> {
        let capabilities = self
            .client
            .runtime_capabilities()
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let now = self.clock.now()?.instant;
        let subject = format!(
            "{}/{}/{}",
            capabilities.execution_profile,
            capabilities.execution_backend,
            capabilities.attestation_backend
        );
        let value = json!({
            "runtime_version": capabilities.runtime_version,
            "execution_profile": capabilities.execution_profile,
            "execution_backend": capabilities.execution_backend,
            "attestation_backend": capabilities.attestation_backend,
            "evidence_schema_version": capabilities.evidence_schema_version,
            "supported_operations": capabilities.supported_operations,
        });
        self.observation(
            CAPABILITIES_EVIDENCE_TYPE,
            subject,
            value,
            capabilities.response_digest,
            "enclave-runtime:capabilities".to_owned(),
            now,
        )
    }
}

#[async_trait]
impl AdmissionEvidenceSource for EnclaveAdmissionEvidence {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::AdmissionEvidence])
    }

    async fn observations(
        &self,
        instance: &InstanceIdentity,
    ) -> Result<Vec<Observation>, ReasonCode> {
        self.check_instance(instance)?;
        let mut observations = vec![self.runtime().await?];
        if let Some(workspace_id) = &self.workspace_id {
            observations.push(self.attest(workspace_id).await?);
        }
        Ok(observations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns a client half of an in-memory stream, and writes the parts to the server half with
    /// a yield between them, so that the reader sees each part as a separate read.
    fn scripted(parts: Vec<Vec<u8>>) -> Box<dyn Io> {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            for part in parts {
                if server.write_all(&part).await.is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        });
        Box::new(client)
    }

    fn chunk(bytes: &[u8]) -> Vec<u8> {
        let mut out = format!("{:x}\r\n", bytes.len()).into_bytes();
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\r\n");
        out
    }

    async fn unary(parts: Vec<Vec<u8>>) -> Result<(u16, Vec<u8>), ReasonCode> {
        let mut io = scripted(parts);
        let (head, rest) = read_head(&mut io).await?;
        let body = read_body(&mut io, head.framing, rest, MAX_JSON_BODY_BYTES).await?;
        Ok((head.status, body))
    }

    #[tokio::test]
    async fn a_length_body_and_a_chunked_body_split_across_reads_are_decoded() {
        assert_eq!(
            unary(vec![
                b"HTTP/1.1 201 Created\r\nContent-Le".to_vec(),
                b"ngth: 7\r\n\r\n{\"a\"".to_vec(),
                b":1}".to_vec(),
            ])
            .await,
            Ok((201, b"{\"a\":1}".to_vec()))
        );
        let mut body = chunk(b"{\"a\"");
        body.extend(chunk(b":1}"));
        body.extend_from_slice(b"0\r\nX-Trailer: t\r\n\r\n");
        let (first, second) = body.split_at(5);
        assert_eq!(
            unary(vec![
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n".to_vec(),
                first.to_vec(),
                second.to_vec(),
            ])
            .await,
            Ok((200, b"{\"a\":1}".to_vec()))
        );
        assert_eq!(
            unary(vec![b"HTTP/1.0 200 OK\r\n\r\nuntil close".to_vec()]).await,
            Ok((200, b"until close".to_vec()))
        );
    }

    #[tokio::test]
    async fn a_malformed_or_oversized_response_is_refused() {
        let filler = "a".repeat(MAX_HEADER_BYTES + 1);
        let cases: Vec<Vec<u8>> = vec![
            format!("HTTP/1.1 200 OK\r\nX-Filler: {filler}\r\n\r\n").into_bytes(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n{}".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}"
                .to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n{}".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{}".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n".to_vec(),
            b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\n folded: value\r\n\r\n".to_vec(),
            b"SSH-2.0-OpenSSH\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n".to_vec(),
        ];
        for (index, case) in cases.into_iter().enumerate() {
            assert_eq!(
                unary(vec![case]).await,
                Err(ReasonCode::DependencyUnavailable),
                "case {index} is refused"
            );
        }
    }

    fn sse(name: &str, data: &serde_json::Value) -> Vec<u8> {
        format!("event: {name}\r\ndata: {data}\r\n\r\n").into_bytes()
    }

    async fn stream_of(events: Vec<Vec<u8>>) -> HttpExecStream {
        let mut parts = vec![
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec(),
        ];
        parts.extend(events.iter().map(|event| chunk(event)));
        parts.push(b"0\r\n\r\n".to_vec());
        let mut io = scripted(parts);
        let (head, rest) = read_head(&mut io).await.expect("the head is read");
        assert!(head.event_stream);
        HttpExecStream::new(io, head.framing, rest, "w")
    }

    /// Reads events until the stream fails or ends, at most `limit` times.
    async fn first_failure(stream: &mut HttpExecStream, limit: usize) -> Result<(), ReasonCode> {
        for _ in 0..limit {
            match stream.next_event().await {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(()),
                Err(reason) => return Err(reason),
            }
        }
        Ok(())
    }

    fn output(seq: u64, text: &str) -> serde_json::Value {
        json!({ "seq": seq, "data_b64": base64_encode(text.as_bytes()) })
    }

    #[tokio::test]
    async fn the_event_stream_decodes_split_events_and_ends_after_completion() {
        let mut split = sse("stdout", &output(2, "lo\n"));
        let tail = split.split_off(7);
        let mut stream = stream_of(vec![
            b": keep-alive\n\n".to_vec(),
            sse("stdout", &output(1, "hel")),
            split,
            tail,
            sse("stderr", &output(3, "err")),
            sse(
                "completed",
                &json!({"seq": 4, "workspace_id": "w", "exit_code": -1, "elapsed_ms": 2, "truncated": true}),
            ),
            sse("stdout", &output(5, "after the end")),
        ])
        .await;
        let mut events = Vec::new();
        while let Some(event) = stream.next_event().await.expect("the event is valid") {
            events.push(event);
        }
        assert_eq!(
            events,
            vec![
                ExecEvent::Stdout {
                    seq: 1,
                    data: b"hel".to_vec()
                },
                ExecEvent::Stdout {
                    seq: 2,
                    data: b"lo\n".to_vec()
                },
                ExecEvent::Stderr {
                    seq: 3,
                    data: b"err".to_vec()
                },
                ExecEvent::Completed {
                    seq: 4,
                    workspace_id: "w".to_owned(),
                    exit_code: -1,
                    elapsed_ms: 2,
                    truncated: true,
                },
            ]
        );
    }

    #[tokio::test]
    async fn the_event_stream_refuses_bad_events_and_stays_failed() {
        let cases = vec![
            vec![
                sse("stdout", &output(2, "a")),
                sse("stdout", &output(2, "b")),
            ],
            vec![sse("stdout", &json!({"seq": 1, "data_b64": "not base64"}))],
            vec![sse("unknown", &json!({}))],
            vec![sse("completed", &json!({"seq": 1}))],
            vec![sse(
                "completed",
                &json!({"seq": 1, "workspace_id": "other", "exit_code": 0, "elapsed_ms": 1, "truncated": false}),
            )],
        ];
        for (index, events) in cases.into_iter().enumerate() {
            let mut stream = stream_of(events).await;
            let mut result = Ok(None);
            for _ in 0..3 {
                result = stream.next_event().await;
                if result.is_err() {
                    break;
                }
            }
            assert_eq!(
                result,
                Err(ReasonCode::DependencyUnavailable),
                "case {index}"
            );
            assert_eq!(
                stream.next_event().await,
                Err(ReasonCode::DependencyUnavailable),
                "case {index} stays failed"
            );
        }
        let mut stream = stream_of(vec![sse("stdout", &output(1, "a"))]).await;
        assert!(matches!(stream.next_event().await, Ok(Some(_))));
        assert_eq!(
            stream.next_event().await,
            Ok(None),
            "a clean end has no last event"
        );
    }

    #[test]
    fn the_request_carries_the_credential_only_in_the_authorization_header() {
        let client = HttpEnclaveClient::new(
            EnclaveEndpoint::LoopbackHttp { port: 8080 },
            Some(Secret::new(b"tok-1".to_vec())),
            1_000,
        )
        .expect("the settings are valid");
        let request = client
            .request_bytes("POST", "/v1/workspaces", "application/json", Some(b"{}"))
            .expect("the request fits");
        let text = String::from_utf8(request.to_vec()).expect("the request is text");
        assert_eq!(
            text,
            "POST /v1/workspaces HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\nAccept: application/json\r\nUser-Agent: task-runtime\r\nAuthorization: Bearer tok-1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        );
        assert!(!format!("{client:?}").contains("tok-1"));
    }

    #[test]
    fn the_request_buffer_is_allocated_once_at_its_exact_length() {
        let long_credential = vec![b'k'; 4096];
        let body = vec![b'x'; 70_000];
        for (credential, body) in [
            (Some(long_credential.clone()), Some(body.as_slice())),
            (Some(long_credential), None),
            (None, Some(body.as_slice())),
            (None, None),
        ] {
            let client = HttpEnclaveClient::new(
                EnclaveEndpoint::LoopbackHttp { port: 8080 },
                credential.map(Secret::new),
                1_000,
            )
            .expect("the settings are valid");
            let request = client
                .request_bytes("POST", "/v1/workspaces", "application/json", body)
                .expect("the request fits");
            assert_eq!(
                request.capacity(),
                request.len(),
                "the buffer never grew past its first allocation"
            );
        }
    }

    #[test]
    fn each_workspace_identifier_is_new_and_safe() {
        let task = Id::parse("task_0123456789abcdef0123456789abcdef").expect("valid");
        let identifiers: std::collections::HashSet<String> =
            (0..1_000).map(|_| fresh_workspace_id(&task, 1)).collect();
        assert_eq!(identifiers.len(), 1_000, "no two starts share a name");
        for identifier in &identifiers {
            assert!(valid_workspace_id(identifier));
            assert_eq!(identifier.len(), 43);
            assert!(identifier.starts_with("tr-"));
            assert!(identifier[3..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        }
    }

    #[tokio::test]
    async fn a_head_and_a_first_event_in_one_write_are_read_while_the_connection_stays_open() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut blob = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        blob.extend(chunk(&sse("stdout", &output(1, "ready\n"))));
        server.write_all(&blob).await.expect("the blob is written");
        let mut io: Box<dyn Io> = Box::new(client);
        let (head, rest) = read_head(&mut io).await.expect("the head is read");
        assert!(!rest.is_empty(), "the event arrived with the head");
        let mut stream = HttpExecStream::new(io, head.framing, rest, "w");
        let event = tokio::time::timeout(Duration::from_secs(2), stream.next_event())
            .await
            .expect("the buffered event is returned without another read");
        assert_eq!(
            event,
            Ok(Some(ExecEvent::Stdout {
                seq: 1,
                data: b"ready\n".to_vec()
            }))
        );
        drop(server);
    }

    #[tokio::test]
    async fn a_head_of_exactly_sixteen_kib_is_read_and_one_byte_more_is_refused() {
        let head_of = |total: usize| {
            let start = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Filler: ";
            let filler = "a".repeat(total - start.len() - 4);
            format!("{start}{filler}\r\n\r\n").into_bytes()
        };
        let exact = head_of(MAX_HEADER_BYTES);
        assert_eq!(exact.len(), MAX_HEADER_BYTES);
        assert_eq!(unary(vec![exact]).await, Ok((200, Vec::new())));
        let over = head_of(MAX_HEADER_BYTES + 1);
        assert_eq!(
            unary(vec![over]).await,
            Err(ReasonCode::DependencyUnavailable)
        );
    }

    #[tokio::test]
    async fn chunk_lines_and_trailers_are_bounded_even_when_the_line_break_arrives_in_the_same_read(
    ) {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let with_head = |body: Vec<u8>| {
            let mut all = head.clone();
            all.extend(body);
            vec![all]
        };
        let long_extension = format!("2;{}\r\n{{}}\r\n0\r\n\r\n", "e".repeat(2_000)).into_bytes();
        let long_trailer = format!("0\r\nX-T: {}\r\n\r\n", "t".repeat(2_000)).into_bytes();
        let mut many_trailers = b"0\r\n".to_vec();
        for _ in 0..200 {
            many_trailers.extend_from_slice(format!("X-T: {}\r\n", "t".repeat(60)).as_bytes());
        }
        many_trailers.extend_from_slice(b"\r\n");
        for (index, body) in [long_extension, long_trailer, many_trailers]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                unary(with_head(body)).await,
                Err(ReasonCode::DependencyUnavailable),
                "case {index} is refused"
            );
        }
        let short = format!("2;{}\r\n{{}}\r\n0\r\nX-T: t\r\n\r\n", "e".repeat(100)).into_bytes();
        assert_eq!(unary(with_head(short)).await, Ok((200, b"{}".to_vec())));
    }

    #[tokio::test]
    async fn sse_lines_events_and_output_chunks_are_bounded() {
        let long_line = format!("event: {}\n\n", "e".repeat(MAX_EVENT_BYTES + 10)).into_bytes();
        let mut many_lines = Vec::new();
        while many_lines.len() <= MAX_EVENT_BYTES {
            many_lines.extend_from_slice(format!(": {}\n", "c".repeat(1_000)).as_bytes());
        }
        many_lines.extend_from_slice(b"\n");
        let big_chunk = sse(
            "stdout",
            &json!({ "seq": 1, "data_b64": base64_encode(&vec![b'x'; MAX_OUTPUT_CHUNK_BYTES + 1]) }),
        );
        for (index, event) in [long_line, many_lines, big_chunk].into_iter().enumerate() {
            let pieces: Vec<Vec<u8>> = event.chunks(60_000).map(<[u8]>::to_vec).collect();
            let mut stream = stream_of(pieces).await;
            assert_eq!(
                first_failure(&mut stream, 3).await,
                Err(ReasonCode::DependencyUnavailable),
                "case {index} is refused"
            );
        }
        let full = sse(
            "stdout",
            &json!({ "seq": 1, "data_b64": base64_encode(&vec![b'x'; MAX_OUTPUT_CHUNK_BYTES]) }),
        );
        let mut stream = stream_of(vec![full]).await;
        assert!(matches!(
            stream.next_event().await,
            Ok(Some(ExecEvent::Stdout { data, .. })) if data.len() == MAX_OUTPUT_CHUNK_BYTES
        ));
    }
}
