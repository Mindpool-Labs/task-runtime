//! Workspace coordination feed, short-lived takeover descriptors, direct-to-host
//! RFC 9180 HPKE task ingress, and offline attested inference receipt verification.
//!
//! All data-plane task content remains on the customer host: the external coordinator
//! carries only content-free metadata, salted commitments, and opaque signed takeover
//! descriptors.

use std::collections::HashMap;

use crate::ed25519::{Signature, Signer as _, SigningKey, VerifyingKey};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{agree, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::base64::{standard_decode, standard_encode};
use crate::reason::ReasonCode;
use crate::strict_json::{self, StrictMode};

/// Domain separator for signed browser takeover descriptors.
pub const TAKEOVER_DESCRIPTOR_DOMAIN: &[u8] = b"oags:takeover-descriptor:v1\0";
/// Schema version for signed browser takeover descriptors.
pub const TAKEOVER_DESCRIPTOR_SCHEMA_VERSION: &str = "oags.takeover-descriptor.v1";
/// Maximum encoded JSON byte length of one signed takeover descriptor.
pub const MAX_TAKEOVER_DESCRIPTOR_JSON_BYTES: usize = 4096;
/// Maximum permitted takeover descriptor lifetime in seconds.
pub const MAX_TAKEOVER_TTL_SECS: u64 = 60;
/// Maximum permitted future clock skew for `issued_at_unix` in seconds.
pub const MAX_TAKEOVER_CLOCK_SKEW_SECS: u64 = 30;
/// Maximum entries retained in [`TakeoverJtiGuard`].
pub const MAX_JTI_CACHE_ENTRIES: usize = 16_384;
/// Maximum safe JSON integer (`2^53 - 1`).
pub const MAX_SAFE_JSON_INT: u64 = (1u64 << 53) - 1;

/// Domain separator for offline attested inference receipts.
pub const INFERENCE_RECEIPT_DOMAIN: &[u8] = b"ballast:oags:inference-receipt:v1\0";
/// Schema version for attested inference receipts.
pub const INFERENCE_RECEIPT_SCHEMA_VERSION: &str = "ballast.inference-receipt.v1";

/// RFC 9180 HPKE version label.
const HPKE_VERSION: &[u8] = b"HPKE-v1";
/// RFC 9180 KEM suite ID for `DHKEM(X25519, HKDF-SHA256)` (`0x0020`).
const KEM_SUITE_ID: &[u8] = b"KEM\x00\x20";
/// RFC 9180 HPKE suite ID for `(KEM=0x0020, KDF=0x0001, AEAD=0x0002)`.
const HPKE_SUITE_ID: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x02";
/// HPKE Base mode identifier (`0x00`).
const HPKE_MODE_BASE: u8 = 0x00;

/// Maximum raw JSON content payload size for direct HPKE task ingress (8 MiB).
pub const MAX_HPKE_CONTENT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum raw byte length for HPKE `info` context.
pub const MAX_HPKE_INFO_BYTES: usize = 4096;
/// Maximum raw byte length for HPKE `aad` associated data.
pub const MAX_HPKE_AAD_BYTES: usize = 4096;
/// Maximum decoded ciphertext size accommodating base64-encoded [`MAX_HPKE_CONTENT_BYTES`],
/// inner JSON framing, 64-byte hex salt, and 16-byte AES-256-GCM tag.
pub const MAX_HPKE_CIPHERTEXT_BYTES: usize = MAX_HPKE_CONTENT_BYTES.div_ceil(3) * 4 + 4096;
/// Required byte length of the per-task commitment salt.
pub const TASK_COMMITMENT_SALT_BYTES: usize = 32;

/// The kind of one item in the workspace coordination feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceFeedItemType {
    /// A new governed workspace task was dispatched for local execution.
    WorkspaceTaskDispatched,
    /// An authorized operator requested a short-lived browser takeover session.
    TakeoverRequest,
}

/// One item in the workspace coordination feed (`GET /v1/coordination/workspace-items`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceFeedItem {
    /// Monotonic feed sequence position.
    pub feed_seq: u64,
    /// Unique identifier of this feed item.
    pub item_id: String,
    /// Kind of workspace coordination item.
    pub item_type: WorkspaceFeedItemType,
    /// Work unit identifier associated with this item.
    pub unit_id: String,
    /// Content-free structured payload.
    pub payload: Value,
    /// Unix creation timestamp (milliseconds or seconds as emitted by coordinator).
    pub created_at: u64,
}

/// One page of the workspace coordination feed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct WorkspaceFeedPage {
    /// Items after the requested cursor, in feed order.
    pub items: Vec<WorkspaceFeedItem>,
    /// Highest sequence position issued by the coordinator.
    pub last_seq: u64,
    /// Recommended polling interval in seconds.
    pub poll_after_seconds: u64,
}

/// Request body for `POST /v1/coordination/takeover-descriptors`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishTakeoverDescriptorBody {
    /// Workspace task identifier.
    pub workspace_task_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Opaque base64-encoded [`SignedTakeoverDescriptorV1`] JSON signed by the local runtime.
    pub signed_descriptor: String,
    /// Expiry Unix timestamp (milliseconds or seconds matching coordinator contract).
    pub expires_at: u64,
}

/// Unsigned payload of a customer-local signed browser takeover descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeoverDescriptorPayloadV1 {
    /// Schema version (`oags.takeover-descriptor.v1`).
    pub schema_version: String,
    /// Unique takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Operator principal identifier.
    pub principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Target live enclave workspace identifier.
    pub enclave_id: String,
    /// Canonical `https://` relay audience origin.
    pub relay_aud: String,
    /// Lowercase 64-char hex SHA-256 thumbprint of the operator's mTLS client certificate.
    pub client_key_thumbprint: String,
    /// Single-use operator challenge (`16..=128` base64url/alphanumeric chars).
    pub challenge: String,
    /// Issuance Unix timestamp in seconds.
    pub issued_at_unix: u64,
    /// Expiry Unix timestamp in seconds (`1..=60` seconds after `issued_at_unix`).
    pub exp_unix: u64,
    /// Unique single-use descriptor identifier.
    pub jti: String,
}

/// Signed browser takeover descriptor issued by the local task runtime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTakeoverDescriptorV1 {
    /// Schema version (`oags.takeover-descriptor.v1`).
    pub schema_version: String,
    /// Unique takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Operator principal identifier.
    pub principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Target live enclave workspace identifier.
    pub enclave_id: String,
    /// Canonical `https://` relay audience origin.
    pub relay_aud: String,
    /// Lowercase 64-char hex SHA-256 thumbprint of the operator's mTLS client certificate.
    pub client_key_thumbprint: String,
    /// Single-use operator challenge.
    pub challenge: String,
    /// Issuance Unix timestamp in seconds.
    pub issued_at_unix: u64,
    /// Expiry Unix timestamp in seconds.
    pub exp_unix: u64,
    /// Unique single-use descriptor identifier.
    pub jti: String,
    /// Standard base64-encoded 64-byte Ed25519 signature.
    pub signature_base64: String,
}

impl SignedTakeoverDescriptorV1 {
    /// Extracts the unsigned [`TakeoverDescriptorPayloadV1`] for verification.
    #[must_use]
    pub fn payload(&self) -> TakeoverDescriptorPayloadV1 {
        TakeoverDescriptorPayloadV1 {
            schema_version: self.schema_version.clone(),
            takeover_request_id: self.takeover_request_id.clone(),
            tenant_id: self.tenant_id.clone(),
            principal_id: self.principal_id.clone(),
            unit_id: self.unit_id.clone(),
            enclave_id: self.enclave_id.clone(),
            relay_aud: self.relay_aud.clone(),
            client_key_thumbprint: self.client_key_thumbprint.clone(),
            challenge: self.challenge.clone(),
            issued_at_unix: self.issued_at_unix,
            exp_unix: self.exp_unix,
            jti: self.jti.clone(),
        }
    }
}

/// Authoritative binding context verified when accepting a signed takeover descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakeoverVerificationContext {
    /// Expected takeover request identifier.
    pub takeover_request_id: String,
    /// Expected tenant identifier.
    pub tenant_id: String,
    /// Expected operator principal identifier.
    pub principal_id: String,
    /// Expected live work unit identifier.
    pub unit_id: String,
    /// Expected live enclave workspace identifier.
    pub enclave_id: String,
    /// Expected canonical `https://` relay audience origin.
    pub relay_aud: String,
    /// Expected peer mTLS client certificate SHA-256 thumbprint (64 lowercase hex chars).
    pub client_key_thumbprint: String,
    /// Expected single-use challenge.
    pub challenge: String,
    /// Current local Unix timestamp in seconds (must be nondecreasing).
    pub now_unix: u64,
}

/// Single-use `jti` replay guard with monotonic clock rollback protection.
///
/// Multi-replica verifiers must back `jti` consumption with a shared atomic store
/// persisted across restarts (or rotate verifier epochs on restart).
#[derive(Debug, Default)]
pub struct TakeoverJtiGuard {
    seen: HashMap<String, u64>,
    high_water_unix: u64,
}

impl TakeoverJtiGuard {
    /// Creates an empty single-use `jti` guard.
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
            high_water_unix: 0,
        }
    }

    /// Observes trusted local time and fails closed if `now_unix` moved backward relative
    /// to any previously observed verification attempt.
    pub fn observe_clock(&mut self, now_unix: u64) -> Result<(), ReasonCode> {
        if now_unix < self.high_water_unix {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.high_water_unix = now_unix;
        Ok(())
    }

    /// Consumes `jti` if unseen, enforcing monotonic `now_unix` and `1..=60s` remaining TTL.
    pub fn consume(&mut self, jti: &str, exp_unix: u64, now_unix: u64) -> Result<(), ReasonCode> {
        self.observe_clock(now_unix)?;
        if !is_valid_id(jti) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let remaining = exp_unix
            .checked_sub(now_unix)
            .ok_or(ReasonCode::InputAmbiguous)?;
        if remaining == 0 || remaining > MAX_TAKEOVER_TTL_SECS {
            return Err(ReasonCode::InputAmbiguous);
        }
        if self.seen.contains_key(jti) {
            return Err(ReasonCode::InputAmbiguous);
        }
        if self.seen.len() >= MAX_JTI_CACHE_ENTRIES {
            self.seen.retain(|_, exp| *exp > now_unix);
        }
        if self.seen.len() >= MAX_JTI_CACHE_ENTRIES {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.seen.insert(jti.to_owned(), exp_unix);
        Ok(())
    }
}

/// Validates and signs a [`TakeoverDescriptorPayloadV1`] with the local runtime's Ed25519 key.
pub fn sign_takeover_descriptor(
    signing_key: &SigningKey,
    payload: &TakeoverDescriptorPayloadV1,
) -> Result<SignedTakeoverDescriptorV1, ReasonCode> {
    validate_takeover_payload(payload)?;
    let signing_bytes = takeover_signing_bytes(payload)?;
    let sig = signing_key.sign(&signing_bytes);
    Ok(SignedTakeoverDescriptorV1 {
        schema_version: payload.schema_version.clone(),
        takeover_request_id: payload.takeover_request_id.clone(),
        tenant_id: payload.tenant_id.clone(),
        principal_id: payload.principal_id.clone(),
        unit_id: payload.unit_id.clone(),
        enclave_id: payload.enclave_id.clone(),
        relay_aud: payload.relay_aud.clone(),
        client_key_thumbprint: payload.client_key_thumbprint.clone(),
        challenge: payload.challenge.clone(),
        issued_at_unix: payload.issued_at_unix,
        exp_unix: payload.exp_unix,
        jti: payload.jti.clone(),
        signature_base64: standard_encode(&sig.to_bytes()),
    })
}

/// Parses bounded raw JSON bytes (max [`MAX_TAKEOVER_DESCRIPTOR_JSON_BYTES`]) and verifies
/// the resulting [`SignedTakeoverDescriptorV1`].
pub fn verify_takeover_descriptor_json(
    raw_json: &[u8],
    verifying_key: &VerifyingKey,
    ctx: &TakeoverVerificationContext,
    jti_guard: &mut TakeoverJtiGuard,
) -> Result<TakeoverDescriptorPayloadV1, ReasonCode> {
    jti_guard.observe_clock(ctx.now_unix)?;
    if raw_json.is_empty() || raw_json.len() > MAX_TAKEOVER_DESCRIPTOR_JSON_BYTES {
        return Err(ReasonCode::InputAmbiguous);
    }
    let desc: SignedTakeoverDescriptorV1 = strict_json::from_slice(raw_json, StrictMode::NoFloats)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    verify_takeover_descriptor(&desc, verifying_key, ctx, jti_guard)
}

/// Verifies a [`SignedTakeoverDescriptorV1`] against `verifying_key` and `ctx`, consuming `jti`
/// atomically on success.
pub fn verify_takeover_descriptor(
    desc: &SignedTakeoverDescriptorV1,
    verifying_key: &VerifyingKey,
    ctx: &TakeoverVerificationContext,
    jti_guard: &mut TakeoverJtiGuard,
) -> Result<TakeoverDescriptorPayloadV1, ReasonCode> {
    // Observe local time before any token-specific early return so clock rollbacks are caught.
    jti_guard.observe_clock(ctx.now_unix)?;

    let payload = desc.payload();
    validate_takeover_payload(&payload)?;

    if !constant_time_eq(
        payload.takeover_request_id.as_bytes(),
        ctx.takeover_request_id.as_bytes(),
    ) || !constant_time_eq(payload.tenant_id.as_bytes(), ctx.tenant_id.as_bytes())
        || !constant_time_eq(payload.principal_id.as_bytes(), ctx.principal_id.as_bytes())
        || !constant_time_eq(payload.unit_id.as_bytes(), ctx.unit_id.as_bytes())
        || !constant_time_eq(payload.enclave_id.as_bytes(), ctx.enclave_id.as_bytes())
        || !constant_time_eq(payload.relay_aud.as_bytes(), ctx.relay_aud.as_bytes())
        || !constant_time_eq(
            payload.client_key_thumbprint.as_bytes(),
            ctx.client_key_thumbprint.as_bytes(),
        )
        || !constant_time_eq(payload.challenge.as_bytes(), ctx.challenge.as_bytes())
    {
        return Err(ReasonCode::InputAmbiguous);
    }

    if payload.issued_at_unix > ctx.now_unix.saturating_add(MAX_TAKEOVER_CLOCK_SKEW_SECS) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let remaining = payload
        .exp_unix
        .checked_sub(ctx.now_unix)
        .ok_or(ReasonCode::InputAmbiguous)?;
    if remaining == 0 || remaining > MAX_TAKEOVER_TTL_SECS {
        return Err(ReasonCode::InputAmbiguous);
    }

    if desc.signature_base64.len() > 128 {
        return Err(ReasonCode::InputAmbiguous);
    }
    let sig_bytes = standard_decode(&desc.signature_base64)?;
    let sig_arr =
        <[u8; 64]>::try_from(sig_bytes.as_slice()).map_err(|_| ReasonCode::InputAmbiguous)?;
    if verifying_key.is_weak() {
        return Err(ReasonCode::InputAmbiguous);
    }
    let sig = Signature::from_bytes(&sig_arr);
    let signing_bytes = takeover_signing_bytes(&payload)?;
    verifying_key
        .verify_strict(&signing_bytes, &sig)
        .map_err(|_| ReasonCode::InputAmbiguous)?;

    jti_guard.consume(&payload.jti, payload.exp_unix, ctx.now_unix)?;
    Ok(payload)
}

fn validate_takeover_payload(payload: &TakeoverDescriptorPayloadV1) -> Result<(), ReasonCode> {
    if payload.schema_version != TAKEOVER_DESCRIPTOR_SCHEMA_VERSION {
        return Err(ReasonCode::InputAmbiguous);
    }
    if !is_valid_id(&payload.takeover_request_id)
        || !is_valid_id(&payload.tenant_id)
        || !is_valid_id(&payload.principal_id)
        || !is_valid_id(&payload.unit_id)
        || !is_valid_id(&payload.enclave_id)
        || !is_valid_id(&payload.jti)
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    if !is_valid_https_origin(&payload.relay_aud)
        || !is_valid_sha256_hex(&payload.client_key_thumbprint)
        || !is_valid_challenge(&payload.challenge)
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    if payload.issued_at_unix > MAX_SAFE_JSON_INT || payload.exp_unix > MAX_SAFE_JSON_INT {
        return Err(ReasonCode::InputAmbiguous);
    }
    let lifetime = payload
        .exp_unix
        .checked_sub(payload.issued_at_unix)
        .ok_or(ReasonCode::InputAmbiguous)?;
    if lifetime == 0 || lifetime > MAX_TAKEOVER_TTL_SECS {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(())
}

fn takeover_signing_bytes(payload: &TakeoverDescriptorPayloadV1) -> Result<Vec<u8>, ReasonCode> {
    let json = serde_json::to_vec(payload).map_err(|_| ReasonCode::InputAmbiguous)?;
    let mut out = Vec::with_capacity(TAKEOVER_DESCRIPTOR_DOMAIN.len().saturating_add(json.len()));
    out.extend_from_slice(TAKEOVER_DESCRIPTOR_DOMAIN);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Direct-to-host RFC 9180 HPKE Base mode ciphertext envelope for task payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HpkeTaskEnvelopeV1 {
    /// Standard base64-encoded 32-byte X25519 encapsulated ephemeral public key (`enc`).
    pub enc_base64: String,
    /// Standard base64-encoded HPKE `info` context bytes.
    pub info_base64: String,
    /// Standard base64-encoded AEAD associated data (`aad`).
    pub aad_base64: String,
    /// Standard base64-encoded AES-256-GCM ciphertext + 16-byte authentication tag.
    pub ciphertext_base64: String,
}

/// Inner decrypted task envelope carrying the 32-byte commitment salt and canonical task JSON.
/// Scrubbed on drop via [`Zeroize`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaintextTaskInner {
    salt_hex: String,
    content_json_base64: String,
}

impl Drop for PlaintextTaskInner {
    fn drop(&mut self) {
        self.salt_hex.zeroize();
        self.content_json_base64.zeroize();
    }
}

/// Verified plaintext task content decrypted inside the customer host.
///
/// Both the commitment salt and raw content bytes are wrapped in [`Zeroizing`] so sensitive
/// task data is scrubbed from memory on drop.
pub struct DecryptedTaskPayload {
    /// 32-byte random salt bound to `content_commitment_sha256`.
    pub salt_32b: Zeroizing<[u8; TASK_COMMITMENT_SALT_BYTES]>,
    /// Verified UTF-8 JSON bytes of the task payload.
    pub content_json: Zeroizing<Vec<u8>>,
    /// Verified lowercase 64-char hex `SHA-256(salt_32b || content_json)`.
    pub content_commitment_sha256: String,
}

/// Computes `SHA-256(salt_32b || content_bytes)` as 64-character lowercase hexadecimal.
#[must_use]
pub fn compute_salted_commitment(
    salt_32b: &[u8; TASK_COMMITMENT_SALT_BYTES],
    content_bytes: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt_32b);
    hasher.update(content_bytes);
    hex::encode(hasher.finalize())
}

/// Derives the 32-byte X25519 public key corresponding to a 32-byte private scalar.
#[must_use]
pub fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    PrivateKey::from_private_key(&X25519, secret)
        .expect("X25519 private key")
        .compute_public_key()
        .expect("fixed-length X25519 scalar")
        .as_ref()
        .try_into()
        .expect("X25519 public key")
}

/// Seals a valid UTF-8 JSON task payload into an [`HpkeTaskEnvelopeV1`] using fresh OS
/// CSPRNG entropy for BOTH the ephemeral X25519 secret and the 32-byte commitment salt,
/// preventing AES-256-GCM key/nonce reuse by construction.
pub fn seal_hpke_task(
    recipient_public_key: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    content_json: &[u8],
) -> Result<(HpkeTaskEnvelopeV1, String), ReasonCode> {
    if content_json.is_empty()
        || content_json.len() > MAX_HPKE_CONTENT_BYTES
        || info.len() > MAX_HPKE_INFO_BYTES
        || aad.len() > MAX_HPKE_AAD_BYTES
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    // Validate `content_json` is syntactically valid UTF-8 JSON before sealing.
    strict_json::from_slice::<Value>(content_json, StrictMode::FloatsAllowed)
        .map_err(|_| ReasonCode::InputAmbiguous)?;

    let rng = SystemRandom::new();
    let mut ephemeral_secret = Zeroizing::new([0u8; 32]);
    let mut salt_32b = Zeroizing::new([0u8; TASK_COMMITMENT_SALT_BYTES]);
    rng.fill(ephemeral_secret.as_mut())
        .map_err(|_| ReasonCode::DependencyUnavailable)?;
    rng.fill(salt_32b.as_mut())
        .map_err(|_| ReasonCode::DependencyUnavailable)?;

    let commitment = compute_salted_commitment(&salt_32b, content_json);
    let inner = PlaintextTaskInner {
        salt_hex: hex::encode(salt_32b.as_slice()),
        content_json_base64: standard_encode(content_json),
    };
    let pt = Zeroizing::new(serde_json::to_vec(&inner).map_err(|_| ReasonCode::InputAmbiguous)?);
    let (enc, ct) =
        hpke_base_seal_with_ephemeral(&ephemeral_secret, recipient_public_key, info, aad, &pt)?;
    Ok((
        HpkeTaskEnvelopeV1 {
            enc_base64: standard_encode(&enc),
            info_base64: standard_encode(info),
            aad_base64: standard_encode(aad),
            ciphertext_base64: standard_encode(&ct),
        },
        commitment,
    ))
}

/// Decrypts an [`HpkeTaskEnvelopeV1`], authenticating caller-expected `expected_info` and
/// `expected_aad` from trusted local task state, verifying `SHA-256(salt_32b || content_json)`
/// matches `expected_commitment_sha256` in constant time, and validating UTF-8 JSON syntax.
pub fn open_and_verify_hpke_task(
    recipient_secret: &[u8; 32],
    envelope: &HpkeTaskEnvelopeV1,
    expected_info: &[u8],
    expected_aad: &[u8],
    expected_commitment_sha256: &str,
) -> Result<DecryptedTaskPayload, ReasonCode> {
    if !is_valid_sha256_hex(expected_commitment_sha256)
        || expected_info.len() > MAX_HPKE_INFO_BYTES
        || expected_aad.len() > MAX_HPKE_AAD_BYTES
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let max_b64_info = MAX_HPKE_INFO_BYTES.div_ceil(3).saturating_mul(4);
    let max_b64_aad = MAX_HPKE_AAD_BYTES.div_ceil(3).saturating_mul(4);
    let max_b64_ct = MAX_HPKE_CIPHERTEXT_BYTES.div_ceil(3).saturating_mul(4);
    if envelope.enc_base64.len() > 64
        || envelope.info_base64.len() > max_b64_info
        || envelope.aad_base64.len() > max_b64_aad
        || envelope.ciphertext_base64.len() > max_b64_ct
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let enc_vec = standard_decode(&envelope.enc_base64)?;
    let enc = <[u8; 32]>::try_from(enc_vec.as_slice()).map_err(|_| ReasonCode::InputAmbiguous)?;
    let info = standard_decode(&envelope.info_base64)?;
    let aad = standard_decode(&envelope.aad_base64)?;
    if !constant_time_eq(&info, expected_info) || !constant_time_eq(&aad, expected_aad) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let ct = standard_decode(&envelope.ciphertext_base64)?;
    if ct.len() > MAX_HPKE_CIPHERTEXT_BYTES {
        return Err(ReasonCode::InputAmbiguous);
    }

    let plaintext = hpke_base_open(recipient_secret, &enc, expected_info, expected_aad, &ct)?;
    let inner: PlaintextTaskInner = strict_json::from_slice(&plaintext, StrictMode::NoFloats)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    if !is_valid_sha256_hex(&inner.salt_hex) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let salt_vec =
        Zeroizing::new(hex::decode(&inner.salt_hex).map_err(|_| ReasonCode::InputAmbiguous)?);
    let salt_arr = Zeroizing::new(
        <[u8; TASK_COMMITMENT_SALT_BYTES]>::try_from(salt_vec.as_slice())
            .map_err(|_| ReasonCode::InputAmbiguous)?,
    );
    let content_json = Zeroizing::new(standard_decode(&inner.content_json_base64)?);
    if content_json.is_empty() || content_json.len() > MAX_HPKE_CONTENT_BYTES {
        return Err(ReasonCode::InputAmbiguous);
    }

    // Verify commitment over the exact decrypted bytes BEFORE parsing content JSON.
    let recomputed = compute_salted_commitment(&salt_arr, &content_json);
    if !constant_time_eq(recomputed.as_bytes(), expected_commitment_sha256.as_bytes()) {
        return Err(ReasonCode::InputAmbiguous);
    }
    strict_json::from_slice::<Value>(&content_json, StrictMode::FloatsAllowed)
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    Ok(DecryptedTaskPayload {
        salt_32b: salt_arr,
        content_json,
        content_commitment_sha256: recomputed,
    })
}

fn hpke_base_seal_with_ephemeral(
    ephemeral_secret: &[u8; 32],
    recipient_public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 32], Vec<u8>), ReasonCode> {
    if is_all_zero(recipient_public) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let enc = x25519_public_from_secret(ephemeral_secret);
    let dh = x25519_dh(ephemeral_secret, recipient_public)?;
    let shared_secret = hpke_extract_and_expand(&dh, &enc, recipient_public)?;
    let (key, nonce) = hpke_key_schedule_base(&shared_secret, info)?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, key.as_slice()).map_err(|_| ReasonCode::InputAmbiguous)?;
    let sealing_key = LessSafeKey::new(unbound);
    let mut in_out = Zeroizing::new(plaintext.to_vec());
    sealing_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut *in_out,
        )
        .map_err(|_| ReasonCode::InputAmbiguous)?;
    Ok((enc, std::mem::take(&mut *in_out)))
}

fn hpke_base_open(
    recipient_secret: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ReasonCode> {
    if is_all_zero(enc) || ciphertext.len() < 16 {
        return Err(ReasonCode::InputAmbiguous);
    }
    let recipient_public = x25519_public_from_secret(recipient_secret);
    let dh = x25519_dh(recipient_secret, enc)?;
    let shared_secret = hpke_extract_and_expand(&dh, enc, &recipient_public)?;
    let (key, nonce) = hpke_key_schedule_base(&shared_secret, info)?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, key.as_slice()).map_err(|_| ReasonCode::InputAmbiguous)?;
    let opening_key = LessSafeKey::new(unbound);
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let opened_len = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| ReasonCode::InputAmbiguous)?
        .len();
    buf.truncate(opened_len);
    Ok(buf)
}

fn x25519_dh(secret: &[u8; 32], peer_public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ReasonCode> {
    if is_all_zero(peer_public) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let mut shared = Zeroizing::new([0u8; 32]);
    agree(
        &PrivateKey::from_private_key(&X25519, secret).map_err(|_| ReasonCode::InputAmbiguous)?,
        UnparsedPublicKey::new(&X25519, peer_public),
        ReasonCode::InputAmbiguous,
        |b| {
            shared.copy_from_slice(b);
            Ok(())
        },
    )?;
    if is_all_zero(shared.as_ref()) {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(shared)
}

fn hpke_extract_and_expand(
    dh: &[u8; 32],
    enc: &[u8; 32],
    pk_r: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ReasonCode> {
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_r);
    let eae_prk = labeled_extract(b"", KEM_SUITE_ID, b"eae_prk", dh);
    let mut shared = Zeroizing::new([0u8; 32]);
    labeled_expand(
        &eae_prk,
        KEM_SUITE_ID,
        b"shared_secret",
        &kem_context,
        shared.as_mut(),
    )?;
    Ok(shared)
}

type HpkeKeyNonce = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>);

fn hpke_key_schedule_base(
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<HpkeKeyNonce, ReasonCode> {
    let psk_id_hash = labeled_extract(b"", HPKE_SUITE_ID, b"psk_id_hash", b"");
    let info_hash = labeled_extract(b"", HPKE_SUITE_ID, b"info_hash", info);
    let mut ks_context = [0u8; 65];
    ks_context[0] = HPKE_MODE_BASE;
    ks_context[1..33].copy_from_slice(psk_id_hash.as_slice());
    ks_context[33..65].copy_from_slice(info_hash.as_slice());

    let secret = labeled_extract(shared_secret, HPKE_SUITE_ID, b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 12]);
    labeled_expand(&secret, HPKE_SUITE_ID, b"key", &ks_context, key.as_mut())?;
    labeled_expand(
        &secret,
        HPKE_SUITE_ID,
        b"base_nonce",
        &ks_context,
        nonce.as_mut(),
    )?;
    Ok((key, nonce))
}

fn labeled_extract(salt: &[u8], suite_id: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, effective_salt);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(HPKE_VERSION);
    ctx.update(suite_id);
    ctx.update(label);
    ctx.update(ikm);
    let tag = ctx.sign();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

fn labeled_expand(
    prk: &[u8; 32],
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), ReasonCode> {
    let len_u16 = u16::try_from(out.len()).map_err(|_| ReasonCode::InputAmbiguous)?;
    let len_be = len_u16.to_be_bytes();
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let mut prev = Zeroizing::new([0u8; 32]);
    let mut has_prev = false;
    let mut offset = 0usize;
    let mut counter: u8 = 1;
    while offset < out.len() {
        let mut ctx = hmac::Context::with_key(&key);
        if has_prev {
            ctx.update(prev.as_slice());
        }
        ctx.update(&len_be);
        ctx.update(HPKE_VERSION);
        ctx.update(suite_id);
        ctx.update(label);
        ctx.update(info);
        ctx.update(&[counter]);
        let tag = ctx.sign();
        prev.copy_from_slice(tag.as_ref());
        has_prev = true;
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.checked_add(1).ok_or(ReasonCode::InputAmbiguous)?;
    }
    prev.zeroize();
    Ok(())
}

/// Unsigned payload of an offline-verifiable attested inference receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceReceiptPayloadV1 {
    /// Receipt schema version (`ballast.inference-receipt.v1`).
    pub schema_version: String,
    /// Node identifier that executed the inference.
    pub node_id: String,
    /// Monotonic sequence number in the node's receipt ledger (`>= 1`).
    pub seq: u64,
    /// Previous receipt hash (`64` lowercase hex chars, or `None` for genesis `seq == 1`).
    pub previous_receipt_hash: Option<String>,
    /// Model identifier served.
    pub model_id: String,
    /// SHA-256 digest of the prompt/context payload.
    pub request_digest: String,
    /// SHA-256 digest of the completion response payload.
    pub response_digest: String,
    /// Prompt tokens consumed.
    pub prompt_tokens: u64,
    /// Completion tokens generated.
    pub completion_tokens: u64,
    /// Receipt issuance Unix timestamp in seconds.
    pub issued_at_unix: u64,
}

/// Signed attested inference receipt verified before attaching to task evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedInferenceReceiptV1 {
    /// Unsigned receipt payload.
    pub payload: InferenceReceiptPayloadV1,
    /// Lowercase 64-char hex SHA-256 hash of `INFERENCE_RECEIPT_DOMAIN || serde_json::to_vec(&payload)`.
    pub receipt_hash: String,
    /// Standard base64-encoded 64-byte Ed25519 signature over the domain-separated payload bytes.
    pub signature_base64: String,
}

/// Verifies an attested [`SignedInferenceReceiptV1`] offline against `verifying_key` and an
/// optional expected previous ledger head `(expected_seq >= 1, expected_prev_hash)`.
pub fn verify_inference_receipt(
    receipt: &SignedInferenceReceiptV1,
    verifying_key: &VerifyingKey,
    expected_previous: Option<(u64, &str)>,
) -> Result<(), ReasonCode> {
    let p = &receipt.payload;
    if p.schema_version != INFERENCE_RECEIPT_SCHEMA_VERSION
        || !is_valid_id(&p.node_id)
        || p.model_id.is_empty()
        || p.model_id.len() > 256
        || !is_valid_sha256_hex(&p.request_digest)
        || !is_valid_sha256_hex(&p.response_digest)
        || !is_valid_sha256_hex(&receipt.receipt_hash)
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    if p.seq == 0
        || p.seq > MAX_SAFE_JSON_INT
        || p.prompt_tokens > MAX_SAFE_JSON_INT
        || p.completion_tokens > MAX_SAFE_JSON_INT
        || p.issued_at_unix > MAX_SAFE_JSON_INT
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    match expected_previous {
        None => {
            if p.seq != 1 || p.previous_receipt_hash.is_some() {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
        Some((prev_seq, prev_hash)) => {
            if prev_seq == 0 {
                return Err(ReasonCode::InputAmbiguous);
            }
            let expected_seq = prev_seq.checked_add(1).ok_or(ReasonCode::InputAmbiguous)?;
            let actual_prev = p
                .previous_receipt_hash
                .as_deref()
                .ok_or(ReasonCode::InputAmbiguous)?;
            if p.seq != expected_seq
                || !is_valid_sha256_hex(actual_prev)
                || !constant_time_eq(actual_prev.as_bytes(), prev_hash.as_bytes())
            {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
    }

    let payload_json = serde_json::to_vec(p).map_err(|_| ReasonCode::InputAmbiguous)?;
    let mut signing_bytes = Vec::with_capacity(
        INFERENCE_RECEIPT_DOMAIN
            .len()
            .saturating_add(payload_json.len()),
    );
    signing_bytes.extend_from_slice(INFERENCE_RECEIPT_DOMAIN);
    signing_bytes.extend_from_slice(&payload_json);

    let computed_hash = hex::encode(Sha256::digest(&signing_bytes));
    if !constant_time_eq(computed_hash.as_bytes(), receipt.receipt_hash.as_bytes()) {
        return Err(ReasonCode::InputAmbiguous);
    }
    if receipt.signature_base64.len() > 128 {
        return Err(ReasonCode::InputAmbiguous);
    }
    let sig_bytes = standard_decode(&receipt.signature_base64)?;
    let sig_arr =
        <[u8; 64]>::try_from(sig_bytes.as_slice()).map_err(|_| ReasonCode::InputAmbiguous)?;
    if verifying_key.is_weak() {
        return Err(ReasonCode::InputAmbiguous);
    }
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(&signing_bytes, &sig)
        .map_err(|_| ReasonCode::InputAmbiguous)
}

/// Validates a canonical identifier (`1..=128` bytes of `[A-Za-z0-9._-]`).
#[must_use]
pub fn is_valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a single-use challenge (`16..=128` base64url / alphanumeric characters).
#[must_use]
pub fn is_valid_challenge(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validates a strict canonical non-local `https://` DNS origin (rejecting `:443`,
/// single-label hosts, decimal/octal/hex/mixed-base IPv4 literals, and
/// `.localhost`/`.local`/`.internal`/`.arpa`).
#[must_use]
pub fn is_valid_https_origin(origin: &str) -> bool {
    if origin.len() > 128 {
        return false;
    }
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.starts_with('0')
            || port_str.parse::<u16>().map_or(true, |p| p == 0 || p == 443)
        {
            return false;
        }
    }
    if host.is_empty() || host.len() > 118 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for &label in &labels {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return false;
        }
        let first_ok = lb
            .first()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let last_ok = lb
            .last()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !first_ok || !last_ok {
            return false;
        }
        if !lb
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    let Some(&last) = labels.last() else {
        return false;
    };
    let valid_tld = (last.len() >= 2 && last.bytes().all(|b| b.is_ascii_lowercase()))
        || (last.len() > 4 && last.starts_with("xn--"));
    if !valid_tld {
        return false;
    }
    if matches!(last, "localhost" | "local" | "internal" | "arpa") {
        return false;
    }
    true
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official RFC 9180 Base mode known-answer vector (`origrfc-5f503c5`) for
    /// `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM`.
    const SKE_HEX: &str = "179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11";
    const PKE_HEX: &str = "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256";
    const SKR_HEX: &str = "497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d";
    const PKR_HEX: &str = "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c";
    const INFO_HEX: &str = "4f6465206f6e2061204772656369616e2055726e";
    const AAD_HEX: &str = "436f756e742d30";
    const PLAINTEXT_HEX: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const EXPECTED_CT_HEX: &str =
        "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a";

    fn hex32(s: &str) -> [u8; 32] {
        <[u8; 32]>::try_from(hex::decode(s).unwrap().as_slice()).unwrap()
    }

    #[test]
    fn rfc9180_hpke_known_answer_vector_matches_byte_for_byte() {
        let ske = hex32(SKE_HEX);
        let pke = hex32(PKE_HEX);
        let skr = hex32(SKR_HEX);
        let pkr = hex32(PKR_HEX);
        let info = hex::decode(INFO_HEX).unwrap();
        let aad = hex::decode(AAD_HEX).unwrap();
        let pt = hex::decode(PLAINTEXT_HEX).unwrap();
        let expected_ct = hex::decode(EXPECTED_CT_HEX).unwrap();

        assert_eq!(x25519_public_from_secret(&skr), pkr);
        let (enc, ct) = hpke_base_seal_with_ephemeral(&ske, &pkr, &info, &aad, &pt).unwrap();
        assert_eq!(enc, pke);
        assert_eq!(ct, expected_ct);

        let opened = hpke_base_open(&skr, &enc, &info, &aad, &expected_ct).unwrap();
        assert_eq!(opened.as_slice(), pt.as_slice());
        assert!(hpke_base_open(&skr, &enc, &info, b"Count-1", &expected_ct).is_err());
    }

    #[test]
    fn hpke_task_uses_fresh_ephemeral_and_salt_and_binds_context() {
        let skr = [9u8; 32];
        let pkr = x25519_public_from_secret(&skr);
        let content = br#"{"prompt":"inspect cve ticket","attachments":[]}"#;

        let (env1, comm1) = seal_hpke_task(&pkr, b"task-ingress", b"unit-1", content).unwrap();
        let (env2, comm2) = seal_hpke_task(&pkr, b"task-ingress", b"unit-1", content).unwrap();
        assert_ne!(env1.enc_base64, env2.enc_base64);
        assert_ne!(comm1, comm2);

        let decrypted =
            open_and_verify_hpke_task(&skr, &env1, b"task-ingress", b"unit-1", &comm1).unwrap();
        assert_eq!(decrypted.content_json.as_slice(), content);

        // Wrong expected AAD/info or commitment fails closed.
        assert_eq!(
            open_and_verify_hpke_task(&skr, &env1, b"task-ingress", b"unit-2", &comm1).err(),
            Some(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            open_and_verify_hpke_task(&skr, &env1, b"task-ingress", b"unit-1", &"0".repeat(64))
                .err(),
            Some(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn takeover_descriptor_sign_verify_clock_rollback_and_jti_replay_protection() {
        let key = SigningKey::from_bytes(&[17u8; 32]);
        let thumbprint = "b".repeat(64);
        let payload = TakeoverDescriptorPayloadV1 {
            schema_version: TAKEOVER_DESCRIPTOR_SCHEMA_VERSION.to_owned(),
            takeover_request_id: "tk_0123456789abcdef".to_owned(),
            tenant_id: "tenant_1".to_owned(),
            principal_id: "principal_1".to_owned(),
            unit_id: "unit_1".to_owned(),
            enclave_id: "enclave_1".to_owned(),
            relay_aud: "https://relay.vpc.example.com".to_owned(),
            client_key_thumbprint: thumbprint.clone(),
            challenge: "challenge_0123456789abcdef".to_owned(),
            issued_at_unix: 1_800_000_000,
            exp_unix: 1_800_000_060,
            jti: "jti_001".to_owned(),
        };
        let signed = sign_takeover_descriptor(&key, &payload).unwrap();
        let ctx = TakeoverVerificationContext {
            takeover_request_id: payload.takeover_request_id.clone(),
            tenant_id: payload.tenant_id.clone(),
            principal_id: payload.principal_id.clone(),
            unit_id: payload.unit_id.clone(),
            enclave_id: payload.enclave_id.clone(),
            relay_aud: payload.relay_aud.clone(),
            client_key_thumbprint: thumbprint,
            challenge: payload.challenge.clone(),
            now_unix: 1_800_000_010,
        };
        let mut guard = TakeoverJtiGuard::new();
        assert_eq!(
            verify_takeover_descriptor(&signed, &key.verifying_key(), &ctx, &mut guard).unwrap(),
            payload
        );
        // Replay rejected.
        assert_eq!(
            verify_takeover_descriptor(&signed, &key.verifying_key(), &ctx, &mut guard),
            Err(ReasonCode::InputAmbiguous)
        );
        // Rejected expired request still advances high_water_unix, blocking subsequent rollback.
        let mut future_ctx = ctx.clone();
        future_ctx.now_unix = 1_800_000_100;
        assert!(
            verify_takeover_descriptor(&signed, &key.verifying_key(), &future_ctx, &mut guard)
                .is_err()
        );
        let mut fresh_payload = payload;
        fresh_payload.jti = "jti_002".to_owned();
        let signed2 = sign_takeover_descriptor(&key, &fresh_payload).unwrap();
        assert!(
            verify_takeover_descriptor(&signed2, &key.verifying_key(), &ctx, &mut guard).is_err()
        );
    }

    #[test]
    fn inference_receipt_verifies_signature_and_rejects_zero_predecessor() {
        let key = SigningKey::from_bytes(&[23u8; 32]);
        let p1 = InferenceReceiptPayloadV1 {
            schema_version: INFERENCE_RECEIPT_SCHEMA_VERSION.to_owned(),
            node_id: "node-01".to_owned(),
            seq: 1,
            previous_receipt_hash: None,
            model_id: "llama-3.3-70b".to_owned(),
            request_digest: "a".repeat(64),
            response_digest: "b".repeat(64),
            prompt_tokens: 120,
            completion_tokens: 45,
            issued_at_unix: 1_800_000_000,
        };
        let r1 = sign_test_receipt(&key, p1);
        assert!(verify_inference_receipt(&r1, &key.verifying_key(), None).is_ok());

        let p2 = InferenceReceiptPayloadV1 {
            schema_version: INFERENCE_RECEIPT_SCHEMA_VERSION.to_owned(),
            node_id: "node-01".to_owned(),
            seq: 2,
            previous_receipt_hash: Some(r1.receipt_hash.clone()),
            model_id: "llama-3.3-70b".to_owned(),
            request_digest: "c".repeat(64),
            response_digest: "d".repeat(64),
            prompt_tokens: 80,
            completion_tokens: 30,
            issued_at_unix: 1_800_000_005,
        };
        let r2 = sign_test_receipt(&key, p2);
        assert!(
            verify_inference_receipt(&r2, &key.verifying_key(), Some((1, &r1.receipt_hash)))
                .is_ok()
        );
        assert!(verify_inference_receipt(&r2, &key.verifying_key(), None).is_err());
        assert!(
            verify_inference_receipt(&r1, &key.verifying_key(), Some((0, &"0".repeat(64))))
                .is_err()
        );
    }

    #[test]
    fn origin_validator_rejects_hex_and_mixed_base_ipv4() {
        assert!(is_valid_https_origin("https://relay.vpc.example.com"));
        assert!(!is_valid_https_origin("https://127.0.0.1"));
        assert!(!is_valid_https_origin("https://127.0.0.0x1"));
        assert!(!is_valid_https_origin("https://0x7f.0x0.0x0.0x1"));
        assert!(!is_valid_https_origin("https://relay.vpc.example.com:443"));
    }

    fn sign_test_receipt(
        key: &SigningKey,
        payload: InferenceReceiptPayloadV1,
    ) -> SignedInferenceReceiptV1 {
        let json = serde_json::to_vec(&payload).unwrap();
        let mut msg = Vec::with_capacity(INFERENCE_RECEIPT_DOMAIN.len() + json.len());
        msg.extend_from_slice(INFERENCE_RECEIPT_DOMAIN);
        msg.extend_from_slice(&json);
        let receipt_hash = hex::encode(Sha256::digest(&msg));
        let sig = key.sign(&msg);
        SignedInferenceReceiptV1 {
            payload,
            receipt_hash,
            signature_base64: standard_encode(&sig.to_bytes()),
        }
    }
}
