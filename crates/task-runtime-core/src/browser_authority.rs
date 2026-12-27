//! Customer-local browser mutation authority, single-use verified hardware-assertion
//! binding, exclusive human takeover reservation/redemption state machine, and
//! authenticated enclave-destruction confirmation.

use std::collections::HashMap;
use std::fmt;

use crate::ed25519::{Signature, Signer as _, SigningKey, VerifyingKey};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::base64::{standard_decode, standard_encode};
use crate::reason::ReasonCode;
use crate::workspace_coord::{
    is_valid_https_origin, sign_takeover_descriptor, verify_takeover_descriptor,
    SignedTakeoverDescriptorV1, TakeoverDescriptorPayloadV1, TakeoverJtiGuard,
    TakeoverVerificationContext, MAX_JTI_CACHE_ENTRIES, MAX_TAKEOVER_TTL_SECS,
    TAKEOVER_DESCRIPTOR_SCHEMA_VERSION,
};

/// Domain separator for versioned V1 held-request browser mutation commitments.
pub const MUTATION_COMMITMENT_DOMAIN_V1: &[u8] = b"ne:browser-mutation-commitment:v1\0";

/// Domain separator for supervisor viewport lease tokens.
pub const TAKEOVER_LEASE_TOKEN_DOMAIN: &[u8] = b"oags:takeover-lease-token:v1\0";

/// Domain separator for verified hardware approval assertions (FIDO2/PIV-CAC).
pub const HARDWARE_ASSERTION_DOMAIN_V1: &[u8] = b"oags:browser-hw-assertion:v1\0";

/// Domain separator for supervisor-signed enclave destruction confirmations.
pub const ENCLAVE_DESTROYED_DOMAIN_V1: &[u8] = b"oags:enclave-destroyed:v1\0";

/// Dedicated guest vsock port for typed browser tool RPCs.
pub const BROWSER_TOOL_VSOCK_PORT: u32 = 54;

/// Fixed static side-effect classification of canonical browser tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalBrowserToolClass {
    /// Read-only navigation, observation, or page-local interaction.
    Read,
    /// Network-mutating submission or upload requiring single-use hardware held-request approval.
    MutatingSideEffect,
}

/// Classify a canonical browser tool name statically.
#[must_use]
pub fn classify_canonical_browser_tool(tool: &str) -> Option<CanonicalBrowserToolClass> {
    match tool {
        "browser_navigate" | "browser_snapshot" | "browser_screenshot" | "browser_scroll"
        | "browser_wait" | "browser_click" | "browser_fill" => {
            Some(CanonicalBrowserToolClass::Read)
        }
        "browser_submit" | "browser_upload" => Some(CanonicalBrowserToolClass::MutatingSideEffect),
        _ => None,
    }
}

/// Fail-closed canonical URL path normalizer (matches `ne_protocol::browser_tool::normalize_canonical_path`).
pub fn normalize_canonical_path(raw: &str) -> Result<String, ReasonCode> {
    if raw.is_empty() || !raw.starts_with('/') || raw.len() > 2048 {
        return Err(ReasonCode::InputAmbiguous);
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !(0x21..0x7f).contains(&b) {
            return Err(ReasonCode::InputAmbiguous);
        }
        match b {
            b'?' | b'#' | b'\\' | b';' => return Err(ReasonCode::InputAmbiguous),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return Err(ReasonCode::InputAmbiguous);
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(ReasonCode::InputAmbiguous);
                }
                let v1 = decode_upper_hex(bytes[i + 1]).ok_or(ReasonCode::InputAmbiguous)?;
                let v2 = decode_upper_hex(bytes[i + 2]).ok_or(ReasonCode::InputAmbiguous)?;
                let decoded = (v1 << 4) | v2;
                if decoded < 0x20
                    || decoded == 0x7f
                    || decoded == b'%'
                    || decoded == b'/'
                    || decoded == b'\\'
                    || decoded == b';'
                {
                    return Err(ReasonCode::InputAmbiguous);
                }
                if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                    return Err(ReasonCode::InputAmbiguous);
                }
                i += 3;
                continue;
            }
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b'='
            | b':'
            | b'@'
            | b'/' => {}
            _ => return Err(ReasonCode::InputAmbiguous),
        }
        i += 1;
    }
    for segment in raw.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err(ReasonCode::InputAmbiguous);
        }
    }
    Ok(raw.to_owned())
}

/// Purpose bound into a verified hardware approval assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareAssertionPurpose {
    /// Approval of one held browser mutation capture.
    HeldMutationApproval,
    /// Authorization of one exclusive browser takeover reservation.
    TakeoverReservation,
}

impl HardwareAssertionPurpose {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::HeldMutationApproval => b"held_mutation",
            Self::TakeoverReservation => b"takeover_reservation",
        }
    }
}

/// Unverified hardware assertion payload presented by an operator client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareAssertionEnvelope {
    /// Bound purpose.
    pub purpose: HardwareAssertionPurpose,
    /// Principal identifier whose enrolled credential signed the assertion.
    pub principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Target identifier (`capture_id` for mutation approvals, `takeover_request_id` for takeover).
    pub target_id: String,
    /// Single-use unpredictable challenge.
    pub challenge: String,
    /// Assertion expiry Unix timestamp (seconds).
    pub exp_unix: u64,
    /// User-verification flag attested by the authenticator (`UV=1` required).
    pub user_verified: bool,
    /// Base64-encoded 64-byte Ed25519 hardware signature over [`HardwareAssertionEnvelope::signing_bytes`].
    pub signature_base64: String,
}

impl HardwareAssertionEnvelope {
    /// Canonical domain-separated signing message.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(HARDWARE_ASSERTION_DOMAIN_V1);
        push_lp(&mut msg, self.purpose.tag());
        push_lp(&mut msg, self.principal_id.as_bytes());
        push_lp(&mut msg, self.unit_id.as_bytes());
        push_lp(&mut msg, self.target_id.as_bytes());
        push_lp(&mut msg, self.challenge.as_bytes());
        msg.extend_from_slice(&self.exp_unix.to_be_bytes());
        msg.push(u8::from(self.user_verified));
        msg
    }
}

/// Sealed proof token constructible ONLY by [`verify_hardware_assertion`] after strict
/// cryptographic verification against the principal's enrolled verifying key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHardwareAssertion {
    purpose: HardwareAssertionPurpose,
    principal_id: String,
    unit_id: String,
    target_id: String,
    challenge: String,
    exp_unix: u64,
}

impl VerifiedHardwareAssertion {
    /// Verified principal identifier.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Verified challenge string.
    #[must_use]
    pub fn challenge(&self) -> &str {
        &self.challenge
    }
}

/// Strictly verify a hardware approval assertion against `enrolled_verifying_key` at `now_unix`.
/// Requires `user_verified == true`, non-expired `exp_unix > now_unix`, and strict Ed25519 verification.
pub fn verify_hardware_assertion(
    envelope: &HardwareAssertionEnvelope,
    enrolled_verifying_key: &VerifyingKey,
    now_unix: u64,
) -> Result<VerifiedHardwareAssertion, ReasonCode> {
    if !envelope.user_verified
        || envelope.principal_id.is_empty()
        || envelope.unit_id.is_empty()
        || envelope.target_id.is_empty()
        || envelope.challenge.len() < 16
        || now_unix >= envelope.exp_unix
    {
        return Err(ReasonCode::ApprovalRequired);
    }
    let sig_bytes =
        standard_decode(&envelope.signature_base64).map_err(|_| ReasonCode::ApprovalRequired)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| ReasonCode::ApprovalRequired)?;
    let msg = envelope.signing_bytes();
    enrolled_verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| ReasonCode::ApprovalDigestMismatch)?;
    Ok(VerifiedHardwareAssertion {
        purpose: envelope.purpose,
        principal_id: envelope.principal_id.clone(),
        unit_id: envelope.unit_id.clone(),
        target_id: envelope.target_id.clone(),
        challenge: envelope.challenge.clone(),
        exp_unix: envelope.exp_unix,
    })
}

/// Supervisor-signed confirmation that a human-only takeover enclave was destroyed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclaveDestroyedConfirmation {
    /// Work unit identifier.
    pub unit_id: String,
    /// Destroyed enclave identifier.
    pub enclave_id: String,
    /// Monotonic lease generation bound to the teardown.
    pub lease_generation: u64,
    /// Base64-encoded 64-byte Ed25519 signature from `ne-supervisor`.
    pub signature_base64: String,
}

impl EnclaveDestroyedConfirmation {
    /// Canonical domain-separated signing message for enclave destruction confirmation.
    #[must_use]
    pub fn signing_bytes(unit_id: &str, enclave_id: &str, lease_generation: u64) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(ENCLAVE_DESTROYED_DOMAIN_V1);
        push_lp(&mut msg, unit_id.as_bytes());
        push_lp(&mut msg, enclave_id.as_bytes());
        msg.extend_from_slice(&lease_generation.to_be_bytes());
        msg
    }
}

/// Canonical inputs to the versioned V1 held-request browser mutation commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationCommitmentInputV1 {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Enclave identifier.
    pub enclave_id: String,
    /// Fresh 128-bit random capture identifier generated by the egress proxy.
    pub capture_id: String,
    /// Unix expiry timestamp (seconds).
    pub expires_at_unix: u64,
    /// HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Canonical non-local `https://` origin.
    pub canonical_origin: String,
    /// Exact canonical URL path.
    pub exact_canonical_path: String,
    /// Lowercase 64-char hex SHA-256 of the canonical query string.
    pub canonical_query_sha256: String,
    /// Parsed MIME content type.
    pub content_type: String,
    /// Lowercase 64-char hex SHA-256 of allowlisted headers.
    pub allowlisted_headers_sha256: String,
    /// Optional host credential rule identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_credential_id: Option<String>,
    /// Lowercase 64-char hex SHA-256 of the held request body bytes.
    pub body_sha256: String,
    /// Optional lowercase 64-char hex SHA-256 of verified uploaded file part bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_upload_part_sha256: Option<String>,
}

/// Compute the deterministic V1 SHA-256 hex commitment matching `ne-protocol`.
pub fn compute_mutation_commitment_v1_hex(
    input: &MutationCommitmentInputV1,
) -> Result<String, ReasonCode> {
    if input.workspace_id.is_empty()
        || input.enclave_id.is_empty()
        || input.capture_id.is_empty()
        || input.method.is_empty()
        || input.content_type.is_empty()
        || !is_valid_https_origin(&input.canonical_origin)
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let normalized = normalize_canonical_path(&input.exact_canonical_path)?;
    if normalized != input.exact_canonical_path {
        return Err(ReasonCode::InputAmbiguous);
    }
    if !is_sha256_hex(&input.canonical_query_sha256)
        || !is_sha256_hex(&input.allowlisted_headers_sha256)
        || !is_sha256_hex(&input.body_sha256)
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    if let Some(u) = &input.verified_upload_part_sha256 {
        if !is_sha256_hex(u) {
            return Err(ReasonCode::InputAmbiguous);
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(MUTATION_COMMITMENT_DOMAIN_V1);
    update_lp(&mut hasher, input.workspace_id.as_bytes())?;
    update_lp(&mut hasher, input.enclave_id.as_bytes())?;
    update_lp(&mut hasher, input.capture_id.as_bytes())?;
    hasher.update(input.expires_at_unix.to_be_bytes());
    update_lp(&mut hasher, input.method.as_bytes())?;
    update_lp(&mut hasher, input.canonical_origin.as_bytes())?;
    update_lp(&mut hasher, input.exact_canonical_path.as_bytes())?;
    update_lp(&mut hasher, input.canonical_query_sha256.as_bytes())?;
    update_lp(&mut hasher, input.content_type.as_bytes())?;
    update_lp(&mut hasher, input.allowlisted_headers_sha256.as_bytes())?;
    update_opt_lp(&mut hasher, input.selected_credential_id.as_deref())?;
    update_lp(&mut hasher, input.body_sha256.as_bytes())?;
    update_opt_lp(&mut hasher, input.verified_upload_part_sha256.as_deref())?;
    Ok(hex::encode(hasher.finalize()))
}

/// Pending single-use FIDO2 WebAuthn challenge bound to one held browser mutation capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMutationChallenge {
    /// Approval correlation identifier.
    pub approval_id: String,
    /// Fresh 128-bit proxy capture identifier.
    pub capture_id: String,
    /// Versioned V1 canonical commitment hex.
    pub commitment_v1_hex: String,
    /// Authorized approver principal identifier.
    pub authorized_principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Fresh unpredictable 256-bit hex WebAuthn challenge.
    pub challenge_hex: String,
    /// Unix expiry timestamp (seconds).
    pub expires_at_unix: u64,
}

/// Inputs for minting a single-use FIDO2 WebAuthn challenge for a held browser mutation.
#[derive(Clone, Debug)]
pub struct IssueMutationChallengeRequest {
    /// Approval correlation identifier.
    pub approval_id: String,
    /// Fresh 128-bit proxy capture identifier.
    pub capture_id: String,
    /// Versioned V1 canonical commitment hex.
    pub commitment_v1_hex: String,
    /// Authorized approver principal identifier.
    pub authorized_principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Held capture expiry Unix timestamp (seconds).
    pub expires_at_unix: u64,
    /// Current Unix timestamp (seconds).
    pub now_unix: u64,
}

/// Single-use held-request FIDO2 challenge & per-`approval_id` principal authorization store.
#[derive(Debug, Default)]
pub struct HeldMutationChallengeStore {
    by_capture: HashMap<String, PendingMutationChallenge>,
    by_approval: HashMap<String, String>,
}

impl HeldMutationChallengeStore {
    /// Mint a fresh unpredictable challenge bound to `(capture_id, commitment_v1_hex, principal, unit)`.
    pub fn issue_challenge(
        &mut self,
        req: IssueMutationChallengeRequest,
    ) -> Result<PendingMutationChallenge, ReasonCode> {
        if req.approval_id.is_empty()
            || req.capture_id.is_empty()
            || !is_sha256_hex(&req.commitment_v1_hex)
            || req.authorized_principal_id.is_empty()
            || req.unit_id.is_empty()
            || req.expires_at_unix <= req.now_unix
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.prune_expired(req.now_unix);
        if self.by_capture.contains_key(&req.capture_id)
            || self.by_approval.contains_key(&req.approval_id)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        let challenge_hex = random_hex(32)?;
        let record = PendingMutationChallenge {
            approval_id: req.approval_id.clone(),
            capture_id: req.capture_id.clone(),
            commitment_v1_hex: req.commitment_v1_hex,
            authorized_principal_id: req.authorized_principal_id,
            unit_id: req.unit_id,
            challenge_hex,
            expires_at_unix: req.expires_at_unix,
        };
        self.by_approval
            .insert(req.approval_id, req.capture_id.clone());
        self.by_capture.insert(req.capture_id, record.clone());
        Ok(record)
    }

    /// Check whether `principal_id` is authorized to view Class X details for `approval_id`.
    #[must_use]
    pub fn authorize_approval_viewer(
        &self,
        approval_id: &str,
        principal_id: &str,
        now_unix: u64,
    ) -> Option<&PendingMutationChallenge> {
        let capture_id = self.by_approval.get(approval_id)?;
        let rec = self.by_capture.get(capture_id)?;
        if now_unix >= rec.expires_at_unix {
            return None;
        }
        if constant_time_eq(
            rec.authorized_principal_id.as_bytes(),
            principal_id.as_bytes(),
        ) {
            Some(rec)
        } else {
            None
        }
    }

    /// Validate a [`VerifiedHardwareAssertion`] BEFORE atomically consuming the single-use
    /// challenge for `(capture_id, commitment_v1_hex)`. A failed attempt never destroys a
    /// valid unexpired challenge; expired records are pruned separately.
    pub fn consume_challenge(
        &mut self,
        capture_id: &str,
        commitment_v1_hex: &str,
        unit_id: &str,
        assertion: &VerifiedHardwareAssertion,
        now_unix: u64,
    ) -> Result<PendingMutationChallenge, ReasonCode> {
        self.prune_expired(now_unix);
        let Some(rec) = self.by_capture.get(capture_id) else {
            return Err(ReasonCode::ApprovalConsumed);
        };
        if assertion.purpose != HardwareAssertionPurpose::HeldMutationApproval
            || assertion.target_id != capture_id
            || assertion.unit_id != unit_id
            || now_unix >= assertion.exp_unix
            || now_unix >= rec.expires_at_unix
            || !constant_time_eq(
                rec.commitment_v1_hex.as_bytes(),
                commitment_v1_hex.as_bytes(),
            )
            || !constant_time_eq(
                rec.authorized_principal_id.as_bytes(),
                assertion.principal_id.as_bytes(),
            )
            || rec.unit_id != unit_id
            || !constant_time_eq(rec.challenge_hex.as_bytes(), assertion.challenge.as_bytes())
        {
            return Err(ReasonCode::ApprovalDigestMismatch);
        }
        let consumed = self
            .by_capture
            .remove(capture_id)
            .ok_or(ReasonCode::ApprovalConsumed)?;
        self.by_approval.remove(&consumed.approval_id);
        Ok(consumed)
    }

    /// Prune expired pending challenges.
    pub fn prune_expired(&mut self, now_unix: u64) {
        let expired: Vec<(String, String)> = self
            .by_capture
            .iter()
            .filter(|(_, r)| now_unix >= r.expires_at_unix)
            .map(|(cid, r)| (cid.clone(), r.approval_id.clone()))
            .collect();
        for (cid, aid) in expired {
            self.by_capture.remove(&cid);
            self.by_approval.remove(&aid);
        }
    }
}

/// Signed lease token issued by `task-runtime` to the VPC relay for `/run/ne-supervisor/viewport.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeoverLeaseTokenV1 {
    /// Target live enclave workspace identifier.
    pub enclave_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Single-use takeover descriptor `jti`.
    pub jti: String,
    /// Lease expiry Unix timestamp (seconds).
    pub exp_unix: u64,
    /// Base64 Ed25519 signature over `TAKEOVER_LEASE_TOKEN_DOMAIN`.
    pub signature_base64: String,
}

/// Exclusive human takeover lifecycle state for one work unit.
#[derive(Clone, PartialEq, Eq)]
pub enum TakeoverUnitState {
    /// Normal unattended agent operation.
    Idle,
    /// Exclusive reservation acquired; agent tools fenced; awaiting single-use `jti` redemption.
    Reserved {
        /// Monotonic lease generation.
        lease_generation: u64,
        /// Takeover request correlation identifier.
        takeover_request_id: String,
        /// Authorized operator principal identifier.
        principal_id: String,
        /// Fresh human-only enclave identifier.
        enclave_id: String,
        /// Single-use descriptor `jti`.
        jti: String,
        /// Operator hardware challenge.
        challenge: String,
        /// Local deadline (`issued_at + 60s`).
        reservation_deadline_unix: u64,
        /// Descriptor expiry Unix timestamp.
        exp_unix: u64,
    },
    /// Active human takeover session.
    Active {
        /// Monotonic lease generation.
        lease_generation: u64,
        /// Takeover request correlation identifier.
        takeover_request_id: String,
        /// Authorized operator principal identifier.
        principal_id: String,
        /// Fresh human-only enclave identifier.
        enclave_id: String,
        /// Consumed descriptor `jti`.
        jti: String,
        /// Lease expiry Unix timestamp.
        exp_unix: u64,
    },
    /// Unconditional teardown required before any subsequent agent dispatch may resume.
    TornDown {
        /// Monotonic lease generation bound to the destroyed enclave.
        lease_generation: u64,
        /// Enclave identifier that must be destroyed before resetting to `Idle`.
        enclave_id: String,
    },
}

impl fmt::Debug for TakeoverUnitState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => f.write_str("Idle"),
            Self::Reserved {
                lease_generation,
                takeover_request_id,
                enclave_id,
                ..
            } => f
                .debug_struct("Reserved")
                .field("lease_generation", lease_generation)
                .field("takeover_request_id", takeover_request_id)
                .field("enclave_id", enclave_id)
                .finish_non_exhaustive(),
            Self::Active {
                lease_generation,
                takeover_request_id,
                enclave_id,
                exp_unix,
                ..
            } => f
                .debug_struct("Active")
                .field("lease_generation", lease_generation)
                .field("takeover_request_id", takeover_request_id)
                .field("enclave_id", enclave_id)
                .field("exp_unix", exp_unix)
                .finish_non_exhaustive(),
            Self::TornDown {
                lease_generation,
                enclave_id,
            } => f
                .debug_struct("TornDown")
                .field("lease_generation", lease_generation)
                .field("enclave_id", enclave_id)
                .finish(),
        }
    }
}

/// Relay-facing redemption response containing ONLY lease metadata and the signed lease token
/// (NEVER exposes `human_intent_secret` to the VPC relay).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayLeaseResponse {
    /// Signed lease token for `/run/ne-supervisor/viewport.sock`.
    pub lease_token: TakeoverLeaseTokenV1,
    /// Correlation identifier of the takeover request.
    pub takeover_request_id: String,
    /// Fresh human-only enclave identifier.
    pub enclave_id: String,
    /// Lease expiry Unix timestamp.
    pub exp_unix: u64,
}

/// Local supervisor/privacy-router lease control payload carrying the redacted `human_intent_secret`.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalSupervisorLeaseUpdate {
    /// Target enclave identifier.
    pub enclave_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Consumed descriptor `jti`.
    pub jti: String,
    /// Lease expiry Unix timestamp.
    pub exp_unix: u64,
    human_intent_secret: String,
}

impl LocalSupervisorLeaseUpdate {
    /// Borrow the lease-scoped `human_intent_secret` strictly for sending to local `ne-supervisor`
    /// and `ne-privacy-router` over `0o700` UDS.
    #[must_use]
    pub fn human_intent_secret(&self) -> &str {
        &self.human_intent_secret
    }
}

impl fmt::Debug for LocalSupervisorLeaseUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSupervisorLeaseUpdate")
            .field("enclave_id", &self.enclave_id)
            .field("unit_id", &self.unit_id)
            .field("takeover_request_id", &self.takeover_request_id)
            .field("exp_unix", &self.exp_unix)
            .field("human_intent_secret", &"[REDACTED]")
            .finish()
    }
}

/// Single customer-local authority managing exclusive takeover reservations, verified hardware
/// challenge consumption, single-use `jti` redemption, lease-token signing, and authenticated
/// enclave destruction confirmation.
#[derive(Debug, Default)]
pub struct TakeoverAuthorityManager {
    next_generation: u64,
    units: HashMap<String, TakeoverUnitState>,
    consumed_hardware_challenges: HashMap<String, u64>,
    jti_guard: TakeoverJtiGuard,
}

/// Inputs for acquiring an exclusive takeover reservation and signing a 60s descriptor.
#[derive(Clone, Debug)]
pub struct ReserveTakeoverRequest {
    /// Tenant identifier.
    pub tenant_id: String,
    /// Authorized operator principal identifier.
    pub principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Fresh human-only enclave identifier provisioned with an empty `tmpfs` profile.
    pub fresh_enclave_id: String,
    /// Canonical `https://` VPC relay audience origin.
    pub relay_aud: String,
    /// Enrolled operator mTLS client certificate SHA-256 thumbprint.
    pub client_key_thumbprint: String,
    /// Takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Current Unix timestamp (seconds).
    pub now_unix: u64,
    /// Requested TTL in seconds (`1..=60`).
    pub ttl_secs: u64,
}

impl TakeoverAuthorityManager {
    /// Return whether agent tool dispatch is currently fenced for `unit_id`.
    #[must_use]
    pub fn is_agent_fenced(&self, unit_id: &str) -> bool {
        !matches!(
            self.units.get(unit_id),
            None | Some(TakeoverUnitState::Idle)
        )
    }

    /// Return the current takeover state for `unit_id`.
    #[must_use]
    pub fn unit_state(&self, unit_id: &str) -> Option<&TakeoverUnitState> {
        self.units.get(unit_id)
    }

    /// Acquire an exclusive takeover reservation after strictly verifying `assertion`, prepare
    /// fallible outputs BEFORE committing state, and atomically record the bounded hardware
    /// challenge replay entry.
    pub fn reserve_and_sign(
        &mut self,
        req: &ReserveTakeoverRequest,
        assertion: &VerifiedHardwareAssertion,
        signing_key: &SigningKey,
    ) -> Result<SignedTakeoverDescriptorV1, ReasonCode> {
        self.reap_expired_leases(req.now_unix);
        self.prune_consumed_challenges(req.now_unix);

        if self.is_agent_fenced(&req.unit_id) {
            return Err(ReasonCode::AuthRoleDenied);
        }
        if req.ttl_secs == 0 || req.ttl_secs > MAX_TAKEOVER_TTL_SECS {
            return Err(ReasonCode::InputAmbiguous);
        }
        if assertion.purpose != HardwareAssertionPurpose::TakeoverReservation
            || assertion.principal_id != req.principal_id
            || assertion.unit_id != req.unit_id
            || assertion.target_id != req.takeover_request_id
            || req.now_unix >= assertion.exp_unix
        {
            return Err(ReasonCode::ApprovalDigestMismatch);
        }
        if self
            .consumed_hardware_challenges
            .contains_key(&assertion.challenge)
        {
            return Err(ReasonCode::ApprovalConsumed);
        }
        if self.consumed_hardware_challenges.len() >= MAX_JTI_CACHE_ENTRIES {
            return Err(ReasonCode::DependencyUnavailable);
        }

        // Prepare all fallible outputs BEFORE mutating manager state.
        let jti = format!("jti_{}", random_hex(16)?);
        let exp_unix = req.now_unix.saturating_add(req.ttl_secs);
        let payload = TakeoverDescriptorPayloadV1 {
            schema_version: TAKEOVER_DESCRIPTOR_SCHEMA_VERSION.to_owned(),
            takeover_request_id: req.takeover_request_id.clone(),
            tenant_id: req.tenant_id.clone(),
            principal_id: req.principal_id.clone(),
            unit_id: req.unit_id.clone(),
            enclave_id: req.fresh_enclave_id.clone(),
            relay_aud: req.relay_aud.clone(),
            client_key_thumbprint: req.client_key_thumbprint.clone(),
            challenge: assertion.challenge.clone(),
            issued_at_unix: req.now_unix,
            exp_unix,
            jti: jti.clone(),
        };
        let signed = sign_takeover_descriptor(signing_key, &payload)?;

        // Commit state atomically.
        self.next_generation = self.next_generation.saturating_add(1);
        let lease_generation = self.next_generation;
        self.consumed_hardware_challenges
            .insert(assertion.challenge.clone(), assertion.exp_unix);
        self.units.insert(
            req.unit_id.clone(),
            TakeoverUnitState::Reserved {
                lease_generation,
                takeover_request_id: req.takeover_request_id.clone(),
                principal_id: req.principal_id.clone(),
                enclave_id: req.fresh_enclave_id.clone(),
                jti,
                challenge: assertion.challenge.clone(),
                reservation_deadline_unix: exp_unix,
                exp_unix,
            },
        );
        Ok(signed)
    }

    /// Single customer-local authority redemption called by the VPC relay.
    /// Returns a relay-safe [`RelayLeaseResponse`] (without `human_intent_secret`) alongside a
    /// separate [`LocalSupervisorLeaseUpdate`] strictly for local `ne-supervisor`/`ne-privacy-router`.
    pub fn redeem_descriptor(
        &mut self,
        descriptor: &SignedTakeoverDescriptorV1,
        ctx: &TakeoverVerificationContext,
        signing_key: &SigningKey,
        lease_duration_secs: u64,
    ) -> Result<(RelayLeaseResponse, LocalSupervisorLeaseUpdate), ReasonCode> {
        self.reap_expired_leases(ctx.now_unix);
        if lease_duration_secs == 0 || lease_duration_secs > 900 {
            return Err(ReasonCode::InputAmbiguous);
        }
        let Some(TakeoverUnitState::Reserved {
            lease_generation,
            takeover_request_id,
            principal_id,
            enclave_id,
            jti,
            challenge,
            reservation_deadline_unix,
            ..
        }) = self.units.get(&ctx.unit_id).cloned()
        else {
            return Err(ReasonCode::AuthRoleDenied);
        };
        if ctx.now_unix >= reservation_deadline_unix {
            self.units.insert(
                ctx.unit_id.clone(),
                TakeoverUnitState::TornDown {
                    lease_generation,
                    enclave_id,
                },
            );
            return Err(ReasonCode::ApprovalExpired);
        }

        let verifying_key = signing_key.verifying_key();
        let verified =
            verify_takeover_descriptor(descriptor, &verifying_key, ctx, &mut self.jti_guard)?;
        if verified.takeover_request_id != takeover_request_id
            || verified.principal_id != principal_id
            || verified.enclave_id != enclave_id
            || verified.jti != jti
            || verified.challenge != challenge
        {
            return Err(ReasonCode::ApprovalDigestMismatch);
        }

        let human_intent_secret = random_hex(16)?;
        let lease_exp = ctx.now_unix.saturating_add(lease_duration_secs);
        let lease_token = sign_lease_token(signing_key, &enclave_id, &ctx.unit_id, &jti, lease_exp);

        self.units.insert(
            ctx.unit_id.clone(),
            TakeoverUnitState::Active {
                lease_generation,
                takeover_request_id: takeover_request_id.clone(),
                principal_id,
                enclave_id: enclave_id.clone(),
                jti: jti.clone(),
                exp_unix: lease_exp,
            },
        );
        let relay_resp = RelayLeaseResponse {
            lease_token,
            takeover_request_id: takeover_request_id.clone(),
            enclave_id: enclave_id.clone(),
            exp_unix: lease_exp,
        };
        let supervisor_update = LocalSupervisorLeaseUpdate {
            enclave_id,
            unit_id: ctx.unit_id.clone(),
            takeover_request_id,
            jti,
            exp_unix: lease_exp,
            human_intent_secret,
        };
        Ok((relay_resp, supervisor_update))
    }

    /// Reap BOTH expired `Reserved` (past `reservation_deadline_unix`) AND expired `Active`
    /// (past `exp_unix`) leases unconditionally into `TornDown`.
    pub fn reap_expired_leases(&mut self, now_unix: u64) -> Vec<(String, String)> {
        let mut expired = Vec::new();
        for (unit_id, state) in &mut self.units {
            match state {
                TakeoverUnitState::Reserved {
                    lease_generation,
                    enclave_id,
                    reservation_deadline_unix,
                    ..
                } if now_unix >= *reservation_deadline_unix => {
                    let enc = enclave_id.clone();
                    let gen = *lease_generation;
                    *state = TakeoverUnitState::TornDown {
                        lease_generation: gen,
                        enclave_id: enc.clone(),
                    };
                    expired.push((unit_id.clone(), enc));
                }
                TakeoverUnitState::Active {
                    lease_generation,
                    enclave_id,
                    exp_unix,
                    ..
                } if now_unix >= *exp_unix => {
                    let enc = enclave_id.clone();
                    let gen = *lease_generation;
                    *state = TakeoverUnitState::TornDown {
                        lease_generation: gen,
                        enclave_id: enc.clone(),
                    };
                    expired.push((unit_id.clone(), enc));
                }
                _ => {}
            }
        }
        expired
    }

    /// Unconditionally terminate any `Reserved` or `Active` takeover into `TornDown`.
    pub fn end_takeover(&mut self, unit_id: &str) -> Option<(String, u64)> {
        let state = self.units.get(unit_id)?;
        let (enclave_id, lease_generation) = match state {
            TakeoverUnitState::Reserved {
                enclave_id,
                lease_generation,
                ..
            }
            | TakeoverUnitState::Active {
                enclave_id,
                lease_generation,
                ..
            }
            | TakeoverUnitState::TornDown {
                enclave_id,
                lease_generation,
            } => (enclave_id.clone(), *lease_generation),
            TakeoverUnitState::Idle => return None,
        };
        self.units.insert(
            unit_id.to_owned(),
            TakeoverUnitState::TornDown {
                lease_generation,
                enclave_id: enclave_id.clone(),
            },
        );
        Some((enclave_id, lease_generation))
    }

    /// Clear `TornDown -> Idle` ONLY upon verifying an authenticated supervisor-signed
    /// [`EnclaveDestroyedConfirmation`] bound to `(unit_id, enclave_id, lease_generation)`.
    pub fn confirm_enclave_destroyed(
        &mut self,
        confirmation: &EnclaveDestroyedConfirmation,
        supervisor_verifying_key: &VerifyingKey,
    ) -> Result<(), ReasonCode> {
        let Some(TakeoverUnitState::TornDown {
            lease_generation,
            enclave_id,
        }) = self.units.get(&confirmation.unit_id)
        else {
            return Err(ReasonCode::AuthRoleDenied);
        };
        if enclave_id != &confirmation.enclave_id
            || *lease_generation != confirmation.lease_generation
        {
            return Err(ReasonCode::ApprovalDigestMismatch);
        }
        let sig_bytes = standard_decode(&confirmation.signature_base64)
            .map_err(|_| ReasonCode::ApprovalDigestMismatch)?;
        let sig =
            Signature::from_slice(&sig_bytes).map_err(|_| ReasonCode::ApprovalDigestMismatch)?;
        let msg = EnclaveDestroyedConfirmation::signing_bytes(
            &confirmation.unit_id,
            &confirmation.enclave_id,
            confirmation.lease_generation,
        );
        supervisor_verifying_key
            .verify_strict(&msg, &sig)
            .map_err(|_| ReasonCode::ApprovalDigestMismatch)?;
        self.units
            .insert(confirmation.unit_id.clone(), TakeoverUnitState::Idle);
        Ok(())
    }

    fn prune_consumed_challenges(&mut self, now_unix: u64) {
        self.consumed_hardware_challenges
            .retain(|_, exp| now_unix < *exp);
    }
}

fn sign_lease_token(
    signing_key: &SigningKey,
    enclave_id: &str,
    unit_id: &str,
    jti: &str,
    exp_unix: u64,
) -> TakeoverLeaseTokenV1 {
    let mut msg = Vec::with_capacity(
        TAKEOVER_LEASE_TOKEN_DOMAIN.len() + enclave_id.len() + unit_id.len() + jti.len() + 24,
    );
    msg.extend_from_slice(TAKEOVER_LEASE_TOKEN_DOMAIN);
    for field in [enclave_id.as_bytes(), unit_id.as_bytes(), jti.as_bytes()] {
        push_lp(&mut msg, field);
    }
    msg.extend_from_slice(&exp_unix.to_be_bytes());
    let sig = signing_key.sign(&msg);
    TakeoverLeaseTokenV1 {
        enclave_id: enclave_id.to_owned(),
        unit_id: unit_id.to_owned(),
        jti: jti.to_owned(),
        exp_unix,
        signature_base64: standard_encode(&sig.to_bytes()),
    }
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn random_hex(num_bytes: usize) -> Result<String, ReasonCode> {
    let mut buf = vec![0u8; num_bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| ReasonCode::DependencyUnavailable)?;
    Ok(hex::encode(buf))
}

fn update_lp(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), ReasonCode> {
    let len = u32::try_from(bytes.len()).map_err(|_| ReasonCode::InputAmbiguous)?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn update_opt_lp(hasher: &mut Sha256, opt: Option<&str>) -> Result<(), ReasonCode> {
    match opt {
        None => {
            hasher.update([0u8]);
            Ok(())
        }
        Some(s) => {
            hasher.update([1u8]);
            update_lp(hasher, s.as_bytes())
        }
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_upper_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = usize::from(a.len() != b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn make_verified_assertion(
        key: &SigningKey,
        purpose: HardwareAssertionPurpose,
        principal_id: &str,
        unit_id: &str,
        target_id: &str,
        challenge: &str,
        exp_unix: u64,
        now_unix: u64,
    ) -> VerifiedHardwareAssertion {
        let mut env = HardwareAssertionEnvelope {
            purpose,
            principal_id: principal_id.to_owned(),
            unit_id: unit_id.to_owned(),
            target_id: target_id.to_owned(),
            challenge: challenge.to_owned(),
            exp_unix,
            user_verified: true,
            signature_base64: String::new(),
        };
        let sig = key.sign(&env.signing_bytes());
        env.signature_base64 = standard_encode(&sig.to_bytes());
        verify_hardware_assertion(&env, &key.verifying_key(), now_unix).expect("verified")
    }

    #[test]
    fn held_mutation_challenges_require_verified_assertion_and_preserve_on_mismatch() {
        let mut store = HeldMutationChallengeStore::default();
        let principal_key = SigningKey::from_bytes(&[21u8; 32]);
        let commitment = "ab".repeat(32);
        let now = 1_800_000_000;

        let c1 = store
            .issue_challenge(IssueMutationChallengeRequest {
                approval_id: "apr-1".into(),
                capture_id: "cap-1".into(),
                commitment_v1_hex: commitment.clone(),
                authorized_principal_id: "principal-a".into(),
                unit_id: "unit-1".into(),
                expires_at_unix: now + 60,
                now_unix: now,
            })
            .expect("issue 1");

        // Mismatched attempt MUST NOT destroy the valid pending challenge.
        let wrong_assertion = make_verified_assertion(
            &principal_key,
            HardwareAssertionPurpose::HeldMutationApproval,
            "principal-b",
            "unit-1",
            "cap-1",
            &c1.challenge_hex,
            now + 60,
            now + 1,
        );
        assert!(store
            .consume_challenge("cap-1", &commitment, "unit-1", &wrong_assertion, now + 1)
            .is_err());

        // Valid verified assertion succeeds once, then replay fails closed.
        let ok_assertion = make_verified_assertion(
            &principal_key,
            HardwareAssertionPurpose::HeldMutationApproval,
            "principal-a",
            "unit-1",
            "cap-1",
            &c1.challenge_hex,
            now + 60,
            now + 2,
        );
        store
            .consume_challenge("cap-1", &commitment, "unit-1", &ok_assertion, now + 2)
            .expect("consume 1");
        assert!(store
            .consume_challenge("cap-1", &commitment, "unit-1", &ok_assertion, now + 3)
            .is_err());
    }

    #[test]
    fn takeover_requires_verified_assertion_reaps_active_and_verifies_destruction_sig() {
        let mut mgr = TakeoverAuthorityManager::default();
        let runtime_key = SigningKey::from_bytes(&[13u8; 32]);
        let principal_key = SigningKey::from_bytes(&[22u8; 32]);
        let supervisor_key = SigningKey::from_bytes(&[33u8; 32]);
        let thumbprint = "c".repeat(64);
        let now = 1_800_000_000;

        let req = ReserveTakeoverRequest {
            tenant_id: "tenant-1".into(),
            principal_id: "principal-a".into(),
            unit_id: "unit-1".into(),
            fresh_enclave_id: "enc-human-1".into(),
            relay_aud: "https://relay.vpc.example.gov".into(),
            client_key_thumbprint: thumbprint.clone(),
            takeover_request_id: "tk-1".into(),
            now_unix: now,
            ttl_secs: 60,
        };
        let assertion = make_verified_assertion(
            &principal_key,
            HardwareAssertionPurpose::TakeoverReservation,
            "principal-a",
            "unit-1",
            "tk-1",
            "hw_challenge_0123456789abcdef",
            now + 60,
            now,
        );
        let signed = mgr
            .reserve_and_sign(&req, &assertion, &runtime_key)
            .expect("reserve");

        let ctx = TakeoverVerificationContext {
            takeover_request_id: "tk-1".into(),
            tenant_id: "tenant-1".into(),
            principal_id: "principal-a".into(),
            unit_id: "unit-1".into(),
            enclave_id: "enc-human-1".into(),
            relay_aud: "https://relay.vpc.example.gov".into(),
            client_key_thumbprint: thumbprint,
            challenge: "hw_challenge_0123456789abcdef".into(),
            now_unix: now + 5,
        };
        let (relay_resp, sup_update) = mgr
            .redeem_descriptor(&signed, &ctx, &runtime_key, 900)
            .expect("redeem");
        assert_eq!(relay_resp.enclave_id, "enc-human-1");
        // Debug formatting of supervisor update must redact human_intent_secret.
        assert!(format!("{sup_update:?}").contains("[REDACTED]"));

        // Active lease expiry reaps unconditionally into TornDown.
        let reaped = mgr.reap_expired_leases(now + 906);
        assert_eq!(
            reaped,
            vec![("unit-1".to_owned(), "enc-human-1".to_owned())]
        );
        assert!(mgr.is_agent_fenced("unit-1"));

        // Authenticated supervisor destruction confirmation clears TornDown -> Idle.
        let msg = EnclaveDestroyedConfirmation::signing_bytes("unit-1", "enc-human-1", 1);
        let sig = supervisor_key.sign(&msg);
        let confirm = EnclaveDestroyedConfirmation {
            unit_id: "unit-1".into(),
            enclave_id: "enc-human-1".into(),
            lease_generation: 1,
            signature_base64: standard_encode(&sig.to_bytes()),
        };
        mgr.confirm_enclave_destroyed(&confirm, &supervisor_key.verifying_key())
            .expect("confirmed");
        assert!(!mgr.is_agent_fenced("unit-1"));
    }
}
