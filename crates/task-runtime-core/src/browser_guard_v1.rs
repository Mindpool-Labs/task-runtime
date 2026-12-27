// SPDX-License-Identifier: Apache-2.0
//! Issuer authority for oags-browser-v1. Use the strict parse methods on wire bytes.
//! Keep one checkpoint log per fresh session. A verified signature alone never releases a request.

mod scope;
use crate::ed25519::{Signature, Signer, SigningKey, VerifyingKey};
use crate::{
    base64::{standard_decode, standard_encode},
    browser_authority::{
        verify_hardware_assertion, HardwareAssertionEnvelope, HardwareAssertionPurpose,
    },
    canonical,
    digest::Digest,
    reason::ReasonCode::{self, *},
    strict_json::{self, StrictMode},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

type Result<T> = std::result::Result<T, ReasonCode>;
const GRANT: &str = "oags.browser.grant.v1";
const APPROVAL: &str = "oags.browser.approval.v1";

/// Guard handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserHello {
    /// Standard Base64 Ed25519 session public key.
    pub session_pubkey_b64: String,
    /// SHA-256 of the raw session public key.
    pub audience_sha256: Digest,
    /// Session identifier as 32 lowercase hex digits.
    pub session_nonce: String,
}

/// Signed browser session authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserGrantV1 {
    /// Exact signing domain.
    pub schema: String,
    /// Issuer grant identifier.
    pub grant_id: String,
    /// Trusted issuer key identifier.
    pub issuer_kid: String,
    /// Primary HTTPS origins.
    pub allowed_origins: Vec<String>,
    /// Additional HTTPS origins for subresources.
    pub allowed_subresource_origins: Vec<String>,
    /// Decoded path prefixes for document reads.
    pub allowed_read_path_prefixes: Vec<String>,
    /// Explicit private network exceptions.
    pub allowed_ip_cidrs: Vec<String>,
    /// Tool names in signed order.
    pub allowed_actions: Vec<String>,
    /// Total tool budget.
    pub max_tool_calls: u64,
    /// Navigation budget.
    pub max_navigations: u64,
    /// Mutation budget.
    pub max_mutations: u64,
    /// Maximum serialized snapshot size.
    pub max_snapshot_bytes: u64,
    /// Issue time in Unix seconds.
    pub issued_at_unix: u64,
    /// SHA-256 of the raw session public key.
    pub audience_sha256: Digest,
    /// Session identifier as 32 lowercase hex digits.
    pub session_nonce: String,
    /// Exclusive expiry in Unix seconds.
    pub expires_at_unix: u64,
    /// Issuer signature in standard Base64.
    pub signature_b64: String,
}

/// Operator inputs. List actions other than browser.screenshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantPolicy {
    /// Issuer grant identifier.
    pub grant_id: String,
    /// Trusted issuer key identifier.
    pub issuer_kid: String,
    /// Primary HTTPS origins.
    pub allowed_origins: Vec<String>,
    /// Additional HTTPS origins for subresources.
    pub allowed_subresource_origins: Vec<String>,
    /// Decoded path prefixes for document reads.
    pub allowed_read_path_prefixes: Vec<String>,
    /// Explicit private network exceptions.
    pub allowed_ip_cidrs: Vec<String>,
    /// Tool names in signed order.
    pub allowed_actions: Vec<String>,
    /// Total tool budget.
    pub max_tool_calls: u64,
    /// Navigation budget.
    pub max_navigations: u64,
    /// Mutation budget.
    pub max_mutations: u64,
    /// Maximum serialized snapshot size.
    pub max_snapshot_bytes: u64,
    /// Issue time in Unix seconds.
    pub issued_at_unix: u64,
    /// Lifetime in seconds, from 1 to 3600.
    pub max_session_duration_secs: u64,
    /// Include browser.screenshot in the signed actions.
    pub allow_screenshots: bool,
}

/// Approval for one held mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserApprovalV1 {
    /// Exact signing domain.
    pub schema: String,
    /// Issuer approval identifier.
    pub approval_id: String,
    /// Single-use approval nonce.
    pub nonce: String,
    /// Trusted issuer key identifier.
    pub issuer_kid: String,
    /// Digest of the complete signed grant.
    pub grant_sha256: Digest,
    /// SHA-256 of the raw session public key.
    pub audience_sha256: Digest,
    /// Session identifier as 32 lowercase hex digits.
    pub session_nonce: String,
    /// Guard handle for the held request.
    pub pause_handle: String,
    /// Digest of the held action.
    pub action_digest: Digest,
    /// Approval time in Unix seconds.
    pub approved_at_unix: u64,
    /// Exclusive expiry in Unix seconds.
    pub expires_at_unix: u64,
    /// Issuer signature in standard Base64.
    pub signature_b64: String,
}

/// Operator-selected identifiers and times for a held request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Issuer approval identifier.
    pub approval_id: String,
    /// Single-use approval nonce.
    pub nonce: String,
    /// Guard handle for the held request.
    pub pause_handle: String,
    /// Digest of the held action.
    pub action_digest: Digest,
    /// Approval time in Unix seconds.
    pub approved_at_unix: u64,
    /// Exclusive expiry in Unix seconds.
    pub expires_at_unix: u64,
}

impl BrowserHello {
    /// Bind a fresh public key and random session nonce.
    pub fn new(key: &VerifyingKey, nonce: [u8; 16]) -> Self {
        Self {
            session_pubkey_b64: standard_encode(key.as_bytes()),
            audience_sha256: Digest::sha256(key.as_bytes()),
            session_nonce: hex::encode(nonce),
        }
    }
    fn validate(&self) -> Result<()> {
        let raw: [u8; 32] = standard_decode(&self.session_pubkey_b64)?
            .try_into()
            .map_err(|_| InputAmbiguous)?;
        let key = VerifyingKey::from_bytes(&raw).map_err(|_| InputAmbiguous)?;
        let mut nonce = [0; 16];
        hex::decode_to_slice(&self.session_nonce, &mut nonce).map_err(|_| InputAmbiguous)?;
        if key.is_weak() || Self::new(&key, nonce) != *self {
            return Err(ApprovalDigestMismatch);
        }
        Ok(())
    }
}

macro_rules! signed_record {
    ($ty:ty,$domain:expr) => {
        impl $ty {
            /// Decode an exact JSON object, rejecting duplicate names and unsafe numbers.
            pub fn parse(bytes: &[u8]) -> Result<Self> {
                strict_json::from_slice(bytes, StrictMode::NoFloats)
            }
            /// Expected schema, one zero byte, then JCS without the outer signature.
            pub fn preimage(&self) -> Result<Vec<u8>> {
                if self.schema != $domain {
                    return Err(SchemaUnsupported);
                }
                let mut value = serde_json::to_value(self).map_err(|_| InputAmbiguous)?;
                value
                    .as_object_mut()
                    .ok_or(InputAmbiguous)?
                    .remove("signature_b64");
                let mut bytes = $domain.as_bytes().to_vec();
                bytes.push(0);
                bytes.extend(canonical::bytes(&value)?);
                Ok(bytes)
            }
            /// Digest of the signed JCS record.
            pub fn digest(&self) -> Result<Digest> {
                Ok(Digest::sha256(&canonical::bytes(self)?))
            }
            fn authenticate(&self, issuer: &VerifyingKey) -> Result<()> {
                let sig = Signature::from_slice(&standard_decode(&self.signature_b64)?)
                    .map_err(|_| ApprovalDigestMismatch)?;
                issuer
                    .verify_strict(&self.preimage()?, &sig)
                    .map_err(|_| ApprovalDigestMismatch)
            }
        }
    };
}
signed_record!(BrowserGrantV1, GRANT);
signed_record!(BrowserApprovalV1, APPROVAL);

impl BrowserGrantV1 {
    fn validate(&self, hello: &BrowserHello) -> Result<()> {
        hello.validate()?;
        if self.audience_sha256 != hello.audience_sha256
            || self.session_nonce != hello.session_nonce
        {
            return Err(ApprovalDigestMismatch);
        }
        if self.grant_id.is_empty()
            || self.issuer_kid.is_empty()
            || self.max_snapshot_bytes > 65536
            || !(1..=3600).contains(&self.expires_at_unix.saturating_sub(self.issued_at_unix))
            || !scope::valid(self)
        {
            return Err(InputAmbiguous);
        }
        Ok(())
    }
}

/// Sign a session grant after checking the handshake and every scope entry.
pub fn mint_browser_grant(
    hello: &BrowserHello,
    mut p: GrantPolicy,
    key: &SigningKey,
) -> Result<BrowserGrantV1> {
    if p.allowed_actions.iter().any(|a| a == "browser.screenshot") {
        return Err(InputAmbiguous);
    }
    if p.allow_screenshots {
        p.allowed_actions.push("browser.screenshot".into())
    }
    let mut g = BrowserGrantV1 {
        schema: GRANT.into(),
        audience_sha256: hello.audience_sha256.clone(),
        session_nonce: hello.session_nonce.clone(),
        grant_id: p.grant_id,
        issuer_kid: p.issuer_kid,
        allowed_origins: p.allowed_origins,
        allowed_subresource_origins: p.allowed_subresource_origins,
        allowed_read_path_prefixes: p.allowed_read_path_prefixes,
        allowed_ip_cidrs: p.allowed_ip_cidrs,
        allowed_actions: p.allowed_actions,
        max_tool_calls: p.max_tool_calls,
        max_navigations: p.max_navigations,
        max_mutations: p.max_mutations,
        max_snapshot_bytes: p.max_snapshot_bytes,
        issued_at_unix: p.issued_at_unix,
        expires_at_unix: p
            .issued_at_unix
            .checked_add(p.max_session_duration_secs)
            .ok_or(InputAmbiguous)?,
        signature_b64: String::new(),
    };
    g.validate(hello)?;
    g.signature_b64 = standard_encode(&key.sign(&g.preimage()?).to_bytes());
    Ok(g)
}

/// Clock sample from a single session clock.
#[derive(Clone, Copy)]
pub struct BrowserTime {
    /// Wall time in Unix seconds.
    pub unix: u64,
    /// Milliseconds from a fixed monotonic origin.
    pub monotonic_ms: u64,
}

struct Deadline {
    start: u64,
    end: u64,
    expiry: u64,
}
impl Deadline {
    fn new(issue: u64, expiry: u64, now: BrowserTime) -> Result<Self> {
        if issue > now.unix.saturating_add(30) || expiry <= now.unix {
            return Err(ApprovalExpired);
        }
        let remaining = (expiry - now.unix)
            .checked_mul(1000)
            .ok_or(ApprovalExpired)?;
        Ok(Self {
            start: now.monotonic_ms,
            end: now
                .monotonic_ms
                .checked_add(remaining)
                .ok_or(ApprovalExpired)?,
            expiry,
        })
    }
    fn check(&self, now: BrowserTime) -> Result<()> {
        if !(self.start..self.end).contains(&now.monotonic_ms) || now.unix >= self.expiry {
            return Err(ApprovalExpired);
        }
        Ok(())
    }
}

/// Session-local nonce set. Entries live until the session ends.
#[derive(Default)]
pub struct BrowserApprovalNonceGuard {
    nonces: HashSet<String>,
    handles: HashSet<String>,
}
impl BrowserApprovalNonceGuard {
    fn used(&self, a: &BrowserApprovalV1) -> bool {
        self.nonces.contains(&a.nonce) || self.handles.contains(&a.pause_handle)
    }

    fn consume(&mut self, a: &BrowserApprovalV1, now: BrowserTime) -> Result<()> {
        if a.expires_at_unix <= now.unix {
            return Err(ApprovalExpired);
        }
        if self.used(a) {
            return Err(ApprovalConsumed);
        }
        self.nonces.insert(a.nonce.clone());
        self.handles.insert(a.pause_handle.clone());
        Ok(())
    }
}

/// Operator audit entry, including both pins echoed to the guard.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IntentCheckpointRecord {
    /// Session nonce from the handshake.
    pub session_id: String,
    /// Bound grant identifier.
    pub grant_id: String,
    /// Held action digest.
    pub action_hash: Digest,
    /// Consumed approval nonce.
    pub approval_nonce: String,
    /// Unix seconds at checkpoint initiation.
    pub acknowledged_at: u64,
    /// Intent receipt sequence.
    pub receipt_seq: u64,
    /// Digest of the signed intent receipt.
    pub head_digest: Digest,
}

/// A synchronous store must append and sync the complete record before success.
pub trait CheckpointStore {
    /// Return an error on uncertain persistence.
    fn append_and_sync(&mut self, record: &IntentCheckpointRecord) -> Result<()>;
}

/// One verified session, with at most one approval awaiting a checkpoint.
pub struct IntentCheckpointLog {
    grant: BrowserGrantV1,
    issuer: VerifyingKey,
    deadline: Deadline,
    replay: BrowserApprovalNonceGuard,
    pending: Option<(BrowserApprovalV1, Deadline)>,
    last_seq: u64,
    stopped: bool,
}
impl IntentCheckpointLog {
    /// Verify the issuer and handshake, then fix the monotonic grant deadline.
    pub fn accept(
        grant: BrowserGrantV1,
        hello: &BrowserHello,
        kid: &str,
        issuer: VerifyingKey,
        now: BrowserTime,
    ) -> Result<Self> {
        if grant.issuer_kid != kid {
            return Err(ApprovalDigestMismatch);
        }
        grant.validate(hello)?;
        grant.authenticate(&issuer)?;
        let deadline = Deadline::new(grant.issued_at_unix, grant.expires_at_unix, now)?;
        Ok(Self {
            grant,
            issuer,
            deadline,
            replay: BrowserApprovalNonceGuard::default(),
            pending: None,
            last_seq: 0,
            stopped: false,
        })
    }
    fn check(&self, now: BrowserTime) -> Result<()> {
        if self.stopped {
            return Err(DependencyUnavailable);
        }
        self.deadline.check(now)
    }
    /// Maximum idle time before the session expires, independent of frame timeouts.
    pub fn remaining_ms(&self, now: BrowserTime) -> Result<u64> {
        self.check(now)?;
        Ok((self.deadline.end - now.monotonic_ms)
            .min((self.deadline.expiry - now.unix).saturating_mul(1000)))
    }

    fn validate_approval(&self, a: &BrowserApprovalV1, now: BrowserTime) -> Result<Deadline> {
        self.check(now)?;
        if self.pending.is_some() || self.replay.used(a) {
            return Err(ApprovalConsumed);
        }
        let g = &self.grant;
        if self.replay.nonces.len() as u64 >= g.max_mutations {
            return Err(ApprovalRequired);
        }
        if a.approval_id.is_empty()
            || a.nonce.is_empty()
            || a.pause_handle.is_empty()
            || a.issuer_kid != g.issuer_kid
            || a.grant_sha256 != g.digest()?
            || a.audience_sha256 != g.audience_sha256
            || a.session_nonce != g.session_nonce
        {
            return Err(ApprovalDigestMismatch);
        }
        if !(1..=60).contains(&a.expires_at_unix.saturating_sub(a.approved_at_unix))
            || a.expires_at_unix > g.expires_at_unix
            || a.approved_at_unix < g.issued_at_unix.saturating_sub(30)
        {
            return Err(ApprovalExpired);
        }
        Deadline::new(a.approved_at_unix, a.expires_at_unix, now)
    }
    /// Authenticate an issuer approval against the actual paused action. Reserve its nonce.
    pub fn authorize(
        &mut self,
        a: &BrowserApprovalV1,
        handle: &str,
        action: &Digest,
        now: BrowserTime,
    ) -> Result<()> {
        if a.pause_handle != handle || &a.action_digest != action {
            return Err(ApprovalDigestMismatch);
        }
        let deadline = self.validate_approval(a, now)?;
        a.authenticate(&self.issuer)?;
        self.replay.consume(a, now)?;
        self.pending = Some((a.clone(), deadline));
        Ok(())
    }
    /// Prepare the exact challenge for a trusted authenticator. Use a fresh random nonce.
    pub fn prepare(&self, r: ApprovalRequest, now: BrowserTime) -> Result<BrowserApprovalV1> {
        let g = &self.grant;
        let a = BrowserApprovalV1 {
            schema: APPROVAL.into(),
            approval_id: r.approval_id,
            nonce: r.nonce,
            issuer_kid: g.issuer_kid.clone(),
            grant_sha256: g.digest()?,
            audience_sha256: g.audience_sha256.clone(),
            session_nonce: g.session_nonce.clone(),
            pause_handle: r.pause_handle,
            action_digest: r.action_digest,
            approved_at_unix: r.approved_at_unix,
            expires_at_unix: r.expires_at_unix,
            signature_b64: String::new(),
        };
        self.validate_approval(&a, now)?;
        Ok(a)
    }
    /// Consume the pending intent even on failure. Only a successful return permits an ack.
    /// The trusted guard supplies the pins on the same session channel.
    pub fn checkpoint(
        &mut self,
        seq: u64,
        head: Digest,
        store: &mut impl CheckpointStore,
        mut clock: impl FnMut() -> Result<BrowserTime>,
    ) -> Result<IntentCheckpointRecord> {
        let (a, deadline) = self.pending.take().ok_or(ApprovalRequired)?;
        let now = clock()?;
        self.check(now)?;
        deadline.check(now)?;
        if seq <= self.last_seq || seq > canonical::MAX_INTEGER {
            return Err(InputAmbiguous);
        }
        let record = IntentCheckpointRecord {
            session_id: a.session_nonce,
            grant_id: self.grant.grant_id.clone(),
            action_hash: a.action_digest,
            approval_nonce: a.nonce,
            acknowledged_at: now.unix,
            receipt_seq: seq,
            head_digest: head,
        };
        self.stopped = true;
        store.append_and_sync(&record)?;
        let after = clock()?;
        self.deadline.check(after)?;
        deadline.check(after)?;
        self.last_seq = seq;
        self.stopped = false;
        Ok(record)
    }
}

/// Credential enrolled for the operator authorized to approve this session.
pub struct Approver {
    /// Expected principal.
    pub principal_id: String,
    /// Enrolled hardware verification key.
    pub key: VerifyingKey,
}
impl BrowserApprovalV1 {
    /// The hardware challenge covers every unsigned field, including the grant digest.
    pub fn challenge(&self) -> Result<String> {
        Ok(Digest::sha256(&self.preimage()?).to_string())
    }
}

/// Check hardware user verification, sign and reserve one pending intent.
/// The hardware unit is the grant ID and the target is the pause handle.
pub fn mint_browser_approval(
    log: &mut IntentCheckpointLog,
    mut a: BrowserApprovalV1,
    operator: &Approver,
    proof: &HardwareAssertionEnvelope,
    key: &SigningKey,
    now: BrowserTime,
) -> Result<BrowserApprovalV1> {
    if key.verifying_key() != log.issuer
        || !a.signature_b64.is_empty()
        || proof.purpose != HardwareAssertionPurpose::HeldMutationApproval
        || proof.principal_id != operator.principal_id
        || proof.unit_id != log.grant.grant_id
        || proof.target_id != a.pause_handle
        || proof.challenge != a.challenge()?
    {
        return Err(ApprovalDigestMismatch);
    }
    verify_hardware_assertion(proof, &operator.key, now.unix)?;
    log.validate_approval(&a, now)?;
    a.signature_b64 = standard_encode(&key.sign(&a.preimage()?).to_bytes());
    log.authorize(&a, &a.pause_handle, &a.action_digest, now)?;
    Ok(a)
}
