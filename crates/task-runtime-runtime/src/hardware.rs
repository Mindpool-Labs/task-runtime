//! Hardware proof of authority for local decisions.
use crate::{
    error::{error, from_reason},
    runtime::Runtime,
    tasks::GrantRequest,
    ExternalCheckpointSink,
};
use neuronedge_os_crypto_fips::{
    FipsEd25519Signer, FipsHardwareKeyVerifier, FipsHasher, HardwarePublicKey,
};
use neuronedge_os_crypto_traits::{
    Ed25519Signer, HardwareKeyAssertion, HardwareKeyPolicy, HardwareKeyVerifier, Hasher,
    SecretBytes,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use task_runtime_core::{
    canonical, digest::Digest, ed25519::import_seed, error::RuntimeError, ids::Id,
    reason::ReasonCode, roles::Role,
};
use task_runtime_store::{StoreError, Tx};

/// Authentication and dispatch requirements.
#[derive(Clone, Debug, Default)]
#[allow(clippy::large_enum_variant)]
pub enum AuthorityHardening {
    /// Use the configured local authority.
    #[default]
    Standard,
    /// Require hardware assertions and independent dispatch confirmation.
    NeuronEdgeOsStrict(NeuronEdgeOsStrictConfig),
}
/// Algorithms accepted at enrollment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareKeyAlgorithm {
    /// Raw Ed25519.
    Ed25519,
    /// Uncompressed SEC1 P-256.
    Es256,
}
/// A credential pinned to an operator and permitted operations.
#[derive(Debug, Clone)]
pub struct EnrolledHardwareKey {
    /// Stable credential identifier.
    pub credential_id: String,
    /// Person named by the local identity map.
    pub owner_subject: String,
    /// Algorithm of the stored bytes.
    pub algorithm: HardwareKeyAlgorithm,
    /// Raw Ed25519 or uncompressed P-256 key.
    pub public_key: Vec<u8>,
    /// Roles this key may exercise.
    pub allowed_roles: BTreeSet<Role>,
}
/// The signed bytes returned by the authenticator and browser.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct HardwareKeySubmission {
    /// Enrollment identifier.
    pub credential_id: String,
    /// Signed authenticator data including the counter.
    pub authenticator_data: Vec<u8>,
    /// Exact client JSON bytes.
    pub client_data_json: Vec<u8>,
    /// Raw Ed25519 or DER ECDSA signature.
    pub signature: Vec<u8>,
}
/// Strict runtime trust anchors and relying party.
#[derive(Debug)]
pub struct NeuronEdgeOsStrictConfig {
    /// Relying party domain.
    pub rp_id: String,
    /// Exact HTTPS origin.
    pub expected_origin: String,
    /// Trusted enrollments by credential ID.
    pub enrolled_keys: BTreeMap<String, EnrolledHardwareKey>,
    /// Refuse self-approval and self-grants. Enabled by the constructor.
    pub require_separation_from_initiator: bool,
    /// Independent durable checkpoint service.
    pub checkpoint_sink: Arc<dyn ExternalCheckpointSink>,
    /// Writer identity.
    pub receipt_signing_key_id: String,
    /// Writer seed, exactly 32 bytes.
    pub receipt_signing_seed: SecretBytes,
    /// Pinned checkpoint identity.
    pub checkpoint_verifying_key_id: String,
    /// Independent checkpoint public key.
    pub checkpoint_verifying_key: [u8; 32],
}
impl Clone for NeuronEdgeOsStrictConfig {
    fn clone(&self) -> Self {
        Self {
            rp_id: self.rp_id.clone(),
            expected_origin: self.expected_origin.clone(),
            enrolled_keys: self.enrolled_keys.clone(),
            require_separation_from_initiator: self.require_separation_from_initiator,
            checkpoint_sink: self.checkpoint_sink.clone(),
            receipt_signing_key_id: self.receipt_signing_key_id.clone(),
            receipt_signing_seed: SecretBytes::new(self.receipt_signing_seed.as_slice().to_vec()),
            checkpoint_verifying_key_id: self.checkpoint_verifying_key_id.clone(),
            checkpoint_verifying_key: self.checkpoint_verifying_key,
        }
    }
}
fn denied() -> RuntimeError {
    from_reason(ReasonCode::AuthorityDenied)
}
impl EnrolledHardwareKey {
    fn encoded(&self) -> Result<Vec<u8>, RuntimeError> {
        let bytes = match self.algorithm {
            HardwareKeyAlgorithm::Ed25519 => HardwarePublicKey::Ed25519(
                self.public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| denied())?,
            )
            .to_enrolled_bytes(),
            HardwareKeyAlgorithm::Es256
                if self.public_key.len() == 65 && self.public_key[0] == 4 =>
            {
                self.public_key.clone()
            }
            _ => return Err(denied()),
        };
        HardwarePublicKey::from_enrolled_bytes(&bytes).map_err(|_| denied())?;
        Ok(bytes)
    }
}
impl NeuronEdgeOsStrictConfig {
    /// Create a configuration with separation of duties enabled.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rp_id: String,
        expected_origin: String,
        enrolled_keys: BTreeMap<String, EnrolledHardwareKey>,
        checkpoint_sink: Arc<dyn ExternalCheckpointSink>,
        receipt_signing_key_id: String,
        receipt_signing_seed: SecretBytes,
        checkpoint_verifying_key_id: String,
        checkpoint_verifying_key: [u8; 32],
    ) -> Self {
        Self {
            rp_id,
            expected_origin,
            enrolled_keys,
            require_separation_from_initiator: true,
            checkpoint_sink,
            receipt_signing_key_id,
            receipt_signing_seed,
            checkpoint_verifying_key_id,
            checkpoint_verifying_key,
        }
    }
    pub(crate) fn signer(&self) -> Result<FipsEd25519Signer, RuntimeError> {
        import_seed(
            &self.receipt_signing_key_id,
            self.receipt_signing_seed.as_slice(),
        )
        .map_err(|_| denied())
    }
    pub(crate) fn validate(&self) -> Result<(), RuntimeError> {
        FipsHardwareKeyVerifier::new(&self.expected_origin).map_err(|_| denied())?;
        let host = self
            .expected_origin
            .trim_start_matches("https://")
            .split(':')
            .next()
            .ok_or_else(denied)?;
        if self.rp_id.trim().is_empty()
            || self.expected_origin != self.expected_origin.to_ascii_lowercase()
            || self.expected_origin.ends_with(":443")
            || !(host == self.rp_id || host.ends_with(&format!(".{}", self.rp_id)))
            || self.enrolled_keys.is_empty()
            || [
                &self.receipt_signing_key_id,
                &self.checkpoint_verifying_key_id,
            ]
            .iter()
            .any(|id| id.trim().is_empty() || id.len() > 128)
        {
            return Err(denied());
        }
        if self.receipt_signing_key_id == self.checkpoint_verifying_key_id
            || self.signer()?.public_key() == self.checkpoint_verifying_key
        {
            return Err(error(
                ReasonCode::AuthorityDenied,
                format!("{:?}", neuronedge_os_receipts::ReceiptError::KeySeparation),
            ));
        }
        if self
            .checkpoint_sink
            .verifying_key()
            .is_some_and(|(id, key)| {
                id != self.checkpoint_verifying_key_id || key != self.checkpoint_verifying_key
            })
        {
            return Err(denied());
        }
        task_runtime_core::profile::validate_public_key(&hex::encode(
            self.checkpoint_verifying_key,
        ))
        .map_err(|_| denied())?;
        let mut seen = BTreeSet::new();
        for (id, k) in &self.enrolled_keys {
            if k.algorithm == HardwareKeyAlgorithm::Ed25519 {
                task_runtime_core::profile::validate_public_key(&hex::encode(&k.public_key))
                    .map_err(|_| denied())?;
            }
            if id.trim().is_empty()
                || id != &k.credential_id
                || k.owner_subject.trim().is_empty()
                || k.allowed_roles.is_empty()
                || !seen.insert(k.encoded()?)
            {
                return Err(denied());
            }
        }
        Ok(())
    }
}
use task_runtime_core::{
    instant::Instant,
    records::{action_intent::ActionIntent, approval::ApprovalMember, grant::AuthorityGrant},
};
use task_runtime_store::StoredProof;
fn challenge(v: &impl serde::Serialize) -> Result<[u8; 32], RuntimeError> {
    Ok(FipsHasher.sha256(&canonical::bytes(v).map_err(from_reason)?))
}
/// Bind the pending approval core, expiry and single-use request to this ledger epoch.
pub fn approval_hardware_challenge(
    digest: &Digest,
    id: &Id,
    nonce: &str,
    expires_at: Instant,
    ledger_id: &str,
    database_epoch: &str,
) -> Result<[u8; 32], RuntimeError> {
    challenge(&(
        "task-runtime.approval.v2",
        digest,
        id,
        nonce,
        expires_at,
        ledger_id,
        database_epoch,
    ))
}
/// Bind an approval to the exact inspected causal set.
pub fn approval_hardware_challenge_with_taint(
    digest: &Digest,
    id: &Id,
    nonce: &str,
    expires_at: Instant,
    ledger_id: &str,
    database_epoch: &str,
    taint_set_digest: &neuronedge_os_types::TaintSetDigest,
) -> Result<[u8; 32], RuntimeError> {
    challenge(&(
        "task-runtime.approval.v3",
        digest,
        id,
        nonce,
        expires_at,
        ledger_id,
        database_epoch,
        taint_set_digest,
    ))
}

/// Bind the approval to the inspected core and causal set.
#[allow(clippy::too_many_arguments)]
pub fn approval_hardware_challenge_with_inspection(
    digest: &Digest,
    id: &Id,
    nonce: &str,
    expires_at: Instant,
    ledger_id: &str,
    database_epoch: &str,
    taint_set_digest: &neuronedge_os_types::TaintSetDigest,
    inspection_digest: &neuronedge_os_types::InspectionDigestV1,
    inspector_version: u32,
) -> Result<[u8; 32], RuntimeError> {
    challenge(&(
        "task-runtime.approval.v4",
        digest,
        id,
        nonce,
        expires_at,
        ledger_id,
        database_epoch,
        taint_set_digest,
        inspection_digest,
        inspector_version,
    ))
}

fn stored_challenge(
    tx: &Tx<'_>,
    a: &ActionIntent,
    digest: &Digest,
    id: &Id,
    nonce: &str,
    expiry: Instant,
    identity: (&str, &str),
) -> Result<[u8; 32], StoreError> {
    let (binding, version) = tx.approval_defense_binding(id)?;
    let (ledger, epoch) = identity;
    let report = tx
        .approval_inspection_binding(id)?
        .ok_or(ReasonCode::StaleInspection)?;
    if report.payload_truncated {
        return Err(ReasonCode::StaleInspection.into());
    }
    match version {
        4 => approval_hardware_challenge_with_inspection(
            digest,
            id,
            nonce,
            expiry,
            ledger,
            epoch,
            &binding.taint_set_digest,
            &report.inspection_digest,
            report.inspector_version,
        ),
        3 if report.warnings.is_empty() => approval_hardware_challenge_with_taint(
            digest,
            id,
            nonce,
            expiry,
            ledger,
            epoch,
            &binding.taint_set_digest,
        ),
        2 if report.warnings.is_empty() && tx.task_taint_classes(&a.task_id)?.0.is_empty() => {
            approval_hardware_challenge(digest, id, nonce, expiry, ledger, epoch)
        }
        _ => return Err(DENY.into()),
    }
    .map_err(|_| DENY.into())
}
/// Bind the complete grant request and current policy to a single-use caller nonce.
pub fn grant_hardware_challenge(
    request: &GrantRequest,
    policy_digest: &Digest,
    ledger_id: &str,
    database_epoch: &str,
    nonce: &str,
) -> Result<[u8; 32], RuntimeError> {
    if nonce.trim().is_empty() || nonce.len() > 256 {
        return Err(denied());
    }
    challenge(&(
        "task-runtime.grant.v2",
        request,
        policy_digest,
        ledger_id,
        database_epoch,
        nonce,
    ))
}
/// Bind an independent vote to one exact attempt and ledger epoch.
pub fn org_vote_hardware_challenge(
    attempt_id: &Id,
    core_digest: &Digest,
    ledger_id: &str,
    database_epoch: &str,
) -> Result<[u8; 32], RuntimeError> {
    challenge(&(
        "neuronedge-os.org-vote.v1",
        attempt_id,
        core_digest,
        ledger_id,
        database_epoch,
    ))
}
/// Bind a vote on a tainted attempt to the inspected class set.
pub fn org_vote_hardware_challenge_with_taint(
    attempt_id: &Id,
    core_digest: &Digest,
    ledger_id: &str,
    database_epoch: &str,
    taint: &neuronedge_os_types::TaintSetDigest,
) -> Result<[u8; 32], RuntimeError> {
    challenge(&(
        "neuronedge-os.org-vote.v2",
        attempt_id,
        core_digest,
        ledger_id,
        database_epoch,
        taint,
    ))
}
/// Bind an organization vote to the inspected action and its causal set.
pub fn org_vote_hardware_challenge_with_inspection(
    attempt_id: &Id,
    core_digest: &Digest,
    ledger_id: &str,
    database_epoch: &str,
    taint: &neuronedge_os_types::TaintSetDigest,
    inspection_digest: &neuronedge_os_types::InspectionDigestV1,
    inspector_version: u32,
) -> Result<[u8; 32], RuntimeError> {
    challenge(&(
        "neuronedge-os.org-vote.v3",
        attempt_id,
        core_digest,
        ledger_id,
        database_epoch,
        taint,
        inspection_digest,
        inspector_version,
    ))
}
pub(crate) fn vote_challenge(
    tx: &Tx<'_>,
    a: &ActionIntent,
    core: &Digest,
    ledger: &str,
    epoch: &str,
) -> Result<[u8; 32], StoreError> {
    let (classes, digest) = tx.task_taint_classes(&a.task_id)?;
    let report = tx
        .action_inspection_binding(&a.action_id, &a.attempt_id)?
        .ok_or(ReasonCode::StaleInspection)?;
    if !report.warnings.is_empty() {
        org_vote_hardware_challenge_with_inspection(
            &a.attempt_id,
            core,
            ledger,
            epoch,
            &digest,
            &report.inspection_digest,
            report.inspector_version,
        )
    } else if classes.is_empty() {
        org_vote_hardware_challenge(&a.attempt_id, core, ledger, epoch)
    } else {
        org_vote_hardware_challenge_with_taint(&a.attempt_id, core, ledger, epoch, &digest)
    }
    .map_err(|_| DENY.into())
}
impl From<&AuthorityGrant> for GrantRequest {
    fn from(g: &AuthorityGrant) -> Self {
        Self {
            org_unit_id: g.org_unit_id.clone(),
            grant_id: g.grant_id.clone(),
            grant_version: g.grant_version,
            org_id: g.org_id.clone(),
            task_id: g.task_id.clone(),
            subject: g.subject.clone(),
            audience: g.audience.clone(),
            actions: g.actions.clone(),
            targets: g.targets.clone(),
            context_limits: g.context_limits.clone(),
            budget_limits: g.budget_limits.clone(),
            required_approval_class: g.required_approval_class.clone(),
            not_before: g.not_before,
            expires_at: g.expires_at,
            delegation: g.delegation,
        }
    }
}
const DENY: ReasonCode = ReasonCode::AuthorityDenied;
impl Runtime {
    /// Stable ledger identifier and current strict database epoch for signing clients.
    pub fn hardware_identity(&self) -> Result<(String, String), RuntimeError> {
        self.read(|tx| self.signing_identity(tx))
    }
    pub(crate) fn signing_identity(&self, tx: &Tx<'_>) -> Result<(String, String), StoreError> {
        let db = tx.ledger_origin()?;
        let suffix = db.split_once('_').ok_or(DENY)?.1;
        Ok((format!("ldg_{suffix}"), tx.neuron_epoch()?))
    }
    pub(crate) fn strict(&self) -> Option<&NeuronEdgeOsStrictConfig> {
        match &self.inner.config.authority_hardening {
            AuthorityHardening::Standard => None,
            AuthorityHardening::NeuronEdgeOsStrict(s) => Some(s),
        }
    }
    pub(crate) fn verify_hardware(
        &self,
        tx: &mut Tx<'_>,
        s: &HardwareKeySubmission,
        role: Role,
        person: &str,
        excluded: &[&str],
        challenge: [u8; 32],
    ) -> Result<StoredProof, StoreError> {
        let count = self.check_assertion(
            s,
            role,
            person,
            excluded,
            challenge,
            tx.get_hw_sign_count(&s.credential_id)?.max(
                self.strict()
                    .ok_or(DENY)?
                    .checkpoint_sink
                    .counter_floor(&s.credential_id)
                    .map_err(|e| StoreError::Reason(e.reason_code))?,
            ),
        )?;
        tx.advance_hw_sign_count(&s.credential_id, count)?;
        Ok(StoredProof {
            credential: s.credential_id.clone(),
            count,
            bytes: serde_json::to_vec(&(s, challenge)).map_err(|_| DENY)?,
            nonce: None,
        })
    }
    fn recheck(
        &self,
        p: &StoredProof,
        role: Role,
        person: &str,
        excluded: &[&str],
        expected: [u8; 32],
    ) -> Result<(), StoreError> {
        let (s, c): (HardwareKeySubmission, [u8; 32]) =
            serde_json::from_slice(&p.bytes).map_err(|_| DENY)?;
        if c != expected
            || s.credential_id != p.credential
            || self.check_assertion(&s, role, person, excluded, c, 0)? != p.count
        {
            return Err(DENY.into());
        }
        Ok(())
    }
    pub(crate) fn check_marker_authority(
        &self,
        tx: &Tx<'_>,
        a: &ActionIntent,
    ) -> Result<(), StoreError> {
        let (ledger, epoch) = self.signing_identity(tx)?;
        let g = tx.current_grant(&a.grant_ref.id)?.ok_or(DENY)?;
        let task = tx.get_task(&a.task_id)?.ok_or(DENY)?;
        let p = tx.hardware_proof(&a.grant_ref.digest)?;
        if g.digest()? != a.grant_ref.digest {
            return Err(DENY.into());
        }
        let c = grant_hardware_challenge(
            &GrantRequest::from(&g),
            &g.policy_digest,
            &ledger,
            &epoch,
            p.nonce.as_deref().ok_or(DENY)?,
        )
        .map_err(|_| DENY)?;
        self.recheck(
            &p,
            Role::Issuer,
            &g.issuer_subject,
            &[&task.initiator_subject, &g.subject],
            c,
        )?;
        if let Some(r) = &a.approval_ref {
            let v = tx.get_approval(&r.id)?.ok_or(DENY)?;
            let ApprovalMember::Required(m) = &v.binding.approval else {
                return Err(DENY.into());
            };
            if v.binding.digest()? != r.digest {
                return Err(DENY.into());
            }
            let c = stored_challenge(
                tx,
                a,
                &v.binding.core().digest()?,
                &r.id,
                &v.nonce,
                m.expires_at,
                (&ledger, &epoch),
            )?;
            self.recheck(
                &tx.hardware_proof(&r.digest)?,
                Role::Approver,
                &m.approver_subject,
                &[&task.initiator_subject, &a.subject],
                c,
            )?;
        }
        Ok(())
    }
    pub(crate) fn restrict_votes(
        &self,
        tx: &mut Tx<'_>,
        a: &ActionIntent,
    ) -> Result<(), StoreError> {
        if !tx.org_governed(&a.org_id)? {
            return Ok(());
        }
        let warned = !tx
            .action_inspection_binding(&a.action_id, &a.attempt_id)?
            .ok_or(ReasonCode::StaleInspection)?
            .warnings
            .is_empty();
        if self.strict().is_none() {
            if warned {
                tx.restrict_voters(BTreeSet::new());
            }
            return Ok(());
        }
        let task = tx.get_task(&a.task_id)?.ok_or(DENY)?;
        let (ledger, epoch) = self.signing_identity(tx)?;
        let core = tx.binding(a)?;
        let vote = vote_challenge(tx, a, &core, &ledger, &epoch)?;
        let mut voters = BTreeSet::new();
        for (person, p) in tx.vote_proofs(a)? {
            let excluded = [task.initiator_subject.as_str(), a.subject.as_str()];
            let mut valid = self
                .recheck(&p, Role::Approver, &person, &excluded, vote)
                .is_ok();
            if !valid && !warned {
                if let Some(r) = &a.approval_ref {
                    let v = tx.get_approval(&r.id)?.ok_or(DENY)?;
                    if let ApprovalMember::Required(m) = v.binding.approval {
                        let c = stored_challenge(
                            tx,
                            a,
                            &core,
                            &r.id,
                            &v.nonce,
                            m.expires_at,
                            (&ledger, &epoch),
                        )?;
                        valid = m.approver_subject == person
                            && self
                                .recheck(&p, Role::Approver, &person, &excluded, c)
                                .is_ok();
                    }
                }
            }
            if valid {
                voters.insert(person);
            }
        }
        tx.restrict_voters(voters);
        Ok(())
    }
    fn check_assertion(
        &self,
        s: &HardwareKeySubmission,
        role: Role,
        person: &str,
        excluded: &[&str],
        challenge: [u8; 32],
        prior: u32,
    ) -> Result<u32, StoreError> {
        let deny = ReasonCode::AuthorityDenied;
        let cfg = self.strict().ok_or(deny)?;
        let key = cfg.enrolled_keys.get(&s.credential_id).ok_or(deny)?;
        if key.owner_subject != person
            || !key.allowed_roles.contains(&role)
            || (cfg.require_separation_from_initiator && excluded.contains(&person))
            || s.authenticator_data.len() > 65536
            || s.signature.len() > 72
            || s.client_data_json.len() > 4096
        {
            return Err(deny.into());
        }
        let h = s.authenticator_data.first_chunk::<37>().ok_or(deny)?;
        let count = u32::from_be_bytes(h[33..].try_into().map_err(|_| deny)?);
        let a = HardwareKeyAssertion {
            credential_id: s.credential_id.clone(),
            rp_id_hash: h[..32].try_into().map_err(|_| deny)?,
            flags: h[32],
            sign_count: count,
            challenge,
            authenticator_data: s.authenticator_data.clone(),
            client_data_json: s.client_data_json.clone(),
            signature: s.signature.clone(),
        };
        if key.algorithm == HardwareKeyAlgorithm::Ed25519 {
            task_runtime_core::ed25519::VerifyingKey::from_bytes(
                s.signature.first_chunk().ok_or(deny)?,
            )
            .map_err(|_| deny)?;
        }
        let policy = HardwareKeyPolicy::strict(FipsHasher.sha256(cfg.rp_id.as_bytes()), prior);
        FipsHardwareKeyVerifier::new(&cfg.expected_origin)
            .map_err(|_| deny)?
            .verify_assertion(&a, &challenge, &policy, &key.encoded().map_err(|_| deny)?)
            .map_err(|_| deny)?;
        Ok(count)
    }
}
