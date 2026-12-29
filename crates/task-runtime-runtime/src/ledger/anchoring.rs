//! Opt-in publication of signed ledger bounds.
use super::*;
use task_runtime_core::coordinator::{
    ExportHeadAnchorError as Failure, ExportHeadAnchorIntegrityStatus, ExportHeadChallengeReply,
};

pub(super) const EPOCH_KEY: &str = "export_head_anchor_epoch";

/// Derive the nonce for the previous position in this challenge.
pub fn derive_prefix_anchor_nonce_hex(auditor_nonce_hex: &str, required_prefix_seq: u64) -> String {
    hex::encode(
        FipsHasher.sha256(
            format!("neuronedge-os.prefix-anchor.v1\0{auditor_nonce_hex}:{required_prefix_seq}")
                .as_bytes(),
        ),
    )
}

/// Result of one opt-in attempt to publish the local receipt head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportHeadAnchorOutcome {
    /// The host did not enable this feature.
    Disabled,
    /// No authenticated coordinator supports this request.
    UnsupportedByCoordinator,
    /// The coordinator accepted the signed bounds.
    Anchored {
        /// Continuity verdict.
        integrity_status: ExportHeadAnchorIntegrityStatus,
        /// Last local position.
        last_seq: u64,
        /// Independently confirmed position.
        confirmed_seq: u64,
        /// Lowercase hexadecimal tip digest.
        head_hash: String,
        /// Stable ledger identity.
        ledger_id: String,
        /// Current epoch.
        database_epoch: String,
        /// Receipt writer identity.
        signer_key_id: String,
        /// Whether a second signature covered the requested prefix.
        used_prefix_anchor: bool,
    },
    /// The coordinator rejected the local history.
    ContinuityViolation {
        /// Last local position.
        last_seq: u64,
        /// Independently confirmed position.
        confirmed_seq: u64,
        /// Lowercase hexadecimal tip digest.
        head_hash: String,
    },
}

const PENDING_KEY: &str = "export_head_anchor_pending";

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingAnchor {
    epoch: String,
    challenge_required_prefix_seq: Option<u64>,
    submitted_last_seq: u64,
}

#[derive(serde::Serialize)]
struct WireEpochLink {
    previous_epoch: String,
    previous_confirmed_seq: u64,
    previous_head_hash: String,
}

#[derive(serde::Serialize)]
struct WireExportHead {
    signer_key_id: String,
    ledger_id: String,
    database_epoch: String,
    epoch_link: Option<WireEpochLink>,
    first_seq: u64,
    last_seq: u64,
    head_hash: String,
    total_entries: u64,
    confirmed_seq: u64,
    confirmed_head_hash: Option<String>,
    checkpoint_digest: Option<String>,
    exported_at_ms: u64,
    auditor_nonce_hex: String,
    signature_hex: String,
}

impl From<ExportHeadV1> for WireExportHead {
    fn from(head: ExportHeadV1) -> Self {
        Self {
            signer_key_id: head.signer_key_id,
            ledger_id: head.ledger_id.as_str().into(),
            database_epoch: head.database_epoch.as_str().into(),
            epoch_link: head.epoch_link.map(|link| WireEpochLink {
                previous_epoch: link.previous_epoch.as_str().into(),
                previous_confirmed_seq: link.previous_confirmed_seq,
                previous_head_hash: link.previous_head_hash.to_oags_string(),
            }),
            first_seq: head.first_seq,
            last_seq: head.last_seq,
            head_hash: head.head_hash.to_oags_string(),
            total_entries: head.total_entries,
            confirmed_seq: head.confirmed_seq,
            confirmed_head_hash: head.confirmed_head_hash.map(|h| h.to_oags_string()),
            checkpoint_digest: head.checkpoint_digest.map(|h| h.to_oags_string()),
            exported_at_ms: head.exported_at_ms.get(),
            auditor_nonce_hex: head.auditor_nonce_hex,
            signature_hex: hex::encode(head.signature),
        }
    }
}

#[derive(serde::Serialize)]
struct Submission {
    schema_version: u8,
    challenge_id: String,
    export_head: WireExportHead,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix_anchor_head: Option<WireExportHead>,
}

fn opaque(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn failure(error: Failure) -> Result<ExportHeadAnchorOutcome, RuntimeError> {
    match error {
        Failure::Unsupported => Ok(ExportHeadAnchorOutcome::UnsupportedByCoordinator),
        Failure::SignatureInvalid | Failure::Forbidden => Err(denied()),
        _ => Err(from_reason(ReasonCode::CoordinatorUnavailable)),
    }
}

impl Runtime {
    /// Fix host consent once for this runtime and all its clones.
    pub fn enable_export_head_anchor_opt_in(
        &self,
        tenant: Option<TenantId>,
    ) -> Result<(), RuntimeError> {
        if self.inner.coordinator.get().is_some() {
            return Err(denied());
        }
        self.inner
            .export_head_anchor_opt_in
            .set(tenant)
            .map_err(|_| denied())
    }
    /// Return the sole tenant authorized to publish receipt heads.
    pub fn export_head_anchor_opt_in(&self) -> Option<&TenantId> {
        self.inner
            .export_head_anchor_opt_in
            .get()
            .and_then(Option::as_ref)
    }

    pub(super) fn check_anchor_scope(
        &self,
        tx: &Tx<'_>,
        tenant: &TenantId,
        log: &[LedgerReceiptEntry],
        identity: &(LedgerId, DatabaseEpoch),
    ) -> Result<(), StoreError> {
        let key = &self.strict().ok_or(INVALID)?.receipt_signing_key_id;
        if tx.has_other_tenant_records(tenant.as_str())?
            || !opaque(identity.0.as_str(), "ldg_")
            || !(opaque(identity.1.as_str(), "db_") || opaque(identity.1.as_str(), "ep_"))
            || !(1..=64).contains(&key.len())
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        {
            return Err(INVALID.into());
        }
        for entry in log {
            let LedgerReceiptEntry::V2(event) = entry else {
                continue;
            };
            let owned = match &event.subject {
                ReceiptSubject::Tenant { tenant_id } => tenant_id == tenant,
                ReceiptSubject::Session {
                    session_id,
                    task_id,
                } => tx
                    .get_session(session_id)?
                    .is_some_and(|s| &s.tenant_id == tenant && &s.task_id == task_id),
                ReceiptSubject::Action { .. } => true,
            };
            if !owned {
                return Err(INVALID.into());
            }
        }
        Ok(())
    }

    fn accept_anchor_epoch(&self, epoch: &str) -> Result<(), RuntimeError> {
        self.immediate(|tx| {
            tx.set_meta(EPOCH_KEY, epoch)?;
            tx.delete_meta(PENDING_KEY)
        })
    }

    // Only a change to exactly the submitted position proves that the coordinator
    // accepted the first head of a restored epoch.
    fn recover_anchor(&self, epoch: &str, required: Option<u64>) -> Result<bool, RuntimeError> {
        let Some(raw) = self.read(|tx| tx.get_meta(PENDING_KEY))? else {
            return Ok(false);
        };
        let unavailable = || from_reason(ReasonCode::CoordinatorUnavailable);
        let pending: PendingAnchor = serde_json::from_str(&raw).map_err(|_| unavailable())?;
        if pending.epoch != epoch {
            return Ok(false);
        }
        let submitted = Some(pending.submitted_last_seq);
        if pending.submitted_last_seq == 0 || submitted == pending.challenge_required_prefix_seq {
            return Err(unavailable());
        }
        if required == submitted {
            self.accept_anchor_epoch(epoch)?;
            return Ok(true);
        }
        if required != pending.challenge_required_prefix_seq {
            return Err(unavailable());
        }
        Ok(false)
    }

    async fn sign_submission(
        &self,
        tenant: &TenantId,
        challenge: ExportHeadChallengeReply,
    ) -> Result<Submission, RuntimeError> {
        let _guard = self.inner.confirmation.lock().await;
        self.refuse_while_restoring()?;
        let (snapshot, same_epoch) = self
            .export_snapshot(
                &challenge.auditor_nonce_hex,
                Some((tenant, challenge.expires_at_ms)),
            )
            .await?;
        let head = snapshot.export_head;
        let same_epoch = same_epoch
            || self.recover_anchor(head.database_epoch.as_str(), challenge.required_prefix_seq)?;
        let prefix = challenge
            .required_prefix_seq
            .filter(|&n| same_epoch && n < head.last_seq)
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| snapshot.entries.get(..n))
            .filter(|rows| rows.last().is_some_and(|e| e.seq() == rows.len() as u64));
        let prefix_anchor_head = if let Some(rows) = prefix {
            let n = rows.len() as u64;
            let nonce = derive_prefix_anchor_nonce_hex(&challenge.auditor_nonce_hex, n);
            let signer = self.strict().ok_or_else(denied)?.signer()?;
            if challenge.expires_at_ms <= self.time()?.instant.unix_ms() {
                return Err(from_reason(ReasonCode::CoordinatorUnavailable));
            }
            let signed = ExportHeadV1 {
                first_seq: 1,
                last_seq: n,
                total_entries: n,
                head_hash: rows.last().ok_or_else(denied)?.entry_hash(),
                confirmed_seq: 0,
                confirmed_head_hash: None,
                checkpoint_digest: None,
                auditor_nonce_hex: nonce.clone(),
                signature: [0; 64],
                ..head.clone()
            }
            .sign(&FipsHasher, &signer)
            .map_err(|_| denied())?;
            signed
                .verify_head_binding(
                    TrustedKey {
                        id: signer.key_id(),
                        public_key: &signer.public_key(),
                    },
                    Some(&nonce),
                    rows,
                    None,
                    &head.ledger_id,
                    &head.database_epoch,
                    head.epoch_link.as_ref(),
                    &FipsHasher,
                    &FipsEd25519Verifier,
                )
                .map_err(|_| denied())?;
            Some(signed.into())
        } else {
            None
        };
        Ok(Submission {
            schema_version: 1,
            challenge_id: challenge.challenge_id,
            export_head: head.into(),
            prefix_anchor_head,
        })
    }

    /// Publish only signed heads for a single-tenant strict ledger. Retry one stale challenge.
    /// An authenticated authority response without the capability or an unsupported
    /// endpoint suppresses probes for 60 seconds. A positive response clears that
    /// denial. On startup or after idle expiry the challenge itself probes support.
    pub async fn anchor_receipt_head(
        &self,
        tenant_id: &TenantId,
    ) -> Result<ExportHeadAnchorOutcome, RuntimeError> {
        use ExportHeadAnchorOutcome::*;
        let Some(tenant) = self.export_head_anchor_opt_in() else {
            return Ok(Disabled);
        };
        if tenant != tenant_id || self.strict().is_none() {
            return Err(denied());
        }
        let Some(client) = self
            .inner
            .coordinator
            .get()
            .filter(|c| c.authenticated_exchanges())
        else {
            return Ok(UnsupportedByCoordinator);
        };
        let _attempt = self.inner.anchor_lock.lock().await;
        let mut retried = false;
        loop {
            self.refuse_while_restoring()?;
            if !self.anchor_supported()? {
                return Ok(UnsupportedByCoordinator);
            }
            self.read(|tx| {
                self.check_anchor_scope(tx, tenant, &entries(tx)?, &self.identity(tx)?)
            })?;
            let challenge = match client.request_export_head_challenge().await {
                Ok(c) => c,
                Err(Failure::StaleChallengeConflict) if !retried => {
                    retried = true;
                    continue;
                }
                Err(Failure::Unsupported) => {
                    self.note_anchor_unsupported(self.time()?.instant.unix_ms());
                    return Ok(UnsupportedByCoordinator);
                }
                Err(e) => return failure(e),
            };
            challenge.validate().map_err(from_reason)?;
            let challenge_required_prefix_seq = challenge.required_prefix_seq;
            let submission = self.sign_submission(tenant, challenge).await?;
            let head = &submission.export_head;
            let body = serde_json::to_vec(&submission).map_err(|_| denied())?;
            if !self.anchor_supported()? {
                return Ok(UnsupportedByCoordinator);
            }
            let last_seq = head.last_seq;
            let confirmed_seq = head.confirmed_seq;
            let head_hash = head
                .head_hash
                .strip_prefix("sha-256:")
                .ok_or_else(denied)?
                .to_owned();
            let pending = serde_json::to_string(&PendingAnchor {
                epoch: head.database_epoch.clone(),
                challenge_required_prefix_seq,
                submitted_last_seq: last_seq,
            })
            .map_err(|_| denied())?;
            self.immediate(|tx| tx.set_meta(PENDING_KEY, &pending))?;
            let result = client.submit_export_head_anchor(body).await;
            if matches!(
                result,
                Err(Failure::ContinuityViolation
                    | Failure::SignatureInvalid
                    | Failure::Forbidden
                    | Failure::Unsupported
                    | Failure::StaleChallengeConflict
                    | Failure::RateLimited)
            ) {
                self.immediate(|tx| tx.delete_meta(PENDING_KEY))?;
            }
            match result {
                Ok(reply) => {
                    reply.validate().map_err(from_reason)?;
                    self.accept_anchor_epoch(&head.database_epoch)?;
                    return Ok(Anchored {
                        integrity_status: reply.integrity_status,
                        last_seq,
                        confirmed_seq,
                        head_hash,
                        ledger_id: head.ledger_id.as_str().into(),
                        database_epoch: head.database_epoch.as_str().into(),
                        signer_key_id: head.signer_key_id.clone(),
                        used_prefix_anchor: submission.prefix_anchor_head.is_some(),
                    });
                }
                Err(Failure::StaleChallengeConflict) if !retried => retried = true,
                Err(Failure::Unsupported) => {
                    self.note_anchor_unsupported(self.time()?.instant.unix_ms());
                    return Ok(UnsupportedByCoordinator);
                }
                Err(Failure::ContinuityViolation) => {
                    return Ok(ContinuityViolation {
                        last_seq,
                        confirmed_seq,
                        head_hash,
                    })
                }
                Err(e) => return failure(e),
            }
        }
    }
}

#[test]
fn prefix_nonce_matches_sha256_vector() {
    assert_eq!(
        derive_prefix_anchor_nonce_hex(&"ab".repeat(32), 12345),
        "63b69ca50cb51bb2947860fd34896ce73824770c8168007141b66bc8739b07d0"
    );
}
