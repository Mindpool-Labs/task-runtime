//! Signed dispatch evidence and the transition from a committed marker to a send permit.
pub(crate) mod anchoring;
use crate::{
    checkpoint::{
        anchor, denied, epoch_link, verify_genesis, Confirmation, DefenseEventConfirmation,
        RestoreSnapshot,
    },
    error::from_reason,
    runtime::Runtime,
    wire::LedgerEntry,
};
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier, Hasher};
use neuronedge_os_receipts::*;
use neuronedge_os_types::*;
use task_runtime_core::{
    canonical,
    error::RuntimeError,
    instant::Instant,
    reason::ReasonCode,
    records::{
        action_intent::ActionIntent,
        action_receipt::{ActionReceipt, OutcomeState},
        grant::AuthorityGrant,
    },
};
use task_runtime_store::{LiveAuthorization, ReceiptRequest, StoreError, StoredReservation, Tx};
use ReceiptKind::*;
fn revocation_event(kind: DefenseEventKind) -> bool {
    matches!(
        kind,
        DefenseEventKind::FleetRevocationApplied | DefenseEventKind::RevocationEquivocation
    )
}
fn mandatory_checkpoint(kind: DefenseEventKind) -> bool {
    revocation_event(kind)
        || matches!(
            kind,
            DefenseEventKind::CanaryTripped
                | DefenseEventKind::SessionContained
                | DefenseEventKind::SinkholeEngaged
                | DefenseEventKind::SinkholeClosed
        )
}
const INVALID: ReasonCode = ReasonCode::AuthorityDenied;
fn invalid<T>(_: T) -> StoreError {
    INVALID.into()
}
fn hash(v: &impl serde::Serialize) -> Result<Sha256Digest, StoreError> {
    Ok(Sha256Digest::from_bytes(
        FipsHasher.sha256(&canonical::bytes(v)?),
    ))
}
pub(crate) fn legacy(
    log: impl IntoIterator<Item = LedgerReceiptEntry>,
) -> Result<Vec<ReceiptEntry>, RuntimeError> {
    log.into_iter()
        .map(|entry| match entry {
            LedgerReceiptEntry::V1(e) => Ok(e),
            LedgerReceiptEntry::V2(_) => Err(denied()),
        })
        .collect()
}
fn tip(tx: &Tx<'_>) -> Result<(u64, Sha256Digest, bool), StoreError> {
    let Some(bytes) = tx.last_neuron_receipt()? else {
        return Ok((0, Sha256Digest::from_bytes([0; 32]), false));
    };
    let LedgerEntry(last) = serde_json::from_slice(&bytes).map_err(invalid)?;
    Ok((
        last.seq(),
        last.entry_hash(),
        matches!(last, LedgerReceiptEntry::V2(_)),
    ))
}
fn persist(tx: &mut Tx<'_>, entry: LedgerReceiptEntry) -> Result<(), StoreError> {
    tx.append_neuron_receipt(
        entry.seq(),
        &serde_json::to_vec(&LedgerEntry(entry)).map_err(invalid)?,
    )
}
fn entries(tx: &Tx<'_>) -> Result<Vec<LedgerReceiptEntry>, StoreError> {
    tx.neuron_receipts()?
        .into_iter()
        .map(|b| {
            serde_json::from_slice::<LedgerEntry>(&b)
                .map(|e| e.0)
                .map_err(invalid)
        })
        .collect()
}
fn roots(tx: &Tx<'_>) -> Result<(Sha256Digest, Sha256Digest), StoreError> {
    let i = index(&tx.live_authorizations()?)?;
    Ok(live_state_roots(
        &i.approvals,
        &i.grants,
        &i.holds,
        &FipsHasher,
    ))
}
pub(crate) fn attempt_action(attempt: &str) -> Result<ActionId, StoreError> {
    let suffix = attempt.split_once('_').ok_or(INVALID)?.1;
    ActionId::parse(&format!("act_{suffix}")).map_err(invalid)
}
pub(crate) fn index(rows: &[LiveAuthorization]) -> Result<LiveStateIndex, StoreError> {
    let mut index = LiveStateIndex::default();
    for a in rows {
        let id = ActionId::parse(&a.action_id).map_err(invalid)?;
        if let Some(d) = a.reservation {
            index.holds.insert(id.clone(), Sha256Digest::from_bytes(d));
        }
        let set = if a.grant {
            &mut index.grants
        } else {
            &mut index.approvals
        };
        set.insert((id, a.digest, a.nonce.clone()));
    }
    Ok(index)
}
fn reservation_hash(a: &ActionIntent, r: &StoredReservation) -> Result<Sha256Digest, StoreError> {
    hash(&(
        &a.budget_reservation_id,
        &r.org_id,
        &r.grant_id,
        &r.reservation.values,
        &a.attempt_id,
    ))
}
struct Once(Option<[u8; 32]>);
impl ChallengeSink for Once {
    fn consume(&mut self, c: &[u8; 32]) -> bool {
        self.0.take() == Some(*c)
    }
}
const MAX_AGE_MS: u64 = 30_000;
pub(crate) struct SendPermit {
    checkpoint: Option<(DispatchPermit, u64)>,
    pub(crate) generation: Option<u64>,
    pub(crate) online_until: Option<(u64, u64)>,
}
impl SendPermit {
    pub(crate) fn check(&self, a: &ActionIntent, now: Instant) -> Result<(), ReasonCode> {
        if self
            .online_until
            .is_some_and(|(start, until)| now.unix_ms() < start || now.unix_ms() >= until)
        {
            return Err(INVALID);
        }
        if let Some((p, at)) = &self.checkpoint {
            if *p.action_id() != attempt_action(a.attempt_id.as_str()).map_err(|_| INVALID)?
                || now.unix_ms() < *at
                || now.unix_ms() - *at > MAX_AGE_MS
            {
                return Err(INVALID);
            }
        }
        Ok(())
    }
    pub(crate) fn consume(
        self,
        a: &ActionIntent,
        rt: &Runtime,
    ) -> Result<Option<DispatchPermit>, ReasonCode> {
        self.check_now(a, rt)?;
        Ok(self.checkpoint.map(|(permit, _)| permit))
    }
    pub(crate) fn check_now(&self, a: &ActionIntent, rt: &Runtime) -> Result<(), ReasonCode> {
        if self.checkpoint.is_none() && self.online_until.is_none() {
            return Ok(());
        }
        self.check(a, rt.time().map_err(|e| e.reason_code)?.instant)
    }
}
impl Runtime {
    pub(crate) async fn ledger_lock(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.strict()?;
        Some(self.inner.confirmation.lock().await)
    }
    fn identity(&self, tx: &Tx<'_>) -> Result<(LedgerId, DatabaseEpoch), StoreError> {
        let (ledger, epoch) = self.signing_identity(tx)?;
        Ok((
            LedgerId::parse(&ledger).map_err(invalid)?,
            DatabaseEpoch::parse(&epoch).map_err(invalid)?,
        ))
    }
    // An unsent attempt has no DispatchStarted record. Its detached signature
    // cannot settle a live hold or race the ledger confirmation.
    fn closure_bytes(&self, tx: &Tx<'_>, receipt: &ActionReceipt) -> Result<Vec<u8>, StoreError> {
        Ok(canonical::bytes(&(
            "neuronedge-os.no-send.v1",
            self.signing_identity(tx)?,
            receipt,
        ))?)
    }
    pub(crate) fn close_verified(
        &self,
        req: &task_runtime_store::NoEffectRequest,
    ) -> Result<ActionReceipt, StoreError> {
        self.inner.store.immediate(|tx| {
            let receipt = tx.close_unsent(req)?;
            if let Some(cfg) = self.strict() {
                let signature = cfg
                    .signer()
                    .map_err(invalid)?
                    .sign(&self.closure_bytes(tx, &receipt)?)
                    .map_err(invalid)?;
                tx.bind_no_send(&receipt.attempt_id, &signature)?;
            }
            Ok(receipt)
        })
    }
    pub(crate) fn require_signed_closure(&self, a: &ActionIntent) -> Result<(), RuntimeError> {
        let Some(cfg) = self.strict() else {
            return Ok(());
        };
        let signer = cfg.signer()?;
        self.read(|tx| {
            let (receipt, _) = tx
                .get_receipt_for(&a.action_id, &a.attempt_id)?
                .ok_or(INVALID)?;
            if receipt.outcome_state != OutcomeState::KnownNoEffect
                || receipt.attempt_id != a.attempt_id
                || receipt.action_id != a.action_id
            {
                return Err(INVALID.into());
            }
            if let Some(sig) = tx.no_send_signature(&a.attempt_id)? {
                return FipsEd25519Verifier
                    .verify(
                        &signer.public_key(),
                        &self.closure_bytes(tx, &receipt)?,
                        &sig,
                    )
                    .map_err(invalid);
            }
            let id = attempt_action(a.attempt_id.as_str())?;
            let (ledger, epoch) = self.identity(tx)?;
            let e = entries(tx)?
                .into_iter()
                .rev()
                .find(|e| match e {
                    LedgerReceiptEntry::V1(e) => e.action_id == id,
                    LedgerReceiptEntry::V2(e) => {
                        matches!(&e.subject,ReceiptSubject::Action{action_id} if action_id==&id)
                            && !matches!(e.kind, ReceiptKindV2::DefenseEvent { .. })
                    }
                })
                .ok_or(INVALID)?;
            let digest = hash(&receipt)?;
            let known = match &e {
                LedgerReceiptEntry::V1(e) => {
                    e.kind == DispatchOutcomeKnown && e.payload_digest == digest
                }
                LedgerReceiptEntry::V2(e) => {
                    e.kind == ReceiptKindV2::DispatchOutcomeKnown && e.payload_digest == digest
                }
            };
            if !known
                || e.ledger_id() != &ledger
                || e.database_epoch() != &epoch
                || e.signer_key_id() != signer.key_id()
            {
                return Err(INVALID.into());
            }
            e.verify(&signer.public_key(), &FipsHasher, &FipsEd25519Verifier)
                .map_err(invalid)
        })
    }
    pub(crate) fn verify_snapshot(&self, s: &RestoreSnapshot) -> Result<(), RuntimeError> {
        let cfg = self.strict().ok_or_else(denied)?;
        let signer = cfg.signer()?;
        let pk = signer.public_key();
        let key = TrustedKey {
            id: &cfg.checkpoint_verifying_key_id,
            public_key: &cfg.checkpoint_verifying_key,
        };
        let cp = &s.checkpoint;
        let i = index(&s.live).map_err(|_| denied())?;
        if cp.ledger_id.as_str() != self.hardware_identity()?.0
            || live_state_roots(&i.approvals, &i.grants, &i.holds, &FipsHasher)
                != (cp.consumed_approvals_digest, cp.active_reservations_digest)
        {
            return Err(denied());
        }
        if cp.confirmed_seq == 0 {
            return verify_genesis(cp, key);
        }
        cp.verify_checkpoint(
            key,
            TrustedKey {
                id: signer.key_id(),
                public_key: &pk,
            },
            &FipsHasher,
            &FipsEd25519Verifier,
        )
        .map_err(|_| denied())
    }
    fn append(
        &self,
        tx: &mut Tx<'_>,
        action_id: ActionId,
        now: Instant,
        events: impl IntoIterator<Item = (ReceiptKind, Sha256Digest, Option<String>)>,
    ) -> Result<(), StoreError> {
        let signer = self.strict().ok_or(INVALID)?.signer().map_err(invalid)?;
        let (ledger_id, database_epoch) = self.identity(tx)?;
        let (mut seq, mut prev_hash, v2) = tip(tx)?;
        let zero = Sha256Digest::from_bytes([0; 32]);
        for (kind, payload_digest, consumed_nonce) in events {
            seq = seq.checked_add(1).ok_or(INVALID)?;
            let timestamp_ms = TimestampMs::new(now.unix_ms()).map_err(invalid)?;
            // An epoch can upgrade once. After the first defense event all actions use v2.
            let entry = if v2 {
                LedgerReceiptEntry::V2(
                    ReceiptEntryV2 {
                        schema_version: 2,
                        seq,
                        ledger_id: ledger_id.clone(),
                        database_epoch: database_epoch.clone(),
                        subject: ReceiptSubject::Action {
                            action_id: action_id.clone(),
                        },
                        kind: kind.into(),
                        timestamp_ms,
                        payload_digest,
                        consumed_nonce,
                        prev_hash,
                        entry_hash: zero,
                        signer_key_id: String::new(),
                        signature: [0; 64],
                    }
                    .sign(&FipsHasher, &signer)
                    .map_err(invalid)?,
                )
            } else {
                LedgerReceiptEntry::V1(
                    ReceiptEntry {
                        seq,
                        ledger_id: ledger_id.clone(),
                        database_epoch: database_epoch.clone(),
                        action_id: action_id.clone(),
                        kind,
                        timestamp_ms,
                        payload_digest,
                        consumed_nonce,
                        prev_hash,
                        entry_hash: zero,
                        signer_key_id: String::new(),
                        signature: [0; 64],
                    }
                    .sign(&FipsHasher, &signer)
                    .map_err(invalid)?,
                )
            };
            prev_hash = entry.entry_hash();
            persist(tx, entry)?;
        }
        Ok(())
    }
    pub(crate) fn log_grant(
        &self,
        tx: &mut Tx<'_>,
        g: &AuthorityGrant,
        challenge: [u8; 32],
        now: Instant,
    ) -> Result<(), StoreError> {
        let nonce = hex::encode(challenge);
        let id = ActionId::parse(&format!("act_{}", &nonce[..32])).map_err(invalid)?;
        let digest = hash(g)?;
        tx.insert_live_authorization(&LiveAuthorization {
            action_id: id.as_str().into(),
            grant: true,
            digest: *digest.as_bytes(),
            nonce: nonce.clone(),
            reservation: None,
        })?;
        self.append(tx, id, now, [(GrantIssued, digest, Some(nonce))])
    }
    fn marker_digests(
        &self,
        a: &ActionIntent,
        r: &StoredReservation,
    ) -> Result<(Sha256Digest, Sha256Digest), StoreError> {
        let adapter = self
            .inner
            .adapters
            .actions
            .get(&a.adapter_id)
            .ok_or(INVALID)?;
        if let Some(bytes) = adapter.action_commitment(a, &r.reservation.values)? {
            let record = Sha256Digest::from_bytes(bytes);
            return Ok((record, record));
        }
        Ok((
            Sha256Digest::parse_oags(&a.approval_binding_digest.to_string()).map_err(invalid)?,
            hash(a)?,
        ))
    }

    pub(crate) fn log_marker(
        &self,
        tx: &mut Tx<'_>,
        a: &ActionIntent,
        r: &StoredReservation,
        now: Instant,
    ) -> Result<(), StoreError> {
        if self.strict().is_none() {
            return Ok(());
        }
        self.check_marker_authority(tx, a)?;
        tx.bind_attempt(a)?;
        let attempt = attempt_action(a.attempt_id.as_str())?;
        let nonce = if let Some(reference) = &a.approval_ref {
            tx.get_approval(&reference.id)?.ok_or(INVALID)?.nonce
        } else {
            // A policy-exempt action still consumes a single-use authorization slot.
            format!("policy:{}", a.attempt_id)
        };
        let (approval, dispatch) = self.marker_digests(a, r)?;
        let reservation = reservation_hash(a, r)?;
        tx.insert_live_authorization(&LiveAuthorization {
            action_id: attempt.as_str().into(),
            grant: false,
            digest: *approval.as_bytes(),
            nonce: nonce.clone(),
            reservation: Some(*reservation.as_bytes()),
        })?;
        self.append(
            tx,
            attempt,
            now,
            [
                (
                    IntentRecorded,
                    hash(&(&a.operation_id, &a.attempt_id, &a.grant_ref))?,
                    None,
                ),
                (BudgetReserved, reservation, None),
                (ApprovalConsumed, approval, Some(nonce)),
                (DispatchStarted, dispatch, None),
            ],
        )
    }
    pub(crate) fn record_signed_outcome(
        &self,
        req: &ReceiptRequest,
    ) -> Result<ActionIntent, StoreError> {
        self.inner
            .store
            .immediate(|tx| self.commit_signed_outcome(tx, req))
    }
    pub(crate) fn commit_signed_outcome(
        &self,
        tx: &mut Tx<'_>,
        req: &ReceiptRequest,
    ) -> Result<ActionIntent, StoreError> {
        if let Some(task) = &req.task {
            if task.next.state == task_runtime_core::state::TaskState::Cancelled {
                if let Some(lease) = &task.next.execution_lease_ref {
                    crate::tasks::stop_live_lease(tx, &lease.id, &req.actor, req.now)?;
                }
            }
        }
        let a = tx.record_receipt(req)?;
        self.log_outcome(tx, &req.receipt, req.now)?;
        Ok(a)
    }
    pub(crate) fn log_outcome(
        &self,
        tx: &mut Tx<'_>,
        receipt: &ActionReceipt,
        now: Instant,
    ) -> Result<(), StoreError> {
        if self.strict().is_none() {
            return Ok(());
        }
        let attempt = attempt_action(receipt.attempt_id.as_str())?;
        let kind = if receipt.outcome_state == OutcomeState::Unknown {
            DispatchOutcomeUnknown
        } else {
            tx.settle_live_authorization(&task_runtime_core::ids::Id::parse(attempt.as_str())?)?;
            DispatchOutcomeKnown
        };
        self.append(tx, attempt, now, [(kind, hash(receipt)?, None)])
    }
    /// Trusted host only. Export a legacy log. Refuse mixed logs instead of silently omitting entries.
    pub async fn export_neuronedge_os_receipts(
        &self,
    ) -> Result<(Vec<ReceiptEntry>, Option<ExternalCheckpoint>), RuntimeError> {
        let (log, cp) = self.export_neuronedge_os_ledger().await?;
        Ok((legacy(log)?, cp))
    }
    /// Trusted host only. Export all signed entries and the external checkpoint.
    pub async fn export_neuronedge_os_ledger(
        &self,
    ) -> Result<(Vec<LedgerReceiptEntry>, Option<ExternalCheckpoint>), RuntimeError> {
        let cfg = self.strict().ok_or_else(denied)?;
        let _lock = self.inner.confirmation.lock().await;
        let cp = cfg.checkpoint_sink.latest_confirmed().await?;
        Ok((self.read(entries)?, cp))
    }
    pub(crate) async fn confirm_marker(
        &self,
        a: &ActionIntent,
    ) -> Result<SendPermit, RuntimeError> {
        let Some(cfg) = self.strict() else {
            return Ok(SendPermit {
                checkpoint: None,
                generation: None,
                online_until: None,
            });
        };
        let id = attempt_action(a.attempt_id.as_str()).map_err(|_| denied())?;
        let (reservation, approval, dispatch) = self.read(|tx| {
            let stored = tx
                .get_reservation(&a.budget_reservation_id)?
                .ok_or(INVALID)?;
            let (approval, dispatch) = self.marker_digests(a, &stored)?;
            Ok((reservation_hash(a, &stored)?, approval, dispatch))
        })?;
        let signer = cfg.signer()?;
        let pk = signer.public_key();
        let keys = trust(cfg, signer.key_id(), &pk);
        let c = self.confirm_tip(Some(a), keys).await?;
        verify_pre_dispatch_checkpoint_ledger(
            Some(&c.cp),
            &c.log,
            &c.cp.ledger_id,
            &c.cp.database_epoch,
            c.previous.as_ref(),
            c.link.as_ref(),
            c.carry.as_ref(),
            &id,
            &approval,
            &reservation,
            &dispatch,
            &c.challenge,
            &c.requirements,
            DispatchOrigin::FreshLocalWriter,
            &mut Once(Some(c.challenge)),
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        )
        .map(|permit| SendPermit {
            checkpoint: Some((permit, c.cp.checkpointed_at.get())),
            generation: None,
            online_until: None,
        })
        .map_err(|_| denied())
    }
    fn verified_base(
        &self,
        base: Option<Vec<u8>>,
    ) -> Result<Option<RestoreSnapshot>, RuntimeError> {
        let base: Option<RestoreSnapshot> = base
            .map(|b| serde_json::from_slice(&b))
            .transpose()
            .map_err(|_| denied())?;
        if let Some(b) = &base {
            self.verify_snapshot(b)?;
        }
        Ok(base)
    }
    // The caller holds the shared confirmation mutex through verification.
    async fn confirm_tip(
        &self,
        action: Option<&ActionIntent>,
        keys: TrustKeys<'_>,
    ) -> Result<Confirmed, RuntimeError> {
        let cfg = self.strict().ok_or_else(denied)?;
        let ((ledger, epoch), log, rows, counts, base, live) = self.read(|tx| {
            Ok((
                self.identity(tx)?,
                entries(tx)?,
                tx.live_authorizations()?,
                tx.hardware_counts()?,
                tx.epoch_base()?,
                roots(tx)?,
            ))
        })?;
        let snapshot = self.verified_base(base)?;
        let base = snapshot.as_ref().filter(|b| b.checkpoint.confirmed_seq > 0);
        let link = base.map(|b| epoch_link(&b.checkpoint));
        let carry = base
            .map(|b| index(&b.live))
            .transpose()
            .map_err(|_| denied())?;
        let sink = &cfg.checkpoint_sink;
        let prior = sink.latest_confirmed().await?;
        let prior = prior.ok_or_else(|| from_reason(ReasonCode::DependencyUnavailable))?;
        if prior.ledger_id != ledger {
            return Err(denied());
        }
        let previous = if prior.confirmed_seq == 0 {
            verify_genesis(&prior, keys.checkpoint)?;
            if prior.database_epoch != epoch
                && snapshot.as_ref().map(|s| &s.checkpoint) != Some(&prior)
            {
                return Err(denied());
            }
            None
        } else {
            prior
                .verify_checkpoint(
                    keys.checkpoint,
                    keys.writer,
                    &FipsHasher,
                    &FipsEd25519Verifier,
                )
                .map_err(|_| denied())?;
            if prior.database_epoch != epoch {
                if base.map(|b| &b.checkpoint) != Some(&prior) {
                    return Err(denied());
                }
                None
            } else {
                if prior.epoch_link != link
                    || prior.confirmed_seq >= log.len() as u64
                    || log
                        .get(prior.confirmed_seq as usize - 1)
                        .map(LedgerReceiptEntry::entry_hash)
                        != Some(prior.head_hash)
                {
                    return Err(denied());
                }
                Some(anchor(&prior))
            }
        };
        let challenge = sink.challenge()?;
        let now =
            || TimestampMs::new(self.time()?.instant.unix_ms()).map_err(|_| from_reason(INVALID));
        let cp = if let Some(a) = action {
            sink.confirm_pre_dispatch(Confirmation {
                entries: &log,
                writer: keys.writer,
                expected_previous_head: Some(prior.head_hash),
                attempt_id: a.attempt_id.as_str(),
                live: &rows,
                counts: &counts,
                approval_id: a.approval_ref.as_ref().map(|r| r.id.as_str()),
                challenge,
                now: now()?,
                epoch_link: link.clone(),
                carry_over: carry.as_ref(),
            })
            .await?
        } else {
            sink.confirm_defense_event(DefenseEventConfirmation {
                entries: &log,
                writer: keys.writer,
                expected_previous_head: Some(prior.head_hash),
                live: &rows,
                counts: &counts,
                challenge,
                now: now()?,
                epoch_link: link.clone(),
                carry_over: carry.as_ref(),
            })
            .await?
        };
        if cp.ledger_id != ledger
            || cp.database_epoch != epoch
            || cp.previous_confirmed != previous
            || cp.confirmed_seq != log.len() as u64
            || self.read(roots)? != live
        {
            return Err(denied());
        }
        let requirements = DispatchRequirements {
            now_ms: now()?,
            max_checkpoint_age_ms: MAX_AGE_MS,
            min_confirmed_seq: log.len() as u64,
            live_consumed_approvals_digest: live.0,
            live_active_reservations_digest: live.1,
        };
        Ok(Confirmed {
            cp,
            log,
            previous,
            link,
            carry,
            challenge,
            requirements,
        })
    }
    pub(crate) fn verify_finding(
        &self,
        tx: &Tx<'_>,
        finding: &DefenseFindingV1,
        task: &task_runtime_core::records::task_run::TaskRun,
    ) -> Result<(), StoreError> {
        let bytes = tx.neuron_receipt(finding.receipt_seq)?.ok_or(INVALID)?;
        let LedgerEntry(entry) = serde_json::from_slice(&bytes).map_err(invalid)?;
        let LedgerReceiptEntry::V2(event) = &entry else {
            return Err(INVALID.into());
        };
        let (ledger, epoch) = self.identity(tx)?;
        let signer = self.strict().ok_or(INVALID)?.signer().map_err(invalid)?;
        if event.seq != finding.receipt_seq
            || event.entry_hash != finding.receipt_hash
            || event.ledger_id != ledger
            || event.database_epoch != epoch
            || event.signer_key_id != signer.key_id()
            || !matches!(event.kind,ReceiptKindV2::DefenseEvent{kind,..} if kind==finding.kind)
        {
            return Err(INVALID.into());
        }
        if matches!(
            finding.kind,
            DefenseEventKind::SinkholeEngaged | DefenseEventKind::SinkholeClosed
        ) {
            // Scores only increase and taint marks accumulate. A delayed finding
            // can describe an earlier snapshot within these durable bounds.
            let (classes, _) = tx.task_taint_classes(&task.task_id)?;
            if !matches!(event.subject, ReceiptSubject::Session { .. })
                || !matches!(event.kind, ReceiptKindV2::DefenseEvent { severity, .. } if severity.ocsf_severity_id() == finding.severity_id)
                || finding.occurred_at_ms != event.timestamp_ms
                || finding.friction_score > tx.task_friction_score(&task.task_id)?
                || !finding
                    .taint_classes
                    .iter()
                    .all(|class| classes.contains(class))
            {
                return Err(INVALID.into());
            }
        }
        let owned = match &event.subject {
            ReceiptSubject::Session {
                session_id,
                task_id,
            } => {
                session_id == &finding.local_session_id && task_id.as_str() == task.task_id.as_str()
            }
            ReceiptSubject::Tenant { tenant_id } => tenant_id.as_str() == task.org_id.as_str(),
            ReceiptSubject::Action { action_id } => tx
                .get_action(&task_runtime_core::ids::Id::parse(action_id.as_str())?)?
                .is_some_and(|a| a.task_id == task.task_id && a.org_id == task.org_id),
        };
        if !owned {
            return Err(INVALID.into());
        }
        entry
            .verify(&signer.public_key(), &FipsHasher, &FipsEd25519Verifier)
            .map_err(invalid)
    }
    /// Trusted host only. Commit the signed tenant event and its claim link together.
    pub async fn append_revocation_defense_receipt(
        &self,
        tenant_id: &TenantId,
        directive_digest: &Sha256Digest,
        kind: DefenseEventKind,
        metadata_digest: Sha256Digest,
    ) -> Result<u64, RuntimeError> {
        let _guard = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.inner.confirmation.lock(),
        )
        .await
        .map_err(|_| from_reason(ReasonCode::DependencyUnavailable))?;
        self.refuse_while_restoring()?;
        self.immediate(|tx| {
            let claim = tx
                .get_applied_revocation_directive(tenant_id, directive_digest)?
                .ok_or(INVALID)?;
            let saved = match kind {
                DefenseEventKind::FleetRevocationApplied => claim.receipt_seq,
                DefenseEventKind::RevocationEquivocation if claim.equivocation_detected => {
                    claim.equivocation_receipt_seq
                }
                _ => return Err(INVALID.into()),
            };
            if let Some(seq) = saved {
                return Ok(seq);
            }
            let event = self.append_defense_event_in_tx(
                tx,
                ReceiptSubject::Tenant {
                    tenant_id: tenant_id.clone(),
                },
                ReceiptKindV2::DefenseEvent {
                    kind,
                    severity: DefenseSeverity::Critical,
                    ttp_id: None,
                    metadata_digest,
                },
                *directive_digest,
            )?;
            tx.link_revocation_receipt(tenant_id, directive_digest, kind, event.seq)?;
            Ok(event.seq)
        })
    }

    /// Start a bounded checkpoint attempt after commit. Dropping the handle lets
    /// containment finish immediately, even if the external sink is unavailable.
    pub fn confirm_latest_checkpoint(
        &self,
    ) -> tokio::task::JoinHandle<Result<ExternalCheckpoint, RuntimeError>> {
        let runtime = self.clone();
        tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let _guard = runtime.inner.confirmation.lock().await;
                let seq = runtime.read(|tx| {
                    entries(tx)?
                        .into_iter()
                        .rev()
                        .find_map(|entry| match entry {
                            LedgerReceiptEntry::V2(event)
                                if matches!(event.kind, ReceiptKindV2::DefenseEvent { .. }) =>
                            {
                                Some(event.seq)
                            }
                            _ => None,
                        })
                        .ok_or(INVALID.into())
                })?;
                runtime
                    .confirm_existing_defense_event_locked(seq, None)
                    .await
            })
            .await
            .map_err(|_| from_reason(ReasonCode::DependencyUnavailable))?
        })
    }

    /// Trusted host only. Append a defense observation and authenticate mandatory checkpoints before returning.
    pub async fn record_and_confirm_defense_event(
        &self,
        subject: ReceiptSubject,
        kind: DefenseEventKind,
        severity: DefenseSeverity,
        ttp_id: Option<String>,
        payload_digest: Sha256Digest,
        metadata_digest: Sha256Digest,
    ) -> Result<(ReceiptEntryV2, Option<DefenseEventReceiptConfirmation>), RuntimeError> {
        if kind == DefenseEventKind::DefensePolicyChanged
            || revocation_event(kind)
            || matches!(subject, ReceiptSubject::Tenant { .. })
        {
            return Err(denied());
        }
        let _guard = self.inner.confirmation.lock().await;
        self.refuse_while_restoring()?;
        let event = self.immediate(|tx| {
            self.append_defense_event_in_tx(
                tx,
                subject,
                ReceiptKindV2::DefenseEvent {
                    kind,
                    severity,
                    ttp_id,
                    metadata_digest,
                },
                payload_digest,
            )
        })?;

        if !mandatory_checkpoint(kind) {
            return Ok((event, None));
        }
        let (proof, _) = self.confirm_stored_defense(&event).await?;
        Ok((event, Some(proof)))
    }

    pub(crate) fn append_defense_event_in_tx(
        &self,
        tx: &mut Tx<'_>,
        subject: ReceiptSubject,
        kind: ReceiptKindV2,
        payload_digest: Sha256Digest,
    ) -> Result<ReceiptEntryV2, StoreError> {
        let ReceiptKindV2::DefenseEvent {
            kind: event_kind, ..
        } = &kind
        else {
            return Err(INVALID.into());
        };
        let tenant_only =
            *event_kind == DefenseEventKind::DefensePolicyChanged || revocation_event(*event_kind);
        if tenant_only != matches!(subject, ReceiptSubject::Tenant { .. }) {
            return Err(INVALID.into());
        }
        let signer = self
            .strict()
            .ok_or(ReasonCode::DependencyUnavailable)?
            .signer()
            .map_err(invalid)?;
        let timestamp_ms =
            TimestampMs::new(self.time().map_err(invalid)?.instant.unix_ms()).map_err(invalid)?;
        match &subject {
            ReceiptSubject::Tenant { tenant_id } => {
                TenantId::parse(tenant_id.as_str()).map_err(invalid)?;
            }
            ReceiptSubject::Session {
                session_id,
                task_id,
            } => {
                let session = tx.get_session(session_id)?.ok_or(INVALID)?;
                if &session.task_id != task_id {
                    return Err(INVALID.into());
                }
            }
            ReceiptSubject::Action { action_id } => {
                let id = task_runtime_core::ids::Id::parse(action_id.as_str()).map_err(invalid)?;
                if tx.get_action(&id)?.is_none() {
                    return Err(INVALID.into());
                }
            }
        }
        let (ledger_id, database_epoch) = self.identity(tx)?;
        let (seq, prev_hash, _) = tip(tx)?;
        let entry = ReceiptEntryV2 {
            schema_version: 2,
            seq: seq.checked_add(1).ok_or(INVALID)?,
            ledger_id,
            database_epoch,
            subject,
            kind,
            timestamp_ms,
            payload_digest,
            consumed_nonce: None,
            prev_hash,
            entry_hash: Sha256Digest::from_bytes([0; 32]),
            signer_key_id: String::new(),
            signature: [0; 64],
        }
        .sign(&FipsHasher, &signer)
        .map_err(invalid)?;
        persist(tx, LedgerReceiptEntry::V2(entry.clone()))?;
        Ok(entry)
    }

    /// Trusted host only. Return the verified checkpoint covering a stored observation.
    /// A pending tip gets a fresh challenge. A saved checkpoint is historical evidence
    /// and does not issue another confirmation or consume its challenge again.
    pub async fn confirm_existing_defense_event(
        &self,
        event_seq: u64,
    ) -> Result<ExternalCheckpoint, RuntimeError> {
        let _guard = self.inner.confirmation.lock().await;
        self.confirm_existing_defense_event_locked(event_seq, None)
            .await
    }
    pub(crate) async fn confirm_existing_defense_event_locked(
        &self,
        event_seq: u64,
        policy: Option<&crate::DefensePolicyState>,
    ) -> Result<ExternalCheckpoint, RuntimeError> {
        self.refuse_while_restoring()?;
        let cfg = self.strict().ok_or_else(denied)?;
        let ((ledger, epoch), log, base) =
            self.read(|tx| Ok((self.identity(tx)?, entries(tx)?, tx.epoch_base()?)))?;
        let pos = usize::try_from(event_seq)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .ok_or_else(denied)?;
        let Some(LedgerReceiptEntry::V2(event)) = log.get(pos) else {
            return Err(denied());
        };
        if let Some(p) = policy {
            if event.database_epoch != epoch
                || event.ledger_id != ledger
                || event.payload_digest != *p.effective_policy_digest.as_digest()
                || !matches!(&event.subject,ReceiptSubject::Tenant{tenant_id} if tenant_id==&p.tenant_id)
                || !matches!(
                    event.kind,
                    ReceiptKindV2::DefenseEvent {
                        kind: DefenseEventKind::DefensePolicyChanged,
                        ..
                    }
                )
            {
                return Err(denied());
            }
        }
        if event.seq != event_seq || !matches!(event.kind, ReceiptKindV2::DefenseEvent { .. }) {
            return Err(denied());
        }
        let cp = cfg
            .checkpoint_sink
            .latest_confirmed()
            .await?
            .ok_or_else(|| from_reason(ReasonCode::DependencyUnavailable))?;
        if cp.ledger_id != ledger {
            return Err(denied());
        }
        if cp.database_epoch != epoch || cp.confirmed_seq < event_seq {
            // A fresh checkpoint covers the entire log. The verifier checks
            // the requested event at its own sequence within that prefix.
            if event.database_epoch != epoch || event.ledger_id != ledger {
                return Err(denied());
            }
            return self.confirm_stored_defense(event).await.map(|(_, cp)| cp);
        }
        let base = self
            .verified_base(base)?
            .filter(|b| b.checkpoint.confirmed_seq > 0);
        let link = base.as_ref().map(|b| epoch_link(&b.checkpoint));
        let carry = base
            .as_ref()
            .map(|b| index(&b.live))
            .transpose()
            .map_err(|_| denied())?;
        let signer = cfg.signer()?;
        let pk = signer.public_key();
        let end = usize::try_from(cp.confirmed_seq).map_err(|_| denied())?;
        let prefix = log.get(..end).ok_or_else(denied)?;
        if verify_receipt_chain_ledger(
            prefix,
            Some(&cp),
            &ledger,
            &epoch,
            cp.previous_confirmed.as_ref(),
            link.as_ref(),
            carry.as_ref(),
            trust(cfg, signer.key_id(), &pk),
            &FipsHasher,
            &FipsEd25519Verifier,
        )
        .status
            != VerificationStatus::Verified
        {
            return Err(denied());
        }
        Ok(cp)
    }

    pub(crate) async fn confirm_stored_defense(
        &self,
        event: &ReceiptEntryV2,
    ) -> Result<(DefenseEventReceiptConfirmation, ExternalCheckpoint), RuntimeError> {
        let ReceiptKindV2::DefenseEvent {
            kind,
            metadata_digest,
            ..
        } = event.kind
        else {
            return Err(denied());
        };
        let cfg = self.strict().ok_or_else(denied)?;
        let signer = cfg.signer()?;
        let pk = signer.public_key();
        let keys = trust(cfg, signer.key_id(), &pk);
        let c = self.confirm_tip(None, keys).await?;
        let proof = verify_defense_event_checkpoint(
            Some(&c.cp),
            &c.log,
            &event.ledger_id,
            &event.database_epoch,
            c.previous.as_ref(),
            c.link.as_ref(),
            c.carry.as_ref(),
            event.seq,
            kind,
            &event.entry_hash,
            &event.subject,
            &metadata_digest,
            &c.challenge,
            &c.requirements,
            &mut Once(Some(c.challenge)),
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        )
        .map_err(|_| denied())?;
        Ok((proof, c.cp))
    }

    /// Trusted host only. Sign the complete current epoch and its independently confirmed prefix for an auditor.
    pub async fn export_neuronedge_os_ledger_with_head(
        &self,
        auditor_nonce_hex: &str,
    ) -> Result<LedgerExportSnapshot, RuntimeError> {
        let _guard = self.inner.confirmation.lock().await;
        self.export_snapshot(auditor_nonce_hex, None)
            .await
            .map(|(snapshot, _)| snapshot)
    }

    // The caller holds the confirmation lock through signing and verification.
    async fn export_snapshot(
        &self,
        auditor_nonce_hex: &str,
        anchor: Option<(&TenantId, u64)>,
    ) -> Result<(LedgerExportSnapshot, bool), RuntimeError> {
        if auditor_nonce_hex.len() != 64
            || !auditor_nonce_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(denied());
        }
        let cfg = self.strict().ok_or_else(denied)?;
        let (entries, (ledger_id, database_epoch), base, same_epoch) = self.read(|tx| {
            let log = entries(tx)?;
            let identity = self.identity(tx)?;
            let same_epoch = if let Some((tenant, _)) = anchor {
                self.check_anchor_scope(tx, tenant, &log, &identity)?;
                tx.restore_source()?.is_none()
                    || tx.get_meta(anchoring::EPOCH_KEY)?.as_deref() == Some(identity.1.as_str())
            } else {
                false
            };
            Ok((log, identity, tx.epoch_base()?, same_epoch))
        })?;
        let base = self.verified_base(base)?;
        let prior = base.as_ref().filter(|b| b.checkpoint.confirmed_seq > 0);
        let epoch_link = prior.map(|b| epoch_link(&b.checkpoint));
        let signer = cfg.signer()?;
        let pk = signer.public_key();
        let keys = trust(cfg, signer.key_id(), &pk);
        let cp = cfg
            .checkpoint_sink
            .latest_confirmed()
            .await?
            .ok_or_else(|| from_reason(ReasonCode::DependencyUnavailable))?;
        if cp.ledger_id != ledger_id {
            return Err(denied());
        }
        if cp.confirmed_seq == 0 {
            verify_genesis(&cp, keys.checkpoint)?;
        }
        let checkpoint = if cp.database_epoch != database_epoch {
            if base.as_ref().map(|b| &b.checkpoint) != Some(&cp) {
                return Err(denied());
            }
            None
        } else {
            (cp.confirmed_seq > 0).then_some(cp)
        };
        let now = self.time()?.instant.unix_ms();
        if anchor.is_some_and(|(_, expiry)| expiry <= now) {
            return Err(from_reason(ReasonCode::CoordinatorUnavailable));
        }
        let export_head = ExportHeadV1 {
            signer_key_id: String::new(),
            ledger_id,
            database_epoch,
            epoch_link: epoch_link.clone(),
            first_seq: entries.first().map_or(0, LedgerReceiptEntry::seq),
            last_seq: entries.last().map_or(0, LedgerReceiptEntry::seq),
            head_hash: entries.last().map_or(
                Sha256Digest::from_bytes([0; 32]),
                LedgerReceiptEntry::entry_hash,
            ),
            total_entries: entries.len() as u64,
            confirmed_seq: checkpoint.as_ref().map_or(0, |cp| cp.confirmed_seq),
            confirmed_head_hash: checkpoint.as_ref().map(|cp| cp.head_hash),
            checkpoint_digest: checkpoint
                .as_ref()
                .map(|cp| cp.canonical_digest(&FipsHasher))
                .transpose()
                .map_err(|_| denied())?,
            exported_at_ms: TimestampMs::new(now).map_err(|_| denied())?,
            auditor_nonce_hex: auditor_nonce_hex.into(),
            signature: [0; 64],
        }
        .sign(&FipsHasher, &signer)
        .map_err(|_| denied())?;
        let carry = prior
            .map(|b| index(&b.live))
            .transpose()
            .map_err(|_| denied())?;
        if checkpoint.is_none() && epoch_link.is_some() {
            // The first checkpoint in this epoch will authenticate the rollover.
            // Until then, check the signed bounds and current entries separately.
            export_head
                .verify_head_binding(
                    keys.writer,
                    Some(auditor_nonce_hex),
                    &entries,
                    None,
                    &export_head.ledger_id,
                    &export_head.database_epoch,
                    epoch_link.as_ref(),
                    &FipsHasher,
                    &FipsEd25519Verifier,
                )
                .map_err(|_| denied())?;
            if !entries.is_empty()
                && verify_receipt_chain_ledger(
                    &entries,
                    None,
                    &export_head.ledger_id,
                    &export_head.database_epoch,
                    None,
                    None,
                    None,
                    keys,
                    &FipsHasher,
                    &FipsEd25519Verifier,
                )
                .status
                    != VerificationStatus::VerifiedWithUnconfirmedSuffix
            {
                return Err(denied());
            }
        } else {
            verify_receipt_export(
                &export_head,
                &entries,
                checkpoint.as_ref(),
                Some(auditor_nonce_hex),
                &export_head.ledger_id,
                &export_head.database_epoch,
                checkpoint
                    .as_ref()
                    .and_then(|cp| cp.previous_confirmed.as_ref()),
                epoch_link.as_ref(),
                carry.as_ref(),
                keys,
                &FipsHasher,
                &FipsEd25519Verifier,
            )
            .map_err(|_| denied())?;
        }
        Ok((
            LedgerExportSnapshot {
                entries,
                checkpoint,
                export_head,
                epoch_link,
            },
            same_epoch,
        ))
    }
}

fn trust<'a>(
    cfg: &'a crate::NeuronEdgeOsStrictConfig,
    id: &'a str,
    pk: &'a [u8; 32],
) -> TrustKeys<'a> {
    TrustKeys {
        writer: TrustedKey { id, public_key: pk },
        checkpoint: TrustedKey {
            id: &cfg.checkpoint_verifying_key_id,
            public_key: &cfg.checkpoint_verifying_key,
        },
    }
}

struct Confirmed {
    cp: ExternalCheckpoint,
    log: Vec<LedgerReceiptEntry>,
    previous: Option<CheckpointAnchor>,
    link: Option<EpochLink>,
    carry: Option<LiveStateIndex>,
    challenge: [u8; 32],
    requirements: DispatchRequirements,
}

/// Receipt chain and signed bounds from a single snapshot.
#[derive(Debug)]
pub struct LedgerExportSnapshot {
    /// Complete current epoch.
    pub entries: Vec<LedgerReceiptEntry>,
    /// External confirmation in this epoch, excluding genesis.
    pub checkpoint: Option<ExternalCheckpoint>,
    /// Writer signature binding the auditor challenge and the entire suffix.
    pub export_head: ExportHeadV1,
    /// Anchor of the preceding epoch, if present.
    pub epoch_link: Option<EpochLink>,
}
/// Strict JSON representation of a signed export head.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SignedExportHead(#[serde(with = "crate::wire::ExportHeadDef")] pub ExportHeadV1);
