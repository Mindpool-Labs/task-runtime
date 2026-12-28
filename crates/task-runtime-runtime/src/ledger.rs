//! Signed dispatch evidence and the transition from a committed marker to a send permit.
use crate::{
    checkpoint::{anchor, denied, epoch_link, verify_genesis, Confirmation, RestoreSnapshot},
    error::from_reason,
    runtime::Runtime,
    wire::Entry,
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
const INVALID: ReasonCode = ReasonCode::AuthorityDenied;
fn invalid<T>(_: T) -> StoreError {
    INVALID.into()
}
fn hash(v: &impl serde::Serialize) -> Result<Sha256Digest, StoreError> {
    Ok(Sha256Digest::from_bytes(
        FipsHasher.sha256(&canonical::bytes(v)?),
    ))
}
fn entries(tx: &Tx<'_>) -> Result<Vec<ReceiptEntry>, StoreError> {
    tx.neuron_receipts()?
        .into_iter()
        .map(|b| {
            serde_json::from_slice::<Entry>(&b)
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
                .find(|e| e.action_id == id)
                .ok_or(INVALID)?;
            if e.kind != DispatchOutcomeKnown
                || e.payload_digest != hash(&receipt)?
                || e.ledger_id != ledger
                || e.database_epoch != epoch
                || e.signer_key_id != signer.key_id()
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
        let last = tx
            .last_neuron_receipt()?
            .map(|bytes| serde_json::from_slice::<Entry>(&bytes).map_err(invalid))
            .transpose()?;
        let mut seq = last.as_ref().map_or(0, |e| e.0.seq);
        let zero = Sha256Digest::from_bytes([0; 32]);
        let mut prev_hash = last.map_or(zero, |e| e.0.entry_hash);
        for (kind, payload_digest, consumed_nonce) in events {
            seq = seq.checked_add(1).ok_or(INVALID)?;
            let entry = ReceiptEntry {
                seq,
                ledger_id: ledger_id.clone(),
                database_epoch: database_epoch.clone(),
                action_id: action_id.clone(),
                kind,
                timestamp_ms: TimestampMs::new(now.unix_ms()).map_err(invalid)?,
                payload_digest,
                consumed_nonce,
                prev_hash,
                entry_hash: zero,
                signer_key_id: String::new(),
                signature: [0; 64],
            }
            .sign(&FipsHasher, &signer)
            .map_err(invalid)?;
            prev_hash = entry.entry_hash;
            tx.append_neuron_receipt(seq, &serde_json::to_vec(&Entry(entry)).map_err(invalid)?)?;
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
        self.inner.store.immediate(|tx| {
            let a = tx.record_receipt(req)?;
            self.log_outcome(tx, &req.receipt, req.now)?;
            Ok(a)
        })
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
    /// Export the SQLite chain and the independently retained prefix confirmation.
    pub async fn export_neuronedge_os_receipts(
        &self,
    ) -> Result<(Vec<ReceiptEntry>, Option<ExternalCheckpoint>), RuntimeError> {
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
                online_until: None,
            });
        };
        let (ledger, epoch) = self.read(|tx| self.identity(tx))?;
        let id = attempt_action(a.attempt_id.as_str()).map_err(|_| denied())?;
        let (rows, counts, base) = self.read(|tx| {
            Ok((
                tx.live_authorizations()?,
                tx.hardware_counts()?,
                tx.epoch_base()?,
            ))
        })?;
        let base: Option<RestoreSnapshot> = base
            .map(|b| serde_json::from_slice(&b))
            .transpose()
            .map_err(|_| denied())?;
        if let Some(b) = &base {
            self.verify_snapshot(b)?;
        }
        let base = base.as_ref().filter(|b| b.checkpoint.confirmed_seq > 0);
        let link = base.map(|b| epoch_link(&b.checkpoint));
        let carry = base
            .map(|b| index(&b.live))
            .transpose()
            .map_err(|_| denied())?;
        let (log, reservation, approval, dispatch, live) = self.read(|tx| {
            let stored = tx
                .get_reservation(&a.budget_reservation_id)?
                .ok_or(INVALID)?;
            let (approval, dispatch) = self.marker_digests(a, &stored)?;
            Ok((
                entries(tx)?,
                reservation_hash(a, &stored)?,
                approval,
                dispatch,
                roots(tx)?,
            ))
        })?;
        let signer = cfg.signer()?;
        let pk = signer.public_key();
        let keys = TrustKeys {
            writer: TrustedKey {
                id: signer.key_id(),
                public_key: &pk,
            },
            checkpoint: TrustedKey {
                id: &cfg.checkpoint_verifying_key_id,
                public_key: &cfg.checkpoint_verifying_key,
            },
        };
        let sink = &cfg.checkpoint_sink;
        let prior = sink.latest_confirmed().await?;
        let prior = prior.ok_or_else(denied)?;
        if prior.ledger_id != ledger {
            return Err(denied());
        }
        let previous = if prior.confirmed_seq == 0 {
            verify_genesis(&prior, keys.checkpoint)?;
            if prior.database_epoch != epoch && !self.read(|tx| Ok(tx.epoch_base()?.is_some()))? {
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
                        .map(|e| e.entry_hash)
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
        let cp = sink
            .confirm_pre_dispatch(Confirmation {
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
            .await?;
        if cp.previous_confirmed != previous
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
        verify_pre_dispatch_checkpoint(
            Some(&cp),
            &log,
            &ledger,
            &epoch,
            previous.as_ref(),
            link.as_ref(),
            carry.as_ref(),
            &id,
            &approval,
            &reservation,
            &dispatch,
            &challenge,
            &requirements,
            DispatchOrigin::FreshLocalWriter,
            &mut Once(Some(challenge)),
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        )
        .map(|permit| SendPermit {
            checkpoint: Some((permit, cp.checkpointed_at.get())),
            online_until: None,
        })
        .map_err(|_| denied())
    }
}
