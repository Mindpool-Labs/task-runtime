//! Brokered dispatch: the final authority check, the dispatch marker, the send, and the receipt
//! that records what the target answered.
//!
//! One dispatch runs these steps, in this order and no other:
//!
//! 1. Load the task and the current attempt of the action. The task must be running at the
//!    epoch of the attempt, the attempt must be `Ready`, and the action must be the open action of
//!    the task. The authority of the attempt is checked again: its grant, the profile acceptance,
//!    and the approval binding.
//! 2. Read, outside any transaction, what the send needs and nothing else: the lifecycle status,
//!    the clock, the publisher trust source, and whether the credential exists. The value of the
//!    credential is not read.
//! 3. Record the intent: the claim, the approval, and the reservation, in one transaction.
//! 4. Reload the attempt, rebuild the binding, check the grant again, and repeat every check of the
//!    execution profile against the stored rows and the current reads. Then commit the dispatch marker.
//! 5. Confirm strict markers and check imported authority online. Only then resolve the action,
//!    load the credential and consume the permit at the send boundary.
//! 6. Record the answer in one transaction, with its settlement and the task.
//! 7. Return the receipt after that transaction commits.
//!
//! A failure before the marker closes the attempt as known to have had no effect, and the error
//! carries the reason. Nothing is sent. A failure after the marker is never closed as a refusal: the
//! target may have acted, so an answer that is not a definite refusal leaves the attempt for
//! reconciliation.
//!
//! No store call runs inside a transaction closure of this module, no network call runs inside a
//! transaction. Strict confirmations share an asynchronous lock across marker and sink I/O.

use crate::actions::{approval_id_for, attempt_object};
use crate::authority::{entries_of, reservation_request, zero_settlement, Evaluation};
use crate::error::{error, from_reason, from_store};
use crate::ids::{mint, nonce};
use crate::runtime::{chain, task_object, Runtime, RUNTIME_ACTOR};
use crate::tasks::insert_policy_if_absent;
use std::sync::Arc;
use task_runtime_adapters::traits::{ActionAdapter, DispatchError, DispatchResult, ResolvedAction};
use task_runtime_core::budget::{settle, Reservation, ReservationRequest, Settlement};
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::dispatch_recheck;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::approval::{
    ApprovalBindingV1, ApprovalMember, ApprovalRecordRef, ApprovalState,
};
use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
use task_runtime_core::records::policy::{ApprovalClass, PolicyRule};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::records::BoundedValue;
use task_runtime_core::state::{task_transition, TaskEvent, TaskState};
use task_runtime_store::{
    ApprovalRequest, ApprovalUse, FaultPoint, IntentRequest, KeyPart, MarkerOutcome, MarkerRequest,
    NoEffectRequest, ObjectKind, ObjectRef, ReceiptRequest, StoreError, StoredReservation,
    TaskUpdate,
};

/// Why an attempt stops before its marker.
struct Halt {
    /// The reason that the receipt and the error carry.
    reason: ReasonCode,
    /// The error that the caller gets.
    error: RuntimeError,
    /// Whether the cause is an interruption, not a refusal. An interruption leaves the cost
    /// reserved, because nothing proves what the target would have done.
    interrupted: bool,
    /// Whether the attempt closes. A stale version means that another writer holds the rows, so
    /// nothing here is closed.
    close: bool,
}

impl Halt {
    /// A definite refusal. The error keeps its code.
    fn refused(error: RuntimeError) -> Self {
        Self {
            reason: error.reason_code,
            close: error.reason_code != ReasonCode::StaleStateVersion,
            interrupted: false,
            error,
        }
    }

    /// An interruption: the process or the store failed before the marker.
    fn interrupted() -> Self {
        Self {
            reason: ReasonCode::PreDispatchInterrupted,
            error: error(
                ReasonCode::PreDispatchInterrupted,
                "the dispatch was interrupted before its marker",
            ),
            interrupted: true,
            close: true,
        }
    }

    /// The halt that a store failure causes. A store reason is a refusal, and any other failure is
    /// an interruption.
    fn from_store(failure: StoreError) -> Self {
        match failure {
            StoreError::Reason(reason) => Self::refused(from_reason(reason)),
            _ => Self::interrupted(),
        }
    }
}

impl From<RuntimeError> for Halt {
    fn from(refusal: RuntimeError) -> Self {
        Self::refused(refusal)
    }
}

/// What the dispatch needs from the checks before its intent.
pub(crate) struct Prepared {
    adapter: Arc<dyn ActionAdapter>,
    credential_ref: Option<String>,
    reservation: ReservationRequest,
    approval: Option<ApprovalUse>,
    now: Instant,
}

/// What the target answered, in the form that one receipt records.
struct Answer {
    acknowledgement: AckState,
    outcome: OutcomeState,
    reason: Option<ReasonCode>,
    provider_action_id: Option<String>,
    response_digest: Option<Digest>,
    bounded_result: Option<BoundedValue>,
    /// The usage that the target reported, when it reported one.
    usage: Option<BudgetValues>,
    /// The state the attempt moves to.
    next_state: ActionState,
}

impl Answer {
    fn success(unit: &str, amount: u64) -> Self {
        Self {
            acknowledgement: AckState::Accepted,
            outcome: OutcomeState::Succeeded,
            next_state: ActionState::Succeeded,
            usage: Some(
                BudgetValues::new(vec![
                    BudgetValue {
                        unit: crate::authority::ACTION_UNIT.into(),
                        amount: 1,
                    },
                    BudgetValue {
                        unit: unit.into(),
                        amount,
                    },
                ])
                .expect("two distinct bounded units"),
            ),
            ..Self::unknown()
        }
    }
    /// The answer of a target that gave no outcome that the runtime can record.
    fn unknown() -> Self {
        Self {
            acknowledgement: AckState::Unknown,
            outcome: OutcomeState::Unknown,
            reason: None,
            provider_action_id: None,
            response_digest: None,
            bounded_result: None,
            usage: None,
            next_state: ActionState::ReconcileNeeded,
        }
    }

    /// The answer of a dispatch that provably sent nothing.
    fn not_sent(reason: ReasonCode) -> Self {
        Self {
            outcome: OutcomeState::KnownNoEffect,
            reason: Some(reason),
            next_state: ActionState::KnownNoEffect,
            ..Self::unknown()
        }
    }

    /// Maps what the adapter returned to the answer of one receipt.
    fn of(result: Result<DispatchResult, DispatchError>) -> Self {
        match result {
            Ok(done) => match (done.acknowledgement, done.outcome) {
                (AckState::Accepted, OutcomeState::Succeeded) => Self {
                    acknowledgement: AckState::Accepted,
                    outcome: OutcomeState::Succeeded,
                    reason: done.reason,
                    provider_action_id: done.provider_action_id,
                    response_digest: Some(done.response_digest),
                    bounded_result: Some(done.bounded_result),
                    usage: done.usage,
                    next_state: ActionState::Succeeded,
                },
                (AckState::Accepted | AckState::Rejected, OutcomeState::Failed) => Self {
                    acknowledgement: done.acknowledgement,
                    outcome: OutcomeState::Failed,
                    reason: done.reason,
                    provider_action_id: done.provider_action_id,
                    response_digest: Some(done.response_digest),
                    bounded_result: Some(done.bounded_result),
                    usage: done.usage,
                    next_state: ActionState::Failed,
                },
                (AckState::Accepted, OutcomeState::Unknown) => Self {
                    acknowledgement: AckState::Accepted,
                    outcome: OutcomeState::Unknown,
                    reason: None,
                    provider_action_id: done.provider_action_id,
                    response_digest: Some(done.response_digest),
                    bounded_result: Some(done.bounded_result),
                    usage: None,
                    next_state: ActionState::Acknowledged,
                },
                // Any other pair is not an answer that the adapter contract gives, so the
                // outcome is unknown.
                _ => Self::unknown(),
            },
            Err(DispatchError::Rejected {
                reason,
                response_digest,
            }) => Self {
                acknowledgement: AckState::Rejected,
                outcome: OutcomeState::Failed,
                reason: Some(reason),
                response_digest: Some(response_digest),
                next_state: ActionState::Failed,
                ..Self::unknown()
            },
            Err(DispatchError::NotSent(reason)) => Self::not_sent(reason),
            Err(DispatchError::Transport | DispatchError::Timeout) => Self::unknown(),
        }
    }

    /// Whether the answer closes the action with a known outcome, so its cost settles.
    fn settles(&self) -> bool {
        matches!(
            self.next_state,
            ActionState::Succeeded | ActionState::Failed | ActionState::KnownNoEffect
        )
    }
}

impl Runtime {
    /// Dispatches the `Ready` attempt of an action to its target, and returns its receipt.
    ///
    /// The task must be running at the epoch of the attempt, and the action must be its open
    /// action. An attempt that is not `Ready`, or an action that is not open, is refused and
    /// nothing is written. Every other failure before the dispatch marker closes the attempt as
    /// known to have had no effect, with the reason in the receipt and in the error, and sends
    /// nothing. The credential loads only after the marker commits.
    ///
    /// After the marker, the answer of the target decides the receipt. A target that accepts or
    /// rejects the request gives a known outcome, and its cost settles. A target that sent no
    /// answer, or an answer the runtime cannot record, leaves the action in reconciliation and the
    /// cost reserved. The call returns an error only when no receipt could be recorded, and the
    /// attempt then stays `Dispatching` for recovery.
    pub async fn dispatch(
        &self,
        task_id: &Id,
        action_id: &Id,
    ) -> Result<ActionReceipt, RuntimeError> {
        self.dispatch_bound(task_id, action_id, None).await
    }
    pub(crate) async fn dispatch_bound(
        &self,
        task_id: &Id,
        action_id: &Id,
        mut call: Option<&mut crate::mcp::Call>,
    ) -> Result<ActionReceipt, RuntimeError> {
        let (marked, prepared, permit) = self
            .begin_dispatch(task_id, action_id, call.as_deref_mut(), false)
            .await?;
        self.send_and_record(&marked, &prepared, call, permit).await
    }
    pub(crate) async fn begin_dispatch(
        &self,
        task_id: &Id,
        action_id: &Id,
        call: Option<&mut crate::mcp::Call>,
        motion: bool,
    ) -> Result<(ActionIntent, Prepared, crate::ledger::SendPermit), RuntimeError> {
        self.refuse_while_restoring()?;
        let task = self.load_task(task_id)?;
        self.read(|tx| tx.require_task_execution(task_id))?;
        let (attempt, version) = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))?;
        if (attempt.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER) != motion
            || (attempt.adapter_id == task_runtime_core::mcp::ADAPTER) != call.is_some()
        {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        if attempt.task_id != task.task_id {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action belongs to another task",
            ));
        }
        if task.state != TaskState::Running || task.run_epoch != attempt.run_epoch {
            return Err(crate::actions::not_running(&task));
        }
        if task.active_action_id.as_ref() != Some(&attempt.action_id)
            || attempt.state != ActionState::Ready
        {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action is not a ready open action of the task",
            ));
        }

        let root = self.load_grant(&attempt.grant_ref.id)?;
        self.imported_generation(
            &task,
            Some(root.root_id()),
            attempt.approval_ref.as_ref().map(|r| &r.id),
        )?;
        self.dispatch_open()?;
        let prepared = match self.prepare(&task, &attempt).await {
            Ok(prepared) => prepared,
            Err(halt) => return Err(self.close_ready(&attempt, version, halt)),
        };

        // Intent consumes the approval. Refuse a full sink before reserving it.
        if let Some(cfg) = self.strict() {
            let (live, counts) =
                self.read(|tx| Ok((tx.live_authorizations()?, tx.hardware_counts()?)))?;
            cfg.checkpoint_sink.check_capacity(&live, &counts)?;
        }
        let intent = IntentRequest {
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            expected_attempt_version: version,
            expected_task_version: task.state_version,
            approval: prepared.approval.clone(),
            reservation: prepared.reservation.clone(),
            actor: RUNTIME_ACTOR.to_owned(),
            now: prepared.now,
        };
        let guard = self.handoff(task_id).lock_owned().await;
        let grant = self.load_grant(&attempt.grant_ref.id)?;
        if let Err(e) = self.admit_grant(&grant).await {
            return Err(self.close_ready(&attempt, version, e.into()));
        }
        let recorded = match self.inner.store.immediate(|tx| {
            tx.require_task_execution(task_id)?;
            crate::defense::Inspection::check(self, tx, &attempt, None)?;
            self.restrict_votes(tx, &attempt)?;
            self.inner.motion.audit.check(tx, 1)?;
            tx.record_verified_intent(&intent)
        }) {
            Ok(outcome) => outcome,
            // No intent was committed. Further votes must name this exact attempt.
            Err(StoreError::Reason(ReasonCode::OrgThresholdUnsatisfied)) => {
                return Err(from_reason(ReasonCode::OrgThresholdUnsatisfied))
            }
            Err(failure) => {
                return Err(self.close_ready(&attempt, version, Halt::from_store(failure)))
            }
        };
        drop(guard);
        let (committed, committed_version) = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))?;
        if let Err(failure) = self.inner.store.fault(FaultPoint::AfterIntentCommit) {
            return Err(self.close_intent(
                &committed,
                committed_version,
                &recorded.reservation,
                Halt::from_store(failure),
            ));
        }

        let (marked, confirmation) = match self
            .mark(&committed, committed_version, &recorded.reservation, call)
            .await
        {
            Ok(marked) => marked,
            Err(refusal) => return Err(refusal),
        };
        if self
            .inner
            .store
            .fault(FaultPoint::AfterMarkerCommit)
            .is_err()
        {
            return Err(error(
                ReasonCode::OutcomeUnknown,
                "the dispatch stopped after its marker, so the attempt may have been sent",
            ));
        }
        let permit = self.confirm_marker(&marked).await;
        drop(confirmation);
        let permit = match permit {
            Ok(p) => p,
            Err(e) => {
                let _lock = self.ledger_lock().await;
                self.record_answer(&marked, &Answer::not_sent(e.reason_code))?;
                return Err(e);
            }
        };
        Ok((marked, prepared, permit))
    }

    /// Retries an action whose current attempt is known to have had no effect, and returns the
    /// receipt of the new attempt when it dispatches.
    ///
    /// An action in reconciliation is refused with `RECONCILIATION_REQUIRED`, and an attempt in
    /// any other state but `KnownNoEffect` with `INPUT_AMBIGUOUS`. The task must run at the epoch of
    /// the attempt and hold no other open action. The authority is evaluated again on the stored
    /// parameters, and an action that now resolves differently is a new action, not a retry.
    ///
    /// The new attempt keeps the action, the operation, and the claim, and takes a new attempt and
    /// a new reservation identifier. A rule that needs no approval gives a `Ready` attempt. The old
    /// approval carries over only when the rule permits it, the claim consumed it, it has not
    /// expired, and the rebuilt binding equals the stored one. Otherwise the attempt waits for a
    /// new approval, the task pauses, and the call returns `APPROVAL_REQUIRED`. A `Ready` attempt
    /// dispatches at once. One transaction writes the attempt, its approval request, and the task.
    pub async fn retry(&self, task_id: &Id, action_id: &Id) -> Result<ActionReceipt, RuntimeError> {
        self.refuse_while_restoring()?;
        self.read(|tx| tx.require_task_execution(task_id))?;
        let task = self.load_task(task_id)?;
        let (old, _) = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))?;
        if old.task_id != task.task_id {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action belongs to another task",
            ));
        }
        match old.state {
            ActionState::KnownNoEffect => self.require_signed_closure(&old)?,
            ActionState::ReconcileNeeded => {
                return Err(from_reason(ReasonCode::ReconciliationRequired))
            }
            _ => {
                return Err(error(
                    ReasonCode::InputAmbiguous,
                    "only an attempt known to have had no effect retries",
                ))
            }
        }
        if task.state != TaskState::Running || task.run_epoch != old.run_epoch {
            return Err(crate::actions::not_running(&task));
        }
        if task
            .active_action_id
            .as_ref()
            .is_some_and(|open| open != action_id)
        {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task holds another open action",
            ));
        }
        let now = self.time()?.instant;
        self.accepted_now(&task)?;
        if old.adapter_id == task_runtime_core::mcp::ADAPTER {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        let original = self.load_grant(&old.grant_ref.id)?;
        let pinned = original.bounded_tree().then(|| self.channel_for(&original));
        let evaluation = self
            .evaluate_bound(
                &task,
                old.canonical_parameters.as_value(),
                &old.adapter_id,
                &old.action_id,
                &old.operation_id,
                pinned.as_ref(),
            )
            .await?;
        let same_action = evaluation.core.adapter.version == old.adapter_version
            && resolves_to(&evaluation.resolved, &old);
        if !same_action {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the action resolves differently now, so it is a new action",
            ));
        }

        let required = evaluation.rule.approval == ApprovalClass::Required;
        let carried = if required {
            self.reusable_approval(&old, &evaluation, now)?
        } else {
            None
        };
        let mut next = old.clone();
        next.attempt_id = mint("att").map_err(from_reason)?;
        next.budget_reservation_id = mint("rsv").map_err(from_reason)?;
        next.grant_ref = ApprovalRecordRef {
            id: evaluation.grant.grant_id.clone(),
            version: evaluation.grant.grant_version,
            digest: evaluation.grant.grant_digest.clone(),
        };
        next.policy_ref = ApprovalRecordRef {
            id: evaluation.policy.policy_id.clone(),
            version: evaluation.policy.policy_version,
            digest: evaluation.policy.policy_digest.clone(),
        };
        next.budget_mode = evaluation.budget.mode;
        next.context_digest = evaluation.core.context.digest.clone();
        next.dispatch_authority_snapshot = None;
        next.dispatch_started_at = None;
        next.intent_recorded_at = now;
        next.expires_at = now.plus_seconds(self.inner.config.max_action_lifetime_seconds);
        match (&carried, &evaluation.not_required) {
            (Some((reference, digest)), _) => {
                next.state = ActionState::Ready;
                next.approval_ref = Some(reference.clone());
                next.approval_binding_digest = digest.clone();
            }
            (None, Some(binding)) => {
                next.state = ActionState::Ready;
                next.approval_ref = None;
                next.approval_binding_digest = binding.digest().map_err(from_reason)?;
            }
            (None, None) => {
                next.state = ActionState::ApprovalPending;
                next.approval_ref = None;
                next.approval_binding_digest = evaluation.core.digest().map_err(from_reason)?;
            }
        }
        let pending = next.state == ActionState::ApprovalPending;
        let request = ApprovalRequest {
            approval_id: approval_id_for(&next.attempt_id),
            org_id: next.org_id.clone(),
            task_id: next.task_id.clone(),
            action_id: next.action_id.clone(),
            attempt_id: next.attempt_id.clone(),
            nonce: nonce(),
            created_at: now,
        };
        let mut moved = task.clone();
        moved.active_action_id = Some(action_id.clone());
        if pending {
            moved.state =
                task_transition(task.state, &TaskEvent::ApprovalRequired).map_err(from_reason)?;
        }
        moved.state_version = task.state_version + 1;
        moved.updated_at = now;
        #[cfg(test)]
        crate::containment_races::before_write().await;
        self.immediate(|tx| {
            tx.require_task_execution(task_id)?;
            insert_policy_if_absent(tx, &evaluation.policy, RUNTIME_ACTOR, now)?;
            tx.insert_action(&next)?;
            evaluation.inspection.pin(
                self,
                &evaluation.core,
                tx,
                &next,
                pending.then_some(&request.approval_id),
            )?;
            if let Some(binding) = &evaluation.not_required {
                tx.pin_org_binding(&next, binding)?;
            }
            chain(
                tx,
                "action.retry-proposed",
                attempt_object(&next.action_id, &next.attempt_id)?,
                RUNTIME_ACTOR,
                None,
                now,
                None,
            )?;
            if pending {
                tx.insert_approval_request(&request)?;
                chain(
                    tx,
                    "approval-request.inserted",
                    ObjectRef::new(
                        ObjectKind::ApprovalRequests,
                        vec![KeyPart::Text(request.approval_id.as_str().to_owned())],
                    )?,
                    RUNTIME_ACTOR,
                    None,
                    now,
                    None,
                )?;
            }
            tx.update_task(&moved, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&moved.task_id)?,
                RUNTIME_ACTOR,
                None,
                now,
                None,
            )
        })?;
        if pending {
            return Err(from_reason(ReasonCode::ApprovalRequired));
        }
        self.dispatch(task_id, action_id).await
    }

    /// Returns the approval of the old attempt, with the digest of the rebuilt binding, when a
    /// retry may use it. The old attempt names an approval that its claim consumed, the rule
    /// permits the reuse, the approval has not expired, and the binding that the current records
    /// give equals the stored one.
    fn reusable_approval(
        &self,
        old: &ActionIntent,
        evaluation: &Evaluation,
        now: Instant,
    ) -> Result<Option<(ApprovalRecordRef, Digest)>, RuntimeError> {
        let Some(reference) = &old.approval_ref else {
            return Ok(None);
        };
        if self.strict().is_some() || !evaluation.rule.retry_reuses_approval {
            return Ok(None);
        }
        let bound = self.read(|tx| {
            let report =
                crate::defense::report(&task_runtime_core::canonical::bytes(&evaluation.core)?)?;
            let Some(pinned) = tx.approval_inspection_binding(&reference.id)? else {
                return Ok(false);
            };
            if report.payload_truncated
                || !pinned.matches(&report)
                || tx
                    .action_inspection_binding(&old.action_id, &old.attempt_id)?
                    .as_ref()
                    != Some(&pinned)
                || pinned.cloud_display_safe != self.display_safe(old)
            {
                return Ok(false);
            }
            Ok(tx.action_defense_binding(&old.action_id, &old.attempt_id)?
                == evaluation.inspection.binding
                && tx.approval_defense_binding(&reference.id)?.0 == evaluation.inspection.binding)
        });
        match bound {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(e) if e.reason_code == ReasonCode::StaleInspection => return Ok(None),
            Err(e) => return Err(e),
        }
        let Some(approval) = self.read(|tx| tx.get_approval(&reference.id))? else {
            return Ok(None);
        };
        if approval.state != ApprovalState::Consumed
            || approval.consumed_by_claim.as_ref() != Some(&old.claim_id)
        {
            return Ok(None);
        }
        let ApprovalMember::Required(member) = approval.binding.approval else {
            return Ok(None);
        };
        if now >= member.expires_at {
            return Ok(None);
        }
        let digest =
            ApprovalBindingV1::new(evaluation.core.clone(), ApprovalMember::Required(member))
                .digest()
                .map_err(from_reason)?;
        if digest != old.approval_binding_digest {
            return Ok(None);
        }
        Ok(Some((reference.clone(), digest)))
    }

    /// Steps 1 and 2: the authority of the attempt again, and the reads that the send needs.
    async fn prepare(&self, task: &TaskRun, attempt: &ActionIntent) -> Result<Prepared, Halt> {
        if let Some(reference) = &task.execution_lease_ref {
            let lease = self.read(|tx| tx.get_lease(&reference.id))?;
            if lease.is_some_and(|lease| crate::lifecycle::mid_drain(&lease)) {
                return Err(from_reason(ReasonCode::LifecycleDrainRequired).into());
            }
        }
        let now = self.time()?.instant;
        self.check_bound_to_input(task, attempt.canonical_parameters.as_value())?;
        self.check_attempt_grant(task, attempt, now).await?;
        self.check_unexpired(attempt, now)?;
        let acceptance = self.accepted_now(task)?;
        let (digest, rule) = self.current_binding(task, attempt).await?;
        if digest != attempt.approval_binding_digest {
            return Err(from_reason(ReasonCode::ApprovalDigestMismatch).into());
        }
        let grant = self
            .read(|tx| tx.get_grant(&attempt.grant_ref.id, attempt.grant_ref.version))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the grant is not stored"))?;
        let reservation = reservation_request(
            &grant,
            &rule,
            self.operation_units(&attempt.adapter_id, attempt.canonical_parameters.as_value())?,
            &attempt.adapter_id,
            attempt.canonical_parameters.as_value(),
        )?;
        let adapter = self
            .inner
            .adapters
            .actions
            .get(&attempt.adapter_id)
            .filter(|adapter| adapter.id() == attempt.adapter_id)
            .cloned()
            .ok_or_else(|| {
                error(
                    ReasonCode::InputAmbiguous,
                    "the action adapter is not present",
                )
            })?;
        let approval = match &attempt.approval_ref {
            None => None,
            Some(reference) => {
                let request = self
                    .read(|tx| tx.get_approval_request(&reference.id))?
                    .ok_or_else(|| {
                        error(
                            ReasonCode::InputAmbiguous,
                            "the approval request is not stored",
                        )
                    })?;
                Some(ApprovalUse {
                    approval_id: reference.id.clone(),
                    nonce: request.nonce,
                })
            }
        };

        // The reads below write nothing. The value of the credential is not read here.
        let lifecycle = self
            .inner
            .adapters
            .lifecycle
            .current()
            .await
            .map_err(from_reason)?;
        if lifecycle.drain_requested {
            return Err(from_reason(ReasonCode::LifecycleDrainRequired).into());
        }
        let trust = self
            .inner
            .adapters
            .profile_source
            .trust_source()
            .await
            .map_err(from_reason)?;
        check_trust_source(&acceptance, &trust)?;
        if matches!(
            attempt.adapter_id.as_str(),
            task_runtime_core::motion::EDGE_MOTION_ADAPTER
                | task_runtime_core::motion::EDGE_OBSERVE_ADAPTER
                | task_runtime_core::mcp::ADAPTER
        ) || (self.strict().is_some() && adapter.broker_managed_credentials())
        {
            return Ok(Prepared {
                adapter,
                credential_ref: None,
                reservation,
                approval,
                now,
            });
        }
        let credential_ref = self
            .inner
            .config
            .action_credential_refs
            .get(&attempt.adapter_id)
            .cloned()
            .ok_or_else(|| {
                error(
                    ReasonCode::DependencyUnavailable,
                    "the action adapter has no credential reference",
                )
            })?;
        let available = self
            .inner
            .adapters
            .secrets
            .available(&credential_ref)
            .await
            .map_err(from_reason)?;
        if !available {
            return Err(error(
                ReasonCode::DependencyUnavailable,
                "the credential of the action adapter is not available",
            )
            .into());
        }
        Ok(Prepared {
            adapter,
            credential_ref: Some(credential_ref),
            reservation,
            approval,
            now,
        })
    }

    /// Refuses an attempt whose lifetime has ended at `now`, or whose approval has expired. The
    /// store does not mark an approval expired as time passes, so the member of the approval is
    /// read here.
    fn check_unexpired(&self, attempt: &ActionIntent, now: Instant) -> Result<(), RuntimeError> {
        if now >= attempt.expires_at {
            return Err(from_reason(ReasonCode::ApprovalExpired));
        }
        if attempt.approval_ref.is_some() {
            if let ApprovalMember::Required(member) = self.stored_approval_member(attempt)? {
                if now >= member.expires_at {
                    return Err(from_reason(ReasonCode::ApprovalExpired));
                }
            }
        }
        Ok(())
    }

    /// Returns the current acceptance of the profile of the task, which must accept it. A
    /// withdrawal or a rejection is named as such, before any digest comparison can hide it.
    pub(crate) fn accepted_now(
        &self,
        task: &TaskRun,
    ) -> Result<ExecutionProfileAcceptance, RuntimeError> {
        let profile = task
            .execution_profile_ref
            .as_ref()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no profile"))?;
        let acceptance = self
            .read(|tx| tx.current_acceptance(&profile.id, &profile.version))?
            .ok_or_else(|| from_reason(ReasonCode::ProfileUntrusted))?;
        match acceptance.decision {
            AcceptanceDecision::Accepted => Ok(acceptance),
            AcceptanceDecision::Withdrawn => Err(from_reason(ReasonCode::ProfileWithdrawn)),
            AcceptanceDecision::Rejected => Err(from_reason(ReasonCode::ProfileUntrusted)),
        }
    }

    /// Rebuilds the full approval binding of an attempt from the current records, and returns its
    /// digest with the rule that matches the attempt. An attempt that names an approval takes the
    /// member of that approval, and any other attempt takes the evidence that the rule needs no
    /// approval.
    async fn current_binding(
        &self,
        task: &TaskRun,
        attempt: &ActionIntent,
    ) -> Result<(Digest, PolicyRule), RuntimeError> {
        self.accepted_now(task)?;
        let rebuilt = self.rebuild_core(task, attempt).await?;
        let member = match &attempt.approval_ref {
            Some(_) => self.stored_approval_member(attempt)?,
            None => ApprovalMember::NotRequired(
                rebuilt
                    .not_required
                    .ok_or_else(|| from_reason(ReasonCode::ApprovalRequired))?,
            ),
        };
        let digest = ApprovalBindingV1::new(rebuilt.core, member)
            .digest()
            .map_err(from_reason)?;
        Ok((digest, rebuilt.rule))
    }

    /// Step 4: the final check and the dispatch marker. A refusal closes the attempt and returns
    /// the error. A marker that commits returns the attempt in `Dispatching`.
    async fn mark(
        &self,
        committed: &ActionIntent,
        committed_version: u64,
        reservation: &StoredReservation,
        call: Option<&mut crate::mcp::Call>,
    ) -> Result<(ActionIntent, Option<tokio::sync::MutexGuard<'_, ()>>), RuntimeError> {
        let mut call = call;
        let snapshot = match self.final_check(committed, call.as_deref_mut()).await {
            Ok(checked) => checked,
            Err(halt) => {
                return Err(self.close_intent(committed, committed_version, reservation, halt))
            }
        };
        let _handoff = if let Some(c) = call {
            let guard = self.handoff(&committed.task_id).lock_owned().await;
            if c.retired() {
                return Err(self.close_intent(
                    committed,
                    committed_version,
                    reservation,
                    from_reason(ReasonCode::GrantRevoked).into(),
                ));
            }
            Some(guard)
        } else {
            None
        };
        let request = MarkerRequest {
            action_id: committed.action_id.clone(),
            attempt_id: committed.attempt_id.clone(),
            expected_attempt_version: committed_version,
            snapshot: snapshot.snapshot,
            expected_acceptance_version: snapshot.acceptance_version,
            denial_receipt_id: mint("rcpt").map_err(from_reason)?,
            actor: RUNTIME_ACTOR.to_owned(),
            now: snapshot.now,
        };
        #[cfg(test)]
        crate::containment_races::before_write().await;
        let lock = self.ledger_lock().await;
        match self.inner.store.immediate(|tx| {
            tx.require_task_execution(&committed.task_id)?;
            crate::defense::Inspection::check(self, tx, committed, None)?;
            self.restrict_votes(tx, committed)?;
            if committed.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER {
                let action: task_runtime_core::motion::MotionEnvelopeActionV1 =
                    crate::motion::decode(committed.canonical_parameters.as_value())
                        .map_err(|e| StoreError::Reason(e.reason_code))?;
                let actuator = self
                    .sim_config(&action.robot_id)
                    .map_err(|e| StoreError::Reason(e.reason_code))?
                    .actuator_id();
                if !tx.get_actuator_lock(&actuator)?.is_some_and(|l| {
                    l.task_id == committed.task_id
                        && l.action_id == committed.action_id
                        && l.attempt_id == committed.attempt_id
                        && l.state == "Opening"
                        && l.envelope_id.is_some()
                }) {
                    return Err(ReasonCode::TargetConflict.into());
                }
            }
            let mut result = tx.commit_marker(&request)?;
            if let MarkerOutcome::Denied {
                attempt, receipt, ..
            } = &mut result
            {
                if self.strict().is_some() {
                    let settlement = zero_settlement(&reservation.reservation.values)
                        .map_err(|e| StoreError::Reason(e.reason_code))?;
                    tx.settle_denial(attempt, receipt, settlement, request.now, &request.actor)?;
                    self.log_outcome(tx, receipt, request.now)?;
                }
            }
            if let MarkerOutcome::Dispatching(a) = &result {
                self.log_marker(tx, a, reservation, request.now)?;
                if let Some(cfg) = self.strict() {
                    cfg.checkpoint_sink
                        .check_capacity(&tx.live_authorizations()?, &tx.hardware_counts()?)
                        .map_err(|e| StoreError::Reason(e.reason_code))?;
                }
            }
            Ok(result)
        }) {
            Ok(MarkerOutcome::Dispatching(attempt)) => Ok((attempt, lock)),
            Ok(MarkerOutcome::Denied {
                reason,
                attempt,
                receipt,
            }) => {
                let refusal = error(reason, "the final authority check denied the marker");
                // The denial is definite, so the cost is released and the task is freed. The
                // receipt keeps the reason that the store gave it. A failure here leaves the
                // closed attempt as it is.
                if self.strict().is_none() {
                    let _ =
                        self.release_denied(&attempt, &receipt, &reservation.reservation.values);
                }
                Err(refusal)
            }
            Err(failure) => Err(self.close_intent(
                committed,
                committed_version,
                reservation,
                Halt::from_store(failure),
            )),
        }
    }

    /// Repeats every authority check of the execution profile against the stored rows and the
    /// current reads, and returns the snapshot that the marker records.
    ///
    /// The stored rows are read first and the external reads follow, so a withdrawal that commits
    /// in between is found by the transaction of the marker, which has the last word.
    async fn final_check(
        &self,
        committed: &ActionIntent,
        call: Option<&mut crate::mcp::Call>,
    ) -> Result<Checked, Halt> {
        let task = self.load_task(&committed.task_id)?;
        let (digest, _) = self.current_binding(&task, committed).await?;
        if digest != committed.approval_binding_digest {
            return Err(from_reason(ReasonCode::ApprovalDigestMismatch).into());
        }
        let acceptance = self.accepted_now(&task)?;
        let profile_ref = task
            .execution_profile_ref
            .as_ref()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no profile"))?;
        let admission_ref = task
            .execution_admission_ref
            .as_ref()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no admission"))?;
        let lease_ref = task
            .execution_lease_ref
            .as_ref()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no lease"))?;
        let (profile, admission, lease) = self.read(|tx| {
            Ok((
                tx.get_profile(&profile_ref.id, &profile_ref.version)?,
                tx.get_admission_evidence(&admission_ref.id)?,
                tx.get_lease_versioned(&lease_ref.id)?,
            ))
        })?;
        let missing = || {
            error(
                ReasonCode::InputAmbiguous,
                "a stored row of the run is missing",
            )
        };
        let profile = profile.ok_or_else(missing)?;
        let admission = admission.ok_or_else(missing)?;
        let (lease, lease_version) = lease.ok_or_else(missing)?;
        let contract = self.contract(&task.workflow_id, task.workflow_version)?;

        let lifecycle = self
            .inner
            .adapters
            .lifecycle
            .current()
            .await
            .map_err(from_reason)?;
        let instance = self
            .inner
            .adapters
            .workspace
            .instance()
            .map_err(from_reason)?;
        let reading = self.time()?;
        let trust = self
            .inner
            .adapters
            .profile_source
            .trust_source()
            .await
            .map_err(from_reason)?;
        check_trust_source(&acceptance, &trust)?;
        if lifecycle.drain_requested {
            return Err(from_reason(ReasonCode::LifecycleDrainRequired).into());
        }
        // The grant is checked again with fresh revocation readings and the time of this step, so a
        // grant that was revoked or expired after the first check stops the dispatch here.
        self.check_attempt_grant(&task, committed, reading.instant)
            .await?;
        self.check_unexpired(committed, reading.instant)?;
        let adapter = self
            .inner
            .adapters
            .actions
            .get(&committed.adapter_id)
            .ok_or_else(|| {
                error(
                    ReasonCode::InputAmbiguous,
                    "the action adapter is not present",
                )
            })?;
        check_adapter(adapter.as_ref(), committed)?;
        let (monotonic_ok, monotonic_elapsed_seconds) =
            self.lease_arguments(&task.task_id, task.run_epoch, &reading);
        // The immutable lease binds the root. Validate the complete chain to that
        // exact version without changing the attempt or the lease digest.
        let mut lease_scope = committed.clone();
        let acting = self.load_grant(&committed.grant_ref.id)?;
        if acting.lineage.is_some() {
            let path = acting
                .effective_lineage_path()
                .iter()
                .map(|id| self.load_grant(id))
                .collect::<Result<Vec<_>, _>>()?;
            task_runtime_core::records::grant::verify_grant_chain(&path).map_err(from_reason)?;
            let root = &path[0];
            lease_scope.grant_ref = ApprovalRecordRef {
                id: root.grant_id.clone(),
                version: root.grant_version,
                digest: root.grant_digest.clone(),
            };
        }
        let snapshot = dispatch_recheck(
            &lease_scope,
            &profile,
            &acceptance,
            &admission,
            &lease,
            &lifecycle.input,
            &contract.task_requirements,
            &instance,
            None,
            // `check_trust_source` made the live source equal the accepted one in id, version, and
            // digest, and refused an acceptance that records no source, so this version is the
            // accepted one.
            trust.version,
            admission_ref.version,
            lease_version,
            reading.instant,
            reading.boot_generation,
            monotonic_ok,
            monotonic_elapsed_seconds,
        )
        .map_err(from_reason)?;
        if let Some(c) = call {
            self.arm_mcp(committed, c)?;
        }
        Ok(Checked {
            snapshot,
            acceptance_version: acceptance.acceptance_version,
            now: reading.instant,
        })
    }

    /// Steps 5 to 7: sends the marked attempt and records the answer.
    async fn send_and_record(
        &self,
        marked: &ActionIntent,
        prepared: &Prepared,
        call: Option<&mut crate::mcp::Call>,
        mut permit: crate::ledger::SendPermit,
    ) -> Result<ActionReceipt, RuntimeError> {
        permit.online_until = match self.require_online_authority(marked).await {
            Ok(expiry) => {
                permit.generation = expiry.and_then(|w| w.generation);
                expiry.map(|w| w.wall)
            }
            Err(e) => {
                let _lock = self.ledger_lock().await;
                self.record_answer(marked, &Answer::not_sent(e.reason_code))?;
                return Err(e);
            }
        };
        let answer = if let Some(c) = call {
            match self.send_mcp(marked, c, permit).await {
                Ok(r) => Answer {
                    response_digest: Some(r.digest),
                    acknowledgement: AckState::Accepted,
                    outcome: r.outcome,
                    next_state: if r.outcome == OutcomeState::Succeeded {
                        ActionState::Succeeded
                    } else {
                        ActionState::Failed
                    },
                    ..Answer::unknown()
                },
                Err(reason) if !c.sent => Answer::not_sent(reason),
                Err(_) => Answer::unknown(),
            }
        } else {
            self.send(marked, prepared, permit).await
        };
        let _lock = self.ledger_lock().await;
        match self.record_answer(marked, &answer) {
            Ok(receipt) => {
                if receipt.outcome_state != OutcomeState::Unknown
                    && self.governed(&marked.task_id, marked.run_epoch)?
                {
                    self.settle_effect(
                        marked,
                        receipt.outcome_state == OutcomeState::KnownNoEffect,
                    )?;
                }
                Ok(receipt)
            }
            // The answer could not be recorded. The target may have acted, so the attempt goes to
            // reconciliation. One try is made, and a second failure leaves the attempt as it is
            // for recovery.
            Err(_) => self.record_answer(marked, &Answer::unknown()).map_err(|_| {
                error(
                    ReasonCode::OutcomeUnknown,
                    "the answer of the target could not be recorded",
                )
            }),
        }
    }

    /// Resolves the action, loads the credential once, and sends the attempt.
    async fn send(
        &self,
        marked: &ActionIntent,
        prepared: &Prepared,
        permit: crate::ledger::SendPermit,
    ) -> Answer {
        let resolved = match prepared
            .adapter
            .resolve(marked.canonical_parameters.as_value())
        {
            Ok(resolved) => resolved,
            Err(reason) => return Answer::not_sent(reason),
        };
        // The adapter must still give the approved action, or no credential is read.
        if prepared.adapter.version() != marked.adapter_version || !resolves_to(&resolved, marked) {
            return Answer::not_sent(ReasonCode::InputAmbiguous);
        }
        if let Err(reason) = permit.check_now(marked, self) {
            return Answer::not_sent(reason);
        }
        let credential = match &prepared.credential_ref {
            Some(reference) => match self.inner.adapters.secrets.resolve(reference).await {
                Ok(credential) => credential,
                Err(reason) => return Answer::not_sent(reason),
            },
            None => task_runtime_adapters::traits::Secret::new(Vec::new()),
        };
        let _guard = self.handoff(&marked.task_id).lock_owned().await;
        if let Err(e) = self.read(|tx| tx.require_task_execution(&marked.task_id)) {
            return Answer::not_sent(e.reason_code);
        }
        let grant = match self.load_grant(&marked.grant_ref.id) {
            Ok(g) => g,
            Err(e) => return Answer::not_sent(e.reason_code),
        };
        if let Err(e) = self.admit_grant(&grant).await {
            return Answer::not_sent(e.reason_code);
        }
        if grant.grant_digest != marked.grant_ref.digest || grant.subject != marked.subject {
            return Answer::not_sent(ReasonCode::GrantRevoked);
        }
        // The lease is checked again after the credential read, so a bound that passed while the
        // credential was read stops the send.
        let refusal = match self.time() {
            Ok(reading) => match self.load_task(&marked.task_id) {
                Ok(_)
                    if reading.instant >= grant.expires_at
                        || reading.instant < grant.not_before =>
                {
                    return Answer::not_sent(ReasonCode::GrantExpired)
                }
                Ok(task) if !task.grant_ids.contains(grant.root_id()) => {
                    return Answer::not_sent(ReasonCode::GrantRevoked)
                }
                Ok(task) => self.require_live_lease(&task, &reading).err(),
                Err(failure) => Some(failure),
            },
            Err(failure) => Some(failure),
        };
        if let Some(refusal) = refusal {
            return Answer::not_sent(refusal.reason_code);
        }
        match self.governed(&marked.task_id, marked.run_epoch) {
            Ok(true) => {
                if let Err(e) = self.claim_effect(marked) {
                    return Answer::not_sent(e.reason_code);
                }
            }
            Err(e) => return Answer::not_sent(e.reason_code),
            Ok(false) => {}
        }
        let generation = permit.generation;
        let permit = match permit.consume(marked, self) {
            Ok(p) => p,
            Err(e) => return Answer::not_sent(e),
        };
        if marked.adapter_id == task_runtime_core::motion::EDGE_OBSERVE_ADAPTER {
            return match self.dispatch_fence(generation) {
                Ok(_guard) => Answer::success("observation_records", 1),
                Err(e) => Answer::not_sent(e),
            };
        }
        match crate::governance::handoff_once(
            self,
            generation,
            _guard,
            prepared.adapter.dispatch_with_permit(
                &resolved,
                marked,
                &prepared.reservation.values,
                &credential,
                permit
                    .as_ref()
                    .map(|p| p as &(dyn std::any::Any + Send + Sync)),
            ),
        )
        .await
        {
            Ok(answer) => Answer::of(answer),
            Err(reason) => Answer::not_sent(reason),
        }
    }

    /// Writes the receipt of an answer, its settlement, and the task, in one transaction.
    pub(crate) async fn motion_receipt(
        &self,
        a: &ActionIntent,
        result: crate::motion::MotionOutcome,
    ) -> Result<ActionReceipt, RuntimeError> {
        let _ledger = self.ledger_lock().await;
        let mut answer = if result.unsent {
            Answer::not_sent(ReasonCode::PreDispatchInterrupted)
        } else if let Some(n) = result.amount {
            Answer::success("motion_setpoints", n)
        } else {
            Answer::unknown()
        };
        answer.reason = Some(if answer.next_state == ActionState::ReconcileNeeded {
            ReasonCode::OutcomeUnknown
        } else {
            result
                .cause
                .map(crate::motion::stop_code)
                .unwrap_or(ReasonCode::OutcomeUnknown)
        });
        answer.response_digest = result.reply_digest.clone();
        answer.bounded_result = Some(result.bounded_result().map_err(from_reason)?);
        self.record_answer_for(a, &answer, Some(&result))
    }
    fn record_answer(
        &self,
        marked: &ActionIntent,
        answer: &Answer,
    ) -> Result<ActionReceipt, RuntimeError> {
        self.record_answer_for(marked, answer, None)
    }
    fn record_answer_for(
        &self,
        marked: &ActionIntent,
        answer: &Answer,
        motion: Option<&crate::motion::MotionOutcome>,
    ) -> Result<ActionReceipt, RuntimeError> {
        let now = self.time_or(
            marked
                .dispatch_started_at
                .unwrap_or(marked.intent_recorded_at),
        );
        let stored = self
            .read(|tx| tx.get_reservation(&marked.budget_reservation_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the reservation is not stored"))?;
        let (settlement, usage, disposition) = if answer.settles() {
            let settlement = if answer.outcome == OutcomeState::KnownNoEffect {
                zero_settlement(&stored.reservation.values)?
            } else {
                self.settlement_of(&stored, answer.usage.as_ref())?
            };
            let disposition = self.disposition_of(&stored, &settlement)?;
            let usage = match &settlement {
                Settlement::Known(values) => values.clone(),
                Settlement::Unknown => empty_values()?,
            };
            (settlement, usage, disposition)
        } else {
            let disposition = if answer.next_state == ActionState::Acknowledged {
                ReservationDisposition::Held
            } else {
                ReservationDisposition::Unknown
            };
            (Settlement::Unknown, empty_values()?, disposition)
        };
        let ambiguous = answer.next_state == ActionState::ReconcileNeeded;
        let mut task = if answer.next_state == ActionState::Acknowledged
            || marked.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER
        {
            None
        } else {
            self.task_update(marked, now, ambiguous)?
        };
        // A known outcome removes the last ambiguity for an administrator's cancellation.
        let mut cancelled = false;
        if let Some(update) = task.as_mut() {
            if !ambiguous
                && update.next.cancel_requested_at.is_some()
                && self.read(|tx| tx.is_task_contained_or_quarantined(&marked.task_id))?
            {
                update.next.state = task_transition(
                    update.next.state,
                    &TaskEvent::CancelRequested {
                        has_ambiguous_action: false,
                    },
                )
                .map_err(from_reason)?;
                update.next.terminal_at = Some(now);
                cancelled = true;
            }
        }
        let mut receipt = ActionReceipt {
            lineage: self.read(|tx| tx.receipt_lineage(marked))?,
            schema_version: marked.schema_version,
            receipt_id: mint("rcpt").map_err(from_reason)?,
            action_id: marked.action_id.clone(),
            attempt_id: marked.attempt_id.clone(),
            operation_id: marked.operation_id.clone(),
            provider_id: None,
            provider_action_id: answer.provider_action_id.clone(),
            provider_idempotency_ref: None,
            acknowledgement_state: answer.acknowledgement,
            outcome_state: answer.outcome,
            status_query_ref: None,
            outcome_reason_code: answer.reason,
            claim_disposition: if matches!(
                answer.next_state,
                ActionState::Succeeded | ActionState::Failed
            ) {
                AuthorityDisposition::Consumed
            } else {
                AuthorityDisposition::Retained
            },
            approval_disposition: if marked.approval_ref.is_some() {
                AuthorityDisposition::Consumed
            } else {
                AuthorityDisposition::Released
            },
            response_digest: answer.response_digest.clone(),
            bounded_result: answer.bounded_result.clone(),
            redaction_class: "default".to_owned(),
            usage_settlement: usage,
            reservation_disposition: disposition,
            observed_at: now,
            durable_at: now,
            evidence_refs: Vec::new(),
        };
        if marked.state == ActionState::ReconcileNeeded
            && marked.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER
        {
            let (prior, _) = self
                .read(|tx| tx.get_receipt_for(&marked.action_id, &marked.attempt_id))?
                .ok_or_else(|| from_reason(ReasonCode::ReconciliationRequired))?;
            receipt.receipt_id = prior.receipt_id;
            receipt.bounded_result = prior.bounded_result.or(receipt.bounded_result);
            receipt.observed_at = now.max(prior.observed_at);
            receipt.durable_at = now.max(prior.durable_at);
            receipt.outcome_reason_code = prior
                .outcome_reason_code
                .or(Some(ReasonCode::OutcomeUnknown));
            receipt.acknowledgement_state = prior.acknowledgement_state;
        }
        self.read(|tx| tx.attach_mcp(&mut receipt))?;
        let request = ReceiptRequest {
            receipt: receipt.clone(),
            next_state: answer.next_state,
            settlement,
            task,
            reply: None,
            actor: RUNTIME_ACTOR.to_owned(),
            now,
        };
        use task_runtime_core::motion::*;
        match marked.adapter_id.as_str() {
            EDGE_MOTION_ADAPTER => {
                let mut request = request;
                if let Some(operator) = motion.and_then(|m| m.operator.as_ref()) {
                    request.actor = operator.clone();
                }
                self.commit_motion_receipt(marked, request, motion.and_then(|m| m.cause))?
            }
            task_runtime_core::mcp::ADAPTER if answer.response_digest.is_some() => {
                let digest = answer
                    .response_digest
                    .as_ref()
                    .ok_or_else(|| from_reason(ReasonCode::OutcomeUnknown))?;
                let exposure = self.immediate(|tx| {
                    let exposure = self.record_mcp_output(tx, marked, digest)?;
                    self.commit_signed_outcome(tx, &request)?;
                    Ok(exposure)
                })?;
                self.stop_tainted_motion(&marked.task_id, &exposure)?;
            }
            EDGE_OBSERVE_ADAPTER if answer.next_state == ActionState::Succeeded => {
                let a: EdgeObserveActionV1 =
                    crate::motion::decode(marked.canonical_parameters.as_value())?;
                let input: EdgeObserveInputV1 =
                    self.edge_input(&self.load_task(&marked.task_id)?)?;
                let result = self.immediate(|tx| {
                    let exposure = tx.record_task_taint(
                        &neuronedge_os_types::TenantId::parse(marked.org_id.as_str())
                            .map_err(|_| ReasonCode::AuthorityDenied)?,
                        &neuronedge_os_types::TaskId::parse(marked.task_id.as_str())
                            .map_err(|_| ReasonCode::AuthorityDenied)?,
                        neuronedge_os_types::TaintClass::UntrustedExternalFeed,
                        &a.reading_digest.to_string(),
                        i64::try_from(now.unix_ms()).map_err(|_| ReasonCode::AuthorityDenied)?,
                    )?;
                    tx.record_edge_observation(
                        &marked.task_id,
                        marked.run_epoch,
                        a.seq,
                        &a.node_id,
                        &a.channel,
                        &a.reading_digest,
                        input.max_records_per_epoch,
                        now,
                    )?;
                    self.commit_signed_outcome(tx, &request).map(|_| exposure)
                });
                match result {
                    Ok(exposure) => self.stop_tainted_motion(&marked.task_id, &exposure)?,
                    Err(e) if e.reason_code == ReasonCode::TargetConflict => {
                        return self.record_answer(marked, &Answer::not_sent(e.reason_code))
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => {
                self.record_signed_outcome(&request).map_err(from_store)?;
            }
        }
        if cancelled {
            self.signal_run(&marked.task_id);
        }
        Ok(receipt)
    }

    /// Returns the settlement of a known outcome: every reserved unit, from the reported usage or
    /// at zero, with the reserved operations when the target reported no usage, and any unit that the usage
    /// reports beyond the reservation.
    pub(crate) fn settlement_of(
        &self,
        stored: &StoredReservation,
        usage: Option<&BudgetValues>,
    ) -> Result<Settlement, RuntimeError> {
        let reserved = entries_of(&stored.reservation.values)?;
        let reported = match usage {
            Some(values) => Some(entries_of(values)?),
            None => None,
        };
        let mut units: Vec<BudgetValue> = reserved
            .iter()
            .map(|entry| BudgetValue {
                unit: entry.unit.clone(),
                amount: match &reported {
                    Some(values) => amount_of(values, &entry.unit),
                    None if entry.unit == crate::authority::ACTION_UNIT => entry.amount,
                    None => 0,
                },
            })
            .collect();
        match &reported {
            Some(values) => {
                for entry in values {
                    if !reserved.iter().any(|held| held.unit == entry.unit) {
                        units.push(entry.clone());
                    }
                }
            }
            None => {
                if !reserved
                    .iter()
                    .any(|held| held.unit == crate::authority::ACTION_UNIT)
                {
                    units.push(BudgetValue {
                        unit: crate::authority::ACTION_UNIT.to_owned(),
                        amount: 1,
                    });
                }
            }
        }
        Ok(Settlement::Known(
            BudgetValues::new(units).map_err(from_reason)?,
        ))
    }

    /// Returns the disposition that core settlement gives a settlement of the reservation.
    pub(crate) fn disposition_of(
        &self,
        stored: &StoredReservation,
        settlement: &Settlement,
    ) -> Result<ReservationDisposition, RuntimeError> {
        let ledger = self
            .read(|tx| tx.get_ledger_versioned(&stored.org_id, &stored.grant_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the ledger is not stored"))?;
        let held = Reservation {
            id: stored.reservation.id.clone(),
            mode: stored.reservation.mode,
            values: stored.held.clone(),
            label: stored.reservation.label,
        };
        settle(&ledger.ledger, &held, settlement)
            .map(|(_, disposition)| disposition)
            .map_err(from_reason)
    }

    /// Returns the update of the task that follows the close of an attempt. A close frees the task.
    /// An unknown outcome moves the task to reconciliation, and the task keeps the action.
    pub(crate) fn task_update(
        &self,
        attempt: &ActionIntent,
        now: Instant,
        ambiguous: bool,
    ) -> Result<Option<TaskUpdate>, RuntimeError> {
        let task = self.load_task(&attempt.task_id)?;
        let mut next = task.clone();
        if ambiguous {
            next.state =
                task_transition(task.state, &TaskEvent::OutcomeAmbiguous).map_err(from_reason)?;
        } else if task.active_action_id.as_ref() == Some(&attempt.action_id) {
            next.active_action_id = None;
        } else {
            return Ok(None);
        }
        next.state_version = task.state_version + 1;
        next.updated_at = now;
        Ok(Some(TaskUpdate {
            next,
            expected_version: task.state_version,
        }))
    }

    /// Closes an attempt that is still `Ready` and returns the error of the halt. The close keeps
    /// the cost out of the books, because a `Ready` attempt reserved nothing.
    fn close_ready(&self, attempt: &ActionIntent, version: u64, halt: Halt) -> RuntimeError {
        if halt.close {
            let _ = self.close(attempt, version, halt.reason, Settlement::Unknown);
        }
        halt.error
    }

    /// Closes an attempt that holds an intent and returns the error of the halt. A refusal
    /// settles every reserved unit at zero. An interruption keeps the cost reserved.
    fn close_intent(
        &self,
        attempt: &ActionIntent,
        version: u64,
        reservation: &StoredReservation,
        halt: Halt,
    ) -> RuntimeError {
        if halt.close {
            let settlement = if halt.interrupted {
                Ok(Settlement::Unknown)
            } else {
                zero_settlement(&reservation.reservation.values)
            };
            if let Ok(settlement) = settlement {
                let _ = self.close(attempt, version, halt.reason, settlement);
            }
        }
        halt.error
    }

    /// Writes the no-effect close of an attempt and frees the task, in one transaction.
    pub(crate) fn close(
        &self,
        attempt: &ActionIntent,
        version: u64,
        reason: ReasonCode,
        settlement: Settlement,
    ) -> Result<ActionReceipt, RuntimeError> {
        let now = self.time_or(attempt.intent_recorded_at);
        let task = self.task_update(attempt, now, false)?;
        let request = NoEffectRequest {
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            expected_attempt_version: version,
            reason,
            receipt_id: mint("rcpt").map_err(from_reason)?,
            settlement,
            task,
            actor: RUNTIME_ACTOR.to_owned(),
            now,
        };
        self.close_verified(&request).map_err(from_store)
    }

    /// Settles every unit of a denied marker at zero and frees the task. The receipt is the one
    /// that the store wrote, with its settlement members updated.
    fn release_denied(
        &self,
        attempt: &ActionIntent,
        receipt: &ActionReceipt,
        reserved: &BudgetValues,
    ) -> Result<(), RuntimeError> {
        let now = self.time_or(receipt.durable_at);
        let settlement = zero_settlement(reserved)?;
        let stored = self
            .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the reservation is not stored"))?;
        let mut settled = receipt.clone();
        if let Settlement::Known(values) = &settlement {
            settled.usage_settlement = values.clone();
        }
        settled.reservation_disposition = self.disposition_of(&stored, &settlement)?;
        let task = self.task_update(attempt, now, false)?;
        self.record_signed_outcome(&ReceiptRequest {
            receipt: settled,
            next_state: ActionState::KnownNoEffect,
            settlement,
            task,
            reply: None,
            actor: RUNTIME_ACTOR.to_owned(),
            now,
        })
        .map_err(from_store)?;
        Ok(())
    }
}

/// What the final check produced.
struct Checked {
    snapshot: task_runtime_core::records::action_intent::DispatchAuthoritySnapshot,
    acceptance_version: u64,
    now: Instant,
}

/// The reference that an acceptance records when it names no trust source.
const NO_TRUST_SOURCE: &str = "none";

/// Requires the live trust source to be the one that the acceptance recorded, in identifier,
/// version, and digest. An acceptance that records no trust source never dispatches.
fn check_trust_source(
    acceptance: &ExecutionProfileAcceptance,
    trust: &task_runtime_core::profile::TrustSource,
) -> Result<(), RuntimeError> {
    if acceptance.trust_source_ref == NO_TRUST_SOURCE {
        return Err(from_reason(ReasonCode::ProfileUntrusted));
    }
    if trust.id != acceptance.trust_source_ref
        || trust.version != acceptance.trust_source_version
        || trust.digest != acceptance.trust_source_digest
    {
        return Err(from_reason(ReasonCode::ProfileTrustSourceChanged));
    }
    Ok(())
}

/// Returns whether a resolution is the action that the attempt records: the same method, target,
/// schema version, and parameters.
fn resolves_to(resolved: &ResolvedAction, attempt: &ActionIntent) -> bool {
    resolved.method == attempt.method
        && resolved.normalized_target == attempt.normalized_target
        && resolved.action_schema_version == attempt.action_schema_version
        && serde_json::Value::Object(resolved.parameters.clone())
            == *attempt.canonical_parameters.as_value()
}

/// Refuses an adapter whose version or resolution differs from the approved attempt, so a
/// changed adapter never sends an action that nobody approved.
pub(crate) fn check_adapter(
    adapter: &dyn ActionAdapter,
    attempt: &ActionIntent,
) -> Result<(), RuntimeError> {
    let resolved = adapter
        .resolve(attempt.canonical_parameters.as_value())
        .map_err(from_reason)?;
    if adapter.version() != attempt.adapter_version || !resolves_to(&resolved, attempt) {
        return Err(error(
            ReasonCode::InputAmbiguous,
            "the action adapter changed since the approval",
        ));
    }
    Ok(())
}

/// Returns the amount of a unit in a list of entries, or zero when the unit is absent.
fn amount_of(entries: &[BudgetValue], unit: &str) -> u64 {
    entries
        .iter()
        .find(|entry| entry.unit == unit)
        .map_or(0, |entry| entry.amount)
}

/// Returns budget values with no unit.
pub(crate) fn empty_values() -> Result<BudgetValues, RuntimeError> {
    BudgetValues::new(Vec::new()).map_err(from_reason)
}
