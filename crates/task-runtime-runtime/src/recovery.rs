//! Recovery at start: what a process that stopped leaves in the store, and how the runtime
//! resolves it before it serves.
//!
//! One call runs these steps, in this order. Each step is safe to repeat, so a call that stops at
//! any point is finished by the next call.
//!
//! 1. An attempt with an intent and no marker never reached its target. It closes as known to have
//!    had no effect, and its cost stays held. An attempt with a marker and no receipt, or with an
//!    acknowledgement and no outcome, may have reached its target. Its task is quarantined, and
//!    the attempt goes to reconciliation with an unknown outcome. This step queries no target.
//! 2. An inference request that was reserved when the process stopped becomes unknown. Its
//!    reservation stays held.
//! 3. A task that was running, waiting for approval, or paused on a dependency, and that has no
//!    run in this process, is read again. A task with a recorded cancel request and no attempt in
//!    flight ends cancelled, and its live lease stops. Any other running or waiting task is
//!    paused on a dependency: its open attempt that did not reach intent closes first, and its
//!    lease stops. A task in reconciliation keeps its state, and only its live lease stops.
//! 4. Each attempt in reconciliation is put to the target status query, with no live authority.
//! 5. An in-flight quarantine whose task holds no attempt that was sent, or that is in
//!    reconciliation, clears.
//! 6. A task that ended, or that is paused on a dependency and has no run in this process, keeps
//!    no live lease. A stop between an outcome and its lease stop leaves such a lease.
//!
//! A recovery sends no request to an action target.

use crate::actions::attempt_object;
use crate::error::{error, from_reason, from_store};
use crate::ids::mint;
use crate::runtime::{chain, task_object, Runtime, RUNTIME_ACTOR};
use crate::tasks::stop_live_lease_for;
use task_runtime_core::budget::Settlement;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::state::{
    action_transition, task_transition, ActionEvent, ActionOutcome, TaskEvent, TaskState,
};
use task_runtime_store::{
    InferenceState, KeyPart, NoEffectRequest, ObjectKind, ObjectRef, QuarantineRow, ReceiptRequest,
    RecoveryDisposition, RecoveryItem, StoreError, TaskUpdate,
};

/// What one recovery did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// The actions whose open attempt recovery closed before any dispatch.
    pub closed: Vec<Id>,
    /// The tasks that recovery quarantined, because a request may have reached its target.
    pub quarantined: Vec<Id>,
    /// The tasks that recovery paused on a dependency.
    pub paused: Vec<Id>,
    /// The actions whose outcome the target status answered, with that outcome.
    pub resolved: Vec<(Id, ActionOutcome)>,
    /// The tasks that still need an operator: an open attempt that the first step could not
    /// recover, an attempt in reconciliation that the target did not resolve, a pause or a cancel
    /// that failed, or a lease stop that failed.
    pub manual: Vec<Id>,
    /// The tasks that this call ended as cancelled, because a cancel request was recorded.
    pub cancelled: Vec<Id>,
}

/// Returns whether an attempt in this state is still open.
pub(crate) fn is_open(state: ActionState) -> bool {
    matches!(
        state,
        ActionState::Proposed
            | ActionState::ApprovalPending
            | ActionState::Ready
            | ActionState::IntentRecorded
            | ActionState::Dispatching
            | ActionState::Acknowledged
            | ActionState::ReconcileNeeded
    )
}

pub(crate) fn push_once(list: &mut Vec<Id>, id: &Id) {
    if !list.contains(id) {
        list.push(id.clone());
    }
}

impl Runtime {
    /// Resolves the work that a stopped process left open, before the runtime serves.
    ///
    /// The call takes no principal, because the daemon runs it once at start. It is safe to call
    /// again after a stop at any point: it finishes what is open and changes nothing that is done.
    /// The report lists what this call closed, quarantined, paused, resolved, cancelled, and left
    /// for an operator.
    pub async fn recover(&self) -> Result<RecoveryReport, RuntimeError> {
        self.refuse_while_restoring()?;
        self.reconcile_revocations().await?;
        self.drain_revocations().await?;
        self.recover_unchecked().await
    }

    /// The recovery without the restore check, for the start of a restore.
    pub(crate) async fn recover_unchecked(&self) -> Result<RecoveryReport, RuntimeError> {
        let mut report = RecoveryReport::default();
        self.recover_governance(&mut report).await?;
        {
            let _lock = self.ledger_lock().await;
            self.recover_open_attempts(&mut report)?;
            // Only attempts with no possible transmission may lose a stale claim.
            self.immediate(|tx| {
                for owner in tx.list_actuator_locks()? {
                    if let Some((a, _)) = tx.get_action_versioned(&owner.action_id)? {
                        if a.attempt_id == owner.attempt_id
                            && a.task_id == owner.task_id
                            && matches!(
                                a.state,
                                ActionState::Ready
                                    | ActionState::KnownNoEffect
                                    | ActionState::Cancelled
                            )
                        {
                            tx.release_actuator_lock(
                                &owner.actuator_id,
                                &owner.task_id,
                                &owner.attempt_id,
                            )?;
                        }
                    }
                }
                Ok(())
            })?;
        }
        self.mark_reserved_inference_unknown()?;
        self.pause_orphaned_tasks(&mut report)?;
        self.reconcile_open_attempts(&mut report).await?;
        self.clear_resolved_quarantines()?;
        self.stop_leases_of_idle_tasks(&mut report)?;
        self.inner
            .recovery_required
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(report)
    }

    /// The recovery that follows a restore. The restore has already put every open attempt of a
    /// quarantined task into reconciliation, so this call skips the first step, which closes an
    /// attempt that never reached its target. It marks reserved inference requests unknown, pauses
    /// the tasks that have no run, puts each attempt in reconciliation to the target status query,
    /// clears the in-flight quarantines that resolved, and stops the leases of idle tasks.
    pub(crate) async fn recover_restored(&self) -> Result<RecoveryReport, RuntimeError> {
        let mut report = RecoveryReport::default();
        self.recover_governance(&mut report).await?;
        self.mark_reserved_inference_unknown()?;
        self.pause_orphaned_tasks(&mut report)?;
        self.reconcile_open_attempts(&mut report).await?;
        self.clear_resolved_quarantines()?;
        self.stop_leases_of_idle_tasks(&mut report)?;
        self.inner
            .recovery_required
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(report)
    }

    /// Step 1: closes an intent without a marker, and quarantines and records as unknown an attempt
    /// that was sent or acknowledged.
    fn recover_open_attempts(&self, report: &mut RecoveryReport) -> Result<(), RuntimeError> {
        let items = self.inner.store.recover_open_work().map_err(from_store)?;
        for item in items {
            if let Err(failure) = self.recover_one_attempt(&item, report) {
                self.survive(failure)?;
                push_once(&mut report.manual, &item.attempt.task_id);
            }
        }
        Ok(())
    }

    /// Recovers one open attempt of step 1.
    fn recover_one_attempt(
        &self,
        item: &RecoveryItem,
        report: &mut RecoveryReport,
    ) -> Result<(), RuntimeError> {
        let (attempt, version) = self
            .read(|tx| tx.get_action_versioned(&item.attempt.action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the open action is not stored"))?;
        if attempt.attempt_id != item.attempt.attempt_id {
            return Ok(());
        }
        match item.disposition {
            RecoveryDisposition::IntentWithoutMarker => {
                if attempt.state != ActionState::IntentRecorded {
                    return Ok(());
                }
                self.close(
                    &attempt,
                    version,
                    ReasonCode::PreDispatchInterrupted,
                    Settlement::Unknown,
                )?;
                push_once(&mut report.closed, &attempt.action_id);
            }
            RecoveryDisposition::MarkerWithoutReceipt
            | RecoveryDisposition::AcknowledgedWithoutOutcome => {
                self.quarantine_in_flight(&attempt.task_id)?;
                push_once(&mut report.quarantined, &attempt.task_id);
                self.record_unknown_outcome(&attempt)?;
            }
        }
        Ok(())
    }

    /// Decides what a failure of one attempt means for the recovery. A store that cannot be read
    /// ends the recovery with that failure. Any other failure belongs to the attempt alone, and
    /// the recovery goes on.
    pub(crate) fn survive(&self, failure: RuntimeError) -> Result<(), RuntimeError> {
        match self.read(|tx| tx.list_open_quarantines()) {
            Ok(_) => Ok(()),
            Err(_) => Err(failure),
        }
    }

    /// Opens the in-flight quarantine of a task. A task that already has one keeps it.
    fn quarantine_in_flight(&self, task_id: &Id) -> Result<(), RuntimeError> {
        let now = self.time()?.instant;
        let quarantine_id = mint("quar").map_err(from_reason)?;
        self.immediate(|tx| {
            let task = tx
                .get_task(task_id)?
                .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
            let row = QuarantineRow {
                quarantine_id: quarantine_id.clone(),
                org_id: task.org_id.clone(),
                task_id: task.task_id.clone(),
                reason: ReasonCode::QuarantinedInflight,
                restore_epoch: None,
                run_epoch: task.run_epoch,
                created_at: now,
                cleared_at: None,
                cleared_by: None,
            };
            let (stored, _) = tx.quarantine(&row)?;
            if stored.quarantine_id == quarantine_id {
                chain(
                    tx,
                    "quarantine.created",
                    ObjectRef::new(
                        ObjectKind::Quarantines,
                        vec![KeyPart::Text(quarantine_id.as_str().to_owned())],
                    )?,
                    RUNTIME_ACTOR,
                    Some(&ReasonCode::QuarantinedInflight.to_string()),
                    now,
                    None,
                )?;
            }
            Ok(())
        })
    }

    /// Records an attempt that may have reached its target as an unknown outcome: the attempt moves
    /// to reconciliation, its task follows, and the cost stays held.
    fn record_unknown_outcome(&self, attempt: &ActionIntent) -> Result<(), RuntimeError> {
        let now = self.time()?.instant;
        let stored = self.read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))?;
        let mut receipt = match stored {
            Some((mut receipt, _)) => {
                receipt.reservation_disposition = ReservationDisposition::Unknown;
                receipt.observed_at = receipt.observed_at.max(now);
                receipt.durable_at = receipt.durable_at.max(now);
                receipt
            }
            None => ActionReceipt {
                lineage: self.read(|tx| tx.receipt_lineage(attempt))?,
                schema_version: attempt.schema_version,
                receipt_id: mint("rcpt").map_err(from_reason)?,
                action_id: attempt.action_id.clone(),
                attempt_id: attempt.attempt_id.clone(),
                operation_id: attempt.operation_id.clone(),
                provider_id: None,
                provider_action_id: None,
                provider_idempotency_ref: None,
                acknowledgement_state: AckState::Unknown,
                outcome_state: OutcomeState::Unknown,
                status_query_ref: None,
                outcome_reason_code: (attempt.adapter_id
                    == task_runtime_core::motion::EDGE_MOTION_ADAPTER)
                    .then_some(ReasonCode::OutcomeUnknown),
                claim_disposition: AuthorityDisposition::Retained,
                approval_disposition: if attempt.approval_ref.is_some() {
                    AuthorityDisposition::Consumed
                } else {
                    AuthorityDisposition::Released
                },
                response_digest: None,
                bounded_result: crate::motion::MotionOutcome::recovered(attempt)
                    .map_err(from_reason)?,
                redaction_class: "default".to_owned(),
                usage_settlement: crate::broker::empty_values()?,
                reservation_disposition: ReservationDisposition::Unknown,
                observed_at: now,
                durable_at: now,
                evidence_refs: Vec::new(),
            },
        };
        self.read(|tx| tx.attach_mcp(&mut receipt))?;
        let task = self.task_update(attempt, now, true)?;
        self.record_signed_outcome(&ReceiptRequest {
            receipt,
            next_state: ActionState::ReconcileNeeded,
            settlement: Settlement::Unknown,
            task,
            reply: None,
            actor: RUNTIME_ACTOR.to_owned(),
            now,
        })
        .map_err(from_store)?;
        Ok(())
    }

    /// Step 2: marks each reserved inference request as unknown. The reservation of each stays
    /// held, because only an authoritative settlement releases it.
    fn mark_reserved_inference_unknown(&self) -> Result<(), RuntimeError> {
        let now = self.time()?.instant;
        self.immediate(|tx| {
            for row in tx.list_inference_in_state(InferenceState::Reserved)? {
                let (_, version) = tx
                    .get_inference(&row.inference_id)?
                    .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
                tx.mark_inference_unknown(&row.inference_id, version)?;
                chain(
                    tx,
                    "inference.unknown",
                    ObjectRef::new(
                        ObjectKind::InferenceRequests,
                        vec![KeyPart::Text(row.inference_id.as_str().to_owned())],
                    )?,
                    RUNTIME_ACTOR,
                    Some(&ReasonCode::OutcomeUnknown.to_string()),
                    now,
                    None,
                )?;
            }
            Ok(())
        })
    }

    /// Step 3: reads each running, waiting, or paused task that has no run in this process. A task
    /// with a recorded cancel request ends cancelled, and any other running or waiting task
    /// pauses on a dependency. The live lease of either stops.
    fn pause_orphaned_tasks(&self, report: &mut RecoveryReport) -> Result<(), RuntimeError> {
        let tasks = self.read(|tx| {
            tx.list_tasks_in_states(&[
                TaskState::Running,
                TaskState::PausedApproval,
                TaskState::PausedDependency,
                TaskState::ReconcileNeeded,
            ])
        })?;
        for task in tasks {
            if report.manual.contains(&task.task_id) {
                continue;
            }
            if let Err(failure) = self.pause_one_orphan(&task, report) {
                self.survive(failure)?;
                push_once(&mut report.manual, &task.task_id);
            }
        }
        Ok(())
    }

    /// Step 3 for one task.
    fn pause_one_orphan(
        &self,
        task: &TaskRun,
        report: &mut RecoveryReport,
    ) -> Result<(), RuntimeError> {
        if self.run_registered(&task.task_id) {
            return Ok(());
        }
        let now = self.time()?.instant;
        if task.cancel_requested_at.is_some() && task.state != TaskState::ReconcileNeeded {
            let (_, closed) = self.end_cancelled(RUNTIME_ACTOR, task, now)?;
            if let Some(action_id) = closed {
                push_once(&mut report.closed, &action_id);
            }
            push_once(&mut report.cancelled, &task.task_id);
            return Ok(());
        }
        if task.state == TaskState::PausedDependency {
            return Ok(());
        }
        if task.state == TaskState::ReconcileNeeded {
            if let Some(lease) = &task.execution_lease_ref {
                self.immediate(|tx| {
                    stop_live_lease_for(
                        tx,
                        &lease.id,
                        ReasonCode::DependencyUnavailable,
                        RUNTIME_ACTOR,
                        now,
                    )
                })?;
            }
            return Ok(());
        }
        let (task, closed) = self.close_unsent_attempt(RUNTIME_ACTOR, task, now)?;
        if let Some(action_id) = closed {
            push_once(&mut report.closed, &action_id);
        }
        self.pause_on_dependency(&task, ReasonCode::DependencyUnavailable, now)?;
        push_once(&mut report.paused, &task.task_id);
        Ok(())
    }

    /// Ends a task as cancelled, because a cancel request was recorded and no attempt of the task
    /// is in flight. An open attempt that never reached its intent closes first, and the live lease
    /// stops. Returns the task as stored and the action that closed, if one did.
    pub(crate) fn end_cancelled(
        &self,
        actor: &str,
        task: &TaskRun,
        now: Instant,
    ) -> Result<(TaskRun, Option<Id>), RuntimeError> {
        let (task, closed) = self.close_unsent_attempt(actor, task, now)?;
        let mut next = task.clone();
        next.state = task_transition(
            task.state,
            &TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        .map_err(from_reason)?;
        next.terminal_at = Some(now);
        next.active_action_id = None;
        next.state_version = task.state_version + 1;
        next.updated_at = now;
        let lease = task.execution_lease_ref.clone();
        self.immediate(|tx| {
            if let Some(lease) = &lease {
                stop_live_lease_for(tx, &lease.id, ReasonCode::NormalStop, actor, now)?;
            }
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                actor,
                None,
                now,
                None,
            )
        })?;
        self.signal_run(&task.task_id);
        Ok((next, closed))
    }

    /// Step 6: stops the live lease of each ended task with `NORMAL_STOP`, and of each task that is
    /// paused on a dependency and has no run in this process with `DEPENDENCY_UNAVAILABLE`.
    fn stop_leases_of_idle_tasks(&self, report: &mut RecoveryReport) -> Result<(), RuntimeError> {
        let tasks = self.read(|tx| {
            tx.list_tasks_in_states(&[
                TaskState::PausedDependency,
                TaskState::Succeeded,
                TaskState::Failed,
                TaskState::Cancelled,
            ])
        })?;
        for task in tasks {
            let reason = if task.state == TaskState::PausedDependency {
                if self.run_registered(&task.task_id) {
                    continue;
                }
                ReasonCode::DependencyUnavailable
            } else {
                ReasonCode::NormalStop
            };
            let Some(lease) = &task.execution_lease_ref else {
                continue;
            };
            let stopped = self.read(|tx| tx.get_lease(&lease.id)).and_then(|stored| {
                let live = stored.is_some_and(|stored| {
                    stored.drain_state != task_runtime_core::records::lease::DrainState::Stopped
                        && stored.stopped_at.is_none()
                });
                if !live {
                    return Ok(());
                }
                let reading = self.time()?;
                self.immediate(|tx| {
                    stop_live_lease_for(tx, &lease.id, reason, RUNTIME_ACTOR, reading.instant)
                })
            });
            if let Err(failure) = stopped {
                self.survive(failure)?;
                push_once(&mut report.manual, &task.task_id);
            }
        }
        Ok(())
    }

    /// Closes the open attempt of a task when that attempt never reached its intent: a proposal
    /// or a pending approval is cancelled, and a ready attempt is recorded as known to have had no
    /// effect. The task keeps its state and loses its active action. An attempt that holds an
    /// intent, or that was sent, is refused, because it needs reconciliation. Returns the task
    /// as stored and the action that closed, if one did.
    pub(crate) fn close_unsent_attempt(
        &self,
        actor: &str,
        task: &TaskRun,
        now: Instant,
    ) -> Result<(TaskRun, Option<Id>), RuntimeError> {
        let attempts = self.read(|tx| tx.list_task_attempts(&task.task_id))?;
        let Some(open) = attempts.iter().find(|attempt| is_open(attempt.state)) else {
            return Ok((task.clone(), None));
        };
        let (attempt, version) = self
            .read(|tx| tx.get_action_versioned(&open.action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the open action is not stored"))?;
        let mut next = task.clone();
        if task.active_action_id.as_ref() == Some(&attempt.action_id) {
            next.active_action_id = None;
        }
        next.state_version = task.state_version + 1;
        next.updated_at = now;
        match attempt.state {
            ActionState::Proposed | ActionState::ApprovalPending => {
                if attempt.adapter_id == task_runtime_core::mcp::ADAPTER
                    && task.state == TaskState::PausedApproval
                {
                    next.state = task_runtime_core::state::task_transition(
                        task.state,
                        &task_runtime_core::state::TaskEvent::ApprovalStored,
                    )
                    .map_err(from_reason)?;
                }
                let mut cancelled = attempt.clone();
                cancelled.state =
                    action_transition(attempt.state, &ActionEvent::Cancel).map_err(from_reason)?;
                self.immediate(|tx| {
                    tx.update_action(&cancelled, version)?;
                    chain(
                        tx,
                        "action.updated",
                        attempt_object(&cancelled.action_id, &cancelled.attempt_id)?,
                        actor,
                        None,
                        now,
                        None,
                    )?;
                    tx.update_task(&next, task.state_version)?;
                    chain(
                        tx,
                        "task.updated",
                        task_object(&next.task_id)?,
                        actor,
                        None,
                        now,
                        None,
                    )
                })?;
            }
            ActionState::Ready => {
                self.close_verified(&NoEffectRequest {
                    action_id: attempt.action_id.clone(),
                    attempt_id: attempt.attempt_id.clone(),
                    expected_attempt_version: version,
                    reason: ReasonCode::PreDispatchInterrupted,
                    receipt_id: mint("rcpt").map_err(from_reason)?,
                    settlement: Settlement::Unknown,
                    task: Some(TaskUpdate {
                        next: next.clone(),
                        expected_version: task.state_version,
                    }),
                    actor: actor.to_owned(),
                    now,
                })
                .map_err(from_store)?;
            }
            _ => {
                return Err(error(
                    ReasonCode::ReconciliationRequired,
                    "an attempt of the task may have reached its target",
                ))
            }
        }
        Ok((next, Some(attempt.action_id)))
    }

    /// Moves a running task, or one that waits for approval, to `PausedDependency` and stops its
    /// live lease with the reason, in one transaction. A task that waits for approval first
    /// returns to running, which is the one path out of that state. Recovery and the lease tick
    /// both pause through this function.
    pub(crate) fn pause_on_dependency(
        &self,
        task: &TaskRun,
        reason: ReasonCode,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        self.pause_with(task, LeaseStep::Stop(reason), now)
    }

    /// The pause that [`Runtime::pause_on_dependency`] runs, with the step that it takes on the
    /// lease. With `LeaseStep::Drain` the lease stays live, and a task that is in neither running
    /// nor waiting for approval keeps its state while its lease moves to `Draining`.
    pub(crate) fn pause_with(
        &self,
        task: &TaskRun,
        step: LeaseStep,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        self.pause_with_teardown(task, step, now, false)
    }

    pub(crate) fn pause_with_teardown(
        &self,
        task: &TaskRun,
        step: LeaseStep,
        now: Instant,
        teardown: bool,
    ) -> Result<(), RuntimeError> {
        self.immediate(|tx| {
            let current = tx
                .get_task(&task.task_id)?
                .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
            if teardown && current.run_epoch != task.run_epoch {
                return Err(ReasonCode::StaleStateVersion.into());
            }
            Self::pause_in_transaction(tx, &current, step, now, teardown).map(|_| ())
        })
    }

    pub(crate) fn pause_in_transaction(
        tx: &mut task_runtime_store::Tx<'_>,
        current: &TaskRun,
        step: LeaseStep,
        now: Instant,
        teardown: bool,
    ) -> Result<TaskRun, StoreError> {
        if teardown {
            tx.queue_revocation(
                &current.task_id,
                current.run_epoch,
                task_runtime_store::RevocationWork::Run,
            )?;
        }
        let pausable = matches!(
            current.state,
            TaskState::Running | TaskState::PausedApproval
        );
        if !pausable && matches!(step, LeaseStep::Stop(_)) {
            return Ok(current.clone());
        }
        let reason = match step {
            LeaseStep::Stop(reason) => reason,
            LeaseStep::Drain => ReasonCode::LifecycleDrainRequired,
        };
        let mut paused = current.clone();
        let mut version = current.state_version;
        if pausable {
            if current.state == TaskState::PausedApproval {
                paused.state = task_transition(current.state, &TaskEvent::ApprovalStored)
                    .map_err(StoreError::Reason)?;
                paused.state_version += 1;
                paused.updated_at = now;
                tx.update_task(&paused, version)?;
                version = paused.state_version;
            }
            paused.state = task_transition(paused.state, &TaskEvent::DependencyLost)
                .map_err(StoreError::Reason)?;
            paused.state_version += 1;
            paused.updated_at = now;
        }
        if let Some(lease) = &current.execution_lease_ref {
            match step {
                LeaseStep::Stop(reason) => {
                    stop_live_lease_for(tx, &lease.id, reason, RUNTIME_ACTOR, now)?;
                }
                LeaseStep::Drain => crate::lifecycle::mark_draining(tx, &lease.id, now)?,
            }
        }
        if !pausable {
            return Ok(current.clone());
        }
        tx.update_task(&paused, version)?;
        chain(
            tx,
            "task.updated",
            task_object(&paused.task_id)?,
            RUNTIME_ACTOR,
            Some(&reason.to_string()),
            now,
            None,
        )?;
        Ok(paused)
    }
}

/// What a pause does to the lease of its task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaseStep {
    /// Stops the live lease with the reason.
    Stop(ReasonCode),
    /// Moves the lease to `Draining` and leaves it live, so the drain stops it as its last step.
    Drain,
}
