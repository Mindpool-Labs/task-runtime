//! Reconciliation of an attempt whose outcome is unknown.
//!
//! An attempt in reconciliation may have reached its target. The runtime asks the target status
//! query about that one attempt. An answer that proves an outcome is recorded with the status
//! query reference, the attempt closes, the task leaves reconciliation, and the quarantine of the
//! task clears. An answer that proves nothing, or no answer, leaves the attempt as it is for an
//! operator. The runtime never retries and never releases a cost on a guess.

use crate::actions::attempt_object;
use crate::broker::check_adapter;
use crate::error::{error, from_reason, from_store};
use crate::runtime::{chain, principal_actor, Principal, Runtime};
use crate::tasks::stop_live_lease_for;
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::traits::StatusResult;
use task_runtime_core::budget::Settlement;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState,
};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::roles::Role;
use task_runtime_core::state::{task_transition, ActionOutcome, TaskEvent, TaskState};
use task_runtime_store::{
    FaultPoint, KeyPart, ObjectKind, ObjectRef, ReceiptRequest, StoreError, TaskUpdate, Tx,
};

/// What a reconciliation records for one attempt.
pub(crate) struct Resolution {
    /// The outcome that closes the attempt.
    pub(crate) outcome: ActionOutcome,
    /// The reason that the target gave, when it gave one.
    pub(crate) reason: Option<ReasonCode>,
    /// The identifier that the target gave the action, when it gave one.
    pub(crate) provider_action_id: Option<String>,
    /// The digest of the status answer. The receipt takes it only when the receipt has no response
    /// digest yet, because the store sets that member once. The status query reference always
    /// names this digest.
    pub(crate) response_digest: Option<Digest>,
    /// The reference of the status query that gave the answer.
    pub(crate) status_query_ref: Option<String>,
    /// A reference to the evidence of an operator, kept in the details of the evidence entry that
    /// the reconciliation writes for the attempt.
    pub(crate) evidence_ref: Option<String>,
    /// The settlement of the reservation. With none, the settlement is the one of a known outcome
    /// with no reported usage.
    pub(crate) settlement: Option<Settlement>,
}

/// Clears the open in-flight quarantine of a task in the open transaction, when the task holds no
/// attempt that was sent or is in reconciliation. The clear after a resolution and the sweep of
/// recovery use this one condition.
pub(crate) fn clear_in_flight_quarantines(
    tx: &mut Tx<'_>,
    task_id: &Id,
    cleared_by: &str,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    let in_flight = tx.list_task_attempts(task_id)?.into_iter().any(|attempt| {
        matches!(
            attempt.state,
            ActionState::Dispatching | ActionState::Acknowledged | ActionState::ReconcileNeeded
        )
    });
    if in_flight {
        return Ok(());
    }
    for row in tx.open_quarantines(task_id)? {
        if row.reason != ReasonCode::QuarantinedInflight {
            continue;
        }
        let (_, version) = tx
            .get_quarantine(&row.quarantine_id)?
            .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
        tx.clear_quarantine(&row.quarantine_id, now, cleared_by, version)?;
        chain(
            tx,
            "quarantine.cleared",
            ObjectRef::new(
                ObjectKind::Quarantines,
                vec![KeyPart::Text(row.quarantine_id.as_str().to_owned())],
            )?,
            actor,
            None,
            now,
            None,
        )?;
    }
    Ok(())
}

/// Writes the evidence entry of a manual reconciliation, with the reference of the operator.
pub(crate) fn chain_reconciled(
    tx: &mut Tx<'_>,
    attempt: &ActionIntent,
    reference: &str,
    actor: &str,
    now: Instant,
) -> Result<(), StoreError> {
    chain(
        tx,
        "action.reconciled",
        attempt_object(&attempt.action_id, &attempt.attempt_id)?,
        actor,
        None,
        now,
        Some(serde_json::json!({ "evidence_ref": reference })),
    )
}

impl Runtime {
    /// Asks the target status query about an attempt in reconciliation, and records the outcome
    /// when the answer proves one. Returns the outcome that was recorded, or `None` when the
    /// attempt stays in reconciliation.
    ///
    /// The query needs its adapter to declare the status capability, a credential reference for
    /// the action adapter, and an action adapter that still resolves to the attempt. With any of
    /// them missing, nothing is read and nothing is written. The credential is read once. An
    /// answer of `Succeeded` or `Failed` is recorded. An answer of `KnownNoEffect` is recorded
    /// only when the target never accepted the request, and never while the task holds an open
    /// restore quarantine. An unknown answer, or a failed query, writes nothing.
    pub(crate) async fn reconcile_through_target(
        &self,
        attempt: &ActionIntent,
        actor: &str,
        authority_current: bool,
    ) -> Result<Option<ActionOutcome>, RuntimeError> {
        if attempt.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER {
            return Ok(None);
        }
        let Some(answer) = self.ask_target_status(attempt).await else {
            return Ok(None);
        };
        let (receipt, _) = self
            .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the attempt has no receipt"))?;
        let outcome = match answer.outcome {
            OutcomeState::Succeeded => ActionOutcome::Succeeded,
            OutcomeState::Failed => ActionOutcome::Failed,
            OutcomeState::KnownNoEffect if receipt.acknowledgement_state != AckState::Accepted => {
                // A restored task may have a later attempt of the same operation that the
                // restored database never saw, so the answer for this attempt proves nothing
                // about the operation. A reconciler closes the attempt after checking the target.
                let restored = self
                    .read(|tx| tx.open_quarantines(&attempt.task_id))?
                    .iter()
                    .any(|row| row.reason == ReasonCode::QuarantinedRestore);
                if restored {
                    return Ok(None);
                }
                ActionOutcome::KnownNoEffect
            }
            _ => return Ok(None),
        };
        let status_query_ref = format!(
            "status-query:{}:{}",
            attempt.adapter_id, answer.response_digest
        );
        let resolution = Resolution {
            outcome,
            reason: answer.reason,
            provider_action_id: answer.provider_action_id,
            response_digest: Some(answer.response_digest),
            status_query_ref: Some(status_query_ref.clone()),
            evidence_ref: None,
            settlement: None,
        };
        let _lock = self.ledger_lock().await;
        self.record_resolution(
            actor,
            attempt,
            resolution,
            authority_current,
            &status_query_ref,
        )?;
        Ok(Some(outcome))
    }

    /// Runs the status query of an attempt. Returns `None` when a requirement is missing or the
    /// query gives no answer.
    async fn ask_target_status(&self, attempt: &ActionIntent) -> Option<StatusResult> {
        let status = self.inner.adapters.target_status.get(&attempt.adapter_id)?;
        status
            .capabilities()
            .require(Capability::TargetStatusQuery)
            .ok()?;
        let credential_ref = self
            .inner
            .config
            .action_credential_refs
            .get(&attempt.adapter_id)?;
        let adapter = self.inner.adapters.actions.get(&attempt.adapter_id)?;
        check_adapter(adapter.as_ref(), attempt).ok()?;
        let resolved = adapter
            .resolve(attempt.canonical_parameters.as_value())
            .ok()?;
        let secret = self
            .inner
            .adapters
            .secrets
            .resolve(credential_ref)
            .await
            .ok()?;
        status
            .query(
                &resolved,
                &attempt.operation_id,
                &attempt.attempt_id,
                &secret,
            )
            .await
            .ok()
    }

    /// Returns whether the task can continue now: its lease is live and a run of this process
    /// serves it at its current run epoch.
    pub(crate) fn authority_current(
        &self,
        task: &task_runtime_core::records::task_run::TaskRun,
    ) -> bool {
        if !self.run_registered_at(&task.task_id, task.run_epoch) {
            return false;
        }
        let Some(reference) = &task.execution_lease_ref else {
            return false;
        };
        let Ok(Some(lease)) = self.read(|tx| tx.get_lease(&reference.id)) else {
            return false;
        };
        let Ok(reading) = self.time() else {
            return false;
        };
        let (monotonic_ok, monotonic_elapsed_seconds) =
            self.lease_arguments(&task.task_id, task.run_epoch, &reading);
        task_runtime_core::profile::lease_check(
            &lease,
            reading.instant,
            reading.boot_generation,
            monotonic_ok,
            monotonic_elapsed_seconds,
        )
        .is_ok()
    }

    /// Records the resolution of an attempt in reconciliation: the receipt, the settlement, the
    /// attempt, and the task, in one transaction. A second transaction clears the in-flight
    /// quarantine of the task, and stops the lease of a task that ends cancelled.
    pub(crate) fn record_resolution(
        &self,
        actor: &str,
        attempt: &ActionIntent,
        resolution: Resolution,
        authority_current: bool,
        cleared_by: &str,
    ) -> Result<ActionReceipt, RuntimeError> {
        let now = self.time()?.instant;
        let (stored, _) = self
            .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the attempt has no receipt"))?;
        // An attempt that a restore brought back before its intent reserved nothing, and its
        // settlement is unknown: the real charge is not known.
        let reservation = self.read(|tx| tx.get_reservation(&attempt.budget_reservation_id))?;
        let claimed = self
            .read(|tx| tx.get_claim(&attempt.claim_scope))?
            .is_some();
        let task = self.load_task(&attempt.task_id)?;
        let settlement = match (resolution.settlement, resolution.outcome, &reservation) {
            (Some(Settlement::Known(_)), _, None) => {
                return Err(error(
                    ReasonCode::InputAmbiguous,
                    "the reservation is not stored",
                ))
            }
            (Some(settlement), _, _) => settlement,
            (None, _, None) => Settlement::Unknown,
            (None, ActionOutcome::KnownNoEffect, Some(reservation)) => {
                crate::authority::zero_settlement(&reservation.reservation.values)?
            }
            (None, _, Some(reservation)) => self.settlement_of(reservation, None)?,
        };

        let (outcome_state, next_state) = match resolution.outcome {
            ActionOutcome::Succeeded => (OutcomeState::Succeeded, ActionState::Succeeded),
            ActionOutcome::Failed => (OutcomeState::Failed, ActionState::Failed),
            ActionOutcome::KnownNoEffect => {
                (OutcomeState::KnownNoEffect, ActionState::KnownNoEffect)
            }
        };
        let mut receipt = stored.clone();
        receipt.outcome_state = outcome_state;
        // A member that the store sets once keeps the value it has.
        receipt.provider_action_id = stored
            .provider_action_id
            .clone()
            .or(resolution.provider_action_id);
        receipt.response_digest = stored
            .response_digest
            .clone()
            .or(resolution.response_digest);
        receipt.outcome_reason_code = stored.outcome_reason_code.or(Some(
            resolution.reason.unwrap_or(ReasonCode::OutcomeUnknown),
        ));
        receipt.status_query_ref = stored
            .status_query_ref
            .clone()
            .or(resolution.status_query_ref);
        receipt.claim_disposition = match (resolution.outcome, claimed) {
            (ActionOutcome::KnownNoEffect, true) => stored.claim_disposition,
            (_, true) => AuthorityDisposition::Consumed,
            (_, false) => AuthorityDisposition::Released,
        };
        if let (Settlement::Known(values), Some(reservation)) = (&settlement, &reservation) {
            receipt.usage_settlement = values.clone();
            receipt.reservation_disposition = self.disposition_of(reservation, &settlement)?;
        }
        receipt.observed_at = stored.observed_at.max(now);
        receipt.durable_at = stored.durable_at.max(now);

        let mut next = task.clone();
        next.state = task_transition(
            task.state,
            &TaskEvent::Reconciled {
                cancellation_pending: task.cancel_requested_at.is_some(),
                authority_current,
            },
        )
        .map_err(from_reason)?;
        if task.active_action_id.as_ref() == Some(&attempt.action_id) {
            next.active_action_id = None;
        }
        if next.state.is_terminal() {
            next.terminal_at = Some(now);
        }
        next.state_version = task.state_version + 1;
        next.updated_at = now;

        self.record_signed_outcome(&ReceiptRequest {
            receipt: receipt.clone(),
            next_state,
            settlement,
            task: Some(TaskUpdate {
                next: next.clone(),
                expected_version: task.state_version,
            }),
            reply: None,
            actor: actor.to_owned(),
            now,
        })
        .map_err(from_store)?;
        self.inner
            .store
            .fault(FaultPoint::AfterReceiptCommit)
            .map_err(from_store)?;
        if receipt.outcome_state != OutcomeState::Unknown
            && self.governed(&attempt.task_id, attempt.run_epoch)?
        {
            self.settle_effect(attempt, false)?;
        }
        self.finish_after_receipt(
            actor,
            attempt,
            &next,
            resolution.evidence_ref.as_deref(),
            cleared_by,
            now,
        )?;
        Ok(receipt)
    }

    /// Does the work that follows the receipt of a reconciliation, in one transaction: writes the
    /// evidence entry of an operator when there is a reference, stops the live lease of a task that
    /// ended cancelled or stays paused on a dependency, and clears the in-flight quarantine. After the commit, a cancelled task
    /// signals its run. The first call and a repeat both use this function.
    fn finish_after_receipt(
        &self,
        actor: &str,
        attempt: &ActionIntent,
        task: &TaskRun,
        evidence_ref: Option<&str>,
        cleared_by: &str,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        let cancelled = task.state == TaskState::Cancelled;
        let paused = task.state == TaskState::PausedDependency;
        self.immediate(|tx| {
            if let Some(reference) = evidence_ref {
                chain_reconciled(tx, attempt, reference, actor, now)?;
            }
            if cancelled || paused {
                let reason = if cancelled {
                    ReasonCode::NormalStop
                } else {
                    ReasonCode::DependencyUnavailable
                };
                if let Some(lease) = &task.execution_lease_ref {
                    stop_live_lease_for(tx, &lease.id, reason, actor, now)?;
                }
            }
            clear_in_flight_quarantines(tx, &task.task_id, cleared_by, actor, now)
        })?;
        if cancelled || paused {
            self.signal_run(&task.task_id);
        }
        Ok(())
    }

    /// Reconciles one attempt of recovery, with no live authority unless a run of this process
    /// serves the task.
    async fn reconcile_one(
        &self,
        attempt: &ActionIntent,
    ) -> Result<Option<ActionOutcome>, RuntimeError> {
        let task = self.load_task(&attempt.task_id)?;
        let current = self.authority_current(&task);
        self.reconcile_through_target(attempt, crate::runtime::RUNTIME_ACTOR, current)
            .await
    }

    /// Step 4 of recovery: queries the target about each attempt in reconciliation. The report
    /// lists the outcomes that were recorded and the tasks that need an operator.
    pub(crate) async fn reconcile_open_attempts(
        &self,
        report: &mut crate::recovery::RecoveryReport,
    ) -> Result<(), RuntimeError> {
        let attempts =
            self.read(|tx| tx.list_attempts_in_states(&[ActionState::ReconcileNeeded]))?;
        for attempt in attempts {
            let outcome = self.reconcile_one(&attempt).await;
            match outcome {
                Ok(Some(outcome)) => report.resolved.push((attempt.action_id.clone(), outcome)),
                Ok(None) => {
                    if !report.manual.contains(&attempt.task_id) {
                        report.manual.push(attempt.task_id.clone());
                    }
                }
                Err(failure) => {
                    self.survive(failure)?;
                    // A failure after the receipt committed leaves a closed attempt, and the
                    // sweep clears its quarantine. Otherwise the attempt stays for an operator.
                    let stored = self
                        .read(|tx| tx.get_action_versioned(&attempt.action_id))
                        .ok()
                        .flatten();
                    match stored.map(|(stored, _)| stored.state) {
                        Some(ActionState::Succeeded) => report
                            .resolved
                            .push((attempt.action_id.clone(), ActionOutcome::Succeeded)),
                        Some(ActionState::Failed) => report
                            .resolved
                            .push((attempt.action_id.clone(), ActionOutcome::Failed)),
                        Some(ActionState::KnownNoEffect) => report
                            .resolved
                            .push((attempt.action_id.clone(), ActionOutcome::KnownNoEffect)),
                        _ => {
                            if !report.manual.contains(&attempt.task_id) {
                                report.manual.push(attempt.task_id.clone());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Step 5 of recovery: clears each in-flight quarantine whose task holds no attempt that was
    /// sent or is in reconciliation. A stop between an outcome and the clear leaves such a row.
    pub(crate) fn clear_resolved_quarantines(&self) -> Result<(), RuntimeError> {
        let now = self.time()?.instant;
        self.immediate(|tx| {
            for row in tx.list_open_quarantines()? {
                if row.reason != ReasonCode::QuarantinedInflight {
                    continue;
                }
                clear_in_flight_quarantines(
                    tx,
                    &row.task_id,
                    "runtime:resolved",
                    crate::runtime::RUNTIME_ACTOR,
                    now,
                )?;
            }
            Ok(())
        })
    }
}

impl Runtime {
    /// Record a named reconciler's authenticated proof of closure or reset and rest.
    /// A free-form evidence reference alone cannot release an actuator.
    pub async fn record_motion_reconciliation(
        &self,
        principal: &Principal,
        action_id: &Id,
        reply: &task_runtime_core::motion::SignedEnvelope<
            task_runtime_core::motion::ReceiverStatusReplyV1,
        >,
    ) -> Result<ActionReceipt, RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Reconciler).await?;
        let (attempt, _) = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| from_reason(ReasonCode::InputAmbiguous))?;
        let task = self.load_task(&attempt.task_id)?;
        let person = self
            .authorize(principal, Role::Reconciler, &task.org_id)
            .await?;
        if task.active_action_id.as_ref() != Some(action_id)
            || attempt.adapter_id != task_runtime_core::motion::EDGE_MOTION_ADAPTER
            || attempt.state != ActionState::ReconcileNeeded
        {
            return Err(from_reason(ReasonCode::ReconciliationRequired));
        }
        self.reconcile_motion(
            &task.task_id,
            &reply.payload.query_nonce_hex,
            reply,
            Some(person),
        )
        .await
    }
    /// Checks the caller as a reconciler of the organization of the attempt, and loads the attempt
    /// and its task. The attempt must be in reconciliation, unless `allow_closed` is set.
    /// Returns the person subject of the caller.
    async fn load_reconciling(
        &self,
        principal: &Principal,
        action_id: &Id,
        allow_closed: bool,
    ) -> Result<(ActionIntent, TaskRun, String), RuntimeError> {
        self.map_peer(principal, Role::Reconciler).await?;
        let (attempt, _) = self
            .read(|tx| tx.get_action_versioned(action_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))?;
        let task = self.load_task(&attempt.task_id)?;
        let person = self
            .authorize(principal, Role::Reconciler, &task.org_id)
            .await?;
        if attempt.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER {
            return Err(from_reason(ReasonCode::ReconciliationRequired));
        }
        if attempt.state != ActionState::ReconcileNeeded && !allow_closed {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the attempt is not in reconciliation",
            ));
        }
        Ok((attempt, task, person))
    }

    /// Asks the target status query about an attempt in reconciliation, and records the outcome
    /// when the answer proves one. Returns the attempt as stored afterwards. An answer that proves
    /// nothing, or a missing requirement, leaves the attempt in reconciliation.
    ///
    /// The task leaves reconciliation with the attempt. It returns to running when its lease is
    /// live and a run of this process serves it, and otherwise it pauses on a dependency. A task
    /// with a cancel request ends cancelled.
    pub async fn query_target(
        &self,
        principal: &Principal,
        action_id: &Id,
    ) -> Result<ActionIntent, RuntimeError> {
        self.refuse_while_restoring()?;
        let (attempt, task, _) = self.load_reconciling(principal, action_id, false).await?;
        let current = self.authority_current(&task);
        self.reconcile_through_target(&attempt, &principal_actor(principal), current)
            .await?;
        self.read(|tx| tx.get_action_versioned(action_id))?
            .map(|(stored, _)| stored)
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))
    }

    /// Records the outcome that an operator established for an attempt in reconciliation.
    ///
    /// The outcome is `Succeeded` or `Failed`. Use [`Runtime::release_known_no_effect`] for an
    /// attempt that had no effect. The evidence reference is 1 to 256 bytes. The call keeps it in
    /// the details of the evidence entry of the reconciliation, with the reconciler as its actor.
    /// The receipt carries the reason `OUTCOME_UNKNOWN` and no status query reference. The cost
    /// settles as it does for a known outcome with no reported usage. A repeat of a call that
    /// stopped after its receipt committed writes the missing entry and returns the receipt.
    pub async fn record_reconciliation(
        &self,
        principal: &Principal,
        action_id: &Id,
        outcome: ActionOutcome,
        evidence_ref: &str,
    ) -> Result<ActionReceipt, RuntimeError> {
        self.refuse_while_restoring()?;
        let (attempt, task, person) = self.load_reconciling(principal, action_id, true).await?;
        if outcome == ActionOutcome::KnownNoEffect
            || evidence_ref.is_empty()
            || evidence_ref.len() > 256
        {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the outcome or the evidence reference is not valid",
            ));
        }
        let actor = principal_actor(principal);
        let cleared_by = format!("reconciler:{person}");
        if attempt.state != ActionState::ReconcileNeeded {
            return self.finish_reconciliation(
                &attempt,
                outcome,
                evidence_ref,
                &actor,
                &cleared_by,
            );
        }
        let resolution = Resolution {
            outcome,
            reason: None,
            provider_action_id: None,
            response_digest: None,
            status_query_ref: None,
            evidence_ref: Some(evidence_ref.to_owned()),
            settlement: None,
        };
        let _lock = self.ledger_lock().await;
        self.record_resolution(
            &actor,
            &attempt,
            resolution,
            self.authority_current(&task),
            &cleared_by,
        )
    }

    /// Repeats a manual reconciliation whose attempt is already closed in the same outcome. A stop
    /// after the receipt committed can leave the evidence entry unwritten and the quarantine open.
    /// The repeat writes the missing entry, clears the quarantine, and returns the stored receipt.
    /// When the entry exists, it writes nothing. A receipt with a status query reference, with a
    /// reason other than `OUTCOME_UNKNOWN`, or with another outcome is refused, because a manual
    /// reconciliation did not close that attempt.
    fn finish_reconciliation(
        &self,
        attempt: &ActionIntent,
        outcome: ActionOutcome,
        evidence_ref: &str,
        actor: &str,
        cleared_by: &str,
    ) -> Result<ActionReceipt, RuntimeError> {
        let closed = match outcome {
            ActionOutcome::Succeeded => ActionState::Succeeded,
            _ => ActionState::Failed,
        };
        let (receipt, _) = self
            .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the attempt has no receipt"))?;
        if attempt.state != closed
            || receipt.status_query_ref.is_some()
            || receipt.outcome_reason_code != Some(ReasonCode::OutcomeUnknown)
        {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the attempt is not in reconciliation",
            ));
        }
        let object = attempt_object(&attempt.action_id, &attempt.attempt_id).map_err(from_store)?;
        let written = self
            .inner
            .store
            .evidence_walk(0)
            .map_err(from_store)?
            .iter()
            .any(|row| row.entry.kind == "action.reconciled" && row.entry.object == object);
        if !written {
            let now = self.time()?.instant;
            let task = self.load_task(&attempt.task_id)?;
            self.finish_after_receipt(actor, attempt, &task, Some(evidence_ref), cleared_by, now)?;
        }
        Ok(receipt)
    }

    /// Releases an attempt in reconciliation as known to have had no effect, with the settlement
    /// of the caller. A known settlement must name every reserved unit. The store refuses the
    /// release when the target accepted the request.
    pub async fn release_known_no_effect(
        &self,
        principal: &Principal,
        action_id: &Id,
        settlement: Settlement,
    ) -> Result<ActionReceipt, RuntimeError> {
        self.refuse_while_restoring()?;
        let (attempt, task, person) = self.load_reconciling(principal, action_id, false).await?;
        if let Settlement::Known(given) = &settlement {
            let reserved = self
                .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))?
                .ok_or_else(|| {
                    error(ReasonCode::InputAmbiguous, "the reservation is not stored")
                })?;
            let named = crate::authority::entries_of(given)?;
            let missing = crate::authority::entries_of(&reserved.reservation.values)?
                .iter()
                .any(|unit| !named.iter().any(|entry| entry.unit == unit.unit));
            if missing {
                return Err(error(
                    ReasonCode::InputAmbiguous,
                    "the settlement does not name every reserved unit",
                ));
            }
        }
        let resolution = Resolution {
            outcome: ActionOutcome::KnownNoEffect,
            reason: None,
            provider_action_id: None,
            response_digest: None,
            status_query_ref: None,
            evidence_ref: None,
            settlement: Some(settlement),
        };
        let _lock = self.ledger_lock().await;
        self.record_resolution(
            &principal_actor(principal),
            &attempt,
            resolution,
            self.authority_current(&task),
            &format!("reconciler:{person}"),
        )
    }
}
