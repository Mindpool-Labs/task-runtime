//! Rules that span rows: the checks a write makes against other rows, the dispatch gate, and the
//! checks that run once on the final rows before a transaction commits.
//!
//! Every refusal here is `INPUT_AMBIGUOUS` unless the rule names another code.

use crate::budget;
use crate::records::{
    ambiguous, budget_entries, is_closed, select, select_one, select_versioned, text, Stored,
};
use crate::writer::{Touched, Tx};
use crate::StoreError;
use rusqlite::{params, Connection, OptionalExtension};
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::admission::{AdmissionResult, ExecutionAdmissionEvidence};
use task_runtime_core::records::approval::{Approval, ApprovalScope, ApprovalState};
use task_runtime_core::records::context_ref::TaskContextRef;
use task_runtime_core::records::grant::AuthorityGrant;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{TaskRun, VersionedDigestRef};
use task_runtime_core::state::{task_transition, TaskEvent, TaskState};

/// Attempt states in which a sent request may be outstanding.
const AMBIGUOUS: [ActionState; 3] = [
    ActionState::Dispatching,
    ActionState::Acknowledged,
    ActionState::ReconcileNeeded,
];

/// Attempt states that hold a committed intent whose outcome is not closed.
const IN_FLIGHT: [ActionState; 4] = [
    ActionState::IntentRecorded,
    ActionState::Dispatching,
    ActionState::Acknowledged,
    ActionState::ReconcileNeeded,
];

fn refuse_unless(condition: bool) -> Result<(), StoreError> {
    if condition {
        Ok(())
    } else {
        Err(ambiguous())
    }
}

fn get<T: Stored>(
    connection: &Connection,
    filter: &[(&'static str, rusqlite::types::Value)],
) -> Result<Option<T>, StoreError> {
    select_one(connection, filter, "seq DESC")
}

fn get_versioned<T: Stored>(
    connection: &Connection,
    filter: &[(&'static str, rusqlite::types::Value)],
) -> Result<Option<(T, u64)>, StoreError> {
    select_versioned(connection, filter, "seq DESC")
}

fn integer(value: u64) -> Result<rusqlite::types::Value, StoreError> {
    crate::records::integer(value)
}

fn task(connection: &Connection, task_id: &Id) -> Result<Option<TaskRun>, StoreError> {
    get(connection, &[("task_id", text(task_id))])
}

/// Returns every attempt of the task whose state is in `states`.
fn attempts_in(
    connection: &Connection,
    task_id: &Id,
    states: &[ActionState],
) -> Result<Vec<ActionIntent>, StoreError> {
    Ok(
        select::<ActionIntent>(connection, &[("task_id", text(task_id))], None, "seq ASC")?
            .into_iter()
            .filter(|attempt| states.contains(&attempt.state))
            .collect(),
    )
}

fn receipt_of(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<Option<ActionReceipt>, StoreError> {
    get(
        connection,
        &[
            ("action_id", text(&attempt.action_id)),
            ("attempt_id", text(&attempt.attempt_id)),
        ],
    )
}

pub(crate) fn claim_for_scope(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<Option<(String, String)>, StoreError> {
    let scope = &attempt.claim_scope;
    Ok(connection
        .query_row(
            "SELECT claim_id, action_id FROM claims \
             WHERE org_id = ?1 AND task_id = ?2 AND operation_id = ?3",
            params![
                scope.org_id.as_str(),
                scope.task_id.as_str(),
                scope.operation_id.as_str()
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

/// Returns whether a lease can still bound work: no drain, no stop, and an active reason.
pub(crate) fn lease_live(lease: &ExecutionLease) -> bool {
    lease.drain_state == DrainState::None
        && lease.stopped_at.is_none()
        && lease.reason_code == ReasonCode::LeaseActive
}

/// Returns whether the reference names this exact version and content of a record.
fn names<T: task_runtime_core::records::task_run::ReferencedRecord>(
    reference: &VersionedDigestRef,
    id: &Id,
    version: u64,
    record: &T,
) -> Result<bool, StoreError> {
    Ok(*reference == VersionedDigestRef::for_record(id, version, record)?)
}

/// Returns whether an approval binding scope is the attempt's own.
fn scope_is(scope: &ApprovalScope, attempt: &ActionIntent) -> bool {
    scope.org_id == attempt.org_id
        && scope.task_id == attempt.task_id
        && scope.run_epoch == attempt.run_epoch
        && scope.action_id == attempt.action_id
        && scope.operation_id == attempt.operation_id
}

// ---------------------------------------------------------------------------------------------
// The execution authority chain of a task.

/// Checks that the task's four execution references name rows of this task at its run epoch:
/// the stored profile version with that digest, its accepted acceptance, the admitted admission,
/// and a live lease bound to that admission.
fn check_chain(connection: &Connection, task: &TaskRun) -> Result<(), StoreError> {
    let (Some(profile_ref), Some(acceptance_ref), Some(admission_ref), Some(lease_ref)) = (
        &task.execution_profile_ref,
        &task.execution_profile_acceptance_ref,
        &task.execution_admission_ref,
        &task.execution_lease_ref,
    ) else {
        return Err(ambiguous());
    };
    let profile: ExecutionAssuranceProfile = get(
        connection,
        &[
            ("profile_id", text(&profile_ref.id)),
            (
                "profile_version",
                rusqlite::types::Value::Text(profile_ref.version.clone()),
            ),
        ],
    )?
    .ok_or_else(ambiguous)?;
    refuse_unless(
        profile.profile_digest == profile_ref.digest
            && profile.schema_version == profile_ref.schema_version,
    )?;

    let acceptance: ExecutionProfileAcceptance =
        get(connection, &[("acceptance_id", text(&acceptance_ref.id))])?.ok_or_else(ambiguous)?;
    refuse_unless(
        names(
            acceptance_ref,
            &acceptance.acceptance_id,
            acceptance.acceptance_version,
            &acceptance,
        )? && acceptance.decision == AcceptanceDecision::Accepted
            && acceptance.execution_profile_ref == *profile_ref,
    )?;

    let (admission, admission_version): (ExecutionAdmissionEvidence, u64) =
        get_versioned(connection, &[("admission_id", text(&admission_ref.id))])?
            .ok_or_else(ambiguous)?;
    refuse_unless(
        names(
            admission_ref,
            &admission.admission_id,
            admission_version,
            &admission,
        )? && admission.task_id == task.task_id
            && admission.org_id == task.org_id
            && admission.run_epoch == task.run_epoch
            && admission.admission_result == AdmissionResult::Admitted
            && admission.execution_profile_ref == *profile_ref
            && admission.execution_profile_acceptance_ref == *acceptance_ref,
    )?;

    let (lease, lease_version): (ExecutionLease, u64) =
        get_versioned(connection, &[("lease_id", text(&lease_ref.id))])?.ok_or_else(ambiguous)?;
    refuse_unless(
        names(lease_ref, &lease.lease_id, lease_version, &lease)?
            && lease.task_id == task.task_id
            && lease.org_id == task.org_id
            && lease.run_epoch == task.run_epoch
            && lease_live(&lease)
            && lease.execution_admission_ref == *admission_ref,
    )
}

/// The dispatch gate. It holds when the task has no open quarantine and no restore quarantine at
/// or above its run epoch, the current acceptance of its profile version is the task's accepted
/// acceptance, the task is `Running`, its lease is live, and its admission is admitted, all at
/// the task's run epoch.
///
/// Refusals: a quarantine gives its own reason, a withdrawn current acceptance gives
/// `PROFILE_WITHDRAWN`, and anything else gives `INPUT_AMBIGUOUS`.
pub(crate) fn gate(connection: &Connection, task: &TaskRun) -> Result<(), StoreError> {
    if let Some(reason) = connection
        .query_row(
            "SELECT reason FROM quarantines WHERE task_id = ?1 \
             AND (cleared_at IS NULL \
                  OR (reason = 'QUARANTINED_RESTORE' AND run_epoch >= ?2)) \
             ORDER BY reason = 'QUARANTINED_RESTORE' DESC LIMIT 1",
            params![task.task_id.as_str(), integer(task.run_epoch)?],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Err(StoreError::Reason(if reason == "QUARANTINED_RESTORE" {
            ReasonCode::QuarantinedRestore
        } else {
            ReasonCode::QuarantinedInflight
        }));
    }
    let (Some(profile_ref), Some(acceptance_ref), Some(admission_ref), Some(lease_ref)) = (
        &task.execution_profile_ref,
        &task.execution_profile_acceptance_ref,
        &task.execution_admission_ref,
        &task.execution_lease_ref,
    ) else {
        return Err(ambiguous());
    };
    let current: ExecutionProfileAcceptance = select_one(
        connection,
        &[
            ("profile_id", text(&profile_ref.id)),
            (
                "profile_version",
                rusqlite::types::Value::Text(profile_ref.version.clone()),
            ),
        ],
        "acceptance_version DESC",
    )?
    .ok_or_else(ambiguous)?;
    if current.decision == AcceptanceDecision::Withdrawn {
        return Err(StoreError::Reason(ReasonCode::ProfileWithdrawn));
    }
    refuse_unless(
        current.decision == AcceptanceDecision::Accepted
            && names(
                acceptance_ref,
                &current.acceptance_id,
                current.acceptance_version,
                &current,
            )?,
    )?;
    refuse_unless(task.state == TaskState::Running)?;
    let lease: ExecutionLease =
        get(connection, &[("lease_id", text(&lease_ref.id))])?.ok_or_else(ambiguous)?;
    refuse_unless(
        lease_live(&lease) && lease.task_id == task.task_id && lease.run_epoch == task.run_epoch,
    )?;
    let admission: ExecutionAdmissionEvidence =
        get(connection, &[("admission_id", text(&admission_ref.id))])?.ok_or_else(ambiguous)?;
    refuse_unless(
        admission.admission_result == AdmissionResult::Admitted
            && admission.task_id == task.task_id
            && admission.run_epoch == task.run_epoch,
    )
}

// ---------------------------------------------------------------------------------------------
// Tasks.

/// Every task event, with the data the store derives from rows. `authority_current` cannot be
/// derived, so both values are listed. A `match` with no wildcard lists the events, so a new
/// event fails to compile here until it is placed.
fn task_events(cancellation_pending: bool, has_ambiguous_action: bool) -> Vec<TaskEvent> {
    let all = [
        TaskEvent::Validated,
        TaskEvent::Start,
        TaskEvent::ApprovalRequired,
        TaskEvent::ApprovalStored,
        TaskEvent::DependencyLost,
        TaskEvent::DependencyRestored,
        TaskEvent::OutcomeAmbiguous,
        TaskEvent::Succeeded,
        TaskEvent::Failed,
        TaskEvent::Reconciled {
            cancellation_pending,
            authority_current: true,
        },
        TaskEvent::Reconciled {
            cancellation_pending,
            authority_current: false,
        },
        TaskEvent::CancelRequested {
            has_ambiguous_action,
        },
    ];
    for event in &all {
        match event {
            TaskEvent::Validated
            | TaskEvent::Start
            | TaskEvent::ApprovalRequired
            | TaskEvent::ApprovalStored
            | TaskEvent::DependencyLost
            | TaskEvent::DependencyRestored
            | TaskEvent::OutcomeAmbiguous
            | TaskEvent::Succeeded
            | TaskEvent::Failed
            | TaskEvent::Reconciled { .. }
            | TaskEvent::CancelRequested { .. } => {}
        }
    }
    all.to_vec()
}

pub(crate) fn task_rows(
    connection: &Connection,
    stored: Option<&TaskRun>,
    next: &TaskRun,
) -> Result<(), StoreError> {
    let Some(stored) = stored else {
        refuse_unless(
            next.state == TaskState::Created
                && next.state_version == 0
                && next.run_epoch == 0
                && next.execution_profile_ref.is_none()
                && next.execution_profile_acceptance_ref.is_none()
                && next.execution_admission_ref.is_none()
                && next.execution_lease_ref.is_none()
                && next.active_action_id.is_none()
                && next.terminal_at.is_none()
                && next.cancel_requested_at.is_none()
                && next.cancel_requested_by.is_none(),
        )?;
        return context_refs_stored(connection, next, &next.context_refs);
    };

    if next.state != stored.state {
        let ambiguous_open = !attempts_in(connection, &next.task_id, &AMBIGUOUS)?.is_empty();
        let pending = next.cancel_requested_at.is_some();
        refuse_unless(
            task_events(pending, ambiguous_open)
                .iter()
                .any(|event| task_transition(stored.state, event) == Ok(next.state)),
        )?;
        refuse_unless(next.state != TaskState::Cancelled || pending)?;
    }

    let refs_changed = stored.execution_profile_ref != next.execution_profile_ref
        || stored.execution_profile_acceptance_ref != next.execution_profile_acceptance_ref
        || stored.execution_admission_ref != next.execution_admission_ref
        || stored.execution_lease_ref != next.execution_lease_ref;
    let epoch_raised = next.run_epoch > stored.run_epoch;
    let started = stored.state == TaskState::Ready && next.state == TaskState::Running;
    if refs_changed || epoch_raised || started {
        check_chain(connection, next)?;
    }
    if epoch_raised {
        refuse_unless(attempts_in(connection, &next.task_id, &IN_FLIGHT)?.is_empty())?;
    }
    let appended = next
        .context_refs
        .get(stored.context_refs.len()..)
        .unwrap_or_default();
    context_refs_stored(connection, next, appended)
}

/// Checks that each listed context reference has a stored version of this task.
fn context_refs_stored(
    connection: &Connection,
    task: &TaskRun,
    ids: &[Id],
) -> Result<(), StoreError> {
    for id in ids {
        let stored: Option<TaskContextRef> = get(
            connection,
            &[
                ("context_ref_id", text(id)),
                ("task_id", text(&task.task_id)),
            ],
        )?;
        refuse_unless(stored.is_some())?;
    }
    Ok(())
}

pub(crate) fn touch_task(_stored: Option<&TaskRun>, next: &TaskRun, touched: &mut Touched) {
    touched.tasks.insert(next.task_id.as_str().to_owned());
}

// ---------------------------------------------------------------------------------------------
// Attempts.

pub(crate) fn attempt_rows(
    connection: &Connection,
    stored: Option<&ActionIntent>,
    next: &ActionIntent,
) -> Result<(), StoreError> {
    match stored {
        None => attempt_insert(connection, next),
        Some(stored) if stored.state != next.state => {
            attempt_preconditions(connection, stored, next)
        }
        Some(_) => Ok(()),
    }
}

fn attempt_insert(connection: &Connection, next: &ActionIntent) -> Result<(), StoreError> {
    let task = task(connection, &next.task_id)?.ok_or_else(ambiguous)?;
    refuse_unless(
        task.org_id == next.org_id
            && task.run_epoch == next.run_epoch
            && task.state == TaskState::Running
            && task.execution_profile_ref.as_ref() == Some(&next.execution_profile_ref)
            && task.execution_profile_acceptance_ref.as_ref()
                == Some(&next.execution_profile_acceptance_ref)
            && next.dispatch_started_at.is_none()
            && next.dispatch_authority_snapshot.is_none(),
    )?;
    let grant: AuthorityGrant = get(
        connection,
        &[
            ("grant_id", text(&next.grant_ref.id)),
            ("grant_version", integer(next.grant_ref.version)?),
        ],
    )?
    .ok_or_else(ambiguous)?;
    refuse_unless(
        task.grant_ids.contains(grant.root_id())
            && (!grant.bounded_tree() || grant.subject == next.subject)
            && grant.org_id == next.org_id
            && grant.task_id == next.task_id
            && grant.grant_digest == next.grant_ref.digest,
    )?;
    let policy: PolicyRecord = get(
        connection,
        &[
            ("policy_id", text(&next.policy_ref.id)),
            ("policy_version", integer(next.policy_ref.version)?),
        ],
    )?
    .ok_or_else(ambiguous)?;
    refuse_unless(policy.policy_digest == next.policy_ref.digest)?;

    let current: Option<ActionIntent> = get(connection, &[("action_id", text(&next.action_id))])?;
    let Some(prior) = current else {
        // A first attempt starts in `Proposed`, and its claim identifier names no other action.
        let other: Vec<ActionIntent> = select(
            connection,
            &[("claim_id", text(&next.claim_id))],
            None,
            "seq ASC",
        )?;
        return refuse_unless(
            next.state == ActionState::Proposed
                && next.approval_ref.is_none()
                && other.iter().all(|row| row.action_id == next.action_id),
        );
    };
    // A retry follows a known-no-effect attempt and keeps the logical action.
    refuse_unless(
        prior.state == ActionState::KnownNoEffect
            && prior.operation_id == next.operation_id
            && prior.org_id == next.org_id
            && prior.task_id == next.task_id
            && prior.claim_id == next.claim_id
            && prior.claim_scope == next.claim_scope
            && prior.adapter_id == next.adapter_id
            && prior.adapter_version == next.adapter_version
            && prior.action_schema_version == next.action_schema_version
            && prior.method == next.method
            && prior.normalized_target == next.normalized_target
            && prior.canonical_parameters == next.canonical_parameters,
    )?;
    match (next.state, &next.approval_ref) {
        (ActionState::ApprovalPending, None) | (ActionState::Ready, None) => Ok(()),
        (ActionState::Ready, Some(reference)) => {
            let approval: Approval =
                get(connection, &[("approval_id", text(&reference.id))])?.ok_or_else(ambiguous)?;
            refuse_unless(
                approval.state == ApprovalState::Consumed
                    && approval.consumed_by_claim.as_ref() == Some(&next.claim_id)
                    && approval.binding_digest == next.approval_binding_digest
                    && scope_is(&approval.binding.scope, next),
            )
        }
        _ => Err(ambiguous()),
    }
}

/// The rows that each attempt state change needs.
fn attempt_preconditions(
    connection: &Connection,
    stored: &ActionIntent,
    next: &ActionIntent,
) -> Result<(), StoreError> {
    use ActionState as S;
    match (stored.state, next.state) {
        (S::Proposed, S::ApprovalPending) => {
            let found: Option<String> = connection
                .query_row(
                    "SELECT approval_id FROM approval_requests \
                     WHERE action_id = ?1 AND attempt_id = ?2",
                    params![next.action_id.as_str(), next.attempt_id.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            refuse_unless(found.is_some())
        }
        (S::ApprovalPending, S::Ready) => {
            let reference = next.approval_ref.as_ref().ok_or_else(ambiguous)?;
            let approval: Approval =
                get(connection, &[("approval_id", text(&reference.id))])?.ok_or_else(ambiguous)?;
            refuse_unless(
                approval.state == ApprovalState::Approved
                    && approval.binding_digest == next.approval_binding_digest
                    && scope_is(&approval.binding.scope, next),
            )
        }
        (S::Ready, S::IntentRecorded) => {
            let (claim_id, claim_action) =
                claim_for_scope(connection, next)?.ok_or_else(ambiguous)?;
            refuse_unless(
                claim_id == next.claim_id.as_str() && claim_action == next.action_id.as_str(),
            )?;
            reservation_fully_held(connection, next)?;
            if let Some(reference) = &next.approval_ref {
                let approval: Approval = get(connection, &[("approval_id", text(&reference.id))])?
                    .ok_or_else(ambiguous)?;
                if next.adapter_id == task_runtime_core::mcp::ADAPTER {
                    refuse_unless(
                        approval.state == ApprovalState::Approved
                            && approval.binding_digest == next.approval_binding_digest
                            && scope_is(&approval.binding.scope, next),
                    )?;
                } else {
                    refuse_unless(
                        approval.state == ApprovalState::Consumed
                            && approval.consumed_by_claim.as_ref() == Some(&next.claim_id),
                    )?;
                }
            }
            gate_for_attempt(connection, next).map(|_| ())
        }
        (S::IntentRecorded, S::Dispatching) => {
            if next.adapter_id == task_runtime_core::mcp::ADAPTER {
                if let Some(reference) = &next.approval_ref {
                    let approval: Approval =
                        get(connection, &[("approval_id", text(&reference.id))])?
                            .ok_or_else(ambiguous)?;
                    refuse_unless(
                        approval.state == ApprovalState::Consumed
                            && approval.consumed_by_claim.as_ref() == Some(&next.claim_id)
                            && approval.binding_digest == next.approval_binding_digest
                            && scope_is(&approval.binding.scope, next),
                    )?;
                }
            }
            reservation_fully_held(connection, next)?;
            let task = gate_for_attempt(connection, next)?;
            let snapshot = next
                .dispatch_authority_snapshot
                .as_ref()
                .ok_or_else(ambiguous)?;
            refuse_unless(next.dispatch_started_at.is_some())?;
            refuse_unless(
                snapshot.execution_profile_acceptance_ref == next.execution_profile_acceptance_ref,
            )?;
            let lease_ref = task.execution_lease_ref.as_ref().ok_or_else(ambiguous)?;
            let (lease, lease_version): (ExecutionLease, u64) =
                get_versioned(connection, &[("lease_id", text(&lease_ref.id))])?
                    .ok_or_else(ambiguous)?;
            refuse_unless(names(
                &snapshot.execution_lease_ref,
                &lease.lease_id,
                lease_version,
                &lease,
            )?)?;
            let admission_ref = task
                .execution_admission_ref
                .as_ref()
                .ok_or_else(ambiguous)?;
            refuse_unless(
                !snapshot.admission_evidence_refs.is_empty()
                    && snapshot
                        .admission_evidence_refs
                        .iter()
                        .all(|reference| reference == admission_ref),
            )
        }
        (S::Proposed | S::ApprovalPending | S::Ready | S::IntentRecorded, S::ReconcileNeeded) => {
            restored_unverified(connection, next)
        }
        (S::Ready, S::KnownNoEffect) => {
            let receipt = known_no_effect_receipt(connection, next)?;
            refuse_unless(budget::reservation_of_attempt(connection, next)?.is_none())?;
            let claimed = claim_for_scope(connection, next)?.is_some();
            let expected_claim = if claimed {
                AuthorityDisposition::Retained
            } else {
                AuthorityDisposition::Released
            };
            let consumed = match &next.approval_ref {
                Some(reference) => {
                    get::<Approval>(connection, &[("approval_id", text(&reference.id))])?
                        .is_some_and(|approval| {
                            approval.state == ApprovalState::Consumed
                                && approval.consumed_by_claim.as_ref() == Some(&next.claim_id)
                        })
                }
                None => false,
            };
            let expected_approval = if consumed {
                AuthorityDisposition::Consumed
            } else {
                AuthorityDisposition::Released
            };
            refuse_unless(
                receipt.claim_disposition == expected_claim
                    && receipt.approval_disposition == expected_approval,
            )
        }
        (S::IntentRecorded, S::KnownNoEffect) => {
            refuse_unless(next.dispatch_started_at.is_none())?;
            no_effect_claim_retained(connection, next)
        }
        (S::Dispatching, S::KnownNoEffect) | (S::ReconcileNeeded, S::KnownNoEffect) => {
            no_effect_claim_retained(connection, next)
        }
        (S::ReconcileNeeded, S::Succeeded) | (S::ReconcileNeeded, S::Failed) => {
            let receipt = receipt_of(connection, next)?.ok_or_else(ambiguous)?;
            refuse_unless(
                outcome_matches(receipt.outcome_state, next.state)
                    && receipt.outcome_reason_code.is_some(),
            )
        }
        (S::Acknowledged, S::Succeeded) | (S::Acknowledged, S::Failed) => {
            let receipt = receipt_of(connection, next)?.ok_or_else(ambiguous)?;
            let acknowledged = match next.state {
                S::Succeeded => receipt.acknowledgement_state == AckState::Accepted,
                _ => matches!(
                    receipt.acknowledgement_state,
                    AckState::Accepted | AckState::Rejected
                ),
            };
            refuse_unless(acknowledged && outcome_matches(receipt.outcome_state, next.state))
        }
        (S::Dispatching, S::Acknowledged) => {
            let receipt = receipt_of(connection, next)?.ok_or_else(ambiguous)?;
            refuse_unless(matches!(
                receipt.acknowledgement_state,
                AckState::Accepted | AckState::Rejected
            ))
        }
        _ => Ok(()),
    }
}

/// The step that a restore applies to an open attempt: its task holds an open
/// `QUARANTINED_RESTORE` row, and the attempt has a receipt with an unknown acknowledgement and an
/// unknown outcome, written in the same transaction before the step.
fn restored_unverified(connection: &Connection, attempt: &ActionIntent) -> Result<(), StoreError> {
    let open: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM quarantines WHERE task_id = ?1 \
         AND reason = 'QUARANTINED_RESTORE' AND cleared_at IS NULL)",
        [attempt.task_id.as_str()],
        |row| row.get(0),
    )?;
    refuse_unless(open)?;
    let receipt = receipt_of(connection, attempt)?.ok_or_else(ambiguous)?;
    refuse_unless(
        receipt.outcome_state == OutcomeState::Unknown
            && receipt.acknowledgement_state == AckState::Unknown,
    )
}

fn outcome_matches(outcome: OutcomeState, state: ActionState) -> bool {
    matches!(
        (outcome, state),
        (OutcomeState::Succeeded, ActionState::Succeeded)
            | (OutcomeState::Failed, ActionState::Failed)
            | (OutcomeState::KnownNoEffect, ActionState::KnownNoEffect)
    )
}

/// The receipt a move to `KnownNoEffect` needs: that outcome, a reason, and no accepted
/// acknowledgement.
fn known_no_effect_receipt(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<ActionReceipt, StoreError> {
    let receipt = receipt_of(connection, attempt)?.ok_or_else(ambiguous)?;
    refuse_unless(
        receipt.outcome_state == OutcomeState::KnownNoEffect
            && receipt.acknowledgement_state != AckState::Accepted
            && receipt.outcome_reason_code.is_some(),
    )?;
    Ok(receipt)
}

/// The receipt of an attempt that closes as known to have had no effect. Its claim stays retained
/// while the claim row of its scope exists, as it does for an attempt in `Ready`.
fn no_effect_claim_retained(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<(), StoreError> {
    let receipt = known_no_effect_receipt(connection, attempt)?;
    let expected = if claim_for_scope(connection, attempt)?.is_some() {
        AuthorityDisposition::Retained
    } else {
        AuthorityDisposition::Released
    };
    refuse_unless(receipt.claim_disposition == expected)
}

/// Checks that the attempt's own reservation is stored and still holds its full amounts.
fn reservation_fully_held(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<(), StoreError> {
    let reservation = budget::reservation_of_attempt(connection, attempt)?.ok_or_else(ambiguous)?;
    refuse_unless(
        reservation.reservation.id.as_ref() == Some(&attempt.budget_reservation_id)
            && reservation.held == reservation.reservation.values,
    )
}

/// Runs the dispatch gate for an attempt's task, after checking that the attempt runs on the
/// task's run epoch, profile, and acceptance.
fn gate_for_attempt(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<TaskRun, StoreError> {
    let task = task(connection, &attempt.task_id)?.ok_or_else(ambiguous)?;
    gate(connection, &task)?;
    refuse_unless(
        task.run_epoch == attempt.run_epoch
            && task.execution_profile_ref.as_ref() == Some(&attempt.execution_profile_ref)
            && task.execution_profile_acceptance_ref.as_ref()
                == Some(&attempt.execution_profile_acceptance_ref),
    )?;
    Ok(task)
}

pub(crate) fn touch_attempt(
    stored: Option<&ActionIntent>,
    next: &ActionIntent,
    touched: &mut Touched,
) {
    touched.tasks.insert(next.task_id.as_str().to_owned());
    if stored.is_some_and(|stored| stored.state == ActionState::Ready)
        && next.state == ActionState::IntentRecorded
    {
        touched.intended.insert((
            next.action_id.as_str().to_owned(),
            next.attempt_id.as_str().to_owned(),
        ));
    }
    let mcp = next.adapter_id == task_runtime_core::mcp::ADAPTER;
    if stored.is_some_and(|a| a.state == ActionState::Ready)
        && next.state == ActionState::IntentRecorded
        || mcp
            && stored.is_some_and(|a| a.state == ActionState::IntentRecorded)
            && next.state == ActionState::Dispatching
    {
        touched.intents.insert((
            next.claim_id.as_str().to_owned(),
            next.approval_ref
                .as_ref()
                .filter(|_| !mcp || next.state == ActionState::Dispatching)
                .map(|reference| reference.id.as_str().to_owned()),
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Approvals.

pub(crate) fn approval_rows(
    connection: &Connection,
    stored: Option<&Approval>,
    next: &Approval,
) -> Result<(), StoreError> {
    let scope = &next.binding.scope;
    match stored {
        None => {
            refuse_unless(
                matches!(next.state, ApprovalState::Approved | ApprovalState::Denied)
                    && next.consumed_by_claim.is_none(),
            )?;
            let request = crate::approval_requests::get(connection, &next.approval_id)?
                .ok_or_else(ambiguous)?;
            refuse_unless(
                request.nonce == next.nonce
                    && request.org_id == scope.org_id
                    && request.task_id == scope.task_id
                    && request.action_id == scope.action_id,
            )?;
            let attempt: ActionIntent = get(
                connection,
                &[
                    ("action_id", text(&request.action_id)),
                    ("attempt_id", text(&request.attempt_id)),
                ],
            )?
            .ok_or_else(ambiguous)?;
            refuse_unless(
                attempt.state == ActionState::ApprovalPending && scope_is(scope, &attempt),
            )
        }
        Some(stored) => {
            if next.state == ApprovalState::Consumed && stored.state != ApprovalState::Consumed {
                let claim = next.consumed_by_claim.as_ref().ok_or_else(ambiguous)?;
                let row: Option<(String, String, String, String)> = connection
                    .query_row(
                        "SELECT org_id, task_id, operation_id, action_id FROM claims \
                         WHERE claim_id = ?1",
                        [claim.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?;
                let (org, task, operation, action) = row.ok_or_else(ambiguous)?;
                refuse_unless(
                    org == scope.org_id.as_str()
                        && task == scope.task_id.as_str()
                        && operation == scope.operation_id.as_str()
                        && action == scope.action_id.as_str(),
                )?;
            }
            Ok(())
        }
    }
}

pub(crate) fn touch_approval(stored: Option<&Approval>, next: &Approval, touched: &mut Touched) {
    let newly_consumed = next.state == ApprovalState::Consumed
        && stored.is_some_and(|stored| stored.state != ApprovalState::Consumed);
    if let (true, Some(claim)) = (newly_consumed, &next.consumed_by_claim) {
        touched.consumed.insert((
            next.approval_id.as_str().to_owned(),
            claim.as_str().to_owned(),
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Receipts.

/// Returns whether the five members that the closing rules of an attempt check are the same in
/// `next` as in `stored`: the acknowledgement, the outcome, the outcome reason, the claim
/// disposition, and the approval disposition.
fn closing_members_unchanged(stored: &ActionReceipt, next: &ActionReceipt) -> bool {
    stored.acknowledgement_state == next.acknowledgement_state
        && stored.outcome_state == next.outcome_state
        && stored.outcome_reason_code == next.outcome_reason_code
        && stored.claim_disposition == next.claim_disposition
        && stored.approval_disposition == next.approval_disposition
}

/// On an update of a receipt whose attempt is closed, the acknowledgement, the outcome, the
/// outcome reason, the claim disposition, and the approval disposition never change. Any other
/// change to such a receipt follows the rules of its own members. A change to one of the five
/// is `INPUT_AMBIGUOUS`.
pub(crate) fn receipt_rows(
    connection: &Connection,
    stored: Option<&ActionReceipt>,
    next: &ActionReceipt,
) -> Result<(), StoreError> {
    let Some(stored) = stored else {
        return Ok(());
    };
    let attempt: ActionIntent = get(
        connection,
        &[
            ("action_id", text(&next.action_id)),
            ("attempt_id", text(&next.attempt_id)),
        ],
    )?
    .ok_or_else(ambiguous)?;
    if is_closed(attempt.state) {
        refuse_unless(closing_members_unchanged(stored, next))?;
    }
    if stored.reservation_disposition == ReservationDisposition::Partial
        && next.reservation_disposition != stored.reservation_disposition
        && !crate::records::late_usage(stored, next)?
    {
        let reservation =
            budget::reservation_of_attempt(connection, &attempt)?.ok_or_else(ambiguous)?;
        refuse_unless(!budget_entries(&reservation.held)?.is_empty())?;
    }
    Ok(())
}

pub(crate) fn touch_receipt(
    _stored: Option<&ActionReceipt>,
    next: &ActionReceipt,
    touched: &mut Touched,
) {
    touched.receipts.insert((
        next.action_id.as_str().to_owned(),
        next.attempt_id.as_str().to_owned(),
    ));
}

// ---------------------------------------------------------------------------------------------
// Insert-only records.

pub(crate) fn grant_rows(
    connection: &Connection,
    stored: Option<&AuthorityGrant>,
    next: &AuthorityGrant,
) -> Result<(), StoreError> {
    if stored.is_some() {
        return Ok(());
    }
    let versions: Vec<AuthorityGrant> = select(
        connection,
        &[("grant_id", text(&next.grant_id))],
        None,
        "seq ASC",
    )?;
    refuse_unless(versions.iter().all(|version| {
        version.org_id == next.org_id
            && version.task_id == next.task_id
            && version.grant_version < next.grant_version
    }))
}

pub(crate) fn context_ref_rows(
    connection: &Connection,
    stored: Option<&TaskContextRef>,
    next: &TaskContextRef,
) -> Result<(), StoreError> {
    if stored.is_some() {
        return Ok(());
    }
    let versions: Vec<TaskContextRef> = select(
        connection,
        &[("context_ref_id", text(&next.context_ref_id))],
        None,
        "seq ASC",
    )?;
    refuse_unless(
        versions
            .iter()
            .all(|version| version.task_id == next.task_id && version.version < next.version),
    )
}

pub(crate) fn acceptance_rows(
    connection: &Connection,
    stored: Option<&ExecutionProfileAcceptance>,
    next: &ExecutionProfileAcceptance,
) -> Result<(), StoreError> {
    if stored.is_some() {
        return Ok(());
    }
    let refused: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM rejected_acceptances WHERE acceptance_id = ?1)",
        [next.acceptance_id.as_str()],
        |row| row.get(0),
    )?;
    if refused {
        return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
    }
    let current: Option<ExecutionProfileAcceptance> = select_one(
        connection,
        &[
            ("profile_id", text(&next.execution_profile_ref.id)),
            (
                "profile_version",
                rusqlite::types::Value::Text(next.execution_profile_ref.version.clone()),
            ),
        ],
        "acceptance_version DESC",
    )?;
    // A decision prepared against a version another decision has since taken is stale.
    let stored = current
        .as_ref()
        .map_or(0, |current| current.acceptance_version);
    if current.is_some() && next.acceptance_version <= stored {
        return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
    }
    refuse_unless(
        next.decision != AcceptanceDecision::Rejected
            && stored.checked_add(1) == Some(next.acceptance_version)
            && (next.decision != AcceptanceDecision::Withdrawn || current.is_some()),
    )
}

pub(crate) fn admission_rows(
    connection: &Connection,
    stored: Option<&ExecutionAdmissionEvidence>,
    next: &ExecutionAdmissionEvidence,
) -> Result<(), StoreError> {
    if stored.is_some() {
        return Ok(());
    }
    let latest: Option<ExecutionAdmissionEvidence> = select_one(
        connection,
        &[("task_id", text(&next.task_id))],
        "run_epoch DESC",
    )?;
    refuse_unless(latest.is_none_or(|latest| latest.run_epoch < next.run_epoch))
}

pub(crate) fn lease_rows(
    connection: &Connection,
    stored: Option<&ExecutionLease>,
    next: &ExecutionLease,
) -> Result<(), StoreError> {
    if stored.is_some() {
        return Ok(());
    }
    refuse_unless(lease_live(next))?;
    let (admission, version): (ExecutionAdmissionEvidence, u64) = get_versioned(
        connection,
        &[
            ("task_id", text(&next.task_id)),
            ("run_epoch", integer(next.run_epoch)?),
        ],
    )?
    .ok_or_else(ambiguous)?;
    refuse_unless(
        admission.admission_result == AdmissionResult::Admitted
            && admission.org_id == next.org_id
            && names(
                &next.execution_admission_ref,
                &admission.admission_id,
                version,
                &admission,
            )?,
    )
}

// ---------------------------------------------------------------------------------------------
// The checks on the final rows of a transaction.

/// Runs the checks on every task and ledger the transaction wrote, and on every claim it
/// inserted and approval it consumed.
pub(crate) fn audit(tx: &Tx<'_>) -> Result<(), StoreError> {
    let connection = tx.connection;
    let touched = &tx.touched;
    for task_id in &touched.tasks {
        let id = Id::parse(task_id).map_err(|_| ambiguous())?;
        let Some(task) = task(connection, &id)? else {
            continue;
        };
        let attempts: Vec<ActionIntent> =
            select(connection, &[("task_id", text(&id))], None, "seq ASC")?;
        let reconciling = attempts
            .iter()
            .any(|attempt| attempt.state == ActionState::ReconcileNeeded);
        refuse_unless((task.state == TaskState::ReconcileNeeded) == reconciling)?;
        let open: Vec<&ActionIntent> = attempts
            .iter()
            .filter(|attempt| !is_closed(attempt.state))
            .collect();
        refuse_unless(!task.state.is_terminal() || open.is_empty())?;
        let mut open_actions: Vec<&Id> = open.iter().map(|attempt| &attempt.action_id).collect();
        open_actions.sort();
        open_actions.dedup();
        refuse_unless(open_actions.len() <= 1)?;
        if let Some(action) = open_actions.first() {
            refuse_unless(task.active_action_id.as_ref() == Some(*action))?;
        }
        let sent = attempts.iter().any(|attempt| {
            matches!(
                attempt.state,
                ActionState::Dispatching | ActionState::Acknowledged
            )
        });
        refuse_unless(
            !sent
                || matches!(
                    task.state,
                    TaskState::Running | TaskState::PausedDependency | TaskState::ReconcileNeeded
                ),
        )?;
    }
    // A receipt that the transaction wrote for an attempt in reconciliation has an unknown outcome.
    for (action_id, attempt_id) in &touched.receipts {
        let attempt: ActionIntent = get(
            connection,
            &[
                ("action_id", rusqlite::types::Value::Text(action_id.clone())),
                (
                    "attempt_id",
                    rusqlite::types::Value::Text(attempt_id.clone()),
                ),
            ],
        )?
        .ok_or_else(ambiguous)?;
        if attempt.state == ActionState::ReconcileNeeded {
            let receipt = receipt_of(connection, &attempt)?.ok_or_else(ambiguous)?;
            refuse_unless(receipt.outcome_state == OutcomeState::Unknown)?;
        }
    }
    for (org_id, grant_id) in &touched.ledgers {
        budget::check_ledger_balance(connection, org_id, grant_id)?;
    }
    for claim in &touched.claims {
        refuse_unless(touched.intents.iter().any(|(intent, _)| intent == claim))?;
    }
    for attempt in &touched.reserved {
        refuse_unless(touched.intended.contains(attempt))?;
    }
    for (inference_id, reservation_id) in &touched.inferences {
        let owned: Option<String> = connection
            .query_row(
                "SELECT inference_id FROM reservations WHERE reservation_id = ?1",
                [reservation_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        refuse_unless(owned.as_deref() == Some(inference_id.as_str()))?;
    }
    for (approval, claim) in &touched.consumed {
        refuse_unless(touched.intents.iter().any(|(intent, named)| {
            intent == claim && named.as_deref() == Some(approval.as_str())
        }))?;
    }
    Ok(())
}
