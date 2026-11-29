use proptest::prelude::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::state::action::{
    action_transition, ActionEvent, ActionOutcome, ActionState,
};
use task_runtime_core::state::task::{task_transition, TaskEvent, TaskState};

fn task_states() -> [TaskState; 9] {
    [
        TaskState::Created,
        TaskState::Ready,
        TaskState::Running,
        TaskState::PausedApproval,
        TaskState::PausedDependency,
        TaskState::ReconcileNeeded,
        TaskState::Succeeded,
        TaskState::Failed,
        TaskState::Cancelled,
    ]
}

fn task_events() -> Vec<TaskEvent> {
    vec![
        TaskEvent::Validated,
        TaskEvent::Start,
        TaskEvent::ApprovalRequired,
        TaskEvent::ApprovalStored,
        TaskEvent::DependencyLost,
        TaskEvent::DependencyRestored,
        TaskEvent::OutcomeAmbiguous,
        TaskEvent::Reconciled {
            cancellation_pending: false,
            authority_current: true,
        },
        TaskEvent::Reconciled {
            cancellation_pending: false,
            authority_current: false,
        },
        TaskEvent::Reconciled {
            cancellation_pending: true,
            authority_current: true,
        },
        TaskEvent::Reconciled {
            cancellation_pending: true,
            authority_current: false,
        },
        TaskEvent::Succeeded,
        TaskEvent::Failed,
        TaskEvent::CancelRequested {
            has_ambiguous_action: false,
        },
        TaskEvent::CancelRequested {
            has_ambiguous_action: true,
        },
    ]
}

fn task_edges() -> Vec<(TaskState, TaskEvent, TaskState)> {
    vec![
        (TaskState::Created, TaskEvent::Validated, TaskState::Ready),
        (TaskState::Ready, TaskEvent::Start, TaskState::Running),
        (
            TaskState::Running,
            TaskEvent::ApprovalRequired,
            TaskState::PausedApproval,
        ),
        (
            TaskState::PausedApproval,
            TaskEvent::ApprovalStored,
            TaskState::Running,
        ),
        (
            TaskState::Running,
            TaskEvent::DependencyLost,
            TaskState::PausedDependency,
        ),
        (
            TaskState::PausedDependency,
            TaskEvent::DependencyRestored,
            TaskState::Running,
        ),
        (
            TaskState::Running,
            TaskEvent::OutcomeAmbiguous,
            TaskState::ReconcileNeeded,
        ),
        (
            TaskState::PausedDependency,
            TaskEvent::OutcomeAmbiguous,
            TaskState::ReconcileNeeded,
        ),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: false,
                authority_current: true,
            },
            TaskState::Running,
        ),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: false,
                authority_current: false,
            },
            TaskState::PausedDependency,
        ),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: true,
                authority_current: true,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: true,
                authority_current: false,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::PausedDependency,
            TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
            TaskState::PausedDependency,
        ),
        (
            TaskState::Running,
            TaskEvent::Succeeded,
            TaskState::Succeeded,
        ),
        (TaskState::Running, TaskEvent::Failed, TaskState::Failed),
        (
            TaskState::Created,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::Ready,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::Running,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::PausedApproval,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::PausedDependency,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
            TaskState::Cancelled,
        ),
        (
            TaskState::Running,
            TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
            TaskState::Running,
        ),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
            TaskState::ReconcileNeeded,
        ),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
            TaskState::ReconcileNeeded,
        ),
    ]
}

fn action_states() -> [ActionState; 12] {
    [
        ActionState::Proposed,
        ActionState::ApprovalPending,
        ActionState::Ready,
        ActionState::IntentRecorded,
        ActionState::Dispatching,
        ActionState::Acknowledged,
        ActionState::ReconcileNeeded,
        ActionState::KnownNoEffect,
        ActionState::Succeeded,
        ActionState::Failed,
        ActionState::Denied,
        ActionState::Cancelled,
    ]
}

fn action_events() -> Vec<ActionEvent> {
    vec![
        ActionEvent::Deny,
        ActionEvent::Cancel,
        ActionEvent::NeedApproval,
        ActionEvent::ApprovalAccepted,
        ActionEvent::PolicyNoApproval,
        ActionEvent::IntentCommitted,
        ActionEvent::MarkerCommitted,
        ActionEvent::FinalCheckDenied,
        ActionEvent::Acknowledged,
        ActionEvent::Succeeded,
        ActionEvent::Failed,
        ActionEvent::OutcomeUnknown,
        ActionEvent::Reconciled(ActionOutcome::Succeeded),
        ActionEvent::Reconciled(ActionOutcome::Failed),
        ActionEvent::Reconciled(ActionOutcome::KnownNoEffect),
        ActionEvent::Retry,
        ActionEvent::RetryNeedsApproval,
        ActionEvent::DeniedBeforeIntent,
        ActionEvent::RestoredUnverified,
    ]
}

fn action_edges() -> Vec<(ActionState, ActionEvent, ActionState)> {
    vec![
        (
            ActionState::Proposed,
            ActionEvent::Deny,
            ActionState::Denied,
        ),
        (
            ActionState::Proposed,
            ActionEvent::Cancel,
            ActionState::Cancelled,
        ),
        (
            ActionState::Proposed,
            ActionEvent::NeedApproval,
            ActionState::ApprovalPending,
        ),
        (
            ActionState::Proposed,
            ActionEvent::PolicyNoApproval,
            ActionState::Ready,
        ),
        (
            ActionState::ApprovalPending,
            ActionEvent::ApprovalAccepted,
            ActionState::Ready,
        ),
        (
            ActionState::ApprovalPending,
            ActionEvent::Deny,
            ActionState::Denied,
        ),
        (
            ActionState::ApprovalPending,
            ActionEvent::Cancel,
            ActionState::Cancelled,
        ),
        (
            ActionState::Ready,
            ActionEvent::IntentCommitted,
            ActionState::IntentRecorded,
        ),
        (
            ActionState::IntentRecorded,
            ActionEvent::MarkerCommitted,
            ActionState::Dispatching,
        ),
        (
            ActionState::IntentRecorded,
            ActionEvent::FinalCheckDenied,
            ActionState::KnownNoEffect,
        ),
        (
            ActionState::Dispatching,
            ActionEvent::Acknowledged,
            ActionState::Acknowledged,
        ),
        (
            ActionState::Dispatching,
            ActionEvent::OutcomeUnknown,
            ActionState::ReconcileNeeded,
        ),
        (
            ActionState::Dispatching,
            ActionEvent::Reconciled(ActionOutcome::KnownNoEffect),
            ActionState::KnownNoEffect,
        ),
        (
            ActionState::Acknowledged,
            ActionEvent::Succeeded,
            ActionState::Succeeded,
        ),
        (
            ActionState::Acknowledged,
            ActionEvent::Failed,
            ActionState::Failed,
        ),
        (
            ActionState::Acknowledged,
            ActionEvent::OutcomeUnknown,
            ActionState::ReconcileNeeded,
        ),
        (
            ActionState::ReconcileNeeded,
            ActionEvent::Reconciled(ActionOutcome::Succeeded),
            ActionState::Succeeded,
        ),
        (
            ActionState::ReconcileNeeded,
            ActionEvent::Reconciled(ActionOutcome::Failed),
            ActionState::Failed,
        ),
        (
            ActionState::ReconcileNeeded,
            ActionEvent::Reconciled(ActionOutcome::KnownNoEffect),
            ActionState::KnownNoEffect,
        ),
        (
            ActionState::KnownNoEffect,
            ActionEvent::Retry,
            ActionState::Ready,
        ),
        (
            ActionState::KnownNoEffect,
            ActionEvent::RetryNeedsApproval,
            ActionState::ApprovalPending,
        ),
        (
            ActionState::Ready,
            ActionEvent::DeniedBeforeIntent,
            ActionState::KnownNoEffect,
        ),
        (
            ActionState::Proposed,
            ActionEvent::RestoredUnverified,
            ActionState::ReconcileNeeded,
        ),
        (
            ActionState::ApprovalPending,
            ActionEvent::RestoredUnverified,
            ActionState::ReconcileNeeded,
        ),
        (
            ActionState::Ready,
            ActionEvent::RestoredUnverified,
            ActionState::ReconcileNeeded,
        ),
        (
            ActionState::IntentRecorded,
            ActionEvent::RestoredUnverified,
            ActionState::ReconcileNeeded,
        ),
    ]
}

fn task_expected(from: TaskState, event: &TaskEvent) -> Option<TaskState> {
    task_edges()
        .into_iter()
        .find(|(state, candidate, _)| *state == from && candidate == event)
        .map(|(_, _, next)| next)
}

fn action_expected(from: ActionState, event: &ActionEvent) -> Option<ActionState> {
    action_edges()
        .into_iter()
        .find(|(state, candidate, _)| *state == from && candidate == event)
        .map(|(_, _, next)| next)
}

proptest! {
    #[test]
    fn task_transition_matches_the_edge_table(_case in any::<u8>()) {
        for from in task_states() {
            for event in task_events() {
                let actual = task_transition(from, &event);
                match task_expected(from, &event) {
                    Some(expected) => prop_assert_eq!(actual, Ok(expected)),
                    None => prop_assert_eq!(actual, Err(ReasonCode::InputAmbiguous)),
                }
            }
        }
    }

    #[test]
    fn action_transition_matches_the_edge_table(_case in any::<u8>()) {
        for from in action_states() {
            for event in action_events() {
                let actual = action_transition(from, &event);
                match action_expected(from, &event) {
                    Some(expected) => prop_assert_eq!(actual, Ok(expected)),
                    None => prop_assert_eq!(actual, Err(ReasonCode::InputAmbiguous)),
                }
            }
        }
    }
}

#[test]
fn task_terminal_states_reject_every_event() {
    for state in [
        TaskState::Succeeded,
        TaskState::Failed,
        TaskState::Cancelled,
    ] {
        for event in task_events() {
            assert_eq!(
                task_transition(state, &event),
                Err(ReasonCode::InputAmbiguous)
            );
        }
    }
}

#[test]
fn ambiguous_running_task_cannot_be_cancelled() {
    assert_eq!(
        task_transition(
            TaskState::Running,
            &TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
        ),
        Ok(TaskState::Running)
    );
    assert_eq!(
        task_transition(
            TaskState::PausedApproval,
            &TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        ),
        Ok(TaskState::Cancelled)
    );
}

#[test]
fn an_attempt_restored_without_proof_moves_to_reconciliation_only_from_the_four_open_states() {
    for from in [
        ActionState::Proposed,
        ActionState::ApprovalPending,
        ActionState::Ready,
        ActionState::IntentRecorded,
    ] {
        assert_eq!(
            action_transition(from, &ActionEvent::RestoredUnverified),
            Ok(ActionState::ReconcileNeeded),
            "{from:?}"
        );
    }
    for from in [
        ActionState::Dispatching,
        ActionState::Acknowledged,
        ActionState::ReconcileNeeded,
        ActionState::KnownNoEffect,
        ActionState::Succeeded,
        ActionState::Failed,
        ActionState::Denied,
        ActionState::Cancelled,
    ] {
        assert_eq!(
            action_transition(from, &ActionEvent::RestoredUnverified),
            Err(ReasonCode::InputAmbiguous),
            "{from:?}"
        );
    }
}
