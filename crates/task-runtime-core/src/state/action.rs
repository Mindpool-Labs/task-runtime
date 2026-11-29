//! Action lifecycle state and transition rules.

use crate::reason::ReasonCode;

/// The durable lifecycle state of one action attempt.
pub use crate::records::action_intent::ActionState;

/// An event that may be applied to an action state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionEvent {
    /// The action was denied.
    Deny,
    /// The action was cancelled.
    Cancel,
    /// The policy requires approval.
    NeedApproval,
    /// The exact approval was accepted.
    ApprovalAccepted,
    /// The policy does not require approval.
    PolicyNoApproval,
    /// The durable intent was committed.
    IntentCommitted,
    /// The dispatch marker was committed.
    MarkerCommitted,
    /// A final pre-dispatch check denied sending.
    FinalCheckDenied,
    /// The target acknowledged the request.
    Acknowledged,
    /// The target reported success.
    Succeeded,
    /// The target reported failure.
    Failed,
    /// The target outcome is not known.
    OutcomeUnknown,
    /// Authoritative reconciliation reported an outcome.
    Reconciled(ActionOutcome),
    /// A check denied, or a fault interrupted, the attempt before its intent was committed.
    DeniedBeforeIntent,
    /// A known-no-effect attempt is retried; the new attempt starts in `Ready`.
    Retry,
    /// A known-no-effect attempt is retried and needs a new exact approval; the new attempt
    /// starts in `ApprovalPending`.
    RetryNeedsApproval,
    /// A restore brought back an open attempt, and nothing proves that the target did not act on
    /// it after the backup. The attempt goes to reconciliation. The store allows this event only
    /// for a task that holds an open restore quarantine.
    RestoredUnverified,
}

/// An authoritative outcome for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionOutcome {
    /// The action succeeded.
    Succeeded,
    /// The action failed.
    Failed,
    /// Evidence proves that no effect occurred.
    KnownNoEffect,
}

/// Applies one listed action state transition.
pub fn action_transition(
    from: ActionState,
    event: &ActionEvent,
) -> Result<ActionState, ReasonCode> {
    match (from, event) {
        (ActionState::Proposed, ActionEvent::Deny)
        | (ActionState::ApprovalPending, ActionEvent::Deny) => Ok(ActionState::Denied),
        (ActionState::Proposed, ActionEvent::Cancel)
        | (ActionState::ApprovalPending, ActionEvent::Cancel) => Ok(ActionState::Cancelled),
        (ActionState::Proposed, ActionEvent::NeedApproval) => Ok(ActionState::ApprovalPending),
        (ActionState::Proposed, ActionEvent::PolicyNoApproval)
        | (ActionState::ApprovalPending, ActionEvent::ApprovalAccepted) => Ok(ActionState::Ready),
        (ActionState::Ready, ActionEvent::IntentCommitted) => Ok(ActionState::IntentRecorded),
        (ActionState::Ready, ActionEvent::DeniedBeforeIntent) => Ok(ActionState::KnownNoEffect),
        (ActionState::IntentRecorded, ActionEvent::MarkerCommitted) => Ok(ActionState::Dispatching),
        (ActionState::IntentRecorded, ActionEvent::FinalCheckDenied) => {
            Ok(ActionState::KnownNoEffect)
        }
        (ActionState::Dispatching, ActionEvent::Acknowledged) => Ok(ActionState::Acknowledged),
        (ActionState::Dispatching, ActionEvent::OutcomeUnknown)
        | (ActionState::Acknowledged, ActionEvent::OutcomeUnknown) => {
            Ok(ActionState::ReconcileNeeded)
        }
        (ActionState::Dispatching, ActionEvent::Reconciled(ActionOutcome::KnownNoEffect)) => {
            Ok(ActionState::KnownNoEffect)
        }
        (ActionState::Acknowledged, ActionEvent::Succeeded) => Ok(ActionState::Succeeded),
        (ActionState::Acknowledged, ActionEvent::Failed) => Ok(ActionState::Failed),
        (ActionState::ReconcileNeeded, ActionEvent::Reconciled(ActionOutcome::Succeeded)) => {
            Ok(ActionState::Succeeded)
        }
        (ActionState::ReconcileNeeded, ActionEvent::Reconciled(ActionOutcome::Failed)) => {
            Ok(ActionState::Failed)
        }
        (ActionState::ReconcileNeeded, ActionEvent::Reconciled(ActionOutcome::KnownNoEffect)) => {
            Ok(ActionState::KnownNoEffect)
        }
        (
            ActionState::Proposed
            | ActionState::ApprovalPending
            | ActionState::Ready
            | ActionState::IntentRecorded,
            ActionEvent::RestoredUnverified,
        ) => Ok(ActionState::ReconcileNeeded),
        (ActionState::KnownNoEffect, ActionEvent::Retry) => Ok(ActionState::Ready),
        (ActionState::KnownNoEffect, ActionEvent::RetryNeedsApproval) => {
            Ok(ActionState::ApprovalPending)
        }
        _ => Err(ReasonCode::InputAmbiguous),
    }
}
