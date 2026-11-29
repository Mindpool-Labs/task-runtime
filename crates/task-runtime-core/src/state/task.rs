//! Task lifecycle state and transition rules.

use crate::reason::ReasonCode;
use serde::{Deserialize, Serialize};

/// The durable task lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskState {
    /// The task exists but is not ready.
    Created,
    /// The task can start.
    Ready,
    /// The task is running.
    Running,
    /// The task waits for approval.
    PausedApproval,
    /// The task waits for a dependency.
    PausedDependency,
    /// The task requires reconciliation.
    ReconcileNeeded,
    /// The task completed successfully.
    Succeeded,
    /// The task failed.
    Failed,
    /// The task was cancelled.
    Cancelled,
}

impl TaskState {
    /// Returns whether this state ends the task lifecycle.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// An event that may be applied to a task state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskEvent {
    /// Validation and authority checks completed.
    Validated,
    /// A new run epoch started.
    Start,
    /// The task requires an exact approval.
    ApprovalRequired,
    /// The exact approval was stored.
    ApprovalStored,
    /// A dependency, lease, or lifecycle condition stopped work.
    DependencyLost,
    /// Required dependency checks completed successfully.
    DependencyRestored,
    /// An external action outcome is not known.
    OutcomeAmbiguous,
    /// Authoritative reconciliation completed.
    Reconciled {
        /// Whether cancellation was durably requested.
        cancellation_pending: bool,
        /// Whether fresh authority is available to continue the work.
        authority_current: bool,
    },
    /// The task completed successfully.
    Succeeded,
    /// The task failed.
    Failed,
    /// Cancellation was durably requested.
    CancelRequested {
        /// Whether an ambiguous external action is still open.
        has_ambiguous_action: bool,
    },
}

/// Applies one listed task state transition.
pub fn task_transition(from: TaskState, event: &TaskEvent) -> Result<TaskState, ReasonCode> {
    match (from, event) {
        (TaskState::Created, TaskEvent::Validated) => Ok(TaskState::Ready),
        (TaskState::Ready, TaskEvent::Start) => Ok(TaskState::Running),
        (TaskState::Running, TaskEvent::ApprovalRequired) => Ok(TaskState::PausedApproval),
        (TaskState::PausedApproval, TaskEvent::ApprovalStored) => Ok(TaskState::Running),
        (TaskState::Running, TaskEvent::DependencyLost) => Ok(TaskState::PausedDependency),
        (TaskState::PausedDependency, TaskEvent::DependencyRestored) => Ok(TaskState::Running),
        // A pause does not end an in-flight attempt, so its outcome can still turn ambiguous.
        (TaskState::Running, TaskEvent::OutcomeAmbiguous)
        | (TaskState::PausedDependency, TaskEvent::OutcomeAmbiguous) => {
            Ok(TaskState::ReconcileNeeded)
        }
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: true,
                authority_current: _,
            },
        ) => Ok(TaskState::Cancelled),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: false,
                authority_current: true,
            },
        ) => Ok(TaskState::Running),
        (
            TaskState::ReconcileNeeded,
            TaskEvent::Reconciled {
                cancellation_pending: false,
                authority_current: false,
            },
        ) => Ok(TaskState::PausedDependency),
        (TaskState::Running, TaskEvent::Succeeded) => Ok(TaskState::Succeeded),
        (TaskState::Running, TaskEvent::Failed) => Ok(TaskState::Failed),
        (
            TaskState::Created,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        | (
            TaskState::Ready,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        | (
            TaskState::PausedApproval,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        | (
            TaskState::PausedDependency,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        )
        | (
            TaskState::Running,
            TaskEvent::CancelRequested {
                has_ambiguous_action: false,
            },
        ) => Ok(TaskState::Cancelled),
        (
            TaskState::Running,
            TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
        )
        | (
            TaskState::PausedDependency,
            TaskEvent::CancelRequested {
                has_ambiguous_action: true,
            },
        )
        | (
            TaskState::ReconcileNeeded,
            TaskEvent::CancelRequested {
                has_ambiguous_action: _,
            },
        ) => Ok(from),
        _ => Err(ReasonCode::InputAmbiguous),
    }
}
