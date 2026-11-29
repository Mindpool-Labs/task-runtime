//! Pure task and action lifecycle transitions.

pub mod action;
pub mod task;

pub use action::{action_transition, ActionEvent, ActionOutcome, ActionState};
pub use task::{task_transition, TaskEvent, TaskState};
