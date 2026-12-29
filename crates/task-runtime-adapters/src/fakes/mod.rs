//! In-memory fakes for the tests of the crates that use the adapter traits.
//!
//! A fake keeps its state in memory and does no input or output.

use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod clock;
pub mod coordinator;
pub mod inference;
pub mod observations;
pub mod target;
pub mod transport;
pub mod workspace;

/// Locks a fake's state. A poisoned lock still yields its state, because a fake is a test aid.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
