//! Fault points: named places in a store transaction where a test can make the call fail.
//!
//! The seven points are always compiled, so a caller can name them. They fire only with the
//! `fault-injection` feature, and only for the point a test sets with `Store::set_fault`. Without
//! the feature, [`Store::fault`] and [`Tx::fault`] do nothing.
//!
//! A `Before` point is checked inside a transaction, after its last write and before it returns,
//! so a fault there rolls the whole transaction back. An `After` point is checked by the caller
//! once the store call has returned, with [`Store::fault`], to stand in for a crash of the
//! process between two store calls.

use crate::writer::{Store, Tx};
use crate::StoreError;

/// A named place in a store transaction, or between two of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultPoint {
    /// Inside the intent transaction, after its last write.
    BeforeIntentCommit,
    /// After the intent transaction has committed.
    AfterIntentCommit,
    /// Inside the marker transaction, after its last write.
    BeforeMarkerCommit,
    /// After the marker transaction has committed.
    AfterMarkerCommit,
    /// After the transaction that records an acknowledgement has committed.
    AfterAcknowledgement,
    /// Inside the receipt transaction, after its last write.
    BeforeReceiptCommit,
    /// After the receipt transaction has committed.
    AfterReceiptCommit,
}

impl Tx<'_> {
    /// Fails with [`StoreError::InjectedFault`] when `point` is the point a test has set.
    ///
    /// The point is read when the transaction starts. Without the `fault-injection` feature this
    /// always returns `Ok`.
    #[cfg(feature = "fault-injection")]
    pub fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
        if self.fault == Some(point) {
            return Err(StoreError::InjectedFault(point));
        }
        Ok(())
    }

    /// Fails with [`StoreError::InjectedFault`] when `point` is the point a test has set.
    ///
    /// The point is read when the transaction starts. Without the `fault-injection` feature this
    /// always returns `Ok`.
    #[cfg(not(feature = "fault-injection"))]
    #[inline]
    #[allow(clippy::unused_self)]
    pub fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
        let _ = point;
        Ok(())
    }
}

impl Store {
    /// Fails with [`StoreError::InjectedFault`] when `point` is the point a test has set.
    ///
    /// A test calls this after a store call returns, to stand in for the runtime between two
    /// calls. Without the `fault-injection` feature this always returns `Ok`.
    #[cfg(feature = "fault-injection")]
    pub fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
        let set = *self
            .fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set == Some(point) {
            return Err(StoreError::InjectedFault(point));
        }
        Ok(())
    }

    /// Fails with [`StoreError::InjectedFault`] when `point` is the point a test has set.
    ///
    /// A test calls this after a store call returns, to stand in for the runtime between two
    /// calls. Without the `fault-injection` feature this always returns `Ok`.
    #[cfg(not(feature = "fault-injection"))]
    #[inline]
    #[allow(clippy::unused_self)]
    pub fn fault(&self, point: FaultPoint) -> Result<(), StoreError> {
        let _ = point;
        Ok(())
    }

    /// Sets the one fault point that fires, or clears it with `None`.
    ///
    /// The point stays set until the next call. A transaction that starts later reads it.
    #[cfg(feature = "fault-injection")]
    pub fn set_fault(&self, point: Option<FaultPoint>) {
        *self
            .fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = point;
    }
}
