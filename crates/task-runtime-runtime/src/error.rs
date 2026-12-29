//! Conversions into the runtime error, which carries a stable reason code.

use crate::ids;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_store::StoreError;

/// Builds a runtime error for the reason, with a fresh correlation identifier.
pub fn error(reason: ReasonCode, message: impl Into<String>) -> RuntimeError {
    RuntimeError::new(reason, correlation_id(), message)
}

/// Returns a fresh correlation identifier for an error.
pub fn correlation_id() -> Id {
    ids::mint("cor").unwrap_or_else(|_| {
        Id::parse("cor_00000000000000000000000000000000").expect("a literal identifier is valid")
    })
}

/// Converts a reason from an adapter or the core into a runtime error.
pub fn from_reason(reason: ReasonCode) -> RuntimeError {
    error(reason, reason.to_string())
}

/// Converts a store error. A store reason keeps its code, and every other store error is an
/// unavailable dependency.
pub fn from_store(failure: StoreError) -> RuntimeError {
    match failure {
        StoreError::OwnershipMismatch => from_reason(ReasonCode::AuthorityDenied),
        StoreError::Reason(reason) => from_reason(reason),
        _ => error(
            ReasonCode::DependencyUnavailable,
            ReasonCode::DependencyUnavailable.to_string(),
        ),
    }
}
