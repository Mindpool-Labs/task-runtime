//! Safe error records returned by runtime surfaces.

use crate::ids::Id;
use crate::reason::{ReasonCode, Retry};
use serde::Serialize;

/// A serializable runtime error that excludes sensitive source records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeError {
    /// The stable machine-readable reason.
    pub reason_code: ReasonCode,
    /// A safe description suitable for an operator.
    pub message: String,
    /// The identifier used to trace the operation.
    pub correlation_id: Id,
    /// The object state when the caller can observe it.
    pub state: Option<String>,
    /// The object state version when the caller can observe it.
    pub state_version: Option<u64>,
    /// Whether the identical request may be sent again without another party acting.
    pub retryable: bool,
    /// The exact condition that can make a retry safe.
    pub retry_condition: &'static str,
}

impl RuntimeError {
    /// Creates an error and derives its retry fields from the reason code.
    pub fn new(reason: ReasonCode, correlation_id: Id, message: impl Into<String>) -> Self {
        Self {
            retryable: matches!(reason.retry(), Retry::Backoff | Retry::AfterDependencyCheck),
            retry_condition: reason.retry_condition(),
            reason_code: reason,
            message: message.into(),
            correlation_id,
            state: None,
            state_version: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_derives_retry_fields() {
        let correlation_id = Id::parse("req_0123456789abcdef0123456789abcdef").unwrap();
        let error = RuntimeError::new(
            ReasonCode::DependencyUnavailable,
            correlation_id,
            "dependency unavailable",
        );
        assert!(error.retryable);
        assert_eq!(
            error.retry_condition,
            ReasonCode::DependencyUnavailable.retry_condition()
        );
        assert_eq!(error.state, None);
        assert_eq!(error.state_version, None);
        assert!(serde_json::to_value(error)
            .unwrap()
            .get("reason_code")
            .is_some());
    }

    #[test]
    fn only_unchanged_requests_with_self_resolving_conditions_are_retryable() {
        let correlation_id = Id::parse("req_0123456789abcdef0123456789abcdef").unwrap();
        for reason in [
            ReasonCode::OutcomeUnknown,
            ReasonCode::ReconciliationRequired,
            ReasonCode::TargetDenied,
            ReasonCode::TargetConflict,
            ReasonCode::QuarantinedRestore,
            ReasonCode::QuarantinedInflight,
            ReasonCode::SchemaUnsupported,
            ReasonCode::InputAmbiguous,
            ReasonCode::UnknownSecurityField,
            ReasonCode::CoordinatorRefused,
            ReasonCode::CoordinatorDenied,
            ReasonCode::ItemOutOfScope,
        ] {
            assert!(!RuntimeError::new(reason, correlation_id.clone(), "safe message").retryable);
        }
        for reason in [
            ReasonCode::CoordinatorUnavailable,
            ReasonCode::DependencyUnavailable,
        ] {
            assert!(RuntimeError::new(reason, correlation_id.clone(), "safe message").retryable);
        }
    }
}
