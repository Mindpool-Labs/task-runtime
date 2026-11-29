//! Execution assurance profiles declare admission and local enforcement requirements.

use super::{bounded_string, optional_bounded_string, schema_v1, BoundedValue};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// A versioned execution assurance profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAssuranceProfile {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The profile identifier.
    pub profile_id: Id,
    /// The profile release version.
    #[serde(deserialize_with = "bounded_string")]
    pub profile_version: String,
    /// The profile content digest.
    pub profile_digest: Digest,
    /// The publisher identity.
    #[serde(deserialize_with = "bounded_string")]
    pub publisher: String,
    /// The bounded publisher provenance evidence.
    pub publisher_provenance: BoundedValue,
    /// The accepted trust-source reference.
    #[serde(deserialize_with = "bounded_string")]
    pub trust_source_ref: String,
    /// The exact trust-source version.
    pub trust_source_version: u64,
    /// The profile support status.
    #[serde(deserialize_with = "bounded_string")]
    pub status: String,
    /// The profile activation time.
    pub valid_from: Instant,
    /// The profile expiry.
    pub expires_at: Instant,
    /// The withdrawal-source reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub withdrawal_ref: Option<String>,
    /// Fail-closed withdrawal behavior.
    pub withdrawal_behavior: BoundedValue,
    /// Named trusted and untrusted boundaries.
    pub trust_boundary: BoundedValue,
    /// Isolation mechanism and explicit limits.
    pub isolation: BoundedValue,
    /// Required admission evidence.
    pub admission_evidence_requirements: BoundedValue,
    /// Eligible task classes.
    pub eligible_task_classes: BoundedValue,
    /// Required runtime capabilities.
    pub runtime_capabilities: BoundedValue,
    /// Offline authority and stop behavior.
    pub offline_behavior: BoundedValue,
    /// External lifecycle handoff rules.
    pub lifecycle_integration: BoundedValue,
    /// Operator bounds and recovery information.
    pub operator_support: BoundedValue,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use crate::strict_json::{from_slice, StrictMode};

    #[test]
    fn profile_rejects_unknown_security_fields() {
        assert_eq!(
            from_slice::<ExecutionAssuranceProfile>(
                br#"{"schema_version":"1.0","unknown":true}"#,
                StrictMode::NoFloats,
            ),
            Err(ReasonCode::UnknownSecurityField)
        );
    }

    #[test]
    fn profile_requires_a_non_null_expiry() {
        let digest = format!("sha-256:{}", "0".repeat(64));
        let value = serde_json::json!({
            "schema_version": "1.0",
            "profile_id": "prof_00000000000000000000000000000001",
            "profile_version": "1.0.0",
            "profile_digest": digest,
            "publisher": "publisher",
            "publisher_provenance": {},
            "trust_source_ref": "trust/1",
            "trust_source_version": 1,
            "status": "supported",
            "valid_from": "2026-09-16T12:00:00.000+00:00",
            "expires_at": null,
            "withdrawal_ref": null,
            "withdrawal_behavior": {},
            "trust_boundary": {},
            "isolation": {},
            "admission_evidence_requirements": {},
            "eligible_task_classes": {},
            "runtime_capabilities": {},
            "offline_behavior": {},
            "lifecycle_integration": {},
            "operator_support": {}
        });
        assert!(serde_json::from_value::<ExecutionAssuranceProfile>(value).is_err());
    }
}
