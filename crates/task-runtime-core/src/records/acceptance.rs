//! Profile acceptance records preserve the exact local trust decision.

use super::task_run::{ExecutionProfileRef, ReferencedRecord};
use super::{
    bounded_string, bounded_strings, optional_bounded_string, reason_code, required_option,
    schema_v1,
};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// The local profile decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceDecision {
    /// The profile is accepted.
    Accepted,
    /// The profile is rejected.
    Rejected,
    /// A prior acceptance is withdrawn.
    Withdrawn,
}

/// The local acceptance of one exact execution profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionProfileAcceptance {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The acceptance identifier.
    pub acceptance_id: Id,
    /// The acceptance version.
    pub acceptance_version: u64,
    /// The exact accepted profile.
    pub execution_profile_ref: ExecutionProfileRef,
    /// The local decision.
    pub decision: AcceptanceDecision,
    /// The stable decision reason.
    #[serde(deserialize_with = "reason_code")]
    pub reason_code: ReasonCode,
    /// The decision time.
    pub decided_at: Instant,
    /// The acceptance validity limit.
    pub expires_at: Instant,
    /// The authenticated deciding principal.
    #[serde(deserialize_with = "bounded_string")]
    pub decided_by: String,
    /// The decision method.
    #[serde(deserialize_with = "bounded_string")]
    pub decision_method: String,
    /// The trust-source reference.
    #[serde(deserialize_with = "bounded_string")]
    pub trust_source_ref: String,
    /// The trust-source version.
    pub trust_source_version: u64,
    /// The trust-source digest.
    pub trust_source_digest: Digest,
    /// The bounded publisher provenance result.
    #[serde(deserialize_with = "bounded_string")]
    pub publisher_provenance_result: String,
    /// The withdrawal-source reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub withdrawal_ref: Option<String>,
    /// The checked withdrawal version.
    pub withdrawal_version: u64,
    /// The effective withdrawal time.
    #[serde(deserialize_with = "required_option")]
    pub withdrawal_effective_at: Option<Instant>,
    /// The withdrawal check time.
    pub withdrawal_checked_at: Instant,
    /// Bounded evidence references.
    #[serde(deserialize_with = "bounded_strings")]
    pub evidence_refs: Vec<String>,
}

impl ReferencedRecord for ExecutionProfileAcceptance {
    const DOMAIN: &'static str = "task-runtime.record.execution-profile-acceptance";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_use_required_wire_spellings() {
        assert_eq!(
            serde_json::to_string(&AcceptanceDecision::Withdrawn).unwrap(),
            "\"withdrawn\""
        );
    }

    #[test]
    fn acceptance_requires_a_non_null_expiry() {
        let digest = format!("sha-256:{}", "0".repeat(64));
        let value = serde_json::json!({
            "schema_version": "1.0",
            "acceptance_id": "acc_00000000000000000000000000000001",
            "acceptance_version": 1,
            "execution_profile_ref": {
                "id": "prof_00000000000000000000000000000001",
                "version": "1.0.0",
                "schema_version": "1.0",
                "digest": digest
            },
            "decision": "accepted",
            "reason_code": "PROFILE_UNTRUSTED",
            "decided_at": "2026-09-16T12:00:00.000+00:00",
            "expires_at": null,
            "decided_by": "administrator",
            "decision_method": "explicit_administrator",
            "trust_source_ref": "trust/1",
            "trust_source_version": 1,
            "trust_source_digest": digest,
            "publisher_provenance_result": "accepted",
            "withdrawal_ref": null,
            "withdrawal_version": 0,
            "withdrawal_effective_at": null,
            "withdrawal_checked_at": "2026-09-16T12:00:00.000+00:00",
            "evidence_refs": []
        });
        assert!(serde_json::from_value::<ExecutionProfileAcceptance>(value).is_err());
    }
}
