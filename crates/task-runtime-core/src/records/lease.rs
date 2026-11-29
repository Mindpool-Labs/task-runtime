//! Execution leases persist the local stop bound for one admitted run epoch.

use super::task_run::{ReferencedRecord, VersionedDigestRef};
use super::{
    bounded_string, bounded_strings, bounded_vec, reason_code, required_option, schema_v1,
};
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// How running work stops at the lease bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunningWorkMode {
    /// Stop running work immediately.
    Terminate,
    /// Permit only the bounded configured drain.
    BoundedDrain,
}

/// External lifecycle drain state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainState {
    /// No drain is active.
    None,
    /// A drain was requested.
    Requested,
    /// The drain request was acknowledged.
    Acknowledged,
    /// Work is draining.
    Draining,
    /// Work stopped.
    Stopped,
}

/// Persisted local enforcement lease for one admitted task epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLease {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The lease identifier.
    pub lease_id: Id,
    /// The organization identifier.
    pub org_id: Id,
    /// The task identifier.
    pub task_id: Id,
    /// The local run epoch.
    pub run_epoch: u64,
    /// The exact execution admission decision.
    pub execution_admission_ref: VersionedDigestRef,
    /// The exact authority grants.
    #[serde(deserialize_with = "bounded_vec")]
    pub grant_refs: Vec<VersionedDigestRef>,
    /// The exact policy reference.
    pub policy_ref: VersionedDigestRef,
    /// The lease issue time.
    pub issued_at: Instant,
    /// The persisted local stop bound.
    pub not_after: Instant,
    /// The qualified trusted-time reference.
    #[serde(deserialize_with = "bounded_string")]
    pub trusted_time_ref: String,
    /// The host boot generation.
    pub boot_generation: u64,
    /// How running work stops.
    pub running_work_mode: RunningWorkMode,
    /// The qualified local enforcement subject.
    #[serde(deserialize_with = "bounded_string")]
    pub local_enforcement_subject: String,
    /// The locally enforced stop condition.
    #[serde(deserialize_with = "bounded_string")]
    pub stop_condition: String,
    /// The external lifecycle generation.
    pub lifecycle_generation: u64,
    /// The external drain state.
    pub drain_state: DrainState,
    /// The drain request time.
    #[serde(deserialize_with = "required_option")]
    pub drain_requested_at: Option<Instant>,
    /// The local stop time.
    #[serde(deserialize_with = "required_option")]
    pub stopped_at: Option<Instant>,
    /// The current lease reason.
    #[serde(deserialize_with = "reason_code")]
    pub reason_code: ReasonCode,
    /// Bounded enforcement evidence references.
    #[serde(deserialize_with = "bounded_strings")]
    pub evidence_refs: Vec<String>,
}

impl ReferencedRecord for ExecutionLease {
    const DOMAIN: &'static str = "task-runtime.record.execution-lease";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::Digest;

    fn lease() -> ExecutionLease {
        ExecutionLease {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            lease_id: Id::parse("lease_00000000000000000000000000000001").unwrap(),
            org_id: Id::parse("org_00000000000000000000000000000001").unwrap(),
            task_id: Id::parse("task_00000000000000000000000000000001").unwrap(),
            run_epoch: 1,
            execution_admission_ref: VersionedDigestRef {
                id: Id::parse("adm_00000000000000000000000000000001").unwrap(),
                version: 1,
                digest: Digest::sha256(b"admission"),
            },
            grant_refs: Vec::new(),
            policy_ref: VersionedDigestRef {
                id: Id::parse("policy_00000000000000000000000000000001").unwrap(),
                version: 1,
                digest: Digest::sha256(b"policy"),
            },
            issued_at: Instant::parse("2026-09-20T12:00:00.000+00:00").unwrap(),
            not_after: Instant::parse("2026-09-20T12:15:00.000+00:00").unwrap(),
            trusted_time_ref: "trusted-time/1".to_owned(),
            boot_generation: 1,
            running_work_mode: RunningWorkMode::Terminate,
            local_enforcement_subject: "local-guard".to_owned(),
            stop_condition: "stop-workspace".to_owned(),
            lifecycle_generation: 1,
            drain_state: DrainState::None,
            drain_requested_at: None,
            stopped_at: None,
            reason_code: ReasonCode::LeaseActive,
            evidence_refs: Vec::new(),
        }
    }

    #[test]
    fn lease_enums_use_required_wire_spellings() {
        assert_eq!(
            serde_json::to_string(&RunningWorkMode::BoundedDrain).unwrap(),
            "\"bounded_drain\""
        );
        assert_eq!(
            serde_json::to_string(&DrainState::None).unwrap(),
            "\"none\""
        );
    }

    #[test]
    fn issue_refuses_an_empty_trusted_time_ref() {
        assert!(
            serde_json::from_value::<ExecutionLease>(serde_json::to_value(lease()).unwrap())
                .is_ok()
        );
        for value in [String::new(), "x".repeat(257)] {
            let mut lease = serde_json::to_value(lease()).unwrap();
            lease["trusted_time_ref"] = serde_json::Value::String(value);
            assert!(serde_json::from_value::<ExecutionLease>(lease).is_err());
        }
    }
}
