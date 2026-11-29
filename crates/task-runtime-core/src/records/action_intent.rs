//! Action intent records bind durable authority before dispatch.

use super::approval::ApprovalRecordRef;
use super::policy::BudgetMode;
use super::task_run::{ExecutionProfileRef, VersionedDigestRef};
use super::{bounded_string, bounded_vec, required_option, schema_v1, BoundedValue};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// The durable lifecycle state of one action attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionState {
    /// The action was proposed.
    Proposed,
    /// The action awaits approval.
    ApprovalPending,
    /// Authority is ready.
    Ready,
    /// Durable intent exists.
    IntentRecorded,
    /// The send marker is committed.
    Dispatching,
    /// The target acknowledged the request.
    Acknowledged,
    /// The outcome needs reconciliation.
    ReconcileNeeded,
    /// Evidence proves that no effect occurred.
    KnownNoEffect,
    /// The action succeeded.
    Succeeded,
    /// The action failed.
    Failed,
    /// The action was denied before dispatch.
    Denied,
    /// The action was cancelled.
    Cancelled,
}

/// The unique claim scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimScope {
    /// The organization identifier.
    pub org_id: Id,
    /// The task identifier.
    pub task_id: Id,
    /// The operation identifier.
    pub operation_id: Id,
}

/// Exact authority and environment inputs committed with the send marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchAuthoritySnapshot {
    /// The profile acceptance reference.
    pub execution_profile_acceptance_ref: VersionedDigestRef,
    /// The trust-source version.
    pub trust_source_version: u64,
    /// The withdrawal-source version.
    pub withdrawal_version: u64,
    /// The effective withdrawal status.
    #[serde(deserialize_with = "bounded_string")]
    pub withdrawal_status: String,
    /// The admission evidence references.
    #[serde(deserialize_with = "bounded_vec")]
    pub admission_evidence_refs: Vec<VersionedDigestRef>,
    /// The execution lease reference.
    pub execution_lease_ref: VersionedDigestRef,
    /// The external lifecycle generation.
    pub lifecycle_generation: u64,
    /// The qualified trusted-time reference.
    #[serde(deserialize_with = "bounded_string")]
    pub trusted_time_ref: String,
}

/// One durable action attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntent {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The stable logical action identifier.
    pub action_id: Id,
    /// The attempt identifier.
    pub attempt_id: Id,
    /// The target operation identifier.
    pub operation_id: Id,
    /// The organization identifier.
    pub org_id: Id,
    /// The task identifier.
    pub task_id: Id,
    /// The local run epoch.
    pub run_epoch: u64,
    /// The exact execution profile.
    pub execution_profile_ref: ExecutionProfileRef,
    /// The exact local profile acceptance.
    pub execution_profile_acceptance_ref: VersionedDigestRef,
    /// The adapter identifier.
    #[serde(deserialize_with = "bounded_string")]
    pub adapter_id: String,
    /// The adapter version.
    #[serde(deserialize_with = "bounded_string")]
    pub adapter_version: String,
    /// The typed action schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub action_schema_version: SchemaVersion,
    /// The resolved method.
    #[serde(deserialize_with = "bounded_string")]
    pub method: String,
    /// The exact normalized target.
    #[serde(deserialize_with = "bounded_string")]
    pub normalized_target: String,
    /// The resolved action parameters.
    pub canonical_parameters: BoundedValue,
    /// The digest of the complete approval binding.
    pub approval_binding_digest: Digest,
    /// The exact execution context digest.
    pub context_digest: Digest,
    /// The effective subject.
    #[serde(deserialize_with = "bounded_string")]
    pub subject: String,
    /// The exact audience.
    #[serde(deserialize_with = "bounded_string")]
    pub audience: String,
    /// The exact grant reference.
    pub grant_ref: ApprovalRecordRef,
    /// The exact policy reference.
    pub policy_ref: ApprovalRecordRef,
    /// The approval reference when human approval was required.
    #[serde(deserialize_with = "required_option")]
    pub approval_ref: Option<ApprovalRecordRef>,
    /// The durable claim identifier.
    pub claim_id: Id,
    /// The unique claim scope.
    pub claim_scope: ClaimScope,
    /// The budget reservation identifier.
    pub budget_reservation_id: Id,
    /// The budget enforcement mode.
    pub budget_mode: BudgetMode,
    /// The send-marker authority snapshot.
    #[serde(deserialize_with = "required_option")]
    pub dispatch_authority_snapshot: Option<DispatchAuthoritySnapshot>,
    /// The action lifecycle state.
    pub state: ActionState,
    /// The durable intent time.
    pub intent_recorded_at: Instant,
    /// The send-marker commit time.
    #[serde(deserialize_with = "required_option")]
    pub dispatch_started_at: Option<Instant>,
    /// The attempt expiry.
    pub expires_at: Instant,
    /// The caller retry identity.
    #[serde(deserialize_with = "bounded_string")]
    pub request_idempotency_key: String,
    /// The exact request digest.
    pub request_digest: Digest,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use crate::strict_json::{from_slice, StrictMode};

    #[test]
    fn unknown_action_intent_field_is_rejected() {
        let input = br#"{"schema_version":"1.0","unknown":1}"#;
        assert_eq!(
            from_slice::<ActionIntent>(input, StrictMode::NoFloats),
            Err(ReasonCode::UnknownSecurityField)
        );
    }
}
