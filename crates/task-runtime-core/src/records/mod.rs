//! Typed record contracts and bounded JSON input helpers.
//!
//! Run `cargo test -p task-runtime-core records` to verify parsing and bounds.

use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

pub mod acceptance;
pub mod action_intent;
pub mod action_receipt;
pub mod admission;
pub mod approval;
pub mod context_ref;
mod delegation;
pub mod grant;
pub mod lease;
pub mod placement_ref;
pub mod policy;
pub mod profile;
pub mod task_run;
pub mod workflow;

/// A JSON value whose strings, arrays, and objects use the record bounds.
#[derive(Clone, Debug)]
pub struct BoundedValue(Value);

impl PartialEq for BoundedValue {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_vec(&self.0).expect("a JSON value always serializes")
            == serde_json::to_vec(&other.0).expect("a JSON value always serializes")
    }
}

impl Eq for BoundedValue {}

impl BoundedValue {
    /// Validates and stores a JSON value.
    pub fn new(value: Value) -> Result<Self, ReasonCode> {
        validate_value(&value)?;
        Ok(Self(value))
    }

    /// Validates action evidence. Only the organization voter list can exceed 64 items.
    pub fn action_details(mut value: Value) -> Result<Self, ReasonCode> {
        let Some(people) = value
            .get_mut("approver_person_subjects")
            .and_then(Value::as_array_mut)
        else {
            return Self::new(value);
        };
        if people.len() <= 64 {
            return Self::new(value);
        }
        if people.len() > 256
            || !people
                .iter()
                .all(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 256))
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        let people = std::mem::take(people);
        validate_value(&value)?;
        value["approver_person_subjects"] = Value::Array(people);
        Ok(Self(value))
    }

    /// Returns the validated JSON value.
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

impl Serialize for BoundedValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BoundedValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

fn validate_value(value: &Value) -> Result<(), ReasonCode> {
    match value {
        Value::Number(number)
            if number
                .as_i64()
                .is_some_and(|value| value.unsigned_abs() > crate::canonical::MAX_INTEGER)
                || number
                    .as_u64()
                    .is_some_and(|value| value > crate::canonical::MAX_INTEGER)
                || (!number.is_i64() && !number.is_u64()) =>
        {
            Err(ReasonCode::InputAmbiguous)
        }
        Value::String(value) if value.len() > 256 => Err(ReasonCode::InputAmbiguous),
        Value::Array(values) if values.len() > 64 => Err(ReasonCode::InputAmbiguous),
        Value::Array(values) => values.iter().try_for_each(validate_value),
        Value::Object(values) if values.len() > 64 => Err(ReasonCode::InputAmbiguous),
        Value::Object(values) => values.iter().try_for_each(|(key, value)| {
            if key.len() > 256 {
                Err(ReasonCode::InputAmbiguous)
            } else {
                validate_value(value)
            }
        }),
        _ => Ok(()),
    }
}

pub(crate) fn schema_v1<'de, D>(deserializer: D) -> Result<SchemaVersion, D::Error>
where
    D: Deserializer<'de>,
{
    let version = SchemaVersion::deserialize(deserializer)?;
    version.accepts(1, 0).map_err(serde::de::Error::custom)?;
    Ok(version)
}

pub(crate) fn bounded_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.is_empty() || value.len() > 256 {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(value)
}

pub(crate) fn adapter_identifier<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = bounded_string(deserializer)?;
    if value.contains('.') {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(value)
}

pub(crate) fn optional_bounded_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| {
            if value.is_empty() || value.len() > 256 {
                Err(serde::de::Error::custom(ReasonCode::InputAmbiguous))
            } else {
                Ok(value)
            }
        })
        .transpose()
}

pub(crate) fn bounded_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let values = Vec::<T>::deserialize(deserializer)?;
    if values.len() > 64 {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(values)
}

pub(crate) fn bounded_strings<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let values = bounded_vec(deserializer)?;
    if values
        .iter()
        .any(|value: &String| value.is_empty() || value.len() > 256)
    {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(values)
}

pub(crate) fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

pub(crate) fn bounded_context_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let values = Vec::<T>::deserialize(deserializer)?;
    if values.len() > 32 {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(values)
}

pub(crate) fn positive_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    if value == 0 {
        return Err(serde::de::Error::custom(ReasonCode::InputAmbiguous));
    }
    Ok(value)
}

pub(crate) fn reason_code<'de, D>(deserializer: D) -> Result<ReasonCode, D::Error>
where
    D: Deserializer<'de>,
{
    let value = bounded_string(deserializer)?;
    parse_reason_code(&value).ok_or_else(|| serde::de::Error::custom("unknown reason code"))
}

pub(crate) fn optional_reason_code<'de, D>(deserializer: D) -> Result<Option<ReasonCode>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    value
        .map(|value| {
            parse_reason_code(&value).ok_or_else(|| serde::de::Error::custom("unknown reason code"))
        })
        .transpose()
}

fn parse_reason_code(value: &str) -> Option<ReasonCode> {
    use ReasonCode::*;
    Some(match value {
        "ORG_RESTORE_FENCE_ACTIVE" => OrgRestoreFenceActive,
        "ORG_THRESHOLD_UNSATISFIED" => OrgThresholdUnsatisfied,
        "ORG_BUDGET_EXCEEDED" => OrgBudgetExceeded,
        "ORG_BUDGET_ENVELOPE_MISSING" => OrgBudgetEnvelopeMissing,
        "ORG_ISSUER_UNAUTHORIZED" => OrgIssuerUnauthorized,
        "ORG_UNIT_FROZEN" => OrgUnitFrozen,
        "ORG_UNIT_UNKNOWN" => OrgUnitUnknown,
        "ORG_POLICY_OPEN_RESERVATIONS" => OrgPolicyOpenReservations,
        "ORG_POLICY_CONFLICT" => OrgPolicyConflict,
        "ORG_POLICY_EXPIRED" => OrgPolicyExpired,
        "ORG_POLICY_ORG_MISMATCH" => OrgPolicyOrgMismatch,
        "AUTH_PEER_UNMAPPED" => AuthPeerUnmapped,
        "AUTH_ROLE_DENIED" => AuthRoleDenied,
        "AUTHORITY_DENIED" => AuthorityDenied,
        "SCHEMA_UNSUPPORTED" => SchemaUnsupported,
        "INPUT_AMBIGUOUS" => InputAmbiguous,
        "UNKNOWN_SECURITY_FIELD" => UnknownSecurityField,
        "IDEMPOTENCY_CONFLICT" => IdempotencyConflict,
        "STALE_STATE_VERSION" => StaleStateVersion,
        "GRANT_MISSING" => GrantMissing,
        "GRANT_EXPIRED" => GrantExpired,
        "GRANT_REVOKED" => GrantRevoked,
        "POLICY_CHANGED" => PolicyChanged,
        "APPROVAL_REQUIRED" => ApprovalRequired,
        "APPROVAL_EXPIRED" => ApprovalExpired,
        "APPROVAL_DIGEST_MISMATCH" => ApprovalDigestMismatch,
        "APPROVAL_CONSUMED" => ApprovalConsumed,
        "BUDGET_UNAVAILABLE" => BudgetUnavailable,
        "PRICE_UNKNOWN" => PriceUnknown,
        "USAGE_BOUND_UNENFORCEABLE" => UsageBoundUnenforceable,
        "DEPENDENCY_UNAVAILABLE" => DependencyUnavailable,
        "TARGET_AUTHORIZATION_UNAVAILABLE" => TargetAuthorizationUnavailable,
        "PROFILE_UNTRUSTED" => ProfileUntrusted,
        "PROFILE_TRUST_SOURCE_CHANGED" => ProfileTrustSourceChanged,
        "PROFILE_WITHDRAWN" => ProfileWithdrawn,
        "PROFILE_UNSUPPORTED" => ProfileUnsupported,
        "PROFILE_EXPIRED" => ProfileExpired,
        "PROFILE_INCOMPATIBLE" => ProfileIncompatible,
        "PROFILE_EVIDENCE_STALE" => ProfileEvidenceStale,
        "PROFILE_INSTANCE_CHANGED" => ProfileInstanceChanged,
        "LIFECYCLE_STATUS_UNAVAILABLE" => LifecycleStatusUnavailable,
        "EXECUTION_LEASE_EXPIRED" => ExecutionLeaseExpired,
        "TRUSTED_TIME_UNCERTAIN" => TrustedTimeUncertain,
        "LIFECYCLE_DRAIN_REQUIRED" => LifecycleDrainRequired,
        "PRE_DISPATCH_CHECK_DENIED" => PreDispatchCheckDenied,
        "STALE_INSPECTION" => StaleInspection,
        "PRE_DISPATCH_INTERRUPTED" => PreDispatchInterrupted,
        "TARGET_DENIED" => TargetDenied,
        "TARGET_CONFLICT" => TargetConflict,
        "ENVELOPE_CLOSED" => EnvelopeClosed,
        "ENVELOPE_BOUNDS_EXCEEDED" => EnvelopeBoundsExceeded,
        "OUTCOME_UNKNOWN" => OutcomeUnknown,
        "RECONCILIATION_REQUIRED" => ReconciliationRequired,
        "QUARANTINED_RESTORE" => QuarantinedRestore,
        "QUARANTINED_INFLIGHT" => QuarantinedInflight,
        "COORDINATOR_UNAVAILABLE" => CoordinatorUnavailable,
        "COORDINATOR_AUTH_REJECTED" => CoordinatorAuthRejected,
        "COORDINATOR_REFUSED" => CoordinatorRefused,
        "COORDINATOR_DENIED" => CoordinatorDenied,
        "STATEMENT_INVALID" => StatementInvalid,
        "CREDENTIAL_UNACCEPTED" => CredentialUnaccepted,
        "CREDENTIAL_WITHDRAWN" => CredentialWithdrawn,
        "CREDENTIAL_SUSPENDED" => CredentialSuspended,
        "CREDENTIAL_EXPIRED" => CredentialExpired,
        "CREDENTIAL_UNTRUSTED" => CredentialUntrusted,
        "GRANT_DECISION_INVALID" => GrantDecisionInvalid,
        "ATTESTATION_UNTRUSTED" => AttestationUntrusted,
        "ITEM_OUT_OF_SCOPE" => ItemOutOfScope,
        "ACCEPTED" => Accepted,
        "ADMITTED" => Admitted,
        "LEASE_ACTIVE" => LeaseActive,
        "NORMAL_STOP" => NormalStop,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict_json::{from_slice, StrictMode};
    use serde::de::DeserializeOwned;
    use std::collections::BTreeSet;

    #[test]
    fn bounded_values_reject_long_strings_and_large_arrays() {
        assert_eq!(
            BoundedValue::new(Value::String("x".repeat(257))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            BoundedValue::new(Value::Array(vec![Value::Null; 65])),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn bounded_values_reject_integers_outside_the_canonical_range() {
        for value in [
            serde_json::json!(9_007_199_254_740_992_u64),
            serde_json::json!(-9_007_199_254_740_992_i64),
        ] {
            assert_eq!(BoundedValue::new(value), Err(ReasonCode::InputAmbiguous));
        }
    }

    #[test]
    fn bounded_value_equality_matches_serialized_bytes() {
        let first = BoundedValue::new(serde_json::json!({"a": 1, "b": 2})).unwrap();
        let reordered = BoundedValue::new(serde_json::json!({"b": 2, "a": 1})).unwrap();

        assert_ne!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&reordered).unwrap()
        );
        assert_ne!(first, reordered);
    }

    #[test]
    fn strict_reader_rejects_repeated_record_keys() {
        fn assert_rejected<T: DeserializeOwned>() {
            assert_eq!(
                from_slice::<T>(
                    br#"{"schema_version":"1.0","schema_version":"1.0"}"#,
                    StrictMode::NoFloats,
                )
                .err(),
                Some(ReasonCode::InputAmbiguous)
            );
        }
        assert_rejected::<task_run::TaskRun>();
        assert_rejected::<grant::AuthorityGrant>();
        assert_rejected::<approval::Approval>();
        assert_rejected::<action_intent::ActionIntent>();
        assert_rejected::<action_receipt::ActionReceipt>();
        assert_rejected::<context_ref::TaskContextRef>();
        assert_rejected::<placement_ref::PlacementDecisionRef>();
        assert_rejected::<profile::ExecutionAssuranceProfile>();
        assert_rejected::<acceptance::ExecutionProfileAcceptance>();
        assert_rejected::<admission::ExecutionAdmissionEvidence>();
        assert_rejected::<lease::ExecutionLease>();
        assert_rejected::<policy::PolicyRecord>();
        assert_rejected::<workflow::WorkflowContract>();
        assert_rejected::<workflow::ChangeReviewInputV1>();
        assert_rejected::<workflow::ChangeReviewResultV1>();
    }

    #[test]
    fn every_record_rejects_unknown_fields() {
        fn assert_rejected<T: DeserializeOwned>() {
            assert_eq!(
                from_slice::<T>(
                    br#"{"schema_version":"1.0","unknown":true}"#,
                    StrictMode::NoFloats,
                )
                .err(),
                Some(ReasonCode::UnknownSecurityField)
            );
        }
        assert_rejected::<task_run::TaskRun>();
        assert_rejected::<grant::AuthorityGrant>();
        assert_rejected::<approval::Approval>();
        assert_rejected::<action_intent::ActionIntent>();
        assert_rejected::<action_receipt::ActionReceipt>();
        assert_rejected::<context_ref::TaskContextRef>();
        assert_rejected::<placement_ref::PlacementDecisionRef>();
        assert_rejected::<profile::ExecutionAssuranceProfile>();
        assert_rejected::<acceptance::ExecutionProfileAcceptance>();
        assert_rejected::<admission::ExecutionAdmissionEvidence>();
        assert_rejected::<lease::ExecutionLease>();
        assert_rejected::<policy::PolicyRecord>();
        assert_rejected::<workflow::WorkflowContract>();
        assert_rejected::<workflow::ChangeReviewInputV1>();
        assert_rejected::<workflow::ChangeReviewResultV1>();
    }

    /// One valid record and the decoders under test.
    struct Sample {
        name: &'static str,
        /// The record in serialization order, which is the declaration order of its structs.
        value: Value,
        unchecked: fn(Value) -> bool,
        checked: fn(&Value) -> Result<(), ReasonCode>,
        message: fn(Value) -> Option<String>,
        /// Positions inside a bounded JSON value, where any JSON value is valid.
        free_form: &'static [&'static str],
        /// Positions whose type decodes only from a JSON map.
        map_only: &'static [&'static str],
    }

    fn sample<T: DeserializeOwned + Serialize>(
        name: &'static str,
        value: Value,
        free_form: &'static [&'static str],
        map_only: &'static [&'static str],
    ) -> Sample {
        let record: T = crate::strict_json::from_value(value)
            .unwrap_or_else(|error| panic!("{name} sample: {error}"));
        Sample {
            name,
            value: serde_json::to_value(&record).unwrap(),
            unchecked: |value| serde_json::from_value::<T>(value).is_ok(),
            checked: |value| {
                from_slice::<T>(&serde_json::to_vec(value).unwrap(), StrictMode::NoFloats).map(drop)
            },
            message: |value| {
                crate::strict_json::from_value::<T>(value)
                    .err()
                    .map(|error| error.to_string())
            },
            free_form,
            map_only,
        }
    }

    fn digest() -> String {
        format!("sha-256:{}", "0".repeat(64))
    }

    fn versioned_ref(id: &str) -> Value {
        serde_json::json!({"id": id, "version": 1, "digest": digest()})
    }

    fn profile_ref() -> Value {
        serde_json::json!({
            "id": "prof_00000000000000000000000000000001",
            "version": "1.0.0",
            "schema_version": "1.0",
            "digest": digest()
        })
    }

    fn binding_value() -> Value {
        let digest = digest();
        serde_json::json!({
            "domain": "task-runtime.approval-binding",
            "version": 1,
            "scope": {
                "org_id": "org_00000000000000000000000000000001",
                "task_id": "task_00000000000000000000000000000001",
                "run_epoch": 1,
                "action_id": "act_00000000000000000000000000000001",
                "operation_id": "op_00000000000000000000000000000001"
            },
            "execution_profile": {
                "id": "prof_00000000000000000000000000000001",
                "version": "1.0.0",
                "digest": digest,
                "execution_profile_acceptance_ref":
                    format!("acc_00000000000000000000000000000001@1#{}", "0".repeat(64))
            },
            "actor": {"effective_subject": "actor", "audience": "adapter"},
            "context": {"version": 1, "digest": digest},
            "adapter": {"id": "merge_change", "version": "1.0.0"},
            "action": {
                "schema_version": "1.0",
                "method": "merge",
                "normalized_target": "repository/1",
                "parameters": {"change_number": 17}
            },
            "grant": versioned_ref("grant_00000000000000000000000000000001"),
            "policy": versioned_ref("pol_00000000000000000000000000000001"),
            "budget": {"mode": "hard_cap", "values": [{"unit": "operations", "amount": 1}]},
            "approval": {
                "required": true,
                "id": "apr_00000000000000000000000000000001",
                "nonce": "nonce-1",
                "approver_subject": "approver",
                "identity_source": "local",
                "assertion_ref": "assertion/1",
                "approved_at": "2026-09-16T12:00:00.000+00:00",
                "expires_at": "2026-09-16T13:00:00.000+00:00"
            }
        })
    }

    fn samples() -> Vec<Sample> {
        use crate::digest::Digest;
        use crate::ids::Id;
        use crate::instant::Instant;

        let digest = digest();
        let binding = binding_value();
        let binding_digest =
            crate::strict_json::from_value::<approval::ApprovalBindingV1>(binding.clone())
                .unwrap()
                .digest()
                .unwrap();
        let mut core = binding.clone();
        core.as_object_mut().unwrap().remove("approval");
        let not_required = serde_json::json!({
            "required": false,
            "policy_rule_ref": "pol_00000000000000000000000000000001@1#merge"
        });

        let mut policy = policy::PolicyRecord {
            allow_bounded_delegation: false,
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            policy_id: Id::parse("pol_00000000000000000000000000000001").unwrap(),
            policy_version: 1,
            policy_digest: Digest::sha256(b"policy"),
            rules: vec![policy::PolicyRule {
                rule_id: "merge".into(),
                adapter_id: "merge_change".into(),
                methods: vec!["merge".into()],
                targets: vec!["repository/1".into()],
                approval: policy::ApprovalClass::Required,
                budget_mode: policy::BudgetMode::HardCap,
                retry_reuses_approval: false,
            }],
        };
        policy.policy_digest = policy.digest().unwrap();

        let mut grant = grant::AuthorityGrant {
            org_unit_id: Some("ou_00000000000000000000000000000001".into()),
            schema_version: SchemaVersion::parse("1.0").unwrap(),
            grant_id: Id::parse("grant_00000000000000000000000000000001").unwrap(),
            grant_version: 1,
            org_id: Id::parse("org_00000000000000000000000000000001").unwrap(),
            task_id: Id::parse("task_00000000000000000000000000000001").unwrap(),
            issuer_subject: "issuer".into(),
            subject: "actor".into(),
            audience: "adapter".into(),
            actions: vec!["merge_change.merge".into()],
            targets: vec!["repository/1".into()],
            context_limits: vec![],
            budget_limits: grant::BudgetValues::new(vec![grant::BudgetValue {
                unit: "operations".into(),
                amount: 4,
            }])
            .unwrap(),
            required_approval_class: "required".into(),
            policy_id: policy.policy_id.clone(),
            policy_version: policy.policy_version,
            policy_digest: policy.policy_digest.clone(),
            not_before: Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap(),
            expires_at: Instant::parse("2026-09-16T13:00:00.000+00:00").unwrap(),
            revocation_source: "local".into(),
            revocation_version: 1,
            delegation: grant::Delegation::None,
            lineage: None,
            grant_digest: Digest::sha256(b"grant"),
            acceptance_ref: format!("acc_00000000000000000000000000000001@1#{}", "0".repeat(64)),
        };
        grant.grant_digest = grant.digest().unwrap();

        let context_ref = serde_json::json!({
            "schema_version": "1.0",
            "context_ref_id": "ctx_00000000000000000000000000000001",
            "task_id": "task_00000000000000000000000000000001",
            "kind": "input",
            "version": 1,
            "customer_uri": "file:contexts/change-17.diff",
            "content_digest": digest,
            "media_type": "text/x-diff",
            "size_bound": 1024,
            "retention_class": "default",
            "redaction_class": "default",
            "created_at": "2026-09-16T12:00:00.000+00:00",
            "authority_relevance": "invalidates_approval"
        });

        vec![
            sample::<task_run::TaskRun>(
                "TaskRun",
                serde_json::json!({
                    "schema_version": "1.0",
                    "task_id": "task_00000000000000000000000000000001",
                    "org_id": "org_00000000000000000000000000000001",
                    "workflow_id": "change-review",
                    "workflow_version": 1,
                    "workflow_digest": digest,
                    "initiator_subject": "operator",
                    "trigger_kind": "person",
                    "trigger_ref": "local",
                    "input_digest": digest,
                    "context_refs": ["ctx_00000000000000000000000000000001"],
                    "state": "Running",
                    "state_version": 3,
                    "run_epoch": 1,
                    "execution_profile_ref": profile_ref(),
                    "execution_profile_acceptance_ref":
                        versioned_ref("acc_00000000000000000000000000000001"),
                    "execution_admission_ref": versioned_ref("adm_00000000000000000000000000000001"),
                    "execution_lease_ref": versioned_ref("lease_00000000000000000000000000000001"),
                    "grant_ids": ["grant_00000000000000000000000000000001"],
                    "active_action_id": "act_00000000000000000000000000000001",
                    "retention_class": "default",
                    "created_at": "2026-09-16T12:00:00.000+00:00",
                    "updated_at": "2026-09-16T12:00:00.000+00:00",
                    "terminal_at": null,
                    "cancel_requested_at": null,
                    "cancel_requested_by": null,
                    "external_refs": [{
                        "kind": "proposal",
                        "coordinator_id": "coordinator-1",
                        "proposal_ref": "proposal/1"
                    }]
                }),
                &[],
                &[],
            ),
            sample::<grant::AuthorityGrant>(
                "AuthorityGrant",
                serde_json::to_value(&grant).unwrap(),
                &[],
                &[],
            ),
            sample::<grant::DelegationLineage>(
                "DelegationLineage",
                serde_json::json!({
"root_grant_id":"grt_00000000000000000000000000000001","parent_grant_id":"grt_00000000000000000000000000000001","depth":1,
"lineage_path":["grt_00000000000000000000000000000001","grt_00000000000000000000000000000002"],"grant_chain_sha256":digest}),
                &[],
                &[],
            ),
            sample::<grant::DelegatedReceipt>(
                "DelegatedReceipt",
                serde_json::json!({
"root_grant_id":"grt_00000000000000000000000000000001","parent_grant_id":"grt_00000000000000000000000000000001","depth":1,
"grant_id":"grt_00000000000000000000000000000002","grant_chain_sha256":digest,"lineage_revocation_seq":1}),
                &[],
                &[],
            ),
            sample::<grant::GrantCheck>(
                "GrantCheck",
                serde_json::json!({
                    "org_id": "org_00000000000000000000000000000001",
                    "task_id": "task_00000000000000000000000000000001",
                    "subject": "actor",
                    "audience": "adapter",
                    "action": "merge_change.merge",
                    "normalized_target": "repository/1",
                    "policy_id": "pol_00000000000000000000000000000001",
                    "policy_version": 1,
                    "policy_digest": digest,
                    "revocation_version": 1
                }),
                &[],
                &[],
            ),
            sample::<policy::PolicyRecord>(
                "PolicyRecord",
                serde_json::to_value(&policy).unwrap(),
                &[],
                &[],
            ),
            sample::<approval::Approval>(
                "Approval",
                serde_json::json!({
                    "schema_version": "1.0",
                    "approval_id": "apr_00000000000000000000000000000001",
                    "nonce": "nonce-1",
                    "binding": binding,
                    "binding_digest": binding_digest,
                    "digest_suite": "sha-256",
                    "state": "approved",
                    "consumed_by_claim": null
                }),
                &["/binding/action/parameters"],
                &["/binding/approval"],
            ),
            sample::<approval::ApprovalBindingV1>(
                "ApprovalBindingV1",
                binding.clone(),
                &["/action/parameters"],
                &["/approval"],
            ),
            sample::<approval::ApprovalBindingCore>(
                "ApprovalBindingCore",
                core,
                &["/action/parameters"],
                &[],
            ),
            sample::<approval::ApprovalMember>(
                "ApprovalMember",
                binding["approval"].clone(),
                &[],
                &[""],
            ),
            sample::<approval::ApprovalMember>("ApprovalMember", not_required.clone(), &[], &[""]),
            sample::<approval::RequiredApproval>(
                "RequiredApproval",
                binding["approval"].clone(),
                &[],
                &[],
            ),
            sample::<approval::NotRequiredApproval>("NotRequiredApproval", not_required, &[], &[]),
            sample::<action_intent::ActionIntent>(
                "ActionIntent",
                serde_json::json!({
                    "schema_version": "1.0",
                    "action_id": "act_00000000000000000000000000000001",
                    "attempt_id": "att_00000000000000000000000000000001",
                    "operation_id": "op_00000000000000000000000000000001",
                    "org_id": "org_00000000000000000000000000000001",
                    "task_id": "task_00000000000000000000000000000001",
                    "run_epoch": 1,
                    "execution_profile_ref": profile_ref(),
                    "execution_profile_acceptance_ref":
                        versioned_ref("acc_00000000000000000000000000000001"),
                    "adapter_id": "merge_change",
                    "adapter_version": "1.0.0",
                    "action_schema_version": "1.0",
                    "method": "merge",
                    "normalized_target": "repository/1",
                    "canonical_parameters": {"change_number": 17},
                    "approval_binding_digest": digest,
                    "context_digest": digest,
                    "subject": "actor",
                    "audience": "adapter",
                    "grant_ref": versioned_ref("grant_00000000000000000000000000000001"),
                    "policy_ref": versioned_ref("pol_00000000000000000000000000000001"),
                    "approval_ref": versioned_ref("apr_00000000000000000000000000000001"),
                    "claim_id": "claim_00000000000000000000000000000001",
                    "claim_scope": {
                        "org_id": "org_00000000000000000000000000000001",
                        "task_id": "task_00000000000000000000000000000001",
                        "operation_id": "op_00000000000000000000000000000001"
                    },
                    "budget_reservation_id": "res_00000000000000000000000000000001",
                    "budget_mode": "hard_cap",
                    "dispatch_authority_snapshot": {
                        "execution_profile_acceptance_ref":
                            versioned_ref("acc_00000000000000000000000000000001"),
                        "trust_source_version": 1,
                        "withdrawal_version": 1,
                        "withdrawal_status": "none",
                        "admission_evidence_refs":
                            [versioned_ref("adm_00000000000000000000000000000001")],
                        "execution_lease_ref": versioned_ref("lease_00000000000000000000000000000001"),
                        "lifecycle_generation": 1,
                        "trusted_time_ref": "trusted-time/1"
                    },
                    "state": "Dispatching",
                    "intent_recorded_at": "2026-09-16T12:00:00.000+00:00",
                    "dispatch_started_at": "2026-09-16T12:00:01.000+00:00",
                    "expires_at": "2026-09-16T13:00:00.000+00:00",
                    "request_idempotency_key": "request-1",
                    "request_digest": digest
                }),
                &["/canonical_parameters"],
                &[],
            ),
            sample::<action_receipt::ActionReceipt>(
                "ActionReceipt",
                serde_json::json!({
                    "schema_version": "1.0",
                    "receipt_id": "rcpt_00000000000000000000000000000001",
                    "action_id": "act_00000000000000000000000000000001",
                    "attempt_id": "att_00000000000000000000000000000001",
                    "operation_id": "op_00000000000000000000000000000001",
                    "provider_id": "provider-1",
                    "provider_action_id": "action-1",
                    "provider_idempotency_ref": "request-1",
                    "acknowledgement_state": "accepted",
                    "outcome_state": "succeeded",
                    "status_query_ref": null,
                    "outcome_reason_code": null,
                    "claim_disposition": "consumed",
                    "approval_disposition": "consumed",
                    "response_digest": digest,
                    "bounded_result": {"merged": true},
                    "redaction_class": "default",
                    "usage_settlement": [{"unit": "operations", "amount": 1}],
                    "reservation_disposition": "released",
                    "observed_at": "2026-09-16T12:00:02.000+00:00",
                    "durable_at": "2026-09-16T12:00:03.000+00:00",
                    "evidence_refs": []
                }),
                &["/bounded_result"],
                &[],
            ),
            sample::<context_ref::TaskContextRef>("TaskContextRef", context_ref, &[], &[]),
            sample::<placement_ref::PlacementDecisionRef>(
                "PlacementDecisionRef",
                serde_json::json!({
                    "schema_version": "1.0",
                    "placement_ref_id": "place_00000000000000000000000000000001",
                    "task_id": "task_00000000000000000000000000000001",
                    "action_or_inference_id": "act_00000000000000000000000000000001",
                    "placement_source": "local",
                    "placement_source_revision": "1",
                    "policy_ref": "policy/1",
                    "decision_ref": "decision/1",
                    "endpoint_ref": "endpoint/1",
                    "model_ref": null,
                    "quality_ref": null,
                    "economics_ref": null,
                    "estimate": {"units": 1},
                    "actual_usage_ref": null,
                    "created_at": "2026-09-16T12:00:00.000+00:00"
                }),
                &["/estimate"],
                &[],
            ),
            sample::<profile::ExecutionAssuranceProfile>(
                "ExecutionAssuranceProfile",
                serde_json::from_slice(include_bytes!(
                    "../../../../fixtures/profiles/conformance-process-1.json"
                ))
                .unwrap(),
                &[
                    "/publisher_provenance",
                    "/withdrawal_behavior",
                    "/trust_boundary",
                    "/isolation",
                    "/admission_evidence_requirements",
                    "/eligible_task_classes",
                    "/runtime_capabilities",
                    "/offline_behavior",
                    "/lifecycle_integration",
                    "/operator_support",
                ],
                &[],
            ),
            sample::<acceptance::ExecutionProfileAcceptance>(
                "ExecutionProfileAcceptance",
                serde_json::json!({
                    "schema_version": "1.0",
                    "acceptance_id": "acc_00000000000000000000000000000001",
                    "acceptance_version": 1,
                    "execution_profile_ref": profile_ref(),
                    "decision": "accepted",
                    "reason_code": "ACCEPTED",
                    "decided_at": "2026-09-16T12:00:00.000+00:00",
                    "expires_at": "2026-09-17T12:00:00.000+00:00",
                    "decided_by": "operator",
                    "decision_method": "local",
                    "trust_source_ref": "trust/1",
                    "trust_source_version": 1,
                    "trust_source_digest": digest,
                    "publisher_provenance_result": "not_required",
                    "withdrawal_ref": null,
                    "withdrawal_version": 0,
                    "withdrawal_effective_at": null,
                    "withdrawal_checked_at": "2026-09-16T12:00:00.000+00:00",
                    "evidence_refs": []
                }),
                &[],
                &[],
            ),
            sample::<admission::ExecutionAdmissionEvidence>(
                "ExecutionAdmissionEvidence",
                serde_json::json!({
                    "schema_version": "1.0",
                    "admission_id": "adm_00000000000000000000000000000001",
                    "org_id": "org_00000000000000000000000000000001",
                    "task_id": "task_00000000000000000000000000000001",
                    "run_epoch": 1,
                    "execution_profile_ref": profile_ref(),
                    "execution_profile_acceptance_ref":
                        versioned_ref("acc_00000000000000000000000000000001"),
                    "task_requirements_digest": digest,
                    "host_subject": "host-a",
                    "workspace_subject": "workspace-a",
                    "boot_generation": 5,
                    "configuration_generation": 6,
                    "runtime_identity": {"id": "runtime-a", "version": "1.0.0", "digest": digest},
                    "model_identity": {"id": "model-a", "version": "1.0.0", "digest": digest},
                    "adapter_identities": [
                        {"id": "merge_change", "version": "1.0.0", "digest": digest}
                    ],
                    "observations": [{
                        "evidence_type": "host",
                        "source": "operator-file",
                        "subject": "host-a",
                        "observed_at": "2026-09-16T12:00:00.000+00:00",
                        "valid_from": "2026-09-16T12:00:00.000+00:00",
                        "valid_until": "2026-09-16T13:00:00.000+00:00",
                        "value": null,
                        "digest": digest,
                        "verifier_result": "pass",
                        "evidence_ref": "evidence/1",
                        "assurance_origin": "trusted_operator_report"
                    }],
                    "lifecycle_status_ref": "lifecycle/status/7",
                    "lifecycle_generation": 7,
                    "trusted_time_ref": "trusted-time/1",
                    "admitted_at": "2026-09-16T12:00:00.000+00:00",
                    "valid_until": "2026-09-16T13:00:00.000+00:00",
                    "admission_result": "admitted",
                    "reason_code": "ADMITTED"
                }),
                &[],
                &[],
            ),
            sample::<lease::ExecutionLease>(
                "ExecutionLease",
                serde_json::json!({
                    "schema_version": "1.0",
                    "lease_id": "lease_00000000000000000000000000000001",
                    "org_id": "org_00000000000000000000000000000001",
                    "task_id": "task_00000000000000000000000000000001",
                    "run_epoch": 1,
                    "execution_admission_ref": versioned_ref("adm_00000000000000000000000000000001"),
                    "grant_refs": [versioned_ref("grant_00000000000000000000000000000001")],
                    "policy_ref": versioned_ref("pol_00000000000000000000000000000001"),
                    "issued_at": "2026-09-16T12:00:00.000+00:00",
                    "not_after": "2026-09-16T12:15:00.000+00:00",
                    "trusted_time_ref": "trusted-time/1",
                    "boot_generation": 1,
                    "running_work_mode": "terminate",
                    "local_enforcement_subject": "local-guard",
                    "stop_condition": "stop-workspace",
                    "lifecycle_generation": 1,
                    "drain_state": "none",
                    "drain_requested_at": null,
                    "stopped_at": null,
                    "reason_code": "LEASE_ACTIVE",
                    "evidence_refs": []
                }),
                &[],
                &[],
            ),
            sample::<workflow::WorkflowContract>(
                "WorkflowContract",
                serde_json::from_slice(include_bytes!(
                    "../../../../fixtures/workflows/change-review-1.json"
                ))
                .unwrap(),
                &[],
                &["/task_requirements", "/task_requirements/runtime"],
            ),
            sample::<workflow::ChangeReviewInputV1>(
                "ChangeReviewInputV1",
                serde_json::from_slice(include_bytes!(
                    "../../../../fixtures/workflows/change-review-input.json"
                ))
                .unwrap(),
                &[],
                &[],
            ),
            sample::<workflow::ChangeReviewResultV1>(
                "ChangeReviewResultV1",
                serde_json::json!({
                    "schema_version": "1.0",
                    "verdict": "accept",
                    "reasons": [{"statement": "The change is safe.", "hunk_indexes": [0]}],
                    "cited_hunks": [0],
                    "proposed_action": {
                        "repository": "repository/example",
                        "change_number": 17,
                        "head_revision": "head-0123456789abcdef",
                        "merge_method": "squash"
                    },
                    "action_outcome": {
                        "state": "Succeeded",
                        "receipt_ref": "rcpt_00000000000000000000000000000001",
                        "reconciliation_state": null
                    },
                    "inference_units_used": 1,
                    "host_time_units_used": 1
                }),
                &[],
                &[],
            ),
        ]
    }

    fn object_pointers(value: &Value, pointer: String, pointers: &mut Vec<String>) {
        match value {
            Value::Object(members) => {
                pointers.push(pointer.clone());
                for (key, member) in members {
                    object_pointers(member, format!("{pointer}/{key}"), pointers);
                }
            }
            Value::Array(elements) => {
                for (index, element) in elements.iter().enumerate() {
                    object_pointers(element, format!("{pointer}/{index}"), pointers);
                }
            }
            _ => {}
        }
    }

    fn string_pointers(value: &Value, pointer: String, pointers: &mut Vec<String>) {
        match value {
            Value::String(_) => pointers.push(pointer),
            Value::Object(members) => {
                for (key, member) in members {
                    string_pointers(member, format!("{pointer}/{key}"), pointers);
                }
            }
            Value::Array(elements) => {
                for (index, element) in elements.iter().enumerate() {
                    string_pointers(element, format!("{pointer}/{index}"), pointers);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn every_string_position_in_a_record_refuses_a_single_key_object() {
        // A unit variant decodes only from its string, never from `{"<variant>": null}`.
        let mut refused = 0;
        for sample in samples() {
            let name = sample.name;
            let mut pointers = Vec::new();
            string_pointers(&sample.value, String::new(), &mut pointers);
            for pointer in pointers {
                if sample
                    .free_form
                    .iter()
                    .any(|prefix| pointer.starts_with(&format!("{prefix}/")))
                {
                    continue;
                }
                let mut edited = sample.value.clone();
                let Some(target) = edited.pointer_mut(&pointer) else {
                    panic!("{name}{pointer} is absent");
                };
                let Value::String(text) = target.take() else {
                    panic!("{name}{pointer} is not a string");
                };
                *target = serde_json::json!({ text: null });
                assert_eq!(
                    (sample.checked)(&edited),
                    Err(ReasonCode::InputAmbiguous),
                    "{name}{pointer}"
                );
                refused += 1;
            }
        }
        assert!(refused > 0);
    }

    /// Returns every struct that derives `Deserialize` outside the tests of this module.
    fn declared_structs() -> BTreeSet<String> {
        let sources = [
            ("mod", include_str!("mod.rs")),
            ("acceptance", include_str!("acceptance.rs")),
            ("action_intent", include_str!("action_intent.rs")),
            ("action_receipt", include_str!("action_receipt.rs")),
            ("admission", include_str!("admission.rs")),
            ("approval", include_str!("approval.rs")),
            ("context_ref", include_str!("context_ref.rs")),
            ("delegation", include_str!("delegation.rs")),
            ("grant", include_str!("grant.rs")),
            ("lease", include_str!("lease.rs")),
            ("placement_ref", include_str!("placement_ref.rs")),
            ("policy", include_str!("policy.rs")),
            ("profile", include_str!("profile.rs")),
            ("task_run", include_str!("task_run.rs")),
            ("workflow", include_str!("workflow.rs")),
        ];
        let mut modules = BTreeSet::new();
        for (parent, source) in sources {
            for name in declared_modules(source) {
                modules.insert(match parent {
                    "mod" => name,
                    _ => format!("{parent}::{name}"),
                });
            }
        }
        assert_eq!(
            modules,
            sources[1..]
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .collect::<BTreeSet<_>>(),
            "every record module is scanned"
        );
        let mut declared = BTreeSet::new();
        for (_, source) in sources {
            declared.extend(derived_structs(source));
        }
        declared
    }

    /// Returns the structs in `source` whose `#[derive]` attributes name `Deserialize`.
    ///
    /// The scan reads derive text across lines and stacked attributes up to the item line, accepts
    /// any visibility before `struct`, and stops at a `#[cfg(test)]` that opens `mod tests`.
    fn derived_structs(source: &str) -> BTreeSet<String> {
        let mut declared = BTreeSet::new();
        let mut lines = source.lines().map(str::trim).peekable();
        let mut derive_text = String::new();
        // The open bracket depth of the attribute being read, and whether it is a derive.
        let mut attribute: Option<(i32, bool)> = None;
        while let Some(line) = lines.next() {
            if let Some((depth, is_derive)) = attribute.as_mut() {
                *depth += bracket_depth(line);
                if *is_derive {
                    derive_text.push_str(line);
                }
                if *depth <= 0 {
                    attribute = None;
                }
                continue;
            }
            if opens_tests(line, lines.peek()) {
                break;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if line.starts_with("#[") {
                let is_derive = line.starts_with("#[derive(");
                if is_derive {
                    derive_text.push_str(line);
                }
                let depth = bracket_depth(line);
                if depth > 0 {
                    attribute = Some((depth, is_derive));
                }
                continue;
            }
            if let Some(rest) = without_visibility(line).strip_prefix("struct ") {
                if derive_text.contains("Deserialize") {
                    let name = rest.split([' ', '{', '(', '<', ';']).next().unwrap();
                    declared.insert(name.to_owned());
                }
            }
            derive_text.clear();
        }
        declared
    }

    /// Returns the modules that `source` declares as `mod name;` at any visibility and depth,
    /// up to the `#[cfg(test)]` that opens `mod tests`.
    fn declared_modules(source: &str) -> BTreeSet<String> {
        let mut declared = BTreeSet::new();
        let mut lines = source.lines().map(str::trim).peekable();
        while let Some(line) = lines.next() {
            if opens_tests(line, lines.peek()) {
                break;
            }
            if let Some(name) = without_visibility(line)
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
            {
                declared.insert(name.to_owned());
            }
        }
        declared
    }

    /// Reports whether `line` and the line after it open the `mod tests` module.
    fn opens_tests(line: &str, next: Option<&&str>) -> bool {
        line == "#[cfg(test)]"
            && next.is_some_and(|next| *next == "mod tests {" || *next == "mod tests;")
    }

    /// Returns `line` without a leading `pub` or `pub(...)` visibility.
    fn without_visibility(line: &str) -> &str {
        match line.strip_prefix("pub(") {
            Some(rest) => rest.split_once(") ").map_or("", |(_, item)| item),
            None => line.strip_prefix("pub ").unwrap_or(line),
        }
    }

    fn bracket_depth(line: &str) -> i32 {
        line.chars()
            .map(|character| match character {
                '[' => 1,
                ']' => -1,
                _ => 0,
            })
            .sum()
    }

    #[test]
    fn the_source_scan_reads_every_derive_form() {
        let source = "
#[derive(Debug, Deserialize)]
pub struct Plain {}
#[derive(Debug)]
#[derive(Deserialize)]
pub(crate) struct Stacked {}
#[derive(
    Debug,
    Deserialize,
)]
#[serde(deny_unknown_fields)]
pub(in crate::records) struct MultiLine {}
/// A private wire form.
#[derive(Deserialize)]
struct Private(u64);
#[derive(Serialize)]
pub struct SerializeOnly {}
#[derive(Deserialize)]
pub enum Enumeration {}
struct Underived {}
#[cfg(test)]
fn helper() {}
#[derive(Deserialize)]
pub(super) struct AfterHelper {}
#[cfg(test)]
mod tests_support {}
#[derive(Deserialize)]
struct AfterSupport {}
#[cfg(test)]
mod tests {
    #[derive(Deserialize)]
    struct InTests {}
}
";
        assert_eq!(
            derived_structs(source),
            BTreeSet::from(
                [
                    "AfterHelper",
                    "AfterSupport",
                    "MultiLine",
                    "Plain",
                    "Private",
                    "Stacked"
                ]
                .map(str::to_owned)
            )
        );
    }

    #[test]
    fn the_source_scan_reads_every_module_form() {
        let source = "
pub mod public;
pub(crate) mod crate_only;
mod private;
pub mod inline {
    pub(super) mod nested;
}
#[cfg(test)]
mod tests_support;
#[cfg(test)]
mod tests;
mod after_tests;
";
        assert_eq!(
            declared_modules(source),
            BTreeSet::from(
                ["crate_only", "nested", "private", "public", "tests_support"].map(str::to_owned)
            )
        );
    }

    #[test]
    fn every_struct_position_in_a_record_refuses_an_array() {
        let mut refused = BTreeSet::new();
        for sample in samples() {
            let name = sample.name;
            assert_eq!((sample.checked)(&sample.value), Ok(()), "{name}");
            let mut pointers = Vec::new();
            object_pointers(&sample.value, String::new(), &mut pointers);
            for pointer in pointers {
                let mut edited = sample.value.clone();
                let Some(target) = edited.pointer_mut(&pointer) else {
                    panic!("{name}{pointer} is absent");
                };
                // The member values in declaration order, so the array decodes positionally
                // and only the object check refuses it.
                let elements = match target.as_object() {
                    Some(object) => object.values().cloned().collect(),
                    None => panic!("{name}{pointer} is not an object"),
                };
                *target = Value::Array(elements);
                if sample
                    .free_form
                    .iter()
                    .any(|prefix| pointer == *prefix || pointer.starts_with(&format!("{prefix}/")))
                {
                    // A bounded value accepts an array; a digest over it can still change.
                    assert!(
                        !(sample.message)(edited)
                            .is_some_and(|message| message.starts_with("struct `")),
                        "{name}{pointer}"
                    );
                    continue;
                }
                if sample.map_only.contains(&pointer.as_str()) {
                    assert!(!(sample.unchecked)(edited.clone()), "{name}{pointer}");
                    assert_eq!(
                        (sample.checked)(&edited),
                        Err(ReasonCode::InputAmbiguous),
                        "{name}{pointer}"
                    );
                    // A struct decoded through the checked path also names itself here.
                    if let Some(structure) = (sample.message)(edited)
                        .as_deref()
                        .and_then(|message| message.strip_prefix("struct `"))
                        .and_then(|rest| rest.split_once("` requires a JSON object"))
                    {
                        refused.insert(structure.0.to_owned());
                    }
                    continue;
                }
                assert!(
                    (sample.unchecked)(edited.clone()),
                    "{name}{pointer} unchecked"
                );
                assert_eq!(
                    (sample.checked)(&edited),
                    Err(ReasonCode::InputAmbiguous),
                    "{name}{pointer}"
                );
                let message = (sample.message)(edited).unwrap_or_default();
                let Some(structure) = message
                    .strip_prefix("struct `")
                    .and_then(|rest| rest.split_once("` requires a JSON object"))
                else {
                    panic!("{name}{pointer} refused as `{message}`");
                };
                refused.insert(structure.0.to_owned());
            }
        }
        assert_eq!(refused, declared_structs());
    }
}
