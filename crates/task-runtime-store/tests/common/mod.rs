//! Valid records for store tests, and [`World`], one consistent set of them.
//!
//! Each value mirrors the record samples in `task-runtime-core`, and each passes through the
//! strict reader before a test uses it, so no test stores a record the core decoder would refuse.
//! The store checks records against each other, so a test that writes more than one record builds
//! them from a `World`, whose references name the true digests of its other records.
#![allow(dead_code)]

use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::path::Path;
use task_runtime_core::budget::{Ledger, ReservationRequest, Settlement};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::action_intent::{
    ActionIntent, ActionState, ClaimScope, DispatchAuthoritySnapshot,
};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::admission::ExecutionAdmissionEvidence;
use task_runtime_core::records::approval::{
    Approval, ApprovalBindingV1, ApprovalRecordRef, ApprovalState,
};
use task_runtime_core::records::context_ref::TaskContextRef;
use task_runtime_core::records::grant::{AuthorityGrant, BudgetValue, BudgetValues, Delegation};
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::policy::{ApprovalClass, BudgetMode, PolicyRecord, PolicyRule};
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{ExecutionProfileRef, TaskRun, VersionedDigestRef};
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::state::TaskState;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{
    ApprovalRequest, OpenOptions, ReservationOwner, Store, StoreError, StoredLedger, Tx,
};

/// Opens a store at `path` with a fixed epoch and a short busy timeout.
pub fn open_at(path: &Path) -> Store {
    Store::open(path, options("db_00000000000000000000000000000001")).unwrap()
}

/// Returns open options with the given epoch.
pub fn options(epoch: &str) -> OpenOptions {
    OpenOptions {
        busy_timeout_ms: 2_000,
        new_epoch: id(epoch),
    }
}

/// Returns the stored form of a ledger kept at grant version 1.
pub fn stored_at(ledger: Ledger, row_version: u64) -> StoredLedger {
    StoredLedger {
        ledger,
        grant_version: 1,
        row_version,
    }
}

/// Parses an identifier.
pub fn id(text: &str) -> Id {
    Id::parse(text).unwrap()
}

fn strict<T: DeserializeOwned>(value: Value) -> T {
    strict_json::from_slice(&serde_json::to_vec(&value).unwrap(), StrictMode::NoFloats).unwrap()
}

fn digest() -> String {
    format!("sha-256:{}", "0".repeat(64))
}

fn versioned_ref(id: &str) -> Value {
    json!({"id": id, "version": 1, "digest": digest()})
}

fn profile_ref() -> Value {
    json!({
        "id": "prof_00000000000000000000000000000001",
        "version": "1.0.0",
        "schema_version": "1.0",
        "digest": digest()
    })
}

fn binding_value() -> Value {
    let digest = digest();
    json!({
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

pub fn task() -> TaskRun {
    let digest = digest();
    strict(json!({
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
        "state": "Created",
        "state_version": 0,
        "run_epoch": 0,
        "execution_profile_ref": null,
        "execution_profile_acceptance_ref": null,
        "execution_admission_ref": null,
        "execution_lease_ref": null,
        "grant_ids": ["grant_00000000000000000000000000000001"],
        "active_action_id": null,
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
    }))
}

pub fn policy() -> PolicyRecord {
    let mut policy = PolicyRecord {
        allow_bounded_delegation: false,
        schema_version: SchemaVersion::parse("1.0").unwrap(),
        policy_id: id("pol_00000000000000000000000000000001"),
        policy_version: 1,
        policy_digest: Digest::sha256(b"policy"),
        rules: vec![PolicyRule {
            rule_id: "merge".into(),
            adapter_id: "merge_change".into(),
            methods: vec!["merge".into()],
            targets: vec!["repository/1".into()],
            approval: ApprovalClass::Required,
            budget_mode: BudgetMode::HardCap,
            retry_reuses_approval: false,
        }],
    };
    policy.policy_digest = policy.digest().unwrap();
    strict(serde_json::to_value(&policy).unwrap())
}

pub fn grant() -> AuthorityGrant {
    let policy = policy();
    let mut grant = AuthorityGrant {
        org_unit_id: None,
        schema_version: SchemaVersion::parse("1.0").unwrap(),
        grant_id: id("grant_00000000000000000000000000000001"),
        grant_version: 1,
        org_id: id("org_00000000000000000000000000000001"),
        task_id: id("task_00000000000000000000000000000001"),
        issuer_subject: "issuer".into(),
        subject: "actor".into(),
        audience: "adapter".into(),
        actions: vec!["merge_change.merge".into()],
        targets: vec!["repository/1".into()],
        context_limits: vec![],
        budget_limits: BudgetValues::new(vec![BudgetValue {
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
        delegation: Delegation::None,
        lineage: None,
        grant_digest: Digest::sha256(b"grant"),
        acceptance_ref: format!("acc_00000000000000000000000000000001@1#{}", "0".repeat(64)),
    };
    grant.grant_digest = grant.digest().unwrap();
    strict(serde_json::to_value(&grant).unwrap())
}

pub fn approval() -> Approval {
    approval_for("op_00000000000000000000000000000001")
}

/// Returns the approval with a binding scoped to another operation and a matching digest.
pub fn approval_for(operation_id: &str) -> Approval {
    let mut binding = binding_value();
    binding["scope"]["operation_id"] = json!(operation_id);
    let binding_digest = strict::<ApprovalBindingV1>(binding.clone())
        .digest()
        .unwrap();
    strict(json!({
        "schema_version": "1.0",
        "approval_id": "apr_00000000000000000000000000000001",
        "nonce": "nonce-1",
        "binding": binding,
        "binding_digest": binding_digest,
        "digest_suite": "sha-256",
        "state": "approved",
        "consumed_by_claim": null
    }))
}

pub fn action() -> ActionIntent {
    let digest = digest();
    strict(json!({
        "schema_version": "1.0",
        "action_id": "act_00000000000000000000000000000001",
        "attempt_id": "att_00000000000000000000000000000001",
        "operation_id": "op_00000000000000000000000000000001",
        "org_id": "org_00000000000000000000000000000001",
        "task_id": "task_00000000000000000000000000000001",
        "run_epoch": 1,
        "execution_profile_ref": profile_ref(),
        "execution_profile_acceptance_ref": versioned_ref("acc_00000000000000000000000000000001"),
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
            "admission_evidence_refs": [versioned_ref("adm_00000000000000000000000000000001")],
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
    }))
}

pub fn claim_scope() -> ClaimScope {
    action().claim_scope
}

pub fn receipt() -> ActionReceipt {
    strict(json!({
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
        "response_digest": digest(),
        "bounded_result": {"merged": true},
        "redaction_class": "default",
        "usage_settlement": [{"unit": "operations", "amount": 1}],
        "reservation_disposition": "released",
        "observed_at": "2026-09-16T12:00:02.000+00:00",
        "durable_at": "2026-09-16T12:00:03.000+00:00",
        "evidence_refs": []
    }))
}

/// Returns a receipt of the same attempt whose outcome is not yet known: the acknowledgement and
/// outcome are unknown, and no reconciliation or settlement member is set.
pub fn unknown_receipt() -> ActionReceipt {
    strict(json!({
        "schema_version": "1.0",
        "receipt_id": "rcpt_00000000000000000000000000000002",
        "action_id": "act_00000000000000000000000000000001",
        "attempt_id": "att_00000000000000000000000000000001",
        "operation_id": "op_00000000000000000000000000000001",
        "provider_id": "provider-1",
        "provider_action_id": null,
        "provider_idempotency_ref": "request-1",
        "acknowledgement_state": "unknown",
        "outcome_state": "unknown",
        "status_query_ref": null,
        "outcome_reason_code": null,
        "claim_disposition": "retained",
        "approval_disposition": "retained",
        "response_digest": null,
        "bounded_result": null,
        "redaction_class": "default",
        "usage_settlement": [],
        "reservation_disposition": "held",
        "observed_at": "2026-09-16T12:00:02.000+00:00",
        "durable_at": "2026-09-16T12:00:03.000+00:00",
        "evidence_refs": []
    }))
}

pub fn context_ref() -> TaskContextRef {
    strict(json!({
        "schema_version": "1.0",
        "context_ref_id": "ctx_00000000000000000000000000000001",
        "task_id": "task_00000000000000000000000000000001",
        "kind": "input",
        "version": 1,
        "customer_uri": "file:contexts/change-17.diff",
        "content_digest": digest(),
        "media_type": "text/x-diff",
        "size_bound": 1024,
        "retention_class": "default",
        "redaction_class": "default",
        "created_at": "2026-09-16T12:00:00.000+00:00",
        "authority_relevance": "invalidates_approval"
    }))
}

pub fn placement() -> PlacementDecisionRef {
    strict(json!({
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
    }))
}

pub fn profile() -> ExecutionAssuranceProfile {
    strict_json::from_slice(
        include_bytes!("../../../../fixtures/profiles/conformance-process-1.json"),
        StrictMode::NoFloats,
    )
    .unwrap()
}

/// Returns the profile fixture under another identifier and version.
pub fn profile_with(profile_id: &str, profile_version: &str) -> ExecutionAssuranceProfile {
    let mut profile = profile();
    profile.profile_id = id(profile_id);
    profile.profile_version = profile_version.into();
    profile.profile_digest = task_runtime_core::profile::profile_digest(&profile).unwrap();
    profile
}

/// Returns the acceptance of the profile fixture, naming the profile's true digest.
pub fn acceptance() -> ExecutionProfileAcceptance {
    acceptance_for(&profile())
}

/// Returns an acceptance of `profile` that names its identifier, version, and digest.
pub fn acceptance_for(profile: &ExecutionAssuranceProfile) -> ExecutionProfileAcceptance {
    strict(json!({
        "schema_version": "1.0",
        "acceptance_id": "acc_00000000000000000000000000000001",
        "acceptance_version": 1,
        "execution_profile_ref": {
            "id": profile.profile_id,
            "version": profile.profile_version,
            "schema_version": "1.0",
            "digest": profile.profile_digest
        },
        "decision": "accepted",
        "reason_code": "ACCEPTED",
        "decided_at": "2026-09-16T12:00:00.000+00:00",
        "expires_at": "2026-09-17T12:00:00.000+00:00",
        "decided_by": "operator",
        "decision_method": "local",
        "trust_source_ref": "trust/1",
        "trust_source_version": 1,
        "trust_source_digest": digest(),
        "publisher_provenance_result": "not_required",
        "withdrawal_ref": null,
        "withdrawal_version": 0,
        "withdrawal_effective_at": null,
        "withdrawal_checked_at": "2026-09-16T12:00:00.000+00:00",
        "evidence_refs": []
    }))
}

pub fn admission() -> ExecutionAdmissionEvidence {
    let digest = digest();
    strict(json!({
        "schema_version": "1.0",
        "admission_id": "adm_00000000000000000000000000000001",
        "org_id": "org_00000000000000000000000000000001",
        "task_id": "task_00000000000000000000000000000001",
        "run_epoch": 1,
        "execution_profile_ref": profile_ref(),
        "execution_profile_acceptance_ref": versioned_ref("acc_00000000000000000000000000000001"),
        "task_requirements_digest": digest,
        "host_subject": "host-a",
        "workspace_subject": "workspace-a",
        "boot_generation": 5,
        "configuration_generation": 6,
        "runtime_identity": {"id": "runtime-a", "version": "1.0.0", "digest": digest},
        "model_identity": {"id": "model-a", "version": "1.0.0", "digest": digest},
        "adapter_identities": [{"id": "merge_change", "version": "1.0.0", "digest": digest}],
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
    }))
}

pub fn lease() -> ExecutionLease {
    strict(json!({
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
    }))
}

pub fn instant(text: &str) -> Instant {
    Instant::parse(text).unwrap()
}

pub fn values(unit: &str, amount: u64) -> BudgetValues {
    BudgetValues::new(vec![BudgetValue {
        unit: unit.into(),
        amount,
    }])
    .unwrap()
}

/// Returns the refusal code of a failed store call.
pub fn reason<T: std::fmt::Debug>(result: Result<T, StoreError>) -> ReasonCode {
    match result {
        Err(StoreError::Reason(code)) => code,
        other => panic!("expected a reason code, got {other:?}"),
    }
}

/// Opens a store in a fresh temporary directory.
pub fn fresh() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("store.db"));
    (dir, store)
}

/// One consistent set of records and the stored version of each mutable one.
///
/// Each step writes the records one runtime step writes, inside the caller's transaction. [`run`]
/// keeps the world's copies in step with the database: they change only when the transaction
/// commits.
///
/// [`run`]: World::run
#[derive(Clone, Debug)]
pub struct World {
    pub profile: ExecutionAssuranceProfile,
    pub acceptance: ExecutionProfileAcceptance,
    pub policy: PolicyRecord,
    pub grant: AuthorityGrant,
    pub context: TaskContextRef,
    pub task: TaskRun,
    pub admission: ExecutionAdmissionEvidence,
    pub lease: ExecutionLease,
    pub lease_version: u64,
    pub attempt: ActionIntent,
    pub attempt_version: u64,
    pub request: ApprovalRequest,
    pub approval: Approval,
    pub approval_version: u64,
    pub receipt: ActionReceipt,
    pub receipt_version: u64,
}

pub fn profile_ref_of(profile: &ExecutionAssuranceProfile) -> ExecutionProfileRef {
    ExecutionProfileRef {
        id: profile.profile_id.clone(),
        version: profile.profile_version.clone(),
        schema_version: profile.schema_version,
        digest: profile.profile_digest.clone(),
    }
}

pub fn acceptance_ref_of(acceptance: &ExecutionProfileAcceptance) -> VersionedDigestRef {
    VersionedDigestRef::for_record(
        &acceptance.acceptance_id,
        acceptance.acceptance_version,
        acceptance,
    )
    .unwrap()
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> Self {
        let profile = profile();
        let acceptance = acceptance_for(&profile);
        let policy = policy();
        let grant = grant();
        let profile_ref = profile_ref_of(&profile);
        let acceptance_ref = acceptance_ref_of(&acceptance);
        let mut admission = admission();
        admission.execution_profile_ref = profile_ref.clone();
        admission.execution_profile_acceptance_ref = acceptance_ref.clone();
        let admission_ref =
            VersionedDigestRef::for_record(&admission.admission_id, 0, &admission).unwrap();
        let mut lease = lease();
        lease.execution_admission_ref = admission_ref;
        lease.grant_refs = vec![VersionedDigestRef {
            id: grant.grant_id.clone(),
            version: grant.grant_version,
            digest: grant.grant_digest.clone(),
        }];
        lease.policy_ref = VersionedDigestRef {
            id: policy.policy_id.clone(),
            version: policy.policy_version,
            digest: policy.policy_digest.clone(),
        };
        let mut attempt = action();
        attempt.execution_profile_ref = profile_ref;
        attempt.execution_profile_acceptance_ref = acceptance_ref;
        attempt.grant_ref = ApprovalRecordRef {
            id: grant.grant_id.clone(),
            version: grant.grant_version,
            digest: grant.grant_digest.clone(),
        };
        attempt.policy_ref = ApprovalRecordRef {
            id: policy.policy_id.clone(),
            version: policy.policy_version,
            digest: policy.policy_digest.clone(),
        };
        attempt.approval_ref = None;
        attempt.dispatch_authority_snapshot = None;
        attempt.dispatch_started_at = None;
        attempt.state = ActionState::Proposed;
        let request = ApprovalRequest {
            approval_id: id("apr_00000000000000000000000000000001"),
            org_id: attempt.org_id.clone(),
            task_id: attempt.task_id.clone(),
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            nonce: "nonce-1".into(),
            created_at: instant("2026-09-16T12:00:00.000+00:00"),
        };
        Self {
            profile,
            acceptance,
            policy,
            grant,
            context: context_ref(),
            task: task(),
            admission,
            lease,
            lease_version: 0,
            attempt,
            attempt_version: 0,
            request,
            approval: approval(),
            approval_version: 0,
            receipt: unknown_receipt(),
            receipt_version: 0,
        }
    }

    /// Returns a world whose grant has other budget limits, with every reference to the grant
    /// renamed to its new digest.
    pub fn with_limits(limits: BudgetValues) -> Self {
        let mut world = Self::new();
        world.grant.budget_limits = limits;
        world.grant.grant_digest = world.grant.digest().unwrap();
        world.lease.grant_refs[0].digest = world.grant.grant_digest.clone();
        world.attempt.grant_ref.digest = world.grant.grant_digest.clone();
        world
    }

    /// Runs `f` in one transaction and keeps the world's copies only when it commits.
    pub fn run<T>(
        &mut self,
        store: &Store,
        f: impl FnOnce(&mut World, &mut Tx<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut draft = self.clone();
        let value = store.immediate(|tx| f(&mut draft, tx))?;
        *self = draft;
        Ok(value)
    }

    pub fn profile_ref(&self) -> ExecutionProfileRef {
        profile_ref_of(&self.profile)
    }

    pub fn acceptance_ref(&self) -> VersionedDigestRef {
        acceptance_ref_of(&self.acceptance)
    }

    pub fn admission_ref(&self) -> VersionedDigestRef {
        VersionedDigestRef::for_record(&self.admission.admission_id, 0, &self.admission).unwrap()
    }

    pub fn lease_ref(&self) -> VersionedDigestRef {
        VersionedDigestRef::for_record(&self.lease.lease_id, self.lease_version, &self.lease)
            .unwrap()
    }

    /// Replaces the stored task with `change` applied, one version later.
    pub fn update_task(
        &mut self,
        tx: &mut Tx<'_>,
        change: impl FnOnce(&mut TaskRun),
    ) -> Result<(), StoreError> {
        let mut next = self.task.clone();
        change(&mut next);
        next.state_version = self.task.state_version + 1;
        tx.update_task(&next, self.task.state_version)?;
        self.task = next;
        Ok(())
    }

    /// Replaces the stored attempt with `change` applied.
    pub fn update_attempt(
        &mut self,
        tx: &mut Tx<'_>,
        change: impl FnOnce(&mut ActionIntent),
    ) -> Result<(), StoreError> {
        let mut next = self.attempt.clone();
        change(&mut next);
        tx.update_action(&next, self.attempt_version)?;
        self.attempt = next;
        self.attempt_version += 1;
        Ok(())
    }

    /// Replaces the stored receipt with `change` applied.
    pub fn update_receipt(
        &mut self,
        tx: &mut Tx<'_>,
        change: impl FnOnce(&mut ActionReceipt),
    ) -> Result<(), StoreError> {
        let mut next = self.receipt.clone();
        change(&mut next);
        tx.update_receipt(&next, self.receipt_version)?;
        self.receipt = next;
        self.receipt_version += 1;
        Ok(())
    }

    /// Replaces the stored lease with `change` applied.
    pub fn update_lease(
        &mut self,
        tx: &mut Tx<'_>,
        change: impl FnOnce(&mut ExecutionLease),
    ) -> Result<(), StoreError> {
        let mut next = self.lease.clone();
        change(&mut next);
        tx.update_lease(&next, self.lease_version)?;
        self.lease = next;
        self.lease_version += 1;
        Ok(())
    }

    /// Stores the profile, its acceptance, the policy, the context reference, the task in
    /// `Created`, the grant, and the grant's ledger.
    pub fn seed(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        tx.insert_profile(&self.profile)?;
        tx.insert_acceptance(&self.acceptance)?;
        tx.insert_policy(&self.policy)?;
        tx.insert_context_ref(&self.context)?;
        tx.insert_task(&self.task)?;
        tx.insert_grant(&self.grant)?;
        tx.insert_ledger_for(&self.grant)
    }

    /// Validates the task, admits it at run epoch 1, issues its lease, and starts it.
    pub fn start(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        self.update_task(tx, |task| task.state = TaskState::Ready)?;
        tx.insert_admission_evidence(&self.admission)?;
        tx.insert_lease(&self.lease)?;
        let (profile, acceptance, admission, lease) = (
            self.profile_ref(),
            self.acceptance_ref(),
            self.admission_ref(),
            self.lease_ref(),
        );
        self.update_task(tx, |task| {
            task.state = TaskState::Running;
            task.run_epoch = 1;
            task.execution_profile_ref = Some(profile);
            task.execution_profile_acceptance_ref = Some(acceptance);
            task.execution_admission_ref = Some(admission);
            task.execution_lease_ref = Some(lease);
        })
    }

    /// Inserts the first attempt in `Proposed` and names it the task's active action.
    pub fn propose(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        tx.insert_action(&self.attempt)?;
        self.attempt_version = 0;
        let action = self.attempt.action_id.clone();
        self.update_task(tx, |task| task.active_action_id = Some(action))
    }

    /// Records the approval request and moves the attempt to `ApprovalPending`.
    pub fn request_approval(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        tx.insert_approval_request(&self.request)?;
        self.update_attempt(tx, |attempt| attempt.state = ActionState::ApprovalPending)
    }

    /// Stores the approved approval and moves the attempt to `Ready` with its reference.
    pub fn approve(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        tx.insert_approval(&self.approval)?;
        self.approval_version = 0;
        let reference = ApprovalRecordRef {
            id: self.approval.approval_id.clone(),
            version: 1,
            digest: self.approval.binding_digest.clone(),
        };
        let digest = self.approval.binding_digest.clone();
        self.update_attempt(tx, |attempt| {
            attempt.state = ActionState::Ready;
            attempt.approval_ref = Some(reference);
            attempt.approval_binding_digest = digest;
        })
    }

    /// Reserves budget, records the claim, consumes the approval, and records the intent.
    pub fn intent(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        let owner = ReservationOwner::Attempt {
            action_id: self.attempt.action_id.clone(),
            attempt_id: self.attempt.attempt_id.clone(),
        };
        tx.reserve(
            &owner,
            &self.attempt.budget_reservation_id,
            &hard_cap("operations", 1),
        )?;
        if tx.get_claim(&self.attempt.claim_scope)?.is_none() {
            tx.insert_claim_for(&self.attempt)?;
        }
        if self.attempt.approval_ref.is_some() && self.approval.state == ApprovalState::Approved {
            let mut consumed = self.approval.clone();
            consumed.state = ApprovalState::Consumed;
            consumed.consumed_by_claim = Some(self.attempt.claim_id.clone());
            tx.update_approval(&consumed, self.approval_version)?;
            self.approval = consumed;
            self.approval_version += 1;
        }
        self.update_attempt(tx, |attempt| attempt.state = ActionState::IntentRecorded)
    }

    /// The dispatch snapshot the stored rows support.
    pub fn snapshot(&self) -> DispatchAuthoritySnapshot {
        DispatchAuthoritySnapshot {
            execution_profile_acceptance_ref: self.acceptance_ref(),
            trust_source_version: 1,
            withdrawal_version: 0,
            withdrawal_status: "not_withdrawn".into(),
            admission_evidence_refs: vec![self.admission_ref()],
            execution_lease_ref: self.lease_ref(),
            lifecycle_generation: 1,
            trusted_time_ref: "trusted-time/1".into(),
        }
    }

    /// Commits the dispatch marker.
    pub fn mark(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        let snapshot = self.snapshot();
        self.update_attempt(tx, |attempt| {
            attempt.state = ActionState::Dispatching;
            attempt.dispatch_authority_snapshot = Some(snapshot);
            attempt.dispatch_started_at = Some(instant("2026-09-16T12:00:01.000+00:00"));
        })
    }

    /// Records an accepted acknowledgement and moves the attempt to `Acknowledged`.
    pub fn acknowledge(&mut self, tx: &mut Tx<'_>) -> Result<(), StoreError> {
        self.receipt.acknowledgement_state = AckState::Accepted;
        tx.insert_receipt(&self.receipt)?;
        self.receipt_version = 0;
        self.update_attempt(tx, |attempt| attempt.state = ActionState::Acknowledged)
    }

    /// Records success with its usage, moves the attempt to `Succeeded`, settles the
    /// reservation, and clears the active action.
    pub fn succeed(&mut self, tx: &mut Tx<'_>) -> Result<ReservationDisposition, StoreError> {
        self.update_receipt(tx, |receipt| {
            receipt.outcome_state = OutcomeState::Succeeded;
            receipt.usage_settlement = values("operations", 1);
            receipt.reservation_disposition = ReservationDisposition::Partial;
        })?;
        self.update_attempt(tx, |attempt| attempt.state = ActionState::Succeeded)?;
        let disposition = tx.settle(
            &self.attempt.budget_reservation_id,
            &Settlement::Known(values("operations", 1)),
            instant("2026-09-16T12:00:04.000+00:00"),
        )?;
        self.update_task(tx, |task| task.active_action_id = None)?;
        Ok(disposition)
    }

    /// Everything up to a running task, in one transaction each.
    pub fn running(store: &Store) -> World {
        let mut world = World::new();
        world.run(store, |w, tx| w.seed(tx)).unwrap();
        world.run(store, |w, tx| w.start(tx)).unwrap();
        world
    }

    /// A running task with one attempt in `Ready`, approved.
    pub fn ready(store: &Store) -> World {
        let mut world = World::running(store);
        world
            .run(store, |w, tx| {
                w.propose(tx)?;
                w.request_approval(tx)
            })
            .unwrap();
        world.run(store, |w, tx| w.approve(tx)).unwrap();
        world
    }

    /// A running task whose attempt holds a committed intent.
    pub fn intended(store: &Store) -> World {
        let mut world = World::ready(store);
        world.run(store, |w, tx| w.intent(tx)).unwrap();
        world
    }

    /// A running task whose attempt holds a committed dispatch marker.
    pub fn dispatching(store: &Store) -> World {
        let mut world = World::intended(store);
        world.run(store, |w, tx| w.mark(tx)).unwrap();
        world
    }
}

pub fn hard_cap(unit: &str, amount: u64) -> ReservationRequest {
    ReservationRequest {
        mode: BudgetMode::HardCap,
        values: values(unit, amount),
        enforceable_bound: true,
        estimate_opted_in: false,
    }
}

/// One named change to a record, for tests that try a list of them.
pub type Change<T> = Box<dyn Fn(&mut T)>;

/// Remove all reconnect state when building a fixture for an earlier schema.
pub const UNDO_RECONNECT: &str = "
    DROP TABLE coordinator_failed_revocations;
    DROP TABLE coordinator_resync_assertions;
    DROP TABLE coordinator_quarantined_approvals;
    DROP TABLE coordinator_fence_open_events;
    ALTER TABLE coordinator_cursors DROP COLUMN last_feed_head_digest;
    ALTER TABLE coordinator_grant_origins DROP COLUMN quarantined;";
