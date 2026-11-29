//! Authority: the evaluation of a proposal, the approval that it waits for, the binding that the
//! approval covers, and the cancellation of an open action.

mod support;

use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::capabilities::Capabilities;
use task_runtime_adapters::fakes::target::{FakeTarget, Script};
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret,
};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::profile::{decide_acceptance, parse_profile, ProvenanceDecision};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::approval::{ApprovalBindingCore, ApprovalMember, ApprovalState};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::policy::BudgetMode;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::state::TaskState;
use task_runtime_runtime::actions::approval_id_for;
use task_runtime_runtime::config::ApprovalScopeConfig;
use task_runtime_runtime::ids::mint;
use task_runtime_runtime::tasks::GrantRequest;
use task_runtime_store::{evidence_verify, DecisionRequest, EvidenceRow, ObjectKind};

const POLICY_ID: &str = "pol_00000000000000000000000000000001";
const READMISSION_ID: &str = "acc_00000000000000000000000000000003";

fn reason(error: RuntimeError) -> ReasonCode {
    error.reason_code
}

fn raw(change: u64) -> Value {
    json!({
        "repository": "group/project",
        "change_number": change,
        "head_revision": HEAD,
        "merge_method": "squash",
    })
}

/// Creates a task, issues the grant of the test, and starts the run.
async fn running_task(h: &Harness, n: u32) -> Id {
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), grant_request(n, 1))
        .await
        .expect("the grant is issued");
    h.runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    task_id(n)
}

async fn propose(h: &Harness, task: &Id, change: u64) -> Result<ActionIntent, RuntimeError> {
    h.runtime
        .propose_action(
            task,
            1,
            raw(change),
            "merge_change",
            &format!("req-{change}"),
        )
        .await
}

fn stored_task(h: &Harness, task: &Id) -> TaskRun {
    h.task(task).expect("the task is stored")
}

fn attempts(h: &Harness, task: &Id) -> Vec<ActionIntent> {
    h.admin
        .read(|tx| tx.list_actions(task))
        .expect("the attempts read")
}

fn attempt_of(h: &Harness, task: &Id) -> ActionIntent {
    attempts(h, task).pop().expect("one attempt is stored")
}

fn denied_requests(h: &Harness) -> usize {
    let rows: Vec<EvidenceRow> = h.admin.evidence_walk(0).expect("the chain walks");
    rows.iter()
        .filter(|row| row.entry.object.kind == ObjectKind::DeniedRequest)
        .count()
}

fn lease_of(h: &Harness, task: &TaskRun) -> Option<ExecutionLease> {
    let reference = task.execution_lease_ref.as_ref()?;
    h.admin
        .read(|tx| tx.get_lease(&reference.id))
        .expect("the lease reads")
}

fn approve_nonce(h: &Harness, approval: &Id) -> String {
    h.admin
        .read(|tx| tx.get_approval_request(approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce
}

fn keep(_: &mut GrantRequest) {}

fn wrong_subject(grant: &mut GrantRequest) {
    grant.subject = "local:operator-9".to_owned();
}

fn wrong_audience(grant: &mut GrantRequest) {
    grant.audience = "other_adapter".to_owned();
}

fn wrong_action(grant: &mut GrantRequest) {
    grant.actions = vec!["squash".to_owned()];
}

fn wrong_target(grant: &mut GrantRequest) {
    grant.targets = vec!["https://changes.example.com/group/project/99".to_owned()];
}

fn without_operations(grant: &mut GrantRequest) {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
    grant.budget_limits = BudgetValues::new(vec![BudgetValue {
        unit: "tokens".to_owned(),
        amount: 1000,
    }])
    .expect("the budget values are unique");
}

fn expired(grant: &mut GrantRequest) {
    grant.not_before = at("2026-10-31T11:00:00.000+00:00");
    grant.expires_at = at("2026-10-31T11:30:00.000+00:00");
}

fn revoked(grant: &mut GrantRequest) {
    grant.grant_id = id("grt_00000000000000000000000000000001");
}

fn retry_reuses(value: &mut Value) {
    value["rules"][0]["retry_reuses_approval"] = json!(true);
}

fn no_rule_for_the_target(value: &mut Value) {
    value["rules"][0]["targets"] = json!(["https://changes.example.com/group/project/43"]);
}

fn not_required(value: &mut Value) {
    value["rules"][0]["approval"] = json!("not_required");
}

#[tokio::test]
async fn each_denied_grant_stops_at_proposal_with_its_code_and_no_approval() {
    type Case = (
        &'static str,
        Option<fn(&mut GrantRequest)>,
        Option<fn(&mut Value)>,
        ReasonCode,
    );
    let cases: [Case; 9] = [
        ("no grant", None, None, ReasonCode::GrantMissing),
        (
            "wrong subject",
            Some(wrong_subject),
            None,
            ReasonCode::GrantMissing,
        ),
        (
            "wrong audience",
            Some(wrong_audience),
            None,
            ReasonCode::GrantMissing,
        ),
        (
            "wrong action",
            Some(wrong_action),
            None,
            ReasonCode::GrantMissing,
        ),
        (
            "wrong target",
            Some(wrong_target),
            None,
            ReasonCode::GrantMissing,
        ),
        ("expired", Some(expired), None, ReasonCode::GrantExpired),
        ("revoked", Some(revoked), None, ReasonCode::GrantRevoked),
        (
            "policy changed",
            Some(keep),
            Some(retry_reuses),
            ReasonCode::PolicyChanged,
        ),
        (
            "no rule",
            Some(keep),
            Some(no_rule_for_the_target),
            ReasonCode::GrantMissing,
        ),
    ];
    for (index, (name, edit, policy_after, expected)) in cases.into_iter().enumerate() {
        let h = Harness::build(Setup::default());
        let n = 40 + index as u32;
        h.runtime
            .create_task(&principal(ISSUER), create_request(n))
            .await
            .expect("the task is created");
        if let Some(edit) = edit {
            let mut request = grant_request(n, 1);
            edit(&mut request);
            h.runtime
                .issue_grant(&principal(ISSUER), &task_id(n), request)
                .await
                .expect("the grant is issued");
        }
        h.runtime
            .start_task(&principal(ISSUER), &task_id(n))
            .await
            .expect("the task starts");
        if let Some(change) = policy_after {
            h.write_policy(change);
        }
        let refusal = propose(&h, &task_id(n), 42).await.expect_err(name);
        assert_eq!(reason(refusal), expected, "{name}");
        assert!(
            attempts(&h, &task_id(n)).is_empty(),
            "{name}: no action row"
        );
        assert_eq!(denied_requests(&h), 1, "{name}: one denied entry");
    }
}

#[tokio::test]
async fn a_grant_that_does_not_cover_does_not_hide_a_later_refusal() {
    let h = Harness::build(Setup::default());
    let n = 74;
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    let mut uncovered = grant_request(n, 1);
    wrong_target(&mut uncovered);
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), uncovered)
        .await
        .expect("the first grant is issued");
    let mut lapsed = grant_request(n, 2);
    expired(&mut lapsed);
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), lapsed)
        .await
        .expect("the second grant is issued");
    h.runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    let refusal = propose(&h, &task_id(n), 42)
        .await
        .expect_err("the proposal is refused");
    assert_eq!(reason(refusal), ReasonCode::GrantExpired);
    assert!(attempts(&h, &task_id(n)).is_empty());
}

/// A merge-change adapter that resolves a proposal with any members. It reads only the members
/// that the merge needs, so a security member passes the adapter and reaches the runtime.
struct AnyObjectAdapter {
    inner: FakeTarget,
}

/// The members of a merge proposal that the adapter reads.
const RESOLVED_MEMBERS: [&str; 4] = [
    "repository",
    "change_number",
    "head_revision",
    "merge_method",
];

/// The members that a proposal may not name.
const SECURITY_MEMBERS: [&str; 7] = [
    "subject",
    "audience",
    "grant",
    "policy",
    "task_id",
    "org_id",
    "run_epoch",
];

#[async_trait]
impl ActionAdapter for AnyObjectAdapter {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn version(&self) -> &str {
        self.inner.version()
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        let members = raw.as_object().ok_or(ReasonCode::InputAmbiguous)?;
        let kept: serde_json::Map<String, Value> = members
            .iter()
            .filter(|(name, _)| RESOLVED_MEMBERS.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        ActionAdapter::resolve(&self.inner, &Value::Object(kept))
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        self.inner
            .dispatch(resolved, operation_id, attempt_id, credential)
            .await
    }
}

#[tokio::test]
async fn a_security_member_is_refused_by_the_runtime_when_the_adapter_accepts_it() {
    let adapter = AnyObjectAdapter {
        inner: FakeTarget::new(merge_config(), Script::Accept).expect("the fake target builds"),
    };
    let h = Harness::build(Setup {
        action_adapter: Some(Arc::new(adapter)),
        ..Setup::default()
    });
    let task = running_task(&h, 73).await;
    for member in SECURITY_MEMBERS {
        let mut value = raw(42);
        value[member] = json!("caller-supplied");
        let refusal = h
            .runtime
            .propose_action(&task, 1, value, "merge_change", "req-any-object")
            .await
            .expect_err(member);
        assert_eq!(
            reason(refusal),
            ReasonCode::UnknownSecurityField,
            "{member}"
        );
    }
    assert!(attempts(&h, &task).is_empty());
    assert_eq!(denied_requests(&h), 7);
}

#[tokio::test]
async fn a_proposal_with_a_security_field_is_unknown_security_field() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 50).await;
    for member in [
        "subject",
        "audience",
        "grant",
        "policy",
        "task_id",
        "org_id",
        "run_epoch",
    ] {
        let mut value = raw(42);
        value[member] = json!("caller-supplied");
        let refusal = h
            .runtime
            .propose_action(&task, 1, value, "merge_change", "req-security")
            .await
            .expect_err(member);
        assert_eq!(
            reason(refusal),
            ReasonCode::UnknownSecurityField,
            "{member}"
        );
    }
    assert!(attempts(&h, &task).is_empty());
    assert_eq!(denied_requests(&h), 7);
}

/// A proposal that names a head revision other than the input's stays out of the attempts. A
/// rule that needs no approval would otherwise move it to `Ready` without a check of that head.
#[tokio::test]
async fn a_proposal_for_another_head_revision_is_refused() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 53).await;
    let mut other = raw(42);
    other["head_revision"] = json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let refusal = h
        .runtime
        .propose_action(&task_id(53), 1, other, "merge_change", "req-other-head")
        .await
        .expect_err("a proposal for another head is refused");
    assert_eq!(reason(refusal), ReasonCode::InputAmbiguous);
    assert!(attempts(&h, &task).is_empty(), "no action row");
    assert_eq!(denied_requests(&h), 1, "one denied entry");
}

/// A proposal whose repository, change number, or merge method differs from the task input is
/// refused in the same way as one with another head revision.
#[tokio::test]
async fn a_proposal_that_differs_from_the_task_input_is_refused() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 54).await;
    let edits: [(&str, Value); 3] = [
        ("repository", json!("group/other")),
        ("change_number", json!(43)),
        ("merge_method", json!("merge")),
    ];
    for (index, (member, value)) in edits.into_iter().enumerate() {
        let mut changed = raw(42);
        changed[member] = value;
        let key = format!("req-differs-{index}");
        let refusal = h
            .runtime
            .propose_action(&task_id(54), 1, changed, "merge_change", &key)
            .await
            .expect_err(member);
        assert_eq!(reason(refusal), ReasonCode::InputAmbiguous, "{member}");
    }
    assert!(attempts(&h, &task).is_empty(), "no action row");
    assert_eq!(denied_requests(&h), 3, "one denied entry per refusal");
}

/// A proposal writes the attempt twice, and its evidence has one entry for the attempt, after the
/// last write, so the entry names the state that the attempt committed.
#[tokio::test]
async fn a_proposal_chains_one_entry_after_its_last_write() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 58).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let rows = h.admin.evidence_walk(0).expect("the chain walks");
    let entries: Vec<_> = rows
        .iter()
        .filter(|row| row.entry.object.kind == ObjectKind::Actions)
        .collect();
    assert_eq!(entries.len(), 1, "one entry for the attempt");
    let (stored, version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&action.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    assert_eq!(stored.state, ActionState::Ready);
    assert_eq!(entries[0].entry.object_version, version);
    assert_latest_entries_match(&h.admin);
}

/// A proposal whose reply was lost is retried with its key. The retry returns the stored attempt.
/// The same key with other parameters is an idempotency conflict.
#[tokio::test]
async fn a_proposal_retried_with_its_key_returns_the_stored_attempt() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 55).await;
    let first = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let retried = propose(&h, &task, 42)
        .await
        .expect("the retry returns the stored attempt");
    assert_eq!(retried.attempt_id, first.attempt_id);
    let conflict = h
        .runtime
        .propose_action(&task_id(55), 1, raw(43), "merge_change", "req-42")
        .await
        .expect_err("the same key with other parameters is refused");
    assert_eq!(reason(conflict), ReasonCode::IdempotencyConflict);
    assert_eq!(attempts(&h, &task).len(), 1, "one action row");
}

#[tokio::test]
async fn a_second_open_action_is_refused() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 51).await;
    let first = propose(&h, &task, 42)
        .await
        .expect("the first action is proposed");
    assert_eq!(first.state, ActionState::Ready);
    let second = h
        .runtime
        .propose_action(&task, 1, raw(42), "merge_change", "req-42-second")
        .await
        .expect_err("a second action is refused");
    assert_eq!(reason(second), ReasonCode::InputAmbiguous);
    assert_eq!(attempts(&h, &task).len(), 1);
}

#[tokio::test]
async fn a_required_rule_pauses_the_task_and_creates_one_approval_request() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 52).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    assert_eq!(action.state, ActionState::ApprovalPending);
    let stored = stored_task(&h, &task);
    assert_eq!(stored.state, TaskState::PausedApproval);
    assert_eq!(stored.active_action_id.as_ref(), Some(&action.action_id));
    let request = h
        .admin
        .read(|tx| tx.get_approval_request(&approval_id_for(&action.attempt_id)))
        .expect("the request reads");
    assert!(request.is_some(), "the approval request is stored");
}

#[tokio::test]
async fn a_not_required_rule_creates_no_approval_and_binds_the_policy_rule_ref() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 53).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    assert_eq!(action.state, ActionState::Ready);
    assert_eq!(stored_task(&h, &task).state, TaskState::Running);
    let request = h
        .admin
        .read(|tx| tx.get_approval_request(&approval_id_for(&action.attempt_id)))
        .expect("the request reads");
    assert!(request.is_none(), "no approval request is stored");

    let stored = stored_task(&h, &task);
    let operation = mint("op").expect("an operation identifier");
    let evaluation = h
        .runtime
        .evaluate(
            &stored,
            &raw(42),
            "merge_change",
            &action.action_id,
            &operation,
        )
        .await
        .expect("the proposal evaluates");
    let binding = evaluation.not_required.expect("a not-required binding");
    match &binding.approval {
        ApprovalMember::NotRequired(evidence) => assert_eq!(
            evidence.policy_rule_ref(),
            format!("{POLICY_ID}@1#{}", evaluation.rule.rule_id)
        ),
        ApprovalMember::Required(_) => panic!("the binding must not require approval"),
    }
    let rebuilt = h
        .runtime
        .rebuild_binding(&task, &action.action_id)
        .await
        .expect("the binding rebuilds");
    assert_eq!(
        action.approval_binding_digest,
        rebuilt.digest().expect("the digest computes")
    );
}

#[tokio::test]
async fn submit_approval_moves_the_action_ready_and_the_task_running() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 54).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-1")
        .await
        .expect("the approval is submitted");
    assert_eq!(stored.state, ApprovalState::Approved);
    let attempt = attempt_of(&h, &task);
    assert_eq!(attempt.state, ActionState::Ready);
    assert!(attempt.approval_ref.is_some());
    assert_eq!(stored_task(&h, &task).state, TaskState::Running);
}

#[tokio::test]
async fn the_stored_digest_is_the_full_binding_after_approval() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 55).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-2")
        .await
        .expect("the approval is submitted");
    let attempt = attempt_of(&h, &task);
    assert_eq!(attempt.approval_binding_digest, stored.binding_digest);
    assert_eq!(
        stored.binding_digest,
        stored.binding.digest().expect("the digest computes")
    );
}

#[tokio::test]
async fn a_wrong_nonce_is_refused() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 56).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let refusal = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, "not-the-nonce", "submit-3")
        .await
        .expect_err("a wrong nonce is refused");
    assert_eq!(reason(refusal), ReasonCode::ApprovalDigestMismatch);
    assert_eq!(attempt_of(&h, &task).state, ActionState::ApprovalPending);
}

#[tokio::test]
async fn an_approver_outside_its_scope_is_refused() {
    let h = Harness::build(Setup {
        approval_scope: Some(ApprovalScopeConfig {
            methods: vec!["squash".to_owned()],
            targets: vec![TARGET.to_owned()],
        }),
        ..Setup::default()
    });
    let task = running_task(&h, 57).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let refusal = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-4")
        .await
        .expect_err("an approver outside its scope is refused");
    assert_eq!(reason(refusal), ReasonCode::AuthRoleDenied);
}

#[tokio::test]
async fn an_approver_without_a_person_subject_cannot_submit_an_approval() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 75).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    h.write_role_map(&role_map_without_subject(APPROVER));
    let refusal = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-6")
        .await
        .expect_err("an approver without a person subject is refused");
    assert_eq!(reason(refusal), ReasonCode::AuthRoleDenied);
    assert_eq!(attempt_of(&h, &task).state, ActionState::ApprovalPending);
    assert_eq!(stored_task(&h, &task).state, TaskState::PausedApproval);
}

#[tokio::test]
async fn an_issuer_cannot_approve() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 58).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let refusal = h
        .runtime
        .submit_approval(&principal(ISSUER), &approval, &nonce, "submit-5")
        .await
        .expect_err("an issuer cannot approve");
    assert_eq!(reason(refusal), ReasonCode::AuthRoleDenied);
}

#[tokio::test]
async fn a_replayed_submit_returns_the_same_approval_and_a_reused_key_conflicts() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 59).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let first = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-6")
        .await
        .expect("the approval is submitted");
    let replay = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-6")
        .await
        .expect("the replay returns the stored answer");
    assert_eq!(first, replay);
    let conflict = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, "other-nonce", "submit-6")
        .await
        .expect_err("a reused key with other parameters conflicts");
    assert_eq!(reason(conflict), ReasonCode::IdempotencyConflict);
}

#[tokio::test]
async fn deny_moves_the_action_denied_and_the_task_running() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 60).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let denied = h
        .runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("the approval is denied");
    assert_eq!(denied.state, ApprovalState::Denied);
    assert_eq!(attempt_of(&h, &task).state, ActionState::Denied);
    let stored = stored_task(&h, &task);
    assert_eq!(stored.state, TaskState::Running);
    assert!(stored.active_action_id.is_none());
}

#[tokio::test]
async fn the_shipped_conformance_profile_admits_a_task() {
    let h = Harness::build(Setup::default());
    let shipped = parse_profile(
        &std::fs::read(fixture("profiles/conformance-process-1.json")).expect("profile fixture"),
        at(NOW),
    )
    .expect("the shipped profile parses");
    assert_eq!(h.profile, shipped);
    let task = running_task(&h, 69).await;
    let stored = stored_task(&h, &task);
    assert_eq!(stored.state, TaskState::Running);
    assert!(stored.execution_admission_ref.is_some());
}

#[tokio::test]
async fn deny_stores_a_denial_after_the_policy_stops_classifying_the_action() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 66).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    h.write_policy(no_rule_for_the_target);
    let denied = h
        .runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("a denial needs no current policy");
    assert_eq!(denied.state, ApprovalState::Denied);
    assert_eq!(denied.binding.grant.id, action.grant_ref.id);
    assert_eq!(denied.binding.grant.version, action.grant_ref.version);
    assert_eq!(denied.binding.grant.digest, action.grant_ref.digest);
    assert_eq!(denied.binding.policy, action.policy_ref);
    assert_eq!(attempt_of(&h, &task).state, ActionState::Denied);
    let stored = stored_task(&h, &task);
    assert_eq!(stored.state, TaskState::Running);
    assert!(stored.active_action_id.is_none());
}

#[tokio::test]
async fn submit_still_needs_the_current_policy_to_classify_the_action() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 67).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    h.write_policy(no_rule_for_the_target);
    h.runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-67")
        .await
        .expect_err("an approval grants authority under the current policy");
    assert_eq!(attempt_of(&h, &task).state, ActionState::ApprovalPending);
}

#[tokio::test]
async fn the_denial_binds_the_digest_that_the_attempt_stored() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 68).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let denied = h
        .runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("the approval is denied");
    let binding = &denied.binding;
    let core = ApprovalBindingCore::new(
        binding.scope.clone(),
        binding.execution_profile.clone(),
        binding.actor.clone(),
        binding.context.clone(),
        binding.adapter.clone(),
        binding.action.clone(),
        binding.grant.clone(),
        binding.policy.clone(),
        binding.budget.clone(),
    );
    assert_eq!(
        core.digest().expect("the digest computes"),
        action.approval_binding_digest
    );
}

/// Issues version 2 of the grant of the test, with the same content, through the administrator.
fn issue_grant_version_two(h: &Harness, n: u32) {
    let grant_id = id(&format!("grt_{:032x}", 0x101));
    let current = h
        .admin
        .read(|tx| tx.current_grant(&grant_id))
        .expect("the grant reads")
        .expect("the grant is stored");
    let mut next = current.clone();
    next.grant_version = 2;
    next.grant_digest = next.digest().expect("the digest computes");
    assert_eq!(next.task_id, task_id(n));
    h.admin
        .immediate(|tx| {
            tx.insert_grant(&next)?;
            tx.reissue_ledger(&next, 0)?;
            Ok(())
        })
        .expect("the grant version is stored");
}

#[tokio::test]
async fn after_approval_a_new_grant_version_changes_the_rebuilt_digest() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 61).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-7")
        .await
        .expect("the approval is submitted");
    issue_grant_version_two(&h, 61);
    let rebuilt = h
        .runtime
        .rebuild_binding(&task, &action.action_id)
        .await
        .expect("the binding rebuilds");
    assert_ne!(
        rebuilt.digest().expect("the digest computes"),
        stored.binding_digest
    );
}

#[tokio::test]
async fn after_approval_a_policy_digest_change_changes_the_rebuilt_digest() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 62).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-8")
        .await
        .expect("the approval is submitted");
    h.write_policy(retry_reuses);
    let rebuilt = h
        .runtime
        .rebuild_binding(&task, &action.action_id)
        .await
        .expect("the binding rebuilds");
    assert_ne!(
        rebuilt.digest().expect("the digest computes"),
        stored.binding_digest
    );
}

#[tokio::test]
async fn after_approval_a_readmission_changes_the_rebuilt_digest() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 63).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-9")
        .await
        .expect("the approval is submitted");
    let readmitted = decide_acceptance(
        &h.profile,
        None,
        ProvenanceDecision::AdministratorAccepted {
            principal: "local:operator-3".to_owned(),
        },
        Some(&h.acceptance),
        None,
        at(NOW),
        id(READMISSION_ID),
    )
    .expect("the readmission decision");
    h.admin
        .accept_profile(&DecisionRequest {
            profile: h.profile.clone(),
            decision: readmitted,
            expected_version: Some(1),
            scope: scope(PROFILE_ADMIN, "AcceptExecutionProfile"),
            key: "accept-profile-2".to_owned(),
            request_digest: Digest::sha256(b"accept-profile-2"),
            peer: peer(PROFILE_ADMIN, "AcceptExecutionProfile"),
            actor: "local:operator-3".to_owned(),
            now: at(NOW),
        })
        .expect("the profile is readmitted");
    let rebuilt = h
        .runtime
        .rebuild_binding(&task, &action.action_id)
        .await
        .expect("the binding rebuilds");
    assert_ne!(
        rebuilt.digest().expect("the digest computes"),
        stored.binding_digest
    );
}

#[tokio::test]
async fn the_rebuilt_binding_equals_the_approved_binding_when_nothing_changed() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 64).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-10")
        .await
        .expect("the approval is submitted");
    let rebuilt = h
        .runtime
        .rebuild_binding(&task, &action.action_id)
        .await
        .expect("the binding rebuilds");
    assert_eq!(rebuilt, stored.binding);
    assert_eq!(
        rebuilt.digest().expect("the digest computes"),
        stored.binding_digest
    );
}

#[tokio::test]
async fn an_approver_reads_the_binding_of_the_pending_request() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 68).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let view = h
        .runtime
        .get_approval_request(&principal(APPROVER), &approval)
        .await
        .expect("the approver reads the request");
    assert_eq!(view.nonce, approve_nonce(&h, &approval));
    assert_eq!(view.core_digest, action.approval_binding_digest);
    assert_eq!(
        view.core_digest,
        view.core.digest().expect("the digest computes")
    );
    let refusal = h
        .runtime
        .get_approval_request(&principal(ISSUER), &approval)
        .await
        .expect_err("an issuer cannot read the request");
    assert_eq!(reason(refusal), ReasonCode::AuthRoleDenied);
}

#[tokio::test]
async fn the_assertion_ref_matches_its_preimage() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 65).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&action.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let stored = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-11")
        .await
        .expect("the approval is submitted");
    let ApprovalMember::Required(required) = &stored.binding.approval else {
        panic!("an approved binding carries the required member");
    };
    let preimage = json!({
        "domain": "task-runtime.local-approval-assertion",
        "approval_id": approval.as_str(),
        "nonce": nonce,
        "uid": APPROVER,
        "approved_at": serde_json::to_value(required.approved_at).expect("the instant serializes"),
    });
    let expected = Digest::sha256(&canonical::bytes(&preimage).expect("canonical bytes"));
    assert_eq!(required.assertion_ref, expected.to_string());
}

#[tokio::test]
async fn cancel_of_a_task_paused_for_approval_cancels_the_attempt() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 66).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    assert_eq!(stored_task(&h, &task).state, TaskState::PausedApproval);
    let cancelled = h
        .runtime
        .cancel_task(&principal(ISSUER), &task)
        .await
        .expect("the task is cancelled");
    assert_eq!(cancelled.state, TaskState::Cancelled);
    assert!(cancelled.active_action_id.is_none());
    let attempt = attempt_of(&h, &task);
    assert_eq!(attempt.attempt_id, action.attempt_id);
    assert_eq!(attempt.state, ActionState::Cancelled);
    let lease = lease_of(&h, &cancelled).expect("the lease is stored");
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
}

#[tokio::test]
async fn cancel_of_a_task_with_a_ready_attempt_records_known_no_effect() {
    let h = Harness::build(Setup::default());
    h.write_policy(not_required);
    let task = running_task(&h, 67).await;
    let action = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    assert_eq!(action.state, ActionState::Ready);
    let cancelled = h
        .runtime
        .cancel_task(&principal(ISSUER), &task)
        .await
        .expect("the task is cancelled");
    assert_eq!(cancelled.state, TaskState::Cancelled);
    let attempt = attempt_of(&h, &task);
    assert_eq!(attempt.state, ActionState::KnownNoEffect);
    let (receipt, _) = h
        .admin
        .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))
        .expect("the receipt reads")
        .expect("the receipt is stored");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted)
    );
    let lease = lease_of(&h, &cancelled).expect("the lease is stored");
    assert_eq!(lease.drain_state, DrainState::Stopped);
    let rows = h.admin.evidence_walk(0).expect("the chain walks");
    evidence_verify(&rows).expect("the chain verifies");
}

/// Creates a task with the given grant, starts its run, and keeps the lane of the run open.
async fn held_running_task(
    h: &Harness,
    lanes: &LaneWorkspace,
    n: u32,
    grant: GrantRequest,
) -> (Id, Lane) {
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), grant)
        .await
        .expect("the grant is issued");
    h.runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    (task_id(n), lanes.take_lane())
}

/// Moves the trusted clock to the given wall time, with the monotonic count that the skew check
/// needs. The start of each test is 2026-10-31T12:00:00 with count zero.
fn clock_at(h: &Harness, wall: &str, monotonic_ms: u64) {
    h.clock.set(at(wall), monotonic_ms, 1);
}

/// A hard cap bounds the reservation only when the grant names the operations unit. Without it,
/// the reservation reserves nothing, so the bound is not enforceable.
#[tokio::test]
async fn a_hard_cap_without_an_operations_unit_is_not_enforceable() {
    let h = Harness::build(Setup::default());
    for (n, grant) in [
        (56, without_operations as fn(&mut GrantRequest)),
        (57, keep),
    ] {
        h.runtime
            .create_task(&principal(ISSUER), create_request(n))
            .await
            .expect("the task is created");
        let mut request = grant_request(n, n);
        grant(&mut request);
        h.runtime
            .issue_grant(&principal(ISSUER), &task_id(n), request)
            .await
            .expect("the grant is issued");
        h.runtime
            .start_task(&principal(ISSUER), &task_id(n))
            .await
            .expect("the task starts");
    }
    let without = stored_task(&h, &task_id(56));
    let with = stored_task(&h, &task_id(57));
    let action_id = id("act_00000000000000000000000000000056");
    let operation_id = id("op_00000000000000000000000000000056");
    let evaluated = h
        .runtime
        .evaluate(
            &without,
            &raw(42),
            "merge_change",
            &action_id,
            &operation_id,
        )
        .await
        .expect("the proposal is evaluated");
    assert_eq!(evaluated.budget.mode, BudgetMode::HardCap);
    assert!(!evaluated.budget.enforceable_bound);
    let evaluated = h
        .runtime
        .evaluate(&with, &raw(42), "merge_change", &action_id, &operation_id)
        .await
        .expect("the proposal is evaluated");
    assert!(evaluated.budget.enforceable_bound);
}

/// A replayed submit returns the stored approval when the action has a newer attempt, because the
/// replay is answered before the attempt of the request is looked up.
#[tokio::test]
async fn a_replayed_submit_after_a_newer_attempt_returns_the_stored_approval() {
    let h = Harness::build(Setup::default());
    let task = running_task(&h, 56).await;
    let attempt = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&attempt.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    let first = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-56")
        .await
        .expect("the approval is submitted");
    let (closed, closed_version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&attempt.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    let stored_task = stored_task(&h, &task);
    let mut kept = stored_task.clone();
    kept.state_version = stored_task.state_version + 1;
    h.admin
        .known_no_effect(&task_runtime_store::NoEffectRequest {
            action_id: closed.action_id.clone(),
            attempt_id: closed.attempt_id.clone(),
            expected_attempt_version: closed_version,
            reason: ReasonCode::PreDispatchInterrupted,
            receipt_id: mint("rcpt").expect("an identifier"),
            settlement: task_runtime_core::budget::Settlement::Unknown,
            task: Some(task_runtime_store::TaskUpdate {
                next: kept,
                expected_version: stored_task.state_version,
            }),
            actor: "runtime".to_owned(),
            now: at(NOW),
        })
        .expect("the approved attempt closes as known to have no effect");
    let mut newer = closed.clone();
    newer.attempt_id = mint("att").expect("an identifier");
    newer.state = ActionState::ApprovalPending;
    newer.approval_ref = None;
    newer.budget_reservation_id = mint("rsv").expect("an identifier");
    h.admin
        .retry_attempt(&newer, "runtime", at(NOW))
        .expect("the action is retried with a newer attempt");
    let replayed = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-56")
        .await
        .expect("the replay returns the stored answer");
    assert_eq!(replayed.binding_digest, first.binding_digest);
}

#[tokio::test]
async fn an_approval_after_the_attempt_expires_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (task, _lane) = held_running_task(&h, &lanes, 30, grant_request(30, 30)).await;
    let attempt = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&attempt.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    clock_at(&h, "2026-10-31T12:15:00.000+00:00", 900_000);
    let error = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-30")
        .await
        .expect_err("an approval at the expiry of the attempt is refused");
    assert_eq!(reason(error), ReasonCode::ApprovalExpired);
    assert_eq!(attempt_of(&h, &task).state, ActionState::ApprovalPending);
    assert_eq!(stored_task(&h, &task).state, TaskState::PausedApproval);
}

#[tokio::test]
async fn a_denial_after_the_attempt_expires_closes_the_request() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (task, _lane) = held_running_task(&h, &lanes, 31, grant_request(31, 31)).await;
    let attempt = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&attempt.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    clock_at(&h, "2026-10-31T12:15:00.000+00:00", 900_000);
    let denied = h
        .runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("a denial after the expiry is stored");
    assert_eq!(denied.state, ApprovalState::Denied);
    assert_eq!(attempt_of(&h, &task).state, ActionState::Denied);
    let stored = stored_task(&h, &task);
    assert_eq!(stored.state, TaskState::Running);
    assert!(stored.active_action_id.is_none());
}

#[tokio::test]
async fn an_approval_after_the_grant_is_revoked_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let request = grant_request(31, 31);
    let grant_id = request.grant_id.clone();
    let (task, _lane) = held_running_task(&h, &lanes, 31, request).await;
    let attempt = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&attempt.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    h.runtime
        .revoke_grant(&principal(ISSUER), &task, &grant_id)
        .await
        .expect("the grant is revoked from the task");
    let error = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-31")
        .await
        .expect_err("an approval for a revoked grant is refused");
    assert_eq!(reason(error), ReasonCode::GrantRevoked);
    assert_eq!(attempt_of(&h, &task).state, ActionState::ApprovalPending);
}

#[tokio::test]
async fn an_approval_after_the_grant_expires_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let mut request = grant_request(32, 32);
    request.expires_at = at("2026-10-31T12:05:00.000+00:00");
    let (task, _lane) = held_running_task(&h, &lanes, 32, request).await;
    let attempt = propose(&h, &task, 42)
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&attempt.attempt_id);
    let nonce = approve_nonce(&h, &approval);
    clock_at(&h, "2026-10-31T12:06:00.000+00:00", 360_000);
    let error = h
        .runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-32")
        .await
        .expect_err("an approval after the grant expires is refused");
    assert_eq!(reason(error), ReasonCode::GrantExpired);
    assert_eq!(attempt_of(&h, &task).state, ActionState::ApprovalPending);
}
