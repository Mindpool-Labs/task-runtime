//! Task creation, peer authorization, grant scope, and the state machines.

use super::super::harness::*;
use super::super::{ensure, refused, same, Ctx, Outcome};
use serde_json::{json, Value};
use std::sync::Arc;
use task_runtime_core::local_api::{Call, TaskParams};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::grant::{AuthorityGrant, GrantCheck};
use task_runtime_core::records::task_run::TriggerKind;
use task_runtime_core::state::{
    action_transition, task_transition, ActionEvent, TaskEvent, TaskState,
};
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{ObjectKind, StoreError};

/// CONF-001: a person, an event, and a schedule each create one task of the same shape, and a
/// malformed input is refused before any row or file exists.
pub async fn conf_001(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    for (n, kind) in (1..).zip([
        TriggerKind::Person,
        TriggerKind::Event,
        TriggerKind::Schedule,
    ]) {
        let mut request = ctx.fixtures.create_request(n);
        request.trigger_kind = kind;
        let task = h
            .runtime
            .create_task(&principal(ISSUER), request)
            .await
            .map_err(|e| format!("a {kind:?} task is created: {e:?}"))?;
        same(task.state, TaskState::Ready, "a new task is ready")?;
        same(task.state_version, 1, "a new task has version 1")?;
        same(task.run_epoch, 0, "a new task has run epoch 0")?;
        same(task.trigger_kind, kind, "the trigger kind is kept")?;
        same(
            task.context_refs.len(),
            2,
            "both context references are bound",
        )?;
        ensure(
            task.execution_lease_ref.is_none(),
            "a new task holds no lease",
        )?;
        same(
            h.task(&task_id(n)),
            Some(task),
            "the stored task is the returned one",
        )?;
    }
    type Edit = fn(&mut Value);
    let malformed: [(&str, Edit); 5] = [
        ("a head revision that is not hex", |v| {
            v["head_revision"] = json!("not-a-hex-revision-not-a-hex-revision!!!");
        }),
        ("an unknown member", |v| v["unexpected"] = json!(true)),
        ("a float change number", |v| v["change_number"] = json!(4.5)),
        ("a missing member", |v| {
            v.as_object_mut().map(|o| o.remove("repository"));
        }),
        ("a context reference of another task", |v| {
            v["diff_ref"]["task_id"] = json!(task_id(99).as_str());
        }),
    ];
    for (index, (name, edit)) in malformed.into_iter().enumerate() {
        let n = 10 + index as u32;
        let mut request = ctx.fixtures.create_request(n);
        let mut value: Value = serde_json::from_slice(&request.input).map_err(|e| e.to_string())?;
        edit(&mut value);
        request.input = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
        let refusal = h.runtime.create_task(&principal(ISSUER), request).await;
        ensure(refusal.is_err(), &format!("{name} is refused"))?;
        ensure(
            h.task(&task_id(n)).is_none(),
            &format!("{name} stores no task"),
        )?;
        ensure(
            !h.state_dir
                .join("inputs")
                .join(format!("{}.json", task_id(n).as_str()))
                .exists(),
            &format!("{name} leaves no input file"),
        )?;
    }
    let mut duplicate_member = ctx.fixtures.create_request(20);
    let text = String::from_utf8(duplicate_member.input.clone()).map_err(|e| e.to_string())?;
    duplicate_member.input = text.replacen('{', "{\"change_number\":1,", 1).into_bytes();
    refused(
        h.runtime
            .create_task(&principal(ISSUER), duplicate_member)
            .await,
        ReasonCode::InputAmbiguous,
        "an input with a duplicate member",
    )?;
    let mut workflow = ctx.fixtures.create_request(21);
    workflow.workflow_id = "other-workflow".to_owned();
    refused(
        h.runtime.create_task(&principal(ISSUER), workflow).await,
        ReasonCode::SchemaUnsupported,
        "an unknown workflow",
    )?;
    Ok("person, event, and schedule tasks are created alike; 7 malformed inputs are refused with no row or file".to_owned())
}

/// CONF-002: a peer without the role, an unmapped uid, an issuer of another organization, a bridge
/// of another task, a client that names its own role, and a bridge that names a task are refused.
pub async fn conf_002(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    refused(
        h.runtime
            .create_task(&principal(RUNTIME_ADMIN), ctx.fixtures.create_request(1))
            .await,
        ReasonCode::AuthRoleDenied,
        "a runtime administrator creates a task",
    )?;
    refused(
        h.runtime
            .create_task(&principal(UNMAPPED), ctx.fixtures.create_request(1))
            .await,
        ReasonCode::AuthPeerUnmapped,
        "an unmapped uid creates a task",
    )?;
    let mut other_org = ctx.fixtures.create_request(1);
    other_org.org_id = id(OTHER_ORG);
    refused(
        h.runtime.create_task(&principal(ISSUER), other_org).await,
        ReasonCode::AuthRoleDenied,
        "an issuer creates a task of another organization",
    )?;
    ensure(
        h.task(&task_id(1)).is_none(),
        "no refused create stores a task",
    )?;
    h.runtime
        .create_task(&principal(ISSUER), ctx.fixtures.create_request(2))
        .await
        .map_err(|e| format!("the task is created: {e:?}"))?;
    for task in [task_id(2), task_id(98)] {
        refused(
            h.runtime
                .start_task(&principal(APPROVER), &task)
                .await
                .map(|started| started.task),
            ReasonCode::AuthRoleDenied,
            "an approver starts a task, stored or not",
        )?;
        refused(
            h.runtime
                .start_task(&principal(UNMAPPED), &task)
                .await
                .map(|started| started.task),
            ReasonCode::AuthPeerUnmapped,
            "an unmapped peer starts a task, stored or not",
        )?;
    }
    same(
        h.task(&task_id(2)).map(|task| task.state),
        Some(TaskState::Ready),
        "a refused start changes nothing",
    )?;

    // A client never names its own identity or role.
    let mut frame = Call::TaskShow(TaskParams {
        task_id: task_id(2),
    })
    .into_frame("1")
    .map_err(|e| format!("{e:?}"))?;
    frame.params["role"] = json!("runtime_administrator");
    same(
        Call::from_frame(&frame),
        Err(ReasonCode::InputAmbiguous),
        "a request that claims a role",
    )?;
    let mut health = Call::Health(task_runtime_core::local_api::Empty {})
        .into_frame("2")
        .map_err(|e| format!("{e:?}"))?;
    health.params = json!({"uid": 0});
    same(
        Call::from_frame(&health),
        Err(ReasonCode::InputAmbiguous),
        "a request that claims a uid",
    )?;

    // A bridge is bound to the workspace of its own task.
    let _b = h.started(3).await;
    let action_b = h
        .propose(3, 42, "b-3")
        .await
        .map_err(|e| format!("task 3 proposes: {e:?}"))?;
    let mut a = h.started(4).await;
    let cross = a
        .lane
        .ask(&json!({"op": "get_action", "id": "r1", "action_id": action_b.action_id.as_str()}))
        .await;
    same(
        refusal_code(&cross),
        Some("INPUT_AMBIGUOUS"),
        "a bridge reads an action of another task",
    )?;
    let unknown = a
        .lane
        .ask(&json!({"op": "get_action", "id": "r2", "action_id": "act_00000000000000000000000000000099"}))
        .await;
    same(
        unknown["error"]["message"].clone(),
        cross["error"]["message"].clone(),
        "another task's action and an unknown action give one refusal",
    )?;
    let named = a
        .lane
        .ask(&json!({"op": "get_task_context", "id": "r3", "task_id": task_id(3).as_str()}))
        .await;
    same(
        refusal_code(&named),
        Some("UNKNOWN_SECURITY_FIELD"),
        "a bridge request that names a task",
    )?;
    Ok("role, uid, organization, task, role-claim, and workspace-binding refusals hold".to_owned())
}

fn denied_requests(h: &Harness) -> usize {
    h.admin
        .evidence_walk(0)
        .map(|rows| {
            rows.iter()
                .filter(|row| row.entry.object.kind == ObjectKind::DeniedRequest)
                .count()
        })
        .unwrap_or(0)
}

/// CONF-003: a grant that is expired, revoked, or for another organization, task, subject,
/// audience, or target covers nothing, and a grant cannot carry implicit delegation.
pub async fn conf_003(ctx: Arc<Ctx>) -> Outcome {
    type GrantEdit = fn(&mut task_runtime_runtime::tasks::GrantRequest);
    let cases: [(&str, GrantEdit, ReasonCode); 6] = [
        (
            "wrong subject",
            |g| g.subject = "local:operator-9".to_owned(),
            ReasonCode::GrantMissing,
        ),
        (
            "wrong audience",
            |g| g.audience = "other_adapter".to_owned(),
            ReasonCode::GrantMissing,
        ),
        (
            "wrong target",
            |g| g.targets = vec!["https://changes.example.com/group/project/99".to_owned()],
            ReasonCode::GrantMissing,
        ),
        (
            "wrong action",
            |g| g.actions = vec!["squash".to_owned()],
            ReasonCode::GrantMissing,
        ),
        (
            "expired",
            |g| {
                g.not_before = at("2026-10-31T11:00:00.000+00:00");
                g.expires_at = at("2026-10-31T11:30:00.000+00:00");
            },
            ReasonCode::GrantExpired,
        ),
        (
            "revoked",
            |g| g.grant_id = id("grt_00000000000000000000000000000001"),
            ReasonCode::GrantRevoked,
        ),
    ];
    for (index, (name, edit, code)) in cases.into_iter().enumerate() {
        let h = Harness::build(&ctx.fixtures, Setup::default());
        let n = 40 + index as u32;
        let mut grant = grant_request(n, 1);
        edit(&mut grant);
        let _run = h.started_with(n, grant).await;
        refused(h.propose(n, 42, "req-42").await, code, name)?;
        ensure(
            h.attempts_of(&task_id(n)).is_empty(),
            &format!("{name}: no attempt is stored"),
        )?;
        same(denied_requests(&h), 1, &format!("{name}: one denial entry"))?;
    }

    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), ctx.fixtures.create_request(1))
        .await
        .map_err(|e| format!("the task is created: {e:?}"))?;
    let mut other_org = grant_request(1, 1);
    other_org.org_id = id(OTHER_ORG);
    refused(
        h.runtime
            .issue_grant(&principal(ISSUER), &task_id(1), other_org)
            .await,
        ReasonCode::InputAmbiguous,
        "a grant for another organization",
    )?;
    let mut other_task = grant_request(1, 2);
    other_task.task_id = task_id(2);
    refused(
        h.runtime
            .issue_grant(&principal(ISSUER), &task_id(1), other_task)
            .await,
        ReasonCode::InputAmbiguous,
        "a grant for another task",
    )?;
    let issued = h
        .runtime
        .issue_grant(&principal(ISSUER), &task_id(1), grant_request(1, 3))
        .await
        .map_err(|e| format!("the grant is issued: {e:?}"))?;

    // The pure coverage check refuses another organization and another task.
    let check = GrantCheck {
        org_id: issued.org_id.clone(),
        task_id: issued.task_id.clone(),
        subject: issued.subject.clone(),
        audience: issued.audience.clone(),
        action: issued.actions.first().cloned().unwrap_or_default(),
        normalized_target: issued.targets.first().cloned().unwrap_or_default(),
        policy_id: issued.policy_id.clone(),
        policy_version: issued.policy_version,
        policy_digest: issued.policy_digest.clone(),
        revocation_version: issued.revocation_version,
    };
    same(
        issued.covers(&check, at(NOW)),
        Ok(()),
        "the issued grant covers its own request",
    )?;
    let mut wrong_org = check.clone();
    wrong_org.org_id = id(OTHER_ORG);
    same(
        issued.covers(&wrong_org, at(NOW)),
        Err(ReasonCode::GrantMissing),
        "the grant covers another organization",
    )?;
    let mut wrong_task = check.clone();
    wrong_task.task_id = task_id(2);
    same(
        issued.covers(&wrong_task, at(NOW)),
        Err(ReasonCode::GrantMissing),
        "the grant covers another task",
    )?;

    // A grant names its delegation policy, and only `none` exists.
    let mut value = serde_json::to_value(&issued).map_err(|e| e.to_string())?;
    value["delegation"] = json!("delegate");
    let bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    ensure(
        strict_json::from_slice::<AuthorityGrant>(&bytes, StrictMode::NoFloats).is_err(),
        "a grant with implicit delegation parses",
    )?;
    let mut missing = serde_json::to_value(&issued).map_err(|e| e.to_string())?;
    missing.as_object_mut().map(|o| o.remove("delegation"));
    let bytes = serde_json::to_vec(&missing).map_err(|e| e.to_string())?;
    ensure(
        strict_json::from_slice::<AuthorityGrant>(&bytes, StrictMode::NoFloats).is_err(),
        "a grant that omits its delegation policy parses",
    )?;
    Ok("subject, audience, target, action, expiry, revocation, organization, task, and delegation refusals hold".to_owned())
}

/// CONF-019: a transition that the machine does not list and a write with a stale version are
/// refused, and neither changes the stored row.
pub async fn conf_019(ctx: Arc<Ctx>) -> Outcome {
    same(
        task_transition(TaskState::Ready, &TaskEvent::Succeeded),
        Err(ReasonCode::InputAmbiguous),
        "Ready to Succeeded",
    )?;
    same(
        task_transition(TaskState::Cancelled, &TaskEvent::Start),
        Err(ReasonCode::InputAmbiguous),
        "a start after the end",
    )?;
    same(
        action_transition(ActionState::Proposed, &ActionEvent::MarkerCommitted),
        Err(ReasonCode::InputAmbiguous),
        "a marker before the intent",
    )?;
    same(
        action_transition(ActionState::Succeeded, &ActionEvent::Retry),
        Err(ReasonCode::InputAmbiguous),
        "a retry of a success",
    )?;
    same(
        action_transition(ActionState::IntentRecorded, &ActionEvent::MarkerCommitted),
        Ok(ActionState::Dispatching),
        "the listed marker edge",
    )?;

    let h = Harness::build(&ctx.fixtures, Setup::default());
    let task = h
        .runtime
        .create_task(&principal(ISSUER), ctx.fixtures.create_request(1))
        .await
        .map_err(|e| format!("the task is created: {e:?}"))?;
    let mut skipped = task.clone();
    skipped.state = TaskState::Succeeded;
    skipped.state_version += 1;
    let result = h
        .admin
        .immediate(|tx| tx.update_task(&skipped, task.state_version));
    ensure(
        matches!(result, Err(StoreError::Reason(ReasonCode::InputAmbiguous))),
        &format!("the store writes an unlisted edge: {result:?}"),
    )?;
    same(
        h.task(&task_id(1)),
        Some(task.clone()),
        "the refused edge changes nothing",
    )?;
    // A writer that read version 1 loses to a writer that moved the task first.
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(1), grant_request(1, 1))
        .await
        .map_err(|e| format!("the grant is issued: {e:?}"))?;
    let _first = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(1))
        .await
        .map_err(|e| format!("the task starts: {e:?}"))?;
    let _lane = h.lanes.take_lane();
    let moved = h.task(&task_id(1)).ok_or("the task is stored")?;
    ensure(
        moved.state_version > task.state_version,
        "the start moves the version",
    )?;
    let mut stale = task.clone();
    stale.cancel_requested_at = Some(at(NOW));
    stale.cancel_requested_by = Some("local:operator-1".to_owned());
    stale.state_version = task.state_version + 1;
    let result = h
        .admin
        .immediate(|tx| tx.update_task(&stale, task.state_version));
    ensure(
        matches!(
            result,
            Err(StoreError::Reason(ReasonCode::StaleStateVersion))
        ),
        &format!("the store writes over a stale version: {result:?}"),
    )?;
    same(
        h.task(&task_id(1)),
        Some(moved),
        "the stale write changes nothing",
    )?;

    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    h.dispatch(&attempt)
        .await
        .map_err(|e| format!("the dispatch succeeds: {e:?}"))?;
    let before = h.evidence_kinds().len();
    refused(
        h.dispatch(&attempt).await,
        ReasonCode::InputAmbiguous,
        "a second dispatch of a closed attempt",
    )?;
    same(
        h.evidence_kinds().len(),
        before,
        "the refused dispatch writes no entry",
    )?;
    same(h.target.sent(), 1, "the target received one send")?;
    refused(
        h.runtime
            .start_task(&principal(ISSUER), &task_id(2))
            .await
            .map(|started| started.task),
        ReasonCode::InputAmbiguous,
        "a start of a running task",
    )?;
    Ok("unlisted task and action edges, a stale version, a repeated dispatch, and a repeated start are refused".to_owned())
}
