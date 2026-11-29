//! The harness bridge: the line protocol of a started run, its operations, and the end of a run.

mod support;

use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use support::*;
use task_runtime_core::budget::ReservationRequest;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{
    ActionIntent, ActionState, DispatchAuthoritySnapshot,
};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::records::context_ref::{AuthorityRelevance, ContextKind};
use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::task_run::{TaskRun, VersionedDigestRef};
use task_runtime_core::state::TaskState;
use task_runtime_runtime::actions::approval_id_for;
use task_runtime_store::ObjectKind;
use task_runtime_store::ReservationOwner;

/// Sends one request line and returns the answer line, parsed.
async fn ask(lane: &mut Lane, request: &Value) -> Value {
    lane.lines
        .send(serde_json::to_vec(request).expect("the request serializes"))
        .expect("the runtime reads the line");
    let answer = lane.answers.recv().await.expect("the runtime answers");
    serde_json::from_slice(&answer).expect("the answer is JSON")
}

fn refusal_code(answer: &Value) -> &str {
    assert_eq!(answer["ok"], json!(false), "the answer refuses: {answer}");
    answer["error"]["reason_code"]
        .as_str()
        .expect("the error names its reason")
}

fn lease_of(h: &Harness, task: &TaskRun) -> ExecutionLease {
    let reference = task
        .execution_lease_ref
        .as_ref()
        .expect("the task has a lease");
    h.admin
        .read(|tx| tx.get_lease(&reference.id))
        .expect("the lease reads")
        .expect("the lease is stored")
}

#[tokio::test]
async fn a_request_with_a_task_id_member_is_unknown_security_field() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 1).await;
    let answer = ask(
        &mut lane,
        &json!({"op": "get_task_context", "id": "r1", "task_id": task_id(1).as_str()}),
    )
    .await;
    assert_eq!(answer["id"], json!("r1"));
    assert_eq!(refusal_code(&answer), "UNKNOWN_SECURITY_FIELD");
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Failed);
}

#[tokio::test]
async fn a_bridge_for_task_a_cannot_read_an_action_of_task_b() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane_b, _run_b) = started(&h, &lanes, 2).await;
    let action_b = h
        .runtime
        .propose_action(&task_id(2), 1, merge_action(42), "merge_change", "b-2")
        .await
        .expect("task b proposes its action");
    let (mut lane_a, run_a) = started(&h, &lanes, 3).await;
    let answer = ask(
        &mut lane_a,
        &json!({"op": "get_action", "id": "r2", "action_id": action_b.action_id.as_str()}),
    )
    .await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    let unknown = ask(
        &mut lane_a,
        &json!({"op": "get_action", "id": "r3", "action_id": "act_00000000000000000000000000000099"}),
    )
    .await;
    assert_eq!(refusal_code(&unknown), "INPUT_AMBIGUOUS");
    drop(lane_a);
    run_a
        .await
        .expect("the run ends")
        .expect("the task is returned");
}

/// A bridge that asks for an action of another task gets the refusal of an unknown action, with the
/// same message, so the bridge cannot tell that the other task holds the action.
#[tokio::test]
async fn an_unknown_action_and_another_tasks_action_give_one_refusal() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane_b, _run_b) = started(&h, &lanes, 70).await;
    let action_b = h
        .runtime
        .propose_action(&task_id(70), 1, merge_action(42), "merge_change", "b-70")
        .await
        .expect("task b proposes its action");
    let (mut lane_a, run_a) = started(&h, &lanes, 71).await;
    let other = ask(
        &mut lane_a,
        &json!({"op": "get_action", "id": "r71a", "action_id": action_b.action_id.as_str()}),
    )
    .await;
    let unknown = ask(
        &mut lane_a,
        &json!({"op": "get_action", "id": "r71b", "action_id": "act_00000000000000000000000000000099"}),
    )
    .await;
    assert_eq!(refusal_code(&other), "INPUT_AMBIGUOUS");
    assert_eq!(other["error"]["message"], unknown["error"]["message"]);
    drop(lane_a);
    run_a
        .await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn get_task_context_returns_the_input_and_refs() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 4).await;
    let answer = ask(&mut lane, &json!({"op": "get_task_context", "id": "r4"})).await;
    assert_eq!(answer["ok"], json!(true));
    let result = &answer["result"];
    assert_eq!(result["workflow_id"], json!("change-review"));
    assert_eq!(result["workflow_version"], json!(1));
    assert_eq!(result["run_epoch"], json!(1));
    assert_eq!(result["input"]["change_number"], json!(42));
    assert_eq!(result["input"]["repository"], json!("group/project"));
    let refs = result["context_refs"]
        .as_array()
        .expect("the refs are a list");
    assert_eq!(refs.len(), 2);
    assert_eq!(refs[0]["context_ref_id"], json!(context_id(4, 1).as_str()));
    assert_eq!(refs[1]["context_ref_id"], json!(context_id(4, 2).as_str()));
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn a_tampered_input_file_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 5).await;
    let path = h.input_path(&task_id(5));
    let mut value: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("the input reads")).expect("JSON");
    value["change_number"] = json!(43);
    std::fs::write(&path, serde_json::to_vec(&value).expect("serializes"))
        .expect("the input is rewritten");
    let answer = ask(&mut lane, &json!({"op": "get_task_context", "id": "r5"})).await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn propose_action_through_the_bridge_pauses_for_approval() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 6).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r6",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-6",
        }),
    )
    .await;
    assert_eq!(answer["ok"], json!(true));
    let result = &answer["result"];
    assert_eq!(result["state"], json!("ApprovalPending"));
    let attempt_id = id(result["attempt_id"].as_str().expect("an attempt id"));
    let approval = result["approval_id"].as_str().expect("an approval id");
    assert_eq!(approval, approval_id_for(&attempt_id).as_str());
    assert_eq!(
        h.task(&task_id(6)).expect("the task is stored").state,
        TaskState::PausedApproval
    );
    h.runtime
        .get_approval_request(&principal(APPROVER), &id(approval))
        .await
        .expect("the approver reads the pending request");
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn record_checkpoint_appends_a_context_ref_and_a_second_one_versions_it() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 7).await;
    let checkpoint = json!({
        "customer_uri": "file:checkpoints/step-7.json",
        "content_digest": Digest::sha256(b"checkpoint-7").to_string(),
        "media_type": "application/json",
        "size_bound": 4096,
        "redaction_class": "source",
    });
    let mut first_request = checkpoint.clone();
    first_request["context_ref_id"] = Value::Null;
    let first = ask(
        &mut lane,
        &json!({"op": "record_checkpoint", "id": "r7a", "checkpoint": first_request}),
    )
    .await;
    assert_eq!(first["ok"], json!(true));
    assert_eq!(first["result"]["version"], json!(1));
    let first_id = first["result"]["context_ref_id"]
        .as_str()
        .expect("a context ref identifier")
        .to_owned();
    let mut second_request = checkpoint.clone();
    second_request["context_ref_id"] = json!(first_id);
    let second = ask(
        &mut lane,
        &json!({"op": "record_checkpoint", "id": "r7b", "checkpoint": second_request}),
    )
    .await;
    assert_eq!(second["ok"], json!(true));
    assert_eq!(second["result"]["version"], json!(2));
    let stored = h.task(&task_id(7)).expect("the task is stored");
    let listed = stored
        .context_refs
        .iter()
        .filter(|listed| listed.as_str() == first_id)
        .count();
    assert_eq!(listed, 1, "the checkpoint is listed once");
    assert_eq!(stored.context_refs.len(), 3);
    let current = h
        .admin
        .read(|tx| tx.current_context_ref(&id(&first_id)))
        .expect("the reference reads")
        .expect("the reference is stored");
    assert_eq!(current.version, 2);
    assert_eq!(current.kind, ContextKind::Checkpoint);
    assert_eq!(
        current.authority_relevance,
        AuthorityRelevance::InvalidatesResume
    );
    assert_eq!(current.retention_class, stored.retention_class);
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn finish_with_a_result_records_the_output_and_succeeds() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 8).await;
    let result = json!({
        "schema_version": "1.0",
        "verdict": "request_changes",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": null,
        "action_outcome": null,
        "inference_units_used": 0,
        "host_time_units_used": 0,
    });
    let answer = ask(
        &mut lane,
        &json!({"op": "finish", "id": "r8", "result": result}),
    )
    .await;
    assert_eq!(answer["ok"], json!(true));
    assert_eq!(answer["result"]["task_state"], json!("Succeeded"));
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Succeeded);
    let output = h
        .state_dir
        .join("outputs")
        .join(format!("{}.json", task_id(8).as_str()));
    let mode = std::fs::metadata(&output)
        .expect("the output file exists")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let bytes = std::fs::read(&output).expect("the output reads");
    let reference_id = finished
        .context_refs
        .last()
        .expect("the output reference is listed")
        .clone();
    let reference = h
        .admin
        .read(|tx| tx.current_context_ref(&reference_id))
        .expect("the reference reads")
        .expect("the reference is stored");
    assert_eq!(reference.kind, ContextKind::Output);
    assert_eq!(reference.content_digest, Digest::sha256(&bytes));
    assert_eq!(reference.authority_relevance, AuthorityRelevance::None);
    let lease = lease_of(&h, &finished);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(lanes.stops(), 1, "the workspace is stopped once");
}

#[tokio::test]
async fn finish_with_an_open_action_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 9).await;
    let proposed = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r9a",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-9",
        }),
    )
    .await;
    let approval = id(proposed["result"]["approval_id"]
        .as_str()
        .expect("an approval id"));
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-9")
        .await
        .expect("the approval is submitted");
    assert_eq!(
        h.task(&task_id(9)).expect("stored").state,
        TaskState::Running
    );
    let result = json!({
        "schema_version": "1.0",
        "verdict": "request_changes",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": null,
        "action_outcome": null,
        "inference_units_used": 0,
        "host_time_units_used": 0,
    });
    let answer = ask(
        &mut lane,
        &json!({"op": "finish", "id": "r9b", "result": result}),
    )
    .await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert!(!output_path(&h, 9).exists(), "no output is written");
    assert_eq!(
        h.task(&task_id(9)).expect("stored").state,
        TaskState::Running
    );
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Failed);
}

#[tokio::test]
async fn the_harness_ending_without_finish_fails_the_task() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (lane, run) = started(&h, &lanes, 10).await;
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Failed);
    assert!(finished.terminal_at.is_some());
    let lease = lease_of(&h, &finished);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(lanes.stops(), 1);
}

#[tokio::test]
async fn the_harness_ending_while_paused_for_approval_cancels_the_task() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 11).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r11",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-11",
        }),
    )
    .await;
    let action_id = id(answer["result"]["action_id"]
        .as_str()
        .expect("an action id"));
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Cancelled);
    assert_eq!(finished.cancel_requested_by.as_deref(), Some("runtime"));
    let attempt = h
        .admin
        .read(|tx| tx.get_action(&action_id))
        .expect("the action reads")
        .expect("the action is stored");
    assert_eq!(attempt.state, ActionState::Cancelled);
    let lease = lease_of(&h, &finished);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(lanes.stops(), 1);
}

#[tokio::test]
async fn a_line_that_does_not_parse_answers_with_a_null_id() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 12).await;
    lane.lines
        .send(b"{not json".to_vec())
        .expect("the runtime reads the line");
    let answer: Value =
        serde_json::from_slice(&lane.answers.recv().await.expect("the runtime answers"))
            .expect("the answer is JSON");
    assert!(answer["id"].is_null());
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    let next = ask(&mut lane, &json!({"op": "get_task_context", "id": "r12"})).await;
    assert_eq!(next["ok"], json!(true), "the loop keeps answering");
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn a_line_above_the_bound_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 13).await;
    let padding = "x".repeat(70_000);
    lane.lines
        .send(format!(r#"{{"op":"get_task_context","id":"r13","pad":"{padding}"}}"#).into_bytes())
        .expect("the runtime reads the line");
    let answer: Value =
        serde_json::from_slice(&lane.answers.recv().await.expect("the runtime answers"))
            .expect("the answer is JSON");
    assert!(answer["id"].is_null());
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

#[tokio::test]
async fn a_checkpoint_from_a_stale_epoch_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 15).await;
    let proposed = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r15a",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-15",
        }),
    )
    .await;
    assert_eq!(proposed["ok"], json!(true));
    assert_eq!(
        h.task(&task_id(15)).expect("the task is stored").state,
        TaskState::PausedApproval
    );
    let checkpoint = json!({
        "context_ref_id": null,
        "customer_uri": "file:checkpoints/step-15.json",
        "content_digest": Digest::sha256(b"checkpoint-15").to_string(),
        "media_type": "application/json",
        "size_bound": 4096,
        "redaction_class": "source",
    });
    let answer = ask(
        &mut lane,
        &json!({"op": "record_checkpoint", "id": "r15b", "checkpoint": checkpoint}),
    )
    .await;
    assert_eq!(refusal_code(&answer), "STALE_STATE_VERSION");
    assert_eq!(
        h.task(&task_id(15))
            .expect("the task is stored")
            .context_refs
            .len(),
        2,
        "the refused checkpoint is not listed"
    );
    drop(lane);
    run.await
        .expect("the run ends")
        .expect("the task is returned");
}

/// Creates a task with an inference grant and starts its run. Returns the lane of the run and the
/// run loop.
async fn started_for_inference(h: &Harness, lanes: &LaneWorkspace, n: u32) -> (Lane, Run) {
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(
            &principal(ISSUER),
            &task_id(n),
            inference_grant_request(n, n, 1000),
        )
        .await
        .expect("the inference grant is issued");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    (lanes.take_lane(), started.run)
}

/// A version one result that accepts the change and names a merge with the given outcome.
fn accepted_result(receipt: &str, inference_units: u64) -> Value {
    json!({
        "schema_version": "1.0",
        "verdict": "accept",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": {
            "repository": "group/project",
            "change_number": 42,
            "head_revision": HEAD,
            "merge_method": "squash",
        },
        "action_outcome": {
            "state": "Succeeded",
            "receipt_ref": receipt,
            "reconciliation_state": null,
        },
        "inference_units_used": inference_units,
        "host_time_units_used": 0,
    })
}

fn output_path(h: &Harness, n: u32) -> std::path::PathBuf {
    h.state_dir
        .join("outputs")
        .join(format!("{}.json", task_id(n).as_str()))
}

/// A run that stopped before its output was recorded leaves the output file. The file must not
/// block the finish of the task.
#[tokio::test]
async fn a_leftover_output_file_does_not_block_the_finish() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 63).await;
    std::fs::create_dir_all(h.state_dir.join("outputs")).expect("the output directory");
    std::fs::write(output_path(&h, 63), b"{\"stale\": true}").expect("the leftover");
    let answer = ask(
        &mut lane,
        &json!({
            "op": "finish",
            "id": "r63",
            "result": {
                "schema_version": "1.0",
                "verdict": "request_changes",
                "reasons": [],
                "cited_hunks": [],
                "proposed_action": null,
                "action_outcome": null,
                "inference_units_used": 0,
                "host_time_units_used": 0,
            },
        }),
    )
    .await;
    assert_eq!(answer["ok"], json!(true), "the finish succeeds: {answer}");
    assert_eq!(answer["result"]["task_state"], json!("Succeeded"));
    drop(lane);
}

#[tokio::test]
async fn a_finish_that_claims_an_unrecorded_action_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 16).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "finish",
            "id": "r16",
            "result": accepted_result("rcpt_00000000000000000000000000000099", 0),
        }),
    )
    .await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert!(!output_path(&h, 16).exists(), "no output is written");
    assert_eq!(
        h.task(&task_id(16)).expect("stored").state,
        TaskState::Running
    );
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Failed);
}

#[tokio::test]
async fn a_finish_with_wrong_inference_units_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started_for_inference(&h, &lanes, 17).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "request_inference",
            "id": "r17a",
            "messages": [{"role": "user", "content": "hi"}],
            "max_units": 256,
            "max_prompt_units": 56,
        }),
    )
    .await;
    assert_eq!(answer["ok"], json!(true), "the request settles: {answer}");
    let finish = json!({
        "schema_version": "1.0",
        "verdict": "request_changes",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": null,
        "action_outcome": null,
        "inference_units_used": 0,
        "host_time_units_used": 0,
    });
    let answer = ask(
        &mut lane,
        &json!({"op": "finish", "id": "r17b", "result": finish}),
    )
    .await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert!(!output_path(&h, 17).exists(), "no output is written");
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Failed);
}

#[tokio::test]
async fn a_finish_with_the_recorded_units_succeeds() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started_for_inference(&h, &lanes, 18).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "request_inference",
            "id": "r18a",
            "messages": [{"role": "user", "content": "hi"}],
            "max_units": 256,
            "max_prompt_units": 56,
        }),
    )
    .await;
    assert_eq!(answer["ok"], json!(true), "the request settles: {answer}");
    let finish = json!({
        "schema_version": "1.0",
        "verdict": "request_changes",
        "reasons": [],
        "cited_hunks": [],
        "proposed_action": null,
        "action_outcome": null,
        "inference_units_used": 7,
        "host_time_units_used": 0,
    });
    let answer = ask(
        &mut lane,
        &json!({"op": "finish", "id": "r18b", "result": finish}),
    )
    .await;
    assert_eq!(answer["ok"], json!(true), "the finish succeeds: {answer}");
    assert_eq!(answer["result"]["task_state"], json!("Succeeded"));
    assert!(output_path(&h, 18).exists());
    drop(lane);
}

/// Moves a ready attempt of a running task to `Dispatching`, with the rows that the dispatch marker
/// of a task records: the reservation, the claim, the consumed approval, and the snapshot.
fn place_in_dispatching(h: &Harness, task_id: &Id, action_id: &Id) {
    let task = h.task(task_id).expect("the task is stored");
    let (attempt, attempt_version) = h
        .admin
        .read(|tx| tx.get_action_versioned(action_id))
        .expect("the action reads")
        .expect("the action is stored");
    let approval_ref = attempt
        .approval_ref
        .clone()
        .expect("the attempt names its approval");
    let units = |tokens| {
        BudgetValues::new(vec![
            BudgetValue {
                unit: "operations".to_owned(),
                amount: 1,
            },
            BudgetValue {
                unit: "tokens".to_owned(),
                amount: tokens,
            },
        ])
        .expect("the budget values are unique")
    };
    let reservation = ReservationRequest {
        mode: attempt.budget_mode,
        values: units(0),
        enforceable_bound: true,
        estimate_opted_in: false,
    };
    let owner = ReservationOwner::Attempt {
        action_id: attempt.action_id.clone(),
        attempt_id: attempt.attempt_id.clone(),
    };
    h.admin
        .immediate(|tx| {
            tx.reserve(&owner, &attempt.budget_reservation_id, &reservation)?;
            if tx.get_claim(&attempt.claim_scope)?.is_none() {
                tx.insert_claim_for(&attempt)?;
            }
            let (approval, approval_version) = tx
                .get_approval_versioned(&approval_ref.id)?
                .expect("the approval is stored");
            let mut consumed = approval.clone();
            consumed.state = ApprovalState::Consumed;
            consumed.consumed_by_claim = Some(attempt.claim_id.clone());
            tx.update_approval(&consumed, approval_version)?;
            let mut intent: ActionIntent = attempt.clone();
            intent.state = ActionState::IntentRecorded;
            tx.update_action(&intent, attempt_version)
        })
        .expect("the intent is recorded");

    let (intent, intent_version) = h
        .admin
        .read(|tx| tx.get_action_versioned(action_id))
        .expect("the action reads")
        .expect("the action is stored");
    let lease_ref = task
        .execution_lease_ref
        .as_ref()
        .expect("the task has a lease");
    let (lease, lease_version) = h
        .admin
        .read(|tx| tx.get_lease_versioned(&lease_ref.id))
        .expect("the lease reads")
        .expect("the lease is stored");
    let snapshot = DispatchAuthoritySnapshot {
        execution_profile_acceptance_ref: intent.execution_profile_acceptance_ref.clone(),
        trust_source_version: 1,
        withdrawal_version: 0,
        withdrawal_status: "not_withdrawn".to_owned(),
        admission_evidence_refs: vec![task
            .execution_admission_ref
            .clone()
            .expect("the task has an admission")],
        execution_lease_ref: VersionedDigestRef::for_record(&lease.lease_id, lease_version, &lease)
            .expect("the lease reference computes"),
        lifecycle_generation: lease.lifecycle_generation,
        trusted_time_ref: lease.trusted_time_ref.clone(),
    };
    let mut dispatching = intent.clone();
    dispatching.state = ActionState::Dispatching;
    dispatching.dispatch_started_at = Some(at(NOW));
    dispatching.dispatch_authority_snapshot = Some(snapshot);
    h.admin
        .immediate(|tx| tx.update_action(&dispatching, intent_version))
        .expect("the attempt is dispatching");
}

#[tokio::test]
async fn the_harness_ending_during_an_ambiguous_action_records_a_cancel_and_stops_the_lease() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 19).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r19a",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-19",
        }),
    )
    .await;
    let action_id = id(answer["result"]["action_id"]
        .as_str()
        .expect("an action id"));
    let approval = id(answer["result"]["approval_id"]
        .as_str()
        .expect("an approval id"));
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-19")
        .await
        .expect("the approval is submitted");
    place_in_dispatching(&h, &task_id(19), &action_id);
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::Running);
    assert_eq!(finished.cancel_requested_by.as_deref(), Some("runtime"));
    assert!(finished.cancel_requested_at.is_some());
    let attempt = h
        .admin
        .read(|tx| tx.get_action(&action_id))
        .expect("the action reads")
        .expect("the action is stored");
    assert_eq!(attempt.state, ActionState::Dispatching);
    let lease = lease_of(&h, &finished);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(lanes.stops(), 1, "the workspace is stopped once");
}

/// A cancel request of a person keeps its subject and its time when the harness ends during the
/// ambiguous action. The runtime records only the stop of the lease.
#[tokio::test]
async fn a_cancel_request_of_a_person_survives_the_harness_ending_during_an_ambiguous_action() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 64).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r64a",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-64",
        }),
    )
    .await;
    let action_id = id(answer["result"]["action_id"]
        .as_str()
        .expect("an action id"));
    let approval = id(answer["result"]["approval_id"]
        .as_str()
        .expect("an approval id"));
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .submit_approval(&principal(APPROVER), &approval, &nonce, "submit-64")
        .await
        .expect("the approval is submitted");
    place_in_dispatching(&h, &task_id(64), &action_id);
    let requested = h
        .runtime
        .cancel_task(&principal(ISSUER), &task_id(64))
        .await
        .expect("the cancel is requested");
    h.clock.set(at("2026-10-31T12:05:00.000+00:00"), 300_000, 1);
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.cancel_requested_by, requested.cancel_requested_by);
    assert_eq!(finished.cancel_requested_at, requested.cancel_requested_at);
    assert_eq!(finished.state, TaskState::Running);
    assert_eq!(lanes.stops(), 1, "the workspace is stopped once");
}

/// A checkpoint is refused while the run has an open action, because the checkpoint would change the
/// binding of that action.
#[tokio::test]
async fn a_checkpoint_while_an_action_is_open_is_refused() {
    fn not_required(value: &mut Value) {
        value["rules"][0]["approval"] = json!("not_required");
    }
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_policy(not_required);
    let (mut lane, _run) = started(&h, &lanes, 66).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r66a",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-66",
        }),
    )
    .await;
    assert_eq!(
        answer["ok"],
        json!(true),
        "the proposal is accepted: {answer}"
    );
    let answer = ask(
        &mut lane,
        &json!({
            "op": "record_checkpoint",
            "id": "r66b",
            "checkpoint": {
                "context_ref_id": null,
                "customer_uri": "file:checkpoints/step-66.json",
                "content_digest": Digest::sha256(b"checkpoint-66").to_string(),
                "media_type": "application/json",
                "size_bound": 4096,
                "redaction_class": "source",
            },
        }),
    )
    .await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert!(h.task(&task_id(66)).expect("stored").context_refs.len() == 2);
    drop(lane);
}

/// Runs a task to an ambiguous attempt in `Dispatching`, then moves the task to the given
/// state. Returns the run and its lane.
async fn ambiguous_run_in_state(
    h: &Harness,
    lanes: &LaneWorkspace,
    n: u32,
    state: TaskState,
) -> (Run, Lane) {
    let (mut lane, run) = started(h, lanes, n).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": format!("r{n}a"),
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": format!("p-{n}"),
        }),
    )
    .await;
    let action_id = id(answer["result"]["action_id"]
        .as_str()
        .expect("an action id"));
    let approval = id(answer["result"]["approval_id"]
        .as_str()
        .expect("an approval id"));
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .submit_approval(
            &principal(APPROVER),
            &approval,
            &nonce,
            &format!("submit-{n}"),
        )
        .await
        .expect("the approval is submitted");
    place_in_dispatching(h, &task_id(n), &action_id);
    let task = h.task(&task_id(n)).expect("the task is stored");
    let mut next = task.clone();
    next.state = state;
    next.state_version = task.state_version + 1;
    h.admin
        .immediate(|tx| tx.update_task(&next, task.state_version))
        .expect("the task moves");
    (run, lane)
}

/// A harness that ends while its task waits for a dependency with an ambiguous attempt records the
/// cancel request of the runtime and stops the lease.
#[tokio::test]
async fn the_harness_ending_while_paused_on_a_dependency_records_a_cancel() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (run, lane) = ambiguous_run_in_state(&h, &lanes, 67, TaskState::PausedDependency).await;
    drop(lane);
    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");
    assert_eq!(finished.state, TaskState::PausedDependency);
    assert_eq!(finished.cancel_requested_by.as_deref(), Some("runtime"));
    assert_eq!(lease_of(&h, &finished).drain_state, DrainState::Stopped);
}

/// A proposal key outside the identifier rule is refused before anything else. The refusal writes
/// no evidence, so the key does not reach the evidence chain.
#[tokio::test]
async fn a_proposal_key_outside_the_identifier_rule_is_refused_without_evidence() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 69).await;
    let mut action = merge_action(42);
    action["subject"] = json!("caller-supplied");
    for key in ["k".repeat(300), "key with spaces".to_owned()] {
        let answer = ask(
            &mut lane,
            &json!({
                "op": "propose_action",
                "id": "r69a",
                "adapter_id": "merge_change",
                "action": action,
                "request_idempotency_key": key,
            }),
        )
        .await;
        assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    }
    let rows = h.admin.evidence_walk(0).expect("the chain walks");
    let denied = rows
        .iter()
        .filter(|row| row.entry.object.kind == ObjectKind::DeniedRequest)
        .count();
    assert_eq!(denied, 0, "no denial records the key");
    drop(lane);
}

/// A finish that omits the outcome of a closed action with a receipt is refused, so a harness cannot
/// hide the action that the runtime closed.
#[tokio::test]
async fn a_finish_that_omits_the_outcome_of_a_closed_action_is_refused() {
    fn not_required(value: &mut Value) {
        value["rules"][0]["approval"] = json!("not_required");
    }
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_policy(not_required);
    let (mut lane, _run) = started(&h, &lanes, 72).await;
    let action = h
        .runtime
        .propose_action(&task_id(72), 1, merge_action(42), "merge_change", "p-72")
        .await
        .expect("the action is proposed");
    let (attempt, version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&action.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    let task = h.task(&task_id(72)).expect("the task is stored");
    let mut next = task.clone();
    next.state_version = task.state_version + 1;
    next.active_action_id = None;
    h.admin
        .known_no_effect(&task_runtime_store::NoEffectRequest {
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            expected_attempt_version: version,
            reason: ReasonCode::PreDispatchInterrupted,
            receipt_id: task_runtime_runtime::ids::mint("rcpt").expect("an identifier"),
            settlement: task_runtime_core::budget::Settlement::Unknown,
            task: Some(task_runtime_store::TaskUpdate {
                next,
                expected_version: task.state_version,
            }),
            actor: "runtime".to_owned(),
            now: at(NOW),
        })
        .expect("the attempt closes as known to have no effect");
    let answer = ask(
        &mut lane,
        &json!({
            "op": "finish",
            "id": "r72",
            "result": {
                "schema_version": "1.0",
                "verdict": "request_changes",
                "reasons": [],
                "cited_hunks": [],
                "proposed_action": null,
                "action_outcome": null,
                "inference_units_used": 0,
                "host_time_units_used": 0,
            },
        }),
    )
    .await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(
        answer["error"]["message"],
        json!("the closed action of the task has no recorded outcome")
    );
    drop(lane);
}

/// Proposes one merge action, approves it, and closes it as `known_no_effect` with a receipt.
/// Returns the closed attempt and the identifier of its receipt.
async fn closed_with_receipt(h: &Harness, n: u32, tag: &str) -> (ActionIntent, Id) {
    let proposed = h
        .runtime
        .propose_action(
            &task_id(n),
            1,
            merge_action(42),
            "merge_change",
            &format!("p-{n}{tag}"),
        )
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&proposed.attempt_id);
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .submit_approval(
            &principal(APPROVER),
            &approval,
            &nonce,
            &format!("submit-{n}{tag}"),
        )
        .await
        .expect("the action is approved");
    let (attempt, version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&proposed.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    let task = h.task(&task_id(n)).expect("the task is stored");
    let receipt_id = task_runtime_runtime::ids::mint("rcpt").expect("an identifier");
    let mut kept = task.clone();
    kept.state_version = task.state_version + 1;
    kept.active_action_id = None;
    h.admin
        .known_no_effect(&task_runtime_store::NoEffectRequest {
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            expected_attempt_version: version,
            reason: ReasonCode::PreDispatchInterrupted,
            receipt_id: receipt_id.clone(),
            settlement: task_runtime_core::budget::Settlement::Unknown,
            task: Some(task_runtime_store::TaskUpdate {
                next: kept,
                expected_version: task.state_version,
            }),
            actor: "runtime".to_owned(),
            now: at(NOW),
        })
        .expect("the action closes with a receipt");
    let closed = h
        .admin
        .read(|tx| tx.get_action(&proposed.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    (closed, receipt_id)
}

/// Proposes one merge action and denies it, so it closes without a receipt.
async fn denied_without_receipt(h: &Harness, n: u32, tag: &str) {
    let proposed = h
        .runtime
        .propose_action(
            &task_id(n),
            1,
            merge_action(42),
            "merge_change",
            &format!("p-{n}{tag}"),
        )
        .await
        .expect("the action is proposed");
    let approval = approval_id_for(&proposed.attempt_id);
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("the action is denied");
}

/// Sends a finish request whose outcome names the receipt. Without a receipt, the result asks for
/// changes and names no action and no outcome.
async fn finish_naming(lane: &mut Lane, request: &str, receipt: Option<&Id>) -> Value {
    let (verdict, action, outcome) = match receipt {
        Some(receipt) => (
            "accept",
            merge_action(42),
            json!({"state": "KnownNoEffect", "receipt_ref": receipt.as_str()}),
        ),
        None => ("request_changes", Value::Null, Value::Null),
    };
    ask(
        lane,
        &json!({
            "op": "finish",
            "id": request,
            "result": {
                "schema_version": "1.0",
                "verdict": verdict,
                "reasons": [],
                "cited_hunks": [],
                "proposed_action": action,
                "action_outcome": outcome,
                "inference_units_used": 0,
                "host_time_units_used": 0,
            },
        }),
    )
    .await
}

const NO_OUTCOME: &str = "the closed action of the task has no recorded outcome";
const NOT_LATEST: &str = "the outcome names an attempt that is not the latest";

/// A receipt of an earlier action is the newest one when a later action closes without a receipt.
/// A finish with no outcome is refused, and a finish that names that receipt is accepted.
#[tokio::test]
async fn a_finish_after_a_closure_without_a_receipt_still_names_the_earlier_receipt() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 74).await;
    let (_first, receipt_id) = closed_with_receipt(&h, 74, "a").await;
    denied_without_receipt(&h, 74, "b").await;
    let answer = finish_naming(&mut lane, "r74a", None).await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(answer["error"]["message"], json!(NO_OUTCOME));
    let answer = finish_naming(&mut lane, "r74b", Some(&receipt_id)).await;
    assert!(
        answer["error"].is_null(),
        "the finish is accepted: {answer}"
    );
    drop(lane);
}

/// Two actions each hold a receipt. A finish names the newer receipt only.
#[tokio::test]
async fn a_finish_must_name_the_newest_of_two_receipts() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 75).await;
    let (_older, older_receipt) = closed_with_receipt(&h, 75, "a").await;
    let (_newer, newer_receipt) = closed_with_receipt(&h, 75, "b").await;
    let answer = finish_naming(&mut lane, "r75a", Some(&older_receipt)).await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(answer["error"]["message"], json!(NOT_LATEST));
    let answer = finish_naming(&mut lane, "r75b", None).await;
    assert_eq!(answer["error"]["message"], json!(NO_OUTCOME));
    let answer = finish_naming(&mut lane, "r75c", Some(&newer_receipt)).await;
    assert!(
        answer["error"].is_null(),
        "the finish is accepted: {answer}"
    );
    drop(lane);
}

/// An action closes with a receipt and is retried, and the retry is denied without a receipt. The
/// receipt of the first attempt is still the newest one, so the finish names it.
#[tokio::test]
async fn a_finish_names_the_receipt_of_an_attempt_that_a_retry_followed() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 76).await;
    let (first, receipt_id) = closed_with_receipt(&h, 76, "a").await;
    let task = h.task(&task_id(76)).expect("the task is stored");
    let mut retry = first.clone();
    retry.attempt_id = task_runtime_runtime::ids::mint("att").expect("an identifier");
    retry.budget_reservation_id = task_runtime_runtime::ids::mint("rsv").expect("an identifier");
    retry.state = ActionState::ApprovalPending;
    retry.approval_ref = None;
    retry.dispatch_started_at = None;
    retry.dispatch_authority_snapshot = None;
    let request = task_runtime_store::ApprovalRequest {
        approval_id: approval_id_for(&retry.attempt_id),
        org_id: retry.org_id.clone(),
        task_id: retry.task_id.clone(),
        action_id: retry.action_id.clone(),
        attempt_id: retry.attempt_id.clone(),
        nonce: "nonce-76".to_owned(),
        created_at: at(NOW),
    };
    let mut paused = task.clone();
    paused.state = TaskState::PausedApproval;
    paused.active_action_id = Some(retry.action_id.clone());
    paused.state_version = task.state_version + 1;
    h.admin
        .immediate(|tx| {
            tx.insert_action(&retry)?;
            tx.insert_approval_request(&request)?;
            tx.update_task(&paused, task.state_version)
        })
        .expect("the retry is stored");
    h.runtime
        .deny_approval(&principal(APPROVER), &request.approval_id, &request.nonce)
        .await
        .expect("the retry is denied");
    let answer = finish_naming(&mut lane, "r76a", None).await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(answer["error"]["message"], json!(NO_OUTCOME));
    let answer = finish_naming(&mut lane, "r76b", Some(&receipt_id)).await;
    assert!(
        answer["error"].is_null(),
        "the finish is accepted: {answer}"
    );
    drop(lane);
}

/// A denied action has no receipt, so a finish after the denial needs no outcome.
#[tokio::test]
async fn a_finish_after_a_denial_needs_no_outcome() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 73).await;
    let answer = ask(
        &mut lane,
        &json!({
            "op": "propose_action",
            "id": "r73a",
            "adapter_id": "merge_change",
            "action": merge_action(42),
            "request_idempotency_key": "p-73",
        }),
    )
    .await;
    let approval = id(answer["result"]["approval_id"]
        .as_str()
        .expect("an approval id"));
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .deny_approval(&principal(APPROVER), &approval, &nonce)
        .await
        .expect("the approval is denied");
    let answer = ask(
        &mut lane,
        &json!({
            "op": "finish",
            "id": "r73b",
            "result": {
                "schema_version": "1.0",
                "verdict": "request_changes",
                "reasons": [],
                "cited_hunks": [],
                "proposed_action": null,
                "action_outcome": null,
                "inference_units_used": 0,
                "host_time_units_used": 0,
            },
        }),
    )
    .await;
    assert_eq!(answer["ok"], json!(true), "the finish succeeds: {answer}");
    assert_eq!(answer["result"]["task_state"], json!("Succeeded"));
    drop(lane);
}

/// Sends a finish request whose outcome names the receipt of an action in the given state.
async fn finish_after_dispatch(
    lane: &mut Lane,
    request: &str,
    state: &str,
    receipt: Option<&Id>,
) -> Value {
    let (verdict, action, outcome) = match receipt {
        Some(receipt) => (
            "accept",
            merge_action(42),
            json!({"state": state, "receipt_ref": receipt.as_str()}),
        ),
        None => ("request_changes", Value::Null, Value::Null),
    };
    ask(
        lane,
        &json!({
            "op": "finish",
            "id": request,
            "result": {
                "schema_version": "1.0",
                "verdict": verdict,
                "reasons": [],
                "cited_hunks": [],
                "proposed_action": action,
                "action_outcome": outcome,
                "inference_units_used": 0,
                "host_time_units_used": 0,
            },
        }),
    )
    .await
}

/// A grant that covers three merge operations of the task.
fn roomy_grant(n: u32) -> task_runtime_runtime::tasks::GrantRequest {
    let mut grant = grant_request(n, n);
    grant.budget_limits = BudgetValues::new(vec![
        BudgetValue {
            unit: "operations".to_owned(),
            amount: 3,
        },
        BudgetValue {
            unit: "tokens".to_owned(),
            amount: 1000,
        },
    ])
    .expect("the budget values are unique");
    grant
}

/// A finish after a merge that the target accepted names the receipt of the dispatch, and a finish
/// that names no outcome is refused.
#[tokio::test]
async fn a_finish_after_a_dispatched_merge_names_its_receipt() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 77).await;
    let attempt = approved_attempt(&h, 77, 42).await;
    let receipt = h
        .runtime
        .dispatch(&attempt.task_id, &attempt.action_id)
        .await
        .expect("the dispatch succeeds");
    assert_eq!(h.attempt(&attempt.action_id).state, ActionState::Succeeded);

    let answer = finish_after_dispatch(&mut lane, "r77a", "Succeeded", None).await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(answer["error"]["message"], json!(NO_OUTCOME));
    let answer =
        finish_after_dispatch(&mut lane, "r77b", "Succeeded", Some(&receipt.receipt_id)).await;
    assert!(
        answer["error"].is_null(),
        "the finish is accepted: {answer}"
    );
    drop(lane);
}

/// A finish that names a state other than the one that the receipt records is refused.
#[tokio::test]
async fn a_finish_that_misnames_the_state_of_a_dispatched_merge_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 78).await;
    let attempt = approved_attempt(&h, 78, 42).await;
    let receipt = h
        .runtime
        .dispatch(&attempt.task_id, &attempt.action_id)
        .await
        .expect("the dispatch succeeds");

    let answer = finish_after_dispatch(&mut lane, "r78", "Failed", Some(&receipt.receipt_id)).await;

    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    drop(lane);
}

/// Two merges of one task are dispatched in turn. Their receipts follow the order of their
/// attempts, so a finish names the newer receipt only.
#[tokio::test]
async fn the_receipts_of_two_dispatched_actions_follow_the_order_of_their_attempts() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started_with(&h, &lanes, 79, roomy_grant(79)).await;
    let first = approved_attempt(&h, 79, 42).await;
    let older = h
        .runtime
        .dispatch(&first.task_id, &first.action_id)
        .await
        .expect("the first dispatch succeeds");
    let second = approved_again(&h, 79, 42, "second").await;
    let newer = h
        .runtime
        .dispatch(&second.task_id, &second.action_id)
        .await
        .expect("the second dispatch succeeds");
    assert_ne!(first.action_id, second.action_id);

    let answer =
        finish_after_dispatch(&mut lane, "r79a", "Succeeded", Some(&older.receipt_id)).await;
    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(answer["error"]["message"], json!(NOT_LATEST));
    let answer =
        finish_after_dispatch(&mut lane, "r79b", "Succeeded", Some(&newer.receipt_id)).await;
    assert!(
        answer["error"].is_null(),
        "the finish is accepted: {answer}"
    );
    drop(lane);
}

/// A finish that names the receipt of a dispatched merge but proposes another action is refused.
#[tokio::test]
async fn a_finish_that_proposes_another_action_than_the_dispatched_one_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 80).await;
    let attempt = approved_attempt(&h, 80, 42).await;
    let receipt = h
        .runtime
        .dispatch(&attempt.task_id, &attempt.action_id)
        .await
        .expect("the dispatch succeeds");

    let answer = ask(
        &mut lane,
        &json!({
            "op": "finish",
            "id": "r80",
            "result": {
                "schema_version": "1.0",
                "verdict": "accept",
                "reasons": [],
                "cited_hunks": [],
                "proposed_action": merge_action(43),
                "action_outcome": {
                    "state": "Succeeded",
                    "receipt_ref": receipt.receipt_id.as_str(),
                },
                "inference_units_used": 0,
                "host_time_units_used": 0,
            },
        }),
    )
    .await;

    assert_eq!(refusal_code(&answer), "INPUT_AMBIGUOUS");
    assert_eq!(
        answer["error"]["message"],
        json!("the proposed action differs from the attempt")
    );
    drop(lane);
}
