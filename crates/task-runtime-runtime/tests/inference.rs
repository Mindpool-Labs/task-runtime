//! Task-bound inference: the request, its budget reservation, its settlement, and its evidence.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::config::InferenceConfig;
use task_runtime_adapters::fakes::inference::FakeInference;
use task_runtime_adapters::fakes::transport::ScriptedTransport;
use task_runtime_adapters::reference::inference_openai::OpenAiInference;
use task_runtime_adapters::traits::{InferenceAdapter, Message, MessageRole};
use task_runtime_adapters::transport::{HttpResponse, HttpTransport, Origin, TransportError};
use task_runtime_core::budget::{Ledger, Settlement};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::reason::ReasonCode;
use task_runtime_runtime::inference::BridgeInferenceRequest;
use task_runtime_store::{InferenceRequestRow, InferenceState};

const TOKENS: u64 = 1000;

fn reason(error: RuntimeError) -> ReasonCode {
    error.reason_code
}

fn user(content: &str) -> Message {
    Message {
        role: MessageRole::User,
        content: content.to_owned(),
    }
}

fn request(max_units: u64, max_prompt_units: u64) -> BridgeInferenceRequest {
    BridgeInferenceRequest {
        messages: vec![user("hello")],
        max_units,
        max_prompt_units,
    }
}

/// Creates a task, issues its inference grant, and starts its run. Returns the lane of the run,
/// which the test keeps so that the run stays open.
async fn running(h: &Harness, lanes: &LaneWorkspace, n: u32) -> Lane {
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(
            &principal(ISSUER),
            &task_id(n),
            inference_grant_request(n, n, TOKENS),
        )
        .await
        .expect("the inference grant is issued");
    h.runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    lanes.take_lane()
}

fn ledger_of(h: &Harness, n: u32) -> Ledger {
    let grant_id = id(&format!("grt_{:032x}", 0x200 + n));
    h.admin
        .read(|tx| tx.get_ledger_versioned(&id(ORG), &grant_id))
        .expect("the ledger reads")
        .expect("the ledger is stored")
        .ledger
}

fn rows(h: &Harness, state: InferenceState) -> Vec<InferenceRequestRow> {
    h.admin
        .read(|tx| tx.list_inference_in_state(state))
        .expect("the inference rows read")
}

fn no_inference_rows(h: &Harness) -> bool {
    [
        InferenceState::Reserved,
        InferenceState::Unknown,
        InferenceState::Settled,
    ]
    .into_iter()
    .all(|state| rows(h, state).is_empty())
}

fn completion(prompt: u64, completion: u64) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({
            "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion},
        }))
        .expect("the body serializes"),
    }
}

/// Builds the chat-completion adapter over a scripted transport, and returns the transport too.
fn openai(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> (Arc<dyn InferenceAdapter>, Arc<ScriptedTransport>) {
    let transport = Arc::new(ScriptedTransport::new(script));
    let config = InferenceConfig {
        endpoint_ref: "inference/local-1".to_owned(),
        origin: Origin::parse("https://inference.example.com").expect("the origin parses"),
        credential_ref: "inference-token".to_owned(),
        timeout_ms: 10_000,
    };
    let shared: Arc<dyn HttpTransport> = transport.clone();
    let adapter = OpenAiInference::new(config, Some(shared)).expect("the adapter builds");
    (Arc::new(adapter), transport)
}

#[tokio::test]
async fn inference_without_a_running_task_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.runtime
        .create_task(&principal(ISSUER), create_request(1))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .request_inference(&task_id(1), 1, request(256, 56))
        .await
        .expect_err("a task that is not running refuses inference");
    assert_eq!(reason(error), ReasonCode::StaleStateVersion);
    assert!(no_inference_rows(&h));
}

#[tokio::test]
async fn inference_above_the_grant_tokens_is_budget_unavailable_and_reserves_nothing() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let _lane = running(&h, &lanes, 2).await;
    let error = h
        .runtime
        .request_inference(&task_id(2), 1, request(TOKENS + 1, 56))
        .await
        .expect_err("a request above the grant is refused");
    assert_eq!(reason(error), ReasonCode::BudgetUnavailable);
    assert!(no_inference_rows(&h));
    assert_eq!(ledger_of(&h, 2).reserved.get("tokens"), 0);
}

#[tokio::test]
async fn a_completed_request_settles_the_reported_units() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let _lane = running(&h, &lanes, 3).await;
    let answer = h
        .runtime
        .request_inference(&task_id(3), 1, request(256, 56))
        .await
        .expect("the request completes");
    assert_eq!(answer.text, "answered");
    assert_eq!(answer.prompt_units, 3);
    assert_eq!(answer.completion_units, 4);
    assert!(!answer.truncated);
    let settled = rows(&h, InferenceState::Settled);
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].inference_id, answer.inference_id);
    let ledger = ledger_of(&h, 3);
    assert_eq!(ledger.settled.get("tokens"), 7);
    assert_eq!(ledger.reserved.get("tokens"), 0);
}

#[tokio::test]
async fn usage_above_the_reservation_is_recorded_as_overage() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let adapter: Arc<dyn InferenceAdapter> =
        Arc::new(FakeInference::new("inference/local-1", "over", 3, 4, false));
    let h = Harness::build(Setup {
        inference: Some(adapter),
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 4).await;
    let answer = h
        .runtime
        .request_inference(&task_id(4), 1, request(6, 5))
        .await
        .expect("the request completes");
    assert_eq!(answer.prompt_units + answer.completion_units, 7);
    let ledger = ledger_of(&h, 4);
    assert_eq!(ledger.settled.get("tokens"), 7, "the overage is recorded");
    assert_eq!(ledger.reserved.get("tokens"), 0);
}

#[tokio::test]
async fn a_transport_failure_leaves_the_reservation_held_and_the_row_unknown() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let (adapter, _transport) = openai(vec![Err(TransportError::Transport)]);
    let h = Harness::build(Setup {
        inference: Some(adapter),
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 5).await;
    let error = h
        .runtime
        .request_inference(&task_id(5), 1, request(256, 56))
        .await
        .expect_err("a transport failure is unknown");
    assert_eq!(reason(error), ReasonCode::OutcomeUnknown);
    assert_eq!(rows(&h, InferenceState::Unknown).len(), 1);
    assert!(rows(&h, InferenceState::Settled).is_empty());
    let ledger = ledger_of(&h, 5);
    assert_eq!(
        ledger.reserved.get("tokens"),
        256,
        "the reservation stays held"
    );
    assert_eq!(ledger.settled.get("tokens"), 0);
}

#[tokio::test]
async fn the_request_body_carries_max_tokens() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let (adapter, transport) = openai(vec![Ok(completion(3, 4))]);
    let h = Harness::build(Setup {
        inference: Some(adapter),
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 6).await;
    h.runtime
        .request_inference(&task_id(6), 1, request(256, 56))
        .await
        .expect("the request completes");
    let sent = transport.requests();
    assert_eq!(sent.len(), 1);
    let body: Value =
        serde_json::from_slice(sent[0].body.as_deref().expect("a body")).expect("JSON");
    assert_eq!(body["max_tokens"], json!(200));
}

#[tokio::test]
async fn a_prompt_bound_at_or_above_max_units_is_refused() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let _lane = running(&h, &lanes, 7).await;
    for (max_units, max_prompt_units) in [(256, 256), (256, 300), (2, 2), (2, 0)] {
        let error = h
            .runtime
            .request_inference(&task_id(7), 1, request(max_units, max_prompt_units))
            .await
            .expect_err("an invalid bound is refused");
        assert_eq!(reason(error), ReasonCode::InputAmbiguous);
    }
    let empty = BridgeInferenceRequest {
        messages: Vec::new(),
        max_units: 256,
        max_prompt_units: 56,
    };
    let error = h
        .runtime
        .request_inference(&task_id(7), 1, empty)
        .await
        .expect_err("an empty message list is refused");
    assert_eq!(reason(error), ReasonCode::InputAmbiguous);
    assert!(no_inference_rows(&h));
    assert_eq!(ledger_of(&h, 7).reserved.get("tokens"), 0);
}

#[tokio::test]
async fn a_prompt_longer_than_its_bound_is_refused_before_any_reservation() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        inference_message_overhead_units: 4,
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 9).await;
    // "hello" is five bytes. With one overhead unit for the message and one for the reply, the
    // prompt estimate is 5 + 4 + 4 = 13, which is above the bound of 12.
    let error = h
        .runtime
        .request_inference(&task_id(9), 1, request(256, 12))
        .await
        .expect_err("a prompt above its bound is refused");
    assert_eq!(reason(error), ReasonCode::BudgetUnavailable);
    assert!(no_inference_rows(&h));
    assert_eq!(ledger_of(&h, 9).reserved.get("tokens"), 0);
}

#[tokio::test]
async fn a_prompt_at_its_bound_is_accepted() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        inference_message_overhead_units: 4,
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 10).await;
    let answer = h
        .runtime
        .request_inference(&task_id(10), 1, request(256, 13))
        .await
        .expect("a prompt of exactly its bound is accepted");
    assert_eq!(answer.text, "answered");
}

#[tokio::test]
async fn the_evidence_holds_the_prompt_digest_and_no_message_text() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let _lane = running(&h, &lanes, 8).await;
    let messages = vec![
        Message {
            role: MessageRole::System,
            content: "SENTINEL-SYSTEM-7f3a".to_owned(),
        },
        Message {
            role: MessageRole::User,
            content: "SENTINEL-USER-9c1d".to_owned(),
        },
    ];
    h.runtime
        .request_inference(
            &task_id(8),
            1,
            BridgeInferenceRequest {
                messages,
                max_units: 256,
                max_prompt_units: 56,
            },
        )
        .await
        .expect("the request completes");
    let prompt = canonical::bytes(&json!({
        "domain": "task-runtime.inference-prompt",
        "messages": [
            {"role": "system", "content": "SENTINEL-SYSTEM-7f3a"},
            {"role": "user", "content": "SENTINEL-USER-9c1d"},
        ],
    }))
    .expect("the prompt canonicalizes");
    let expected = Digest::sha256(&prompt).to_string();
    let rows = h.admin.evidence_walk(0).expect("the chain reads");
    assert!(rows.iter().all(|row| {
        row.entry
            .details
            .as_ref()
            .map(|details| !details.as_value().to_string().contains("SENTINEL"))
            .unwrap_or(true)
    }));
    let requested = rows
        .iter()
        .find(|row| row.entry.kind == "inference.requested")
        .expect("the request is recorded");
    let details = requested
        .entry
        .details
        .as_ref()
        .expect("the details are stored");
    assert_eq!(details.as_value()["context_digest"], json!(expected));
}

// ---------------------------------------------------------------------------------------------
// The settlement of a request that is unknown.

/// A running task whose one inference request ended in an unknown outcome.
async fn unknown_request(n: u32) -> (Harness, Lane, InferenceRequestRow) {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let (adapter, _transport) = openai(vec![Err(TransportError::Transport)]);
    let h = Harness::build(Setup {
        inference: Some(adapter),
        ..lane_setup(&lanes)
    });
    let lane = running(&h, &lanes, n).await;
    h.runtime
        .request_inference(&task_id(n), 1, request(256, 56))
        .await
        .expect_err("a transport failure is unknown");
    let row = rows(&h, InferenceState::Unknown)
        .into_iter()
        .next()
        .expect("one request is unknown");
    (h, lane, row)
}

/// A known settlement that charges `tokens` and names every other reserved unit at zero.
fn charging(h: &Harness, row: &InferenceRequestRow, tokens: u64) -> Settlement {
    let reserved = h
        .admin
        .read(|tx| tx.get_reservation(&row.reservation_id))
        .expect("the reservation reads")
        .expect("the reservation is stored");
    let listed = serde_json::to_value(&reserved.reservation.values).expect("the units serialize");
    let named: Vec<(String, u64)> = listed
        .as_array()
        .expect("the units are a list")
        .iter()
        .map(|entry| {
            let unit = entry["unit"].as_str().expect("a unit name").to_owned();
            let amount = if unit == "tokens" { tokens } else { 0 };
            (unit, amount)
        })
        .collect();
    let borrowed: Vec<(&str, u64)> = named
        .iter()
        .map(|(unit, amount)| (unit.as_str(), *amount))
        .collect();
    Settlement::Known(units(&borrowed))
}

fn nothing_settled(h: &Harness, n: u32, row: &InferenceRequestRow) {
    assert_eq!(rows(h, InferenceState::Unknown), vec![row.clone()]);
    let ledger = ledger_of(h, n);
    assert_eq!(ledger.reserved.get("tokens"), 256);
    assert_eq!(ledger.settled.get("tokens"), 0);
}

#[tokio::test]
async fn a_reconciler_settles_an_unknown_request_with_a_known_amount() {
    let (h, _lane, row) = unknown_request(30).await;

    h.runtime
        .settle_unknown_inference(
            &principal(RECONCILER),
            &row.inference_id,
            charging(&h, &row, 40),
        )
        .await
        .expect("the request settles");

    let settled = rows(&h, InferenceState::Settled);
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].inference_id, row.inference_id);
    assert!(settled[0].settled_at.is_some());
    assert!(rows(&h, InferenceState::Unknown).is_empty());
    let ledger = ledger_of(&h, 30);
    assert_eq!(ledger.settled.get("tokens"), 40);
    assert_eq!(ledger.reserved.get("tokens"), 0);
    let entry = h
        .admin
        .evidence_walk(0)
        .expect("the chain walks")
        .into_iter()
        .rev()
        .find(|row| row.entry.kind == "inference.settled")
        .expect("the settlement is in the chain");
    assert_eq!(entry.entry.actor, format!("uid:{RECONCILER}"));
}

#[tokio::test]
async fn a_settlement_that_misses_a_reserved_unit_is_refused() {
    let (h, _lane, row) = unknown_request(31).await;

    let refusal = h
        .runtime
        .settle_unknown_inference(
            &principal(RECONCILER),
            &row.inference_id,
            Settlement::Known(units(&[("operations", 1)])),
        )
        .await
        .expect_err("the reserved unit is not named");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    nothing_settled(&h, 31, &row);
}

#[tokio::test]
async fn an_unknown_settlement_is_refused() {
    let (h, _lane, row) = unknown_request(32).await;

    let refusal = h
        .runtime
        .settle_unknown_inference(
            &principal(RECONCILER),
            &row.inference_id,
            Settlement::Unknown,
        )
        .await
        .expect_err("an unknown settlement settles nothing");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    nothing_settled(&h, 32, &row);
}

#[tokio::test]
async fn a_request_that_is_not_unknown_cannot_be_settled_this_way() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let _lane = running(&h, &lanes, 33).await;
    let answer = h
        .runtime
        .request_inference(&task_id(33), 1, request(256, 56))
        .await
        .expect("the request completes");
    let ledger = ledger_of(&h, 33);

    for inference_id in [
        answer.inference_id.clone(),
        id("inf_000000000000000000000000000000ff"),
    ] {
        let refusal = h
            .runtime
            .settle_unknown_inference(
                &principal(RECONCILER),
                &inference_id,
                Settlement::Known(units(&[("tokens", 1)])),
            )
            .await
            .expect_err("only an unknown request settles");
        assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    }

    assert_eq!(
        ledger_of(&h, 33).settled.get("tokens"),
        ledger.settled.get("tokens")
    );
}

#[tokio::test]
async fn only_a_reconciler_of_the_organization_settles_an_unknown_request() {
    let (h, _lane, row) = unknown_request(34).await;
    h.write_role_map(&role_map_with_other_org_reconciler());
    let known = || charging(&h, &row, 40);

    for (uid, code) in [
        (APPROVER, ReasonCode::AuthRoleDenied),
        (ISSUER, ReasonCode::AuthRoleDenied),
        (OTHER_ORG_RECONCILER, ReasonCode::AuthRoleDenied),
        (UNMAPPED, ReasonCode::AuthPeerUnmapped),
    ] {
        let refusal = h
            .runtime
            .settle_unknown_inference(&principal(uid), &row.inference_id, known())
            .await
            .expect_err("the caller may not settle");
        assert_eq!(refusal.reason_code, code, "{uid}");
    }

    nothing_settled(&h, 34, &row);
}

/// The calls that count each reading of the clock of a harness built with [`ticking`].
fn counting_reads(hook: &Hook) -> Arc<std::sync::atomic::AtomicUsize> {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // A hook runs once, so each reading re-arms it.
    fn arm(hook: &Hook, reads: &Arc<std::sync::atomic::AtomicUsize>) {
        let counted = Arc::clone(reads);
        hook.arm(1, move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
    arm(hook, &reads);
    reads
}

#[tokio::test]
async fn a_request_that_is_settled_is_refused_before_the_clock_is_read() {
    let hook = Arc::new(Hook::default());
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        clock_wrapper: Some(ticking(&hook)),
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 35).await;
    let answer = h
        .runtime
        .request_inference(&task_id(35), 1, request(256, 56))
        .await
        .expect("the request completes");
    let reads = counting_reads(&hook);

    let refusal = h
        .runtime
        .settle_unknown_inference(
            &principal(RECONCILER),
            &answer.inference_id,
            Settlement::Known(units(&[("tokens", 1)])),
        )
        .await
        .expect_err("a settled request is refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_request_that_is_reserved_is_refused_before_the_clock_is_read() {
    let hook = Arc::new(Hook::default());
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        inference: Some(Arc::new(HangingInference)),
        clock_wrapper: Some(ticking(&hook)),
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 36).await;
    let runtime = h.runtime.clone();
    let asking = tokio::spawn(async move {
        runtime
            .request_inference(&task_id(36), 1, request(256, 56))
            .await
    });
    let reserved = loop {
        if let Some(row) = rows(&h, InferenceState::Reserved).into_iter().next() {
            break row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    let reads = counting_reads(&hook);

    let refusal = h
        .runtime
        .settle_unknown_inference(
            &principal(RECONCILER),
            &reserved.inference_id,
            charging(&h, &reserved, 5),
        )
        .await
        .expect_err("a reserved request is refused");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(rows(&h, InferenceState::Reserved).len(), 1);
    asking.abort();
}

#[tokio::test]
async fn a_request_that_settles_between_the_read_and_the_commit_is_refused_and_charged_once() {
    let hook = Arc::new(Hook::default());
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let (adapter, _transport) = openai(vec![Err(TransportError::Transport)]);
    let h = Harness::build(Setup {
        inference: Some(adapter),
        clock_wrapper: Some(ticking(&hook)),
        ..lane_setup(&lanes)
    });
    let _lane = running(&h, &lanes, 37).await;
    h.runtime
        .request_inference(&task_id(37), 1, request(256, 56))
        .await
        .expect_err("a transport failure is unknown");
    let row = rows(&h, InferenceState::Unknown)
        .into_iter()
        .next()
        .expect("one request is unknown");
    // A second settlement runs, on its own thread, when the first one reads the clock.
    let other = h.runtime.clone();
    let inference_id = row.inference_id.clone();
    let settlement = charging(&h, &row, 40);
    hook.arm(1, move || {
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(other.settle_unknown_inference(
                    &principal(RECONCILER),
                    &inference_id,
                    settlement,
                ))
                .expect("the other settlement succeeds");
        })
        .join()
        .expect("the other settlement ends");
    });

    let refusal = h
        .runtime
        .settle_unknown_inference(
            &principal(RECONCILER),
            &row.inference_id,
            charging(&h, &row, 7),
        )
        .await
        .expect_err("the request settled in between");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(ledger_of(&h, 37).settled.get("tokens"), 40);
    let settlements = h
        .admin
        .evidence_walk(0)
        .expect("the chain walks")
        .iter()
        .filter(|row| row.entry.kind == "inference.settled")
        .count();
    assert_eq!(settlements, 1);
}
