//! The outbound edges: transport and credential handling, model requests, and the budget.

use super::super::harness::*;
use super::super::{ensure, refused, same, Ctx, Outcome};
use crate::fake_inference::FakeInference as InferenceStandIn;
use crate::fake_target::FakeTarget as TargetStandIn;
use crate::http::{Request, Response};
use crate::transport::{Exchange, MemoryTransport};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use task_runtime_adapters::config::InferenceConfig;
use task_runtime_adapters::fakes::inference::FakeInference;
use task_runtime_adapters::fakes::transport::ScriptedTransport;
use task_runtime_adapters::reference::inference_openai::OpenAiInference;
use task_runtime_adapters::reference::target_merge_change::MergeChange;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, InferenceAdapter, InferenceRequest, Message, MessageRole, Secret,
    TargetStatus,
};
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin,
};
use task_runtime_core::budget::{reserve, settle, Ledger, ReservationRequest, Settlement};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::ReservationDisposition;
use task_runtime_core::records::policy::BudgetMode;
use task_runtime_runtime::inference::BridgeInferenceRequest;
use task_runtime_runtime::tasks::GrantRequest;
use task_runtime_store::{InferenceRequestRow, InferenceState};

const OPERATION: &str = "op_0123456789abcdef0123456789abcdef";
const ATTEMPT: &str = "att_0123456789abcdef0123456789abcdef";

fn user(content: &str) -> Message {
    Message {
        role: MessageRole::User,
        content: content.to_owned(),
    }
}

fn bridge_request(max_units: u64, max_prompt_units: u64) -> BridgeInferenceRequest {
    BridgeInferenceRequest {
        messages: vec![user("hello")],
        max_units,
        max_prompt_units,
    }
}

fn inference_config(endpoint: &str) -> InferenceConfig {
    InferenceConfig {
        endpoint_ref: endpoint.to_owned(),
        origin: Origin::parse("https://inference.example.com").expect("an origin"),
        credential_ref: "inference-token".to_owned(),
        timeout_ms: 10_000,
    }
}

fn shared(transport: &Arc<MemoryTransport>) -> Option<Arc<dyn HttpTransport>> {
    let handle: Arc<dyn HttpTransport> = transport.clone();
    Some(handle)
}

fn scripted(transport: &Arc<ScriptedTransport>) -> Option<Arc<dyn HttpTransport>> {
    let handle: Arc<dyn HttpTransport> = transport.clone();
    Some(handle)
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

/// Fails unless the credential appears only in the `Authorization` header of each exchange.
fn credential_only_in_authorization(exchanges: &[Exchange], credential: &str) -> Outcome {
    ensure(!exchanges.is_empty(), "the adapter sent a request")?;
    let bearer = format!("Bearer {credential}");
    for exchange in exchanges {
        let mut authorization = 0;
        for (name, value) in &exchange.request.headers {
            if name.eq_ignore_ascii_case("authorization") {
                authorization += 1;
                same(value.as_str(), bearer.as_str(), "the authorization header")?;
            } else {
                ensure(
                    !value.contains(credential) && !name.contains(credential),
                    "the credential stays out of the other headers",
                )?;
            }
        }
        same(authorization, 1, "authorization headers per request")?;
        ensure(
            !String::from_utf8_lossy(&exchange.request.body).contains(credential),
            "the credential stays out of the body",
        )?;
        ensure(
            !exchange.request.path.contains(credential),
            "the credential stays out of the path",
        )?;
        ensure(
            !exchange.debug.contains(credential) && exchange.debug.contains("<redacted>"),
            "the debug form of the request redacts the credential",
        )?;
    }
    Ok(String::new())
}

/// CONF-012: origins, redirects, forged headers, credential form, credential leakage, and response
/// bounds are refused or contained at the transport edge.
pub async fn conf_012(_ctx: Arc<Ctx>) -> Outcome {
    for text in [
        "http://changes.example.com",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://192.168.1.10",
        "https://169.254.169.254",
        "https://[::1]",
        "https://[fd00::1]",
        "https://2130706433",
        "https://0x7f000001",
        "https://changes.example.com:8443",
        "https://changes.example.com/path",
        "https://changes.example.com?query",
        "https://user@changes.example.com",
        "https://Changes.example.com",
        "https://changes.example.com.",
        "https:// changes.example.com",
    ] {
        same(
            Origin::parse(text),
            Err(ReasonCode::InputAmbiguous),
            &format!("the origin {text}"),
        )?;
    }
    same(
        Origin::parse("https://changes.example.com:443").map(|origin| origin.as_str().to_owned()),
        Ok("https://changes.example.com".to_owned()),
        "the default port is dropped",
    )?;

    let origin = Origin::parse("https://changes.example.com").expect("an origin");
    for name in ["Authorization", "authorization", "AUTHORIZATION"] {
        let forged = HttpRequest::new(HttpMethod::Get, origin.clone(), "/".to_owned(), None, 1, 1)
            .with_header(name, "Bearer forged");
        ensure(
            matches!(forged, Err(ReasonCode::InputAmbiguous)),
            &format!("the forged header {name} is refused"),
        )?;
    }

    // The merge adapter against the stand-in target, through the in-memory transport.
    let target = Arc::new(TargetStandIn::new(CREDENTIAL_VALUE));
    let handler_target = Arc::clone(&target);
    let transport = MemoryTransport::new(Arc::new(move |request: &Request| -> Response {
        handler_target.handle(request)
    }));
    let adapter =
        MergeChange::new(merge_config(), shared(&transport)).map_err(|e| format!("{e:?}"))?;
    let resolved =
        ActionAdapter::resolve(&adapter, &merge_action(42)).map_err(|e| format!("{e:?}"))?;
    let credential = Secret::new(CREDENTIAL_VALUE.as_bytes().to_vec());
    let merged = adapter
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &credential)
        .await
        .map_err(|e| format!("the merge through the stand-in: {e:?}"))?;
    same(target.effects(), 1, "effects after one merge")?;
    ensure(
        merged.provider_action_id.is_some() || merged.bounded_result.as_value().is_object(),
        "the merge answer is mapped",
    )?;
    let status = adapter
        .query(&resolved, &id(OPERATION), &id(ATTEMPT), &credential)
        .await
        .map_err(|e| format!("the status query: {e:?}"))?;
    ensure(
        status.provider_action_id.is_some(),
        "the status names the merge revision",
    )?;
    let exchanges = transport.exchanges();
    same(exchanges.len(), 2, "requests sent")?;
    credential_only_in_authorization(&exchanges, CREDENTIAL_VALUE)?;
    for exchange in &exchanges {
        same(
            exchange.max_response_bytes,
            65_536,
            "the merge response bound",
        )?;
    }

    // A wrong credential is a refusal of the target, and nothing runs.
    let wrong = Secret::new(b"another-credential".to_vec());
    let other = id("op_0123456789abcdef0123456789abcde0");
    let denied = adapter
        .dispatch(&resolved, &other, &id(ATTEMPT), &wrong)
        .await;
    ensure(
        matches!(denied, Err(DispatchError::Rejected { .. })),
        &format!("a wrong credential is a refusal: {denied:?}"),
    )?;
    same(target.effects(), 1, "effects after the wrong credential")?;

    // A credential that is not visible ASCII is refused before any request.
    for bad in [
        &b""[..],
        b"two words",
        b"line\nbreak",
        b"tab\tvalue",
        b"\x7f",
    ] {
        let before = transport.exchanges().len();
        let refused_send = adapter
            .dispatch(&resolved, &other, &id(ATTEMPT), &Secret::new(bad.to_vec()))
            .await;
        same(
            refused_send,
            Err(DispatchError::NotSent(
                ReasonCode::TargetAuthorizationUnavailable,
            )),
            "a credential that is not visible ASCII",
        )?;
        same(
            transport.exchanges().len(),
            before,
            "requests after the refusal",
        )?;
    }

    // A redirect is never followed: the dispatch is unknown and the status is unavailable.
    for code in [301_u16, 302, 303, 307, 308] {
        let redirect = || {
            Ok(HttpResponse {
                reconnect_sync: false,
                status: code,
                body: b"{\"location\":\"https://elsewhere.example.com/\"}".to_vec(),
            })
        };
        let script = Arc::new(ScriptedTransport::new(vec![redirect(), redirect()]));
        let adapter =
            MergeChange::new(merge_config(), scripted(&script)).map_err(|e| format!("{e:?}"))?;
        same(
            adapter
                .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &credential)
                .await
                .map(|_| ()),
            Err(DispatchError::Transport),
            &format!("the dispatch answered with {code}"),
        )?;
        same(
            adapter
                .query(&resolved, &id(OPERATION), &id(ATTEMPT), &credential)
                .await
                .map(|_| ()),
            Err(ReasonCode::DependencyUnavailable),
            &format!("the status answered with {code}"),
        )?;
        same(
            script.requests().len(),
            2,
            "one request each, no redirect followed",
        )?;
    }

    // A response above the bound is not read, so the dispatch is unknown.
    let large = MemoryTransport::new(Arc::new(|_: &Request| Response {
        status: 200,
        body: vec![b' '; 65_537],
    }));
    let adapter = MergeChange::new(merge_config(), shared(&large)).map_err(|e| format!("{e:?}"))?;
    same(
        adapter
            .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &credential)
            .await
            .map(|_| ()),
        Err(DispatchError::Transport),
        "a response above the bound",
    )?;

    // The inference adapter against the stand-in endpoint.
    let endpoint = Arc::new(InferenceStandIn::new(INFERENCE_VALUE));
    let handler_endpoint = Arc::clone(&endpoint);
    let transport = MemoryTransport::new(Arc::new(move |request: &Request| -> Response {
        handler_endpoint.handle(request)
    }));
    let inference = OpenAiInference::new(inference_config("inference/local-1"), shared(&transport))
        .map_err(|e| format!("{e:?}"))?;
    let request = InferenceRequest {
        endpoint_ref: "inference/local-1".to_owned(),
        model_ref: "model/local-1".to_owned(),
        messages: vec![user("hello")],
        max_units: 64,
        max_prompt_units: 16,
        context_digest: Digest::sha256(b"context"),
    };
    let inference_credential = Secret::new(INFERENCE_VALUE.as_bytes().to_vec());
    let completed = inference
        .complete(&request, &inference_credential)
        .await
        .map_err(|e| format!("the completion through the stand-in: {e:?}"))?;
    same(endpoint.completions(), 1, "completions")?;
    ensure(completed.prompt_units > 0, "the prompt units are reported")?;
    let exchanges = transport.exchanges();
    credential_only_in_authorization(&exchanges, INFERENCE_VALUE)?;
    same(
        exchanges
            .first()
            .map(|exchange| exchange.max_response_bytes),
        Some(1_048_576),
        "the inference response bound",
    )?;
    let elsewhere = InferenceRequest {
        endpoint_ref: "inference/other".to_owned(),
        ..request
    };
    same(
        inference
            .complete(&elsewhere, &inference_credential)
            .await
            .map(|_| ()),
        Err(DispatchError::NotSent(ReasonCode::InputAmbiguous)),
        "a request for another endpoint",
    )?;
    same(
        transport.exchanges().len(),
        1,
        "requests after the endpoint refusal",
    )?;

    Ok("16 origins, 3 forged headers, 5 credential forms, 5 redirect codes, the response bound, and credential containment on both adapters hold; destination resolution is a transport duty this repository does not ship".to_owned())
}

/// CONF-013: a model request needs a running task of the current epoch, an inference grant, a
/// placement, an allowed endpoint, a context digest, and a reservation.
pub async fn conf_013(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), ctx.fixtures.create_request(1))
        .await
        .map_err(|e| format!("{e:?}"))?;
    refused(
        h.runtime
            .request_inference(&task_id(1), 1, bridge_request(256, 56))
            .await,
        ReasonCode::StaleStateVersion,
        "a task that is not running",
    )?;
    ensure(
        no_inference_rows(&h),
        "no row for a task that is not running",
    )?;

    let _merge_only = h.started(2).await;
    let without_grant = h
        .runtime
        .request_inference(&task_id(2), 1, bridge_request(256, 56))
        .await;
    ensure(
        without_grant.is_err(),
        "a task without an inference grant is refused",
    )?;
    ensure(no_inference_rows(&h), "no row without an inference grant")?;

    let _running = h.started_with(3, inference_grant_request(3, 3, 1000)).await;
    refused(
        h.runtime
            .request_inference(&task_id(3), 2, bridge_request(256, 56))
            .await,
        ReasonCode::StaleStateVersion,
        "a request for another run epoch",
    )?;
    ensure(no_inference_rows(&h), "no row for another run epoch")?;
    refused(
        h.runtime
            .request_inference(&task_id(3), 1, bridge_request(256, 256))
            .await,
        ReasonCode::InputAmbiguous,
        "a prompt bound at the total bound",
    )?;
    let answer = h
        .runtime
        .request_inference(&task_id(3), 1, bridge_request(256, 56))
        .await
        .map_err(|e| format!("the request: {e:?}"))?;
    let settled = rows(&h, InferenceState::Settled);
    same(settled.len(), 1, "settled rows")?;
    let row = &settled[0];
    same(&row.inference_id, &answer.inference_id, "the settled row")?;
    same(
        row.endpoint_ref.as_str(),
        "inference/local-1",
        "the endpoint",
    )?;
    same(row.model_ref.as_str(), "model/local-1", "the model")?;
    same(row.run_epoch, 1, "the run epoch")?;
    let prompt = canonical::bytes(&json!({
        "domain": "task-runtime.inference-prompt",
        "messages": [{"role": "user", "content": "hello"}],
    }))
    .map_err(|e| format!("{e:?}"))?;
    same(
        &row.context_digest,
        &Digest::sha256(&prompt),
        "the context digest",
    )?;
    let reservation = h
        .admin
        .read(|tx| tx.get_reservation(&row.reservation_id))
        .map_err(|e| format!("{e:?}"))?;
    ensure(reservation.is_some(), "the reservation is stored")?;
    let placed = h
        .evidence_kinds()
        .iter()
        .any(|(kind, _)| kind.starts_with("placement"));
    ensure(placed, "the placement decision is recorded")?;

    // An adapter that serves another endpoint refuses the placement, and nothing is sent.
    let endpoint = Arc::new(InferenceStandIn::new(INFERENCE_VALUE));
    let handler_endpoint = Arc::clone(&endpoint);
    let transport = MemoryTransport::new(Arc::new(move |request: &Request| -> Response {
        handler_endpoint.handle(request)
    }));
    let other: Arc<dyn InferenceAdapter> = Arc::new(
        OpenAiInference::new(inference_config("inference/other"), shared(&transport))
            .map_err(|e| format!("{e:?}"))?,
    );
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            inference: Some(other),
            ..Setup::default()
        },
    );
    let _running = h.started_with(4, inference_grant_request(4, 4, 1000)).await;
    let refused_endpoint = h
        .runtime
        .request_inference(&task_id(4), 1, bridge_request(256, 56))
        .await;
    ensure(
        refused_endpoint.is_err(),
        "an endpoint outside the placement is refused",
    )?;
    same(
        transport.exchanges().len(),
        0,
        "requests to the other endpoint",
    )?;
    same(
        endpoint.completions(),
        0,
        "completions at the other endpoint",
    )?;
    Ok("the task state, the run epoch, the inference grant, the bounds, the placement, the endpoint, the context digest, and the reservation are each required".to_owned())
}

fn tokens_only(n: u32) -> GrantRequest {
    GrantRequest {
        budget_limits: units(&[("tokens", 1000)]),
        ..grant_request(n, n)
    }
}

/// CONF-014: a hard cap that cannot be enforced is refused, concurrent reservations stay inside the
/// grant, estimate mode needs its opt-in, and usage above a reservation is recorded as overage.
pub async fn conf_014(ctx: Arc<Ctx>) -> Outcome {
    let empty = units(&[]);
    let ledger = Ledger {
        limits: units(&[("operations", 2), ("tokens", 100)]),
        reserved: empty.clone(),
        settled: empty,
    };
    let request = |mode, enforceable_bound, estimate_opted_in, tokens| ReservationRequest {
        mode,
        values: units(&[("operations", 1), ("tokens", tokens)]),
        enforceable_bound,
        estimate_opted_in,
    };
    same(
        reserve(&ledger, &request(BudgetMode::HardCap, false, false, 10)).map(|_| ()),
        Err(ReasonCode::UsageBoundUnenforceable),
        "a hard cap the provider cannot enforce",
    )?;
    same(
        reserve(&ledger, &request(BudgetMode::Estimate, true, false, 10)).map(|_| ()),
        Err(ReasonCode::BudgetUnavailable),
        "estimate mode without its opt-in",
    )?;
    same(
        reserve(&ledger, &request(BudgetMode::HardCap, true, false, 101)).map(|_| ()),
        Err(ReasonCode::BudgetUnavailable),
        "a hard cap above the limit",
    )?;
    let (after, maximum) = reserve(&ledger, &request(BudgetMode::HardCap, true, false, 60))
        .map_err(|e| format!("{e:?}"))?;
    same(maximum.label, "maximum", "the hard-cap label")?;
    same(
        reserve(&after, &request(BudgetMode::HardCap, true, false, 60)).map(|_| ()),
        Err(ReasonCode::BudgetUnavailable),
        "a second reservation above what remains",
    )?;
    let (_, provisional) = reserve(&ledger, &request(BudgetMode::Estimate, true, true, 60))
        .map_err(|e| format!("{e:?}"))?;
    same(provisional.label, "provisional", "the estimate label")?;

    // The runtime: a hard cap over a grant that limits no operation records no intent.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started_with(1, tokens_only(1)).await;
    let attempt = h.approved(1, 42, "").await;
    refused(
        h.dispatch(&attempt).await,
        ReasonCode::UsageBoundUnenforceable,
        "a hard cap the grant cannot enforce",
    )?;
    ensure(h.reservation(&attempt).is_none(), "nothing is reserved")?;
    same(h.target.sent(), 0, "sends without an enforceable bound")?;

    // A hard-cap dispatch is labelled maximum, and an estimate dispatch provisional.
    let _run = h.started(2).await;
    let attempt = h.approved(2, 42, "").await;
    h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(
        h.reservation(&attempt)
            .map(|stored| stored.reservation.label),
        Some("maximum"),
        "the runtime hard-cap label",
    )?;
    let h = Harness::build(&ctx.fixtures, Setup::default());
    h.write_policy(estimate);
    let _run = h.started(3).await;
    let attempt = h.approved(3, 42, "").await;
    h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(
        h.reservation(&attempt)
            .map(|stored| stored.reservation.label),
        Some("provisional"),
        "the runtime estimate label",
    )?;

    // A request above the grant reserves nothing.
    let hanging = HangingInference::new();
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            inference: Some(Arc::clone(&hanging) as Arc<dyn InferenceAdapter>),
            ..Setup::default()
        },
    );
    let _running = h.started_with(4, inference_grant_request(4, 4, 1000)).await;
    refused(
        h.runtime
            .request_inference(&task_id(4), 1, bridge_request(1001, 56))
            .await,
        ReasonCode::BudgetUnavailable,
        "a request above the grant",
    )?;
    ensure(no_inference_rows(&h), "nothing is reserved above the grant")?;

    // Two requests in flight together cannot reserve more than the grant.
    let runtime = h.runtime.clone();
    let first = tokio::spawn(async move {
        let _ = runtime
            .request_inference(&task_id(4), 1, bridge_request(600, 56))
            .await;
    });
    let held = wait_until(|| {
        hanging.began.load(Ordering::SeqCst) == 1 && rows(&h, InferenceState::Reserved).len() == 1
    })
    .await;
    ensure(held, "the first request holds its reservation")?;
    refused(
        h.runtime
            .request_inference(&task_id(4), 1, bridge_request(600, 56))
            .await,
        ReasonCode::BudgetUnavailable,
        "a second request above what remains",
    )?;
    same(hanging.began.load(Ordering::SeqCst), 1, "completions begun")?;
    same(rows(&h, InferenceState::Reserved).len(), 1, "reserved rows")?;
    first.abort();

    // Usage above the reservation is settled in full and recorded as overage.
    let over: Arc<dyn InferenceAdapter> =
        Arc::new(FakeInference::new("inference/local-1", "over", 3, 4, false));
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            inference: Some(over),
            ..Setup::default()
        },
    );
    let _running = h.started_with(5, inference_grant_request(5, 5, 1000)).await;
    let answer = h
        .runtime
        .request_inference(&task_id(5), 1, bridge_request(6, 5))
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(
        answer.prompt_units + answer.completion_units,
        7,
        "reported units",
    )?;
    let grant = id(&format!("grt_{:032x}", 0x200 + 5));
    let stored = h
        .admin
        .read(|tx| tx.get_ledger_versioned(&id(ORG), &grant))
        .map_err(|e| format!("{e:?}"))?
        .ok_or("the ledger is stored")?;
    same(stored.ledger.settled.get("tokens"), 7, "settled tokens")?;
    same(stored.ledger.reserved.get("tokens"), 0, "reserved tokens")?;
    let settled = rows(&h, InferenceState::Settled);
    let row = settled.first().ok_or("the request is settled")?;
    let reservation = h
        .admin
        .read(|tx| tx.get_reservation(&row.reservation_id))
        .map_err(|e| format!("{e:?}"))?
        .ok_or("the reservation is stored")?;
    same(
        reservation.reservation.values.get("tokens"),
        6,
        "the reserved tokens",
    )?;
    same(
        reservation.settled.get("tokens"),
        7,
        "the tokens settled against the reservation, above it",
    )?;
    let (_, overage) = reserve(&ledger, &request(BudgetMode::HardCap, true, false, 6))
        .map_err(|e| format!("{e:?}"))?;
    let (reserved_ledger, _) = reserve(&ledger, &request(BudgetMode::HardCap, true, false, 6))
        .map_err(|e| format!("{e:?}"))?;
    let (_, disposition) = settle(
        &reserved_ledger,
        &overage,
        &Settlement::Known(units(&[("operations", 1), ("tokens", 7)])),
    )
    .map_err(|e| format!("{e:?}"))?;
    same(
        disposition,
        ReservationDisposition::Overage,
        "the disposition of usage above the reservation",
    )?;
    Ok("the core reservation rules, the runtime labels, the hard-cap refusal, the concurrent bound, and the overage settlement hold".to_owned())
}
