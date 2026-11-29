//! The chat-completion adapter: the request it builds, the units it counts, and the responses it
//! maps.

mod support;

use serde_json::{json, Value};
use support::{as_transport, assert_bearer, inference_config, reply, scripted, secret, TOKEN};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::reference::inference_openai::OpenAiInference;
use task_runtime_adapters::traits::{
    DispatchError, InferenceAdapter, InferenceRequest, InferenceResult, Message, MessageRole,
};
use task_runtime_adapters::transport::{HttpMethod, HttpResponse, TransportError};
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;

/// A request whose prompt bound is a quarter of the total, so the generated bound is the rest.
fn request(endpoint: &str, max_units: u64, messages: Vec<Message>) -> InferenceRequest {
    InferenceRequest {
        endpoint_ref: endpoint.to_owned(),
        model_ref: "model/local-1".to_owned(),
        messages,
        max_units,
        max_prompt_units: (max_units / 4).max(1),
        context_digest: Digest::sha256(b"context"),
    }
}

/// One scripted case: the responses to return, and the result that the call must give.
type Case<T, E> = (Vec<Result<HttpResponse, TransportError>>, Result<T, E>);

fn one_message() -> Vec<Message> {
    vec![Message {
        role: MessageRole::User,
        content: "hello".to_owned(),
    }]
}

/// A completion body with the given text, unit counts, and finish reason.
fn completion(text: &str, prompt: u64, generated: u64, finish: &str) -> String {
    format!(
        r#"{{"choices": [{{"message": {{"role": "assistant", "content": "{text}"}}, "finish_reason": "{finish}"}}], "usage": {{"prompt_tokens": {prompt}, "completion_tokens": {generated}, "total_tokens": {}}}}}"#,
        prompt + generated
    )
}

fn result(
    text: &str,
    prompt_units: u64,
    completion_units: u64,
    truncated: bool,
    body: &str,
) -> InferenceResult {
    InferenceResult {
        text: text.to_owned(),
        prompt_units,
        completion_units,
        truncated,
        response_digest: Digest::sha256(body.as_bytes()),
    }
}

#[tokio::test]
async fn an_adapter_without_a_transport_declares_and_sends_nothing() {
    let adapter = OpenAiInference::new(inference_config(), None).expect("valid configuration");
    assert!(!adapter.capabilities().has(Capability::InferenceComplete));
    let req = request("inference/local-1", 16, one_message());
    assert_eq!(
        adapter.complete(&req, &secret()).await,
        Err(DispatchError::NotSent(ReasonCode::DependencyUnavailable))
    );

    let transport = scripted(Vec::new());
    let with = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    assert!(with.capabilities().has(Capability::InferenceComplete));
}

#[tokio::test]
async fn completion_sends_only_the_bearer_and_content_type_and_maps_the_units() {
    let body = completion("hi there", 3, 9, "stop");
    let transport = scripted(vec![reply(200, &body)]);
    let adapter = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    let result_value = adapter
        .complete(&request("inference/local-1", 16, one_message()), &secret())
        .await;
    assert_eq!(result_value, Ok(result("hi there", 3, 9, false, &body)));

    let sent = transport.requests();
    assert_eq!(sent.len(), 1, "exactly one request is sent");
    let sent = &sent[0];
    assert_eq!(sent.method, HttpMethod::Post);
    assert_eq!(sent.origin.as_str(), "https://inference.example.com");
    assert_eq!(sent.path, "/v1/chat/completions");
    assert_bearer(sent, TOKEN);
    assert_eq!(
        sent.headers,
        vec![("Content-Type".to_owned(), "application/json".to_owned())]
    );
    let body: Value = serde_json::from_slice(sent.body.as_deref().expect("a body is sent"))
        .expect("the body is JSON");
    assert_eq!(
        body,
        json!({
            "model": "model/local-1",
            "messages": [{"role": "user", "content": "hello"}],
            "max_tokens": 12,
        }),
        "the generated bound is the total less the prompt bound"
    );
    assert_eq!(sent.timeout_ms, 60_000);
}

#[tokio::test]
async fn a_prompt_over_its_bound_is_still_returned() {
    let body = completion("long", 7, 2, "stop");
    let transport = scripted(vec![reply(200, &body)]);
    let adapter = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    let mut req = request("inference/local-1", 16, one_message());
    req.max_prompt_units = 2;
    assert_eq!(
        adapter.complete(&req, &secret()).await,
        Ok(result("long", 7, 2, false, &body))
    );
}

#[tokio::test]
async fn a_completion_that_hit_its_length_is_marked_truncated() {
    let body = completion("cut", 3, 12, "length");
    let transport = scripted(vec![reply(200, &body)]);
    let adapter = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    let result_value = adapter
        .complete(&request("inference/local-1", 16, one_message()), &secret())
        .await
        .expect("a truncated completion is still a result");
    assert!(result_value.truncated);
    assert_eq!(result_value.units_used(), 15);
}

#[test]
fn units_used_is_the_sum_of_prompt_and_completion_units() {
    let body = completion("x", 3, 9, "stop");
    assert_eq!(result("x", 3, 9, false, &body).units_used(), 12);
    let huge = result("x", u64::MAX, 1, false, &body);
    assert_eq!(huge.units_used(), u64::MAX, "the sum saturates");
}

async fn complete_with(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> Result<InferenceResult, DispatchError> {
    let transport = scripted(script);
    let adapter = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    adapter
        .complete(&request("inference/local-1", 16, one_message()), &secret())
        .await
}

#[tokio::test]
async fn completion_maps_refusals_and_unknown_outcomes() {
    let rejected = |body: &str| DispatchError::Rejected {
        reason: ReasonCode::TargetDenied,
        response_digest: Digest::sha256(body.as_bytes()),
    };
    let missing_finish = r#"{"choices": [{"message": {"role": "assistant", "content": "x"}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}"#;
    let cases: Vec<Case<InferenceResult, DispatchError>> = vec![
        (vec![reply(404, "")], Err(rejected(""))),
        (vec![reply(401, "")], Err(rejected(""))),
        (vec![reply(403, "")], Err(rejected(""))),
        (vec![reply(422, "")], Err(rejected(""))),
        (vec![reply(301, "")], Err(DispatchError::Transport)),
        (vec![reply(408, "")], Err(DispatchError::Transport)),
        (vec![reply(500, "")], Err(DispatchError::Transport)),
        (
            vec![reply(200, r#"{"choices": []}"#)],
            Err(DispatchError::Transport),
        ),
        (vec![reply(200, "not json")], Err(DispatchError::Transport)),
        (
            vec![reply(
                200,
                r#"{"choices": [{"message": {"role": "assistant", "content": "x"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1.0, "completion_tokens": 1, "total_tokens": 2}}"#,
            )],
            Err(DispatchError::Transport),
        ),
        (
            vec![reply(200, missing_finish)],
            Err(DispatchError::Transport),
        ),
        (
            vec![Err(TransportError::Timeout)],
            Err(DispatchError::Timeout),
        ),
        (
            vec![Err(TransportError::Transport)],
            Err(DispatchError::Transport),
        ),
    ];
    for (index, (script, want)) in cases.into_iter().enumerate() {
        assert_eq!(complete_with(script).await, want, "completion case {index}");
    }
}

#[tokio::test]
async fn a_completion_for_another_endpoint_is_refused() {
    let transport = scripted(Vec::new());
    let adapter = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    assert_eq!(
        adapter
            .complete(&request("inference/other", 16, one_message()), &secret())
            .await,
        Err(DispatchError::NotSent(ReasonCode::InputAmbiguous))
    );
    for (max_units, max_prompt, messages) in [
        (0, 1, one_message()),
        (9_007_199_254_740_992, 1, one_message()),
        (16, 0, one_message()),
        (16, 16, one_message()),
        (16, 17, one_message()),
        (16, 4, Vec::new()),
    ] {
        let mut req = request("inference/local-1", max_units, messages);
        req.max_prompt_units = max_prompt;
        assert_eq!(
            adapter.complete(&req, &secret()).await,
            Err(DispatchError::NotSent(ReasonCode::InputAmbiguous)),
            "max_units {max_units}, max_prompt_units {max_prompt}"
        );
    }
    assert!(transport.requests().is_empty(), "nothing is sent");
}

#[tokio::test]
async fn a_count_above_the_store_range_is_refused() {
    let limit = 9_007_199_254_740_991_u64;
    let transport = scripted(vec![
        reply(200, &completion("x", limit + 1, 1, "stop")),
        reply(200, &completion("x", 1, limit + 1, "stop")),
        reply(200, &completion("x", limit, 0, "stop")),
    ]);
    let adapter = OpenAiInference::new(inference_config(), as_transport(&transport))
        .expect("valid configuration");
    let req = request("inference/local-1", 16, one_message());
    assert_eq!(
        adapter.complete(&req, &secret()).await.err(),
        Some(DispatchError::Transport),
        "a prompt count above 2^53 - 1 is unknown"
    );
    assert_eq!(
        adapter.complete(&req, &secret()).await.err(),
        Some(DispatchError::Transport),
        "a completion count above 2^53 - 1 is unknown"
    );
    assert!(
        adapter.complete(&req, &secret()).await.is_ok(),
        "the largest stored count is accepted"
    );
}
