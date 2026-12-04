//! Resolution, dispatch, and status query of the push-branch adapter.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::{
    as_transport, assert_bearer, id, reply, scripted, secret, ATTEMPT, HEAD, OPERATION, ORIGIN,
    OTHER_HEAD, TOKEN,
};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::config::PushBranchConfig;
use task_runtime_adapters::fakes::transport::ScriptedTransport;
use task_runtime_adapters::reference::target_push_branch::PushBranch;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, StatusResult, TargetStatus,
};
use task_runtime_adapters::transport::{HttpMethod, HttpResponse, Origin, TransportError};
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::records::BoundedValue;

const BRANCH: &str = "release-1.2_x";

fn config() -> PushBranchConfig {
    PushBranchConfig {
        origin: Origin::parse(ORIGIN).expect("fixture origin is valid"),
        timeout_ms: 10_000,
        credential_ref: "push-branch-token".to_owned(),
    }
}

fn adapter() -> PushBranch {
    PushBranch::new(config(), None).expect("fixture configuration is valid")
}

fn raw(repository: &str, branch: &str, head: &str) -> Value {
    json!({
        "repository": repository,
        "branch": branch,
        "head_revision": head,
    })
}

fn standard_raw() -> Value {
    raw("group/project", BRANCH, HEAD)
}

fn with_member(name: &str, value: Value) -> Value {
    let mut object = standard_raw();
    object[name] = value;
    object
}

fn with_transport(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> (Arc<ScriptedTransport>, PushBranch) {
    let transport = scripted(script);
    let adapter = PushBranch::new(config(), as_transport(&transport)).expect("valid");
    (transport, adapter)
}

#[test]
fn push_branch_declares_its_id_version_and_capabilities() {
    let bare = adapter();
    assert_eq!(<PushBranch as ActionAdapter>::id(&bare), "push_branch");
    assert_eq!(<PushBranch as TargetStatus>::id(&bare), "push_branch");
    assert_eq!(bare.version(), "1");
    assert!(<PushBranch as ActionAdapter>::capabilities(&bare).has(Capability::ActionResolve));
    assert!(!<PushBranch as ActionAdapter>::capabilities(&bare).has(Capability::ActionDispatch));
    assert!(!<PushBranch as TargetStatus>::capabilities(&bare).has(Capability::TargetStatusQuery));

    let (_, wired) = with_transport(vec![]);
    assert!(<PushBranch as ActionAdapter>::capabilities(&wired).has(Capability::ActionDispatch));
    assert!(<PushBranch as TargetStatus>::capabilities(&wired).has(Capability::TargetStatusQuery));
}

#[test]
fn the_constructor_refuses_a_timeout_outside_the_range() {
    for timeout_ms in [0, 120_001] {
        let config = PushBranchConfig {
            timeout_ms,
            ..config()
        };
        assert_eq!(
            PushBranch::new(config, None).err(),
            Some(ReasonCode::InputAmbiguous)
        );
    }
    let at_edge = PushBranchConfig {
        timeout_ms: 120_000,
        ..config()
    };
    assert!(PushBranch::new(at_edge, None).is_ok());
}

#[test]
fn resolve_takes_exactly_the_three_members() {
    let adapter = adapter();
    let resolved = adapter
        .resolve(&standard_raw())
        .expect("the members resolve");
    assert_eq!(resolved.method, "push");
    assert!(resolved.display_safe);
    assert_eq!(
        resolved.normalized_target,
        format!("{ORIGIN}/group/project/branches/{BRANCH}")
    );
    let keys: Vec<&str> = resolved.parameters.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["repository", "branch", "head_revision"]);

    let mut extra = standard_raw();
    extra["force"] = json!(true);
    assert_eq!(
        adapter.resolve(&extra),
        Err(ReasonCode::UnknownSecurityField)
    );

    for missing in ["repository", "branch", "head_revision"] {
        let mut value = standard_raw();
        value.as_object_mut().expect("object").remove(missing);
        assert_eq!(
            adapter.resolve(&value),
            Err(ReasonCode::InputAmbiguous),
            "missing {missing}"
        );
    }
    assert_eq!(
        adapter.resolve(&json!("push")),
        Err(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        adapter.resolve(&with_member("branch", json!(7))),
        Err(ReasonCode::InputAmbiguous)
    );
}

#[test]
fn resolve_accepts_the_branch_names_the_contract_allows() {
    let adapter = adapter();
    let accepted = ["main", "a", "release-1.2_x", "x.y", &"b".repeat(100)];
    for branch in accepted {
        assert!(
            adapter.resolve(&raw("group/project", branch, HEAD)).is_ok(),
            "{branch} must resolve"
        );
    }
}

#[test]
fn resolve_refuses_a_branch_name_that_is_unsafe_or_malformed() {
    let adapter = adapter();
    let refused = [
        String::new(),
        "-leading".to_owned(),
        ".leading".to_owned(),
        "trailing.".to_owned(),
        "double..dot".to_owned(),
        "Upper".to_owned(),
        "with/slash".to_owned(),
        "with space".to_owned(),
        "semi;colon".to_owned(),
        "b".repeat(101),
    ];
    for branch in refused {
        assert_eq!(
            adapter.resolve(&raw("group/project", &branch, HEAD)).err(),
            Some(ReasonCode::InputAmbiguous),
            "{branch:?} must be refused"
        );
    }
}

#[test]
fn resolve_refuses_a_repository_or_revision_the_contract_forbids() {
    let adapter = adapter();
    assert_eq!(
        adapter.resolve(&raw("group/..", BRANCH, HEAD)).err(),
        Some(ReasonCode::InputAmbiguous)
    );
    let upper = HEAD.to_uppercase();
    assert_eq!(
        adapter.resolve(&raw("group/project", BRANCH, &upper)).err(),
        Some(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        adapter.resolve(&raw("group/project", BRANCH, "abc")).err(),
        Some(ReasonCode::InputAmbiguous)
    );
}

#[tokio::test]
async fn dispatch_sends_one_exact_request() {
    let body = format!(r#"{{"pushed": true, "head_revision": "{HEAD}"}}"#);
    let (transport, adapter) = with_transport(vec![reply(200, &body)]);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");

    let result = adapter
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await;
    assert!(result.is_ok(), "dispatch failed: {result:?}");

    let sent = transport.requests();
    assert_eq!(sent.len(), 1, "exactly one request is sent");
    let request = &sent[0];
    assert_eq!(request.method, HttpMethod::Post);
    assert_eq!(request.origin.as_str(), ORIGIN);
    assert_eq!(
        request.path,
        format!("/repos/group/project/branches/{BRANCH}/push")
    );
    assert_bearer(request, TOKEN);
    assert_eq!(
        request.headers,
        vec![
            ("Idempotency-Key".to_owned(), OPERATION.to_owned()),
            ("Attempt-Id".to_owned(), ATTEMPT.to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ]
    );
    let expected_body =
        format!(r#"{{"branch":"{BRANCH}","head_revision":"{HEAD}","operation_id":"{OPERATION}"}}"#);
    assert_eq!(request.body.as_deref(), Some(expected_body.as_bytes()));
    assert_eq!(request.timeout_ms, 10_000);
    assert_eq!(request.max_response_bytes, 65_536);
}

/// One scripted case: the responses to return, and the result that the call must give.
type Case<T, E> = (Vec<Result<HttpResponse, TransportError>>, Result<T, E>);

fn expected(
    body: &str,
    acknowledgement: AckState,
    outcome: OutcomeState,
    reason: Option<ReasonCode>,
    provider: Option<&str>,
    bounded: Value,
) -> DispatchResult {
    DispatchResult {
        acknowledgement,
        outcome,
        reason,
        provider_action_id: provider.map(str::to_owned),
        response_digest: Digest::sha256(body.as_bytes()),
        bounded_result: BoundedValue::new(bounded).expect("fixture result is bounded"),
        usage: None,
    }
}

async fn dispatch_with(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> Result<DispatchResult, DispatchError> {
    let (_, adapter) = with_transport(script);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    adapter
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
}

#[tokio::test]
async fn dispatch_maps_each_response_of_the_contract() {
    let pushed = format!(r#"{{"pushed": true, "head_revision": "{HEAD}"}}"#);
    let moved = r#"{"reason": "branch_moved"}"#;
    let pushed_other = format!(r#"{{"pushed": true, "head_revision": "{OTHER_HEAD}"}}"#);

    let cases: Vec<Case<DispatchResult, DispatchError>> = vec![
        (
            vec![reply(200, &pushed)],
            Ok(expected(
                &pushed,
                AckState::Accepted,
                OutcomeState::Succeeded,
                None,
                Some(HEAD),
                json!({"pushed": true, "head_revision": HEAD}),
            )),
        ),
        (
            vec![reply(409, moved)],
            Ok(expected(
                moved,
                AckState::Rejected,
                OutcomeState::Failed,
                Some(ReasonCode::TargetConflict),
                None,
                json!({"pushed": false, "reason": "branch_moved"}),
            )),
        ),
        (
            vec![reply(403, "forbidden")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"forbidden"),
            }),
        ),
    ];
    for (script, want) in cases {
        assert_eq!(dispatch_with(script).await, want);
    }

    let unknown_status = [
        reply(500, "boom"),
        reply(409, r#"{"reason": "other"}"#),
        reply(200, &pushed_other),
        reply(
            200,
            r#"{"pushed": false, "head_revision": "0123456789abcdef0123456789abcdef01234567"}"#,
        ),
        reply(200, r#"{"pushed": true}"#),
        reply(200, "not json"),
        reply(302, ""),
    ];
    for response in unknown_status {
        assert_eq!(
            dispatch_with(vec![response.clone()]).await,
            Err(DispatchError::Transport),
            "{response:?} must be unknown"
        );
    }
}

#[tokio::test]
async fn every_refusal_status_is_a_definite_rejection_with_its_digest() {
    for status in [400_u16, 401, 403, 404, 422] {
        assert_eq!(
            dispatch_with(vec![reply(status, "refused")]).await,
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"refused"),
            }),
            "status {status} must be a refusal"
        );
    }
}

#[tokio::test]
async fn a_transport_failure_is_reported_as_unknown_or_timeout() {
    assert_eq!(
        dispatch_with(vec![Err(TransportError::Transport)]).await,
        Err(DispatchError::Transport)
    );
    assert_eq!(
        dispatch_with(vec![Err(TransportError::Timeout)]).await,
        Err(DispatchError::Timeout)
    );
}

#[tokio::test]
async fn dispatch_refuses_an_action_it_did_not_resolve_and_sends_nothing() {
    let (transport, adapter) = with_transport(vec![reply(200, "{}")]);
    let mut forged: ResolvedAction = adapter.resolve(&standard_raw()).expect("resolves");
    forged.method = "merge".to_owned();

    let result = adapter
        .dispatch(&forged, &id(OPERATION), &id(ATTEMPT), &secret())
        .await;

    assert_eq!(
        result,
        Err(DispatchError::NotSent(ReasonCode::InputAmbiguous))
    );
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn an_adapter_without_a_transport_sends_nothing() {
    let adapter = adapter();
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");

    let result = adapter
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await;

    assert_eq!(
        result,
        Err(DispatchError::NotSent(ReasonCode::DependencyUnavailable))
    );
}

#[tokio::test]
async fn a_credential_that_is_not_visible_ascii_is_not_sent() {
    let (transport, adapter) = with_transport(vec![reply(200, "{}")]);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    let spaced = task_runtime_adapters::traits::Secret::new(b"a b".to_vec());

    let result = adapter
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &spaced)
        .await;

    assert_eq!(
        result,
        Err(DispatchError::NotSent(
            ReasonCode::TargetAuthorizationUnavailable
        ))
    );
    assert!(transport.requests().is_empty());
}

async fn query_with(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> Result<StatusResult, ReasonCode> {
    let (_, adapter) = with_transport(script);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    <PushBranch as TargetStatus>::query(
        &adapter,
        &resolved,
        &id(OPERATION),
        &id(ATTEMPT),
        &secret(),
    )
    .await
}

fn status_body(body: &str) -> StatusResult {
    StatusResult {
        outcome: OutcomeState::Succeeded,
        reason: None,
        provider_action_id: None,
        response_digest: Digest::sha256(body.as_bytes()),
    }
}

#[tokio::test]
async fn query_maps_each_operation_state_of_the_contract() {
    let pushed = format!(r#"{{"operation": "pushed", "head_revision": "{HEAD}"}}"#);
    let moved = r#"{"operation": "rejected", "reason": "branch_moved"}"#;
    let denied = r#"{"operation": "rejected", "reason": "forbidden_branch"}"#;
    let closed = r#"{"operation": "unknown", "closed": true}"#;

    let succeeded = query_with(vec![reply(200, &pushed)])
        .await
        .expect("answers");
    assert_eq!(succeeded.outcome, OutcomeState::Succeeded);
    assert_eq!(succeeded.provider_action_id.as_deref(), Some(HEAD));
    assert_eq!(
        succeeded.response_digest,
        status_body(&pushed).response_digest
    );

    let conflict = query_with(vec![reply(200, moved)]).await.expect("answers");
    assert_eq!(conflict.outcome, OutcomeState::Failed);
    assert_eq!(conflict.reason, Some(ReasonCode::TargetConflict));

    let denial = query_with(vec![reply(200, denied)]).await.expect("answers");
    assert_eq!(denial.outcome, OutcomeState::Failed);
    assert_eq!(denial.reason, Some(ReasonCode::TargetDenied));

    let known = query_with(vec![reply(200, closed)]).await.expect("answers");
    assert_eq!(known.outcome, OutcomeState::KnownNoEffect);
    assert_eq!(known.reason, None);

    let unavailable = [
        reply(200, r#"{"operation": "unknown"}"#),
        reply(200, r#"{"operation": "pending"}"#),
        reply(200, r#"{"operation": "pushed"}"#),
        reply(
            200,
            &format!(r#"{{"operation": "pushed", "head_revision": "{OTHER_HEAD}"}}"#),
        ),
        reply(200, r#"{"operation": "rejected"}"#),
        reply(200, "not json"),
        reply(500, ""),
    ];
    for response in unavailable {
        assert_eq!(
            query_with(vec![response.clone()]).await,
            Err(ReasonCode::DependencyUnavailable),
            "{response:?} must be unavailable"
        );
    }

    for status in [401_u16, 403, 404] {
        assert_eq!(
            query_with(vec![reply(status, "")]).await,
            Err(ReasonCode::TargetDenied)
        );
    }
    assert_eq!(
        query_with(vec![Err(TransportError::Transport)]).await,
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn query_sends_the_bearer_on_the_attempt_route_with_no_body() {
    let (transport, adapter) = with_transport(vec![reply(
        200,
        r#"{"operation": "unknown", "closed": true}"#,
    )]);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");

    let answer = <PushBranch as TargetStatus>::query(
        &adapter,
        &resolved,
        &id(OPERATION),
        &id(ATTEMPT),
        &secret(),
    )
    .await
    .expect("answers");

    assert_eq!(answer.outcome, OutcomeState::KnownNoEffect);
    let sent = transport.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, HttpMethod::Get);
    assert_eq!(
        sent[0].path,
        format!("/repos/group/project/branches/{BRANCH}/push/{OPERATION}/attempts/{ATTEMPT}")
    );
    assert!(sent[0].headers.is_empty());
    assert_eq!(sent[0].body, None);
    assert_eq!(sent[0].max_response_bytes, 65_536);
    assert_bearer(&sent[0], TOKEN);
}

#[tokio::test]
async fn query_refuses_an_action_it_did_not_resolve_and_sends_nothing() {
    let (transport, adapter) = with_transport(vec![reply(200, "{}")]);
    let mut forged = adapter.resolve(&standard_raw()).expect("resolves");
    forged.normalized_target = "https://elsewhere.example.com/x".to_owned();

    let result = <PushBranch as TargetStatus>::query(
        &adapter,
        &forged,
        &id(OPERATION),
        &id(ATTEMPT),
        &secret(),
    )
    .await;

    assert_eq!(result, Err(ReasonCode::InputAmbiguous));
    assert!(transport.requests().is_empty());
}

#[test]
fn the_resolved_push_is_display_safe_and_carries_no_credential() {
    let adapter = adapter();
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");

    assert!(resolved.display_safe);
    let rendered = format!("{resolved:?}");
    assert!(!rendered.contains(TOKEN));
}
