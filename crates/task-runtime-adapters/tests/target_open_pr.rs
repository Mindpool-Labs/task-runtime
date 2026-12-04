//! Resolution, dispatch, and status query of the open-pull-request adapter.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::{
    as_transport, assert_bearer, id, reply, scripted, secret, ATTEMPT, HEAD, OPERATION, ORIGIN,
    OTHER_HEAD, TOKEN,
};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::config::OpenPrConfig;
use task_runtime_adapters::fakes::transport::ScriptedTransport;
use task_runtime_adapters::reference::target_open_pr::OpenPr;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, StatusResult, TargetStatus,
};
use task_runtime_adapters::transport::{HttpMethod, HttpResponse, Origin, TransportError};
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::records::BoundedValue;

const TITLE: &str = "Add the placement check";

fn config() -> OpenPrConfig {
    OpenPrConfig {
        origin: Origin::parse(ORIGIN).expect("fixture origin is valid"),
        timeout_ms: 10_000,
        credential_ref: "open-pr-token".to_owned(),
    }
}

fn adapter() -> OpenPr {
    OpenPr::new(config(), None).expect("fixture configuration is valid")
}

fn raw(repository: &str, source: &str, target: &str, head: &str, title: &str) -> Value {
    json!({
        "repository": repository,
        "source_branch": source,
        "target_branch": target,
        "head_revision": head,
        "title": title,
    })
}

fn standard_raw() -> Value {
    raw("group/project", "feature-1", "main", HEAD, TITLE)
}

fn with_member(name: &str, value: Value) -> Value {
    let mut object = standard_raw();
    object[name] = value;
    object
}

fn with_transport(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> (Arc<ScriptedTransport>, OpenPr) {
    let transport = scripted(script);
    let adapter = OpenPr::new(config(), as_transport(&transport)).expect("valid");
    (transport, adapter)
}

#[test]
fn open_pr_declares_its_id_version_and_capabilities() {
    let bare = adapter();
    assert_eq!(<OpenPr as ActionAdapter>::id(&bare), "open_pr");
    assert_eq!(<OpenPr as TargetStatus>::id(&bare), "open_pr");
    assert_eq!(bare.version(), "1");
    assert!(<OpenPr as ActionAdapter>::capabilities(&bare).has(Capability::ActionResolve));
    assert!(!<OpenPr as ActionAdapter>::capabilities(&bare).has(Capability::ActionDispatch));
    assert!(!<OpenPr as TargetStatus>::capabilities(&bare).has(Capability::TargetStatusQuery));

    let (_, wired) = with_transport(vec![]);
    assert!(<OpenPr as ActionAdapter>::capabilities(&wired).has(Capability::ActionDispatch));
    assert!(<OpenPr as TargetStatus>::capabilities(&wired).has(Capability::TargetStatusQuery));
}

#[test]
fn the_constructor_refuses_a_timeout_outside_the_range() {
    for timeout_ms in [0, 120_001] {
        let config = OpenPrConfig {
            timeout_ms,
            ..config()
        };
        assert_eq!(
            OpenPr::new(config, None).err(),
            Some(ReasonCode::InputAmbiguous)
        );
    }
}

#[test]
fn resolve_takes_exactly_the_five_members() {
    let adapter = adapter();
    let resolved = adapter
        .resolve(&standard_raw())
        .expect("the members resolve");
    assert_eq!(resolved.method, "open");
    assert!(resolved.display_safe);
    assert_eq!(
        resolved.normalized_target,
        format!("{ORIGIN}/group/project/open/feature-1/main")
    );
    let keys: Vec<&str> = resolved.parameters.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        vec![
            "repository",
            "source_branch",
            "target_branch",
            "head_revision",
            "title"
        ]
    );

    let mut extra = standard_raw();
    extra["draft"] = json!(true);
    assert_eq!(
        adapter.resolve(&extra),
        Err(ReasonCode::UnknownSecurityField)
    );

    for missing in [
        "repository",
        "source_branch",
        "target_branch",
        "head_revision",
        "title",
    ] {
        let mut value = standard_raw();
        value.as_object_mut().expect("object").remove(missing);
        assert_eq!(
            adapter.resolve(&value),
            Err(ReasonCode::InputAmbiguous),
            "missing {missing}"
        );
    }
    assert_eq!(
        adapter.resolve(&json!("open")),
        Err(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        adapter.resolve(&with_member("title", json!(7))),
        Err(ReasonCode::InputAmbiguous)
    );
}

#[test]
fn resolve_refuses_a_branch_that_is_unsafe() {
    let adapter = adapter();
    let refused = [
        raw("group/project", "", "main", HEAD, TITLE),
        raw("group/project", "feature-1", "../main", HEAD, TITLE),
        raw("group/project", "Feature", "main", HEAD, TITLE),
        raw("group/project", "feature-1", "main/x", HEAD, TITLE),
    ];
    for value in refused {
        assert_eq!(
            adapter.resolve(&value).err(),
            Some(ReasonCode::InputAmbiguous),
            "{value} must be refused"
        );
    }
}

#[test]
fn resolve_accepts_only_a_printable_ascii_title_of_one_to_two_hundred_bytes() {
    let adapter = adapter();
    let accepted = [
        "x".to_owned(),
        "a title with punctuation: (ok) [yes] #1 ~!@$%^&*".to_owned(),
        "t".repeat(200),
    ];
    for title in accepted {
        assert!(
            adapter
                .resolve(&raw("group/project", "feature-1", "main", HEAD, &title))
                .is_ok(),
            "{title:?} must resolve"
        );
    }
    let refused = [
        String::new(),
        "t".repeat(201),
        "line\nbreak".to_owned(),
        "tab\tinside".to_owned(),
        "caf\u{e9}".to_owned(),
        "bell\u{7}".to_owned(),
    ];
    for title in refused {
        assert_eq!(
            adapter
                .resolve(&raw("group/project", "feature-1", "main", HEAD, &title))
                .err(),
            Some(ReasonCode::InputAmbiguous),
            "{title:?} must be refused"
        );
    }
}

#[test]
fn resolve_refuses_a_repository_or_revision_the_contract_forbids() {
    let adapter = adapter();
    assert_eq!(
        adapter
            .resolve(&raw("group/..", "feature-1", "main", HEAD, TITLE))
            .err(),
        Some(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        adapter
            .resolve(&raw("group/project", "feature-1", "main", "XYZ", TITLE))
            .err(),
        Some(ReasonCode::InputAmbiguous)
    );
}

#[tokio::test]
async fn dispatch_sends_one_exact_request() {
    let body = format!(r#"{{"opened": true, "change_number": 17, "head_revision": "{HEAD}"}}"#);
    let (transport, adapter) = with_transport(vec![reply(201, &body)]);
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
    assert_eq!(request.path, "/repos/group/project/changes");
    assert_bearer(request, TOKEN);
    assert_eq!(
        request.headers,
        vec![
            ("Idempotency-Key".to_owned(), OPERATION.to_owned()),
            ("Attempt-Id".to_owned(), ATTEMPT.to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ]
    );
    let expected_body = format!(
        r#"{{"head_revision":"{HEAD}","operation_id":"{OPERATION}","source_branch":"feature-1","target_branch":"main","title":"{TITLE}"}}"#
    );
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
    let opened = format!(r#"{{"opened": true, "change_number": 17, "head_revision": "{HEAD}"}}"#);
    let exists = r#"{"reason": "change_exists"}"#;

    let cases: Vec<Case<DispatchResult, DispatchError>> = vec![
        (
            vec![reply(201, &opened)],
            Ok(expected(
                &opened,
                AckState::Accepted,
                OutcomeState::Succeeded,
                None,
                Some("17"),
                json!({"opened": true, "change_number": 17}),
            )),
        ),
        (
            vec![reply(409, exists)],
            Ok(expected(
                exists,
                AckState::Rejected,
                OutcomeState::Failed,
                Some(ReasonCode::TargetConflict),
                None,
                json!({"opened": false, "reason": "change_exists"}),
            )),
        ),
        (
            vec![reply(422, "invalid")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"invalid"),
            }),
        ),
    ];
    for (script, want) in cases {
        assert_eq!(dispatch_with(script).await, want);
    }

    let unknown = [
        reply(200, &opened),
        reply(500, "boom"),
        reply(409, r#"{"reason": "other"}"#),
        reply(
            201,
            &format!(r#"{{"opened": true, "change_number": 17, "head_revision": "{OTHER_HEAD}"}}"#),
        ),
        reply(
            201,
            &format!(r#"{{"opened": true, "change_number": 0, "head_revision": "{HEAD}"}}"#),
        ),
        reply(
            201,
            &format!(
                r#"{{"opened": true, "change_number": 9007199254740992, "head_revision": "{HEAD}"}}"#
            ),
        ),
        reply(
            201,
            &format!(r#"{{"opened": false, "change_number": 17, "head_revision": "{HEAD}"}}"#),
        ),
        reply(201, r#"{"opened": true, "change_number": 17}"#),
        reply(201, "not json"),
        reply(302, ""),
    ];
    for response in unknown {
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
    let (transport, adapter) = with_transport(vec![reply(201, "{}")]);
    let mut forged: ResolvedAction = adapter.resolve(&standard_raw()).expect("resolves");
    forged.normalized_target = "https://elsewhere.example.com/x".to_owned();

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

async fn query_with(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> Result<StatusResult, ReasonCode> {
    let (_, adapter) = with_transport(script);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    <OpenPr as TargetStatus>::query(&adapter, &resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
}

#[tokio::test]
async fn query_maps_each_operation_state_of_the_contract() {
    let opened =
        format!(r#"{{"operation": "opened", "change_number": 17, "head_revision": "{HEAD}"}}"#);
    let exists = r#"{"operation": "rejected", "reason": "change_exists"}"#;
    let denied = r#"{"operation": "rejected", "reason": "forbidden_target"}"#;
    let closed = r#"{"operation": "unknown", "closed": true}"#;

    let succeeded = query_with(vec![reply(200, &opened)])
        .await
        .expect("answers");
    assert_eq!(succeeded.outcome, OutcomeState::Succeeded);
    assert_eq!(succeeded.provider_action_id.as_deref(), Some("17"));

    let conflict = query_with(vec![reply(200, exists)]).await.expect("answers");
    assert_eq!(conflict.outcome, OutcomeState::Failed);
    assert_eq!(conflict.reason, Some(ReasonCode::TargetConflict));

    let denial = query_with(vec![reply(200, denied)]).await.expect("answers");
    assert_eq!(denial.outcome, OutcomeState::Failed);
    assert_eq!(denial.reason, Some(ReasonCode::TargetDenied));

    let known = query_with(vec![reply(200, closed)]).await.expect("answers");
    assert_eq!(known.outcome, OutcomeState::KnownNoEffect);
    assert_eq!(known.provider_action_id, None);

    let unavailable = [
        reply(200, r#"{"operation": "unknown"}"#),
        reply(200, r#"{"operation": "pending"}"#),
        reply(
            200,
            &format!(
                r#"{{"operation": "opened", "change_number": 17, "head_revision": "{OTHER_HEAD}"}}"#
            ),
        ),
        reply(200, r#"{"operation": "opened", "change_number": 17}"#),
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
}

#[tokio::test]
async fn query_sends_the_bearer_on_the_open_route_with_no_body() {
    let (transport, adapter) = with_transport(vec![reply(
        200,
        r#"{"operation": "unknown", "closed": true}"#,
    )]);
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");

    let answer = <OpenPr as TargetStatus>::query(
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
        format!("/repos/group/project/changes/open/{OPERATION}/attempts/{ATTEMPT}")
    );
    assert!(sent[0].headers.is_empty());
    assert_eq!(sent[0].body, None);
    assert_bearer(&sent[0], TOKEN);
}

#[tokio::test]
async fn query_refuses_an_action_it_did_not_resolve_and_sends_nothing() {
    let (transport, adapter) = with_transport(vec![reply(200, "{}")]);
    let mut forged = adapter.resolve(&standard_raw()).expect("resolves");
    forged.method = "merge".to_owned();

    let result =
        <OpenPr as TargetStatus>::query(&adapter, &forged, &id(OPERATION), &id(ATTEMPT), &secret())
            .await;

    assert_eq!(result, Err(ReasonCode::InputAmbiguous));
    assert!(transport.requests().is_empty());
}
