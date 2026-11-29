//! Resolution, dispatch, and status query of the merge-change adapter.

mod support;

use serde_json::{json, Map, Value};
use support::{
    as_transport, assert_bearer, id, merge_config, raw, reply, scripted, secret, standard_raw,
    ATTEMPT, HEAD, MERGE_REV, OPERATION, ORIGIN, OTHER_HEAD, TOKEN,
};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::reference::target_merge_change::MergeChange;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, StatusResult, TargetStatus,
};
use task_runtime_adapters::transport::{HttpMethod, HttpResponse, TransportError};
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::records::BoundedValue;
use task_runtime_core::schema::SchemaVersion;

/// One scripted case: the responses to return, and the result that the call must give.
type Case<T, E> = (Vec<Result<HttpResponse, TransportError>>, Result<T, E>);

fn adapter() -> MergeChange {
    MergeChange::new(merge_config(), None).expect("fixture configuration is valid")
}

fn with_member(name: &str, value: Value) -> Value {
    let mut object = standard_raw();
    object[name] = value;
    object
}

fn keys(action: &ResolvedAction) -> Vec<&str> {
    action.parameters.keys().map(String::as_str).collect()
}

#[test]
fn merge_change_declares_its_id_and_version() {
    let adapter = adapter();
    assert_eq!(<MergeChange as ActionAdapter>::id(&adapter), "merge_change");
    assert_eq!(<MergeChange as TargetStatus>::id(&adapter), "merge_change");
    assert_eq!(adapter.version(), "1");
}

#[test]
fn resolve_takes_exactly_the_four_members() {
    let adapter = adapter();
    let resolved = adapter
        .resolve(&standard_raw())
        .expect("the four members resolve");
    assert_eq!(resolved.method, "merge");

    let mut extra = standard_raw();
    extra["extra"] = json!(true);
    assert_eq!(
        adapter.resolve(&extra),
        Err(ReasonCode::UnknownSecurityField)
    );

    for missing in [
        "repository",
        "change_number",
        "head_revision",
        "merge_method",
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
        adapter.resolve(&json!("merge")),
        Err(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        adapter.resolve(&with_member("repository", json!(7))),
        Err(ReasonCode::InputAmbiguous)
    );
}

#[test]
fn resolve_refuses_a_repository_that_climbs_or_is_malformed() {
    let adapter = adapter();
    let accepted = [
        "group/project".to_owned(),
        "a/b/c/d".to_owned(),
        vec!["a".repeat(64); 3].join("/"),
    ];
    for repository in accepted {
        let value = raw(&repository, 42, HEAD, "merge");
        assert!(adapter.resolve(&value).is_ok(), "{repository} must resolve");
    }
    let refused = [
        "group/..".to_owned(),
        "group/./project".to_owned(),
        "..".to_owned(),
        ".".to_owned(),
        "group//project".to_owned(),
        "Group/project".to_owned(),
        "group/project/".to_owned(),
        "/group".to_owned(),
        "group/pro ject".to_owned(),
        "a/b/c/d/e".to_owned(),
        vec!["a".repeat(64); 4].join("/"),
        "a".repeat(65),
        String::new(),
    ];
    for repository in refused {
        let value = raw(&repository, 42, HEAD, "merge");
        assert_eq!(
            adapter.resolve(&value).err(),
            Some(ReasonCode::InputAmbiguous),
            "{repository:?} must be refused"
        );
    }
}

#[test]
fn resolve_refuses_a_change_number_that_is_zero_a_float_or_a_string() {
    let adapter = adapter();
    for change in [
        json!(0),
        json!(-1),
        json!(1.0),
        json!(1.5),
        json!("7"),
        json!(9_007_199_254_740_992_u64),
    ] {
        assert_eq!(
            adapter
                .resolve(&with_member("change_number", change.clone()))
                .err(),
            Some(ReasonCode::InputAmbiguous),
            "{change} must be refused"
        );
    }
    for change in [json!(1), json!(9_007_199_254_740_991_u64)] {
        assert!(adapter
            .resolve(&with_member("change_number", change.clone()))
            .is_ok());
    }
}

#[test]
fn resolve_refuses_a_revision_that_is_uppercase_or_the_wrong_length() {
    let adapter = adapter();
    let refused = [
        HEAD.to_uppercase(),
        HEAD[..39].to_owned(),
        format!("{HEAD}0"),
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(40),
    ];
    for head in refused {
        assert_eq!(
            adapter
                .resolve(&with_member("head_revision", json!(head)))
                .err(),
            Some(ReasonCode::InputAmbiguous),
            "{head} must be refused"
        );
    }
    for head in ["a".repeat(40), "a".repeat(64)] {
        assert!(adapter
            .resolve(&with_member("head_revision", json!(head)))
            .is_ok());
    }
}

#[test]
fn resolve_refuses_a_merge_method_outside_the_configured_set() {
    let adapter = adapter();
    for method in ["rebase", "Merge", ""] {
        assert_eq!(
            adapter
                .resolve(&with_member("merge_method", json!(method)))
                .err(),
            Some(ReasonCode::InputAmbiguous),
            "{method:?} must be refused"
        );
    }
    assert!(adapter
        .resolve(&with_member("merge_method", json!("squash")))
        .is_ok());
}

#[test]
fn member_order_does_not_change_the_resolved_action() {
    let adapter = adapter();
    let forward = standard_raw();
    let mut reversed = Map::new();
    for name in [
        "merge_method",
        "head_revision",
        "change_number",
        "repository",
    ] {
        reversed.insert(name.to_owned(), forward[name].clone());
    }
    let reversed = Value::Object(reversed);

    let first = adapter.resolve(&forward).expect("resolves");
    let second = adapter.resolve(&reversed).expect("resolves");
    assert_eq!(first, second);
    assert_eq!(
        keys(&first),
        [
            "repository",
            "change_number",
            "head_revision",
            "merge_method"
        ]
    );
    assert_eq!(keys(&second), keys(&first));
    assert_eq!(
        first.normalized_target,
        format!("{ORIGIN}/group/project/42")
    );
    assert!(first.display_safe);
    assert_eq!(
        first.action_schema_version,
        SchemaVersion::parse("1.0").expect("fixture schema version")
    );
}

#[tokio::test]
async fn dispatch_sends_one_exact_request() {
    let body = format!(
        r#"{{"merged": true, "head_revision": "{HEAD}", "merge_revision": "{MERGE_REV}"}}"#
    );
    let transport = scripted(vec![reply(200, &body)]);
    let adapter = MergeChange::new(merge_config(), as_transport(&transport)).expect("valid");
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
    assert_eq!(request.path, "/repos/group/project/changes/42/merge");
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
        r#"{{"head_revision":"{HEAD}","merge_method":"merge","operation_id":"{OPERATION}"}}"#
    );
    assert_eq!(request.body.as_deref(), Some(expected_body.as_bytes()));
    assert_eq!(request.timeout_ms, 10_000);
    assert_eq!(request.max_response_bytes, 65_536);
}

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
    let transport = scripted(script);
    let adapter = MergeChange::new(merge_config(), as_transport(&transport)).expect("valid");
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    adapter
        .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
}

#[tokio::test]
async fn dispatch_maps_each_response_of_the_contract() {
    let merged = format!(
        r#"{{"merged": true, "head_revision": "{HEAD}", "merge_revision": "{MERGE_REV}"}}"#
    );
    let extended = format!(
        r#"{{"merged": true, "head_revision": "{HEAD}", "merge_revision": "{MERGE_REV}", "note": 1.5, "detail": {{"a": [1, 2]}}}}"#
    );
    let already = format!(
        r#"{{"reason": "already_merged", "head_revision": "{HEAD}", "merge_revision": "{MERGE_REV}"}}"#
    );
    let already_other_head = format!(
        r#"{{"reason": "already_merged", "head_revision": "{OTHER_HEAD}", "merge_revision": "{MERGE_REV}"}}"#
    );
    let moved = r#"{"reason": "head_moved"}"#;
    let merged_result = json!({"merged": true, "merge_revision": MERGE_REV});

    let cases: Vec<Case<DispatchResult, DispatchError>> = vec![
        (
            vec![reply(200, &merged)],
            Ok(expected(
                &merged,
                AckState::Accepted,
                OutcomeState::Succeeded,
                None,
                Some(MERGE_REV),
                merged_result.clone(),
            )),
        ),
        (
            vec![reply(200, &extended)],
            Ok(expected(
                &extended,
                AckState::Accepted,
                OutcomeState::Succeeded,
                None,
                Some(MERGE_REV),
                merged_result.clone(),
            )),
        ),
        (
            vec![reply(405, &already)],
            Ok(expected(
                &already,
                AckState::Accepted,
                OutcomeState::Succeeded,
                None,
                Some(MERGE_REV),
                merged_result,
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
                json!({"merged": false, "reason": "head_moved"}),
            )),
        ),
        (
            vec![reply(405, &already_other_head)],
            Ok(expected(
                &already_other_head,
                AckState::Rejected,
                OutcomeState::Failed,
                Some(ReasonCode::TargetConflict),
                None,
                json!({"merged": true, "reason": "already_merged", "head_revision": OTHER_HEAD}),
            )),
        ),
        (vec![reply(301, "")], Err(DispatchError::Transport)),
        (vec![reply(408, "")], Err(DispatchError::Transport)),
        (vec![reply(425, "")], Err(DispatchError::Transport)),
        (vec![reply(429, "")], Err(DispatchError::Transport)),
        (
            vec![reply(400, "{}")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"{}"),
            }),
        ),
        (
            vec![reply(401, "{}")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"{}"),
            }),
        ),
        (
            vec![reply(403, "{}")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"{}"),
            }),
        ),
        (
            vec![reply(404, "{}")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"{}"),
            }),
        ),
        (
            vec![reply(422, "{}")],
            Err(DispatchError::Rejected {
                reason: ReasonCode::TargetDenied,
                response_digest: Digest::sha256(b"{}"),
            }),
        ),
        (
            vec![reply(405, r#"{"reason": "other"}"#)],
            Err(DispatchError::Transport),
        ),
        (
            vec![reply(409, r#"{"reason": "stale"}"#)],
            Err(DispatchError::Transport),
        ),
        (
            vec![reply(200, r#"{"merged": false}"#)],
            Err(DispatchError::Transport),
        ),
        (vec![reply(500, "")], Err(DispatchError::Transport)),
        (vec![reply(201, &merged)], Err(DispatchError::Transport)),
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
        let got = dispatch_with(script).await;
        assert_eq!(got, want, "response case {index}");
    }
}

#[tokio::test]
async fn a_malformed_success_is_unknown_not_failed() {
    let malformed = [
        reply(200, "not json"),
        reply(
            200,
            r#"{"merged": true, "merge_revision": "NOT-A-REVISION"}"#,
        ),
        reply(200, r#"{"merged": true}"#),
        reply(
            200,
            &format!(r#"{{"merged": "yes", "merge_revision": "{MERGE_REV}"}}"#),
        ),
        reply(
            405,
            r#"{"reason": "already_merged", "merge_revision": "bad"}"#,
        ),
        reply(
            405,
            &format!(r#"{{"reason": "already_merged", "merge_revision": "{MERGE_REV}"}}"#),
        ),
        reply(
            405,
            &format!(
                r#"{{"reason": "already_merged", "head_revision": "bad", "merge_revision": "{MERGE_REV}"}}"#
            ),
        ),
        reply(503, "unavailable"),
    ];
    for response in malformed {
        let got = dispatch_with(vec![response.clone()]).await;
        assert_eq!(
            got,
            Err(DispatchError::Transport),
            "{response:?} must be unknown"
        );
    }
}

#[tokio::test]
async fn dispatch_refuses_an_action_it_did_not_resolve_and_sends_nothing() {
    let transport = scripted(Vec::new());
    let adapter = MergeChange::new(merge_config(), as_transport(&transport)).expect("valid");
    let own = adapter.resolve(&standard_raw()).expect("resolves");

    let mut wrong_method = own.clone();
    wrong_method.method = "other".to_owned();
    let mut extra = own.clone();
    extra.parameters.insert("extra".to_owned(), json!(1));
    let mut moved = own.clone();
    moved
        .parameters
        .insert("change_number".to_owned(), json!(43));
    let mut bad_target = own.clone();
    bad_target.normalized_target = format!("{ORIGIN}/group/other/42");
    let mut other_origin = own.clone();
    other_origin.normalized_target = "https://other.example.com/group/project/42".to_owned();

    for forged in [wrong_method, extra, moved, bad_target, other_origin] {
        assert_eq!(
            adapter
                .dispatch(&forged, &id(OPERATION), &id(ATTEMPT), &secret())
                .await,
            Err(DispatchError::NotSent(ReasonCode::InputAmbiguous))
        );
        assert_eq!(
            adapter
                .query(&forged, &id(OPERATION), &id(ATTEMPT), &secret())
                .await,
            Err(ReasonCode::InputAmbiguous)
        );
    }
    assert!(transport.requests().is_empty(), "nothing is sent");
}

#[tokio::test]
async fn an_adapter_without_a_transport_declares_and_sends_nothing() {
    let adapter = MergeChange::new(merge_config(), None).expect("valid");
    let action_caps = <MergeChange as ActionAdapter>::capabilities(&adapter);
    assert!(action_caps.has(Capability::ActionResolve));
    assert!(!action_caps.has(Capability::ActionDispatch));
    let status_caps = <MergeChange as TargetStatus>::capabilities(&adapter);
    assert!(!status_caps.has(Capability::TargetStatusQuery));

    let resolved = adapter
        .resolve(&standard_raw())
        .expect("resolve needs no transport");
    assert_eq!(
        adapter
            .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await,
        Err(DispatchError::NotSent(ReasonCode::DependencyUnavailable))
    );
    assert_eq!(
        adapter
            .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await,
        Err(ReasonCode::DependencyUnavailable)
    );

    let transport = scripted(Vec::new());
    let with = MergeChange::new(merge_config(), as_transport(&transport)).expect("valid");
    assert!(<MergeChange as ActionAdapter>::capabilities(&with).has(Capability::ActionDispatch));
    assert!(<MergeChange as TargetStatus>::capabilities(&with).has(Capability::TargetStatusQuery));
}

async fn query_with(
    script: Vec<Result<HttpResponse, TransportError>>,
) -> Result<StatusResult, ReasonCode> {
    let transport = scripted(script);
    let adapter = MergeChange::new(merge_config(), as_transport(&transport)).expect("valid");
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    adapter
        .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await
}

fn status(
    body: &str,
    outcome: OutcomeState,
    reason: Option<ReasonCode>,
    provider: Option<&str>,
) -> StatusResult {
    StatusResult {
        outcome,
        reason,
        provider_action_id: provider.map(str::to_owned),
        response_digest: Digest::sha256(body.as_bytes()),
    }
}

#[tokio::test]
async fn query_maps_each_operation_state() {
    let merged = format!(
        r#"{{"operation": "merged", "head_revision": "{HEAD}", "merge_revision": "{MERGE_REV}"}}"#
    );
    let merged_other = format!(
        r#"{{"operation": "merged", "head_revision": "{OTHER_HEAD}", "merge_revision": "{MERGE_REV}"}}"#
    );
    let moved = r#"{"operation": "rejected", "reason": "head_moved"}"#;
    let denied = r#"{"operation": "rejected", "reason": "not_allowed"}"#;
    let unknown = r#"{"operation": "unknown", "closed": true}"#;
    let cases: Vec<Case<StatusResult, ReasonCode>> = vec![
        (
            vec![reply(200, &merged)],
            Ok(status(
                &merged,
                OutcomeState::Succeeded,
                None,
                Some(MERGE_REV),
            )),
        ),
        (
            vec![reply(200, moved)],
            Ok(status(
                moved,
                OutcomeState::Failed,
                Some(ReasonCode::TargetConflict),
                None,
            )),
        ),
        (
            vec![reply(200, denied)],
            Ok(status(
                denied,
                OutcomeState::Failed,
                Some(ReasonCode::TargetDenied),
                None,
            )),
        ),
        (
            vec![reply(200, unknown)],
            Ok(status(unknown, OutcomeState::KnownNoEffect, None, None)),
        ),
        (
            vec![reply(200, &merged_other)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(200, r#"{"operation": "unknown"}"#)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(200, r#"{"operation": "unknown", "closed": false}"#)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(200, r#"{"operation": "pending"}"#)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(200, r#"{"operation": "rejected"}"#)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(200, r#"{"merged": true}"#)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(
                200,
                &format!(
                    r#"{{"operation": "merged", "head_revision": "{HEAD}", "merge_revision": "bad"}}"#
                ),
            )],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![reply(200, "not json")],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (vec![reply(401, "")], Err(ReasonCode::TargetDenied)),
        (vec![reply(403, "")], Err(ReasonCode::TargetDenied)),
        (vec![reply(404, "")], Err(ReasonCode::TargetDenied)),
        (vec![reply(400, "")], Err(ReasonCode::DependencyUnavailable)),
        (vec![reply(301, "")], Err(ReasonCode::DependencyUnavailable)),
        (vec![reply(500, "")], Err(ReasonCode::DependencyUnavailable)),
        (
            vec![Err(TransportError::Timeout)],
            Err(ReasonCode::DependencyUnavailable),
        ),
        (
            vec![Err(TransportError::Transport)],
            Err(ReasonCode::DependencyUnavailable),
        ),
    ];
    for (index, (script, want)) in cases.into_iter().enumerate() {
        assert_eq!(query_with(script).await, want, "status case {index}");
    }
}

#[tokio::test]
async fn query_sends_the_bearer_on_the_operation_route() {
    let transport = scripted(vec![reply(
        200,
        r#"{"operation": "unknown", "closed": true}"#,
    )]);
    let adapter = MergeChange::new(merge_config(), as_transport(&transport)).expect("valid");
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    let outcome = adapter
        .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
        .await;
    assert_eq!(
        outcome.map(|result| result.outcome),
        Ok(OutcomeState::KnownNoEffect)
    );

    let sent = transport.requests();
    assert_eq!(sent.len(), 1);
    let request = &sent[0];
    assert_eq!(request.method, HttpMethod::Get);
    assert_eq!(
        request.path,
        format!("/repos/group/project/changes/42/merge/{OPERATION}/attempts/{ATTEMPT}")
    );
    assert_bearer(request, TOKEN);
    assert!(
        request.headers.is_empty(),
        "a status query sends no other header"
    );
    assert_eq!(request.body, None);
}

#[tokio::test]
async fn query_accepts_a_merge_method_that_left_the_configured_set() {
    let transport = scripted(vec![reply(
        200,
        r#"{"operation": "unknown", "closed": true}"#,
    )]);
    let resolved = MergeChange::new(merge_config(), None)
        .expect("valid")
        .resolve(&standard_raw())
        .expect("resolves while merge is configured");
    let mut narrowed_config = merge_config();
    narrowed_config.merge_methods = vec!["squash".to_owned()];
    let narrowed = MergeChange::new(narrowed_config, as_transport(&transport)).expect("valid");
    assert_eq!(
        narrowed
            .query(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await
            .map(|result| result.outcome),
        Ok(OutcomeState::KnownNoEffect),
        "the status of an operation is read even when its method is no longer configured"
    );
    assert_eq!(
        narrowed
            .dispatch(&resolved, &id(OPERATION), &id(ATTEMPT), &secret())
            .await,
        Err(DispatchError::NotSent(ReasonCode::InputAmbiguous)),
        "dispatch still refuses the method"
    );
}

#[test]
fn a_resolved_merge_matches_the_policy_rule_written_for_it() {
    let bytes = std::fs::read(support::config_fixture("policy-change-review-1.json"))
        .expect("the policy fixture is readable");
    let policy: task_runtime_core::records::policy::PolicyRecord =
        task_runtime_core::strict_json::from_slice(
            &bytes,
            task_runtime_core::strict_json::StrictMode::NoFloats,
        )
        .expect("the policy fixture parses");
    let adapter = adapter();
    let resolved = adapter.resolve(&standard_raw()).expect("resolves");
    assert_eq!(
        resolved.method, "merge",
        "the policy names the merge method"
    );
    assert!(
        policy
            .classify(
                <MergeChange as ActionAdapter>::id(&adapter),
                &resolved.method,
                &resolved.normalized_target,
            )
            .is_some(),
        "the resolved action is classified by the fixture's rule"
    );
}

#[tokio::test]
async fn a_200_merge_answer_must_name_the_requested_head() {
    let merged_at = |head: &str| {
        format!(r#"{{"merged": true, "head_revision": "{head}", "merge_revision": "{MERGE_REV}"}}"#)
    };
    let cases: Vec<Case<DispatchResult, DispatchError>> = vec![
        (
            vec![reply(200, &merged_at(HEAD))],
            Ok(expected(
                &merged_at(HEAD),
                AckState::Accepted,
                OutcomeState::Succeeded,
                None,
                Some(MERGE_REV),
                json!({"merged": true, "merge_revision": MERGE_REV}),
            )),
        ),
        (
            vec![reply(200, &merged_at(OTHER_HEAD))],
            Err(DispatchError::Transport),
        ),
        (
            vec![reply(
                200,
                &format!(r#"{{"merged": true, "merge_revision": "{MERGE_REV}"}}"#),
            )],
            Err(DispatchError::Transport),
        ),
    ];
    for (index, (script, want)) in cases.into_iter().enumerate() {
        assert_eq!(dispatch_with(script).await, want, "200 case {index}");
    }
}
