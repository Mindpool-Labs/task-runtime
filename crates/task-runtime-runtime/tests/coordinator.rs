//! The optional coordinator, end to end: the signed client, an in-process coordinator, and the
//! runtime. The coordinator is a transport that verifies each request signature with the core
//! verifier, so the tests exercise the same signing path that a deployment uses.

#[path = "support/hardware.rs"]
mod hardware;
mod support;

use async_trait::async_trait;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use support::{
    at, coordinated, coordinator_ref, create_request, fixture, plain, principal, task_id, Fixture,
    ISSUER,
};
use task_runtime_adapters::reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient};
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin, TransportError,
};
use task_runtime_core::base64::url_encode;
use task_runtime_core::coordinator::{
    statement_challenge, ApprovalRequestBody, ApprovalStatementV1, AuthorityQuery,
    CoordinatorFeedItem, FeedItemType, GrantRequestBody, ProjectionEvent, StatementDecision,
};
use task_runtime_core::ed25519::{Signer, SigningKey, VerifyingKey};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::rfc9421::{verify, RequestParts, SignedFields};
use task_runtime_core::state::TaskState;
use task_runtime_runtime::coordinator::{CredentialAcceptance, Preflight};
use task_runtime_store::{
    CancelCause, CredentialState, ImportedItem, ImportedOutcome, KeyAlgorithm,
};

const NOW: i64 = 1_700_000_000;
const SEED: [u8; 32] = [11u8; 32];
const CREDENTIAL_SEED: u8 = 21;
const ORIGIN: &str = "https://relying-party.example";
const RP: &str = "relying-party.example";
const TENANT: &str = "org_00000000000000000000000000000001";
const ACCEPTOR: u32 = 1009;
const CONSOLE: u32 = 1008;
const COORDINATOR_ADAPTER: u32 = 1010;

/// An in-process coordinator. It verifies the signature of each request, and it answers from the
/// feed, the authority script, and the projection switch that a test sets.
struct FakeCoordinator {
    approvals: Mutex<Vec<Value>>,
    queries: Mutex<Vec<Value>>,
    requests: std::sync::atomic::AtomicUsize,
    telemetry: Mutex<Vec<Value>>,
    key: VerifyingKey,
    sync_entered: tokio::sync::Notify,
    release_sync: tokio::sync::Notify,
    sync_mode: Mutex<&'static str>,
    sync_requests: Mutex<Vec<ReconnectSyncRequest>>,
    feed: Mutex<Vec<CoordinatorFeedItem>>,
    authority: Mutex<VecDeque<Result<Value, (u16, String)>>>,
    projections: Mutex<Vec<usize>>,
    refuse_projections: Mutex<bool>,
    poll_seconds: Mutex<u64>,
    poll_error: Mutex<Option<(u16, String)>>,
    offline: Mutex<bool>,
    writes: Mutex<Vec<String>>,
    replay_from_start: Mutex<bool>,
}

impl FakeCoordinator {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sync_entered: Default::default(),
            release_sync: Default::default(),
            sync_mode: Mutex::new("ok"),
            sync_requests: Mutex::default(),
            approvals: Default::default(),
            queries: Default::default(),
            requests: Default::default(),
            telemetry: Default::default(),
            key: SigningKey::from_bytes(&SEED).verifying_key(),
            feed: Mutex::new(Vec::new()),
            authority: Mutex::new(VecDeque::new()),
            projections: Mutex::new(Vec::new()),
            refuse_projections: Mutex::new(false),
            poll_seconds: Mutex::new(5),
            poll_error: Mutex::new(None),
            offline: Mutex::new(false),
            writes: Mutex::new(Vec::new()),
            replay_from_start: Mutex::new(false),
        })
    }

    fn push_item(&self, item: CoordinatorFeedItem) {
        self.feed.lock().unwrap().push(item);
    }

    fn answer_authority(&self, answer: Result<Value, (u16, String)>) {
        self.authority.lock().unwrap().push_back(answer);
    }

    /// Makes every poll serve the whole feed, including items at or below the cursor.
    fn replay_from_start(&self) {
        *self.replay_from_start.lock().unwrap() = true;
    }
}

fn envelope(status: u16, body: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        reconnect_sync: false,
        status,
        body: serde_json::to_vec(&body).unwrap(),
    })
}

fn header(request: &HttpRequest, name: &str) -> String {
    request
        .headers()
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

fn query_value(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")).map(str::to_owned))
}

#[async_trait]
impl HttpTransport for FakeCoordinator {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let target = request.path().to_owned();
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path.to_owned(), Some(query.to_owned())),
            None => (target.clone(), None),
        };
        let method = match request.method() {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        };
        let body = request.body().unwrap_or(&[]);
        let fields = SignedFields {
            content_digest: header(&request, "Content-Digest"),
            signature_input: header(&request, "Signature-Input"),
            signature: header(&request, "Signature"),
        };
        let parts = RequestParts {
            method,
            authority: request.origin().host(),
            path: &path,
            query: query.as_deref(),
            body,
        };
        if verify(&self.key, &parts, &fields, NOW + 5).is_err() {
            return envelope(
                401,
                json!({"ok": false, "error": {"code": "SIGNATURE_INVALID", "retryable": false}, "meta": {}}),
            );
        }
        match (method, path.as_str()) {
            ("GET", "/v1/coordination/revocation-directives")
                if *self.sync_mode.lock().unwrap() == "relay" =>
            {
                envelope(
                    200,
                    json!({"ok":true,"data":{"schema_version":1,"has_more":false,"poll_after_seconds":1,"directives":[relay_directive()]}}),
                )
            }
            ("GET", "/v1/coordination/items") => {
                if let Some((status, code)) = self.poll_error.lock().unwrap().clone() {
                    return envelope(
                        status,
                        json!({"ok": false, "error": {"code": code, "retryable": false}, "meta": {}}),
                    );
                }
                let after: u64 = query_value(query.as_deref().unwrap_or(""), "after")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
                let replay = *self.replay_from_start.lock().unwrap();
                let feed = self.feed.lock().unwrap();
                let items: Vec<&CoordinatorFeedItem> = feed
                    .iter()
                    .filter(|item| replay || item.feed_seq > after)
                    .take(50)
                    .collect();
                let last_seq = feed.iter().map(|item| item.feed_seq).max().unwrap_or(0);
                envelope(
                    200,
                    json!({"ok": true, "data": {"items": items, "last_seq": last_seq, "poll_after_seconds": *self.poll_seconds.lock().unwrap()}, "meta": {}}),
                )
            }
            ("POST", "/v1/coordination/export-head-challenge") => {
                envelope(404, json!({"ok":false,"error":{"code":"NOT_FOUND"}}))
            }
            ("POST", "/v1/coordination/defense-telemetry") => {
                if *self.offline.lock().unwrap() {
                    return Err(TransportError::Timeout);
                }
                let batch: Value = serde_json::from_slice(body).unwrap();
                let count = batch["findings"].as_array().unwrap().len();
                self.telemetry.lock().unwrap().push(batch);
                envelope(
                    200,
                    json!({"ok":true,"data":{"accepted":count,"deduplicated":0},"meta":{}}),
                )
            }
            ("POST", "/v1/coordination/current-authority") => {
                if *self.offline.lock().unwrap() {
                    return Err(TransportError::Timeout);
                }
                let query: Value = serde_json::from_slice(body).unwrap();
                self.queries.lock().unwrap().push(query.clone());
                if query["approval_id"].is_string()
                    && !self.approvals.lock().unwrap().iter().any(|a| {
                        a["approval_id"] == query["approval_id"] && a["unit_id"] == query["unit_id"]
                    })
                {
                    return envelope(
                        200,
                        json!({"ok":true,"data":{"decision":"deny","reason_code":"APPROVAL_NOT_ACTIVE","retryable":false},"meta":{}}),
                    );
                }
                let answer = self
                    .authority
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(json!({"decision": "allow", "retryable": false, "reason_code": "OK", "valid_until": null})));
                match answer {
                    Ok(mut data) => {
                        if header(&request, "X-NeuronEdge-Client-Capabilities")
                            != "defense_telemetry_v1, export_head_anchor_v1, sinkhole_telemetry_v1"
                        {
                            data.as_object_mut().unwrap().remove("capabilities");
                        }
                        envelope(200, json!({"ok": true, "data": data, "meta": {}}))
                    }
                    Err((status, code)) => envelope(
                        status,
                        json!({"ok": false, "error": {"code": code, "retryable": false}, "meta": {}}),
                    ),
                }
            }
            ("POST", "/v1/coordination/projections") => {
                if *self.refuse_projections.lock().unwrap() {
                    return envelope(
                        403,
                        json!({"ok": false, "error": {"code": "COORDINATOR_REFUSED", "retryable": false}, "meta": {}}),
                    );
                }
                let batch: Value = serde_json::from_slice(body).unwrap();
                if batch["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["event_type"] == "invalid")
                {
                    return envelope(
                        400,
                        json!({"ok":false,"error":{"code":"INVALID_PROJECTION_PAYLOAD","retryable":false}}),
                    );
                }
                let results: Vec<_> = batch["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| {
                        let status = match e["event_type"].as_str().unwrap() {
                            "display.refused" | "freeze.refused" => "refused",
                            "duplicate" => "duplicate",
                            "conflict" => "conflict",
                            "retryable" => "retryable",
                            "action_uncertain" => {
                                assert_eq!(e["reconciliation_state"], "ReconcileNeeded");
                                "accepted"
                            }
                            _ => "accepted",
                        };
                        json!({"event_id":e["event_id"],"outcome":status,"retryable":false})
                    })
                    .collect();
                let results: Vec<_> = results.into_iter().rev().collect();
                self.projections.lock().unwrap().push(results.len());
                envelope(
                    200,
                    json!({"ok": true, "data": {"results":results}, "meta": {}}),
                )
            }
            ("POST", "/v1/coordination/reconnect-sync") => {
                let reply = self.complete_sync(body);
                let hold = matches!(*self.sync_mode.lock().unwrap(), "hold" | "short");
                if hold {
                    self.sync_entered.notify_one();
                    self.release_sync.notified().await;
                }
                reply
            }
            ("POST", _) => {
                if path == "/v1/coordination/approval-requests" {
                    let request: Value = serde_json::from_slice(body).unwrap();
                    let summary: Value =
                        serde_json::from_str(request["action_summary"].as_str().unwrap()).unwrap();
                    assert_eq!(summary["parameters"], support::merge_action(42));
                    assert_eq!(summary["target"], support::TARGET);
                    assert_eq!(summary["method"], "merge");
                    self.approvals.lock().unwrap().push(request);
                }
                self.writes.lock().unwrap().push(path.clone());
                envelope(200, json!({"ok": true, "data": {}, "meta": {}}))
            }
            _ => envelope(
                404,
                json!({"ok": false, "error": {"code": "COORDINATOR_REFUSED", "retryable": false}, "meta": {}}),
            ),
        }
    }
}

fn item(
    feed_seq: u64,
    item_id: &str,
    kind: FeedItemType,
    unit: &str,
    payload: Value,
) -> CoordinatorFeedItem {
    CoordinatorFeedItem {
        feed_seq,
        item_id: item_id.to_owned(),
        item_type: kind,
        unit_id: unit.to_owned(),
        payload,
        created_at: 1_700_000_000,
    }
}

/// Attaches a coordinator client that talks to the fake, and extends the role map with the
/// coordinator and credential administrator roles.
fn attach(fx: &Fixture, fake: &Arc<FakeCoordinator>) {
    attach_host(&fx.h, fake);
}
fn attach_client(rt: &task_runtime_runtime::runtime::Runtime, fake: &Arc<FakeCoordinator>) {
    let config = CoordinatorConfig {
        coordinator_id: "coordinator-1".to_owned(),
        origin: Origin::parse("https://coordinator.example").unwrap(),
        keyid: "request-key-1".to_owned(),
        timeout_ms: 5_000,
    };
    let transport: Arc<dyn HttpTransport> = Arc::clone(fake) as Arc<dyn HttpTransport>;
    let client = HttpCoordinatorClient::new(config, &SEED, Some(transport))
        .unwrap()
        .with_clock(Arc::new(|| NOW));
    rt.attach_coordinator(Arc::new(client)).unwrap();
}
fn attach_host(h: &support::Harness, fake: &Arc<FakeCoordinator>) {
    attach_client(&h.runtime, fake);
    let base = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    let extra = format!(
        "\n[[entries]]\nuid = {CONSOLE}\nroles = [\"credential_administrator\"]\nperson_subject = \"local:operator-8\"\norg_ids = [\"{TENANT}\"]\n\
         \n[[entries]]\nuid = {ACCEPTOR}\nroles = [\"credential_administrator\"]\nperson_subject = \"local:operator-9\"\norg_ids = [\"{TENANT}\"]\n\
         \n[[entries]]\nuid = {COORDINATOR_ADAPTER}\nroles = [\"coordinator_adapter\"]\nperson_subject = \"local:operator-10\"\norg_ids = [\"{TENANT}\"]\n"
    );
    h.write_role_map(&format!("{base}{extra}"));
}

/// Builds an approval item whose assertion is signed by the test credential.
fn signed_approval(
    feed_seq: u64,
    unit: &str,
    approval: &str,
    counter: u32,
    flip: bool,
) -> CoordinatorFeedItem {
    let statement = ApprovalStatementV1 {
        statement_kind: "ApprovalStatementV1",
        tenant_id: TENANT.to_owned(),
        unit_id: unit.to_owned(),
        approval_id: approval.to_owned(),
        decision: StatementDecision::Approve,
        expected_core_digest: "sha-256:digest".to_owned(),
    };
    let challenge = statement_challenge(&statement).unwrap();
    let assertion = signed_assertion(&challenge, counter, flip);
    item(
        feed_seq,
        &format!("item-{feed_seq}"),
        FeedItemType::ApprovalDecision,
        unit,
        json!({
            "tenant_id": TENANT,
            "approval_id": approval,
            "decision": "approve",
            "expected_core_digest": "sha-256:digest",
            "credential_id": "cred-1",
            "assertion":assertion,
        }),
    )
}

fn signed_core(unit: &str, approval: &str, digest: &str, count: u32) -> CoordinatorFeedItem {
    let mut item = signed_approval(1, unit, approval, count, false);
    let challenge = statement_challenge(&ApprovalStatementV1 {
        statement_kind: "ApprovalStatementV1",
        tenant_id: TENANT.into(),
        unit_id: unit.into(),
        approval_id: approval.into(),
        decision: StatementDecision::Approve,
        expected_core_digest: digest.into(),
    })
    .unwrap();
    item.payload["expected_core_digest"] = json!(digest);
    item.payload["assertion"] = signed_assertion(&challenge, count, false);
    item
}
async fn signed_local_approval(fx: &Fixture, count: u32) -> CoordinatorFeedItem {
    let attempt = fx.approved().await;
    let id = &attempt.approval_ref.as_ref().unwrap().id;
    let digest =
        fx.h.admin
            .read(|tx| tx.get_approval(id))
            .unwrap()
            .unwrap()
            .binding
            .core()
            .digest()
            .unwrap();
    signed_core(
        attempt.task_id.as_str(),
        id.as_str(),
        &digest.to_string(),
        count,
    )
}
async fn pending_view(fx: &Fixture) -> task_runtime_runtime::approvals::ApprovalView {
    let attempt =
        fx.h.runtime
            .propose_action(
                &fx.task().task_id,
                1,
                support::merge_action(42),
                "merge_change",
                "pending",
            )
            .await
            .unwrap();
    let id = task_runtime_runtime::actions::approval_id_for(&attempt.attempt_id);
    fx.h.runtime
        .get_approval_request(&principal(support::APPROVER), &id)
        .await
        .unwrap()
}
fn credential_key() -> Vec<u8> {
    SigningKey::from_bytes(&[CREDENTIAL_SEED; 32])
        .verifying_key()
        .as_bytes()
        .to_vec()
}

fn acceptance(person: &str) -> CredentialAcceptance {
    CredentialAcceptance {
        credential_id: "cred-1".to_owned(),
        identity_source: "identity-source-1".to_owned(),
        person_subject: person.to_owned(),
        key_algorithm: KeyAlgorithm::Ed25519,
        public_key: credential_key(),
        rp_id: RP.to_owned(),
        origin: ORIGIN.to_owned(),
    }
}

fn state_of(fixture: &Fixture, n: u32) -> TaskState {
    fixture
        .h
        .admin
        .read(|tx| tx.get_task(&task_id(n)))
        .unwrap()
        .expect("the task is stored")
        .state
}

fn reason_of(error: task_runtime_core::error::RuntimeError) -> ReasonCode {
    error.reason_code
}

#[tokio::test]
async fn a_poll_reads_the_feed_once_and_advances_the_cursor() {
    let fx = plain(301).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    fake.push_item(item(
        1,
        "item-1",
        FeedItemType::PolicyRevision,
        "unit-other",
        json!({}),
    ));
    fake.push_item(item(
        2,
        "item-2",
        FeedItemType::CancelRequest,
        "unit-other",
        json!({}),
    ));
    let service = fx.h.runtime.coordinator().unwrap();
    let first = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((first.cursor, first.imported, first.applied), (2, 2, 1));
    let second = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((second.cursor, second.imported), (2, 0));
    let status = service.status(&principal(1002)).await.unwrap();
    assert_eq!(status.cursor, 2);
}

#[tokio::test]
async fn interleaved_feed_positions_advance_and_regressions_fail() {
    let fx = plain(302).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    let peer = principal(COORDINATOR_ADAPTER);
    for seq in [1, 4, 9] {
        fake.push_item(item(
            seq,
            &format!("item-{seq}"),
            FeedItemType::PolicyRevision,
            "unit-other",
            json!({}),
        ));
        assert_eq!(service.poll_once(&peer).await.unwrap().cursor, seq);
        let bytes = format!(
            r#"{{"created_at":1700000000,"feed_seq":{seq},"item_id":"item-{seq}","item_type":"policy_revision","payload":{{}},"unit_id":"unit-other"}}"#
        );
        assert_eq!(
            fx.h.admin
                .read(|tx| tx.coordinator_head("coordinator-1"))
                .unwrap(),
            (
                seq,
                format!("sha-256:{}", hex::encode(Sha256::digest(bytes)))
            )
        );
    }
    fake.replay_from_start();
    for seq in [9, 4] {
        *fake.feed.lock().unwrap() = vec![item(
            seq,
            "other",
            FeedItemType::PolicyRevision,
            "unit-other",
            json!({}),
        )];
        assert_eq!(
            reason_of(service.poll_once(&peer).await.unwrap_err()),
            ReasonCode::IdempotencyConflict
        );
        assert_eq!(service.status(&principal(1002)).await.unwrap().cursor, 9);
    }
}

#[tokio::test]
async fn a_cancel_request_cancels_the_running_task_it_names() {
    let n = 303;
    let fx = coordinated(n, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    fake.push_item(item(
        1,
        "item-1",
        FeedItemType::CancelRequest,
        task_id(n).as_str(),
        json!({}),
    ));
    fx.h.runtime
        .coordinator()
        .unwrap()
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!(state_of(&fx, n), TaskState::Cancelled);
}

#[tokio::test]
async fn an_asserted_item_verifies_and_a_forged_one_is_recorded_as_rejected() {
    let fx = coordinated(404, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let unit = task_id(404);
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    fake.push_item(signed_local_approval(&fx, 1).await);
    fake.push_item(signed_approval(2, unit.as_str(), "appr-2", 2, true));
    let report = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((report.applied, report.rejected), (1, 1));
    let stored = service.list_credentials(&principal(CONSOLE)).await.unwrap();
    assert_eq!(stored[0].sign_count, 1);
    assert_eq!(stored[0].state, CredentialState::Accepted);
}

#[tokio::test]
async fn a_withdrawn_credential_cancels_the_task_whose_authority_it_backed() {
    let n = 305;
    let fx = coordinated(n, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    fake.push_item(signed_local_approval(&fx, 1).await);
    service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!(state_of(&fx, n), TaskState::Running);
    let withdrawn = service
        .withdraw_credential(&principal(CONSOLE), "cred-1")
        .await
        .unwrap();
    assert_eq!(withdrawn.state, CredentialState::Withdrawn);
    assert_eq!(state_of(&fx, n), TaskState::Cancelled);
}

#[tokio::test]
async fn a_credential_that_its_own_person_accepts_is_refused() {
    let fx = plain(306).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    let refused = service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-9"))
        .await
        .unwrap_err();
    assert_eq!(reason_of(refused), ReasonCode::CredentialUnaccepted);
    assert!(service
        .list_credentials(&principal(CONSOLE))
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_credential_administrator_only_role_cannot_poll_the_feed() {
    let fx = plain(307).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let refused =
        fx.h.runtime
            .coordinator()
            .unwrap()
            .poll_once(&principal(CONSOLE))
            .await
            .unwrap_err();
    assert_eq!(reason_of(refused), ReasonCode::AuthRoleDenied);
}

#[tokio::test]
async fn the_preflight_allows_pauses_and_cancels_by_the_coordinator_answer() {
    let allowed = coordinated(308, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&allowed, &fake);
    let query = AuthorityQuery {
        unit_id: task_id(308).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    let service = allowed.h.runtime.coordinator().unwrap();
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(308), &query)
            .await
            .unwrap(),
        Preflight::Allowed
    );
    assert_eq!(state_of(&allowed, 308), TaskState::Running);

    let paused = coordinated(309, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&paused, &fake);
    fake.answer_authority(Ok(
        json!({"decision": "deny", "retryable": true, "reason_code": "LATER", "valid_until": null}),
    ));
    let query = AuthorityQuery {
        unit_id: task_id(309).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    let service = paused.h.runtime.coordinator().unwrap();
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(309), &query)
            .await
            .unwrap(),
        Preflight::Paused(ReasonCode::CoordinatorUnavailable)
    );
    assert_eq!(state_of(&paused, 309), TaskState::PausedDependency);

    let cancelled = coordinated(310, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&cancelled, &fake);
    fake.answer_authority(Ok(
        json!({"decision": "deny", "retryable": false, "reason_code": "NO", "valid_until": null}),
    ));
    let query = AuthorityQuery {
        unit_id: task_id(310).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    let service = cancelled.h.runtime.coordinator().unwrap();
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(310), &query)
            .await
            .unwrap(),
        Preflight::Cancelled(ReasonCode::CoordinatorDenied)
    );
    assert_eq!(state_of(&cancelled, 310), TaskState::Cancelled);
}

#[tokio::test]
async fn an_authentication_rejection_pauses_and_a_refused_tenant_cancels() {
    let fx = coordinated(311, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    fake.answer_authority(Err((401, "SIGNATURE_INVALID".to_owned())));
    let query = AuthorityQuery {
        unit_id: task_id(311).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    let service = fx.h.runtime.coordinator().unwrap();
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(311), &query)
            .await
            .unwrap(),
        Preflight::Paused(ReasonCode::CoordinatorAuthRejected)
    );
    assert_eq!(state_of(&fx, 311), TaskState::PausedDependency);

    let other = coordinated(312, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&other, &fake);
    fake.answer_authority(Err((403, "TENANT_CLOSED".to_owned())));
    let service = other.h.runtime.coordinator().unwrap();
    let query = AuthorityQuery {
        unit_id: task_id(312).as_str().to_owned(),
        ..query
    };
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(312), &query)
            .await
            .unwrap(),
        Preflight::Cancelled(ReasonCode::CoordinatorRefused)
    );
    assert_eq!(state_of(&other, 312), TaskState::Cancelled);
}

#[tokio::test]
async fn projections_are_sent_in_a_batch_and_a_refused_batch_stays_queued() {
    let fx = plain(313).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    for index in 0..3 {
        service
            .queue_projection(&ProjectionEvent {
                event_id: format!("event-{index}"),
                unit_id: task_id(313).as_str().to_owned(),
                event_type: "task.observed".to_owned(),
                summary: "observed".to_owned(),
                action_id: None,
                reconciliation_state: None,
                content_digest: None,
                recorded_at: 1_700_000_000,
                metadata: None,
            })
            .unwrap();
    }
    *fake.refuse_projections.lock().unwrap() = true;
    assert!(service
        .flush_projections(&principal(COORDINATOR_ADAPTER))
        .await
        .is_err());
    *fake.refuse_projections.lock().unwrap() = false;
    assert_eq!(
        service
            .flush_projections(&principal(COORDINATOR_ADAPTER))
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        service
            .flush_projections(&principal(COORDINATOR_ADAPTER))
            .await
            .unwrap(),
        0
    );
    assert_eq!(*fake.projections.lock().unwrap(), vec![3]);
}

#[tokio::test]
async fn a_runtime_without_an_attached_client_reports_the_dependency_unavailable() {
    let fx = plain(314).await;
    let refused =
        fx.h.runtime
            .coordinator()
            .err()
            .expect("no client is attached");
    assert_eq!(reason_of(refused), ReasonCode::DependencyUnavailable);
}

/// Creates one task that is not started, with the given external references.
async fn created_task(
    fx: &Fixture,
    n: u32,
    refs: Vec<task_runtime_core::records::task_run::ExternalRef>,
) -> TaskRun {
    let mut request = create_request(n);
    request.external_refs = refs;
    fx.h.runtime
        .create_task(&principal(ISSUER), request)
        .await
        .expect("the task is created")
}

fn cancel_item(feed_seq: u64, unit: &str) -> CoordinatorFeedItem {
    item(
        feed_seq,
        &format!("cancel-{feed_seq}"),
        FeedItemType::CancelRequest,
        unit,
        json!({}),
    )
}

#[tokio::test]
async fn a_cancel_request_touches_only_the_task_of_its_own_coordinator() {
    let fx = plain(315).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    created_task(&fx, 316, vec![coordinator_ref("coordinator-1")]).await;
    created_task(&fx, 317, vec![coordinator_ref("coordinator-2")]).await;
    fake.push_item(cancel_item(1, task_id(315).as_str()));
    fake.push_item(cancel_item(2, task_id(317).as_str()));
    fake.push_item(cancel_item(3, task_id(316).as_str()));
    let report =
        fx.h.runtime
            .coordinator()
            .unwrap()
            .poll_once(&principal(COORDINATOR_ADAPTER))
            .await
            .unwrap();
    assert_eq!((report.applied, report.rejected), (1, 2));
    assert_eq!(
        state_of(&fx, 315),
        TaskState::Running,
        "a local task is not cancelled"
    );
    assert_eq!(
        state_of(&fx, 317),
        TaskState::Ready,
        "another coordinator's task is not cancelled"
    );
    assert_eq!(state_of(&fx, 316), TaskState::Cancelled);
    for item in ["cancel-1", "cancel-2"] {
        let row =
            fx.h.admin
                .read(|tx| tx.find_imported_item("coordinator-1", item))
                .unwrap()
                .unwrap();
        assert_eq!(row.reason_code.as_deref(), Some("ITEM_OUT_OF_SCOPE"));
    }
}

#[tokio::test]
async fn a_refused_coordinator_cancels_only_its_own_open_tasks() {
    let fx = plain(318).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    created_task(&fx, 319, vec![coordinator_ref("coordinator-1")]).await;
    created_task(&fx, 320, vec![coordinator_ref("coordinator-2")]).await;
    *fake.poll_error.lock().unwrap() = Some((403, "TENANT_CLOSED".to_owned()));
    let refused =
        fx.h.runtime
            .coordinator()
            .unwrap()
            .poll_once(&principal(COORDINATOR_ADAPTER))
            .await
            .unwrap_err();
    assert_eq!(reason_of(refused), ReasonCode::CoordinatorRefused);
    assert_eq!(state_of(&fx, 319), TaskState::Cancelled);
    assert_eq!(state_of(&fx, 320), TaskState::Ready);
    assert_eq!(state_of(&fx, 318), TaskState::Running);
}

#[tokio::test]
async fn an_unknown_error_pauses_and_cancels_nothing() {
    let n = 321;
    let fx = coordinated(n, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    *fake.poll_error.lock().unwrap() = Some((400, "SOMETHING_NEW".to_owned()));
    let refused = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap_err();
    assert_eq!(reason_of(refused), ReasonCode::CoordinatorUnavailable);
    assert_eq!(state_of(&fx, n), TaskState::Running);

    fake.answer_authority(Err((400, "SOMETHING_NEW".to_owned())));
    let query = AuthorityQuery {
        unit_id: task_id(n).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(n), &query)
            .await
            .unwrap(),
        Preflight::Paused(ReasonCode::CoordinatorUnavailable)
    );
    assert_eq!(state_of(&fx, n), TaskState::PausedDependency);
}

#[tokio::test]
async fn a_withdrawal_that_crashed_before_its_cancel_is_drained_by_the_next_poll() {
    let n = 322;
    let fx = coordinated(n, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    fake.push_item(signed_local_approval(&fx, 1).await);
    service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!(state_of(&fx, n), TaskState::Running);

    // The withdrawal and its pending cancellation commit together, and the process stops before
    // the cancellation runs.
    let now = at("2026-12-06T10:00:00.000+00:00");
    fx.h.admin
        .immediate(|tx| {
            tx.withdraw_coordinator_credential("cred-1", now)?;
            tx.enqueue_pending_cancellation(
                "coordinator-1",
                &task_id(n),
                CancelCause::CredentialWithdrawn,
                "person:operator-9",
                now,
            )
        })
        .unwrap();
    assert_eq!(state_of(&fx, n), TaskState::Running);

    service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!(state_of(&fx, n), TaskState::Cancelled);
    assert!(fx
        .h
        .admin
        .read(|tx| tx.pending_cancellations())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_withdrawn_credential_takes_no_zero_counter_statement() {
    let fx = plain(323).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    service
        .withdraw_credential(&principal(CONSOLE), "cred-1")
        .await
        .unwrap();
    fake.push_item(signed_approval(1, "unit-other", "appr-1", 0, false));
    let report = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((report.applied, report.rejected), (0, 1));
}

#[tokio::test]
async fn a_zero_counter_statement_cannot_be_replayed_under_a_fresh_item() {
    let fx = coordinated(424, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    let first = signed_local_approval(&fx, 0).await;
    let replay = CoordinatorFeedItem {
        feed_seq: 2,
        item_id: "item-replay".to_owned(),
        ..first.clone()
    };
    fake.push_item(first);
    fake.push_item(replay);
    let report = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((report.applied, report.rejected), (1, 1));
    let stored = service.list_credentials(&principal(CONSOLE)).await.unwrap();
    assert_eq!(stored[0].sign_count, 0);
}

#[tokio::test]
async fn an_unsigned_decision_is_recorded_as_rejected() {
    let fx = plain(325).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    fake.push_item(item(
        1,
        "item-1",
        FeedItemType::ApprovalDecision,
        "unit-other",
        json!({"tenant_id": TENANT, "approval_id": "appr-1", "decision": "approve", "expected_core_digest": "sha-256:digest", "credential_id": "cred-1"}),
    ));
    fake.push_item(item(
        2,
        "item-2",
        FeedItemType::GrantDecision,
        "unit-other",
        json!({"tenant_id": TENANT, "grant_request_id": "grant-1", "decision": "approve", "valid_until": null, "credential_id": "cred-1"}),
    ));
    let report =
        fx.h.runtime
            .coordinator()
            .unwrap()
            .poll_once(&principal(COORDINATOR_ADAPTER))
            .await
            .unwrap();
    assert_eq!((report.applied, report.rejected), (0, 2));
}

#[tokio::test]
async fn an_expired_allow_pauses_the_task_instead_of_allowing_it() {
    let n = 326;
    let fx = coordinated(n, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    let query = AuthorityQuery {
        unit_id: task_id(n).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    fake.answer_authority(Ok(
        json!({"decision": "allow", "retryable": false, "reason_code": "OK", "valid_until": 1}),
    ));
    assert_eq!(
        service
            .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(n), &query)
            .await
            .unwrap(),
        Preflight::Paused(ReasonCode::CoordinatorUnavailable)
    );
    assert_eq!(state_of(&fx, n), TaskState::PausedDependency);
}

#[tokio::test]
async fn a_preflight_refuses_a_task_of_another_coordinator_and_a_foreign_unit() {
    let local = plain(327).await;
    let fake = FakeCoordinator::new();
    attach(&local, &fake);
    let query = AuthorityQuery {
        unit_id: task_id(327).as_str().to_owned(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    let refused = local
        .h
        .runtime
        .coordinator()
        .unwrap()
        .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(327), &query)
        .await
        .unwrap_err();
    assert_eq!(reason_of(refused), ReasonCode::CoordinatorDenied);
    assert_eq!(state_of(&local, 327), TaskState::Running);

    let owned = coordinated(328, "coordinator-1").await;
    attach(&owned, &fake);
    let foreign = AuthorityQuery {
        unit_id: "unit-other".to_owned(),
        ..query
    };
    let refused = owned
        .h
        .runtime
        .coordinator()
        .unwrap()
        .preflight_authority(&principal(COORDINATOR_ADAPTER), &task_id(328), &foreign)
        .await
        .unwrap_err();
    assert_eq!(reason_of(refused), ReasonCode::InputAmbiguous);
}

#[tokio::test]
async fn requests_are_submitted_only_for_a_task_of_this_coordinator() {
    let n = 329;
    let fx = coordinated(n, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    let view = pending_view(&fx).await;
    service
        .submit_approval_request(
            &principal(COORDINATOR_ADAPTER),
            &ApprovalRequestBody {
                approval_id: view.approval_id.to_string(),
                unit_id: task_id(n).as_str().to_owned(),
                core_digest: view.core_digest.to_string(),
                action_summary: "merge one change".to_owned(),
                idempotency_key: "key-9".to_owned(),
            },
        )
        .await
        .unwrap();
    service
        .submit_grant_request(
            &principal(COORDINATOR_ADAPTER),
            &GrantRequestBody {
                grant_request_id: "grant-9".to_owned(),
                unit_id: task_id(n).as_str().to_owned(),
                scope_summary: "read one file".to_owned(),
                requested_ttl_seconds: 600,
                idempotency_key: "key-10".to_owned(),
            },
        )
        .await
        .unwrap();
    let foreign = service
        .submit_grant_request(
            &principal(COORDINATOR_ADAPTER),
            &GrantRequestBody {
                grant_request_id: "grant-10".to_owned(),
                unit_id: "unit-other".to_owned(),
                scope_summary: "read one file".to_owned(),
                requested_ttl_seconds: 600,
                idempotency_key: "key-11".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(reason_of(foreign), ReasonCode::CoordinatorDenied);
    assert_eq!(
        *fake.writes.lock().unwrap(),
        vec![
            "/v1/coordination/approval-requests".to_owned(),
            "/v1/coordination/grant-requests".to_owned(),
        ]
    );
}

#[tokio::test]
async fn even_an_exact_replay_is_rejected() {
    let fx = plain(326).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    fake.push_item(item(
        1,
        "item-1",
        FeedItemType::PolicyRevision,
        "unit-other",
        json!({}),
    ));
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    fake.replay_from_start();
    let replay = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap_err();
    assert_eq!(reason_of(replay), ReasonCode::IdempotencyConflict);
    fake.feed.lock().unwrap().clear();

    // The cursor moves past item two without a stored record of it.
    let now = at("2026-12-06T10:00:00.000+00:00");
    fx.h.admin
        .immediate(|tx| {
            tx.advance_coordinator_cursor(
                "coordinator-1",
                &item(
                    2,
                    "item-2",
                    FeedItemType::PolicyRevision,
                    "unit-other",
                    json!({}),
                ),
                now,
            )
        })
        .unwrap();
    fake.push_item(item(
        2,
        "item-2",
        FeedItemType::PolicyRevision,
        "unit-other",
        json!({}),
    ));
    let missing = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap_err();
    assert_eq!(reason_of(missing), ReasonCode::IdempotencyConflict);
    let status = service.status(&principal(1002)).await.unwrap();
    assert_eq!(status.cursor, 2);
}

#[tokio::test]
async fn a_decision_for_a_task_of_another_coordinator_or_none_is_denied() {
    let fx = plain(327).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    created_task(&fx, 328, vec![coordinator_ref("coordinator-2")]).await;
    created_task(&fx, 329, Vec::new()).await;
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    fake.push_item(signed_approval(
        1,
        task_id(328).as_str(),
        "appr-1",
        1,
        false,
    ));
    fake.push_item(signed_approval(
        2,
        task_id(329).as_str(),
        "appr-2",
        2,
        false,
    ));
    let report = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((report.applied, report.rejected), (0, 2));
    let first =
        fx.h.admin
            .read(|tx| tx.find_imported_item("coordinator-1", "item-1"))
            .unwrap()
            .expect("the refused item is recorded");
    assert_eq!(
        first.reason_code.as_deref(),
        Some(ReasonCode::CoordinatorDenied.to_string().as_str())
    );
    let consumed =
        fx.h.admin
            .read(|tx| tx.decision_consumed("coordinator-1", "ApprovalStatementV1", "appr-1"))
            .unwrap();
    assert!(!consumed, "a refused decision consumes nothing");
}

#[tokio::test]
async fn a_withdrawal_queues_a_cancel_for_the_coordinator_that_published_the_unit() {
    let fx = plain(330).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    created_task(&fx, 331, vec![coordinator_ref("coordinator-2")]).await;
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    let before = state_of(&fx, 331);
    let now = at("2026-12-06T10:00:00.000+00:00");
    fx.h.admin
        .immediate(|tx| {
            tx.record_imported_item(&ImportedItem {
                coordinator_id: "coordinator-2".to_owned(),
                item_id: "item-1".to_owned(),
                feed_seq: 1,
                item_type: "approval_decision".to_owned(),
                unit_id: task_id(331).as_str().to_owned(),
                payload_digest: "sha-256:aa".to_owned(),
                credential_id: Some("cred-1".to_owned()),
                outcome: ImportedOutcome::Applied,
                reason_code: None,
                imported_at: now,
            })
        })
        .unwrap();
    service
        .withdraw_credential(&principal(CONSOLE), "cred-1")
        .await
        .unwrap();
    let pending = fx.h.admin.read(|tx| tx.pending_cancellations()).unwrap();
    assert!(
        pending.is_empty(),
        "withdrawal drains every affected coordinator's cancellations immediately"
    );
    assert_ne!(before, TaskState::Cancelled);
    assert_eq!(
        state_of(&fx, 331),
        TaskState::Cancelled,
        "another coordinator's backed task is cancelled immediately on credential withdrawal"
    );
}

fn signed_assertion(challenge: &str, counter: u32, flip: bool) -> Value {
    let client = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{challenge}\",\"origin\":\"{ORIGIN}\"}}"
    )
    .into_bytes();
    let mut authenticator = Sha256::digest(RP.as_bytes()).to_vec();
    authenticator.push(0x05);
    authenticator.extend_from_slice(&counter.to_be_bytes());
    let mut signed = authenticator.clone();
    signed.extend_from_slice(&Sha256::digest(&client));
    let mut signature = SigningKey::from_bytes(&[CREDENTIAL_SEED; 32])
        .sign(&signed)
        .to_bytes();
    if flip {
        signature[0] ^= 1;
    }
    json!({"client_data_json":url_encode(&client),"authenticator_data":url_encode(&authenticator),"signature":url_encode(&signature)})
}

#[tokio::test]
async fn imported_root_scopes_subtree_commands_and_replay() {
    exercise_subtree(false).await;
}
#[tokio::test]
async fn expired_revocation_after_counter_resync_precedes_fence_open() {
    exercise_subtree(true).await;
}
async fn exercise_subtree(reconnect: bool) {
    use task_runtime_core::records::grant::{DelegatedApproval, Delegation};
    use task_runtime_runtime::delegation::ChildRequest;
    let fx = support::world(
        710,
        Default::default(),
        Some(|v| {
            v["allow_bounded_delegation"] = json!(true);
            v["rules"][0]["budget_mode"] = json!("hard_cap");
        }),
        None,
    )
    .await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let task = created_task(&fx, 711, vec![coordinator_ref("coordinator-1")]).await;
    let unit = task.task_id.as_str();
    let rt = &fx.h.runtime;
    let svc = rt.coordinator().unwrap();
    let peer = principal(COORDINATOR_ADAPTER);
    svc.accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    let approval = task_runtime_core::coordinator::GrantDecisionStatementV1 {
        statement_kind: "GrantDecisionStatementV1",
        tenant_id: TENANT.into(),
        unit_id: unit.into(),
        grant_request_id: "request".into(),
        decision: StatementDecision::Approve,
        valid_until: None,
    };
    let challenge = statement_challenge(&approval).unwrap();
    fake.push_item(item(1,"approve",FeedItemType::GrantDecision,unit,json!({"tenant_id":TENANT,"grant_request_id":"request","decision":"approve","credential_id":"cred-1","assertion":signed_assertion(&challenge,1,false)})));
    assert_eq!(svc.poll_once(&peer).await.unwrap().applied, 1);
    let mut r = support::grant_request(711, 711);
    r.delegation = Delegation::Bounded {
        max_remaining_depth: 1,
        max_direct_children: 1,
        max_tree_grants: 2,
    };
    r.required_approval_class = "operator_confirm".into();
    r.context_limits = vec!["source".into(), "policy".into()];
    let issuer = principal(ISSUER);
    let g = svc
        .import_root(&issuer, "request", r.clone())
        .await
        .unwrap();
    let channel = rt.root_channel(&issuer, &g.grant_id).await.unwrap();
    let (child, _) = rt
        .spawn_child(
            &channel,
            &ChildRequest {
                actions: r.actions,
                targets: r.targets,
                context_limits: r.context_limits,
                budget_limits: r.budget_limits,
                approval: DelegatedApproval::OperatorConfirm,
                not_before: r.not_before,
                expires_at: r.not_before.plus_seconds(200),
                delegation: Delegation::None,
            },
            "leaf",
        )
        .await
        .unwrap();
    if reconnect {
        rt.enable_reconnect_sync(sync_policy()).unwrap();
        rt.reset_coordinator_cursor_fenced("coordinator-1").unwrap();
        assert!(fx
            .h
            .admin
            .read(|tx| tx.require_current_import(&g.grant_id, None))
            .is_err());
        assert_eq!(svc.poll_once(&peer).await.unwrap().applied, 1);
        fx.h.admin
            .read(|tx| tx.require_current_import(&g.grant_id, None))
            .unwrap();
        assert_eq!(
            svc.list_credentials(&principal(ACCEPTOR)).await.unwrap()[0].sign_count,
            1
        );
        rt.coordinator_disconnected();
        assert!(rt.reconnect_fence_closed());
        fake.push_item(item(2,"expired",FeedItemType::GrantSubtreeRevocation,unit,json!({"target_grant_id":child.grant_id,"root_grant_request_id":"request","command_id":"expired","exp_unix":1})));
        *fake.sync_mode.lock().unwrap() = "hold";
        let mut drain = std::pin::pin!(svc.poll_once(&peer));
        tokio::select! {
            r=&mut drain=>panic!("unexpected completion {r:?}"),
            _=fake.sync_entered.notified()=>{}
        }
        assert!(rt.reconnect_fence_closed());
        assert!(fx.h.admin.read(|tx| tx.check_lineage(&child)).is_err());
        fake.release_sync.notify_one();
        assert_eq!(drain.await.unwrap().applied, 1);
        *fake.sync_mode.lock().unwrap() = "ok";
        assert!(fx.h.admin.read(|tx| tx.check_lineage(&child)).is_err());
        assert!(!rt.reconnect_fence_closed());
        rt.coordinator_disconnected();
        rt.reset_coordinator_cursor_fenced("coordinator-1").unwrap();
        let changed = task_runtime_core::coordinator::GrantDecisionStatementV1 {
            valid_until: Some(2000000000),
            ..approval
        };
        let challenge = statement_challenge(&changed).unwrap();
        *fake.feed.lock().unwrap() = vec![
            item(
                1,
                "changed",
                FeedItemType::GrantDecision,
                unit,
                json!({"tenant_id":TENANT,"grant_request_id":"request","decision":"approve","credential_id":"cred-1","valid_until":2000000000,"assertion":signed_assertion(&challenge,2,false)}),
            ),
            cancel_item(2, unit),
        ];
        let report = svc.poll_once(&peer).await.unwrap();
        assert_eq!((report.rejected, report.applied, report.cursor), (1, 1, 2));
        assert!(fx
            .h
            .admin
            .read(|tx| tx.require_current_import(&g.grant_id, None))
            .is_err());
        rt.coordinator_disconnected();
        fake.push_item(item(3,"refused",FeedItemType::GrantSubtreeRevocation,unit,json!({"target_grant_id":g.grant_id,"root_grant_request_id":"wrong","command_id":"bad","exp_unix":1})));
        assert!(svc.poll_once(&peer).await.is_err());
        assert!(rt.reconnect_sync().await.is_err());
        assert!(rt.reconnect_fence_closed());
        return;
    }
    let command = json!({"target_grant_id":child.grant_id,"root_grant_request_id":"request","command_id":"command","exp_unix":r.expires_at.unix_seconds()});
    let mut forged = command.clone();
    forged["root_grant_request_id"] = json!("other");
    fake.push_item(item(
        2,
        "malformed",
        FeedItemType::GrantSubtreeRevocation,
        "invalid",
        command.clone(),
    ));
    fake.push_item(item(
        3,
        "wrong",
        FeedItemType::GrantSubtreeRevocation,
        unit,
        forged,
    ));
    fake.push_item(item(
        4,
        "revoke",
        FeedItemType::GrantSubtreeRevocation,
        unit,
        command.clone(),
    ));
    fake.push_item(item(
        5,
        "replay",
        FeedItemType::GrantSubtreeRevocation,
        unit,
        command,
    ));
    let blocked = fx.h.dir.path().join("runtime-revocations.json");
    std::fs::create_dir(&blocked).unwrap();
    let report = svc.poll_once(&peer).await.unwrap();
    assert_eq!((report.applied, report.rejected, report.cursor), (2, 2, 5));
    assert_eq!(
        fx.h.admin
            .read(|tx| tx.pending_revocations())
            .unwrap()
            .len(),
        1
    );
    std::fs::remove_dir(&blocked).unwrap();
    assert_eq!(svc.poll_once(&peer).await.unwrap().cursor, 5);
    assert!(fx
        .h
        .parts
        .revocation
        .is_revoked(&child.grant_id)
        .await
        .unwrap());
    assert!(fx
        .h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
    fx.h.admin
        .read(|tx| {
            assert_eq!(tx.lineage_sequence(&g.org_id)?, 1);
            assert!(tx.check_lineage(&child).is_err());
            tx.check_lineage(&g)
        })
        .unwrap();
    assert_eq!(fx.h.task(&task.task_id).unwrap().state, task.state);
}
#[tokio::test]
async fn freeze_precedes_permanently_refused_displays_and_ring_is_bounded() {
    let fx = plain(414).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    for i in 0..=85 {
        let freeze = i == 85;
        service
            .queue_projection(&ProjectionEvent {
                event_id: format!("display-{i}"),
                unit_id: task_id(414).to_string(),
                event_type: if freeze {
                    "action_uncertain"
                } else {
                    "display.refused"
                }
                .into(),
                summary: "event".into(),
                action_id: None,
                reconciliation_state: freeze.then(|| "ReconcileNeeded".into()),
                content_digest: None,
                recorded_at: 1_700_000_000,
                metadata: None,
            })
            .unwrap();
    }
    let peer = principal(COORDINATOR_ADAPTER);
    service.poll_once(&peer).await.unwrap();
    assert_eq!(*fake.projections.lock().unwrap(), vec![1]);
    for _ in 0..5 {
        assert_eq!(service.flush_projections(&peer).await.unwrap(), 0)
    }
    assert!(fx
        .h
        .admin
        .read(|tx| tx.queued_projection_events("coordinator-1", 20))
        .unwrap()
        .is_empty());
    assert_eq!(
        fx.h.admin
            .read(|tx| tx.display_dead_letter_count())
            .unwrap(),
        64
    );
}

#[tokio::test]
async fn mixed_results_and_invalid_payloads_are_isolated_by_event_id() {
    let fx = plain(415).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    let peer = principal(COORDINATOR_ADAPTER);
    let queue = |kind: &str| {
        service
            .queue_projection(&ProjectionEvent {
                event_id: kind.into(),
                unit_id: task_id(415).to_string(),
                event_type: kind.into(),
                summary: "event".into(),
                action_id: None,
                reconciliation_state: (kind == "freeze.refused").then(|| "ReconcileNeeded".into()),
                content_digest: None,
                recorded_at: 1_700_000_000,
                metadata: None,
            })
            .unwrap()
    };
    for kind in [
        "accepted",
        "duplicate",
        "conflict",
        "display.refused",
        "retryable",
    ] {
        queue(kind);
    }
    assert_eq!(service.flush_projections(&peer).await.unwrap(), 2);
    let rows = || {
        fx.h.admin
            .read(|tx| tx.queued_projection_events("coordinator-1", 20))
            .unwrap()
    };
    assert_eq!(rows().len(), 1);
    assert_eq!(rows()[0].event_id, "retryable");
    queue("invalid");
    queue("valid");
    assert_eq!(service.flush_projections(&peer).await.unwrap(), 1);
    queue("freeze.refused");
    assert!(service.flush_projections(&peer).await.is_err());
    assert_eq!(rows()[0].event_id, "freeze.refused");
    assert_eq!(
        fx.h.admin
            .read(|tx| tx.display_dead_letter_count())
            .unwrap(),
        3
    );
}

#[tokio::test]
async fn dispatch_rechecks_coordinator_expiry_after_credential_resolution() {
    let f = coordinated(3801, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&f, &fake);
    let attempt = f.approved().await;
    let start = at(support::NOW);
    fake.answer_authority(Ok(json!({"decision":"allow","retryable":false,"reason_code":"OK","valid_until":start.unix_seconds()+1})));
    let clock = f.h.clock.clone();
    f.h.secrets
        .resolve_hook
        .arm(1, move || clock.set(start.plus_seconds(2), 2000, 1));
    let receipt = f.dispatch(&attempt).await.unwrap();
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::AuthorityDenied)
    );
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn coordinator_allow_without_expiry_has_a_local_thirty_second_limit() {
    let f = coordinated(3803, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&f, &fake);
    let attempt = f.approved().await;
    let start = at(support::NOW);
    fake.answer_authority(Ok(
        json!({"decision":"allow","retryable":false,"reason_code":"OK"}),
    ));
    let clock = f.h.clock.clone();
    f.h.secrets
        .resolve_hook
        .arm(1, move || clock.set(start.plus_seconds(31), 31000, 1));
    let receipt = f.dispatch(&attempt).await.unwrap();
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::AuthorityDenied)
    );
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn imported_signed_approval_cannot_dispatch_when_the_coordinator_goes_offline() {
    let fx = coordinated(3802, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let service = fx.h.runtime.coordinator().unwrap();
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-4"))
        .await
        .unwrap();
    let attempt = fx.approved().await;
    let approval = &attempt.approval_ref.as_ref().unwrap().id;
    let digest =
        fx.h.admin
            .read(|tx| tx.get_approval(approval))
            .unwrap()
            .unwrap()
            .binding
            .core()
            .digest()
            .unwrap()
            .to_string();
    let mut item = signed_approval(1, attempt.task_id.as_str(), approval.as_str(), 1, false);
    let challenge = statement_challenge(&ApprovalStatementV1 {
        statement_kind: "ApprovalStatementV1",
        tenant_id: TENANT.into(),
        unit_id: attempt.task_id.to_string(),
        approval_id: approval.to_string(),
        decision: StatementDecision::Approve,
        expected_core_digest: digest.clone(),
    })
    .unwrap();
    item.payload["expected_core_digest"] = json!(digest);
    item.payload["assertion"] = signed_assertion(&challenge, 1, false);
    fake.push_item(item);
    let report = service
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    assert_eq!((report.applied, report.rejected), (1, 0));
    *fake.offline.lock().unwrap() = true;
    assert_eq!(
        fx.dispatch(&attempt).await.unwrap_err().reason_code,
        ReasonCode::DependencyUnavailable
    );
    assert_eq!(fx.h.target.sent(), 0);
    assert!(fx.h.secrets.calls_for(support::CREDENTIAL).is_empty());
}

#[tokio::test]
async fn coordinator_checks_local_eligibility_on_submission_and_unsolicited_feed() {
    use neuronedge_os_types::{TaintClass, TaskId, TenantId};
    use support::{Shift, ShiftingAdapter};
    for (shift, tainted) in [
        (None, false),
        (Some(Shift::None), false),
        (None, true),
        (Some(Shift::Warning), false),
        (Some(Shift::LongDisplay), false),
        (Some(Shift::Truncated), false),
    ] {
        let mut setup = support::Setup::default();
        if let Some(mode) = shift {
            let adapter = ShiftingAdapter::new();
            adapter.shift(mode);
            setup.action_adapter = Some(adapter);
        }
        let fx =
            support::world_with(1, setup, None, None, vec![coordinator_ref("coordinator-1")]).await;
        let fake = FakeCoordinator::new();
        attach(&fx, &fake);
        let rt = &fx.h.runtime;
        let service = rt.coordinator().unwrap();
        service
            .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-4"))
            .await
            .unwrap();
        let unit = task_id(1).to_string();
        if tainted {
            rt.record_task_taint(
                &TenantId::parse(TENANT).unwrap(),
                &TaskId::parse(&unit).unwrap(),
                TaintClass::UntrustedWeb,
                "web",
            )
            .await
            .unwrap();
        }
        let view = pending_view(&fx).await;
        if shift == Some(Shift::LongDisplay) {
            assert!(view.inspection_warnings.is_empty());
            assert!(!view.payload_truncated);
        }
        let eligible = shift.is_none() && !tainted;
        assert_eq!(view.cloud_approval_eligible, eligible);
        let body = ApprovalRequestBody {
            unit_id: unit.clone(),
            approval_id: view.approval_id.to_string(),
            core_digest: view.core_digest.to_string(),
            action_summary: "unverified".into(),
            idempotency_key: "one".into(),
        };
        let peer = principal(COORDINATOR_ADAPTER);
        let query = AuthorityQuery {
            unit_id: unit.clone(),
            approval_id: Some(body.approval_id.clone()),
            grant_request_id: None,
            core_digest: Some(body.core_digest.clone()),
        };
        assert_eq!(
            service
                .preflight_authority(&peer, &task_id(1), &query)
                .await
                .unwrap(),
            Preflight::Allowed
        );
        assert!(fake.queries.lock().unwrap()[0].get("approval_id").is_none());
        let result = service.submit_approval_request(&peer, &body).await;
        assert_eq!(result.is_ok(), eligible);
        let expected = if shift == Some(Shift::Truncated) {
            ReasonCode::StaleInspection
        } else {
            ReasonCode::AuthorityDenied
        };
        if !eligible {
            assert_eq!(result.unwrap_err().reason_code, expected);
        }
        assert_eq!(fake.writes.lock().unwrap().len(), usize::from(eligible));
        fake.push_item(signed_core(&unit, &body.approval_id, &body.core_digest, 1));
        let report = service.poll_once(&peer).await.unwrap();
        if eligible {
            assert_eq!(
                service
                    .preflight_authority(&peer, &task_id(1), &query)
                    .await
                    .unwrap(),
                Preflight::Allowed
            );
            assert_eq!(
                fake.queries.lock().unwrap()[1]["approval_id"],
                body.approval_id
            );
            assert_eq!((report.applied, report.rejected), (1, 0));
        } else {
            assert_eq!((report.applied, report.rejected), (0, 1));
            let record =
                fx.h.admin
                    .read(|tx| tx.find_imported_item("coordinator-1", "item-1"))
                    .unwrap()
                    .unwrap();
            assert_eq!(
                record.reason_code.as_deref(),
                Some(expected.to_string().as_str())
            );
            assert!(rt
                .get_approval_request(&principal(support::APPROVER), &view.approval_id)
                .await
                .is_ok());
            assert!(!fx
                .h
                .admin
                .read(|tx| tx.decision_consumed(
                    "coordinator-1",
                    "ApprovalStatementV1",
                    &body.approval_id
                ))
                .unwrap());
            let mut rejection = signed_approval(2, &unit, &body.approval_id, 2, false);
            let challenge = statement_challenge(&ApprovalStatementV1 {
                statement_kind: "ApprovalStatementV1",
                tenant_id: TENANT.into(),
                unit_id: unit.clone(),
                approval_id: body.approval_id.clone(),
                decision: StatementDecision::Reject,
                expected_core_digest: body.core_digest.clone(),
            })
            .unwrap();
            rejection.payload["decision"] = json!("reject");
            rejection.payload["expected_core_digest"] = json!(body.core_digest);
            rejection.payload["assertion"] = signed_assertion(&challenge, 2, false);
            fake.push_item(rejection);
            let report = service.poll_once(&peer).await.unwrap();
            assert_eq!((report.applied, report.rejected), (1, 0));
            assert!(fx
                .h
                .admin
                .read(|tx| tx.decision_consumed(
                    "coordinator-1",
                    "ApprovalStatementV1",
                    &body.approval_id
                ))
                .unwrap());
        }
    }
}

#[tokio::test]
async fn telemetry_needs_local_consent_and_verified_capability_and_uses_session_ownership() {
    use neuronedge_os_types::{
        DefenseEventId, DefenseEventKind, DefenseFindingV1, Sha256Digest, TaskId, TenantId,
        TimestampMs, ATLAS_CATALOG_VERSION,
    };
    use task_runtime_runtime::DefenseTelemetryDelivery::*;
    for enabled in [false, true] {
        let mut fx = coordinated(41, "coordinator-1").await;
        let standard = fx.h.runtime.clone();
        hardware::enable_strict(&mut fx.h, false);
        let rt = &fx.h.runtime;
        assert!(!rt.defense_telemetry_opt_in());
        if enabled {
            rt.set_defense_telemetry_opt_in(Some(TENANT)).unwrap();
        }
        let fake = FakeCoordinator::new();
        attach(&fx, &fake);
        assert!(rt.set_defense_telemetry_opt_in(Some(TENANT)).is_err());
        let svc = rt.coordinator().unwrap();
        let peer = principal(COORDINATOR_ADAPTER);
        let unit = task_id(41);
        let query = AuthorityQuery {
            unit_id: unit.to_string(),
            approval_id: None,
            grant_request_id: None,
            core_digest: None,
        };
        let requests = || fake.requests.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            svc.preflight_authority(&peer, &unit, &query).await.unwrap(),
            Preflight::Allowed
        );
        let before = requests();
        assert_eq!(
            rt.emit_defense_telemetry(vec![]).await.unwrap(),
            if enabled {
                UnsupportedByCoordinator
            } else {
                Disabled
            }
        );
        assert_eq!(requests(), before);
        fake.answer_authority(Ok(json!({"decision":"allow","retryable":false,"reason_code":"OK","capabilities":["defense_telemetry_v1"]})));
        assert_eq!(
            svc.preflight_authority(&peer, &unit, &query).await.unwrap(),
            Preflight::Allowed
        );
        let before = requests();
        if !enabled {
            assert_eq!(rt.emit_defense_telemetry(vec![]).await.unwrap(), Disabled);
            assert_eq!(requests(), before);
            continue;
        }
        let base = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
        let base=format!("{base}\n[[entries]]\nuid = {COORDINATOR_ADAPTER}\nroles = [\"coordinator_adapter\"]\nperson_subject = \"local:operator-10\"\norg_ids = [\"{TENANT}\"]\n");
        fx.h.write_role_map(&format!(
            r#"{base}
[[entries]]
uid = 1012
roles = ["harness_bridge"]
person_subject = "local:operator-1"
org_ids = ["{TENANT}"]
"#
        ));
        created_task(&fx, 42, Vec::new()).await;
        let tenant = TenantId::parse(TENANT).unwrap();
        let mut findings = Vec::new();
        for n in [41, 42] {
            let task = TaskId::parse(task_id(n).as_str()).unwrap();
            let session = rt
                .open_session(&principal(1012), &tenant, &task, rt.boot_session_epoch())
                .await
                .unwrap();
            let (event, _) = rt
                .record_and_confirm_defense_event(
                    neuronedge_os_receipts::ReceiptSubject::Session {
                        session_id: session.session_id.clone(),
                        task_id: task,
                    },
                    DefenseEventKind::FrictionFreeze,
                    neuronedge_os_types::DefenseSeverity::High,
                    None,
                    Sha256Digest::from_bytes([3; 32]),
                    Sha256Digest::from_bytes([4; 32]),
                )
                .await
                .unwrap();
            findings.push(DefenseFindingV1 {
                schema_version: 1,
                event_id: DefenseEventId::parse(&format!("dfe_{n:032x}")).unwrap(),
                receipt_seq: event.seq,
                receipt_hash: event.entry_hash,
                occurred_at_ms: TimestampMs::new(1234).unwrap(),
                local_session_id: session.session_id,
                coordinator_unit_id: Some("forged".into()),
                ocsf_class_uid: 2004,
                severity_id: 4,
                kind: DefenseEventKind::FrictionFreeze,
                atlas_version: ATLAS_CATALOG_VERSION.into(),
                atlas_ttp_id: DefenseEventKind::FrictionFreeze.default_atlas_ttp(),
                friction_score: 0,
                taint_classes: Default::default(),
                containment_disposition: None,
            });
        }
        let original = &findings[0];
        let mut forged = original.clone();
        forged.receipt_seq += 100;
        let mut wrong_hash = original.clone();
        wrong_hash.receipt_hash = Sha256Digest::from_bytes([0; 32]);
        let mut unknown = original.clone();
        unknown.local_session_id =
            neuronedge_os_types::SessionId::parse("sess_00000000000000000000000000000011").unwrap();
        let mut unrelated = original.clone();
        unrelated.local_session_id = findings[1].local_session_id.clone();
        let mut wrong_kind = original.clone();
        wrong_kind.kind = DefenseEventKind::DefensePolicyChanged;
        wrong_kind.atlas_ttp_id = None;
        for bad in [forged, wrong_hash, unknown, unrelated, wrong_kind] {
            assert_eq!(
                rt.emit_defense_telemetry(vec![findings[1].clone(), bad])
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::AuthorityDenied
            );
        }
        let db = rusqlite::Connection::open(fx.h.dir.path().join("store.db")).unwrap();
        {
            let (field, other) = ("database_epoch", "db_00000000000000000000000000000099");
            let id = original.local_session_id.as_str();
            let old: String = db
                .query_row(
                    &format!("SELECT {field} FROM sessions WHERE session_id=?"),
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            let sql = format!("UPDATE sessions SET {field}=? WHERE session_id=?");
            db.execute(&sql, [other, id]).unwrap();
            assert_eq!(
                rt.emit_defense_telemetry(findings.clone())
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::AuthorityDenied
            );
            db.execute(&sql, [old.as_str(), id]).unwrap();
        }
        let other = fx.h.restart();
        other
            .set_defense_telemetry_opt_in(Some("org_00000000000000000000000000000099"))
            .unwrap();
        let foreign = FakeCoordinator::new();
        attach_client(&other, &foreign);
        foreign.answer_authority(Ok(json!({"decision":"allow","retryable":false,"reason_code":"OK","capabilities":["defense_telemetry_v1"]})));
        other
            .coordinator()
            .unwrap()
            .preflight_authority(&peer, &unit, &query)
            .await
            .unwrap();
        assert_eq!(
            other
                .emit_defense_telemetry(findings.clone())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert!(foreign.telemetry.lock().unwrap().is_empty());
        let mut invalid = findings[0].clone();
        invalid.receipt_seq = 0;
        for batch in [vec![], vec![invalid], vec![findings[0].clone(); 17]] {
            assert!(rt.emit_defense_telemetry(batch).await.is_err());
        }
        assert_eq!(requests(), before);
        assert_eq!(
            rt.emit_defense_telemetry(findings.clone()).await.unwrap(),
            Delivered {
                accepted: 2,
                deduplicated: 0
            }
        );
        assert_eq!(requests(), before + 1);
        let batch = fake.telemetry.lock().unwrap()[0].clone();
        assert_eq!(batch["schema_version"], 1);
        let rows = &batch["findings"];
        assert_eq!(rows[0]["coordinator_unit_id"], unit.as_str());
        assert!(rows[1].get("coordinator_unit_id").is_none());
        assert!(rows[0]["receipt_hash"]
            .as_str()
            .unwrap()
            .starts_with("sha-256:"));
        assert!(rows[0]["event_id"].as_str().unwrap().starts_with("dfe_"));
        let mut sinkholes = Vec::new();
        for kind in [
            DefenseEventKind::SinkholeEngaged,
            DefenseEventKind::SinkholeClosed,
        ] {
            let mut f = findings[0].clone();
            let (event, _) = rt
                .record_and_confirm_defense_event(
                    neuronedge_os_receipts::ReceiptSubject::Session {
                        session_id: f.local_session_id.clone(),
                        task_id: TaskId::parse(unit.as_str()).unwrap(),
                    },
                    kind,
                    neuronedge_os_types::DefenseSeverity::High,
                    None,
                    Sha256Digest::from_bytes([5; 32]),
                    Sha256Digest::from_bytes([6; 32]),
                )
                .await
                .unwrap();
            f.event_id = DefenseEventId::parse(&format!("dfe_{:032x}", event.seq)).unwrap();
            f.occurred_at_ms = event.timestamp_ms;
            f.kind = kind;
            f.atlas_ttp_id = kind.default_atlas_ttp();
            f.receipt_seq = event.seq;
            f.receipt_hash = event.entry_hash;
            let count = requests();
            assert_eq!(
                rt.emit_defense_telemetry(vec![findings[0].clone(), f.clone()])
                    .await
                    .unwrap(),
                UnsupportedByCoordinator
            );
            assert_eq!(requests(), count);
            sinkholes.push(f);
        }
        fake.answer_authority(Ok(json!({"decision":"allow","retryable":false,"reason_code":"OK","capabilities":["defense_telemetry_v1","sinkhole_telemetry_v1"]})));
        assert_eq!(
            svc.preflight_authority(&peer, &unit, &query).await.unwrap(),
            Preflight::Allowed
        );
        for field in 0..4 {
            let mut forged = sinkholes[0].clone();
            match field {
                0 => forged.severity_id = 1,
                1 => forged.occurred_at_ms = TimestampMs::new(1).unwrap(),
                2 => forged.friction_score = 1,
                _ => {
                    forged
                        .taint_classes
                        .insert(neuronedge_os_types::TaintClass::UntrustedWeb);
                }
            }
            assert_eq!(
                rt.emit_defense_telemetry(vec![forged])
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::AuthorityDenied
            );
        }
        let mut forged = sinkholes[0].clone();
        forged.kind = DefenseEventKind::SinkholeClosed;
        let count = requests();
        assert_eq!(
            rt.emit_defense_telemetry(vec![forged])
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(requests(), count);
        // Delayed delivery must tolerate later increases in both task counters.
        let task = TaskId::parse(unit.as_str()).unwrap();
        let later = sinkholes[1].occurred_at_ms.get() as i64 + 1;
        fx.h.admin
            .immediate(|tx| {
                tx.record_task_friction(&tenant, &task, 3, later)?;
                tx.record_task_taint(
                    &tenant,
                    &task,
                    neuronedge_os_types::TaintClass::UntrustedWeb,
                    "later",
                    later,
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            rt.emit_defense_telemetry(sinkholes).await.unwrap(),
            Delivered {
                accepted: 2,
                deduplicated: 0
            }
        );
        let sent = fake.telemetry.lock().unwrap()[1].clone();
        assert_eq!(sent["findings"][0]["kind"], "sinkhole_engaged");
        assert_eq!(sent["findings"][1]["kind"], "sinkhole_closed");
        *fake.offline.lock().unwrap() = true;
        assert!(rt.emit_defense_telemetry(findings).await.is_err());
        fx.h.runtime = standard;
        let rt = &fx.h.runtime;
        rt.contain_task_as_admin(&principal(support::RUNTIME_ADMIN), &tenant, &task_id(42))
            .await
            .unwrap();
        let (_lane, _run) = support::started(&fx.h, &fx.lanes, 43).await;
        let action = support::approved_attempt(&fx.h, 43, 42).await;
        rt.dispatch(&action.task_id, &action.action_id)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn expired_capability_never_causes_an_http_request() {
    for (ms, ttl) in [(false, 1), (true, 1), (true, 3600)] {
        let fx = coordinated(90, "coordinator-1").await;
        let rt = &fx.h.runtime;
        rt.set_defense_telemetry_opt_in(Some(TENANT)).unwrap();
        let fake = FakeCoordinator::new();
        attach(&fx, &fake);
        let now = at(support::NOW);
        let unit = task_id(90);
        let query = AuthorityQuery {
            unit_id: unit.to_string(),
            approval_id: None,
            grant_request_id: None,
            core_digest: None,
        };
        fake.answer_authority(Ok(json!({"decision":"allow","retryable":false,"reason_code":"OK","capabilities":["defense_telemetry_v1"],"valid_until":(now.unix_seconds()+ttl)*if ms{1000}else{1}})));
        assert_eq!(
            rt.coordinator()
                .unwrap()
                .preflight_authority(&principal(COORDINATOR_ADAPTER), &unit, &query)
                .await
                .unwrap(),
            Preflight::Allowed
        );
        assert_eq!(
            rt.emit_defense_telemetry(vec![])
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::InputAmbiguous
        );
        fx.h.clock.set(
            now.plus_seconds(ttl.min(60) as u64),
            ttl.min(60) as u64 * 1000,
            1,
        );
        assert_eq!(
            rt.emit_defense_telemetry(vec![]).await.unwrap(),
            task_runtime_runtime::DefenseTelemetryDelivery::UnsupportedByCoordinator
        );
        assert_eq!(fake.requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn local_warned_approval_requires_live_unit_authority_without_cloud_approval_id() {
    use task_runtime_runtime::{
        actions::approval_id_for, approval_hardware_challenge_with_inspection,
    };
    let adapter = support::ShiftingAdapter::new();
    adapter.shift(support::Shift::Warning);
    let (h, lanes, _, key) = hardware::setup(false, Some(adapter.clone()));
    let rt = &h.runtime;
    let mut request = create_request(1);
    request.external_refs = vec![coordinator_ref("coordinator-1")];
    rt.create_task(&principal(ISSUER), request).await.unwrap();
    hardware::issue_request(&h, rt, 1, 1, support::grant_request(1, 1)).await;
    let fake = FakeCoordinator::new();
    attach_host(&h, &fake);
    rt.record_task_taint(
        &neuronedge_os_types::TenantId::parse(TENANT).unwrap(),
        &neuronedge_os_types::TaskId::parse(task_id(1).as_str()).unwrap(),
        neuronedge_os_types::TaintClass::UntrustedWeb,
        "web",
    )
    .await
    .unwrap();
    let (_run, _lane, a) = hardware::propose(rt, &lanes, 1).await;
    let id = approval_id_for(&a.attempt_id);
    let who = principal(support::APPROVER);
    let v = rt.get_approval_request(&who, &id).await.unwrap();
    assert!(!v.cloud_approval_eligible);
    assert!(!v.inspection_warnings.is_empty());
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let expiry = at(support::NOW).plus_seconds(60);
    let challenge = approval_hardware_challenge_with_inspection(
        &v.core_digest,
        &id,
        &v.nonce,
        expiry,
        &ledger,
        &epoch,
        &v.taint_set_digest,
        &v.inspection_digest.unwrap(),
        v.inspector_version.unwrap(),
    )
    .unwrap();
    rt.submit_approval_with_hardware_key(
        &who,
        &id,
        &v.nonce,
        "local",
        expiry,
        &key.assertion("approve", challenge, 1),
    )
    .await
    .unwrap();
    let receipt = rt.dispatch(&a.task_id, &a.action_id).await.unwrap();
    assert_eq!(
        receipt.outcome_state,
        task_runtime_core::records::action_receipt::OutcomeState::Succeeded
    );
    let queries = fake.queries.lock().unwrap();
    assert!(!queries.is_empty());
    assert!(queries
        .iter()
        .all(|q| q["unit_id"] == a.task_id.as_str() && q.get("approval_id").is_none()));
    assert_eq!(adapter.sends(), 1);
}

#[tokio::test]
async fn taint_after_submission_or_signed_decision_blocks_dispatch() {
    use neuronedge_os_types::{TaintClass, TaskId, TenantId};
    for before_decision in [true, false] {
        let fx = coordinated(1, "coordinator-1").await;
        let fake = FakeCoordinator::new();
        attach(&fx, &fake);
        let rt = &fx.h.runtime;
        let service = rt.coordinator().unwrap();
        service
            .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-4"))
            .await
            .unwrap();
        let peer = principal(COORDINATOR_ADAPTER);
        let a = fx.approved().await;
        let id = &a.approval_ref.as_ref().unwrap().id;
        let digest =
            fx.h.admin
                .read(|tx| tx.get_approval(id))
                .unwrap()
                .unwrap()
                .binding
                .core()
                .digest()
                .unwrap()
                .to_string();
        let body = ApprovalRequestBody {
            unit_id: a.task_id.to_string(),
            approval_id: id.to_string(),
            core_digest: digest,
            action_summary: "ignored".into(),
            idempotency_key: "submit".into(),
        };
        service.submit_approval_request(&peer, &body).await.unwrap();
        let tenant = TenantId::parse(TENANT).unwrap();
        let task = TaskId::parse(&body.unit_id).unwrap();
        let mark = || rt.record_task_taint(&tenant, &task, TaintClass::UntrustedWeb, "web");
        if before_decision {
            mark().await.unwrap();
        }
        fake.push_item(signed_core(
            &body.unit_id,
            &body.approval_id,
            &body.core_digest,
            1,
        ));
        let report = service.poll_once(&peer).await.unwrap();
        if before_decision {
            assert_eq!((report.applied, report.rejected), (0, 1));
            let item =
                fx.h.admin
                    .read(|tx| tx.find_imported_item("coordinator-1", "item-1"))
                    .unwrap()
                    .unwrap();
            assert_eq!(
                item.reason_code,
                Some(ReasonCode::StaleInspection.to_string())
            );
        } else {
            assert_eq!((report.applied, report.rejected), (1, 0));
            mark().await.unwrap();
        }
        support::expect_refusal(fx.dispatch(&a).await, ReasonCode::StaleInspection);
        assert_eq!(fx.h.target.sent(), 0);
    }
}

#[tokio::test]
async fn missing_capability_blocks_challenges_but_idle_nodes_probe() {
    use task_runtime_runtime::ExportHeadAnchorOutcome::UnsupportedByCoordinator;
    let mut fx = coordinated(90, "coordinator-1").await;
    hardware::enable_strict(&mut fx.h, false);
    let rt = &fx.h.runtime;
    let tenant = neuronedge_os_types::TenantId::parse(TENANT).unwrap();
    rt.enable_export_head_anchor_opt_in(Some(tenant.clone()))
        .unwrap();
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let unit = task_id(90);
    let query = AuthorityQuery {
        unit_id: unit.to_string(),
        approval_id: None,
        grant_request_id: None,
        core_digest: None,
    };
    for (caps, idle) in [
        (vec![], false),
        (vec!["export_head_anchor_v1"], false),
        (vec!["export_head_anchor_v1"], true),
    ] {
        fake.answer_authority(Ok(
            json!({"decision":"allow","retryable":false,"reason_code":"OK","capabilities":caps}),
        ));
        assert_eq!(
            rt.coordinator()
                .unwrap()
                .preflight_authority(&principal(COORDINATOR_ADAPTER), &unit, &query)
                .await
                .unwrap(),
            Preflight::Allowed
        );
        if idle {
            fx.h.clock.set(at(support::NOW).plus_seconds(60), 60000, 1);
        }
        let before = fake.requests.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            rt.anchor_receipt_head(&tenant).await.unwrap(),
            UnsupportedByCoordinator
        );
        assert_eq!(
            fake.requests.load(std::sync::atomic::Ordering::SeqCst),
            before + usize::from(!caps.is_empty())
        );
    }
}

use task_runtime_core::coordinator::{
    PinnedSyncAttestationKey, ReconnectSyncConfig, ReconnectSyncRequest, SyncAttestation,
    EMPTY_FEED_HEAD,
};
fn sync_policy() -> ReconnectSyncConfig {
    ReconnectSyncConfig {
        tenant_id: TENANT.into(),
        installation_id: "node-a".into(),
        coordinator_sync_attestation_keys: vec![PinnedSyncAttestationKey {
            kid: "sync".into(),
            public_key: SigningKey::from_bytes(&[88; 32]).verifying_key().to_bytes(),
        }],
        revoked_sync_attestation_kids: Default::default(),
        other_role_keys: vec![],
        revocation_keys: vec![],
    }
}
impl FakeCoordinator {
    fn complete_sync(&self, body: &[u8]) -> Result<HttpResponse, TransportError> {
        let request: ReconnectSyncRequest = serde_json::from_slice(body).unwrap();
        assert_eq!(request.reconnect_nonce.len(), 32);
        assert_eq!(request.installation_id, "node-a");
        self.sync_requests.lock().unwrap().push(request.clone());
        let mode = *self.sync_mode.lock().unwrap();
        let mut a = SyncAttestation {
            alg: "ed25519".into(),
            kid: "sync".into(),
            tenant_id: TENANT.into(),
            installation_id: "node-a".into(),
            reconnect_nonce: request.reconnect_nonce,
            feed_cursor: request.last_feed_cursor,
            feed_head_digest: request.last_feed_head_digest,
            active_directive_digests: vec![],
            completed_at_ms: 1000,
            valid_until_ms: 61000,
        };
        match mode {
            "404" => {
                return envelope(
                    404,
                    json!({"ok":false,"error":{"code":"COORDINATOR_REFUSED","retryable":false}}),
                )
            }
            "short" => a.valid_until_ms = 2000,
            "too_many" => a.active_directive_digests = vec![EMPTY_FEED_HEAD.into(); 101],
            "diverged" | "behind" | "wrong_node" | "wrong_nonce" => {
                if mode == "wrong_node" {
                    a.installation_id = "other".into();
                }
                if mode == "wrong_nonce" {
                    a.reconnect_nonce = "0".repeat(32);
                }
                return envelope(
                    200,
                    json!({"ok":true,"data":{"status":"sync_required","schema_version":1,"installation_id":a.installation_id,"reconnect_nonce":a.reconnect_nonce,"poll_after_seconds":2,"required_feed_cursor":if mode=="behind"{0}else{a.feed_cursor},"required_feed_head_digest":EMPTY_FEED_HEAD}}),
                );
            }
            "tenant" => a.tenant_id = support::OTHER_ORG.into(),
            "installation" => a.installation_id = "node-b".into(),
            "nonce" => a.reconnect_nonce = "0".repeat(32),
            "head" => a.feed_head_digest = format!("sha-256:{}", "a".repeat(64)),
            "cursor" => a.feed_cursor += 1,
            "relay" => a.active_directive_digests.push(
                relay_directive()
                    .directive_digest(&|p| Sha256::digest(p).into())
                    .unwrap()
                    .to_oags_string(),
            ),
            "missing" => a.active_directive_digests.push(EMPTY_FEED_HEAD.into()),
            "backwards" => a.valid_until_ms = 999,
            "long" => a.valid_until_ms += 1,
            "unknown" => a.kid = "another".into(),
            "algorithm" => a.alg = "other".into(),
            _ => {}
        }
        let key = SigningKey::from_bytes(&[if mode == "bad" { 89 } else { 88 }; 32]);
        let sig = url_encode(&key.sign(&a.signing_bytes().unwrap()).to_bytes());
        let mut r = envelope(
            200,
            json!({"ok":true,"data":{"status":"completed","schema_version":1,"attestation":a,"sig_b64url":sig}}),
        )?;
        if mode == "duplicate" {
            r.body = String::from_utf8(r.body)
                .unwrap()
                .replace(r#""kid":"sync""#, r#""kid":"sync","kid":"sync""#)
                .into_bytes();
        }
        Ok(r)
    }
}

#[tokio::test]
async fn reconnect_requires_valid_pinned_completion_and_only_blocks_imported_work() {
    let fx = coordinated(3901, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    let mut invalid = sync_policy();
    invalid.installation_id = "node/1".into();
    assert!(rt.enable_reconnect_sync(invalid).is_err());
    let mut policy = sync_policy();
    policy.other_role_keys = policy.coordinator_sync_attestation_keys.clone();
    policy.other_role_keys[0].kid = "compiler".into();
    assert!(rt.enable_reconnect_sync(policy).is_err());
    for key in [
        [0; 32],
        [255; 32],
        SigningKey::from_bytes(&SEED).verifying_key().to_bytes(),
    ] {
        let mut policy = sync_policy();
        policy.coordinator_sync_attestation_keys[0].public_key = key;
        assert!(rt.enable_reconnect_sync(policy).is_err());
    }
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    let attempt = fx.approved().await;
    assert_eq!(
        fx.dispatch(&attempt).await.unwrap_err().reason_code,
        ReasonCode::CoordinatorUnavailable
    );
    assert_eq!(fx.h.target.sent(), 0);
    for mode in [
        "404",
        "tenant",
        "installation",
        "nonce",
        "head",
        "cursor",
        "backwards",
        "too_many",
        "long",
        "unknown",
        "algorithm",
        "bad",
        "duplicate",
        "missing",
    ] {
        *fake.sync_mode.lock().unwrap() = mode;
        let err = rt.reconnect_sync().await.unwrap_err();
        assert_eq!(
            err.reason_code,
            if matches!(mode, "404" | "duplicate" | "missing") {
                ReasonCode::CoordinatorUnavailable
            } else {
                ReasonCode::CoordinatorAuthRejected
            },
            "{mode}"
        );
        assert!(rt.reconnect_fence_closed());
    }
    let db = rusqlite::Connection::open(fx.h.dir.path().join("store.db")).unwrap();
    db.execute("INSERT INTO applied_revocation_directives(tenant_id,directive_digest,directive_id,revocation_epoch,authority_key_id,scope_kind,cutoff_at_ms,reason_code,source,status,applied_at_ms) VALUES(?,?,'d',1,'k','tenant_all_active_sessions',1,'stop','coordinator_relay','applying',1)",[TENANT,EMPTY_FEED_HEAD]).unwrap();
    assert!(rt.reconnect_sync().await.is_err());
    assert!(rt.reconnect_fence_closed());
    db.execute(
        "UPDATE applied_revocation_directives SET status='applied'",
        [],
    )
    .unwrap();
    let receipts = || fx.h.admin.read(|tx| tx.neuron_receipts()).unwrap();
    let before = receipts();
    rt.reconnect_sync().await.unwrap();
    assert!(!rt.reconnect_fence_closed());
    assert_eq!(before, receipts());
    let nonce: String = db
        .query_row(
            "SELECT reconnect_nonce FROM coordinator_fence_open_events",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let requests = fake.sync_requests.lock().unwrap().clone();
    assert_eq!(requests.last().unwrap().reconnect_nonce, nonce);
    assert!(requests
        .windows(2)
        .all(|r| r[0].reconnect_nonce != r[1].reconnect_nonce));
    assert!(rt.reset_coordinator_cursor_fenced("coordinator-1").is_err());
    fx.dispatch(&attempt).await.unwrap();
    assert_eq!(fx.h.target.sent(), 1);
    rt.coordinator_disconnected();
    assert!(rt.reconnect_fence_closed());

    let local = plain(3902).await;
    attach(&local, &fake);
    let mut policy = sync_policy();
    policy.revoked_sync_attestation_kids.insert("sync".into());
    local.h.runtime.enable_reconnect_sync(policy).unwrap();
    *fake.sync_mode.lock().unwrap() = "ok";
    assert_eq!(
        local
            .h
            .runtime
            .reconnect_sync()
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::CoordinatorAuthRejected
    );
    local.dispatch(&local.approved().await).await.unwrap();
    assert_eq!(local.h.target.sent(), 1);
    assert!(local.h.runtime.reconnect_fence_closed());
}

#[tokio::test]
async fn reconnect_reset_is_scoped_and_needs_a_new_drain() {
    let fx = coordinated(3903, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    let peer = principal(COORDINATOR_ADAPTER);
    let service = rt.coordinator().unwrap();
    fake.push_item(item(
        9,
        "before",
        FeedItemType::PolicyRevision,
        "unit",
        json!({}),
    ));
    service.poll_once(&peer).await.unwrap();
    let attempt = fx.approved().await;
    let root = attempt.grant_ref.id.as_str();
    let db = rusqlite::Connection::open(fx.h.dir.path().join("store.db")).unwrap();
    db.execute("INSERT INTO coordinator_grant_origins(coordinator_id,grant_request_id,task_id,root_grant_id) VALUES('coordinator-1','r',?,?)",[attempt.task_id.as_str(),root]).unwrap();
    db.execute("INSERT INTO coordinator_consumed_decisions VALUES('coordinator-1','GrantDecisionStatementV1','r','before','now')",[]).unwrap();
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    for mode in ["wrong_node", "wrong_nonce"] {
        *fake.sync_mode.lock().unwrap() = mode;
        assert_eq!(
            rt.reconnect_sync().await.unwrap_err().reason_code,
            ReasonCode::CoordinatorAuthRejected
        );
        assert_eq!(
            fx.h.admin
                .read(|tx| tx.coordinator_cursor("coordinator-1"))
                .unwrap(),
            9
        );
    }
    db.execute_batch(
        "CREATE TRIGGER fail_reset BEFORE UPDATE OF feed_seq ON coordinator_cursors
        BEGIN SELECT RAISE(ABORT,'stop reset'); END;",
    )
    .unwrap();
    assert!(rt.reset_coordinator_cursor_fenced("coordinator-1").is_err());
    db.execute_batch("DROP TRIGGER fail_reset;").unwrap();
    assert_eq!(
        db.query_row(
            "SELECT quarantined FROM coordinator_grant_origins",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert!(fx
        .h
        .admin
        .read(|tx| tx.find_imported_item("coordinator-1", "before"))
        .unwrap()
        .is_some());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM coordinator_consumed_decisions",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    *fake.sync_mode.lock().unwrap() = "diverged";
    assert_eq!(service.poll_once(&peer).await.unwrap().cursor, 0);
    assert!(rt.reconnect_fence_closed());
    assert_eq!(
        fx.h.admin
            .read(|tx| tx.coordinator_head("coordinator-1"))
            .unwrap(),
        (0, EMPTY_FEED_HEAD.into())
    );
    for table in [
        "coordinator_consumed_decisions",
        "coordinator_imported_items",
        "coordinator_fence_open_events",
    ] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    assert!(rt.reconnect_sync().await.is_err());
    assert!(rt.reconnect_fence_closed());
    *fake.feed.lock().unwrap() = vec![item(
        9,
        "after",
        FeedItemType::PolicyRevision,
        "unit",
        json!({}),
    )];
    *fake.sync_mode.lock().unwrap() = "ok";
    assert_eq!(service.poll_once(&peer).await.unwrap().cursor, 9);
    assert!(!rt.reconnect_fence_closed());
    assert_eq!(
        fx.dispatch(&attempt).await.unwrap_err().reason_code,
        ReasonCode::CoordinatorUnavailable
    );
    assert_eq!(fx.h.target.sent(), 0);
    service
        .accept_credential(&principal(ACCEPTOR), &acceptance("local:operator-1"))
        .await
        .unwrap();
    let statement = task_runtime_core::coordinator::GrantDecisionStatementV1 {
        statement_kind: "GrantDecisionStatementV1",
        tenant_id: TENANT.into(),
        unit_id: attempt.task_id.to_string(),
        grant_request_id: "r".into(),
        decision: StatementDecision::Approve,
        valid_until: None,
    };
    let challenge = statement_challenge(&statement).unwrap();
    fake.push_item(item(12,"fresh",FeedItemType::GrantDecision,attempt.task_id.as_str(),json!({"tenant_id":TENANT,"grant_request_id":"r","decision":"approve","credential_id":"cred-1","assertion":signed_assertion(&challenge,1,false)})));
    assert_eq!(service.poll_once(&peer).await.unwrap().applied, 1);
    fx.dispatch(&attempt).await.unwrap();
    assert_eq!(fx.h.target.sent(), 1);
    rt.coordinator_disconnected();
    *fake.sync_mode.lock().unwrap() = "behind";
    rt.reconnect_sync().await.unwrap();
    assert!(rt.reconnect_fence_closed());
    assert_eq!(
        fx.h.admin
            .read(|tx| tx.coordinator_cursor("coordinator-1"))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn disconnect_after_preflight_stops_the_first_send() {
    let fx = coordinated(3904, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = fx.h.runtime.clone();
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    rt.reconnect_sync().await.unwrap();
    let a = fx.approved().await;
    fx.h.secrets
        .resolve_hook
        .arm(1, move || rt.coordinator_disconnected());
    let receipt = fx.dispatch(&a).await.unwrap();
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::CoordinatorUnavailable)
    );
    assert_eq!(fx.h.target.sent(), 0);
    assert!(fx.h.runtime.reconnect_fence_closed());
}

fn relay_directive() -> neuronedge_os_types::RevocationDirectiveV1 {
    use neuronedge_os_types::*;
    let now = at(support::NOW).unix_ms();
    let mut d = RevocationDirectiveV1 {
        schema_version: 1,
        directive_id: format!("rdir_{:032x}", 1),
        tenant_id: TenantId::parse(TENANT).unwrap(),
        revocation_epoch: 1,
        scope: RevocationScopeV1::TenantAllActiveSessions {},
        target_installation_id: None,
        issued_at_ms: now,
        expires_at_ms: now + 3_600_000,
        reason_code: RevocationReasonCode::IncidentContainment,
        authority_key_id: "ops".into(),
        signature_hex: String::new(),
    };
    d.signature_hex = hex::encode(
        SigningKey::from_bytes(&[77; 32])
            .sign(&d.signing_payload().unwrap())
            .to_bytes(),
    );
    d
}

#[tokio::test]
async fn verified_relay_is_durably_applied_before_a_fresh_challenge() {
    let (h, _, _, _) = hardware::setup(false, None);
    let fake = FakeCoordinator::new();
    attach_host(&h, &fake);
    let rt = &h.runtime;
    for seed in [8, 10, 30, 31] {
        let mut invalid = sync_policy();
        invalid.coordinator_sync_attestation_keys[0].public_key = hardware::public(seed);
        assert!(rt.enable_reconnect_sync(invalid).is_err());
    }
    let mut policy = sync_policy();
    policy.revocation_keys.push(PinnedSyncAttestationKey {
        kid: "ops".into(),
        public_key: hardware::public(77),
    });
    rt.enable_reconnect_sync(policy).unwrap();
    *fake.sync_mode.lock().unwrap() = "relay";
    rt.reconnect_sync().await.unwrap();
    let d = relay_directive();
    let digest = d.directive_digest(&|p| Sha256::digest(p).into()).unwrap();
    let claim = h
        .admin
        .get_applied_revocation_directive(&d.tenant_id, &digest)
        .unwrap()
        .unwrap();
    assert_eq!(claim.status, "applied");
    assert!(claim.receipt_seq.is_some());
    assert!(!rt.reconnect_fence_closed());
    {
        let requests = fake.sync_requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_ne!(requests[0].reconnect_nonce, requests[1].reconnect_nonce);
    }
    h.clock.set(at(support::NOW).plus_seconds(30), 0, 1);
    assert!(rt.reconnect_sync().await.is_err());
    assert!(rt.reconnect_fence_closed());
}

#[tokio::test]
async fn upgrade_resets_before_any_invalid_challenge() {
    let fx = plain(3905).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    let svc = rt.coordinator().unwrap();
    let peer = principal(COORDINATOR_ADAPTER);
    fake.push_item(item(
        7,
        "old",
        FeedItemType::PolicyRevision,
        "unit",
        json!({}),
    ));
    svc.poll_once(&peer).await.unwrap();
    let db = rusqlite::Connection::open(fx.h.dir.path().join("store.db")).unwrap();
    db.execute(
        "UPDATE coordinator_cursors SET last_feed_head_digest=?",
        [EMPTY_FEED_HEAD],
    )
    .unwrap();
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    assert!(rt.reconnect_sync().await.is_err());
    assert!(fake.sync_requests.lock().unwrap().is_empty());
    assert_eq!(
        fx.h.admin
            .read(|tx| tx.coordinator_head("coordinator-1"))
            .unwrap(),
        (0, EMPTY_FEED_HEAD.into())
    );
    assert_eq!(svc.poll_once(&peer).await.unwrap().applied, 1);
    assert!(!rt.reconnect_fence_closed());
    assert_ne!(
        fake.sync_requests.lock().unwrap()[0].last_feed_head_digest,
        EMPTY_FEED_HEAD
    );
}

#[tokio::test]
async fn boot_elapsed_and_superseded_replies_cannot_open() {
    let fx = plain(3906).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    for (mode, elapsed) in [("short", 2), ("hold", 0), ("short", 1)] {
        *fake.sync_mode.lock().unwrap() = mode;
        let mut pending = std::pin::pin!(rt.reconnect_sync());
        tokio::select! {biased; r=&mut pending=>panic!("unexpected completion {r:?}"), _=fake.sync_entered.notified()=>{}}
        if mode == "hold" {
            *fake.sync_mode.lock().unwrap() = "bad";
            assert!(rt.reconnect_sync().await.is_err());
        } else {
            let seconds = if elapsed == 1 { 3 } else { 2 };
            fx.h.clock
                .set(at(support::NOW).plus_seconds(seconds), seconds * 1000, 1);
        }
        fake.release_sync.notify_one();
        let result = pending.await;
        if elapsed == 2 {
            assert_eq!(
                result.unwrap_err().reason_code,
                ReasonCode::CoordinatorAuthRejected
            )
        } else {
            result.unwrap();
        }
        assert_eq!(rt.reconnect_fence_closed(), elapsed != 1);
    }
}
#[tokio::test]
async fn workspace_start_and_resume_require_sync_only_for_imported_tasks() {
    let fx = plain(3907).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    let issuer = principal(ISSUER);
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    for (n, refs) in [
        (3908, vec![]),
        (3909, vec![coordinator_ref("coordinator-1")]),
    ] {
        let task = created_task(&fx, n, refs).await;
        rt.issue_grant(&issuer, &task.task_id, support::grant_request(n, n))
            .await
            .unwrap();
    }
    let _local = rt.start_task(&issuer, &task_id(3908)).await.unwrap();
    let id = task_id(3909);
    assert_eq!(
        rt.start_task(&issuer, &id).await.err().unwrap().reason_code,
        ReasonCode::CoordinatorUnavailable
    );
    assert_eq!(fx.h.task(&id).unwrap().state, TaskState::Ready);
    rt.reconnect_sync().await.unwrap();
    let _local_lane = fx.lanes.take_lane();
    let started = rt.start_task(&issuer, &id).await.unwrap();
    fake.answer_authority(Ok(
        json!({"decision":"deny","retryable":true,"reason_code":"LATER","valid_until":null}),
    ));
    let query = AuthorityQuery {
        unit_id: id.to_string(),
        grant_request_id: None,
        approval_id: None,
        core_digest: None,
    };
    rt.coordinator()
        .unwrap()
        .preflight_authority(&principal(COORDINATOR_ADAPTER), &id, &query)
        .await
        .unwrap();
    assert!(rt.reconnect_fence_closed());
    let _imported_lane = fx.lanes.take_lane();
    assert_eq!(
        started.run.await.unwrap().unwrap().state,
        TaskState::PausedDependency
    );
    assert_eq!(
        rt.resume_task(&issuer, &id)
            .await
            .err()
            .unwrap()
            .reason_code,
        ReasonCode::CoordinatorUnavailable
    );
    rt.reconnect_sync().await.unwrap();
    assert_eq!(
        rt.resume_task(&issuer, &id).await.unwrap().task.run_epoch,
        2
    );
}
#[tokio::test]
async fn silent_loss_blocks_dispatch_before_another_exchange() {
    let fx = coordinated(3910, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    rt.reconnect_sync().await.unwrap();
    let a = fx.approved().await;
    fx.h.clock.set(at(support::NOW).plus_seconds(31), 31_000, 1);
    assert_eq!(
        fx.dispatch(&a).await.unwrap_err().reason_code,
        ReasonCode::CoordinatorUnavailable
    );
    assert!(rt.reconnect_fence_closed());
    assert!(fake.queries.lock().unwrap().is_empty());
    assert_eq!(fx.h.target.sent(), 0);
}

#[tokio::test]
async fn reconnect_poll_interval_allows_imports_until_the_health_limit() {
    let fx = coordinated(3911, "coordinator-1").await;
    let fake = FakeCoordinator::new();
    *fake.poll_seconds.lock().unwrap() = 10;
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    rt.coordinator()
        .unwrap()
        .poll_once(&principal(COORDINATOR_ADAPTER))
        .await
        .unwrap();
    let a = fx.approved().await;
    fx.h.clock.set(at(support::NOW).plus_seconds(5), 5000, 1);
    assert!(!rt.reconnect_fence_closed());
    fx.dispatch(&a).await.unwrap();
    assert_eq!(fx.h.target.sent(), 1);
    // Dispatch refreshed health at five seconds.
    fx.h.clock.set(at(support::NOW).plus_seconds(30), 30000, 1);
    assert!(!rt.reconnect_fence_closed());
    fx.h.clock.set(at(support::NOW).plus_seconds(31), 31000, 1);
    assert!(rt.reconnect_fence_closed());
}

#[tokio::test]
async fn reconnect_failed_sync_still_flushes_freeze() {
    let fx = plain(3912).await;
    let fake = FakeCoordinator::new();
    attach(&fx, &fake);
    let rt = &fx.h.runtime;
    rt.enable_reconnect_sync(sync_policy()).unwrap();
    *fake.sync_mode.lock().unwrap() = "404";
    let service = rt.coordinator().unwrap();
    service
        .queue_projection(&ProjectionEvent {
            event_id: "freeze".into(),
            unit_id: task_id(3912).to_string(),
            event_type: "action_uncertain".into(),
            summary: "freeze".into(),
            action_id: None,
            reconciliation_state: Some("ReconcileNeeded".into()),
            content_digest: None,
            recorded_at: 1_700_000_000,
            metadata: None,
        })
        .unwrap();
    let peer = principal(COORDINATOR_ADAPTER);
    assert_eq!(
        service.poll_once(&peer).await.unwrap_err().reason_code,
        ReasonCode::CoordinatorUnavailable
    );
    assert!(rt.reconnect_fence_closed());
    assert_eq!(*fake.projections.lock().unwrap(), vec![1]);
    assert_eq!(service.flush_projections(&peer).await.unwrap(), 0);
}
