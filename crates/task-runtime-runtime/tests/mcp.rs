//! Real store, admission, approval and broker with a deterministic TLS stream substitute.
mod support;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use support::*;
use task_runtime_adapters::{capabilities::Capabilities, reference::target_mcp::*, traits::*};
use task_runtime_adapters::{
    reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
    transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
};
use task_runtime_core::ed25519::{Signer, SigningKey};
use task_runtime_core::{
    canonical,
    digest::Digest,
    ids::Id,
    mcp::{ADAPTER, WORKFLOW},
    reason::ReasonCode,
    records::grant::{BudgetValue, BudgetValues, Delegation},
};
use task_runtime_runtime::actions::approval_id_for;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const TARGET_MCP: &str = "mcp:v1:forge:edit:5:owner=3:org4:repo=3:lib";
const METHOD: &str = "mcp.forge.edit";
const ARGS: &[u8] = br#"{"repo":"lib","value":"private-input","owner":"org"}"#;
// The projection tests bind this task to a coordinator. Each dispatch needs
// a fresh allow even when the grant and approval were issued locally.
struct Online;
#[async_trait::async_trait]
impl HttpTransport for Online {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        assert_eq!(request.path(), "/v1/coordination/current-authority");
        let q: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
        assert_eq!(q["unit_id"], task_id(42).as_str());
        let data =
            json!({"decision":"allow","retryable":false,"reason_code":"OK","valid_until":null});
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&json!({"ok":true,"data":data,"meta":{}})).unwrap(),
        })
    }
}
struct BlockSecret {
    inner: Arc<dyn SecretSource>,
    resolved: Arc<tokio::sync::Notify>,
}
#[async_trait::async_trait]
impl SecretSource for BlockSecret {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn available(&self, r: &str) -> Result<bool, ReasonCode> {
        self.inner.available(r).await
    }
    async fn resolve(&self, r: &str) -> Result<Secret, ReasonCode> {
        let _secret = self.inner.resolve(r).await?;
        self.resolved.notify_one();
        std::future::pending().await
    }
}
struct Mock {
    catalog: McpToolAction,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    reply: bool,
    received: Arc<tokio::sync::Notify>,
    resume_write: Option<Arc<tokio::sync::Notify>>,
    hold: bool,
}
#[async_trait::async_trait]
impl ActionAdapter for Mock {
    fn id(&self) -> &str {
        ADAPTER
    }
    fn version(&self) -> &str {
        "1"
    }
    fn capabilities(&self) -> Capabilities {
        self.catalog.capabilities()
    }
    fn mcp(&self) -> Option<&McpToolAction> {
        Some(&self.catalog)
    }
    fn resolve(&self, v: &Value) -> Result<ResolvedAction, ReasonCode> {
        self.catalog.resolve(v)
    }
    async fn dispatch(
        &self,
        _: &ResolvedAction,
        _: &Id,
        _: &Id,
        _: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        panic!("ordinary dispatch is forbidden")
    }
    async fn mcp_connect(&self, _: &McpServerConfig) -> Result<Box<dyn Stream>, ReasonCode> {
        let (mut client, mut server) = tokio::io::duplex(8192);
        let resume = self.resume_write.clone();
        if resume.is_some() {
            // Fill the duplex buffer so the first request write returns Pending.
            client.write_all(&[0; 8192]).await.unwrap();
        }
        let requests = self.requests.clone();
        let reply = self.reply;
        let received = self.received.clone();
        let hold = self.hold;
        tokio::spawn(async move {
            let mut data = vec![];
            let mut b = [0; 8192];
            if let Some(resume) = resume {
                received.notify_one();
                resume.notified().await;
                server.read_exact(&mut b).await.unwrap();
                assert_eq!(b, [0; 8192]);
            }
            loop {
                let n = server.read(&mut b).await.unwrap_or_default();
                if n == 0 {
                    if !data.is_empty() {
                        requests.lock().unwrap().push(data)
                    }
                    received.notify_one();
                    return;
                }
                data.extend_from_slice(&b[..n]);
                let Some(offset) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let Ok(v) = serde_json::from_slice::<Value>(&data[offset + 4..]) else {
                    continue;
                };
                requests.lock().unwrap().push(data);
                received.notify_one();
                if hold {
                    let _ = server.read(&mut b).await;
                    return;
                }
                if reply {
                    let body =
                        json!({"jsonrpc":"2.0","id":v["id"],"result":{"content":[]}}).to_string();
                    let _=server.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await;
                }
                return;
            }
        });
        Ok(Box::new(client))
    }
}
struct FixtureMcp {
    h: Harness,
    adapter: Arc<Mock>,
    handle: String,
    grant: Id,
}
impl FixtureMcp {
    async fn call(&self) -> Value {
        self.h
            .runtime
            .mcp_call(
                &principal(ISSUER),
                &self.handle,
                "forge",
                "edit",
                Some(ARGS),
            )
            .await
            .unwrap()
    }
}
async fn setup(kind: &str, approval: bool, reply: bool, hold: bool) -> FixtureMcp {
    setup_unit(kind, approval, reply, hold, None).await
}
async fn setup_unit(
    kind: &str,
    approval: bool,
    reply: bool,
    hold: bool,
    unit: Option<&str>,
) -> FixtureMcp {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let mut options = lane_setup(&lanes);
    options.profile_mutation = Some(|p| {
        let classes = &mut p["eligible_task_classes"];
        classes["task_classes"] = json!([WORKFLOW]);
        classes["tools"] = json!([ADAPTER]);
        classes["external_action_classes"] = json!(["mcp-call"]);
        p["runtime_capabilities"]["adapter"] = json!("mcp-tool-1");
    });
    let mut h = Harness::build(options);
    write_secret(
        &h.dir.path().join("secrets"),
        "forge-token",
        "unique-secret",
    );
    let desc = json!({"name":"edit","inputSchema":{"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"},"value":{"type":"string"}},"required":["value"],"additionalProperties":false}});
    let config = json!([{"service_id":"forge","endpoint":{"host":"api.example.com","port":443,"endpoint_path":"/mcp"},"timeout_ms":5000,
 "auth_mode":{"trusted_bearer":{"credential_ref":"forge-token","header_name":"Authorization","prefix":"Bearer ","trusted_recipient":true}},
 "allowed_tools":{"edit":{"kind":kind,"operation":"edit","budget_units":2,"resource_scope":{"template":[{"name":"owner","pointer":"/owner"},{"name":"repo","pointer":"/repo"}]},"tool_descriptor":desc,"tool_descriptor_sha256":Digest::sha256(&canonical::bytes(&desc).unwrap())}}}]);
    let bytes = canonical::bytes(&config).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let catalog = McpToolAction::signed(
        &bytes,
        &hex::encode(key.verifying_key().as_bytes()),
        &hex::encode(key.sign(&bytes).to_bytes()),
        false,
    )
    .unwrap();
    let digest = catalog.digest().clone();
    let adapter = Arc::new(Mock {
        catalog,
        reply,
        hold,
        requests: Default::default(),
        received: Default::default(),
        resume_write: unit.map(|_| Arc::default()),
    });
    h.parts.actions.insert(ADAPTER.into(), adapter.clone());
    let workflow = task_runtime_core::strict_json::from_slice(
        include_bytes!("../../../fixtures/workflows/mcp-governed-work-1.json"),
        task_runtime_core::strict_json::StrictMode::NoFloats,
    )
    .unwrap();
    h.config.workflows.push(workflow);
    h.config.workflow_profiles.insert(
        WORKFLOW.into(),
        h.config.workflow_profiles["change-review"].clone(),
    );
    let scope = h.config.approval_scopes.get_mut(&APPROVER).unwrap();
    scope.methods.push(METHOD.into());
    scope.targets.push(TARGET_MCP.into());
    if !reply && hold {
        h.parts.secrets = Arc::new(BlockSecret {
            inner: h.parts.secrets.clone(),
            resolved: adapter.received.clone(),
        });
    }
    h.runtime = h.restart();
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "local".into(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request-key".into(),
            timeout_ms: 5000,
        },
        &[12; 32],
        Some(Arc::new(Online)),
    )
    .unwrap();
    h.runtime.attach_coordinator(Arc::new(client)).unwrap();
    fn policy(p: &mut Value) {
        p["allow_bounded_delegation"] = json!(true);
        let r = &mut p["rules"][0];
        r["adapter_id"] = json!(ADAPTER);
        r["methods"] = json!([METHOD]);
        r["targets"] = json!([TARGET_MCP]);
    }
    h.write_policy(if approval {
        policy
    } else {
        |p| {
            policy(p);
            p["rules"][0]["approval"] = json!("not_required")
        }
    });
    let mut request = create_request(42);
    request
        .external_refs
        .push(task_runtime_core::records::task_run::ExternalRef {
            kind: "coordinator".into(),
            coordinator_id: Some("local".into()),
            proposal_ref: None,
        });
    request.workflow_id = WORKFLOW.into();
    request.input=serde_json::to_vec(&json!({"catalog_sha256":digest,"allowed_services":["forge"],"workspace_lease_required":true})).unwrap();
    let peer = principal(ISSUER);
    h.runtime.create_task(&peer, request).await.unwrap();
    let r = mcp_grant(approval, unit);
    let grant = h
        .runtime
        .issue_grant(&peer, &task_id(42), r)
        .await
        .unwrap()
        .grant_id;
    h.runtime.start_task(&peer, &task_id(42)).await.unwrap();
    assert!(h
        .runtime
        .mcp_open(&principal(APPROVER), &grant)
        .await
        .is_err());
    let list = h.runtime.mcp_open(&peer, &grant).await.unwrap();
    assert_eq!(list["tools"].as_array().unwrap().len(), 1);
    let handle = list["mcp_channel_handle"].as_str().unwrap().to_owned();
    FixtureMcp {
        h,
        adapter,
        handle,
        grant,
    }
}
#[tokio::test]
async fn invalid_arguments_never_reach_dispatch() {
    let f = setup("read_only", false, true, false).await;
    for args in [
        json!({"owner":"org","repo":"lib"}),
        json!({"owner":"org","repo":"lib","value":42}),
        json!({"owner":"org","repo":"lib","value":"x","extra":true}),
    ] {
        assert!(f
            .h
            .runtime
            .mcp_call(
                &principal(ISSUER),
                &f.handle,
                "forge",
                "edit",
                Some(&canonical::bytes(&args).unwrap())
            )
            .await
            .is_err());
    }
    assert!(f.adapter.requests.lock().unwrap().is_empty());
}
#[tokio::test]
async fn issuer_can_assign_a_channel_to_an_unprivileged_gateway() {
    let f = setup("read_only", false, true, false).await;
    let rt = &f.h.runtime;
    let issuer = principal(ISSUER);
    let gateway = principal(50101);
    let other = principal(50102);
    assert!(rt
        .mcp_open_for(&gateway, &f.grant, Some(other.uid))
        .await
        .is_err());
    let opened = rt
        .mcp_open_for(&issuer, &f.grant, Some(gateway.uid))
        .await
        .unwrap();
    let handle = opened["mcp_channel_handle"].as_str().unwrap();
    for peer in [&issuer, &other] {
        assert!(rt.mcp_list(peer, handle).is_err());
        assert!(rt
            .mcp_call(peer, handle, "forge", "edit", Some(ARGS))
            .await
            .is_err());
        assert!(rt.mcp_cancel(peer, handle).await.is_err());
    }
    rt.mcp_list(&gateway, handle).unwrap();
    let result = rt
        .mcp_call(&gateway, handle, "forge", "edit", Some(ARGS))
        .await
        .unwrap();
    assert_eq!(result["outcome"], "succeeded");
    rt.mcp_cancel(&gateway, handle).await.unwrap();
    assert!(rt.mcp_list(&gateway, handle).is_err());
}
#[tokio::test]
async fn reads_repeat_and_send_exact_arguments() {
    let f = setup("read_only", false, true, false).await;
    for _ in 0..2 {
        let v = f.call().await;
        assert_eq!(v["outcome"], "succeeded", "{v}");
        let a =
            f.h.attempt(&serde_json::from_value(v["action_id"].clone()).unwrap());
        assert_eq!(
            f.h.receipt_of(&a)
                .unwrap()
                .usage_settlement
                .get("operations"),
            2
        );
    }
    let rows =
        f.h.admin
            .read(|tx| tx.queued_projection_events("local", 20))
            .unwrap();
    let event: Value = serde_json::from_slice(&rows[0].event_json).unwrap();
    assert_eq!(event["event_type"], "action_dispatched");
    let requests = f.adapter.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let text = std::str::from_utf8(&requests[0]).unwrap();
    assert!(text.ends_with(r#""arguments":{"owner":"org","repo":"lib","value":"private-input"}}}"#));
    assert!(text.contains("Mcp-Name: edit\r\n"));
}
#[tokio::test]
async fn approval_replay_dispatches_once() {
    let f = setup("side_effect", true, true, false).await;
    let v = f.call().await;
    assert_eq!(v["state"], "ApprovalPending");
    let id = approval_id_for(&serde_json::from_value(v["attempt_id"].clone()).unwrap());
    for _ in 0..2 {
        assert_eq!(
            f.h.runtime.mcp_list(&principal(ISSUER), &f.handle).unwrap()["tools"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    let p = principal(APPROVER);
    let view = f.h.runtime.get_approval_request(&p, &id).await.unwrap();
    let show = || {
        serde_json::from_value(json!({"method":"approval.show","params":{"approval_id":id}}))
            .unwrap()
    };
    assert!(
        task_runtime_daemon::dispatch::handle(&f.h.runtime, &principal(ISSUER), show())
            .await
            .is_err()
    );
    let details = task_runtime_daemon::dispatch::handle(&f.h.runtime, &p, show())
        .await
        .unwrap();
    assert_eq!(details["service"], "forge");
    assert_eq!(details["tool"], "edit");
    let a =
        f.h.attempt(&serde_json::from_value(v["action_id"].clone()).unwrap());
    for field in ["binding_digest", "args_sha256"] {
        assert_eq!(details[field], a.canonical_parameters.as_value()[field]);
    }
    assert_eq!(
        canonical::bytes(&details["arguments"]).unwrap(),
        task_runtime_core::mcp::arguments(Some(ARGS)).unwrap()
    );
    assert_eq!(details["target"], TARGET_MCP);
    f.h.runtime
        .submit_approval(&p, &id, &view.nonce, "approve")
        .await
        .unwrap();
    assert_eq!(f.call().await["outcome"], "succeeded");
    assert_eq!(f.call().await["state"], "Succeeded");
    assert_eq!(f.adapter.requests.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn dropped_answer_never_replays() {
    let f = setup("side_effect", false, false, false).await;
    assert_eq!(f.call().await["outcome"], "unknown");
    assert_eq!(f.call().await["state"], "ReconcileNeeded");
    assert_eq!(f.adapter.requests.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn substitution_and_unlisted_tool_never_resolve_credentials() {
    let f = setup("side_effect", false, true, false).await;
    for (tool, args) in [
        ("other", ARGS),
        ("edit", br#"{"owner":"bad","repo":"lib"}"#),
    ] {
        assert!(f
            .h
            .runtime
            .mcp_call(&principal(ISSUER), &f.handle, "forge", tool, Some(args))
            .await
            .is_err());
    }
    assert!(f.h.secrets.calls_for("forge-token").is_empty());
}
#[tokio::test]
async fn revocation_after_write_withholds_response() {
    let f = setup("side_effect", false, true, true).await;
    let revoke = async {
        f.adapter.received.notified().await;
        f.h.runtime
            .revoke_grant(&principal(ISSUER), &task_id(42), &f.grant)
            .await
            .unwrap();
    };
    let (v, ()) = tokio::join!(f.call(), revoke);
    assert_eq!(v["outcome"], "unknown");
    assert!(v["result"].is_null());
}
#[tokio::test]
async fn revocation_and_replacement_after_secret_send_zero_bytes() {
    for replace in [true, false] {
        let f = setup("side_effect", false, false, true).await;
        let stop = async {
            f.adapter.received.notified().await;
            assert_eq!(count_markers(&f.h.admin), 1);
            assert_eq!(f.h.secrets.calls_for("forge-token").len(), 1);
            if replace {
                f.h.runtime
                    .mcp_open(&principal(ISSUER), &f.grant)
                    .await
                    .unwrap();
            } else {
                f.h.runtime
                    .revoke_grant(&principal(ISSUER), &task_id(42), &f.grant)
                    .await
                    .unwrap();
            }
        };
        let (v, ()) = tokio::join!(f.call(), stop);
        assert_eq!(v["outcome"], "known_no_effect", "{v}");
        tokio::task::yield_now().await;
        assert!(f.adapter.requests.lock().unwrap().is_empty());
    }
}
#[tokio::test]
async fn rotation_closes_unsent_work_without_spending_approval() {
    for ready in [false, true] {
        let f = setup("side_effect", true, true, false).await;
        let v = f.call().await;
        let id = approval_id_for(&serde_json::from_value(v["attempt_id"].clone()).unwrap());
        let p = principal(APPROVER);
        let view = f.h.runtime.get_approval_request(&p, &id).await.unwrap();
        if ready {
            f.h.runtime
                .submit_approval(&p, &id, &view.nonce, "approve")
                .await
                .unwrap();
        }
        let replacement =
            f.h.runtime
                .mcp_open(&principal(ISSUER), &f.grant)
                .await
                .unwrap();
        assert_ne!(replacement["mcp_channel_handle"], f.handle);
        assert!(f.h.task(&task_id(42)).unwrap().active_action_id.is_none());
        assert_eq!(count_markers(&f.h.admin), 0);
        assert!(f
            .h
            .runtime
            .mcp_call(&principal(ISSUER), &f.handle, "forge", "edit", Some(ARGS))
            .await
            .is_err());
        let new =
            f.h.runtime
                .mcp_call(
                    &principal(ISSUER),
                    replacement["mcp_channel_handle"].as_str().unwrap(),
                    "forge",
                    "edit",
                    Some(ARGS),
                )
                .await
                .unwrap();
        assert_ne!(v["attempt_id"], new["attempt_id"]);
        assert_eq!(new["state"], "ApprovalPending");
    }
}
#[tokio::test]
async fn full_display_queue_cannot_rollback_success_or_block_freeze() {
    for reply in [true, false] {
        let f = setup("side_effect", false, reply, false).await;
        f.h.admin
            .immediate(|tx| {
                for i in 0..task_runtime_store::OUTBOX_MAX_ROWS {
                    tx.enqueue_projection_event(
                        "local",
                        &format!("display-{i}"),
                        "unit",
                        b"{}",
                        at(NOW),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let v = f.call().await;
        assert_eq!(v["outcome"], if reply { "succeeded" } else { "unknown" });
        let rows =
            f.h.admin
                .read(|tx| tx.queued_projection_events("local", 1))
                .unwrap();
        assert_eq!(rows[0].freeze, !reply);
        let a =
            f.h.attempt(&serde_json::from_value(v["action_id"].clone()).unwrap());
        let r = f.h.receipt_of(&a).unwrap();
        assert_eq!(r.evidence_refs.len(), 1);
        assert!(!serde_json::to_string(&r).unwrap().contains("private-input"));
    }
}
#[tokio::test]
async fn recovery_before_proposal_before_marker_and_after_receipt() {
    for point in 0..3 {
        let f = setup("side_effect", point == 1, true, false).await;
        if point > 0 {
            f.call().await;
        }
        let rt = f.h.restart();
        rt.recover().await.unwrap();
        let rows = f.h.admin.read(|tx| tx.list_actions(&task_id(42))).unwrap();
        match point {
            0 => assert!(rows.is_empty()),
            1 => assert_eq!(
                rows[0].state,
                task_runtime_core::records::action_intent::ActionState::Cancelled
            ),
            _ => assert_eq!(
                rows[0].state,
                task_runtime_core::records::action_intent::ActionState::Succeeded
            ),
        }
        assert_eq!(
            f.adapter.requests.lock().unwrap().len(),
            usize::from(point == 2)
        );
    }
}
#[tokio::test]
async fn recovery_after_marker_never_replays() {
    let f = setup("side_effect", false, false, true).await;
    tokio::select! {_=f.adapter.received.notified()=>(),_=f.call()=>panic!("call should be interrupted")}
    let rt = f.h.restart();
    rt.recover().await.unwrap();
    let rows = f.h.admin.read(|tx| tx.list_actions(&task_id(42))).unwrap();
    assert_eq!(
        rows[0].state,
        task_runtime_core::records::action_intent::ActionState::ReconcileNeeded
    );
    assert!(f.adapter.requests.lock().unwrap().is_empty());
}
#[tokio::test]
async fn offline_verifier_checks_call_evidence() {
    let f = setup("side_effect", false, true, false).await;
    f.call().await;
    verify_call(&f.h.runtime).await;
}
async fn verify_call(runtime: &task_runtime_runtime::runtime::Runtime) {
    use task_runtime_runtime::export::{ExportOptions, RedactionClass};
    let b = runtime
        .export_evidence(
            &principal(1007),
            &task_id(42),
            "mcp",
            ExportOptions {
                redaction_class: RedactionClass::Default,
                sign_with: None,
            },
        )
        .await
        .unwrap();
    use task_runtime_conformance::verifier::{report::AxisResult, verify, VerifierInputs};
    let r = verify(
        &b.path,
        &VerifierInputs {
            evaluation_time: at(NOW),
            trust_store: None,
            status_history: None,
            verifier_policy: None,
            expected_head: None,
        },
    );
    assert_eq!(r.chain.result, AxisResult::Valid, "{r:?}");
}
#[tokio::test]
async fn ordinary_workflow_does_not_admit_mcp() {
    let f = setup("side_effect", false, true, false).await;
    let peer = principal(ISSUER);
    f.h.runtime
        .create_task(&peer, create_request(43))
        .await
        .unwrap();
    let t = f.h.task(&task_id(43)).unwrap();
    let result =
        f.h.runtime
            .evaluate(
                &t,
                &json!({}),
                ADAPTER,
                &id("act_00000000000000000000000000000001"),
                &id("op_00000000000000000000000000000001"),
            )
            .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn a_root_revocation_cancels_a_delegated_read_and_its_duplicate() {
    use task_runtime_core::records::grant::DelegatedApproval;
    use task_runtime_runtime::delegation::ChildRequest;
    let mut f = setup("read_only", false, true, true).await;
    let peer = principal(ISSUER);
    let root = f.h.runtime.root_channel(&peer, &f.grant).await.unwrap();
    let req = ChildRequest {
        actions: vec![METHOD.into()],
        targets: vec![TARGET_MCP.into()],
        context_limits: vec!["source".into()],
        budget_limits: BudgetValues::new(vec![BudgetValue {
            unit: "operations".into(),
            amount: 4,
        }])
        .unwrap(),
        approval: DelegatedApproval::None,
        not_before: at(NOW),
        expires_at: at(NOW).plus_seconds(300),
        delegation: Delegation::None,
    };
    let (child, _) = f.h.runtime.spawn_child(&root, &req, "child").await.unwrap();
    f.handle = f.h.runtime.mcp_open(&peer, &child.grant_id).await.unwrap()["mcp_channel_handle"]
        .as_str()
        .unwrap()
        .to_owned();
    let duplicate = async {
        f.adapter.received.notified().await;
        for _ in 0..2 {
            f.h.runtime.mcp_list(&peer, &f.handle).unwrap();
        }
        let status = f.call().await;
        assert_eq!(status["state"], "Dispatching");
        f.h.runtime
            .revoke_grant(&peer, &task_id(42), &f.grant)
            .await
            .unwrap();
    };
    let (answer, ()) = tokio::join!(f.call(), duplicate);
    assert_eq!(answer["outcome"], "unknown");
    assert_eq!(f.adapter.requests.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn ciphertext_and_channel_uid_are_bound_to_the_proposal() {
    let f = setup("side_effect", true, true, false).await;
    let v = f.call().await;
    let a =
        f.h.attempt(&serde_json::from_value(v["action_id"].clone()).unwrap());
    let hash = Digest::sha256(&task_runtime_core::mcp::arguments(Some(ARGS)).unwrap());
    let b =
        f.h.admin
            .read(|tx| tx.mcp_args(&a.attempt_id, &hash))
            .unwrap();
    assert!(!b.windows(13).any(|w| w == b"private-input"));
    assert!(!serde_json::to_string(&a).unwrap().contains("private-input"));
    assert!(f
        .h
        .runtime
        .mcp_cancel(&principal(APPROVER), &f.handle)
        .await
        .is_err());
    assert!(f
        .h
        .runtime
        .mcp_call(&principal(APPROVER), &f.handle, "forge", "edit", Some(ARGS))
        .await
        .is_err());
    f.h.runtime
        .mcp_cancel(&principal(ISSUER), &f.handle)
        .await
        .unwrap();
    assert!(f
        .h
        .admin
        .read(|tx| tx.mcp_args(&a.attempt_id, &hash))
        .is_err());
}

#[tokio::test]
async fn backup_after_catalog_removal() {
    let mut f = setup("side_effect", false, true, false).await;
    assert_eq!(f.call().await["outcome"], "succeeded");
    f.h.parts.actions.remove(ADAPTER);
    let rt = f.h.restart();
    let dest = f.h.dir.path().join("historical");
    rt.backup(&principal(RUNTIME_ADMIN), &dest).await.unwrap();
    task_runtime_runtime::backup::verify_backup(&dest).unwrap();
}
#[tokio::test]
async fn interrupted_restore_keeps_evidence_and_freeze() {
    for pending in [false, true] {
        let f = setup("side_effect", pending, true, true).await;
        if pending {
            assert_eq!(f.call().await["state"], "ApprovalPending");
        } else {
            tokio::select! {_=f.adapter.received.notified()=>(),_=f.call()=>panic!("call should be interrupted")}
        }
        let backup = f.h.dir.path().join("backup");
        let dir = f.h.dir.path().join("restored");
        let admin = principal(RUNTIME_ADMIN);
        f.h.runtime.backup(&admin, &backup).await.unwrap();
        task_runtime_runtime::restore::restore_state(&backup, &dir).unwrap();
        let (rt, reader) = f.h.runtime_over(&dir);
        rt.begin_restore(&admin).await.unwrap();
        let rows = reader
            .read(|tx| tx.queued_projection_events("local", 20))
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].freeze);
        let event: Value = serde_json::from_slice(&rows[0].event_json).unwrap();
        assert_eq!(event["event_type"], "action_uncertain");
        assert_eq!(event["reconciliation_state"], "ReconcileNeeded");
        verify_call(&rt).await;
    }
}
#[tokio::test]
async fn reconciliation_after_catalog_removal() {
    let mut f = setup("side_effect", false, false, false).await;
    let v = f.call().await;
    let id = serde_json::from_value(v["action_id"].clone()).unwrap();
    assert_eq!(
        f.h.attempt(&id).canonical_parameters.as_value()["budget_units"],
        2
    );
    f.h.parts.actions.remove(ADAPTER);
    let rt = f.h.restart();
    rt.record_reconciliation(
        &principal(RECONCILER),
        &id,
        task_runtime_core::state::ActionOutcome::Succeeded,
        "confirmed",
    )
    .await
    .unwrap();
    let rows =
        f.h.admin
            .read(|tx| tx.queued_projection_events("local", 20))
            .unwrap();
    assert_eq!(rows.len(), 2);
    let event: Value = serde_json::from_slice(&rows[1].event_json).unwrap();
    assert_eq!(event["event_type"], "action_reconciled");
    assert_eq!(event["reconciliation_state"], "SettledPositive");
    assert!(!rows[1].freeze);
}

const ROOT: &str = "ou_00000000000000000000000000000001";
const LEAF: &str = "ou_00000000000000000000000000000002";

fn apply_policy(h: &Harness, revision: u64, change: &str) {
    use task_runtime_core::org_policy::*;
    use task_runtime_store::{OpenOptions, Store};
    let key = SigningKey::from_bytes(&[42; 32]);
    let writer = Store::open(
        &h.dir.path().join("store.db"),
        OpenOptions {
            busy_timeout_ms: 2000,
            new_epoch: h.admin.database_epoch().unwrap(),
        },
    )
    .unwrap()
    .with_org_config(vec![OrgConfig {
        org_id: id(ORG),
        min_policy_revision: 1,
        trust_roots: vec![OrgTrustRoot {
            key_id: "local".into(),
            purpose: "org_policy".into(),
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
        }],
    }])
    .unwrap();
    let mut policy = json!({
        "org_id":ORG,"schema_version":"1.0","policy_revision":revision,
        "effective_at_unix":1,"expires_at_unix":at(NOW).unix_seconds()+1,
        "org_units":[{"org_unit_id":ROOT,"status":"active","parent_unit_id":null},
                     {"org_unit_id":LEAF,"status":"active","parent_unit_id":ROOT}],
        "role_bindings":[{"org_unit_id":ROOT,"person_subject":"local:operator-1","org_role":"unit_owner"},
                         {"org_unit_id":LEAF,"person_subject":"local:operator-1","org_role":"unit_owner"}],
        "budget_envelopes":[{"org_unit_id":ROOT,"period_id":"2026-10","unit":"operations","hard_cap":20},
                            {"org_unit_id":LEAF,"period_id":"2026-10","unit":"operations","hard_cap":20}],
        "threshold_rules":[]
    });
    match change {
        "freeze" => policy["org_units"][0]["status"] = json!("frozen"),
        "threshold" => {
            policy["threshold_rules"] = json!([{"org_unit_id":ROOT,"threshold_id":"tr_00000000000000000000000000000001",
          "action_class":"mcp.*","unit":"operations","min_amount":1,"required_approvals":1,
          "required_roles":["risk_officer"],"allow_ancestor_approval":true}])
        }
        _ => {}
    }
    let raw = policy.to_string();
    let (_, digest) = OrgPolicyBundle::parse(raw.as_bytes()).unwrap();
    let sig = OrgSignature {
        key_id: "local".into(),
        signature_hex: hex::encode(
            key.sign(format!("{DOMAIN}\n{digest}").as_bytes())
                .to_bytes(),
        ),
    };
    writer
        .immediate(|tx| tx.apply_org_policy(&id(ORG), raw.as_bytes(), &sig, at(NOW)))
        .unwrap();
}

#[tokio::test]
async fn organization_changes_after_marker_send_zero_bytes() {
    for change in ["freeze", "threshold", "expiry", "unchanged"] {
        let f = setup_unit("side_effect", false, true, false, Some(LEAF)).await;
        apply_policy(&f.h, 1, "active");
        let update = async {
            f.adapter.received.notified().await;
            assert_eq!(count_markers(&f.h.admin), 1);
            match change {
                "expiry" => f.h.clock.set(at(NOW).plus_seconds(1), 1000, 1),
                "unchanged" => {}
                _ => apply_policy(&f.h, 2, change),
            }
            f.adapter.resume_write.as_ref().unwrap().notify_one();
        };
        let (v, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(f.call(), update)
        })
        .await
        .unwrap();
        if change == "unchanged" {
            assert_eq!(v["outcome"], "succeeded");
        } else {
            assert_eq!(v["outcome"], "known_no_effect", "{change}: {v}");
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                f.adapter.received.notified(),
            )
            .await
            .unwrap();
            assert!(f.adapter.requests.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn organization_owner_cannot_rotate_into_another_unit() {
    let f = setup_unit("side_effect", false, true, false, Some(LEAF)).await;
    apply_policy(&f.h, 1, "active");
    let mut r = mcp_grant(false, Some(ROOT));
    r.grant_version = 2;
    let err =
        f.h.runtime
            .issue_grant(&principal(ISSUER), &task_id(42), r)
            .await
            .unwrap_err();
    assert_eq!(err.reason_code, ReasonCode::OrgUnitUnknown);
}

fn mcp_grant(approval: bool, unit: Option<&str>) -> task_runtime_runtime::tasks::GrantRequest {
    let mut r = grant_request(42, 1);
    r.org_unit_id = unit.map(str::to_owned);
    r.actions = vec![METHOD.into()];
    r.targets = vec![TARGET_MCP.into()];
    r.audience = ADAPTER.into();
    r.context_limits = vec!["source".into()];
    r.required_approval_class = if approval { "operator_confirm" } else { "none" }.into();
    r.budget_limits = BudgetValues::new(vec![BudgetValue {
        unit: "operations".into(),
        amount: 20,
    }])
    .unwrap();
    r.delegation = Delegation::Bounded {
        max_remaining_depth: 2,
        max_direct_children: 2,
        max_tree_grants: 8,
    };
    r
}

#[tokio::test]
async fn tombstone_after_marker_cancels_mcp_before_any_write() {
    let f = setup_unit("side_effect", false, true, false, Some(LEAF)).await;
    apply_policy(&f.h, 1, "active");
    let rt = &f.h.runtime;
    let roles = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    f.h.write_role_map(&roles.replace("local:operator-5", "local:operator-1"));
    let t = neuronedge_os_types::TenantId::parse(ORG).unwrap();
    let id = neuronedge_os_types::TaskId::parse(task_id(42).as_str()).unwrap();
    let b = rt.boot_session_epoch();
    let s = rt.open_session(&principal(1005), &t, &id, b).await.unwrap();
    let stop = async {
        f.adapter.received.notified().await;
        assert_eq!(count_markers(&f.h.admin), 1);
        rt.commit_session_tombstone(&t, &id, &s.session_id, "stop", "host", b)
            .await
            .unwrap();
    };
    let (v, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(f.call(), stop)
    })
    .await
    .unwrap();
    f.adapter.resume_write.as_ref().unwrap().notify_one();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        f.adapter.received.notified(),
    )
    .await
    .unwrap();
    assert_eq!(v["outcome"], "known_no_effect", "{v}");
    assert!(f.adapter.requests.lock().unwrap().is_empty());
    assert_eq!(
        rt.mcp_open(&principal(ISSUER), &f.grant)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
}
