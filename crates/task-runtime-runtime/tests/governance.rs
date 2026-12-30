//! Host bridge and signed run history.
mod support;
use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::{
    fakes::inference::FakeInference,
    traits::{Message, MessageRole},
};
use task_runtime_conformance::verifier::{verify, VerifierInputs};
use task_runtime_core::{
    interrupt::BridgeInterruptV1, reason::ReasonCode, records::policy::BudgetMode,
};
use task_runtime_runtime::{
    export::{ExportOptions, RedactionClass},
    governance::*,
    inference::BridgeInferenceRequest,
};

const ENDPOINT: &str = "inference/local-1";
fn policy() -> RunPolicy {
    let supplies = std::collections::BTreeSet::from([ENDPOINT.to_owned()]);
    RunPolicy {
        workflow_step: "review".into(),
        policy_generation: 1,
        authorized: Units {
            operations: 20,
            tokens: 1000,
        },
        budget_mode: BudgetMode::HardCap,
        allow_critic_delegation: true,
        max_lifetime_subgrants_per_parent: None,
        admitted_profile_models: [(
            ENDPOINT.into(),
            Supply {
                model: "model/local-1".into(),
                clearance: Default::default(),
                local_owned: true,
                capable: true,
            },
        )]
        .into(),
        allowed_model_supplies: supplies.clone(),
        critic_role_supplies: supplies.clone(),
        labels: Default::default(),
        obligations: Default::default(),
        denials: Default::default(),
        workspace_paths: ["src/main.rs".into()].into(),
        compaction: Some(CompactionGrant {
            allowed_supplies: supplies,
            max_compaction_budget_ppm: None,
        }),
    }
}
fn auth(n: u32) -> ReviewAuthorization {
    ReviewAuthorization {
        parent_task_id: task_id(n),
        parent_run_epoch: 1,
        parent_policy_generation: 1,
        workflow_step: "review".into(),
        budget_cap: Units {
            operations: 2,
            tokens: 200,
        },
        lease_expires_at_ms: at(NOW).unix_ms() + 50000,
    }
}
fn watermark() -> BridgeInterruptV1 {
    serde_json::from_str(include_str!("../../../fixtures/bridge-watermark.json")).unwrap()
}
async fn ask(l: &mut Lane, v: Value) -> Value {
    l.lines.send(serde_json::to_vec(&v).unwrap()).unwrap();
    serde_json::from_slice(&l.answers.recv().await.unwrap()).unwrap()
}
fn request(text: &str) -> BridgeInferenceRequest {
    BridgeInferenceRequest {
        messages: vec![Message {
            role: MessageRole::User,
            content: text.into(),
        }],
        max_units: 80,
        max_prompt_units: 40,
    }
}
#[tokio::test]
async fn receipt_is_scoped_and_redelivery_is_stable() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut l, _run) = started(&h, &lanes, 1).await;
    let rt = &h.runtime;
    let id = task_id(1);
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    for _ in 0..2 {
        rt.interrupt(&id, 1, watermark()).await.unwrap()
    }
    let poll = json!({"op":"poll_interrupts","id":"a"});
    let first = ask(&mut l, poll.clone()).await;
    assert_eq!(first["pending_interrupts"].as_array().unwrap().len(), 1);
    let next = ask(&mut l, poll).await;
    assert_eq!(next["ok"], false);
    assert_eq!(first["pending_interrupts"], next["pending_interrupts"]);
    let spoof = ask(
        &mut l,
        json!({"op":"ack_interrupt","id":"b","parent_task_id":"spoof","interrupt_seq":1}),
    )
    .await;
    assert_eq!(spoof["error"]["reason_code"], "UNKNOWN_SECURITY_FIELD");
    let ack = json!({"op":"ack_interrupt","id":"b","interrupt_seq":1});
    assert_eq!(ask(&mut l, ack.clone()).await["ok"], false);
    h.clock.set(at("2026-10-31T12:00:00.100+00:00"), 100, 1);
    assert_eq!(ask(&mut l, ack).await["ok"], true);
    let count = evidence_kinds(&h.admin).len();
    for _ in 0..2 {
        let ack = ask(
            &mut l,
            json!({"op":"ack_interrupt","id":"b","interrupt_seq":1}),
        )
        .await;
        assert_eq!(ack["ok"], true);
        assert!(ack.get("pending_interrupts").is_none());
        assert_eq!(count, evidence_kinds(&h.admin).len());
    }
}
#[tokio::test]
async fn signed_model_and_review_history() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        owned_placement: true,
        inference: Some(Arc::new(FakeInference::new(ENDPOINT, "ok", 5, 1, false))),
        ..lane_setup(&lanes)
    });
    let (mut l, _run) = started_with(&h, &lanes, 1, inference_grant_request(1, 1, 1000)).await;
    let (mut other, _other) = started(&h, &lanes, 2).await;
    let rt = &h.runtime;
    let id = task_id(1);
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    let mut p = policy();
    p.allowed_model_supplies.clear();
    p.budget_mode = BudgetMode::Estimate;
    rt.enable_v03(&task_id(2), 1, p).await.unwrap();
    assert!(rt.authorize_review(auth(2)).is_err());
    assert_eq!(
        rt.compact(&task_id(2), 1, request("a"))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::CompactionDenied
    );
    let key = rt.authorize_review(auth(1)).unwrap();
    let req = json!({"id":"c","op":"request_critic","authorization_id":key,"files":{"src/main.rs":"review"}});
    assert_eq!(ask(&mut other, req.clone()).await["ok"], false);
    let mut bad = req.clone();
    bad["role"] = json!("subagent");
    assert_eq!(ask(&mut l, bad).await["ok"], false);
    let a = ask(&mut l, req.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a, ask(&mut l, req).await);
    let child = serde_json::from_value(a["result"]["child_id"].clone()).unwrap();
    h.secrets.fail_resolves();
    assert_eq!(
        rt.request_inference(&id, 1, request("denied"))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::DependencyUnavailable
    );
    h.secrets.allow_resolves();
    rt.request_inference(&id, 1, request("a")).await.unwrap();
    rt.compact(&id, 1, request("a")).await.unwrap();
    rt.request_inference(&id, 1, request("b")).await.unwrap();
    rt.critic_inference(&id, 1, &child, request("x"))
        .await
        .unwrap();
    rt.finish_critic(&id, 1, &child).await.unwrap();
    rt.interrupt(&id, 1, watermark()).await.unwrap();
    let narrow=serde_json::from_value(json!({"kind":"approver_directive","severity":"directive","payload":{"directive_code":"scope_narrowed","applied_policy_generation":2}})).unwrap();
    rt.interrupt(&id, 1, narrow).await.unwrap();
    assert!(rt.request_inference(&id, 1, request("c")).await.is_err());
    verify_signed(&h, &id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_before_handoff_has_a_signed_refusal() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane, _run) = started_with(&h, &lanes, 1, inference_grant_request(1, 1, 1000)).await;
    let id = task_id(1);
    let rt = h.runtime.clone();
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    h.secrets.resolve_hook.arm(1, move || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(rt.interrupt(&task_id(1), 1, revoke()))
                .unwrap()
        })
    });
    assert!(h
        .runtime
        .request_inference(&id, 1, request("x"))
        .await
        .is_err());
    assert_eq!(stored(&h, 1)["root"]["held"], json!({}));
    verify_signed(&h, &id).await;
}

async fn verify_signed(h: &Harness, id: &task_runtime_core::ids::Id) {
    let rt = &h.runtime;
    write_secret(
        &h.dir.path().join("secrets"),
        "bundle-seed",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    );
    let bundle = rt
        .export_evidence(
            &principal(1007),
            id,
            "governed",
            ExportOptions {
                redaction_class: RedactionClass::Default,
                sign_with: Some("audit-key-1".into()),
            },
        )
        .await
        .unwrap();
    let report = verify(
        &bundle.path,
        &VerifierInputs {
            evaluation_time: at("2026-11-28T12:00:00.000+00:00"),
            trust_store: Some(fixture("trust/keys.toml")),
            status_history: Some(fixture("trust/status-history.json")),
            verifier_policy: Some(fixture("trust/verifier-policy.json")),
            expected_head: None,
        },
    );
    assert_eq!(
        report.exit_status, 0,
        "{:?} {:?}",
        report.chain, report.schema
    );
}

fn stored(h: &Harness, n: u32) -> Value {
    let state = h
        .admin
        .read(|tx| tx.governed_run(&task_id(n), 1))
        .unwrap()
        .unwrap();
    serde_json::from_slice(&state).unwrap()
}
fn revoke() -> BridgeInterruptV1 {
    serde_json::from_value(json!({
    "kind":"policy_revoked","severity":"halt",
    "payload":{"revocation_reason_code":"grant_revoked","revoked_generation":1}
    }))
    .unwrap()
}
fn files() -> std::collections::BTreeMap<String, String> {
    [("src/main.rs".into(), "review".into())].into()
}

#[tokio::test]
async fn halt_and_drain_survive_a_full_queue_and_recovery() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane, run) = started(&h, &lanes, 1).await;
    let id = task_id(1);
    let rt = &h.runtime;
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    for n in 0..61 {
        let mut v = json!(watermark());
        v["payload"]["remaining_units"] = json!(n);
        rt.interrupt(&id, 1, serde_json::from_value(v).unwrap())
            .await
            .unwrap();
    }
    let drain=serde_json::from_value(json!({"kind":"lease_expiring","severity":"drain","effective_deadline_ms":10,"payload":{"lease_expires_at_ms":10}})).unwrap();
    rt.interrupt(&id, 1, drain).await.unwrap();
    rt.interrupt(&id, 1, revoke()).await.unwrap();
    run.await.unwrap().unwrap();
    let before = stored(&h, 1);
    assert_eq!(before["closed"], true);
    assert_eq!(before["pending"].as_array().unwrap().len(), 63);
    h.restart().recover().await.unwrap();
    assert_eq!(before["pending"], stored(&h, 1)["pending"]);
}
#[tokio::test]
async fn projected_uncertain_effect_is_never_sent_twice() {
    use task_runtime_adapters::fakes::target::Script;
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, _run) = started(&h, &lanes, 1).await;
    let id = task_id(1);
    let rt = &h.runtime;
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    let a = approved_attempt(&h, 1, 42).await;
    h.target.set_script(Script::LostResponseAfterAccept);
    rt.dispatch(&id, &a.action_id).await.unwrap();
    assert!(rt.dispatch(&id, &a.action_id).await.is_err());
    assert_eq!(h.target.sent(), 1);
    assert_eq!(
        stored(&h, 1)["root"]["held"][a.attempt_id.as_str()]["operations"],
        1
    );
    let response = ask(
        &mut lane,
        json!({"id":"a","op":"get_action","action_id":a.action_id}),
    )
    .await;
    assert_eq!(
        response["result"]["outcome_state"], "outcome_uncertain",
        "{response}"
    );
    assert_eq!(response["result"].as_object().unwrap().len(), 5);
}
#[tokio::test]
async fn narrowing_blocks_every_new_handoff() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane, _run) = started(&h, &lanes, 1).await;
    let id = task_id(1);
    let rt = &h.runtime;
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    let key = rt.authorize_review(auth(1)).unwrap();
    let child = rt
        .request_critic(&id, 1, key.as_str(), files())
        .await
        .unwrap();
    let other = rt.authorize_review(auth(1)).unwrap();
    let a = approved_attempt(&h, 1, 42).await;
    let narrow = serde_json::from_value(json!({
    "kind":"approver_directive","severity":"directive",
    "payload":{"directive_code":"scope_narrowed","applied_policy_generation":2}
    }))
    .unwrap();
    rt.interrupt(&id, 1, narrow).await.unwrap();
    assert!(rt
        .request_critic(&id, 1, other.as_str(), files())
        .await
        .is_err());
    assert!(rt
        .critic_inference(&id, 1, &child, request("x"))
        .await
        .is_err());
    assert!(rt.compact(&id, 1, request("x")).await.is_err());
    assert!(rt.request_inference(&id, 1, request("x")).await.is_err());
    let _ = rt.dispatch(&id, &a.action_id).await;
    assert_eq!(h.target.sent(), 0);
    assert_eq!(stored(&h, 1)["policy"]["policy_generation"], 2);
}
#[tokio::test]
async fn expired_parent_denies_launch_without_a_lifecycle_tick() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane, _run) = started(&h, &lanes, 1).await;
    let id = task_id(1);
    let rt = &h.runtime;
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    let mut right = auth(1);
    right.lease_expires_at_ms = at(NOW).plus_seconds(99999).unix_ms();
    let key = rt.authorize_review(right).unwrap();
    h.clock.set(at(NOW).plus_seconds(86400), 86400000, 1);
    assert!(rt
        .request_critic(&id, 1, key.as_str(), files())
        .await
        .is_err());
    assert_eq!(stored(&h, 1)["children"], json!({}));
}

#[derive(Default)]
struct Blocked {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
#[async_trait::async_trait]
impl task_runtime_adapters::traits::InferenceAdapter for Blocked {
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        HangingInference.capabilities()
    }
    async fn complete(
        &self,
        req: &task_runtime_adapters::traits::InferenceRequest,
        credential: &task_runtime_adapters::traits::Secret,
    ) -> Result<
        task_runtime_adapters::traits::InferenceResult,
        task_runtime_adapters::traits::DispatchError,
    > {
        self.entered.notify_one();
        self.release.notified().await;
        FakeInference::new(ENDPOINT, "ok", 6, 1, false)
            .complete(req, credential)
            .await
    }
}

#[tokio::test]
async fn revoke_while_each_model_class_is_in_flight() {
    for class in ["primary", "compaction", "critic"] {
        let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
        let blocked = Arc::new(Blocked::default());
        let h = Harness::build(Setup {
            owned_placement: true,
            inference: Some(blocked.clone()),
            ..lane_setup(&lanes)
        });
        let (_lane, _run) = started_with(&h, &lanes, 1, inference_grant_request(1, 1, 1000)).await;
        let id = task_id(1);
        let rt = h.runtime.clone();
        rt.enable_v03(&id, 1, policy()).await.unwrap();
        let right = rt.authorize_review(auth(1)).unwrap();
        let child = rt
            .request_critic(&id, 1, right.as_str(), files())
            .await
            .unwrap();
        let job = tokio::spawn(async move {
            let id = task_id(1);
            match class {
                "primary" => rt.request_inference(&id, 1, request("x")).await,
                "compaction" => rt.compact(&id, 1, request("x")).await,
                _ => rt.critic_inference(&id, 1, &child, request("x")).await,
            }
        });
        let limit = std::time::Duration::from_secs(3);
        tokio::time::timeout(limit, blocked.entered.notified())
            .await
            .unwrap();
        let state = stored(&h, 1);
        let c = &state["children"][right.as_str()];
        assert_eq!(c["grant"]["allowed_action_classes"], json!([]));
        assert_eq!(c["grant"]["delegation_depth"], 1);
        assert_eq!(
            c["grant"]["authorization"]["budget_cap"],
            json!({"operations":2,"tokens":200})
        );
        let root = &state["root"]["held"];
        let held = if class == "critic" {
            assert_eq!(root, &json!({}));
            &c["account"]["held"]
        } else {
            root
        };
        assert_eq!(
            held.as_object().unwrap().values().next().unwrap(),
            &json!({"operations":1,"tokens":80})
        );
        if class == "compaction" {
            assert_eq!(
                h.runtime
                    .compact(&id, 1, request("y"))
                    .await
                    .unwrap_err()
                    .reason_code,
                ReasonCode::CompactionDenied
            );
        }
        tokio::time::timeout(limit, h.runtime.interrupt(&id, 1, revoke()))
            .await
            .unwrap()
            .unwrap();
        let during = stored(&h, 1);
        assert_eq!(during["closed"], true);
        assert_eq!(
            during["children"][right.as_str()]["refunded"],
            class != "critic"
        );
        blocked.release.notify_one();
        job.await.unwrap().unwrap();
        let after = stored(&h, 1);
        assert_eq!(after["children"][right.as_str()]["refunded"], true);
        assert_eq!(after["root"]["settled"], json!({"operations":1,"tokens":7}));
        assert_eq!(after["root"]["held"], json!({}));
        assert!(h
            .runtime
            .request_inference(&id, 1, request("z"))
            .await
            .is_err());
    }
}

#[tokio::test]
async fn admission_limits_and_path_checks_precede_launch() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let rt = &h.runtime;
    let id = task_id(1);
    rt.create_task(&principal(ISSUER), create_request(1))
        .await
        .unwrap();
    rt.issue_grant(&principal(ISSUER), &id, grant_request(1, 1))
        .await
        .unwrap();
    let mut p = policy();
    p.max_lifetime_subgrants_per_parent = Some(2);
    p.workspace_paths.insert("../bad".into());
    let _run = rt.start_task_v03(&principal(ISSUER), &id, p).await.unwrap();
    let mut lane = lanes.take_lane();
    assert_eq!(
        ask(&mut lane, json!({"op":"poll_interrupts","id":"first"})).await["ok"],
        true
    );
    let mut children = Vec::new();
    for _ in 0..2 {
        let k = rt.authorize_review(auth(1)).unwrap();
        assert!(rt
            .request_critic(&id, 1, k.as_str(), [("../bad".into(), "x".into())].into())
            .await
            .is_err());
        assert!(rt
            .request_critic(
                &id,
                1,
                k.as_str(),
                [("src/main.rs".into(), "x".repeat(262145))].into()
            )
            .await
            .is_err());
        children.push(
            rt.request_critic(&id, 1, k.as_str(), files())
                .await
                .unwrap(),
        );
    }
    let k = rt.authorize_review(auth(1)).unwrap();
    assert!(rt
        .request_critic(&id, 1, k.as_str(), files())
        .await
        .is_err());
    rt.finish_critic(&id, 1, &children[0]).await.unwrap();
    assert!(rt
        .request_critic(&id, 1, k.as_str(), files())
        .await
        .is_err());
}

#[tokio::test]
async fn bridge_revoke_during_send_settles_reservation() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let blocked = Arc::new(Blocked::default());
    let h = Harness::build(Setup {
        inference: Some(blocked.clone()),
        ..lane_setup(&lanes)
    });
    let (lane, run) = started_with(&h, &lanes, 1, inference_grant_request(1, 1, 1000)).await;
    let id = task_id(1);
    h.runtime.enable_v03(&id, 1, policy()).await.unwrap();
    lane.lines.send(serde_json::to_vec(&json!({"op":"request_inference","id":"x","messages":[{"role":"user","content":"x"}],"max_units":80,"max_prompt_units":40})).unwrap()).unwrap();
    let limit = std::time::Duration::from_secs(3);
    tokio::time::timeout(limit, blocked.entered.notified())
        .await
        .unwrap();
    h.runtime.interrupt(&id, 1, revoke()).await.unwrap();
    tokio::task::yield_now().await;
    blocked.release.notify_one();
    tokio::time::timeout(limit, run)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(h
        .admin
        .read(|tx| tx.list_inference_in_state(task_runtime_store::InferenceState::Reserved))
        .unwrap()
        .is_empty());
    assert_eq!(
        stored(&h, 1)["root"]["settled"],
        json!({"operations":1,"tokens":7})
    );
}

#[tokio::test]
async fn failed_child_stop_is_local_to_one_recovered_run() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let mut active = vec![];
    for n in 1..=2 {
        active.push(started(&h, &lanes, n).await);
        let id = task_id(n);
        h.runtime.enable_v03(&id, 1, policy()).await.unwrap();
        let k = h.runtime.authorize_review(auth(n)).unwrap();
        let child = h
            .runtime
            .request_critic(&id, 1, k.as_str(), files())
            .await
            .unwrap();
        if n == 1 {
            *lanes.fail_stop.lock().unwrap() = Some(child);
        }
    }
    let rt = h.restart();
    let report = rt.recover().await.unwrap();
    assert_eq!(report.manual, vec![task_id(1)]);
    assert_eq!(
        stored(&h, 2)["children"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()["terminal"],
        true
    );
    *lanes.fail_stop.lock().unwrap() = None;
    assert!(rt.recover().await.unwrap().manual.is_empty());
}

#[tokio::test]
async fn policy_cannot_promote_an_unowned_endpoint() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane, _run) = started_with(&h, &lanes, 1, inference_grant_request(1, 1, 1000)).await;
    let id = task_id(1);
    h.runtime.enable_v03(&id, 1, policy()).await.unwrap();
    assert_eq!(
        h.runtime
            .compact(&id, 1, request("x"))
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::CompactionDenied
    );
}

#[tokio::test]
async fn subtree_revocation_stops_only_attached_critics() {
    use task_runtime_core::records::grant::{DelegatedApproval, Delegation};
    use task_runtime_runtime::delegation::ChildRequest;
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_policy(|v| {
        v["allow_bounded_delegation"] = json!(true);
        v["rules"][0]["budget_mode"] = json!("hard_cap");
    });
    let mut r = grant_request(1, 1);
    r.context_limits = vec!["source".into(), "policy".into()];
    r.required_approval_class = "operator_confirm".into();
    r.delegation = Delegation::Bounded {
        max_remaining_depth: 1,
        max_direct_children: 2,
        max_tree_grants: 3,
    };
    let (_lane, _run) = started_with(&h, &lanes, 1, r.clone()).await;
    let rt = &h.runtime;
    rt.enable_v03(&r.task_id, 1, policy()).await.unwrap();
    let root = rt
        .root_channel(&principal(ISSUER), &r.grant_id)
        .await
        .unwrap();
    let req = ChildRequest {
        actions: r.actions,
        targets: r.targets,
        context_limits: r.context_limits,
        budget_limits: r.budget_limits,
        approval: DelegatedApproval::OperatorConfirm,
        not_before: r.not_before,
        expires_at: r.not_before.plus_seconds(120),
        delegation: Delegation::None,
    };
    let (g, c) = rt.spawn_child(&root, &req, "child").await.unwrap();
    let k = rt.authorize_review(auth(1)).unwrap();
    rt.request_delegated_critic(&c, 1, k.as_str(), files())
        .await
        .unwrap();
    let mut unrelated = auth(1);
    unrelated.lease_expires_at_ms += 1;
    let second = rt.authorize_review(unrelated).unwrap();
    rt.request_critic(&r.task_id, 1, second.as_str(), files())
        .await
        .unwrap();
    rt.revoke_descendant(&c, &g.grant_id).await.unwrap();
    let state = stored(&h, 1);
    assert_eq!(state["children"][k.as_str()]["terminal"], true);
    assert_eq!(state["children"][second.as_str()]["terminal"], false);
    let sidecar = h.dir.path().join("runtime-revocations.json");
    std::fs::rename(&sidecar, h.dir.path().join("saved.json")).unwrap();
    std::fs::create_dir(&sidecar).unwrap();
    for _ in 0..2 {
        rt.revoke_grant(&principal(ISSUER), &r.task_id, &r.grant_id)
            .await
            .unwrap();
    }
    assert_eq!(stored(&h, 1)["children"][second.as_str()]["terminal"], true);
    assert_eq!(
        h.admin
            .evidence_walk(0)
            .unwrap()
            .iter()
            .filter(|row| row.entry.kind == "grant.revoked")
            .count(),
        2
    );
    let restarted = h.restart();
    restarted.recover().await.unwrap();
    assert!(!h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
    std::fs::remove_dir(&sidecar).unwrap();
    restarted.authority_tick().await.unwrap();
    for id in [&g.grant_id, &r.grant_id] {
        assert!(h.parts.revocation.is_revoked(id).await.unwrap());
    }
    assert!(h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn critic_checks_its_grant_before_each_inference() {
    use task_runtime_core::records::grant::{DelegatedApproval, Delegation};
    use task_runtime_runtime::delegation::ChildRequest;
    for external in [false, true] {
        let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
        let h = Harness::build(Setup {
            owned_placement: true,
            inference: Some(Arc::new(FakeInference::new(ENDPOINT, "ok", 5, 1, false))),
            ..lane_setup(&lanes)
        });
        h.write_policy(|v|{
            v["allow_bounded_delegation"]=json!(true);
            v["rules"]=json!([{"rule_id":"infer","adapter_id":"inference","methods":["inference"],"targets":[ENDPOINT],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false}]);
        });
        let mut r = inference_grant_request(1, 1, 1000);
        r.context_limits = vec!["source".into(), "policy".into()];
        r.delegation = Delegation::Bounded {
            max_remaining_depth: 1,
            max_direct_children: 1,
            max_tree_grants: 2,
        };
        r.required_approval_class = "none".into();
        let (_lane, _run) = started_with(&h, &lanes, 1, r.clone()).await;
        let rt = &h.runtime;
        rt.enable_v03(&r.task_id, 1, policy()).await.unwrap();
        let root = rt
            .root_channel(&principal(ISSUER), &r.grant_id)
            .await
            .unwrap();
        let (g, c) = rt
            .spawn_child(
                &root,
                &ChildRequest {
                    actions: r.actions,
                    targets: r.targets,
                    context_limits: r.context_limits,
                    budget_limits: units(&[("tokens", 200)]),
                    approval: DelegatedApproval::None,
                    not_before: r.not_before,
                    expires_at: r.not_before.plus_seconds(10),
                    delegation: Delegation::None,
                },
                "child",
            )
            .await
            .unwrap();
        let key = rt.authorize_review(auth(1)).unwrap();
        let critic = rt
            .request_delegated_critic(&c, 1, key.as_str(), files())
            .await
            .unwrap();
        rt.critic_inference(&r.task_id, 1, &critic, request("review"))
            .await
            .unwrap();
        let expected = if external {
            h.parts.revocation.revoke(&g.grant_id).await.unwrap();
            ReasonCode::GrantRevoked
        } else {
            h.clock.set(at(NOW).plus_seconds(11), 11000, 1);
            ReasonCode::GrantExpired
        };
        let failure = rt
            .critic_inference(&r.task_id, 1, &critic, request("review"))
            .await
            .unwrap_err();
        assert_eq!(failure.reason_code, expected);
        if !external {
            *lanes.fail_stop.lock().unwrap() = Some(critic.clone());
            assert!(rt.authority_tick().await.is_err());
            assert!(!h
                .admin
                .read(|tx| tx.get_reservation(&g.grant_id))
                .unwrap()
                .unwrap()
                .held
                .entries()
                .is_empty());
            *lanes.fail_stop.lock().unwrap() = None;
        }
        rt.authority_tick().await.unwrap();
        assert!(h
            .admin
            .read(|tx| tx.get_reservation(&g.grant_id))
            .unwrap()
            .unwrap()
            .held
            .entries()
            .is_empty());
        assert_eq!(stored(&h, 1)["children"][key.as_str()]["terminal"], true);
        assert_eq!(
            h.task(&r.task_id).unwrap().state,
            task_runtime_core::state::TaskState::Running
        );
    }
}

#[tokio::test]
async fn authority_tick_retries_paused_critics_and_checks_later_roots() {
    use task_runtime_core::records::grant::Delegation;
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_policy(|v| {
        v["allow_bounded_delegation"] = json!(true);
        v["rules"][0]["budget_mode"] = json!("hard_cap");
    });
    let rt = &h.runtime;
    let mut runs = vec![];
    let mut keys = vec![];
    for n in 1..=2 {
        let mut root = grant_request(n, n);
        if n == 1 {
            root.expires_at = at(NOW).plus_seconds(5);
        }
        runs.push(started_with(&h, &lanes, n, root).await);
        rt.enable_v03(&task_id(n), 1, policy()).await.unwrap();
        let key = rt.authorize_review(auth(n)).unwrap();
        if n == 1 {
            let critic = rt
                .request_critic(&task_id(n), 1, key.as_str(), files())
                .await
                .unwrap();
            *lanes.fail_stop.lock().unwrap() = Some(critic);
        } else {
            let mut later = grant_request(n, 3);
            later.context_limits = vec!["source".into(), "policy".into()];
            later.required_approval_class = "operator_confirm".into();
            later.delegation = Delegation::Bounded {
                max_remaining_depth: 1,
                max_direct_children: 1,
                max_tree_grants: 2,
            };
            let grant = rt
                .issue_grant(&principal(ISSUER), &task_id(n), later)
                .await
                .unwrap();
            let channel = rt
                .root_channel(&principal(ISSUER), &grant.grant_id)
                .await
                .unwrap();
            rt.request_delegated_critic(&channel, 1, key.as_str(), files())
                .await
                .unwrap();
            h.parts.revocation.revoke(&grant.grant_id).await.unwrap();
        }
        keys.push(key);
    }
    h.clock.set(at(NOW).plus_seconds(6), 6000, 1);
    rt.authority_tick().await.unwrap();
    assert_eq!(
        h.task(&task_id(1)).unwrap().state,
        task_runtime_core::state::TaskState::PausedDependency
    );
    assert_eq!(
        h.task(&task_id(2)).unwrap().state,
        task_runtime_core::state::TaskState::Running
    );
    assert_eq!(
        stored(&h, 2)["children"][keys[1].as_str()]["terminal"],
        true
    );
    assert_eq!(
        stored(&h, 1)["children"][keys[0].as_str()]["terminal"],
        false
    );
    assert_eq!(
        h.admin.read(|tx| tx.pending_revocations()).unwrap().len(),
        1
    );
    *lanes.fail_stop.lock().unwrap() = None;
    rt.authority_tick().await.unwrap();
    assert_eq!(
        stored(&h, 1)["children"][keys[0].as_str()]["terminal"],
        true
    );
    assert!(h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn observation_drains_both_critic_kinds_and_never_reopens_authority() {
    use task_runtime_core::records::grant::Delegation;
    use task_runtime_store::RevocationWork;
    for fail_delegated in [false, true] {
        let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
        let h = Harness::build(lane_setup(&lanes));
        h.write_policy(|v| {
            v["allow_bounded_delegation"] = json!(true);
            v["rules"][0]["budget_mode"] = json!("hard_cap");
        });
        let mut r = grant_request(1, 1);
        r.context_limits = vec!["source".into(), "policy".into()];
        r.required_approval_class = "operator_confirm".into();
        r.delegation = Delegation::Bounded {
            max_remaining_depth: 1,
            max_direct_children: 2,
            max_tree_grants: 3,
        };
        let _run = started_with(&h, &lanes, 1, r.clone()).await;
        let rt = &h.runtime;
        let id = &r.task_id;
        rt.enable_v03(id, 1, policy()).await.unwrap();
        let channel = rt
            .root_channel(&principal(ISSUER), &r.grant_id)
            .await
            .unwrap();
        let first = rt.authorize_review(auth(1)).unwrap();
        let delegated = rt
            .request_delegated_critic(&channel, 1, first.as_str(), files())
            .await
            .unwrap();
        let mut next = auth(1);
        next.lease_expires_at_ms += 1;
        let second = rt.authorize_review(next).unwrap();
        let plain = rt
            .request_critic(id, 1, second.as_str(), files())
            .await
            .unwrap();
        let spare = rt.authorize_review(auth(1)).unwrap();
        let s = observation_session(&h, 1).await;
        *lanes.fail_stop.lock().unwrap() = Some(if fail_delegated { delegated } else { plain });
        assert_eq!(
            observe(&h, &s, OBSERVATION_LIMITS)
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::DependencyUnavailable
        );
        assert!(rt
            .get_session_sinkhole(&s.session_id)
            .await
            .unwrap()
            .is_some());
        let state = stored(&h, 1);
        assert_eq!(
            state["children"][first.as_str()]["terminal"],
            !fail_delegated
        );
        assert_eq!(
            state["children"][second.as_str()]["terminal"],
            fail_delegated
        );
        let pending = h.admin.read(|tx| tx.pending_revocations()).unwrap();
        assert_eq!(
            pending.contains(&(r.grant_id.clone(), 1, RevocationWork::Subtree)),
            fail_delegated
        );
        assert_eq!(
            rt.request_critic(id, 1, spare.as_str(), files())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(
            rt.request_delegated_critic(&channel, 1, spare.as_str(), files())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        assert_eq!(
            rt.authorize_review(auth(1)).unwrap_err().reason_code,
            ReasonCode::AuthorityDenied
        );
        h.admin
            .immediate(|tx| tx.queue_revocation(id, 1, RevocationWork::Run))
            .unwrap();
        assert_eq!(
            rt.drain_task_revocations(id).await.unwrap_err().reason_code,
            ReasonCode::DependencyUnavailable
        );
        assert!(h
            .admin
            .read(|tx| tx.pending_revocations())
            .unwrap()
            .contains(&(id.clone(), 1, RevocationWork::Run)));
        *lanes.fail_stop.lock().unwrap() = None;
        rt.drain_task_revocations(id).await.unwrap();
        assert!(h
            .admin
            .read(|tx| tx.pending_revocations())
            .unwrap()
            .is_empty());
        let state = stored(&h, 1);
        for k in [first, second] {
            assert_eq!(state["children"][k.as_str()]["terminal"], true);
        }
    }
}

async fn live_critic(f: &Fixture) -> task_runtime_core::ids::Id {
    let rt = &f.h.runtime;
    let id = task_id(1);
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    let key = rt.authorize_review(auth(1)).unwrap();
    rt.request_critic(&id, 1, key.as_str(), files())
        .await
        .unwrap()
}

#[tokio::test]
async fn engagement_rechecks_the_session_after_concurrent_containment_or_session_changes() {
    for race in ["tombstone", "admin", "defense", "close", "open"] {
        let f = plain(1).await;
        let child = live_critic(&f).await;
        let s = observation_session(&f.h, 1).await;
        let rt = &f.h.runtime;
        let id = task_id(1);
        let gate = Arc::new(CriticGate::default());
        *f.lanes.stop_gate.lock().unwrap() = Some(gate.clone());
        let hard = matches!(race, "tombstone" | "admin" | "defense");
        let concurrent = async {
            gate.entered.notified().await;
            let tenant = &s.tenant_id;
            let boot = &s.boot_session_epoch;
            let session = &s.session_id;
            let task = &s.task_id;
            let peer = principal(1005);
            match race {
                "tombstone" => {
                    rt.commit_session_tombstone(tenant, task, session, "kill", "host", boot)
                        .await
                        .unwrap();
                }
                "admin" => {
                    rt.contain_task_as_admin(&principal(RUNTIME_ADMIN), tenant, &id)
                        .await
                        .unwrap();
                }
                "defense" => rt
                    .quarantine_task_for_defense(tenant, task, "kill", "host")
                    .await
                    .unwrap(),
                "close" => assert_eq!(
                    rt.close_session_cleanly(&peer, tenant, session, boot)
                        .await
                        .unwrap_err()
                        .reason_code,
                    ReasonCode::AuthorityDenied
                ),
                "open" => assert_eq!(
                    rt.open_session(&peer, tenant, task, boot)
                        .await
                        .unwrap_err()
                        .reason_code,
                    ReasonCode::AuthorityDenied
                ),
                _ => unreachable!(),
            }
            if !hard {
                gate.release.notify_one();
            }
        };
        let release_after_commit = async {
            if hard {
                while !rt.has_session_tombstone(&s.session_id).await.unwrap() {
                    tokio::task::yield_now().await;
                }
                gate.release.notify_one();
            }
        };
        let (engaged, (), ()) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
            tokio::join!(
                observe(&f.h, &s, OBSERVATION_LIMITS),
                concurrent,
                release_after_commit
            )
        })
        .await
        .unwrap();
        if hard {
            assert_eq!(
                engaged.unwrap_err().reason_code,
                ReasonCode::AuthorityDenied
            );
        } else {
            assert!(engaged.unwrap().escalated_at_ms.is_none());
            assert!(!rt.has_session_tombstone(&s.session_id).await.unwrap());
            assert_eq!(rt.list_session_sinkholes(None).await.unwrap().len(), 1);
            rt.quarantine_task_for_defense(&s.tenant_id, &s.task_id, "finish", "host")
                .await
                .unwrap();
        }
        assert_eq!(*f.lanes.stopped_critics.lock().unwrap(), vec![child]);
        let rows = rt.list_session_sinkholes(None).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].escalated_at_ms.is_some());
        assert_eq!(
            rows[0].close_reason,
            Some(neuronedge_os_types::SinkholeCloseReason::OperatorEscalated)
        );
        assert!(rt.has_session_tombstone(&s.session_id).await.unwrap());
        assert_eq!(rt.list_session_tombstones().await.unwrap().len(), 1);
        for grant in f.task().grant_ids {
            assert!(f.h.admin.read(|tx| tx.is_tombstoned(&grant)).unwrap());
            assert!(f.h.parts.revocation.is_revoked(&grant).await.unwrap());
        }
        assert!(f
            .h
            .admin
            .read(|tx| tx.pending_revocations_for_task(&id))
            .unwrap()
            .is_empty());
        assert!(f
            .h
            .admin
            .read(|tx| tx.get_active_session_for_task(&s.task_id))
            .unwrap()
            .is_none());
    }
}

#[tokio::test]
async fn engagement_during_workspace_launch_refuses_and_stops_the_critic() {
    let f = plain(1).await;
    let rt = &f.h.runtime;
    let id = task_id(1);
    rt.enable_v03(&id, 1, policy()).await.unwrap();
    let key = rt.authorize_review(auth(1)).unwrap();
    let s = observation_session(&f.h, 1).await;
    let gate = Arc::new(CriticGate::default());
    *f.lanes.launch_gate.lock().unwrap() = Some(gate.clone());
    let (launch, engage, ()) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        tokio::join!(
            rt.request_critic(&id, 1, key.as_str(), files()),
            async {
                gate.entered.notified().await;
                observe(&f.h, &s, OBSERVATION_LIMITS).await
            },
            async {
                while rt
                    .get_session_sinkhole(&s.session_id)
                    .await
                    .unwrap()
                    .is_none()
                {
                    tokio::task::yield_now().await;
                }
                gate.release.notify_one();
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(launch.unwrap_err().reason_code, ReasonCode::AuthorityDenied);
    engage.unwrap();
    let child = &stored(&f.h, 1)["children"][key.as_str()];
    assert_eq!(child["live"], false);
    assert_eq!(child["terminal"], true);
    assert_eq!(child["refunded"], true);
    let stops = f.lanes.stopped_critics.lock().unwrap();
    assert_eq!(stops.len(), 1);
    assert_eq!(child["grant"]["child_id"], stops[0].as_str());
}

#[tokio::test]
async fn drain_converges_when_authority_tick_queues_a_run_during_stop() {
    use task_runtime_store::RevocationWork;
    let f = world(
        1,
        Setup::default(),
        None,
        Some(|g| g.expires_at = at(NOW).plus_seconds(5)),
    )
    .await;
    let child = live_critic(&f).await;
    let rt = &f.h.runtime;
    let id = task_id(1);
    let gate = Arc::new(CriticGate::default());
    *f.lanes.stop_gate.lock().unwrap() = Some(gate.clone());
    f.h.clock.set(at(NOW).plus_seconds(6), 6000, 1);
    let pending = || {
        f.h.admin
            .read(|tx| tx.pending_revocations_for_task(&id))
            .unwrap()
    };
    assert!(pending().is_empty());
    let (drain,tick,())=tokio::time::timeout(std::time::Duration::from_secs(4),async{
        tokio::join!(biased;rt.drain_task_revocations(&id),async{
            gate.entered.notified().await;
            rt.authority_tick().await
        },async{
            while !pending().contains(&(id.clone(),1,RevocationWork::Run)){tokio::task::yield_now().await;}
            gate.release.notify_one();
        })
    }).await.unwrap();
    drain.unwrap();
    tick.unwrap();
    assert!(pending().is_empty());
    assert_eq!(*f.lanes.stopped_critics.lock().unwrap(), vec![child]);
}

#[tokio::test]
async fn drain_stops_live_critics_across_run_epochs_without_queued_work() {
    let f = plain(1).await;
    let first = live_critic(&f).await;
    let rt = &f.h.runtime;
    let id = task_id(1);
    // Seed a second persisted run with its own live child, as after interrupted teardown.
    let second = support::id("critic_00000000000000000000000000000002");
    let mut state = stored(&f.h, 1);
    let child = state["children"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    assert_eq!(child["live"], true);
    child["grant"]["child_id"] = json!(second);
    child["grant"]["authorization"]["parent_run_epoch"] = json!(2);
    f.h.admin
        .immediate(|tx| tx.put_governed_run(&id, 2, &serde_json::to_vec(&state).unwrap()))
        .unwrap();
    assert!(f
        .h
        .admin
        .read(|tx| tx.pending_revocations())
        .unwrap()
        .is_empty());
    rt.drain_task_revocations(&id).await.unwrap();
    let stops = f.lanes.stopped_critics.lock().unwrap();
    assert_eq!(stops.len(), 2);
    assert!(stops.contains(&first) && stops.contains(&second));
    for epoch in [1, 2] {
        let bytes =
            f.h.admin
                .read(|tx| tx.governed_run(&id, epoch))
                .unwrap()
                .unwrap();
        let state: Value = serde_json::from_slice(&bytes).unwrap();
        let child = state["children"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(child["live"], false);
        assert_eq!(child["terminal"], true);
        assert_eq!(child["refunded"], true);
    }
}

#[tokio::test]
async fn imported_critic_needs_fresh_sync() {
    let f = coordinated(1, "local").await;
    let rt = &f.h.runtime;
    rt.enable_v03(&task_id(1), 1, policy()).await.unwrap();
    let key = rt.authorize_review(auth(1)).unwrap();
    attach_sync(&f.h);
    for seconds in [0, 31] {
        if seconds != 0 {
            f.h.clock.set(at(NOW).plus_seconds(5), 5000, 1);
            assert!(!f.h.runtime.reconnect_fence_closed());
        }
        f.h.clock
            .set(at(NOW).plus_seconds(seconds), seconds * 1000, 1);
        assert_eq!(
            rt.request_critic(&task_id(1), 1, key.as_str(), files())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::CoordinatorUnavailable
        );
        assert!(rt.reconnect_fence_closed());
        rt.reconnect_sync().await.unwrap();
    }
    rt.request_critic(&task_id(1), 1, key.as_str(), files())
        .await
        .unwrap();
}
