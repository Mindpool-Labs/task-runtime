use crate::support::*;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use task_runtime_adapters::reference::{EdgeObserveAdapter, MotionEnvelopeAdapter};
use task_runtime_core::{
    ed25519::SigningKey,
    motion::*,
    reason::ReasonCode,
    records::{
        action_intent::ActionIntent,
        grant::{BudgetValue, BudgetValues},
    },
};
use task_runtime_runtime::motion::{AuditStorageProbe, SimReceiver};
const MOTION: &str = "motion_envelope.patrol_velocity_envelope";
const OBSERVE: &str = "edge_observe.record_observation";
const TARGET_M: &str = "motion://bot/robots/bot/cmd_vel";
const TARGET_O: &str = "observe://station/light";
fn key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}
#[derive(Default)]
struct Receiver {
    stops: Mutex<Vec<SignedEnvelope<SignedMotionCommandV1>>>,
    negative: bool,
    challenge_ttl: Option<u64>,
    replay: Option<SignedEnvelope<ReceiverChallengeV1>>,
    during_challenge: Option<Box<dyn Fn() + Send + Sync>>,
    endpoint: Option<&'static str>,
    domain: Option<&'static str>,
    gate: Option<tokio::sync::Notify>,
    entered: tokio::sync::Notify,
    during_open: Option<Box<dyn Fn() + Send + Sync>>,
}
#[async_trait::async_trait]
impl SimReceiver for Receiver {
    fn isolated_sim_domain_id(&self) -> &str {
        self.domain.unwrap_or("sim://test")
    }
    fn direct_control_socket(&self) -> &str {
        self.endpoint.unwrap_or("/run/test.sock")
    }
    async fn challenge(
        &self,
        host: &str,
    ) -> Result<SignedEnvelope<ReceiverChallengeV1>, ReasonCode> {
        if let Some(cb) = &self.during_challenge {
            cb();
        }
        if let Some(old) = &self.replay {
            return Ok(old.clone());
        }
        SignedEnvelope::sign(
            ReceiverChallengeV1 {
                host_request_nonce_hex: host.into(),
                receiver_session_id: "session".into(),
                receiver_nonce_hex: "f".repeat(64),
                actuator_id: "sim://bot".into(),
                boot_generation: "1".into(),
                challenge_ttl_ms: self.challenge_ttl.unwrap_or(1000),
            },
            &key(),
        )
    }
    async fn open(
        &self,
        m: SignedEnvelope<EnvelopeOpenV1>,
    ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>, ReasonCode> {
        m.verify(key().verifying_key().as_bytes())?;
        let o = m.payload;
        if let Some(callback) = &self.during_open {
            callback();
            assert!(
                self.stops.lock().unwrap().is_empty(),
                "the stop must follow the first open poll"
            );
        }
        self.entered.notify_one();
        if let Some(g) = &self.gate {
            g.notified().await
        }
        SignedEnvelope::sign(
            EnvelopeOpenAckV1 {
                receiver_session_id: o.receiver_session_id,
                receiver_nonce_hex: o.receiver_nonce_hex,
                envelope_id: o.envelope_id,
                attempt_id: o.attempt_id,
                actuator_id: o.actuator_id,
                accepted: !self.negative,
                opened_offset_ms: 0,
            },
            &key(),
        )
    }
    fn stop(&self, c: &SignedEnvelope<SignedMotionCommandV1>) {
        self.stops.lock().unwrap().push(c.clone())
    }
}
#[derive(Debug)]
struct Capacity(AtomicU64);
impl AuditStorageProbe for Capacity {
    fn available_bytes(&self) -> std::io::Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
fn config() -> PinnedSimActuatorConfig {
    PinnedSimActuatorConfig {
        robot_id: "bot".into(),
        isolated_sim_domain_id: "sim://test".into(),
        direct_control_socket: "/run/test.sock".into(),
        receiver_pubkey_ed25519: key().verifying_key().to_bytes(),
        authorized_publisher_id: "host".into(),
        coordinate_frame_id: "map".into(),
        sim_hard_linear_mm_s: 500,
        sim_hard_angular_mrad_s: 500,
        sim_t_stop_max_ms: 100,
        sim_footprint_radius_mm: 10,
        sim_min_pose_uncertainty_mm: 5,
        link_margin_ms: 50,
    }
}
fn action() -> Value {
    json!({"robot_id":"bot","operation":"patrol_velocity_envelope","max_linear_mm_s":500,"max_angular_mrad_s":500,"geofence_mm":{"min_x_mm":-5000,"max_x_mm":5000,"min_y_mm":-5000,"max_y_mm":5000},"t_stop_max_ms":100,"max_hold_ms":500,"envelope_ttl_ms":10000,"max_setpoints":4})
}
fn input() -> Value {
    let mut i = action();
    for k in ["operation", "max_setpoints", "envelope_ttl_ms"] {
        i.as_object_mut().unwrap().remove(k);
    }
    i["schema_version"] = json!("1.0");
    i["pose_uncertainty_mm"] = json!(5);
    i["pose_max_age_ms"] = json!(100);
    i["max_envelope_ttl_ms"] = json!(10000);
    i
}
fn harness() -> (Harness, Arc<Capacity>) {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let mut setup = lane_setup(&lanes);
    setup.profile_mutation = Some(|p| {
        let c = &mut p["eligible_task_classes"];
        c["consequence_classes"] = json!(["simulated-bounded-motion", "stationary-observation"]);
        c["task_classes"] = json!([EDGE_OBSERVE_WORKFLOW, EDGE_MOTION_WORKFLOW]);
        c["tools"] = json!([EDGE_OBSERVE_ADAPTER, EDGE_MOTION_ADAPTER]);
        c["external_action_classes"] = c["tools"].clone();
        c["human_approval_classes"] = json!(["not-required"]);
    });
    let mut h = Harness::build(setup);
    let capacity = Arc::new(Capacity(AtomicU64::new(u64::MAX)));
    h.config.audit_storage_guard = Some(capacity.clone());
    h.config.pinned_sim_actuators.insert("bot".into(), config());
    h.parts
        .actions
        .insert(EDGE_MOTION_ADAPTER.into(), Arc::new(MotionEnvelopeAdapter));
    h.parts
        .actions
        .insert(EDGE_OBSERVE_ADAPTER.into(), Arc::new(EdgeObserveAdapter));
    for (name, data) in [
        (
            EDGE_OBSERVE_WORKFLOW,
            include_str!("../../../../fixtures/workflows/edge-observe-1.json"),
        ),
        (
            EDGE_MOTION_WORKFLOW,
            include_str!("../../../../fixtures/workflows/edge-motion-envelope-1.json"),
        ),
    ] {
        let mut w: task_runtime_core::records::workflow::WorkflowContract =
            serde_json::from_str(data).unwrap();
        w.task_requirements.runtime = workflow().task_requirements.runtime;
        h.config.workflows.push(w);
        h.config.workflow_profiles.insert(
            name.into(),
            h.config.workflow_profiles["change-review"].clone(),
        );
    }
    h.runtime = h.restart();
    h.write_policy(|p|{
p["allow_bounded_delegation"]=json!(true);p["rules"]=json!([{"rule_id":"motion","adapter_id":EDGE_MOTION_ADAPTER,"methods":[MOTION],"targets":[TARGET_M],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false},{"rule_id":"observe","adapter_id":EDGE_OBSERVE_ADAPTER,"methods":[OBSERVE],"targets":[TARGET_O],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false}]);
});
    (h, capacity)
}
async fn start(h: &Harness, n: u32, motion: bool) {
    start_scoped(h, n, motion, false).await
}
async fn start_scoped(h: &Harness, n: u32, motion: bool, imported: bool) {
    start_configured(h, n, motion, imported, input(), false).await
}
async fn start_configured(
    h: &Harness,
    n: u32,
    motion: bool,
    imported: bool,
    motion_input: Value,
    delegated: bool,
) {
    let mut req = create_request(n);
    if imported {
        req.external_refs
            .push(task_runtime_core::records::task_run::ExternalRef {
                kind: "coordinator".into(),
                coordinator_id: Some("local".into()),
                proposal_ref: None,
            });
    }
    let (workflow, adapter, method, target, unit, value) = if motion {
        (
            EDGE_MOTION_WORKFLOW,
            EDGE_MOTION_ADAPTER,
            MOTION,
            TARGET_M,
            "motion_setpoints",
            motion_input,
        )
    } else {
        (
            EDGE_OBSERVE_WORKFLOW,
            EDGE_OBSERVE_ADAPTER,
            OBSERVE,
            TARGET_O,
            "observation_records",
            json!({"schema_version":"1.0","node_id":"station","sensor_channels":["light"],"max_records_per_epoch":1}),
        )
    };
    req.workflow_id = workflow.into();
    req.input = serde_json::to_vec(&value).unwrap();
    let p = principal(ISSUER);
    h.runtime.create_task(&p, req).await.unwrap();
    let mut g = grant_request(n, n);
    g.audience = adapter.into();
    g.actions = vec![method.into()];
    g.targets = vec![target.into()];
    g.required_approval_class = "none".into();
    g.budget_limits = BudgetValues::new(vec![
        BudgetValue {
            unit: "operations".into(),
            amount: 50,
        },
        BudgetValue {
            unit: unit.into(),
            amount: 50,
        },
    ])
    .unwrap();
    if delegated {
        g.delegation = task_runtime_core::records::grant::Delegation::Bounded {
            max_remaining_depth: 2,
            max_direct_children: 4,
            max_tree_grants: 8,
        };
        g.context_limits = vec!["source".into(), "policy".into()];
    }
    h.runtime.issue_grant(&p, &task_id(n), g).await.unwrap();
    h.runtime.start_task(&p, &task_id(n)).await.unwrap();
}
async fn propose(h: &Harness, n: u32) -> ActionIntent {
    h.runtime
        .propose_action(&task_id(n), 1, action(), EDGE_MOTION_ADAPTER, "motion")
        .await
        .unwrap()
}
async fn opened(h: &Harness, n: u32) -> (ActionIntent, Arc<Receiver>) {
    start(h, n, true).await;
    let a = propose(h, n).await;
    let r = Arc::new(Receiver::default());
    h.runtime
        .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
        .await
        .unwrap();
    (a, r)
}
fn pose() -> TrustedPoseV1 {
    TrustedPoseV1 {
        receiver_session_id: "session".into(),
        receiver_nonce_hex: "f".repeat(64),
        actuator_id: "sim://bot".into(),
        coordinate_frame_id: "map".into(),
        pose_seq: 1,
        x_mm: 0,
        y_mm: 0,
        pose_offset_ms: 0,
        uncertainty_mm: 5,
    }
}
fn ack(s: &SignedMotionCommandV1) -> SignedEnvelope<SafeStopAckV1> {
    SignedEnvelope::sign(
        SafeStopAckV1 {
            receiver_session_id: s.receiver_session_id.clone(),
            receiver_nonce_hex: s.receiver_nonce_hex.clone(),
            envelope_id: s.envelope_id.clone(),
            attempt_id: s.attempt_id.clone(),
            task_id: s.task_id.clone(),
            run_epoch: s.run_epoch,
            actuator_id: s.actuator_id.clone(),
            stop_seq: s.seq,
            stop_reason: s.stop_reason.unwrap(),
            stop_accepted: true,
            observed_stationary: true,
            observed_linear_mm_s: 0,
            observed_angular_mrad_s: 0,
            observed_offset_ms: 0,
        },
        &key(),
    )
    .unwrap()
}
