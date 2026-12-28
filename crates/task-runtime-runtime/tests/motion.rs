//! Exercise the broker and an isolated in-memory receiver with deterministic time.
mod support;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use support::*;
use task_runtime_adapters::reference::{EdgeObserveAdapter, MotionEnvelopeAdapter};
use task_runtime_core::{
    digest::Digest,
    ed25519::SigningKey,
    motion::*,
    reason::ReasonCode,
    records::{
        action_intent::{ActionIntent, ActionState},
        grant::{BudgetValue, BudgetValues},
    },
    state::TaskState,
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
            include_str!("../../../fixtures/workflows/edge-observe-1.json"),
        ),
        (
            EDGE_MOTION_WORKFLOW,
            include_str!("../../../fixtures/workflows/edge-motion-envelope-1.json"),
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
#[tokio::test]
async fn signed_stop_charges_only_emitted_commands() {
    let (h, _) = harness();
    let (a, r) = opened(&h, 1).await;
    let rt = &h.runtime;
    let pose = SignedEnvelope::sign(pose(), &key()).unwrap();
    let cmd = rt.evaluate_setpoint(&a.task_id, 100, 0, &pose).unwrap();
    assert_eq!(
        (
            cmd.payload.seq,
            cmd.payload.apply_by_offset_ms,
            cmd.payload.hold_until_offset_ms
        ),
        (1, 50, 500)
    );
    assert_eq!(
        rt.evaluate_setpoint(&a.task_id, i64::MIN, 0, &pose)
            .unwrap_err()
            .reason_code,
        ReasonCode::EnvelopeBoundsExceeded
    );
    let stop = rt
        .request_stop_envelope(&a.task_id, StopReason::Cancelled)
        .unwrap();
    assert_eq!(stop.payload.stop_reason, Some(StopReason::BoundsViolation));
    assert_eq!(r.stops.lock().unwrap().len(), 1);
    let receipt = rt
        .settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
        .await
        .unwrap();
    let task = h.task(&a.task_id).unwrap();
    assert_eq!(task.state, TaskState::PausedDependency);
    let lease = h.lease_of(&task);
    assert!(lease.stopped_at.is_some());
    assert_eq!(lease.reason_code, ReasonCode::EnvelopeBoundsExceeded);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::EnvelopeBoundsExceeded)
    );
    assert_eq!(receipt.usage_settlement.get("operations"), 1);
    assert_eq!(receipt.usage_settlement.get("motion_setpoints"), 1);
    assert_eq!(
        receipt.bounded_result.as_ref().unwrap().as_value()["rejected_setpoints"],
        1
    );
    assert_motion_state(
        &h,
        &a,
        TaskState::PausedDependency,
        ReasonCode::EnvelopeBoundsExceeded,
        Some(1),
    );
    assert!(h
        .admin
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
}
#[tokio::test]
async fn observations_are_scoped_unique_and_capped() {
    let (h, _) = harness();
    start(&h, 2, false).await;
    let rt = &h.runtime;
    let t = task_id(2);
    for (n, (node, channel, seq)) in [
        ("other", "light", 1),
        ("station", "other", 1),
        ("station", "light", 1),
        ("station", "light", 1),
        ("station", "light", 2),
    ]
    .into_iter()
    .enumerate()
    {
        let raw = json!({"node_id":node,"channel":channel,"seq":seq,"reading_digest":Digest::sha256(b"light")});
        let a = rt
            .propose_action(&t, 1, raw, EDGE_OBSERVE_ADAPTER, &format!("record-{n}"))
            .await;
        if n < 2 {
            assert_eq!(a.unwrap_err().reason_code, ReasonCode::TargetDenied);
            continue;
        }
        let a = a.unwrap();
        let receipt = rt.dispatch(&t, &a.action_id).await.unwrap();
        for unit in ["operations", "observation_records"] {
            assert_eq!(receipt.usage_settlement.get(unit), u64::from(n == 2))
        }
        assert_eq!(
            h.attempt(&a.action_id).state,
            if n == 2 {
                ActionState::Succeeded
            } else {
                ActionState::KnownNoEffect
            }
        );
    }
}
#[tokio::test]
async fn uncertain_stops_survive_restart_and_require_a_fresh_stationary_reply() {
    for status in [
        ReceiverSessionStatus::ClosedStationary,
        ReceiverSessionStatus::NeverOpenedStationary,
        ReceiverSessionStatus::ResetStationaryNoSession,
    ] {
        let (h, capacity) = harness();
        let (a, _) = opened(&h, 3).await;
        start(&h, 4, true).await;
        let b = propose(&h, 4).await;
        let rt = &h.runtime;
        assert_eq!(
            rt.open_motion_envelope(
                &b.task_id,
                &b.action_id,
                Arc::new(Receiver::default()),
                key()
            )
            .await
            .unwrap_err()
            .reason_code,
            ReasonCode::TargetConflict
        );
        let stop = rt
            .request_stop_envelope(&a.task_id, StopReason::NormalCompletion)
            .unwrap();
        let mut forged = ack(&stop.payload);
        forged.payload.observed_offset_ms = 1;
        rt.settle_motion_envelope(&a.task_id, Some(&forged))
            .await
            .unwrap();
        assert_eq!(h.attempt(&a.action_id).state, ActionState::ReconcileNeeded);
        let rt = h.restart();
        assert_eq!(h.admin.read(|tx| tx.count_unsettled_attempts()).unwrap(), 1);
        capacity.0.store(1024 * 1024 + 65536, Ordering::SeqCst);
        assert_eq!(
            rt.open_motion_envelope(
                &b.task_id,
                &b.action_id,
                Arc::new(Receiver::default()),
                key()
            )
            .await
            .unwrap_err()
            .reason_code,
            ReasonCode::DependencyUnavailable
        );
        capacity.0.store(u64::MAX, Ordering::SeqCst);
        let q = rt
            .receiver_status_query(&a.task_id, &key())
            .unwrap()
            .payload;
        let mut reply = ReceiverStatusReplyV1 {
            query_nonce_hex: q.query_nonce_hex.clone(),
            actuator_id: q.actuator_id,
            envelope_id: q.envelope_id,
            attempt_id: q.attempt_id,
            current_receiver_session_id: "session".into(),
            boot_generation: "1".into(),
            status: ReceiverSessionStatus::ResetStationaryNoSession,
            observed_stationary: true,
            observed_linear_mm_s: 0,
            observed_angular_mrad_s: 0,
            accepted_setpoints: 0,
        };
        let check = async |r: &ReceiverStatusReplyV1| {
            rt.reconcile_actuator_from_status(
                &a.task_id,
                &r.query_nonce_hex,
                &SignedEnvelope::sign(r.clone(), &key()).unwrap(),
            )
            .await
        };
        assert!(check(&reply).await.is_err());
        reply.status = ReceiverSessionStatus::ClosedDecelerating;
        assert!(check(&reply).await.is_err());
        reply.status = status;
        if status == ReceiverSessionStatus::ResetStationaryNoSession {
            reply.current_receiver_session_id = "new".into()
        }
        reply.observed_linear_mm_s = 1;
        assert!(check(&reply).await.is_err());
        reply.observed_linear_mm_s = 0;
        let fresh = rt.receiver_status_query(&a.task_id, &key()).unwrap();
        assert!(check(&reply).await.is_err());
        reply.query_nonce_hex = fresh.payload.query_nonce_hex;
        let receipt = check(&reply).await.unwrap();
        assert_eq!(receipt.usage_settlement.get("motion_setpoints"), 4);
        assert_eq!(
            h.task(&a.task_id).unwrap().state,
            TaskState::PausedDependency
        );
        assert!(h
            .admin
            .read(|tx| tx.list_actuator_locks())
            .unwrap()
            .is_empty());
    }
}
#[tokio::test]
async fn budget_and_geometry_cannot_be_overridden() {
    let (h, _) = harness();
    start(&h, 5, true).await;
    for (index, field) in [
        "max_linear_mm_s",
        "max_angular_mrad_s",
        "t_stop_max_ms",
        "geofence_mm",
        "topic",
        "max_setpoints",
    ]
    .iter()
    .enumerate()
    {
        let mut v = action();
        match *field {
            "geofence_mm" => v[*field]["min_x_mm"] = json!(-5001),
            "topic" => v[*field] = json!("other"),
            "max_setpoints" => v[*field] = json!(100001),
            _ => v[*field] = json!(501),
        };
        assert!(h
            .runtime
            .propose_action(
                &task_id(5),
                1,
                v,
                EDGE_MOTION_ADAPTER,
                &format!("reject-{index}")
            )
            .await
            .is_err())
    }
    assert!(h
        .admin
        .read(|tx| tx.list_actions(&task_id(5)))
        .unwrap()
        .is_empty());
}
#[tokio::test]
async fn pose_faults_close_without_emitting_another_setpoint() {
    for fault in [
        "unsigned", "forged", "stale", "jump", "repeat", "edge", "session", "frame",
    ] {
        let (h, _) = harness();
        let (a, r) = opened(&h, 6).await;
        let send =
            |p: &SignedEnvelope<TrustedPoseV1>| h.runtime.evaluate_setpoint(&a.task_id, 1, 0, p);
        let mut p = pose();
        if fault == "edge" {
            p.x_mm = 4609;
        }
        let initial = SignedEnvelope::sign(p.clone(), &key()).unwrap();
        send(&initial).unwrap();
        send(&initial).unwrap();
        match fault {
            "stale" => h.clock.set(at("2026-10-31T12:00:00.101+00:00"), 101, 1),
            "jump" => {
                h.clock.set(at("2026-10-31T12:00:00.001+00:00"), 1, 1);
                p.pose_seq = 2;
                p.pose_offset_ms = 1;
                p.x_mm = 100
            }
            "repeat" => p.x_mm = 1,
            "edge" => {
                p.pose_seq = 2;
                p.x_mm = 4610
            }
            "forged" | "unsigned" => p.pose_seq = 2,
            "session" => {
                p.pose_seq = 2;
                p.receiver_session_id = "other".into()
            }
            "frame" => {
                p.pose_seq = 2;
                p.coordinate_frame_id = "other".into()
            }
            _ => {}
        }
        let mut signed = SignedEnvelope::sign(p, &key()).unwrap();
        if fault == "unsigned" {
            signed.signature_hex.clear()
        }
        if fault == "forged" {
            signed.payload.x_mm = 3
        }
        assert!(send(&signed).is_err(), "{fault}");
        assert_eq!(
            send(&initial).unwrap_err().reason_code,
            ReasonCode::EnvelopeClosed
        );
        assert_eq!(
            r.stops.lock().unwrap()[0].payload.stop_reason,
            Some(StopReason::PoseFault)
        );
        finish_stop(
            &h,
            &a,
            &r,
            StopReason::PoseFault,
            ReasonCode::EnvelopeBoundsExceeded,
            2,
        )
        .await;
    }
}
#[tokio::test]
async fn capacity_prevents_intent_and_stops_idle_motion() {
    let (h, c) = harness();
    start(&h, 7, true).await;
    let a = propose(&h, 7).await;
    let r = Arc::new(Receiver::default());
    c.0.store(1024 * 1024 + 65535, Ordering::SeqCst);
    assert!(h
        .runtime
        .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
        .await
        .is_err());
    assert_eq!(h.attempt(&a.action_id).state, ActionState::Ready);
    c.0.store(1024 * 1024 + 65536, Ordering::SeqCst);
    h.runtime
        .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
        .await
        .unwrap();
    c.0.store(0, Ordering::SeqCst);
    assert!(h.runtime.check_envelope_timer(&a.task_id).is_err());
    assert_eq!(
        r.stops.lock().unwrap()[0].payload.stop_reason,
        Some(StopReason::AuditStorageExhausted)
    );
}
#[tokio::test]
async fn cancellation_during_open_cannot_be_undone_by_an_ack() {
    for negative in [true, false] {
        let (h, _) = harness();
        start(&h, 8, true).await;
        let a = propose(&h, 8).await;
        let r = Arc::new(Receiver {
            negative,
            gate: Some(Default::default()),
            ..Default::default()
        });
        let open = h
            .runtime
            .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key());
        let cancel = async {
            r.entered.notified().await;
            h.runtime
                .cancel_task(&principal(ISSUER), &a.task_id)
                .await
                .unwrap();
            r.gate.as_ref().unwrap().notify_one();
        };
        let (res, _) = tokio::join!(biased;open,cancel);
        assert!(res.is_err());
        let stop = h
            .runtime
            .request_stop_envelope(&a.task_id, StopReason::NormalCompletion)
            .unwrap();
        assert_eq!(stop.payload.stop_reason, Some(StopReason::Cancelled));
        h.runtime
            .settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
            .await
            .unwrap();
        assert_eq!(h.task(&a.task_id).unwrap().state, TaskState::Cancelled);
    }
}
#[tokio::test]
async fn host_deadlines_and_authority_removal_stop_motion() {
    for cause in [
        StopReason::HoldExpired,
        StopReason::GrantRevoked,
        StopReason::ProfileWithdrawn,
        StopReason::LeaseExpired,
    ] {
        let (h, _) = harness();
        let (a, r) = if cause == StopReason::LeaseExpired {
            start(&h, 9, true).await;
            h.clock.set(at("2026-10-31T12:14:59.600+00:00"), 899600, 1);
            let a = propose(&h, 9).await;
            let r = Arc::new(Receiver::default());
            let open = h
                .runtime
                .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
                .await
                .unwrap();
            assert_eq!(open.payload.stop_trigger_offset_ms, 200);
            (a, r)
        } else {
            opened(&h, 9).await
        };
        match cause {
            StopReason::HoldExpired => {
                h.clock.set(at("2026-10-31T12:00:00.500+00:00"), 500, 1);
                assert!(h.runtime.check_envelope_timer(&a.task_id).is_err())
            }
            StopReason::GrantRevoked => {
                h.runtime
                    .revoke_grant(&principal(ISSUER), &a.task_id, &a.grant_ref.id)
                    .await
                    .unwrap();
            }
            StopReason::ProfileWithdrawn => {
                h.runtime
                    .withdraw_profile_as(
                        &principal(PROFILE_ADMIN),
                        &id(PROFILE_ID),
                        "1.0.0",
                        "withdraw",
                    )
                    .await
                    .unwrap();
            }
            _ => {
                start(&h, 10, false).await;
                h.clock.set(at(NOW).plus_seconds(900), 900000, 1);
                h.runtime.lease_tick().unwrap();
                assert_eq!(h.task(&task_id(10)).unwrap().state, TaskState::Running);
                let raw = json!({"node_id":"station","channel":"light","seq":1,"reading_digest":Digest::sha256(b"still")});
                let o = h
                    .runtime
                    .propose_action(&task_id(10), 1, raw, EDGE_OBSERVE_ADAPTER, "sample")
                    .await
                    .unwrap();
                assert_eq!(
                    h.runtime
                        .dispatch(&o.task_id, &o.action_id)
                        .await
                        .unwrap()
                        .usage_settlement
                        .get("observation_records"),
                    1
                );
            }
        }
        assert_eq!(r.stops.lock().unwrap()[0].payload.stop_reason, Some(cause));
    }
}

#[tokio::test]
async fn pending_cancel_sends_nothing_and_releases_the_reservation() {
    let (h, _) = harness();
    start(&h, 11, true).await;
    let a = propose(&h, 11).await;
    let receiver = Arc::new(Receiver::default());
    let open = h
        .runtime
        .open_motion_envelope(&a.task_id, &a.action_id, receiver.clone(), key());
    let cancel = async {
        assert_eq!(h.attempt(&a.action_id).state, ActionState::Dispatching);
        h.runtime
            .cancel_task(&principal(ISSUER), &a.task_id)
            .await
            .unwrap();
    };
    let (result, _) = tokio::join!(biased;open,cancel);
    assert!(result.is_err());
    assert_eq!(h.attempt(&a.action_id).state, ActionState::KnownNoEffect);
    assert!(receiver.stops.lock().unwrap().is_empty());
    assert_eq!(h.task(&a.task_id).unwrap().state, TaskState::Cancelled);
    let receipt = h.receipt_of(&a).unwrap();
    assert_eq!(receipt.usage_settlement.get("operations"), 0);
    assert_eq!(receipt.usage_settlement.get("motion_setpoints"), 0);
    assert!(h
        .admin
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
}

use task_runtime_adapters::{
    reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
    transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
};
struct Authority(&'static str);
#[async_trait::async_trait]
impl HttpTransport for Authority {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        assert!(req
            .headers()
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Signature")));
        let data = if req.path().starts_with("/v1/coordination/items") {
            json!({"items":[{"feed_seq":1,"item_id":"cancel-motion","item_type":"cancel_request","unit_id":task_id(12),"payload":{},"created_at":1700000000}],"last_seq":1,"poll_after_seconds":2})
        } else {
            assert_eq!(req.path(), "/v1/coordination/current-authority");
            if self.0 == "offline" {
                return Err(TransportError::Timeout);
            }
            json!({"decision":self.0,"retryable":false,"reason_code":"decision","valid_until":null})
        };
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&json!({"ok":true,"data":data,"meta":{}})).unwrap(),
        })
    }
}
fn coordinator(h: &Harness, decision: &'static str) {
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "local".into(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request-key".into(),
            timeout_ms: 500,
        },
        &[12; 32],
        Some(Arc::new(Authority(decision))),
    )
    .unwrap();
    h.runtime.attach_coordinator(Arc::new(client)).unwrap();
    let base = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    h.write_role_map(&format!("{base}\n[[entries]]\nuid = 1010\nroles = [\"coordinator_adapter\"]\nperson_subject = \"local:operator-10\"\norg_ids = [\"{ORG}\"]\n"));
}
#[tokio::test]
async fn preflight_refusals_write_no_attempt() {
    for (decision, state) in [
        ("offline", TaskState::PausedDependency),
        ("deny", TaskState::Cancelled),
    ] {
        let (h, _) = harness();
        coordinator(&h, decision);
        start_scoped(&h, 12, true, true).await;
        assert!(h
            .runtime
            .propose_action(&task_id(12), 1, action(), EDGE_MOTION_ADAPTER, "motion")
            .await
            .is_err());
        let task = h.task(&task_id(12)).unwrap();
        assert_eq!(task.state, state);
        assert_eq!(task.cancel_requested_at.is_some(), decision == "deny");
        if decision == "deny" {
            assert_eq!(task.cancel_requested_by.as_deref(), Some("coordinator"));
        }
        assert!(h
            .admin
            .read(|tx| tx.list_actions(&task.task_id))
            .unwrap()
            .is_empty());
    }
}
#[tokio::test]
async fn coordinator_cancel_and_health_stop_are_independent() {
    for cancel in [false, true] {
        let (h, _) = harness();
        coordinator(&h, "allow");
        start_scoped(&h, 12, true, true).await;
        let a = propose(&h, 12).await;
        let receiver = Arc::new(Receiver::default());
        h.runtime
            .open_motion_envelope(&a.task_id, &a.action_id, receiver.clone(), key())
            .await
            .unwrap();
        let cause = if cancel {
            h.runtime
                .coordinator()
                .unwrap()
                .poll_once(&principal(1010))
                .await
                .unwrap();
            StopReason::Cancelled
        } else {
            h.clock.set(at("2026-10-31T12:00:03.800+00:00"), 3800, 1);
            assert!(h.runtime.check_envelope_timer(&a.task_id).is_err());
            StopReason::CoordinatorUnavailable
        };
        assert_eq!(
            receiver.stops.lock().unwrap()[0].payload.stop_reason,
            Some(cause)
        );
    }
}
#[tokio::test]
async fn recovery_releases_only_unmarked_claims() {
    let (h, _) = harness();
    start(&h, 13, true).await;
    let a = propose(&h, 13).await;
    h.admin
        .immediate(|tx| {
            tx.claim_actuator_lock(
                "sim://bot",
                &a.task_id,
                &a.action_id,
                &a.attempt_id,
                at(NOW),
            )
        })
        .unwrap();
    h.restart().recover().await.unwrap();
    assert!(h
        .admin
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn stop_at_the_send_boundary_follows_open_and_cannot_be_reversed() {
    let (h, _) = harness();
    start(&h, 14, true).await;
    let a = propose(&h, 14).await;
    let rt = h.runtime.clone();
    let receiver = Arc::new(Receiver {
        during_open: Some(Box::new(move || {
            rt.request_stop_envelope(&task_id(14), StopReason::LifecycleDrain)
                .unwrap();
        })),
        ..Default::default()
    });
    assert!(h
        .runtime
        .open_motion_envelope(&a.task_id, &a.action_id, receiver.clone(), key())
        .await
        .is_err());
    let stop = h
        .runtime
        .request_stop_envelope(&a.task_id, StopReason::Cancelled)
        .unwrap();
    assert_eq!(stop.payload.stop_reason, Some(StopReason::LifecycleDrain));
    assert_eq!(
        receiver.stops.lock().unwrap().as_slice(),
        std::slice::from_ref(&stop)
    );
    h.runtime
        .settle_motion_envelope(&a.task_id, None)
        .await
        .unwrap();
    assert_eq!(
        h.task(&a.task_id).unwrap().state,
        TaskState::ReconcileNeeded
    );
}
#[tokio::test]
async fn a_negative_open_reply_never_activates_motion() {
    let (h, _) = harness();
    start(&h, 15, true).await;
    let a = propose(&h, 15).await;
    let receiver = Arc::new(Receiver {
        negative: true,
        ..Default::default()
    });
    assert!(h
        .runtime
        .open_motion_envelope(&a.task_id, &a.action_id, receiver.clone(), key())
        .await
        .is_err());
    assert_eq!(
        receiver.stops.lock().unwrap()[0].payload.stop_reason,
        Some(StopReason::AckTimeout)
    );
    assert_eq!(
        h.runtime
            .evaluate_setpoint(
                &a.task_id,
                0,
                0,
                &SignedEnvelope::sign(pose(), &key()).unwrap()
            )
            .unwrap_err()
            .reason_code,
        ReasonCode::EnvelopeClosed
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_concurrent_cancel_is_durable_on_either_side_of_settlement() {
    let (h, _) = harness();
    let (a, _) = opened(&h, 16).await;
    let stop = h
        .runtime
        .request_stop_envelope(&a.task_id, StopReason::NormalCompletion)
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let other = barrier.clone();
    let rt = h.runtime.clone();
    let settle = tokio::spawn(async move {
        other.wait().await;
        rt.settle_motion_envelope(&task_id(16), Some(&ack(&stop.payload)))
            .await
            .unwrap()
    });
    barrier.wait().await;
    h.runtime
        .cancel_task(&principal(ISSUER), &a.task_id)
        .await
        .unwrap();
    let receipt = settle.await.unwrap();
    assert_eq!(receipt.usage_settlement.get("operations"), 1);
    assert_eq!(h.task(&a.task_id).unwrap().state, TaskState::Cancelled);
}

fn assert_motion_state(
    h: &Harness,
    a: &ActionIntent,
    state: TaskState,
    reason: ReasonCode,
    settled: Option<u64>,
) {
    let t = h.task(&a.task_id).unwrap();
    assert_eq!(t.state, state);
    let receipt = h.receipt_of(a).unwrap();
    assert_eq!(receipt.outcome_reason_code, Some(reason));
    let owner = h
        .admin
        .read(|tx| tx.get_actuator_lock("sim://bot"))
        .unwrap();
    assert_eq!(
        owner.map(|o| o.attempt_id),
        settled.is_none().then(|| a.attempt_id.clone())
    );
    let r = h
        .admin
        .read(|tx| tx.get_reservation(&a.budget_reservation_id))
        .unwrap()
        .unwrap();
    assert_eq!(
        r.held.get("motion_setpoints"),
        if settled.is_some() { 0 } else { 4 }
    );
    assert_eq!(r.held.get("operations"), u64::from(settled.is_none()));
    assert_eq!(r.settled.get("motion_setpoints"), settled.unwrap_or(0));
    assert_eq!(r.settled.get("operations"), u64::from(settled.is_some()));
    assert_eq!(
        receipt.usage_settlement.get("motion_setpoints"),
        settled.unwrap_or(0)
    );
    if state == TaskState::PausedDependency {
        assert!(h.lease_of(&t).stopped_at.is_some());
    }
}
async fn finish_stop(
    h: &Harness,
    a: &ActionIntent,
    r: &Receiver,
    cause: StopReason,
    reason: ReasonCode,
    usage: u64,
) {
    let stop = r.stops.lock().unwrap()[0].clone();
    stop.verify(key().verifying_key().as_bytes()).unwrap();
    assert!(stop.payload.safe_stop);
    assert_eq!(stop.payload.stop_reason, Some(cause));
    let proof = ack(&stop.payload);
    let receipt = h
        .runtime
        .settle_motion_envelope(&a.task_id, Some(&proof))
        .await
        .unwrap();
    let value = receipt.bounded_result.unwrap();
    assert_eq!(value.as_value()["stop_cause"], json!(cause));
    assert_eq!(value.as_value()["setpoints_emitted"], usage);
    assert_eq!(
        value.as_value()["stop_ack_digest"],
        json!(Digest::sha256(
            &task_runtime_core::canonical::bytes(&proof).unwrap()
        ))
    );
    assert_motion_state(h, a, TaskState::PausedDependency, reason, Some(usage));
    assert_eq!(h.lease_of(&h.task(&a.task_id).unwrap()).reason_code, reason);
}
#[tokio::test]
async fn all_eroded_edges_reject_only_the_boundary() {
    for (dx, dy) in [(1i64, 0i64), (-1, 0), (0, 1), (0, -1)] {
        for distance in [4609, 4610] {
            let (h, _) = harness();
            let (a, r) = opened(&h, 20).await;
            let send = |seq, d: i64| {
                h.runtime.evaluate_setpoint(
                    &a.task_id,
                    1,
                    0,
                    &SignedEnvelope::sign(
                        TrustedPoseV1 {
                            pose_seq: seq,
                            x_mm: dx * d,
                            y_mm: dy * d,
                            ..pose()
                        },
                        &key(),
                    )
                    .unwrap(),
                )
            };
            send(1, 4608).unwrap();
            let result = send(2, distance);
            if distance == 4609 {
                assert_eq!(result.unwrap().payload.seq, 2);
                assert!(r.stops.lock().unwrap().is_empty());
            } else {
                assert_eq!(
                    result.unwrap_err().reason_code,
                    ReasonCode::EnvelopeBoundsExceeded
                );
                finish_stop(
                    &h,
                    &a,
                    &r,
                    StopReason::PoseFault,
                    ReasonCode::EnvelopeBoundsExceeded,
                    1,
                )
                .await;
            }
        }
    }
}
#[tokio::test]
async fn valid_signatures_do_not_override_stop_evidence_or_deadlines() {
    for fault in [
        "moving", "refused", "linear", "angular", "session", "attempt", "sequence", "late",
    ] {
        let (h, _) = harness();
        let (a, _) = opened(&h, 21).await;
        let stop = h
            .runtime
            .request_stop_envelope(&a.task_id, StopReason::NormalCompletion)
            .unwrap();
        let mut p = ack(&stop.payload).payload;
        match fault {
            "moving" => p.observed_stationary = false,
            "refused" => p.stop_accepted = false,
            "linear" => p.observed_linear_mm_s = 1,
            "angular" => p.observed_angular_mrad_s = -1,
            "session" => p.receiver_session_id = "other".into(),
            "attempt" => p.attempt_id = "other".into(),
            "sequence" => p.stop_seq += 1,
            "late" => h.clock.set(at("2026-10-31T12:00:00.201+00:00"), 201, 1),
            _ => unreachable!(),
        }
        let proof = SignedEnvelope::sign(p, &key()).unwrap();
        proof.verify(key().verifying_key().as_bytes()).unwrap();
        h.runtime
            .settle_motion_envelope(&a.task_id, Some(&proof))
            .await
            .unwrap();
        assert_motion_state(
            &h,
            &a,
            TaskState::ReconcileNeeded,
            ReasonCode::OutcomeUnknown,
            None,
        );
        assert_eq!(h.attempt(&a.action_id).state, ActionState::ReconcileNeeded);
    }
}
#[tokio::test]
async fn host_retries_identical_stop_and_reconciles_without_an_ack() {
    let (h, _) = harness();
    let (a, r) = opened(&h, 22).await;
    let stop = h
        .runtime
        .request_stop_envelope(&a.task_id, StopReason::NormalCompletion)
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while h.attempt(&a.action_id).state != ActionState::ReconcileNeeded {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let sent = r.stops.lock().unwrap();
    assert!(sent.len() > 1);
    assert!(sent.iter().all(|s| s == &stop));
    assert_motion_state(
        &h,
        &a,
        TaskState::ReconcileNeeded,
        ReasonCode::OutcomeUnknown,
        None,
    );
}
#[tokio::test]
async fn clock_discontinuities_stop_active_motion() {
    for (mono, boot) in [(9, 1), (11, 2)] {
        let (h, _) = harness();
        let (a, r) = opened(&h, 23).await;
        h.clock.set(at(NOW), 10, 1);
        h.runtime.check_envelope_timer(&a.task_id).unwrap();
        h.clock.set(at(NOW), mono, boot);
        assert_eq!(
            h.runtime
                .check_envelope_timer(&a.task_id)
                .unwrap_err()
                .reason_code,
            ReasonCode::EnvelopeClosed
        );
        finish_stop(
            &h,
            &a,
            &r,
            StopReason::ClockFault,
            ReasonCode::TrustedTimeUncertain,
            0,
        )
        .await;
    }
}
#[tokio::test]
async fn drain_stops_motion_before_host_acknowledgement() {
    let (mut h, _) = harness();
    let source = RecordingLifecycle::new(4);
    h.parts.lifecycle = source.clone();
    h.runtime = h.restart();
    let (a, r) = opened(&h, 24).await;
    let seen = r.clone();
    source.on_acknowledge(move |_, _| {
        assert_eq!(
            seen.stops.lock().unwrap()[0].payload.stop_reason,
            Some(StopReason::LifecycleDrain)
        )
    });
    source.report(
        5,
        task_runtime_core::profile::LifecycleStatusRead::Compatible,
        true,
    );
    h.runtime.lifecycle_poll().await.unwrap();
    finish_stop(
        &h,
        &a,
        &r,
        StopReason::LifecycleDrain,
        ReasonCode::LifecycleDrainRequired,
        0,
    )
    .await;
}
#[tokio::test]
async fn challenge_age_includes_transit_and_receiver_identity_is_pinned() {
    for fault in ["expired", "replayed", "domain", "endpoint"] {
        let (h, _) = harness();
        start(&h, 25, true).await;
        let a = propose(&h, 25).await;
        let mut r = Receiver::default();
        let expected = match fault {
            "expired" => {
                let clock = h.clock.clone();
                r.challenge_ttl = Some(100);
                r.during_challenge = Some(Box::new(move || clock.set(at(NOW), 50, 1)));
                ReasonCode::EnvelopeClosed
            }
            "replayed" => {
                r.replay = Some(r.challenge(&"a".repeat(64)).await.unwrap());
                ReasonCode::EnvelopeBoundsExceeded
            }
            "domain" => {
                r.domain = Some("sim://other");
                ReasonCode::TargetDenied
            }
            _ => {
                r.endpoint = Some("/run/other.sock");
                ReasonCode::TargetDenied
            }
        };
        let r = Arc::new(r);
        assert_eq!(
            h.runtime
                .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
                .await
                .unwrap_err()
                .reason_code,
            expected
        );
        assert!(r.stops.lock().unwrap().is_empty());
        assert!(h
            .admin
            .read(|tx| tx.list_actuator_locks())
            .unwrap()
            .is_empty());
        if fault == "expired" {
            assert_eq!(h.attempt(&a.action_id).state, ActionState::KnownNoEffect);
            assert_eq!(
                h.task(&a.task_id).unwrap().state,
                TaskState::PausedDependency
            );
            let b = h
                .admin
                .read(|tx| tx.get_reservation(&a.budget_reservation_id))
                .unwrap()
                .unwrap();
            assert_eq!(b.held.get("motion_setpoints"), 0);
            assert_eq!(b.settled.get("operations"), 0);
        } else {
            assert_eq!(h.task(&a.task_id).unwrap().state, TaskState::Running);
            assert_eq!(h.attempt(&a.action_id).state, ActionState::Ready);
            assert!(h
                .admin
                .read(|tx| tx.get_reservation(&a.budget_reservation_id))
                .unwrap()
                .is_none());
        }
    }
}
#[test]
fn imported_motion_reserves_poll_and_round_trip_before_stop() {
    let mut i: EdgeMotionEnvelopeInputV1 = serde_json::from_value(input()).unwrap();
    let mut a: MotionEnvelopeActionV1 = serde_json::from_value(action()).unwrap();
    i.t_stop_max_ms = 1401;
    a.t_stop_max_ms = 1400;
    validate_motion_action(&a, &i, &config(), true).unwrap();
    a.t_stop_max_ms += 1;
    validate_motion_action(&a, &i, &config(), false).unwrap();
    assert_eq!(
        validate_motion_action(&a, &i, &config(), true),
        Err(ReasonCode::EnvelopeBoundsExceeded)
    );
}
#[tokio::test]
async fn coordinator_cannot_cancel_local_edge_work() {
    for motion in [true, false] {
        let (h, _) = harness();
        coordinator(&h, "allow");
        let live = if motion {
            Some(opened(&h, 12).await)
        } else {
            start(&h, 12, false).await;
            None
        };
        let report = h
            .runtime
            .coordinator()
            .unwrap()
            .poll_once(&principal(1010))
            .await
            .unwrap();
        assert_eq!((report.applied, report.rejected), (0, 1));
        let item = h
            .admin
            .read(|tx| tx.find_imported_item("local", "cancel-motion"))
            .unwrap()
            .unwrap();
        assert_eq!(item.reason_code.as_deref(), Some("ITEM_OUT_OF_SCOPE"));
        let t = h.task(&task_id(12)).unwrap();
        assert_eq!(t.state, TaskState::Running);
        assert!(t.cancel_requested_at.is_none());
        if let Some((a, r)) = live {
            assert!(r.stops.lock().unwrap().is_empty());
            h.runtime
                .evaluate_setpoint(
                    &a.task_id,
                    1,
                    0,
                    &SignedEnvelope::sign(pose(), &key()).unwrap(),
                )
                .unwrap();
            assert_eq!(
                h.admin
                    .read(|tx| tx.get_actuator_lock("sim://bot"))
                    .unwrap()
                    .unwrap()
                    .attempt_id,
                a.attempt_id
            );
            assert_eq!(
                h.admin
                    .read(|tx| tx.get_reservation(&a.budget_reservation_id))
                    .unwrap()
                    .unwrap()
                    .held
                    .get("motion_setpoints"),
                4
            );
        } else {
            let raw = json!({"node_id":"station","channel":"light","seq":1,"reading_digest":Digest::sha256(b"light")});
            let a = h
                .runtime
                .propose_action(&t.task_id, 1, raw, EDGE_OBSERVE_ADAPTER, "sample")
                .await
                .unwrap();
            assert_eq!(
                h.runtime
                    .dispatch(&t.task_id, &a.action_id)
                    .await
                    .unwrap()
                    .usage_settlement
                    .get("observation_records"),
                1
            );
            assert!(h
                .admin
                .read(|tx| tx.list_actuator_locks())
                .unwrap()
                .is_empty());
        }
    }
}
#[tokio::test]
async fn crashed_dispatch_retains_ownership_until_named_verified_reconciliation() {
    let (mut h, _) = harness();
    let (a, _) = opened(&h, 26).await;
    assert_eq!(h.attempt(&a.action_id).state, ActionState::Dispatching);
    assert!(h.receipt_of(&a).is_none());
    h.runtime = h.restart();
    let rt = &h.runtime;
    let report = rt.recover().await.unwrap();
    assert!(report.quarantined.contains(&a.task_id));
    assert_motion_state(
        &h,
        &a,
        TaskState::ReconcileNeeded,
        ReasonCode::OutcomeUnknown,
        None,
    );
    start(&h, 27, true).await;
    let b = propose(&h, 27).await;
    let open = || {
        rt.open_motion_envelope(
            &b.task_id,
            &b.action_id,
            Arc::new(Receiver::default()),
            key(),
        )
    };
    assert_eq!(
        open().await.unwrap_err().reason_code,
        ReasonCode::TargetConflict
    );
    let q = rt
        .receiver_status_query(&a.task_id, &key())
        .unwrap()
        .payload;
    let mut reply = ReceiverStatusReplyV1 {
        query_nonce_hex: q.query_nonce_hex,
        actuator_id: q.actuator_id,
        envelope_id: q.envelope_id,
        attempt_id: q.attempt_id,
        current_receiver_session_id: q.expected_receiver_session_id,
        boot_generation: "1".into(),
        status: ReceiverSessionStatus::ClosedStationary,
        observed_stationary: false,
        observed_linear_mm_s: 0,
        observed_angular_mrad_s: 0,
        accepted_setpoints: 0,
    };
    let reconcile = async |uid, p| {
        rt.record_motion_reconciliation(
            &principal(uid),
            &a.action_id,
            &SignedEnvelope::sign(p, &key()).unwrap(),
        )
        .await
    };
    assert_eq!(
        reconcile(RECONCILER, reply.clone())
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::ReconciliationRequired
    );
    reply.observed_stationary = true;
    assert!(reconcile(UNMAPPED, reply.clone()).await.is_err());
    assert_motion_state(
        &h,
        &a,
        TaskState::ReconcileNeeded,
        ReasonCode::OutcomeUnknown,
        None,
    );
    let receipt = reconcile(RECONCILER, reply.clone()).await.unwrap();
    let digest = Digest::sha256(
        &task_runtime_core::canonical::bytes(&SignedEnvelope::sign(reply, &key()).unwrap())
            .unwrap(),
    );
    assert_eq!(receipt.response_digest, Some(digest.clone()));
    assert!(h
        .admin
        .evidence_walk(0)
        .unwrap()
        .iter()
        .any(|r| r.entry.kind == "action.reconciled"
            && r.entry.details.as_ref().unwrap().as_value()["evidence_ref"] == json!(digest)));
    assert_motion_state(
        &h,
        &a,
        TaskState::PausedDependency,
        ReasonCode::OutcomeUnknown,
        Some(4),
    );
    open().await.unwrap();
}
#[tokio::test]
async fn restoring_a_ready_motion_without_a_handshake_closes_it() {
    let (h, _) = harness();
    start(&h, 28, true).await;
    let a = propose(&h, 28).await;
    let dest = h.dir.path().join("backup");
    let dir = h.dir.path().join("restored");
    h.runtime
        .backup(&principal(RUNTIME_ADMIN), &dest)
        .await
        .unwrap();
    task_runtime_runtime::restore::restore_state(&dest, &dir).unwrap();
    let (rt, reader) = h.runtime_over(&dir);
    rt.begin_restore(&principal(RUNTIME_ADMIN)).await.unwrap();
    assert_eq!(
        reader
            .read(|tx| tx.get_task(&a.task_id))
            .unwrap()
            .unwrap()
            .state,
        TaskState::ReconcileNeeded
    );
    let q = rt
        .receiver_status_query(&a.task_id, &key())
        .unwrap()
        .payload;
    let reply = SignedEnvelope::sign(
        ReceiverStatusReplyV1 {
            query_nonce_hex: q.query_nonce_hex,
            actuator_id: q.actuator_id,
            envelope_id: q.envelope_id,
            attempt_id: q.attempt_id,
            current_receiver_session_id: "after-restore".into(),
            boot_generation: "2".into(),
            status: ReceiverSessionStatus::NeverOpenedStationary,
            observed_stationary: true,
            observed_linear_mm_s: 0,
            observed_angular_mrad_s: 0,
            accepted_setpoints: 0,
        },
        &key(),
    )
    .unwrap();
    rt.record_motion_reconciliation(&principal(RECONCILER), &a.action_id, &reply)
        .await
        .unwrap();
    let task = reader.read(|tx| tx.get_task(&a.task_id)).unwrap().unwrap();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert!(task.active_action_id.is_none());
    assert!(reader
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
    assert_eq!(
        reader
            .read(|tx| tx.get_action_versioned(&a.action_id))
            .unwrap()
            .unwrap()
            .0
            .state,
        ActionState::KnownNoEffect
    );
    assert!(reader
        .read(|tx| tx.get_reservation(&a.budget_reservation_id))
        .unwrap()
        .is_none());
}
#[tokio::test]
async fn revoking_or_replacing_a_delegated_motion_grant_stops_its_envelope() {
    use task_runtime_core::records::grant::{DelegatedApproval, Delegation};
    use task_runtime_runtime::delegation::ChildRequest;
    for replace in [false, true] {
        let (h, _) = harness();
        start_configured(&h, 29, true, false, input(), true).await;
        let t = h.task(&task_id(29)).unwrap();
        let root = h
            .runtime
            .root_channel(&principal(ISSUER), &t.grant_ids[0])
            .await
            .unwrap();
        let req = ChildRequest {
            actions: vec![MOTION.into()],
            targets: vec![TARGET_M.into()],
            context_limits: vec!["source".into(), "policy".into()],
            budget_limits: BudgetValues::new(vec![
                BudgetValue {
                    unit: "operations".into(),
                    amount: 5,
                },
                BudgetValue {
                    unit: "motion_setpoints".into(),
                    amount: 5,
                },
            ])
            .unwrap(),
            approval: DelegatedApproval::None,
            not_before: at(NOW),
            expires_at: at(NOW).plus_seconds(900),
            delegation: Delegation::None,
        };
        let (leaf, channel) = h.runtime.spawn_child(&root, &req, "child").await.unwrap();
        let a = h
            .runtime
            .propose_delegated(&channel, 1, action(), EDGE_MOTION_ADAPTER, "patrol")
            .await
            .unwrap();
        assert_eq!(a.grant_ref.id, leaf.grant_id);
        let r = Arc::new(Receiver::default());
        h.runtime
            .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
            .await
            .unwrap();
        if replace {
            h.runtime
                .reissue_child(&root, &leaf.grant_id, &req, "replacement")
                .await
                .unwrap();
        } else {
            h.runtime
                .revoke_descendant(&root, &leaf.grant_id)
                .await
                .unwrap();
        }
        finish_stop(
            &h,
            &a,
            &r,
            StopReason::GrantRevoked,
            ReasonCode::GrantRevoked,
            0,
        )
        .await;
    }
}

#[tokio::test]
async fn rejected_imported_budget_creates_no_intent_or_hold() {
    let (h, _) = harness();
    coordinator(&h, "allow");
    let mut i = input();
    i["t_stop_max_ms"] = json!(1401);
    start_configured(&h, 30, true, true, i, false).await;
    let mut a = action();
    a["t_stop_max_ms"] = json!(1401);
    let error = h
        .runtime
        .propose_action(&task_id(30), 1, a, EDGE_MOTION_ADAPTER, "over-budget")
        .await
        .unwrap_err();
    assert_eq!(error.reason_code, ReasonCode::EnvelopeBoundsExceeded);
    assert_eq!(h.task(&task_id(30)).unwrap().state, TaskState::Running);
    assert!(h
        .admin
        .read(|tx| tx.list_actions(&task_id(30)))
        .unwrap()
        .is_empty());
    assert!(h
        .admin
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
    assert_eq!(h.admin.read(|tx| tx.count_unsettled_attempts()).unwrap(), 0);
}
#[tokio::test]
async fn invalid_ack_and_a_lost_clock_do_not_end_retries() {
    for bad_ack in [false, true] {
        let (h, _) = harness();
        let (a, r) = opened(&h, 31).await;
        let stop = h
            .runtime
            .request_stop_envelope(&a.task_id, StopReason::NormalCompletion)
            .unwrap();
        if bad_ack {
            let mut bad = ack(&stop.payload).payload;
            bad.observed_stationary = false;
            h.runtime
                .settle_motion_envelope(
                    &a.task_id,
                    Some(&SignedEnvelope::sign(bad, &key()).unwrap()),
                )
                .await
                .unwrap();
        } else {
            h.clock.set(at(NOW), 1, 2);
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while r.stops.lock().unwrap().len() < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(r.stops.lock().unwrap()[1], stop);
        if bad_ack {
            h.runtime
                .settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
                .await
                .unwrap();
        } else {
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while h.attempt(&a.action_id).state != ActionState::ReconcileNeeded {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }
        assert_motion_state(
            &h,
            &a,
            TaskState::ReconcileNeeded,
            ReasonCode::OutcomeUnknown,
            None,
        );
    }
}
#[tokio::test]
async fn restoring_pending_approval_requires_stationary_reset_evidence() {
    let (h, _) = harness();
    h.write_policy(|p| p["rules"][0]["approval"] = json!("required"));
    start(&h, 32, true).await;
    let a = propose(&h, 32).await;
    assert_eq!(a.state, ActionState::ApprovalPending);
    let dest = h.dir.path().join("pending-backup");
    let dir = h.dir.path().join("pending-restored");
    h.runtime
        .backup(&principal(RUNTIME_ADMIN), &dest)
        .await
        .unwrap();
    task_runtime_runtime::restore::restore_state(&dest, &dir).unwrap();
    let (rt, reader) = h.runtime_over(&dir);
    rt.begin_restore(&principal(RUNTIME_ADMIN)).await.unwrap();
    let q = rt
        .receiver_status_query(&a.task_id, &key())
        .unwrap()
        .payload;
    let mut reply = ReceiverStatusReplyV1 {
        query_nonce_hex: q.query_nonce_hex,
        actuator_id: q.actuator_id,
        envelope_id: q.envelope_id,
        attempt_id: q.attempt_id,
        current_receiver_session_id: "reset".into(),
        boot_generation: "2".into(),
        status: ReceiverSessionStatus::ResetStationaryNoSession,
        observed_stationary: false,
        observed_linear_mm_s: 0,
        observed_angular_mrad_s: 0,
        accepted_setpoints: 0,
    };
    let resolve = async |p| {
        rt.record_motion_reconciliation(
            &principal(RECONCILER),
            &a.action_id,
            &SignedEnvelope::sign(p, &key()).unwrap(),
        )
        .await
    };
    assert_eq!(
        resolve(reply.clone()).await.unwrap_err().reason_code,
        ReasonCode::ReconciliationRequired
    );
    reply.observed_stationary = true;
    resolve(reply).await.unwrap();
    let t = reader.read(|tx| tx.get_task(&a.task_id)).unwrap().unwrap();
    assert_eq!(t.state, TaskState::PausedDependency);
    assert!(t.active_action_id.is_none());
    assert!(reader
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn only_routine_stops_keep_a_live_lease() {
    use StopReason::*;
    for cause in [NormalCompletion, MaxSetpoints, EnvelopeTtl] {
        let (h, _) = harness();
        let (a, _) = opened(&h, 33).await;
        let stop = h.runtime.request_stop_envelope(&a.task_id, cause).unwrap();
        h.runtime
            .settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
            .await
            .unwrap();
        assert_motion_state(&h, &a, TaskState::Running, ReasonCode::NormalStop, Some(0));
        assert!(h
            .lease_of(&h.task(&a.task_id).unwrap())
            .stopped_at
            .is_none());
    }
    for (cause, code) in [
        (Cancelled, ReasonCode::EnvelopeClosed),
        (HoldExpired, ReasonCode::EnvelopeClosed),
        (AckTimeout, ReasonCode::OutcomeUnknown),
        (LeaseExpired, ReasonCode::ExecutionLeaseExpired),
        (GrantExpired, ReasonCode::GrantExpired),
        (PreflightExpired, ReasonCode::CoordinatorUnavailable),
        (CoordinatorUnavailable, ReasonCode::CoordinatorUnavailable),
        (CoordinatorAuthRejected, ReasonCode::CoordinatorAuthRejected),
        (CoordinatorRefused, ReasonCode::CoordinatorRefused),
        (PackDisabled, ReasonCode::PolicyChanged),
        (ProfileWithdrawn, ReasonCode::ProfileWithdrawn),
        (AuditStorageExhausted, ReasonCode::DependencyUnavailable),
    ] {
        let (h, _) = harness();
        let (a, r) = opened(&h, 33).await;
        h.runtime.request_stop_envelope(&a.task_id, cause).unwrap();
        finish_stop(&h, &a, &r, cause, code, 0).await;
    }
}

#[tokio::test]
async fn imported_revocation_records_the_coordinator_and_cancels_on_proof() {
    let (h, _) = harness();
    coordinator(&h, "allow");
    start_scoped(&h, 34, true, true).await;
    let a = propose(&h, 34).await;
    let r = Arc::new(Receiver::default());
    h.runtime
        .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
        .await
        .unwrap();
    h.parts.revocation.revoke(&a.grant_ref.id).await.unwrap();
    h.runtime.authority_tick().await.unwrap();
    let t = h.task(&a.task_id).unwrap();
    assert_eq!(t.cancel_requested_by.as_deref(), Some("coordinator"));
    assert!(t.cancel_requested_at.is_some());
    let stop = r.stops.lock().unwrap()[0].clone();
    assert_eq!(stop.payload.stop_reason, Some(StopReason::GrantRevoked));
    h.runtime
        .settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
        .await
        .unwrap();
    assert_motion_state(
        &h,
        &a,
        TaskState::Cancelled,
        ReasonCode::GrantRevoked,
        Some(0),
    );
}

#[test]
fn absolute_motion_limits_reject_invalid_inputs_and_actions() {
    for field in ["max_linear_mm_s", "max_angular_mrad_s"] {
        let mut i = input();
        i[field] = json!(0);
        assert_eq!(
            validate_motion_input(&serde_json::from_value(i).unwrap(), &config()),
            Err(ReasonCode::EnvelopeBoundsExceeded)
        );
        let mut a = action();
        a[field] = json!(0);
        assert_eq!(
            serde_json::from_value::<MotionEnvelopeActionV1>(a)
                .unwrap()
                .validate(),
            Err(ReasonCode::EnvelopeBoundsExceeded)
        );
    }
    let mut a: MotionEnvelopeActionV1 = serde_json::from_value(action()).unwrap();
    a.envelope_ttl_ms = 999;
    assert_eq!(a.validate(), Err(ReasonCode::EnvelopeBoundsExceeded));
    a.envelope_ttl_ms = 1000;
    a.validate().unwrap();
    let mut i: EdgeMotionEnvelopeInputV1 = serde_json::from_value(input()).unwrap();
    i.geofence_mm = GeofenceMm {
        min_x_mm: -10000,
        max_x_mm: 10000,
        min_y_mm: -10000,
        max_y_mm: 10000,
    };
    i.pose_uncertainty_mm = 5000;
    validate_motion_input(&i, &config()).unwrap();
    i.pose_uncertainty_mm += 1;
    assert_eq!(
        validate_motion_input(&i, &config()),
        Err(ReasonCode::EnvelopeBoundsExceeded)
    );
}

#[derive(Debug)]
struct ToggleGate(std::sync::atomic::AtomicBool);
impl task_runtime_runtime::motion::MotionActivationGate for ToggleGate {
    fn is_motion_active(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[tokio::test]
async fn motion_activation_gate_blocks_open_and_stops_active_envelope() {
    let gate = Arc::new(ToggleGate(std::sync::atomic::AtomicBool::new(false)));
    let (mut h, _) = harness();
    h.config.motion_activation_gate = Some(gate.clone());
    h.runtime = h.restart();
    start(&h, 35, true).await;
    let a = propose(&h, 35).await;
    let r = Arc::new(Receiver::default());
    assert_eq!(
        h.runtime
            .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::PolicyChanged
    );
    assert!(r.stops.lock().unwrap().is_empty());
    assert!(h
        .admin
        .read(|tx| tx.get_actuator_lock("sim://bot"))
        .unwrap()
        .is_none());

    gate.0.store(true, std::sync::atomic::Ordering::Release);
    h.runtime
        .open_motion_envelope(&a.task_id, &a.action_id, r.clone(), key())
        .await
        .unwrap();
    gate.0.store(false, std::sync::atomic::Ordering::Release);
    let p = SignedEnvelope::sign(pose(), &key()).unwrap();
    assert_eq!(
        h.runtime
            .evaluate_setpoint(&a.task_id, 100, 0, &p)
            .unwrap_err()
            .reason_code,
        ReasonCode::EnvelopeClosed
    );
    finish_stop(
        &h,
        &a,
        &r,
        StopReason::PackDisabled,
        ReasonCode::PolicyChanged,
        0,
    )
    .await;
}

#[tokio::test]
async fn administrator_containment_stops_an_active_envelope() {
    let (h, _) = harness();
    let (a, r) = opened(&h, 9).await;
    h.runtime
        .contain_task_as_admin(
            &principal(RUNTIME_ADMIN),
            &neuronedge_os_types::TenantId::parse(ORG).unwrap(),
            &a.task_id,
        )
        .await
        .unwrap();
    assert_eq!(
        r.stops.lock().unwrap()[0].payload.stop_reason,
        Some(StopReason::Cancelled)
    );
    assert!(h
        .admin
        .read(|tx| tx.is_tombstoned(&a.grant_ref.id))
        .unwrap());
}
