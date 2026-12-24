//! Lease enforcement: the monotonic anchor of a run, the lease check of every dispatch and
//! inference request, and the periodic tick that stops the work of a run whose bound has passed.

mod support;

use support::*;
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::action_receipt::ReservationDisposition;

/// Moves the clock to the start time plus `seconds`, with the monotonic count in step.
fn move_clock(clock: &TestClock, seconds: u64) {
    let wall = at(NOW).plus_seconds(seconds);
    clock.set(wall, seconds * 1_000, 1);
}

/// Moves the clock four hundred seconds on, then returns an approved attempt. The attempt then
/// outlives the lease, so the lease is the first bound that a late dispatch meets.
async fn attempt_after_four_hundred_seconds(
    f: &Fixture,
) -> task_runtime_core::records::action_intent::ActionIntent {
    move_clock(&f.h.clock, 400);
    f.approved().await
}

#[tokio::test]
async fn a_dispatch_past_the_lease_bound_closes_the_attempt_and_sends_nothing() {
    let f = plain(1).await;
    let attempt = attempt_after_four_hundred_seconds(&f).await;
    move_clock(&f.h.clock, 901);

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::ExecutionLeaseExpired,
    );

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::ExecutionLeaseExpired)
    );
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn monotonic_time_alone_expires_the_lease_while_the_wall_clock_is_inside_the_bound() {
    let f = plain(2).await;
    let attempt = attempt_after_four_hundred_seconds(&f).await;
    // The wall clock has run 899 whole seconds of the 900. The monotonic clock has run 900, and
    // the two stay inside the skew of the clock.
    f.h.clock
        .set(at("2026-10-31T12:14:59.500+00:00"), 900_400, 1);

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::ExecutionLeaseExpired,
    );

    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_dispatch_for_a_task_with_no_run_in_this_process_cannot_prove_its_bound() {
    let f = plain(3).await;
    let attempt = f.approved().await;
    let restarted = f.h.restart();

    let refused = restarted
        .dispatch(&attempt.task_id, &attempt.action_id)
        .await;

    expect_refusal(refused, ReasonCode::TrustedTimeUncertain);
    assert_eq!(f.h.target.sent(), 0);
}

// ---------------------------------------------------------------------------------------------
// The lease tick.

use std::sync::Arc;
use task_runtime_core::records::action_intent::ActionIntent;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::state::TaskState;

/// Waits until the workspace of the fixture has been stopped `count` times.
async fn wait_for_stops(f: &Fixture, count: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while f.lanes.stops() < count {
        assert!(
            std::time::Instant::now() < deadline,
            "the workspace was not stopped"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

fn assert_stopped(lease: &ExecutionLease, reason: ReasonCode) {
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert!(lease.stopped_at.is_some(), "the lease has a stop time");
    assert_eq!(lease.reason_code, reason);
}

#[tokio::test]
async fn a_lease_past_its_bound_is_stopped_by_the_tick_and_its_workspace_stops() {
    let f = plain(10).await;
    let before = f.h.lease_of(&f.task());
    move_clock(&f.h.clock, 901);

    let report = f.h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        report.paused,
        vec![(task_id(10), ReasonCode::ExecutionLeaseExpired)]
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    let lease = f.h.lease_of(&task);
    assert_stopped(&lease, ReasonCode::ExecutionLeaseExpired);
    assert_eq!(lease.not_after, before.not_after);
    wait_for_stops(&f, 1).await;
    let again = f.h.runtime.lease_tick().expect("the tick runs again");
    assert!(again.paused.is_empty());
    assert_eq!(f.task().state_version, task.state_version);
}

#[tokio::test]
async fn a_lease_inside_its_bound_is_left_alone() {
    let f = plain(11).await;
    move_clock(&f.h.clock, 300);

    let report = f.h.runtime.lease_tick().expect("the tick runs");

    assert!(report.paused.is_empty());
    assert_eq!(f.task().state, TaskState::Running);
    assert_eq!(f.h.lease_of(&f.task()).drain_state, DrainState::None);
    assert_eq!(f.lanes.stops(), 0);
}

#[tokio::test]
async fn a_wall_clock_rollback_a_monotonic_jump_and_a_boot_change_each_pause_the_task() {
    let cases: [(u32, &str, u64, u64); 3] = [
        (12, "2026-10-31T11:59:50.000+00:00", 0, 1),
        (13, "2026-10-31T12:00:00.000+00:00", 10_000, 1),
        (14, "2026-10-31T12:00:00.000+00:00", 0, 2),
    ];
    for (n, wall, monotonic_ms, boot) in cases {
        let f = plain(n).await;
        let before = f.h.lease_of(&f.task());
        f.h.clock.set(at(wall), monotonic_ms, boot);

        let report = f.h.runtime.lease_tick().expect("the tick runs");

        assert_eq!(
            report.paused,
            vec![(task_id(n), ReasonCode::TrustedTimeUncertain)],
            "case {n}"
        );
        let task = f.task();
        assert_eq!(task.state, TaskState::PausedDependency, "case {n}");
        let lease = f.h.lease_of(&task);
        assert_stopped(&lease, ReasonCode::TrustedTimeUncertain);
        assert_eq!(lease.not_after, before.not_after, "case {n}");
        assert_eq!(
            lease.stopped_at,
            Some(at(NOW)),
            "the stop takes the last accepted time, case {n}"
        );
        wait_for_stops(&f, 1).await;
    }
}

#[tokio::test]
async fn monotonic_time_alone_expires_the_lease_in_the_tick() {
    let f = plain(15).await;
    f.h.clock
        .set(at("2026-10-31T12:14:59.500+00:00"), 900_400, 1);

    let report = f.h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        report.paused,
        vec![(task_id(15), ReasonCode::ExecutionLeaseExpired)]
    );
}

#[tokio::test]
async fn a_tick_with_an_attempt_that_holds_an_intent_pauses_the_task_and_leaves_the_attempt() {
    let (f, attempt) = with_ready_attempt(16).await;
    let recorded = record_intent_only(&f.h, &attempt);
    move_clock(&f.h.clock, 901);

    f.h.runtime.lease_tick().expect("the tick runs");

    let stored = f.h.attempt(&recorded.action_id);
    assert_eq!(stored.state, ActionState::IntentRecorded);
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, Some(recorded.action_id.clone()));
    assert_stopped(&f.h.lease_of(&task), ReasonCode::ExecutionLeaseExpired);
    assert!(f.claim_held(&stored));
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_tick_with_a_ready_attempt_closes_it_as_known_no_effect() {
    let (f, attempt) = with_ready_attempt(17).await;
    move_clock(&f.h.clock, 901);

    f.h.runtime.lease_tick().expect("the tick runs");

    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    let receipt = f.h.receipt_of(&stored).expect("the close has a receipt");
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::PreDispatchInterrupted)
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::ExecutionLeaseExpired);
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn a_tick_on_a_task_waiting_for_approval_cancels_the_pending_attempt() {
    let f = plain(18).await;
    let proposed =
        f.h.runtime
            .propose_action(&task_id(18), 1, merge_action(42), "merge_change", "p-18")
            .await
            .expect("the action is proposed");
    assert_eq!(f.task().state, TaskState::PausedApproval);
    move_clock(&f.h.clock, 901);

    let report = f.h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        report.paused,
        vec![(task_id(18), ReasonCode::ExecutionLeaseExpired)]
    );
    assert_eq!(
        f.h.attempt(&proposed.action_id).state,
        ActionState::Cancelled
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::ExecutionLeaseExpired);
}

#[tokio::test]
async fn a_tick_on_a_task_in_reconciliation_keeps_the_attempt_the_claim_and_the_reservation() {
    let f = plain(19).await;
    f.h.target
        .set_script(task_runtime_adapters::fakes::target::Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    move_clock(&f.h.clock, 901);

    f.h.runtime.lease_tick().expect("the tick runs");

    let task = f.task();
    assert_eq!(task.state, TaskState::ReconcileNeeded);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::ReconcileNeeded);
    assert!(f.claim_held(&stored));
    assert!(f.reservation(&stored).is_some());
    assert_stopped(&f.h.lease_of(&task), ReasonCode::ExecutionLeaseExpired);
    let again = f.h.runtime.lease_tick().expect("the tick runs again");
    assert!(again.paused.is_empty());
}

/// A clock that ticks a hook before each reading, and reads through to the clock of the harness.
struct HookedClock {
    inner: Arc<TestClock>,
    hook: Arc<Hook>,
}

impl task_runtime_adapters::traits::TrustedTime for HookedClock {
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        self.inner.capabilities()
    }

    fn now(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.hook.tick();
        self.inner.now()
    }

    fn reanchor(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.inner.reanchor()
    }
}

#[tokio::test]
async fn the_failure_of_one_task_does_not_stop_the_tick_for_another() {
    let hook = Arc::new(Hook::default());
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let hooked = Arc::clone(&hook);
    let h = Harness::build(Setup {
        clock_wrapper: Some(Box::new(move |inner| {
            Arc::new(HookedClock {
                inner,
                hook: hooked,
            })
        })),
        ..lane_setup(&lanes)
    });
    h.write_policy(not_required);
    let (_lane_a, _run_a) = started(&h, &lanes, 20).await;
    let (_lane_b, _run_b) = started(&h, &lanes, 21).await;
    let attempt = ready_attempt(&h, 20, 42).await;
    move_clock(&h.clock, 901);
    // The first task changes under the tick, between its read of the task and its write.
    let admin = Arc::clone(&h.admin);
    hook.arm(1, move || {
        admin
            .immediate(|tx| {
                let task = tx.get_task(&task_id(20))?.expect("the task is stored");
                let mut bumped = task.clone();
                bumped.state_version += 1;
                tx.update_task(&bumped, task.state_version)
            })
            .expect("the task row changes");
    });

    let report = h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        report.paused,
        vec![(task_id(21), ReasonCode::ExecutionLeaseExpired)]
    );
    assert_eq!(
        h.task(&task_id(21)).expect("the task is stored").state,
        TaskState::PausedDependency
    );
    assert_eq!(
        h.task(&task_id(20)).expect("the task is stored").state,
        TaskState::Running
    );
    assert_eq!(h.attempt(&attempt.action_id).state, ActionState::Ready);
}

#[tokio::test]
async fn a_task_paused_by_the_tick_resumes_in_a_new_epoch_with_a_new_lease() {
    let mut f = plain(22).await;
    let first = f.h.lease_of(&f.task());
    move_clock(&f.h.clock, 901);
    f.h.runtime.lease_tick().expect("the tick runs");
    tokio::time::timeout(std::time::Duration::from_secs(5), &mut f._run)
        .await
        .expect("the run loop ends")
        .expect("the run loop joins")
        .expect("the run loop returns");

    let started =
        f.h.runtime
            .resume_task(&principal(ISSUER), &task_id(22))
            .await
            .expect("the task resumes");

    assert_eq!(started.task.state, TaskState::Running);
    assert_eq!(started.task.run_epoch, 2);
    let lease = f.h.lease_of(&started.task);
    assert_ne!(lease.lease_id, first.lease_id);
    assert_eq!(lease.drain_state, DrainState::None);
    assert!(lease.not_after > first.not_after);
}

/// A running task whose rule needs no approval, with one ready attempt.
async fn with_ready_attempt(n: u32) -> (Fixture, ActionIntent) {
    let f = world(n, Setup::default(), Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, n, 42).await;
    (f, attempt)
}

// ---------------------------------------------------------------------------------------------
// Inference and reconciliation.

use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::traits::{
    DispatchError, InferenceAdapter, InferenceRequest, InferenceResult, Message, MessageRole,
    Secret,
};
use task_runtime_runtime::inference::BridgeInferenceRequest;
use task_runtime_store::InferenceState;

/// An inference adapter that counts its sends and never answers.
#[derive(Default)]
struct CountingInference {
    sends: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl InferenceAdapter for CountingInference {
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        task_runtime_adapters::capabilities::Capabilities::of(&[Capability::InferenceComplete])
    }

    async fn complete(
        &self,
        _request: &InferenceRequest,
        _credential: &Secret,
    ) -> Result<InferenceResult, DispatchError> {
        self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(DispatchError::Transport)
    }
}

fn chat() -> BridgeInferenceRequest {
    BridgeInferenceRequest {
        messages: vec![Message {
            role: MessageRole::User,
            content: "hello".to_owned(),
        }],
        max_units: 256,
        max_prompt_units: 56,
    }
}

/// Starts a task with an inference grant and returns its lane.
async fn inference_run(h: &Harness, lanes: &LaneWorkspace, n: u32) -> Lane {
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(
            &principal(ISSUER),
            &task_id(n),
            inference_grant_request(n, n, 1000),
        )
        .await
        .expect("the inference grant is issued");
    h.runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    lanes.take_lane()
}

fn inference_rows(h: &Harness, state: InferenceState) -> usize {
    h.admin
        .read(|tx| tx.list_inference_in_state(state))
        .expect("the inference rows read")
        .len()
}

fn reserved_tokens(h: &Harness, n: u32) -> u64 {
    let grant_id = id(&format!("grt_{:032x}", 0x200 + n));
    h.admin
        .read(|tx| tx.get_ledger_versioned(&id(ORG), &grant_id))
        .expect("the ledger reads")
        .expect("the ledger is stored")
        .ledger
        .reserved
        .get("tokens")
}

#[tokio::test]
async fn an_inference_request_after_expiry_is_refused_and_stores_nothing() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let adapter = Arc::new(CountingInference::default());
    let h = Harness::build(Setup {
        inference: Some(Arc::clone(&adapter) as Arc<dyn InferenceAdapter>),
        ..lane_setup(&lanes)
    });
    let _lane = inference_run(&h, &lanes, 40).await;
    move_clock(&h.clock, 901);

    let refused = h
        .runtime
        .request_inference(&task_id(40), 1, chat())
        .await
        .expect_err("the lease has expired");

    assert_eq!(refused.reason_code, ReasonCode::ExecutionLeaseExpired);
    for state in [
        InferenceState::Reserved,
        InferenceState::Unknown,
        InferenceState::Settled,
    ] {
        assert_eq!(inference_rows(&h, state), 0);
    }
    assert_eq!(reserved_tokens(&h, 40), 0);
    assert_eq!(adapter.sends.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn expiry_between_the_reservation_and_the_send_sends_nothing_and_settles_zero() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let adapter = Arc::new(CountingInference::default());
    let h = Harness::build(Setup {
        inference: Some(Arc::clone(&adapter) as Arc<dyn InferenceAdapter>),
        ..lane_setup(&lanes)
    });
    let _lane = inference_run(&h, &lanes, 41).await;
    let clock = Arc::clone(&h.clock);
    h.secrets
        .resolve_hook
        .arm(1, move || move_clock(&clock, 901));

    let refused = h
        .runtime
        .request_inference(&task_id(41), 1, chat())
        .await
        .expect_err("the lease expires before the send");

    assert_eq!(refused.reason_code, ReasonCode::ExecutionLeaseExpired);
    assert_eq!(adapter.sends.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(inference_rows(&h, InferenceState::Settled), 1);
    assert_eq!(inference_rows(&h, InferenceState::Reserved), 0);
    assert_eq!(inference_rows(&h, InferenceState::Unknown), 0);
    assert_eq!(reserved_tokens(&h, 41), 0);
}

#[tokio::test]
async fn a_reconciliation_that_leaves_the_task_paused_leaves_no_live_lease() {
    let f = plain(42).await;
    f.h.target
        .set_script(task_runtime_adapters::fakes::target::Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    // The lease is live, and no run of the new process serves the task.
    let restarted = f.h.restart();

    restarted
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .expect("the query runs");

    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::DependencyUnavailable);
}

// ---------------------------------------------------------------------------------------------
// The lease check inside a send, the time of a record written while the clock refuses, and the
// edges of the monotonic anchor.

/// Rolls the clock back by ten seconds from the start, which the clock refuses.
fn roll_back(clock: &TestClock) {
    clock.set(at("2026-10-31T11:59:50.000+00:00"), 0, 1);
}

#[tokio::test]
async fn a_lease_that_expires_while_the_credential_is_read_sends_nothing() {
    let f = plain(50).await;
    let attempt = attempt_after_four_hundred_seconds(&f).await;
    let clock = Arc::clone(&f.h.clock);
    f.h.secrets
        .resolve_hook
        .arm(1, move || move_clock(&clock, 901));

    let receipt = f.dispatch(&attempt).await.expect("the close is recorded");

    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::ExecutionLeaseExpired)
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(
        receipt.reservation_disposition,
        ReservationDisposition::Released
    );
}

#[tokio::test]
async fn a_clock_that_rolls_back_while_the_credential_is_read_sends_nothing() {
    let f = plain(51).await;
    let attempt = attempt_after_four_hundred_seconds(&f).await;
    let clock = Arc::clone(&f.h.clock);
    f.h.secrets.resolve_hook.arm(1, move || roll_back(&clock));

    let receipt = f.dispatch(&attempt).await.expect("the close is recorded");

    assert_eq!(f.h.target.sent(), 0);
    assert_eq!(
        receipt.outcome_reason_code,
        Some(ReasonCode::TrustedTimeUncertain)
    );
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert_eq!(
        receipt.observed_at,
        at(NOW).plus_seconds(400),
        "the record takes the last accepted time"
    );
}

#[tokio::test]
async fn a_clock_that_rolls_back_before_an_inference_send_leaves_no_request_reserved() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let adapter = Arc::new(CountingInference::default());
    let h = Harness::build(Setup {
        inference: Some(Arc::clone(&adapter) as Arc<dyn InferenceAdapter>),
        ..lane_setup(&lanes)
    });
    let _lane = inference_run(&h, &lanes, 52).await;
    let clock = Arc::clone(&h.clock);
    h.secrets.resolve_hook.arm(1, move || roll_back(&clock));

    let refused = h
        .runtime
        .request_inference(&task_id(52), 1, chat())
        .await
        .expect_err("the clock is refused before the send");

    assert_eq!(refused.reason_code, ReasonCode::TrustedTimeUncertain);
    assert_eq!(adapter.sends.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(inference_rows(&h, InferenceState::Reserved), 0);
    assert_eq!(inference_rows(&h, InferenceState::Settled), 1);
    assert_eq!(reserved_tokens(&h, 52), 0);
}

#[tokio::test]
async fn the_stop_time_of_a_lease_stopped_while_the_clock_is_refused_is_the_last_accepted_time() {
    let f = plain(53).await;
    let issued = f.h.lease_of(&f.task()).issued_at;
    move_clock(&f.h.clock, 300);
    assert!(f
        .h
        .runtime
        .lease_tick()
        .expect("the tick runs")
        .paused
        .is_empty());
    roll_back(&f.h.clock);

    let report = f.h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        report.paused,
        vec![(task_id(53), ReasonCode::TrustedTimeUncertain)]
    );
    let lease = f.h.lease_of(&f.task());
    assert_ne!(at(NOW).plus_seconds(300), issued);
    assert_eq!(lease.stopped_at, Some(at(NOW).plus_seconds(300)));
}

/// A clock whose reading a test sets directly, with no check of its own.
struct RawClock {
    reading: std::sync::Mutex<task_runtime_adapters::traits::TimeReading>,
}

impl RawClock {
    fn set_monotonic(&self, monotonic_ms: u64) {
        self.reading
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .monotonic_ms = monotonic_ms;
    }
}

impl task_runtime_adapters::traits::TrustedTime for RawClock {
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        task_runtime_adapters::capabilities::Capabilities::of(&[Capability::TrustedTime])
    }

    fn now(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        Ok(self
            .reading
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone())
    }

    fn reanchor(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.now()
    }
}

#[tokio::test]
async fn a_reading_older_than_the_anchor_of_the_run_is_refused_as_uncertain_time() {
    let raw = Arc::new(RawClock {
        reading: std::sync::Mutex::new(task_runtime_adapters::traits::TimeReading {
            instant: at(NOW),
            monotonic_ms: 300_000,
            boot_generation: 1,
            boot_ref: "test-boot".to_owned(),
            trusted_time_ref: "test-clock/1".to_owned(),
        }),
    });
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let shared = Arc::clone(&raw);
    let h = Harness::build(Setup {
        clock_wrapper: Some(Box::new(move |_| shared)),
        ..lane_setup(&lanes)
    });
    let (_lane, _run) = started(&h, &lanes, 54).await;
    raw.set_monotonic(100_000);

    let report = h
        .runtime
        .lease_tick()
        .expect("the tick runs without a panic");

    assert_eq!(
        report.paused,
        vec![(task_id(54), ReasonCode::TrustedTimeUncertain)]
    );
}

#[tokio::test]
async fn a_reconciliation_that_pauses_a_task_with_a_run_stops_its_workspace_at_once() {
    let f = plain(55).await;
    f.h.target
        .set_script(task_runtime_adapters::fakes::target::Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    let reference = f.task().execution_lease_ref.clone().expect("a lease");
    f.h.admin
        .immediate(|tx| {
            let (mut lease, version) = tx
                .get_lease_versioned(&reference.id)?
                .expect("the lease is stored");
            lease.drain_state = DrainState::Requested;
            lease.drain_requested_at = Some(at(NOW));
            tx.update_lease(&lease, version)
        })
        .expect("the drain is requested");

    f.h.runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .expect("the query runs");

    assert_eq!(f.task().state, TaskState::PausedDependency);
    // The lease is mid-drain, so its stop records the drain, whatever the pause names.
    assert_stopped(&f.h.lease_of(&f.task()), ReasonCode::LifecycleDrainRequired);
    wait_for_stops(&f, 1).await;
}

#[tokio::test]
async fn authority_tick_keeps_a_task_with_a_live_second_root() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let mut first = grant_request(1, 1);
    first.expires_at = at(NOW).plus_seconds(5);
    let (_lane, _run) = started_with(&h, &lanes, 1, first).await;
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(1), grant_request(1, 2))
        .await
        .unwrap();
    move_clock(&h.clock, 6);
    h.runtime.authority_tick().await.unwrap();
    assert_eq!(h.task(&task_id(1)).unwrap().state, TaskState::Running);
}

#[tokio::test]
async fn root_change_keeps_the_workspace_when_another_grant_is_live() {
    let mut f = plain(81).await;
    let task = f.task();
    let issuer = principal(ISSUER);
    let other =
        f.h.runtime
            .issue_grant(&issuer, &task.task_id, grant_request(81, 82))
            .await
            .unwrap();
    f.h.runtime
        .revoke_grant(&issuer, &task.task_id, &task.grant_ids[0])
        .await
        .unwrap();

    // The bridge checks a stop signal before reading the next request.
    f._lane.lines.send(b"{}".to_vec()).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), f._lane.answers.recv())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(f.lanes.stops(), 0);
    let current = f.task();
    assert_eq!(current.grant_ids, vec![other.grant_id]);
    assert_eq!(current.state, TaskState::Running);
    assert_eq!(f.h.lease_of(&current).drain_state, DrainState::None);
}

#[tokio::test]
async fn root_change_pauses_the_run_when_the_last_grant_is_revoked() {
    let f = plain(83).await;
    let task = f.task();
    let paused =
        f.h.runtime
            .revoke_grant(&principal(ISSUER), &task.task_id, &task.grant_ids[0])
            .await
            .unwrap();
    assert_eq!(paused.state, TaskState::PausedDependency);
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_stopped(&f.h.lease_of(&task), ReasonCode::GrantRevoked);
    wait_for_stops(&f, 1).await;
}
