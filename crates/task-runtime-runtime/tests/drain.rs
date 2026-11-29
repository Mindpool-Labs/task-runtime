//! The lifecycle drain: the poll of the external status, the handshake that walks a lease from
//! requested to stopped, and the rules that the lease tick and recovery follow for a lease that is
//! mid-drain.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::LifecycleStatus;
use task_runtime_core::profile::LifecycleStatusRead;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::state::TaskState;
use task_runtime_runtime::lifecycle::LifecyclePollReport;

/// Builds a fixture whose lifecycle source is a recording one at generation 4, and starts task `n`.
async fn drain_world(
    n: u32,
    policy: Option<fn(&mut Value)>,
    profile_mutation: Option<fn(&mut Value)>,
) -> (Fixture, Arc<RecordingLifecycle>) {
    let source = RecordingLifecycle::new(4);
    let setup = Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        profile_mutation,
        ..Setup::default()
    };
    let f = world(n, setup, policy, None).await;
    source.clear_calls();
    (f, source)
}

fn without_acknowledgement(profile: &mut Value) {
    profile["lifecycle_integration"]["acknowledgement_supported"] = json!(false);
}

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

/// Changes the stored lease of a task, as an earlier poll that stopped part way would have left it.
fn stage_lease(h: &Harness, n: u32, change: impl FnOnce(&mut ExecutionLease)) {
    let task = h.task(&task_id(n)).expect("the task is stored");
    let reference = task.execution_lease_ref.expect("the task has a lease");
    h.admin
        .immediate(|tx| {
            let (mut lease, version) = tx
                .get_lease_versioned(&reference.id)?
                .expect("the lease is stored");
            change(&mut lease);
            tx.update_lease(&lease, version)?;
            Ok(())
        })
        .expect("the lease is staged");
}

/// Leaves the lease in the state that follows the given step of the handshake.
fn stage_step(h: &Harness, n: u32, step: DrainState) {
    stage_lease(h, n, |lease| {
        lease.drain_state = step;
        lease.drain_requested_at = Some(at(NOW));
        lease.lifecycle_generation = 5;
    });
}

/// Moves a running task to `PausedDependency` and leaves everything else as it is.
fn pause_in_the_store(h: &Harness, n: u32) {
    h.admin
        .immediate(|tx| {
            let task = tx.get_task(&task_id(n))?.expect("the task is stored");
            let mut paused = task.clone();
            paused.state = TaskState::PausedDependency;
            paused.state_version += 1;
            tx.update_task(&paused, task.state_version)
        })
        .expect("the task is paused");
}

/// The lease entries of the chain after the issue, in order, each with the generation it names.
fn lease_entries(h: &Harness) -> Vec<(String, Option<u64>)> {
    h.admin
        .evidence_walk(0)
        .expect("the chain walks")
        .into_iter()
        .filter(|row| row.entry.kind.starts_with("lease.") && row.entry.kind != "lease.issued")
        .map(|row| {
            let generation = row
                .entry
                .details
                .as_ref()
                .and_then(|details| details.as_value().get("generation"))
                .and_then(Value::as_u64);
            (row.entry.kind, generation)
        })
        .collect()
}

fn entries(kinds: &[(&str, u64)]) -> Vec<(String, Option<u64>)> {
    kinds
        .iter()
        .map(|(kind, generation)| ((*kind).to_owned(), Some(*generation)))
        .collect()
}

fn report(
    generation: u64,
    drain: bool,
    drained: &[u32],
    failed: &[u32],
    acknowledged: Option<DrainState>,
    acknowledgement_failed: bool,
) -> LifecyclePollReport {
    let ids = |list: &[u32]| list.iter().map(|n| task_id(*n)).collect::<Vec<_>>();
    LifecyclePollReport {
        generation,
        drain,
        drained: ids(drained),
        failed: ids(failed),
        acknowledged,
        acknowledgement_failed,
    }
}

fn assert_drained_at(f: &Fixture, n: u32, generation: u64) {
    let task = f.h.task(&task_id(n)).expect("the task is stored");
    let lease = f.h.lease_of(&task);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::LifecycleDrainRequired);
    assert!(lease.stopped_at.is_some());
    assert!(lease.drain_requested_at.is_some());
    assert_eq!(lease.lifecycle_generation, generation);
}

fn assert_drained(f: &Fixture, n: u32) {
    assert_drained_at(f, n, 5);
}

const STOPPED: Option<DrainState> = Some(DrainState::Stopped);
const ACKED: Option<DrainState> = Some(DrainState::Acknowledged);

/// The calls of a poll that acknowledges the request and leaves a run that still stops.
fn first_calls(generation: u64) -> Vec<LifecycleCall> {
    vec![
        LifecycleCall::Current,
        LifecycleCall::Acknowledge(generation, DrainState::Acknowledged),
    ]
}

/// Waits until the run loop of the fixture has ended.
async fn run_ends(f: &mut Fixture) {
    tokio::time::timeout(std::time::Duration::from_secs(5), &mut f._run)
        .await
        .expect("the run loop ends")
        .expect("the run loop joins")
        .expect("the run loop returns");
}

#[tokio::test]
async fn a_drain_request_pauses_the_task_and_walks_the_lease_to_stopped() {
    let (f, source) = drain_world(1, None, None).await;
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[1], &[], ACKED, false));
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_drained(&f, 1);
    assert_eq!(
        lease_entries(&f.h),
        entries(&[
            ("lease.drain-requested", 5),
            ("lease.drain-acknowledged", 5),
            ("lease.draining", 5),
            ("lease.stopped", 5),
        ])
    );
    wait_for_stops(&f, 1).await;
    assert_eq!(source.calls(), first_calls(5));
}

#[tokio::test]
async fn an_incompatible_status_drains_the_same_way() {
    let (f, source) = drain_world(2, None, None).await;
    source.report(5, LifecycleStatusRead::Incompatible, false);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[2], &[], ACKED, false));
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_drained(&f, 2);
    wait_for_stops(&f, 1).await;
}

#[tokio::test]
async fn an_unreadable_status_and_a_failed_read_change_nothing() {
    let (f, source) = drain_world(3, None, None).await;
    let before_task = f.task();
    let before_lease = f.h.lease_of(&before_task);
    let before_chain = f.h.admin.evidence_walk(0).expect("the chain walks").len();
    source.report(7, LifecycleStatusRead::Unreadable, true);

    let unreadable = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(unreadable, report(7, false, &[], &[], None, false));
    source.fail_reads();
    let failed = f.h.runtime.lifecycle_poll().await.expect("the poll runs");
    assert_eq!(failed, report(0, false, &[], &[], None, false));
    assert_eq!(f.task(), before_task);
    assert_eq!(f.h.lease_of(&f.task()), before_lease);
    assert_eq!(
        f.h.admin.evidence_walk(0).expect("the chain walks").len(),
        before_chain
    );
    assert_eq!(f.lanes.stops(), 0);
    assert_eq!(
        source.calls(),
        vec![LifecycleCall::Current, LifecycleCall::Current]
    );
}

#[tokio::test]
async fn a_status_without_a_drain_request_changes_nothing() {
    let (f, source) = drain_world(4, None, None).await;
    let before = f.h.lease_of(&f.task());
    source.report(5, LifecycleStatusRead::Compatible, false);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, false, &[], &[], None, false));
    assert_eq!(f.h.lease_of(&f.task()), before);
    assert_eq!(f.task().state, TaskState::Running);
    assert_eq!(source.calls(), vec![LifecycleCall::Current]);
}

#[tokio::test]
async fn a_failed_acknowledgement_still_stops_the_work_and_is_reported() {
    let (f, source) = drain_world(5, None, None).await;
    source.report(5, LifecycleStatusRead::Compatible, true);
    source.fail_acknowledgements(true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[5], &[], None, true));
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_drained(&f, 5);
    assert_eq!(
        lease_entries(&f.h),
        entries(&[
            ("lease.drain-requested", 5),
            ("lease.draining", 5),
            ("lease.stopped", 5),
        ])
    );
    assert_eq!(source.calls(), first_calls(5));
    wait_for_stops(&f, 1).await;
}

#[tokio::test]
async fn a_profile_without_acknowledgement_support_stops_the_work_and_sends_no_acknowledgement() {
    let (f, source) = drain_world(6, None, Some(without_acknowledgement)).await;
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[6], &[], None, false));
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_drained(&f, 6);
    assert_eq!(source.calls(), vec![LifecycleCall::Current]);
    wait_for_stops(&f, 1).await;
}

#[tokio::test]
async fn a_task_in_reconciliation_keeps_its_attempt_claim_and_reservation() {
    let (f, source) = drain_world(7, None, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    assert_eq!(f.task().state, TaskState::ReconcileNeeded);
    let before = f.task();
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[7], &[], ACKED, false));
    let task = f.task();
    assert_eq!(task.state, TaskState::ReconcileNeeded);
    assert_eq!(task.state_version, before.state_version);
    assert_eq!(task.active_action_id, before.active_action_id);
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::ReconcileNeeded);
    assert!(f.claim_held(&stored));
    assert!(f.reservation(&stored).is_some());
    assert_drained(&f, 7);
    assert_eq!(
        lease_entries(&f.h),
        entries(&[
            ("lease.drain-requested", 5),
            ("lease.drain-acknowledged", 5),
            ("lease.draining", 5),
            ("lease.stopped", 5),
        ])
    );
    wait_for_stops(&f, 1).await;
}

#[tokio::test]
async fn an_attempt_that_holds_an_intent_is_left_as_it_is() {
    let (f, source) = drain_world(8, Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, 8, 42).await;
    let recorded = record_intent_only(&f.h, &attempt);
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[8], &[], ACKED, false));
    let stored = f.h.attempt(&recorded.action_id);
    assert_eq!(stored.state, ActionState::IntentRecorded);
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, Some(recorded.action_id.clone()));
    assert!(f.claim_held(&stored));
    assert_drained(&f, 8);
}

#[tokio::test]
async fn a_ready_attempt_closes_as_known_no_effect() {
    let (f, source) = drain_world(9, Some(not_required), None).await;
    let attempt = ready_attempt(&f.h, 9, 42).await;
    source.report(5, LifecycleStatusRead::Compatible, true);

    f.h.runtime.lifecycle_poll().await.expect("the poll runs");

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
    assert_drained(&f, 9);
}

#[tokio::test]
async fn a_task_that_waits_for_approval_has_its_pending_attempt_cancelled() {
    let (f, source) = drain_world(10, None, None).await;
    let proposed =
        f.h.runtime
            .propose_action(&task_id(10), 1, merge_action(42), "merge_change", "p-10")
            .await
            .expect("the action is proposed");
    assert_eq!(f.task().state, TaskState::PausedApproval);
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[10], &[], ACKED, false));
    assert_eq!(
        f.h.attempt(&proposed.action_id).state,
        ActionState::Cancelled
    );
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, None);
    assert_drained(&f, 10);
}

#[cfg(feature = "fault-injection")]
#[tokio::test]
async fn a_dispatching_attempt_is_left_as_it_is() {
    use task_runtime_store::FaultPoint;
    let (f, source) = drain_world(11, None, None).await;
    let attempt = f.approved().await;
    f.h.runtime.set_fault(Some(FaultPoint::AfterMarkerCommit));
    let _ = f.dispatch(&attempt).await;
    f.h.runtime.set_fault(None);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::Dispatching
    );
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[11], &[], ACKED, false));
    let stored = f.h.attempt(&attempt.action_id);
    assert_eq!(stored.state, ActionState::Dispatching);
    assert!(f.claim_held(&stored));
    assert!(f.reservation(&stored).is_some());
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.active_action_id, Some(attempt.action_id.clone()));
    assert_drained(&f, 11);
}

#[tokio::test]
async fn a_handshake_that_stopped_at_any_step_is_finished_by_the_next_poll() {
    let cases = [
        (
            20,
            DrainState::Requested,
            false,
            entries(&[
                ("lease.drain-acknowledged", 5),
                ("lease.draining", 5),
                ("lease.stopped", 5),
            ]),
        ),
        (
            21,
            DrainState::Acknowledged,
            false,
            entries(&[("lease.draining", 5), ("lease.stopped", 5)]),
        ),
        (
            22,
            DrainState::Draining,
            true,
            entries(&[("lease.stopped", 5)]),
        ),
    ];
    for (n, step, paused, expected) in cases {
        let (f, source) = drain_world(n, None, None).await;
        stage_step(&f.h, n, step);
        if paused {
            pause_in_the_store(&f.h, n);
        }
        source.report(5, LifecycleStatusRead::Compatible, true);

        let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

        assert_eq!(
            outcome,
            report(5, true, &[n], &[], ACKED, false),
            "{step:?}"
        );
        assert_eq!(f.task().state, TaskState::PausedDependency, "{step:?}");
        assert_drained(&f, n);
        assert_eq!(source.calls(), first_calls(5), "{step:?}");
        assert_eq!(lease_entries(&f.h), expected, "{step:?}");
        wait_for_stops(&f, 1).await;
    }
}

#[tokio::test]
async fn a_handshake_whose_run_is_gone_is_finished_by_a_runtime_that_starts_again() {
    for (n, step, paused) in [
        (40, DrainState::Requested, false),
        (41, DrainState::Draining, true),
    ] {
        let (f, source) = drain_world(n, None, None).await;
        stage_step(&f.h, n, step);
        if paused {
            pause_in_the_store(&f.h, n);
        }
        source.report(5, LifecycleStatusRead::Compatible, true);
        let restarted = f.h.restart();

        let outcome = restarted.lifecycle_poll().await.expect("the poll runs");

        assert_eq!(
            outcome,
            report(5, true, &[n], &[], STOPPED, false),
            "{step:?}"
        );
        assert_eq!(f.task().state, TaskState::PausedDependency, "{step:?}");
        assert_drained(&f, n);
    }
}

#[tokio::test]
async fn a_task_that_is_paused_with_a_live_lease_is_drained() {
    let (f, source) = drain_world(42, None, None).await;
    pause_in_the_store(&f.h, 42);
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[42], &[], ACKED, false));
    assert_drained(&f, 42);
}

#[tokio::test]
async fn a_poll_that_finds_nothing_left_to_stop_sends_only_the_stop_and_changes_nothing() {
    let (mut f, source) = drain_world(23, None, None).await;
    source.report(5, LifecycleStatusRead::Compatible, true);
    f.h.runtime.lifecycle_poll().await.expect("the poll runs");
    run_ends(&mut f).await;
    let task = f.task();
    let lease = f.h.lease_of(&task);
    let chain = f.h.admin.evidence_walk(0).expect("the chain walks").len();
    source.clear_calls();

    let again = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(again, report(5, true, &[], &[], STOPPED, false));
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
    assert_eq!(f.task(), task);
    assert_eq!(f.h.lease_of(&task), lease);
    assert_eq!(
        f.h.admin.evidence_walk(0).expect("the chain walks").len(),
        chain
    );
}

#[tokio::test]
async fn the_failure_of_one_task_does_not_stop_the_poll_for_another() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    let (_lane_a, _run_a) = started(&h, &lanes, 24).await;
    let (_lane_b, _run_b) = started(&h, &lanes, 25).await;
    // The first lease holds a request time that differs from the one the poll writes, so the
    // store refuses its first step.
    stage_lease(&h, 24, |lease| {
        lease.drain_requested_at = Some(at("2026-10-31T11:00:00.000+00:00"));
    });
    source.clear_calls();
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(
        outcome,
        report(5, true, &[25], &[24], Some(DrainState::Acknowledged), false)
    );
    let first = h.task(&task_id(24)).expect("the task is stored");
    assert_eq!(first.state, TaskState::Running);
    assert_eq!(h.lease_of(&first).drain_state, DrainState::None);
    let second = h.task(&task_id(25)).expect("the task is stored");
    assert_eq!(second.state, TaskState::PausedDependency);
    assert_eq!(h.lease_of(&second).drain_state, DrainState::Stopped);
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Acknowledged),
        ],
        "a lease is still live, so no stop is acknowledged"
    );
}

#[tokio::test]
async fn a_lower_reading_never_blocks_the_drain_and_the_lease_keeps_its_generation() {
    let (f, source) = drain_world(43, None, None).await;
    stage_lease(&f.h, 43, |lease| lease.lifecycle_generation = 9);
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[43], &[], ACKED, false));
    assert_drained_at(&f, 43, 9);
    assert_eq!(
        lease_entries(&f.h),
        entries(&[
            ("lease.drain-requested", 9),
            ("lease.drain-acknowledged", 9),
            ("lease.draining", 9),
            ("lease.stopped", 9),
        ])
    );
}

#[tokio::test]
async fn a_reading_above_the_safe_integer_range_never_blocks_the_drain() {
    let (f, source) = drain_world(44, None, None).await;
    let beyond = 1 << 53;
    source.report(beyond, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(beyond, true, &[44], &[], ACKED, false));
    assert_drained_at(&f, 44, 4);
    assert_eq!(f.task().state, TaskState::PausedDependency);
}

#[tokio::test]
async fn a_stop_that_fails_does_not_signal_the_run_and_the_next_poll_completes_it() {
    let hook = Arc::new(Hook::default());
    let source = RecordingLifecycle::new(4);
    let setup = Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        clock_wrapper: Some(ticking(&hook)),
        ..Setup::default()
    };
    let mut f = world(45, setup, None, None).await;
    source.clear_calls();
    // The poll reads the clock at the start of a task and again before it stops the lease. The
    // second reading finds the write lock of the database held.
    let held = Arc::new(std::sync::Mutex::new(None::<WriteLock>));
    let slot = Arc::clone(&held);
    let admin = Arc::clone(&f.h.admin);
    hook.arm(2, move || {
        *slot.lock().expect("the slot") = Some(hold_write_lock_on(admin));
    });
    source.report(5, LifecycleStatusRead::Compatible, true);

    let first = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    held.lock()
        .expect("the slot")
        .take()
        .expect("the lock was held")
        .release();
    assert_eq!(first, report(5, true, &[], &[45], ACKED, false));
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    let lease = f.h.lease_of(&task);
    assert_eq!(lease.drain_state, DrainState::Draining);
    assert_eq!(
        lease_entries(&f.h),
        entries(&[
            ("lease.drain-requested", 5),
            ("lease.drain-acknowledged", 5),
            ("lease.draining", 5),
        ])
    );
    // A run that was signaled before the failed stop would end its workspace now.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(f.lanes.stops(), 0, "the run is not signaled");
    assert_eq!(source.calls(), first_calls(5));

    // The generation rises before the next poll. The lease keeps its stored value, and the
    // acknowledgements carry the generation of the reading.
    source.clear_calls();
    source.report(6, LifecycleStatusRead::Compatible, true);
    let second = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(second, report(6, true, &[45], &[], ACKED, false));
    assert_drained_at(&f, 45, 5);
    assert_eq!(source.calls(), first_calls(6));
    run_ends(&mut f).await;
    assert_eq!(f.lanes.stops(), 1);
}

#[tokio::test]
async fn one_acknowledgement_of_each_kind_covers_every_task_and_the_stop_comes_last() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    let (_lane_a, run_a) = started(&h, &lanes, 46).await;
    let (_lane_b, run_b) = started(&h, &lanes, 47).await;
    let at_stop = Arc::new(std::sync::Mutex::new(None::<(bool, usize)>));
    let seen = Arc::clone(&at_stop);
    let admin = Arc::clone(&h.admin);
    let counted = Arc::clone(&lanes);
    source.on_acknowledge(move |_, state| {
        if state != DrainState::Stopped {
            return;
        }
        let stopped = |n: u32| {
            let task = admin
                .read(|tx| tx.get_task(&task_id(n)))
                .expect("the task reads")
                .expect("the task is stored");
            let reference = task.execution_lease_ref.expect("the task has a lease");
            let lease = admin
                .read(|tx| tx.get_lease(&reference.id))
                .expect("the lease reads")
                .expect("the lease is stored");
            lease.drain_state == DrainState::Stopped
        };
        *seen.lock().expect("the slot") = Some((stopped(46) && stopped(47), counted.stops()));
    });
    source.clear_calls();
    source.report(5, LifecycleStatusRead::Compatible, true);

    let first = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(first, report(5, true, &[46, 47], &[], ACKED, false));
    assert_eq!(source.calls(), first_calls(5));
    run_a.await.expect("joins").expect("ends");
    run_b.await.expect("joins").expect("ends");
    source.clear_calls();

    let second = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(second, report(5, true, &[], &[], STOPPED, false));
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
    assert_eq!(
        *at_stop.lock().expect("the slot"),
        Some((true, 2)),
        "both leases stopped and both workspaces stopped at the acknowledgement"
    );
}

#[tokio::test]
async fn a_drain_with_no_task_sends_only_the_stop_acknowledgement() {
    let source = RecordingLifecycle::new(4);
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..Setup::default()
    });
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(outcome, report(5, true, &[], &[], STOPPED, false));
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
}

#[tokio::test]
async fn a_lost_stop_acknowledgement_is_sent_again_while_the_drain_stands() {
    let (mut f, source) = drain_world(48, None, None).await;
    source.report(5, LifecycleStatusRead::Compatible, true);
    f.h.runtime.lifecycle_poll().await.expect("the poll runs");
    run_ends(&mut f).await;
    source.fail_acknowledgement_of(DrainState::Stopped, true);

    let lost = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(lost, report(5, true, &[], &[], None, true));
    source.fail_acknowledgement_of(DrainState::Stopped, false);
    source.clear_calls();

    let again = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(again, report(5, true, &[], &[], STOPPED, false));
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
}

#[tokio::test]
async fn a_drained_task_resumes_in_a_new_epoch_only_after_the_request_is_cleared() {
    let (mut f, source) = drain_world(26, None, None).await;
    source.report(5, LifecycleStatusRead::Compatible, true);
    f.h.runtime.lifecycle_poll().await.expect("the poll runs");
    tokio::time::timeout(std::time::Duration::from_secs(5), &mut f._run)
        .await
        .expect("the run loop ends")
        .expect("the run loop joins")
        .expect("the run loop returns");
    let drained = f.task();

    let refusal =
        f.h.runtime
            .resume_task(&principal(ISSUER), &task_id(26))
            .await
            .err()
            .expect("the drain request stands");

    assert_eq!(refusal.reason_code, ReasonCode::LifecycleDrainRequired);
    assert_eq!(f.task(), drained);

    source.report(6, LifecycleStatusRead::Compatible, false);
    let started =
        f.h.runtime
            .resume_task(&principal(ISSUER), &task_id(26))
            .await
            .expect("the task resumes");

    assert_eq!(started.task.state, TaskState::Running);
    assert_eq!(started.task.run_epoch, drained.run_epoch + 1);
    let lease = f.h.lease_of(&started.task);
    assert_eq!(lease.drain_state, DrainState::None);
    assert_eq!(lease.lifecycle_generation, 6);
}

/// Checks that a refused first check consumed nothing of the attempt.
fn assert_nothing_consumed(
    f: &Fixture,
    attempt: &task_runtime_core::records::action_intent::ActionIntent,
) {
    assert_eq!(f.h.target.sent(), 0);
    let stored = f.h.attempt(&attempt.action_id);
    // The refusal closes the attempt as known to have had no effect.
    assert_eq!(stored.state, ActionState::KnownNoEffect);
    assert!(!f.claim_held(&stored));
    assert!(f.reservation(attempt).is_none());
    assert_eq!(f.approval_state(&stored), ApprovalState::Approved);
    assert_eq!(f.ledger(attempt, "operations"), (0, 0));
}

#[tokio::test]
async fn a_drain_request_refuses_dispatch_before_anything_is_consumed() {
    let (f, source) = drain_world(27, None, None).await;
    let attempt = f.approved().await;
    source.report(5, LifecycleStatusRead::Compatible, true);

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::LifecycleDrainRequired,
    );

    assert_nothing_consumed(&f, &attempt);
}

#[tokio::test]
async fn a_lease_that_is_mid_drain_refuses_dispatch_with_the_drain_reason() {
    let (f, _source) = drain_world(49, None, None).await;
    let attempt = f.approved().await;
    stage_step(&f.h, 49, DrainState::Requested);

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::LifecycleDrainRequired,
    );

    assert_nothing_consumed(&f, &attempt);
}

#[tokio::test]
async fn a_drain_request_that_arrives_after_the_intent_stops_the_dispatch_in_the_final_check() {
    let (f, source) = drain_world(50, None, None).await;
    let attempt = f.approved().await;
    // The first read of the dispatch is its first check. The second one is the final check.
    let changing = Arc::clone(&source);
    source.reads.arm(2, move || {
        changing.report(5, LifecycleStatusRead::Compatible, true);
    });

    expect_refusal(
        f.dispatch(&attempt).await,
        ReasonCode::LifecycleDrainRequired,
    );

    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn an_inference_request_is_refused_once_the_lease_is_requested() {
    use task_runtime_adapters::traits::{Message, MessageRole};
    use task_runtime_runtime::inference::BridgeInferenceRequest;
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(28))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(
            &principal(ISSUER),
            &task_id(28),
            inference_grant_request(28, 28, 1000),
        )
        .await
        .expect("the inference grant is issued");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(28))
        .await
        .expect("the task starts");
    let _lane = lanes.take_lane();
    stage_step(&h, 28, DrainState::Requested);

    let refused = h
        .runtime
        .request_inference(
            &task_id(28),
            started.task.run_epoch,
            BridgeInferenceRequest {
                messages: vec![Message {
                    role: MessageRole::User,
                    content: "hello".to_owned(),
                }],
                max_units: 256,
                max_prompt_units: 56,
            },
        )
        .await
        .expect_err("the lease is no longer live");

    assert_eq!(refused.reason_code, ReasonCode::ExecutionLeaseExpired);
}

#[tokio::test]
async fn a_cancel_that_stops_a_mid_drain_lease_records_the_drain_reason() {
    let (f, _source) = drain_world(51, None, None).await;
    stage_step(&f.h, 51, DrainState::Requested);

    let task =
        f.h.runtime
            .cancel_task(&principal(ISSUER), &task_id(51))
            .await
            .expect("the task is cancelled");

    assert_eq!(task.state, TaskState::Cancelled);
    assert_stopped_for_the_drain(&f.h, 51);
}

#[tokio::test]
async fn a_run_that_ends_on_its_own_stops_a_mid_drain_lease_with_the_drain_reason() {
    let (f, _source) = drain_world(52, None, None).await;
    stage_step(&f.h, 52, DrainState::Acknowledged);
    let Fixture { h, _lane, _run, .. } = f;
    drop(_lane);

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), _run)
        .await
        .expect("the run loop ends");

    assert_stopped_for_the_drain(&h, 52);
}

#[tokio::test]
async fn a_reconciliation_that_stops_a_mid_drain_lease_records_the_drain_reason() {
    let (f, source) = drain_world(53, None, None).await;
    source.report(4, LifecycleStatusRead::Compatible, false);
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    f.h.runtime
        .cancel_task(&principal(ISSUER), &task_id(53))
        .await
        .expect("the cancel request is recorded");
    stage_step(&f.h, 53, DrainState::Requested);

    f.h.runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .expect("the query runs");

    assert_eq!(f.task().state, TaskState::Cancelled);
    assert_stopped_for_the_drain(&f.h, 53);
}

// ---------------------------------------------------------------------------------------------
// A lease that is mid-drain, met by the lease tick and by recovery.

fn assert_stopped_for_the_drain(h: &Harness, n: u32) {
    let task = h.task(&task_id(n)).expect("the task is stored");
    let lease = h.lease_of(&task);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::LifecycleDrainRequired);
    assert!(lease.stopped_at.is_some());
}

#[tokio::test]
async fn the_lease_tick_stops_a_mid_drain_lease_for_the_drain_and_pauses_its_running_task() {
    for (n, step) in [(30, DrainState::Requested), (31, DrainState::Acknowledged)] {
        let (f, _source) = drain_world(n, None, None).await;
        stage_step(&f.h, n, step);

        let outcome = f.h.runtime.lease_tick().expect("the tick runs");

        assert_eq!(
            outcome.paused,
            vec![(task_id(n), ReasonCode::LifecycleDrainRequired)],
            "{step:?}"
        );
        assert_eq!(f.task().state, TaskState::PausedDependency, "{step:?}");
        assert_stopped_for_the_drain(&f.h, n);
        wait_for_stops(&f, 1).await;
    }
}

#[tokio::test]
async fn the_lease_tick_stops_a_draining_lease_of_a_paused_task_for_the_drain() {
    let (f, _source) = drain_world(32, None, None).await;
    stage_step(&f.h, 32, DrainState::Draining);
    pause_in_the_store(&f.h, 32);
    let before = f.task();

    let outcome = f.h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        outcome.paused,
        vec![(task_id(32), ReasonCode::LifecycleDrainRequired)]
    );
    assert_eq!(f.task(), before);
    assert_stopped_for_the_drain(&f.h, 32);
}

#[tokio::test]
async fn the_lease_tick_keeps_a_task_in_reconciliation_and_stops_its_mid_drain_lease_for_the_drain()
{
    let (f, _source) = drain_world(33, None, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    stage_step(&f.h, 33, DrainState::Requested);
    let before = f.task();

    let outcome = f.h.runtime.lease_tick().expect("the tick runs");

    assert_eq!(
        outcome.paused,
        vec![(task_id(33), ReasonCode::LifecycleDrainRequired)]
    );
    assert_eq!(f.task(), before);
    assert_eq!(
        f.h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded
    );
    assert_stopped_for_the_drain(&f.h, 33);
}

#[tokio::test]
async fn recovery_stops_a_mid_drain_lease_of_a_running_task_for_the_drain() {
    let (f, _source) = drain_world(34, None, None).await;
    stage_step(&f.h, 34, DrainState::Acknowledged);

    let recovered = f.h.restart().recover().await.expect("the recovery runs");

    assert_eq!(recovered.paused, vec![task_id(34)]);
    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_stopped_for_the_drain(&f.h, 34);
}

#[tokio::test]
async fn recovery_stops_a_draining_lease_of_a_paused_task_for_the_drain() {
    let (f, _source) = drain_world(35, None, None).await;
    stage_step(&f.h, 35, DrainState::Draining);
    pause_in_the_store(&f.h, 35);

    f.h.restart().recover().await.expect("the recovery runs");

    assert_eq!(f.task().state, TaskState::PausedDependency);
    assert_stopped_for_the_drain(&f.h, 35);
}

#[tokio::test]
async fn recovery_stops_a_mid_drain_lease_of_a_task_in_reconciliation_for_the_drain() {
    let (f, _source) = drain_world(36, None, None).await;
    f.h.target.set_script(Script::LostResponseAfterAccept);
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the answer is lost");
    stage_step(&f.h, 36, DrainState::Requested);

    f.h.restart().recover().await.expect("the recovery runs");

    // The recovery also puts the attempt to the target, which settles the task as it would
    // without a drain. Only the stop of the lease is the subject here.
    assert_stopped_for_the_drain(&f.h, 36);
}

// ---------------------------------------------------------------------------------------------
// A stop acknowledgement means that nothing runs.

/// A fixture whose workspace blocks in `stop` until the test releases it.
async fn gated_world(
    n: u32,
    source: &Arc<RecordingLifecycle>,
) -> (Harness, Arc<LaneWorkspace>, Arc<GatedWorkspace>, Lane, Run) {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let gated = GatedWorkspace::new(Arc::clone(&lanes));
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(source) as Arc<dyn LifecycleStatus>),
        workspace: Some(
            Arc::clone(&gated) as Arc<dyn task_runtime_adapters::traits::WorkspaceAdapter>
        ),
        ..Setup::default()
    });
    let (lane, run) = started(&h, &lanes, n).await;
    source.clear_calls();
    (h, lanes, gated, lane, run)
}

#[tokio::test]
async fn a_run_stays_registered_until_its_workspace_stop_has_returned() {
    let source = RecordingLifecycle::new(4);
    let (h, _lanes, gated, _lane, run) = gated_world(60, &source).await;
    source.report(5, LifecycleStatusRead::Compatible, true);
    h.runtime.lifecycle_poll().await.expect("the poll runs");
    gated.wait_began(1).await;
    // The drain request is gone, so only the run that is still stopping blocks a new one.
    source.report(6, LifecycleStatusRead::Compatible, false);

    let refusal = h
        .runtime
        .resume_task(&principal(ISSUER), &task_id(60))
        .await
        .err()
        .expect("the run is still registered");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
    gated.release();
    run.await.expect("joins").expect("ends");
    let started = h
        .runtime
        .resume_task(&principal(ISSUER), &task_id(60))
        .await
        .expect("the stopped run is gone, so the task resumes");
    assert_eq!(started.task.state, TaskState::Running);
}

#[tokio::test]
async fn the_stop_is_not_acknowledged_while_a_workspace_stop_is_in_progress() {
    let source = RecordingLifecycle::new(4);
    let (h, lanes, gated, _lane, run) = gated_world(61, &source).await;
    let at_stop = Arc::new(std::sync::Mutex::new(None::<usize>));
    let seen = Arc::clone(&at_stop);
    let counted = Arc::clone(&lanes);
    source.on_acknowledge(move |_, state| {
        if state == DrainState::Stopped {
            *seen.lock().expect("the slot") = Some(counted.stops());
        }
    });
    source.report(5, LifecycleStatusRead::Compatible, true);
    h.runtime.lifecycle_poll().await.expect("the poll runs");
    gated.wait_began(1).await;
    source.clear_calls();

    let during = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(during, report(5, true, &[], &[], None, false));
    assert_eq!(source.calls(), vec![LifecycleCall::Current]);
    gated.release();
    run.await.expect("joins").expect("ends");
    source.clear_calls();

    let after = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(after, report(5, true, &[], &[], STOPPED, false));
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
    assert_eq!(*at_stop.lock().expect("the slot"), Some(1));
}

/// Moves a running task to `Cancelled` and leaves its lease live, as a cancel whose lease stop
/// failed leaves it.
fn cancel_in_the_store(h: &Harness, n: u32) {
    h.admin
        .immediate(|tx| {
            let task = tx.get_task(&task_id(n))?.expect("the task is stored");
            let mut ended = task.clone();
            ended.state = TaskState::Cancelled;
            ended.terminal_at = Some(at(NOW));
            ended.cancel_requested_at = Some(at(NOW));
            ended.cancel_requested_by = Some("local:operator-1".to_owned());
            ended.state_version += 1;
            tx.update_task(&ended, task.state_version)
        })
        .expect("the task is cancelled");
}

#[tokio::test]
async fn a_live_lease_under_an_ended_task_is_stopped_and_its_run_signaled() {
    let (mut f, source) = drain_world(62, None, None).await;
    cancel_in_the_store(&f.h, 62);
    assert_eq!(f.h.lease_of(&f.task()).drain_state, DrainState::None);
    source.report(5, LifecycleStatusRead::Compatible, true);

    let first = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(first, report(5, true, &[62], &[], ACKED, false));
    assert_eq!(f.task().state, TaskState::Cancelled);
    let lease = f.h.lease_of(&f.task());
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(source.calls(), first_calls(5), "the run still stops");
    run_ends(&mut f).await;
    assert_eq!(f.lanes.stops(), 1);
    source.clear_calls();

    f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
}

#[tokio::test]
async fn a_lease_that_another_path_stopped_first_is_not_listed_as_drained() {
    let hook = Arc::new(Hook::default());
    let source = RecordingLifecycle::new(4);
    let setup = Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        clock_wrapper: Some(ticking(&hook)),
        ..Setup::default()
    };
    let f = world(63, setup, None, None).await;
    source.clear_calls();
    let task = f.task();
    let reference = task.execution_lease_ref.clone().expect("a lease");
    let admin = Arc::clone(&f.h.admin);
    // The lease stops by another path after the poll selected it.
    hook.arm(1, move || {
        admin
            .immediate(|tx| {
                let (mut lease, version) = tx
                    .get_lease_versioned(&reference.id)?
                    .expect("the lease is stored");
                lease.drain_state = DrainState::Stopped;
                lease.stopped_at = Some(at(NOW));
                lease.reason_code = ReasonCode::DependencyUnavailable;
                tx.update_lease(&lease, version)?;
                Ok(())
            })
            .expect("the lease is stopped");
    });
    source.report(5, LifecycleStatusRead::Compatible, true);

    let outcome = f.h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert!(outcome.drained.is_empty(), "{outcome:?}");
    assert!(outcome.failed.is_empty(), "{outcome:?}");
}

// ---------------------------------------------------------------------------------------------
// Start and resume read the lifecycle again after their commit.

#[tokio::test]
async fn a_drain_request_that_arrives_during_a_start_pauses_the_task_and_starts_no_workspace() {
    let source = RecordingLifecycle::new(4);
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(64))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(64), grant_request(64, 64))
        .await
        .expect("the grant is issued");
    // The first read is the check of the start. The second one follows its commit.
    let changing = Arc::clone(&source);
    source.reads.arm(2, move || {
        changing.report(5, LifecycleStatusRead::Compatible, true);
    });

    let refusal = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(64))
        .await
        .err()
        .expect("the start is refused");

    assert_eq!(refusal.reason_code, ReasonCode::LifecycleDrainRequired);
    let task = h.task(&task_id(64)).expect("the task is stored");
    assert_eq!(task.state, TaskState::PausedDependency);
    let lease = h.lease_of(&task);
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::LifecycleDrainRequired);
    assert!(h.workspace.seen.lock().expect("seen").is_empty());
}

#[tokio::test]
async fn an_incompatible_status_that_arrives_during_a_resume_pauses_the_task_again() {
    let (f, source) = drain_world(65, None, None).await;
    pause_in_the_store(&f.h, 65);
    let restarted = f.h.restart();
    let changing = Arc::clone(&source);
    source.reads.arm(2, move || {
        changing.report(5, LifecycleStatusRead::Incompatible, false);
    });

    let refusal = restarted
        .resume_task(&principal(ISSUER), &task_id(65))
        .await
        .err()
        .expect("the resume is refused");

    assert_eq!(refusal.reason_code, ReasonCode::LifecycleDrainRequired);
    let task = f.task();
    assert_eq!(task.state, TaskState::PausedDependency);
    assert_eq!(task.run_epoch, 2);
    assert_eq!(
        f.h.lease_of(&task).reason_code,
        ReasonCode::LifecycleDrainRequired
    );
}

#[tokio::test]
async fn a_poll_between_the_check_and_the_commit_of_a_start_sends_no_stop_acknowledgement() {
    let hook = Arc::new(Hook::default());
    let source = RecordingLifecycle::new(4);
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        policy_hook: Some(Arc::clone(&hook)),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(66))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(66), grant_request(66, 66))
        .await
        .expect("the grant is issued");
    source.clear_calls();
    // The start reads the policy after it registered its run and before its commit.
    let during = Arc::new(std::sync::Mutex::new(None::<Vec<LifecycleCall>>));
    let slot = Arc::clone(&during);
    let polled = Arc::clone(&source);
    let runtime = h.runtime.clone();
    hook.arm(1, move || {
        polled.clear_calls();
        polled.report(5, LifecycleStatusRead::Compatible, true);
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(runtime.lifecycle_poll())
                .expect("the poll runs");
        })
        .join()
        .expect("the poll ends");
        *slot.lock().expect("the slot") = Some(polled.calls());
    });

    let refusal = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(66))
        .await
        .err()
        .expect("the start sees the drain request");

    assert_eq!(refusal.reason_code, ReasonCode::LifecycleDrainRequired);
    assert_eq!(
        during.lock().expect("the slot").clone(),
        Some(vec![LifecycleCall::Current]),
        "the run is registered, so the poll sends no acknowledgement"
    );
}

#[tokio::test]
async fn a_peer_without_the_role_learns_nothing_about_an_inference_id_that_is_not_stored() {
    let h = Harness::build(Setup::default());

    let refusal = h
        .runtime
        .settle_unknown_inference(
            &principal(APPROVER),
            &id("inf_000000000000000000000000000000fe"),
            task_runtime_core::budget::Settlement::Unknown,
        )
        .await
        .expect_err("the peer lacks the role");

    assert_eq!(refusal.reason_code, ReasonCode::AuthRoleDenied);
}

#[tokio::test]
async fn a_status_that_cannot_be_read_after_the_commit_of_a_start_pauses_the_task_and_starts_nothing(
) {
    for (n, unreadable) in [(67, false), (68, true)] {
        let source = RecordingLifecycle::new(4);
        let h = Harness::build(Setup {
            lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
            ..Setup::default()
        });
        h.runtime
            .create_task(&principal(ISSUER), create_request(n))
            .await
            .expect("the task is created");
        h.runtime
            .issue_grant(&principal(ISSUER), &task_id(n), grant_request(n, n))
            .await
            .expect("the grant is issued");
        // The first read is the check of the start. The second one follows its commit.
        let changing = Arc::clone(&source);
        source.reads.arm(2, move || {
            if unreadable {
                changing.report(0, LifecycleStatusRead::Unreadable, false);
            } else {
                changing.fail_reads();
            }
        });

        let refusal = h
            .runtime
            .start_task(&principal(ISSUER), &task_id(n))
            .await
            .err()
            .expect("the start is refused");

        assert_eq!(
            refusal.reason_code,
            ReasonCode::LifecycleStatusUnavailable,
            "{unreadable}"
        );
        let task = h.task(&task_id(n)).expect("the task is stored");
        assert_eq!(task.state, TaskState::PausedDependency, "{unreadable}");
        let lease = h.lease_of(&task);
        assert_eq!(lease.drain_state, DrainState::Stopped, "{unreadable}");
        assert_eq!(
            lease.reason_code,
            ReasonCode::LifecycleStatusUnavailable,
            "{unreadable}"
        );
        assert!(h.workspace.seen.lock().expect("seen").is_empty());
    }
}

#[tokio::test]
async fn the_request_is_acknowledged_only_after_every_lease_records_it() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    let (_lane_a, _run_a) = started(&h, &lanes, 69).await;
    let (_lane_b, _run_b) = started(&h, &lanes, 70).await;
    let states = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&states);
    let admin = Arc::clone(&h.admin);
    source.on_acknowledge(move |_, state| {
        if state != DrainState::Acknowledged {
            return;
        }
        let mut found = Vec::new();
        for n in [69, 70] {
            let task = admin
                .read(|tx| tx.get_task(&task_id(n)))
                .expect("the task reads")
                .expect("the task is stored");
            let reference = task.execution_lease_ref.expect("the task has a lease");
            let lease = admin
                .read(|tx| tx.get_lease(&reference.id))
                .expect("the lease reads")
                .expect("the lease is stored");
            found.push((lease.drain_state, lease.drain_requested_at.is_some()));
        }
        *seen.lock().expect("the slot") = found;
    });
    source.report(5, LifecycleStatusRead::Compatible, true);

    h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(
        *states.lock().expect("the slot"),
        vec![(DrainState::Requested, true), (DrainState::Requested, true)]
    );
}

/// Arms the read hook of the source so that its first read starts a drain and runs one poll of
/// `runtime` on another thread. Returns the calls that the poll made.
fn poll_at_the_first_read(
    source: &Arc<RecordingLifecycle>,
    runtime: &task_runtime_runtime::runtime::Runtime,
) -> Arc<std::sync::Mutex<Option<Vec<LifecycleCall>>>> {
    let during = Arc::new(std::sync::Mutex::new(None));
    let slot = Arc::clone(&during);
    let polled = Arc::clone(source);
    let runtime = runtime.clone();
    source.reads.arm(1, move || {
        polled.report(5, LifecycleStatusRead::Compatible, true);
        polled.clear_calls();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(runtime.lifecycle_poll())
                .expect("the poll runs");
        })
        .join()
        .expect("the poll ends");
        *slot.lock().expect("the slot") = Some(polled.calls());
    });
    during
}

#[tokio::test]
async fn a_poll_at_the_first_read_of_a_start_sees_the_run_and_the_host_sees_no_step_back() {
    let source = RecordingLifecycle::new(4);
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(71))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(71), grant_request(71, 71))
        .await
        .expect("the grant is issued");
    let during = poll_at_the_first_read(&source, &h.runtime);

    let refusal = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(71))
        .await
        .err()
        .expect("the start sees the drain");

    assert_eq!(refusal.reason_code, ReasonCode::LifecycleDrainRequired);
    assert_eq!(
        during.lock().expect("the slot").clone(),
        Some(vec![LifecycleCall::Current]),
        "the run is registered, so the poll sends no stop"
    );
    source.clear_calls();
    h.runtime.lifecycle_poll().await.expect("the poll runs");
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ],
        "nothing is left to acknowledge after the stop"
    );
}

#[tokio::test]
async fn a_poll_at_the_first_read_of_a_resume_sees_the_run_and_the_host_sees_no_step_back() {
    let source = RecordingLifecycle::new(4);
    let (f, _) = {
        let f = world(
            72,
            Setup {
                lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
                ..Setup::default()
            },
            None,
            None,
        )
        .await;
        (f, ())
    };
    let runtime = f.h.restart();
    runtime.recover().await.expect("the recovery runs");
    assert_eq!(f.task().state, TaskState::PausedDependency);
    let during = poll_at_the_first_read(&source, &runtime);

    let refusal = runtime
        .resume_task(&principal(ISSUER), &task_id(72))
        .await
        .err()
        .expect("the resume sees the drain");

    assert_eq!(refusal.reason_code, ReasonCode::LifecycleDrainRequired);
    assert_eq!(
        during.lock().expect("the slot").clone(),
        Some(vec![LifecycleCall::Current])
    );
    source.clear_calls();
    runtime.lifecycle_poll().await.expect("the poll runs");
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// A harness that stops reading its input does not pin its run.

#[tokio::test]
async fn a_blocked_reply_does_not_keep_the_run_from_its_stop() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()).with_blocked_sends());
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    let (lane, run) = started(&h, &lanes, 73).await;
    lane.lines
        .send(br#"{"op":"get_task_context","id":"r1"}"#.to_vec())
        .expect("the runtime reads the line");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while lanes.sends_began() < 1 {
        assert!(std::time::Instant::now() < deadline, "no reply began");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    source.clear_calls();
    source.report(5, LifecycleStatusRead::Compatible, true);

    let first = h.runtime.lifecycle_poll().await.expect("the poll runs");

    assert_eq!(first, report(5, true, &[73], &[], ACKED, false));
    // The write of the reply never returns, and the workspace still stops.
    tokio::time::timeout(std::time::Duration::from_secs(5), run)
        .await
        .expect("the run ends although its reply is blocked")
        .expect("joins")
        .expect("ends");
    assert_eq!(lanes.stops(), 1);
    source.clear_calls();
    h.runtime.lifecycle_poll().await.expect("the poll runs");
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ],
        "the run entry is gone after the stop"
    );
    drop(lane);
}

/// An inference adapter that waits for the test to release it, then answers as the fake does.
struct GatedInference {
    inner: task_runtime_adapters::fakes::inference::FakeInference,
    gate: tokio::sync::Semaphore,
}

#[async_trait::async_trait]
impl task_runtime_adapters::traits::InferenceAdapter for GatedInference {
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        self.inner.capabilities()
    }

    async fn complete(
        &self,
        request: &task_runtime_adapters::traits::InferenceRequest,
        credential: &task_runtime_adapters::traits::Secret,
    ) -> Result<
        task_runtime_adapters::traits::InferenceResult,
        task_runtime_adapters::traits::DispatchError,
    > {
        self.gate
            .acquire()
            .await
            .expect("the gate stays open")
            .forget();
        self.inner.complete(request, credential).await
    }
}

const INFERENCE_LINE: &[u8] = br#"{"op":"request_inference","id":"r2","messages":[{"role":"user","content":"hello"}],"max_units":256,"max_prompt_units":56}"#;

#[tokio::test]
async fn a_request_in_progress_when_the_signal_arrives_still_records_its_result() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let adapter = Arc::new(GatedInference {
        inner: task_runtime_adapters::fakes::inference::FakeInference::new(
            "inference/local-1",
            "answered",
            3,
            4,
            false,
        ),
        gate: tokio::sync::Semaphore::new(0),
    });
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        inference: Some(
            Arc::clone(&adapter) as Arc<dyn task_runtime_adapters::traits::InferenceAdapter>
        ),
        ..lane_setup(&lanes)
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(74))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(
            &principal(ISSUER),
            &task_id(74),
            inference_grant_request(74, 74, 1000),
        )
        .await
        .expect("the inference grant is issued");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(74))
        .await
        .expect("the task starts");
    let mut lane = lanes.take_lane();
    lane.lines
        .send(INFERENCE_LINE.to_vec())
        .expect("the runtime reads the line");
    let reserved = |h: &Harness| {
        h.admin
            .read(|tx| tx.list_inference_in_state(task_runtime_store::InferenceState::Reserved))
            .expect("the rows read")
            .len()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while reserved(&h) == 0 {
        assert!(std::time::Instant::now() < deadline, "no request reserved");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // The request waits inside the adapter. A drain poll signals the run now.
    source.report(5, LifecycleStatusRead::Compatible, true);
    let polled = h.runtime.lifecycle_poll().await.expect("the poll runs");
    assert_eq!(polled.drained, vec![task_id(74)], "{polled:?}");
    // The run loop sees the signal while the request still waits in the adapter.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    adapter.gate.add_permits(1);

    let answer = tokio::time::timeout(std::time::Duration::from_secs(5), lane.answers.recv())
        .await
        .expect("the request is answered")
        .expect("an answer arrives");

    let answer: serde_json::Value = serde_json::from_slice(&answer).expect("the answer is JSON");
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(answer["result"]["prompt_units"], json!(3));
    assert_eq!(answer["result"]["completion_units"], json!(4));
    started.run.await.expect("joins").expect("the run ends");
    let rows = |state| {
        h.admin
            .read(|tx| tx.list_inference_in_state(state))
            .expect("the rows read")
            .len()
    };
    assert_eq!(rows(task_runtime_store::InferenceState::Reserved), 0);
    assert_eq!(rows(task_runtime_store::InferenceState::Settled), 1);
}

#[tokio::test]
async fn a_reply_that_is_ready_is_written_although_a_signal_is_waiting() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    for n in 80..112 {
        source.report(4, LifecycleStatusRead::Compatible, false);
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
        let started = h
            .runtime
            .start_task(&principal(ISSUER), &task_id(n))
            .await
            .expect("the task starts");
        let mut lane = lanes.take_lane();
        // A drain poll runs while the request is handled, so the signal is stored by the time the
        // reply is ready to be written.
        let runtime = h.runtime.clone();
        let changing = Arc::clone(&source);
        h.secrets.resolve_hook.arm(1, move || {
            changing.report(5, LifecycleStatusRead::Compatible, true);
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime")
                    .block_on(runtime.lifecycle_poll())
                    .expect("the poll runs");
            })
            .join()
            .expect("the poll ends");
        });
        lane.lines
            .send(INFERENCE_LINE.to_vec())
            .expect("the runtime reads the line");

        tokio::time::timeout(std::time::Duration::from_secs(5), lane.answers.recv())
            .await
            .unwrap_or_else(|_| panic!("the reply of request {n} is not written"))
            .expect("an answer arrives");

        started.run.await.expect("joins").expect("ends");
    }
}

/// The harness sends `finish` with a result, and the lane never reads the reply.
fn finish_line() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "op": "finish",
        "id": "r9",
        "result": {
            "schema_version": "1.0",
            "verdict": "request_changes",
            "reasons": [],
            "cited_hunks": [],
            "proposed_action": null,
            "action_outcome": null,
            "inference_units_used": 0,
            "host_time_units_used": 0,
        },
    }))
    .expect("the request serializes")
}

#[tokio::test]
async fn a_blocked_reply_to_finish_does_not_keep_the_run_from_its_stop() {
    let source = RecordingLifecycle::new(4);
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()).with_blocked_sends());
    let h = Harness::build(Setup {
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..lane_setup(&lanes)
    });
    let (lane, run) = started(&h, &lanes, 75).await;
    lane.lines
        .send(finish_line())
        .expect("the runtime reads the line");

    let finished = tokio::time::timeout(std::time::Duration::from_secs(5), run)
        .await
        .expect("the run ends although its reply is blocked")
        .expect("joins")
        .expect("ends");

    assert_eq!(finished.state, TaskState::Succeeded);
    assert!(h.input_path(&task_id(75)).exists());
    assert!(h
        .state_dir
        .join("outputs")
        .join(format!("{}.json", task_id(75).as_str()))
        .exists());
    assert_eq!(lanes.stops(), 1);
    source.clear_calls();
    source.report(5, LifecycleStatusRead::Compatible, true);
    h.runtime.lifecycle_poll().await.expect("the poll runs");
    assert_eq!(
        source.calls(),
        vec![
            LifecycleCall::Current,
            LifecycleCall::Acknowledge(5, DrainState::Stopped)
        ]
    );
    drop(lane);
}

#[tokio::test]
async fn a_finish_still_delivers_its_reply_to_a_harness_that_reads() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (mut lane, run) = started(&h, &lanes, 76).await;
    lane.lines
        .send(finish_line())
        .expect("the runtime reads the line");

    let answer = tokio::time::timeout(std::time::Duration::from_secs(5), lane.answers.recv())
        .await
        .expect("the reply arrives")
        .expect("an answer arrives");

    let answer: serde_json::Value = serde_json::from_slice(&answer).expect("JSON");
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(answer["result"]["task_state"], json!("Succeeded"));
    run.await.expect("joins").expect("ends");
}
