//! The guard decisions: the arguments, the start refusals, and the stop of each tick.

use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::{DrainState, ExecutionLease, RunningWorkMode};
use task_runtime_core::records::task_run::VersionedDigestRef;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_daemon::guard::{
    decide_start, decide_tick, next_wake_ms, parse_args, Bound, Decision, Sample, StartRefusal,
    StopWhy,
};

const BOOT: u64 = 7;

fn id(text: &str) -> Id {
    Id::parse(text).expect("fixture identifier is valid")
}

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("fixture instant is valid")
}

/// The wall clock milliseconds of the start of the fixture lease.
fn issued_ms() -> i128 {
    1_791_806_400_000
}

/// A live lease of three hundred seconds that starts at `issued_ms`.
fn lease(mode: RunningWorkMode) -> ExecutionLease {
    let reference = |text: &str| VersionedDigestRef {
        id: id(text),
        version: 1,
        digest: Digest::sha256(text.as_bytes()),
    };
    ExecutionLease {
        schema_version: SchemaVersion::parse("1.0").expect("fixture schema version"),
        lease_id: id("lease_0123456789abcdef0123456789abcdef"),
        org_id: id("org_00000000000000000000000000000001"),
        task_id: id("task_0123456789abcdef0123456789abcdef"),
        run_epoch: 1,
        execution_admission_ref: reference("adm_0123456789abcdef0123456789abcdef"),
        grant_refs: Vec::new(),
        policy_ref: reference("pol_0123456789abcdef0123456789abcdef"),
        issued_at: at("2026-10-12T12:00:00.000+00:00"),
        not_after: at("2026-10-12T12:05:00.000+00:00"),
        trusted_time_ref: "system-clock/1".to_owned(),
        boot_generation: BOOT,
        running_work_mode: mode,
        local_enforcement_subject: "local:host-1".to_owned(),
        stop_condition: "not_after".to_owned(),
        lifecycle_generation: 4,
        drain_state: DrainState::None,
        drain_requested_at: None,
        stopped_at: None,
        reason_code: ReasonCode::LeaseActive,
        evidence_refs: Vec::new(),
    }
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------------
// The arguments.

#[test]
fn the_arguments_name_the_lease_the_optional_files_and_the_command() {
    let parsed = parse_args(&strings(&[
        "--boot-generation-file",
        "/run/boot",
        "--drain-seconds",
        "9",
        "--lease",
        "/state/lease.json",
        "--",
        "/bin/sh",
        "-c",
        "exit 0",
    ]))
    .expect("the arguments parse");
    assert_eq!(parsed.boot_generation_file, Some("/run/boot".into()));
    assert_eq!(parsed.drain_seconds, 9);
    assert_eq!(parsed.lease, std::path::PathBuf::from("/state/lease.json"));
    assert_eq!(parsed.command, strings(&["/bin/sh", "-c", "exit 0"]));

    let minimal = parse_args(&strings(&["--lease", "/l", "--", "/bin/true"]))
        .expect("the minimal arguments parse");
    assert_eq!(minimal.boot_generation_file, None);
    assert_eq!(minimal.drain_seconds, 0);
}

#[test]
fn a_bad_argument_is_refused() {
    let cases: [Vec<String>; 8] = [
        strings(&[]),
        strings(&["--", "/bin/true"]),
        strings(&["--lease", "/l"]),
        strings(&["--lease", "/l", "--"]),
        strings(&["--lease", "/l", "--drain-seconds", "x", "--", "/bin/true"]),
        strings(&["--lease", "/l", "--unknown", "1", "--", "/bin/true"]),
        strings(&["--lease", "/l", "--lease", "/m", "--", "/bin/true"]),
        strings(&["--lease", "--", "/bin/true"]),
    ];
    for case in cases {
        assert!(parse_args(&case).is_err(), "{case:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// The start.

#[test]
fn a_live_lease_inside_its_bound_starts_and_gives_the_time_to_the_bound() {
    let lease = lease(RunningWorkMode::Terminate);
    assert_eq!(
        decide_start(&lease, issued_ms() + 100_250, Some(BOOT)),
        Ok(199_750)
    );
    assert_eq!(decide_start(&lease, issued_ms(), Some(BOOT)), Ok(300_000));
}

#[test]
fn a_lease_that_is_not_live_is_refused() {
    let mut cases = Vec::new();
    let mut draining = lease(RunningWorkMode::Terminate);
    draining.drain_state = DrainState::Draining;
    cases.push(draining);
    let mut requested = lease(RunningWorkMode::Terminate);
    requested.drain_requested_at = Some(at("2026-10-12T12:00:10.000+00:00"));
    cases.push(requested);
    let mut stopped = lease(RunningWorkMode::Terminate);
    stopped.stopped_at = Some(at("2026-10-12T12:00:10.000+00:00"));
    cases.push(stopped);
    let mut other_reason = lease(RunningWorkMode::Terminate);
    other_reason.reason_code = ReasonCode::NormalStop;
    cases.push(other_reason);
    for case in cases {
        assert_eq!(
            decide_start(&case, issued_ms() + 1_000, Some(BOOT)),
            Err(StartRefusal::NotLive)
        );
    }
}

#[test]
fn a_wall_clock_outside_the_lease_window_is_refused() {
    let lease = lease(RunningWorkMode::Terminate);
    assert_eq!(
        decide_start(&lease, issued_ms() - 1, Some(BOOT)),
        Err(StartRefusal::BeforeIssue)
    );
    assert_eq!(
        decide_start(&lease, issued_ms() + 300_000, Some(BOOT)),
        Err(StartRefusal::Expired)
    );
    assert_eq!(
        decide_start(&lease, issued_ms() + 400_000, Some(BOOT)),
        Err(StartRefusal::Expired)
    );
    assert!(decide_start(&lease, issued_ms() + 299_999, Some(BOOT)).is_ok());
}

#[test]
fn another_boot_generation_or_an_unreadable_one_is_refused() {
    let lease = lease(RunningWorkMode::Terminate);
    assert_eq!(
        decide_start(&lease, issued_ms() + 1_000, Some(BOOT + 1)),
        Err(StartRefusal::BootChanged)
    );
    assert_eq!(
        decide_start(&lease, issued_ms() + 1_000, None),
        Err(StartRefusal::BootChanged)
    );
}

// ---------------------------------------------------------------------------------------------
// The tick.

fn sample(elapsed_ms: u64) -> Sample {
    Sample {
        elapsed_ms,
        wall_elapsed_ms: i128::from(elapsed_ms),
        boot_generation: Some(BOOT),
    }
}

fn terminate_bound(remaining_ms: u64) -> Bound {
    Bound::new(&lease(RunningWorkMode::Terminate), 30, remaining_ms)
}

fn drain_bound(remaining_ms: u64, drain_seconds: u64) -> Bound {
    Bound::new(
        &lease(RunningWorkMode::BoundedDrain),
        drain_seconds,
        remaining_ms,
    )
}

#[test]
fn the_bound_kills_in_terminate_mode_and_never_drains() {
    let bound = terminate_bound(2_000);
    assert_eq!(bound.drain_ms, 0);
    assert_eq!(
        decide_tick(&bound, false, &sample(1_999)),
        Decision::Continue
    );
    assert_eq!(
        decide_tick(&bound, false, &sample(2_000)),
        Decision::Kill(StopWhy::Bound)
    );
    assert_eq!(
        decide_tick(&bound, false, &sample(9_000)),
        Decision::Kill(StopWhy::Bound)
    );
}

#[test]
fn a_drain_signal_goes_out_once_at_the_start_of_the_window_and_the_kill_follows_at_the_bound() {
    let bound = drain_bound(10_000, 4);
    assert_eq!(bound.drain_ms, 4_000);
    assert_eq!(
        decide_tick(&bound, false, &sample(5_999)),
        Decision::Continue
    );
    assert_eq!(decide_tick(&bound, false, &sample(6_000)), Decision::Drain);
    assert_eq!(
        decide_tick(&bound, true, &sample(6_001)),
        Decision::Continue
    );
    assert_eq!(
        decide_tick(&bound, true, &sample(9_999)),
        Decision::Continue
    );
    assert_eq!(
        decide_tick(&bound, true, &sample(10_000)),
        Decision::Kill(StopWhy::Bound)
    );
}

#[test]
fn a_drain_window_of_zero_kills_at_the_bound_with_no_drain_signal() {
    let bound = drain_bound(10_000, 0);
    assert_eq!(bound.drain_ms, 0);
    assert_eq!(
        decide_tick(&bound, false, &sample(9_999)),
        Decision::Continue
    );
    assert_eq!(
        decide_tick(&bound, false, &sample(10_000)),
        Decision::Kill(StopWhy::Bound)
    );
}

#[test]
fn the_drain_window_never_exceeds_the_lease_duration() {
    let bound = drain_bound(10_000, 100_000);
    assert_eq!(bound.drain_ms, 300_000);
    assert_eq!(decide_tick(&bound, false, &sample(0)), Decision::Drain);
}

#[test]
fn clocks_that_disagree_by_more_than_five_seconds_since_start_kill_at_once_even_in_a_drain() {
    for bound in [terminate_bound(60_000), drain_bound(60_000, 10)] {
        let mut jump = sample(1_000);
        jump.wall_elapsed_ms = 1_000 + 5_001;
        assert_eq!(
            decide_tick(&bound, false, &jump),
            Decision::Kill(StopWhy::UncertainTime)
        );
        let mut rollback = sample(10_000);
        rollback.wall_elapsed_ms = 10_000 - 5_001;
        assert_eq!(
            decide_tick(&bound, false, &rollback),
            Decision::Kill(StopWhy::UncertainTime)
        );
        let mut edge = sample(1_000);
        edge.wall_elapsed_ms = 1_000 + 5_000;
        assert_eq!(decide_tick(&bound, false, &edge), Decision::Continue);
        let mut behind = sample(10_000);
        behind.wall_elapsed_ms = 10_000 - 5_000;
        assert_eq!(decide_tick(&bound, true, &behind), Decision::Continue);
        behind.wall_elapsed_ms = 10_000 - 5_001;
        assert_eq!(
            decide_tick(&bound, true, &behind),
            Decision::Kill(StopWhy::UncertainTime)
        );
    }
}

#[test]
fn many_short_gaps_between_the_clocks_add_up_against_the_start() {
    let bound = terminate_bound(600_000);
    let mut drift = 0_i128;
    let mut killed_at = None;
    for tick in 1..=10_u64 {
        drift += 4_000;
        let mut next = sample(tick * 1_000);
        next.wall_elapsed_ms += drift;
        if decide_tick(&bound, false, &next) != Decision::Continue {
            killed_at = Some(tick);
            break;
        }
    }
    assert_eq!(
        killed_at,
        Some(2),
        "one gap of four seconds passes, and two of them give uncertain time"
    );
}

#[test]
fn the_wall_clock_reaching_the_bound_before_the_monotonic_clock_stops_the_harness() {
    let bound = terminate_bound(10_000);
    let mut wall_ahead = sample(6_000);
    wall_ahead.wall_elapsed_ms = 10_000;
    assert_eq!(
        decide_tick(&bound, false, &wall_ahead),
        Decision::Kill(StopWhy::Bound)
    );
    wall_ahead.wall_elapsed_ms = 9_999;
    assert_eq!(decide_tick(&bound, false, &wall_ahead), Decision::Continue);
}

#[test]
fn a_changed_or_unreadable_boot_generation_kills_at_once() {
    let bound = drain_bound(60_000, 10);
    let mut changed = sample(1_000);
    changed.boot_generation = Some(BOOT + 1);
    assert_eq!(
        decide_tick(&bound, false, &changed),
        Decision::Kill(StopWhy::UncertainTime)
    );
    let mut unreadable = sample(1_000);
    unreadable.boot_generation = None;
    assert_eq!(
        decide_tick(&bound, false, &unreadable),
        Decision::Kill(StopWhy::UncertainTime)
    );
}

#[test]
fn the_wait_ends_at_the_next_decision_point_and_never_exceeds_one_second() {
    let bound = drain_bound(10_000, 4);
    assert_eq!(next_wake_ms(&bound, false, 0), 1_000);
    assert_eq!(next_wake_ms(&bound, false, 5_700), 300);
    assert_eq!(next_wake_ms(&bound, true, 6_100), 1_000);
    assert_eq!(next_wake_ms(&bound, true, 9_650), 350);
    assert!(next_wake_ms(&bound, true, 10_000) >= 1);
    let terminate = terminate_bound(2_000);
    assert_eq!(next_wake_ms(&terminate, false, 1_400), 600);
}

#[test]
fn the_kill_program_must_be_an_absolute_path() {
    assert!(parse_args(&strings(&[
        "--kill-program",
        "kill",
        "--lease",
        "/l",
        "--",
        "/bin/true"
    ]))
    .is_err());
    assert!(parse_args(&strings(&[
        "--kill-program",
        "/bin/kill",
        "--lease",
        "/l",
        "--",
        "/bin/true"
    ]))
    .is_ok());
}
