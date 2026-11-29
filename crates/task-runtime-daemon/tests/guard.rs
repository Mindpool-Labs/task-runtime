//! The guard program with real child processes: the stop bound, the start refusals, the exit
//! statuses, the signals, and the pass-through of the bridge lines. No test uses a socket.

#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant as Clock};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::{DrainState, ExecutionLease, RunningWorkMode};
use task_runtime_core::records::task_run::VersionedDigestRef;
use task_runtime_core::schema::SchemaVersion;

const GUARD: &str = env!("CARGO_BIN_EXE_task-runtime-guard");
const BOOT: u64 = 41;

/// A process spawned while another test makes a pipe can inherit the end of that pipe, because the
/// system makes a pipe and marks it close-on-exec in two steps. Every test that spawns a process
/// runs behind this guard, so none spawns while another makes a pipe.
static SPAWNS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn id(text: &str) -> Id {
    Id::parse(text).expect("fixture identifier is valid")
}

fn wall_ms() -> i128 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock is after the epoch");
    i128::try_from(since.as_millis()).expect("the milliseconds fit")
}

/// Returns the instant that lies `offset_ms` from the wall clock now.
fn instant_from_now(offset_ms: i128) -> Instant {
    let nanos = (wall_ms() + offset_ms) * 1_000_000;
    let moment = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).expect("in range");
    let text = moment
        .format(time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]+00:00"
        ))
        .expect("the instant formats");
    Instant::parse(&text).expect("the instant parses")
}

/// A live lease that started one second ago and ends `seconds` from now.
fn lease(seconds: i128, mode: RunningWorkMode, boot: u64) -> ExecutionLease {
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
        issued_at: instant_from_now(-1_000),
        not_after: instant_from_now(seconds * 1_000),
        trusted_time_ref: "system-clock/1".to_owned(),
        boot_generation: boot,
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

fn exists(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn kill_group(pid: u32) {
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// One guard run in a temporary directory. Dropping it kills the guard and every process whose
/// identifier a harness wrote to a file in the directory, so no test leaves a process behind.
struct Run {
    dir: tempfile::TempDir,
    child: Child,
    started: Clock,
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Ok(entries) = fs::read_dir(self.dir.path()) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|ext| ext == "pid") {
                    if let Some(pid) = read_pid(&entry.path()) {
                        kill_group(pid);
                    }
                }
            }
        }
    }
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// What a guard run needs: the lease, the extra arguments, and the harness script.
struct Spec<'a> {
    lease: &'a ExecutionLease,
    extra: Vec<String>,
    script: &'a str,
}

/// Starts the guard around `/bin/sh -c <script>`. The script sees its directory as `$1`.
fn start(spec: &Spec<'_>) -> Run {
    start_with(spec, false)
}

/// Like `start`. With `broken_stderr` the guard writes its diagnostics to a pipe whose reader is
/// gone.
fn start_with(spec: &Spec<'_>, broken_stderr: bool) -> Run {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let lease_path = dir.path().join("lease.json");
    fs::write(
        &lease_path,
        serde_json::to_vec(spec.lease).expect("the lease serializes"),
    )
    .expect("the lease is written");
    let child = Command::new(GUARD)
        .args(&spec.extra)
        .arg("--lease")
        .arg(&lease_path)
        .arg("--")
        .args(["/bin/sh", "-c", spec.script, "sh"])
        .arg(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if broken_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .expect("the guard starts");
    let mut child = child;
    drop(child.stderr.take());
    Run {
        dir,
        child,
        started: Clock::now(),
    }
}

fn boot_args(file: &Path) -> Vec<String> {
    vec![
        "--boot-generation-file".to_owned(),
        file.to_string_lossy().into_owned(),
    ]
}

impl Run {
    /// Waits for the guard to end. Fails when it runs past `limit`.
    fn finish(&mut self, limit: Duration) -> ExitStatus {
        let deadline = Clock::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().expect("the guard state reads") {
                return status;
            }
            assert!(Clock::now() < deadline, "the guard is still running");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Waits for a file to exist.
    fn wait_for(&self, name: &str) {
        let deadline = Clock::now() + Duration::from_secs(5);
        while !self.path(name).exists() {
            assert!(Clock::now() < deadline, "{name} did not appear");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn pid(&self, name: &str) -> u32 {
        self.wait_for(name);
        let deadline = Clock::now() + Duration::from_secs(5);
        loop {
            if let Some(pid) = read_pid(&self.path(name)) {
                return pid;
            }
            assert!(Clock::now() < deadline, "{name} holds no process number");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Waits until a process is gone.
fn assert_gone(pid: u32) {
    let deadline = Clock::now() + Duration::from_secs(3);
    while exists(pid) {
        assert!(Clock::now() < deadline, "process {pid} is still alive");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A harness that records its process number and sleeps.
const SLEEPER: &str = r#"echo $$ > "$1/harness.pid"; exec /bin/sleep 30"#;

#[test]
fn a_two_second_lease_around_a_long_sleep_ends_within_four_seconds_with_status_three() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: SLEEPER,
    });
    let harness = run.pid("harness.pid");

    let status = run.finish(Duration::from_secs(6));

    assert!(run.started.elapsed() < Duration::from_secs(4));
    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
}

#[test]
fn a_boot_generation_file_that_changes_kills_the_child_long_before_the_lease_bound() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(60, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: SLEEPER,
    });
    let harness = run.pid("harness.pid");
    let changed = Clock::now();
    fs::write(&boot_file, (BOOT + 1).to_string()).expect("the boot file changes");

    let status = run.finish(Duration::from_secs(15));

    assert!(
        changed.elapsed() < Duration::from_secs(10),
        "the change is found at a tick, far inside the 60 second bound"
    );
    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
}

#[test]
fn an_unreadable_boot_generation_file_counts_as_a_change() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(60, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: SLEEPER,
    });
    let harness = run.pid("harness.pid");
    fs::remove_file(&boot_file).expect("the boot file is removed");

    let status = run.finish(Duration::from_secs(5));

    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
}

/// A harness that leaves a marker, so a test can tell that it ran.
const MARKER: &str = r#"touch "$1/ran"; exit 0"#;

fn refused_with(lease: &ExecutionLease, boot_value: Option<u64>, code: i32) {
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    let extra = match boot_value {
        Some(value) => {
            fs::write(&boot_file, value.to_string()).expect("the boot file is written");
            boot_args(&boot_file)
        }
        None => Vec::new(),
    };
    let mut run = start(&Spec {
        lease,
        extra,
        script: MARKER,
    });
    let status = run.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(code));
    assert!(!run.path("ran").exists(), "the harness must not run");
}

#[test]
fn a_lease_that_is_expired_stopped_not_yet_issued_or_on_another_boot_spawns_nothing() {
    let _spawns = SPAWNS.blocking_lock();
    let mut expired = lease(60, RunningWorkMode::Terminate, BOOT);
    expired.issued_at = instant_from_now(-20_000);
    expired.not_after = instant_from_now(-10_000);
    refused_with(&expired, Some(BOOT), 3);

    let mut stopped = lease(60, RunningWorkMode::Terminate, BOOT);
    stopped.drain_state = DrainState::Stopped;
    stopped.stopped_at = Some(instant_from_now(-500));
    stopped.reason_code = ReasonCode::NormalStop;
    refused_with(&stopped, Some(BOOT), 3);

    let mut future = lease(60, RunningWorkMode::Terminate, BOOT);
    future.issued_at = instant_from_now(30_000);
    future.not_after = instant_from_now(90_000);
    refused_with(&future, Some(BOOT), 3);

    let wrong_boot = lease(60, RunningWorkMode::Terminate, BOOT);
    refused_with(&wrong_boot, Some(BOOT + 1), 3);

    let system = task_runtime_adapters::reference::trusted_time::system_boot_generation()
        .expect("the boot identifier is readable");
    let other_system_boot = lease(60, RunningWorkMode::Terminate, system ^ 1);
    refused_with(&other_system_boot, None, 3);
}

#[test]
fn a_malformed_lease_a_missing_lease_and_a_bad_argument_exit_with_status_two() {
    let _spawns = SPAWNS.blocking_lock();
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bad = dir.path().join("bad.json");
    fs::write(&bad, b"{\"lease_id\": 1}").expect("the file is written");
    for arguments in [
        vec!["--lease", bad.to_str().expect("utf-8"), "--", "/bin/true"],
        vec!["--lease", "/nonexistent/lease.json", "--", "/bin/true"],
        vec!["--lease", bad.to_str().expect("utf-8")],
        vec!["--", "/bin/true"],
        vec![],
    ] {
        let status = Command::new(GUARD)
            .args(&arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the guard runs");
        assert_eq!(status.code(), Some(2), "{arguments:?}");
    }
}

#[test]
fn a_command_that_cannot_run_exits_with_status_two() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(60, RunningWorkMode::Terminate, BOOT);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let lease_path = dir.path().join("lease.json");
    fs::write(
        &lease_path,
        serde_json::to_vec(&lease).expect("the lease serializes"),
    )
    .expect("the lease is written");
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let status = Command::new(GUARD)
        .args(boot_args(&boot_file))
        .arg("--lease")
        .arg(&lease_path)
        .args(["--", "/nonexistent/harness"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("the guard runs");
    assert_eq!(status.code(), Some(2));
}

fn finished_with(script: &str) -> Option<i32> {
    let lease = lease(60, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script,
    });
    run.finish(Duration::from_secs(5)).code()
}

#[test]
fn a_child_that_ends_by_itself_gives_its_status_and_a_signal_death_gives_one() {
    let _spawns = SPAWNS.blocking_lock();
    assert_eq!(finished_with("exit 0"), Some(0));
    assert_eq!(finished_with("exit 7"), Some(7));
    assert_eq!(finished_with("kill -KILL $$"), Some(1));
}

#[test]
fn a_grandchild_in_the_harness_group_is_gone_after_the_bound() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: r#"echo $$ > "$1/harness.pid"; /bin/sleep 30 & echo $! > "$1/grandchild.pid"; wait"#,
    });
    let harness = run.pid("harness.pid");
    let grandchild = run.pid("grandchild.pid");

    let status = run.finish(Duration::from_secs(6));

    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
    assert_gone(grandchild);
}

#[test]
fn a_grandchild_left_in_the_group_by_a_child_that_exits_by_itself_is_gone() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(60, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: r#"/bin/sleep 30 & echo $! > "$1/grandchild.pid"; exit 0"#,
    });
    let grandchild = run.pid("grandchild.pid");

    let status = run.finish(Duration::from_secs(5));

    assert_eq!(status.code(), Some(0));
    assert_gone(grandchild);
}

/// A harness that ignores `SIGTERM` after it leaves a marker, and keeps running.
const TRAPPER: &str = r#"echo $$ > "$1/harness.pid"; trap 'touch "$1/saw_term"' TERM; while :; do /bin/sleep 0.2; done"#;

#[test]
fn terminate_mode_kills_a_child_that_traps_the_term_signal_at_the_bound_without_the_signal() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut extra = boot_args(&boot_file);
    extra.extend(["--drain-seconds".to_owned(), "1".to_owned()]);
    let mut run = start(&Spec {
        lease: &lease,
        extra,
        script: TRAPPER,
    });
    let harness = run.pid("harness.pid");

    let status = run.finish(Duration::from_secs(6));

    assert_eq!(status.code(), Some(3));
    assert!(run.started.elapsed() < Duration::from_secs(4));
    assert!(
        !run.path("saw_term").exists(),
        "terminate mode sends no drain signal"
    );
    assert_gone(harness);
}

#[test]
fn bounded_drain_sends_term_before_the_bound_and_kills_at_the_bound() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(4, RunningWorkMode::BoundedDrain, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut extra = boot_args(&boot_file);
    extra.extend(["--drain-seconds".to_owned(), "2".to_owned()]);
    let mut run = start(&Spec {
        lease: &lease,
        extra,
        script: TRAPPER,
    });
    let harness = run.pid("harness.pid");

    let status = run.finish(Duration::from_secs(8));

    assert_eq!(status.code(), Some(3));
    assert!(
        run.path("saw_term").exists(),
        "the child saw the drain signal"
    );
    assert!(
        run.started.elapsed() >= Duration::from_millis(3_000),
        "a child that ignores the drain signal lives to the bound"
    );
    assert_gone(harness);
}

#[test]
fn bounded_drain_ends_early_when_the_child_leaves_during_the_drain() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(6, RunningWorkMode::BoundedDrain, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut extra = boot_args(&boot_file);
    extra.extend(["--drain-seconds".to_owned(), "4".to_owned()]);
    let mut run = start(&Spec {
        lease: &lease,
        extra,
        script: r#"echo $$ > "$1/harness.pid"; trap 'exit 0' TERM; while :; do /bin/sleep 0.2; done"#,
    });
    let harness = run.pid("harness.pid");

    let status = run.finish(Duration::from_secs(8));

    assert_eq!(
        status.code(),
        Some(3),
        "a stop by the guard gives status three"
    );
    assert!(run.started.elapsed() < Duration::from_millis(5_000));
    assert_gone(harness);
}

#[test]
fn a_term_signal_to_the_guard_kills_the_harness_group_and_gives_status_three() {
    let _spawns = SPAWNS.blocking_lock();
    for signal in ["-TERM", "-INT", "-HUP"] {
        let lease = lease(60, RunningWorkMode::Terminate, BOOT);
        let dir_boot = tempfile::tempdir().expect("a temporary directory");
        let boot_file = dir_boot.path().join("boot");
        fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
        let mut run = start(&Spec {
            lease: &lease,
            extra: boot_args(&boot_file),
            script: r#"echo $$ > "$1/harness.pid"; /bin/sleep 30 & echo $! > "$1/grandchild.pid"; wait"#,
        });
        let harness = run.pid("harness.pid");
        let grandchild = run.pid("grandchild.pid");
        // The guard installs its handlers before the harness starts, so the signal is safe now.
        Command::new("/bin/kill")
            .args([signal, &run.child.id().to_string()])
            .status()
            .expect("the signal is sent");

        let status = run.finish(Duration::from_secs(5));

        assert_eq!(status.code(), Some(3), "{signal}");
        assert_gone(harness);
        assert_gone(grandchild);
    }
}

#[test]
fn the_bridge_lines_pass_through_the_guard_in_both_directions() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(60, RunningWorkMode::Terminate, BOOT);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let lease_path = dir.path().join("lease.json");
    fs::write(
        &lease_path,
        serde_json::to_vec(&lease).expect("the lease serializes"),
    )
    .expect("the lease is written");
    let boot_file = dir.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut child = Command::new(GUARD)
        .args(boot_args(&boot_file))
        .arg("--lease")
        .arg(&lease_path)
        .args(["--", "/bin/sh", "-c"])
        .arg(r#"echo $$ > "$1/harness.pid"; exec /bin/cat"#)
        .arg("sh")
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the guard starts");
    // A drop guard ends the guard and the harness group even when an assertion fails.
    struct Cleanup {
        pid: u32,
        dir: PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(harness) = read_pid(&self.dir.join("harness.pid")) {
                kill_group(harness);
            }
            kill_group(self.pid);
        }
    }
    let _cleanup = Cleanup {
        pid: child.id(),
        dir: dir.path().to_path_buf(),
    };
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let stdout = child.stdout.take().expect("stdout is piped");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        let mut seen = Vec::new();
        for line in ["first", "second"] {
            if writeln!(stdin, "{line}").is_err() {
                break;
            }
            let mut answer = String::new();
            if stdout.read_line(&mut answer).is_err() {
                break;
            }
            seen.push(answer.trim_end().to_owned());
        }
        drop(stdin);
        let _ = sender.send(seen);
    });
    let seen = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("the lines pass within the deadline");
    assert_eq!(seen, ["first", "second"]);
    let deadline = Clock::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("the guard state reads") {
            break status;
        }
        assert!(Clock::now() < deadline, "the guard is still running");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
}

#[tokio::test]
async fn the_process_workspace_runs_a_harness_through_the_real_guard_and_a_stop_leaves_no_process()
{
    let _spawns = SPAWNS.lock().await;
    use std::sync::Arc;
    use task_runtime_adapters::capabilities::Capabilities;
    use task_runtime_adapters::reference::trusted_time::{
        system_boot_generation, SystemTrustedTime,
    };
    use task_runtime_adapters::reference::workspace_process::{
        ProcessWorkspace, ProcessWorkspaceConfig,
    };
    use task_runtime_adapters::traits::{StopOutcome, WorkspaceAdapter, WorkspaceSpec};
    use task_runtime_core::digest::Digest;
    use task_runtime_core::profile::InstanceIdentity;
    use task_runtime_core::records::admission::ComponentIdentity;

    let dir = tempfile::tempdir().expect("a temporary directory");
    let work = dir.path().join("work");
    fs::create_dir_all(&work).expect("the workspace directory is created");
    let component = ComponentIdentity {
        id: "runtime".to_owned(),
        version: "1".to_owned(),
        digest: Digest::sha256(b"runtime"),
    };
    let instance = InstanceIdentity {
        host_subject: "local:host-1".to_owned(),
        workspace_subject: "local:workspace-1".to_owned(),
        boot_generation: 0,
        configuration_generation: 2,
        runtime_identity: component,
        model_identity: None,
        adapter_identities: Vec::new(),
    };
    let clock = Arc::new(SystemTrustedTime::new(1_000).expect("the boot identifier is readable"));
    let adapter = ProcessWorkspace::new(
        ProcessWorkspaceConfig {
            guard_command: vec![GUARD.to_owned()],
            drain_seconds: 0,
            state_dir: dir.path().join("state"),
            instance,
        },
        clock,
    )
    .expect("the configuration is valid");
    assert_ne!(
        WorkspaceAdapter::capabilities(&adapter),
        Capabilities::none()
    );
    let boot = system_boot_generation().expect("the boot identifier is readable");
    let lease = lease(60, RunningWorkMode::Terminate, boot);
    let lease_file = dir
        .path()
        .join(format!("state/leases/{}-1.json", lease.task_id));
    let spec = WorkspaceSpec {
        task_id: lease.task_id.clone(),
        run_epoch: 1,
        lease,
        workspace_dir: work.clone(),
        harness_command: [
            "/bin/sh",
            "-c",
            r#"echo $$ > "$TASK_RUNTIME_WORKSPACE/harness.pid"; read line; echo "got:$line"; exec /bin/sleep 30"#,
        ]
        .iter()
        .map(|part| (*part).to_owned())
        .collect(),
    };

    let mut handle = adapter.start(spec).await.expect("the workspace starts");
    handle
        .channel()
        .send(b"ping")
        .await
        .expect("the line is sent");
    let answer = handle
        .channel()
        .recv()
        .await
        .expect("the harness answers")
        .expect("a line arrives");
    assert_eq!(answer, b"got:ping");
    assert!(lease_file.exists(), "the guard reads the lease file");
    let pid = read_pid(&work.join("harness.pid")).expect("the harness wrote its number");

    let outcome = handle.stop().await.expect("the workspace stops");

    assert_eq!(outcome, StopOutcome::Exited(Some(3)));
    assert_gone(pid);
    assert!(!lease_file.exists(), "the stop removes the lease file");
}

#[test]
fn a_diagnostic_that_cannot_be_written_does_not_stop_the_kill() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start_with(
        &Spec {
            lease: &lease,
            extra: boot_args(&boot_file),
            script: r#"echo $$ > "$1/harness.pid"; /bin/sleep 30 & echo $! > "$1/grandchild.pid"; wait"#,
        },
        true,
    );
    let harness = run.pid("harness.pid");
    let grandchild = run.pid("grandchild.pid");

    let status = run.finish(Duration::from_secs(8));

    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
    assert_gone(grandchild);
}

const WITH_GRANDCHILD: &str =
    r#"echo $$ > "$1/harness.pid"; /bin/sleep 30 & echo $! > "$1/grandchild.pid"; wait"#;

#[test]
fn a_kill_program_that_cannot_start_makes_the_guard_hold_on_and_then_finish_when_it_can() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let late = dir_boot.path().join("late-kill");
    let mut extra = boot_args(&boot_file);
    extra.extend([
        "--kill-program".to_owned(),
        late.to_string_lossy().into_owned(),
    ]);
    let mut run = start(&Spec {
        lease: &lease,
        extra,
        script: WITH_GRANDCHILD,
    });
    let harness = run.pid("harness.pid");
    let grandchild = run.pid("grandchild.pid");
    // The program appears after the bound, so the guard has to wait for it.
    std::thread::sleep(Duration::from_millis(3_500));
    assert!(
        run.child
            .try_wait()
            .expect("the guard state reads")
            .is_none(),
        "the guard does not report a stop while it cannot kill the group"
    );
    assert!(exists(grandchild), "the group is still alive");
    let staged = dir_boot.path().join("staged");
    fs::write(&staged, "#!/bin/sh\nexec /bin/kill \"$@\"\n").expect("the program is written");
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).expect("executable");
    }
    fs::rename(&staged, &late).expect("the program appears");

    let status = run.finish(Duration::from_secs(10));

    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
    assert_gone(grandchild);
}

#[test]
fn a_kill_program_that_never_starts_leaves_the_guard_running_and_the_group_alive() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut extra = boot_args(&boot_file);
    extra.extend(["--kill-program".to_owned(), "/nonexistent/kill".to_owned()]);
    let mut run = start(&Spec {
        lease: &lease,
        extra,
        script: WITH_GRANDCHILD,
    });
    let harness = run.pid("harness.pid");
    let grandchild = run.pid("grandchild.pid");

    // The bound passes after two seconds, and the old retry window ended about two seconds later.
    std::thread::sleep(Duration::from_millis(5_000));

    assert!(
        run.child
            .try_wait()
            .expect("the guard state reads")
            .is_none(),
        "the guard has not exited"
    );
    assert!(exists(grandchild), "the group is still alive");
    kill_group(harness);
    let _ = run.child.kill();
    let _ = run.child.wait();
    assert_gone(grandchild);
}

#[test]
fn an_ordinary_stop_at_the_bound_ends_soon_after_the_bound() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: SLEEPER,
    });
    run.pid("harness.pid");

    let status = run.finish(Duration::from_secs(6));

    assert_eq!(status.code(), Some(3));
    assert!(
        run.started.elapsed() < Duration::from_millis(2_900),
        "the stop does not wait on retries: {:?}",
        run.started.elapsed()
    );
}

#[test]
fn at_the_bound_the_group_gets_kill_so_a_grandchild_that_ignores_term_is_gone() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    let mut run = start(&Spec {
        lease: &lease,
        extra: boot_args(&boot_file),
        script: r#"trap '' TERM; echo $$ > "$1/harness.pid"; /bin/sleep 30 & echo $! > "$1/grandchild.pid"; wait"#,
    });
    let grandchild = run.pid("grandchild.pid");
    let harness = run.pid("harness.pid");

    let status = run.finish(Duration::from_secs(6));

    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
    assert_gone(grandchild);
}

#[test]
fn an_argument_that_is_not_utf8_exits_with_status_two() {
    let _spawns = SPAWNS.blocking_lock();
    use std::os::unix::ffi::OsStrExt;
    let status = Command::new(GUARD)
        .arg("--lease")
        .arg(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe"))
        .args(["--", "/bin/true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("the guard runs");
    assert_eq!(status.code(), Some(2));
}

#[tokio::test]
async fn a_dropped_workspace_handle_leaves_neither_the_guard_nor_the_harness_running() {
    let _spawns = SPAWNS.lock().await;
    use std::sync::Arc;
    use task_runtime_adapters::reference::trusted_time::{
        system_boot_generation, SystemTrustedTime,
    };
    use task_runtime_adapters::reference::workspace_process::{
        ProcessWorkspace, ProcessWorkspaceConfig,
    };
    use task_runtime_adapters::traits::{WorkspaceAdapter, WorkspaceSpec};
    use task_runtime_core::digest::Digest;
    use task_runtime_core::profile::InstanceIdentity;
    use task_runtime_core::records::admission::ComponentIdentity;

    let dir = tempfile::tempdir().expect("a temporary directory");
    let work = dir.path().join("work");
    fs::create_dir_all(&work).expect("the workspace directory is created");
    let instance = InstanceIdentity {
        host_subject: "local:host-1".to_owned(),
        workspace_subject: "local:workspace-1".to_owned(),
        boot_generation: 0,
        configuration_generation: 2,
        runtime_identity: ComponentIdentity {
            id: "runtime".to_owned(),
            version: "1".to_owned(),
            digest: Digest::sha256(b"runtime"),
        },
        model_identity: None,
        adapter_identities: Vec::new(),
    };
    let adapter = ProcessWorkspace::new(
        ProcessWorkspaceConfig {
            guard_command: vec![GUARD.to_owned()],
            drain_seconds: 0,
            state_dir: dir.path().join("state"),
            instance,
        },
        Arc::new(SystemTrustedTime::new(1_000).expect("the boot identifier is readable")),
    )
    .expect("the configuration is valid");
    let boot = system_boot_generation().expect("the boot identifier is readable");
    let lease = lease(60, RunningWorkMode::Terminate, boot);
    let spec = WorkspaceSpec {
        task_id: lease.task_id.clone(),
        run_epoch: 1,
        lease,
        workspace_dir: work.clone(),
        harness_command: [
            "/bin/sh",
            "-c",
            r#"echo $$ > "$TASK_RUNTIME_WORKSPACE/harness.pid"; echo $PPID > "$TASK_RUNTIME_WORKSPACE/guard.pid"; /bin/sleep 30 & echo $! > "$TASK_RUNTIME_WORKSPACE/grandchild.pid"; echo ready; wait"#,
        ]
        .iter()
        .map(|part| (*part).to_owned())
        .collect(),
    };
    let mut handle = adapter.start(spec).await.expect("the workspace starts");
    handle
        .channel()
        .recv()
        .await
        .expect("the harness answers")
        .expect("a line arrives");
    let harness = read_pid(&work.join("harness.pid")).expect("the harness wrote its number");
    let guard = read_pid(&work.join("guard.pid")).expect("the harness wrote its parent");
    let grandchild = read_pid(&work.join("grandchild.pid")).expect("the grandchild is recorded");
    // The processes are cleaned up even if an assertion fails.
    struct Cleanup(Vec<u32>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for pid in &self.0 {
                kill_group(*pid);
            }
        }
    }
    let _cleanup = Cleanup(vec![harness, guard]);

    drop(handle);

    assert_gone(guard);
    assert_gone(harness);
    assert_gone(grandchild);
}

#[test]
fn a_kill_program_that_a_signal_ends_has_not_run_and_the_guard_tries_again() {
    let _spawns = SPAWNS.blocking_lock();
    let lease = lease(2, RunningWorkMode::Terminate, BOOT);
    let dir_boot = tempfile::tempdir().expect("a temporary directory");
    let boot_file = dir_boot.path().join("boot");
    fs::write(&boot_file, BOOT.to_string()).expect("the boot file is written");
    // The first call ends by a signal before it sends anything. The later calls send the kill.
    let program = dir_boot.path().join("kill-once-cut-short");
    let calls = dir_boot.path().join("calls");
    fs::write(
        &program,
        format!(
            "#!/bin/sh\necho call >> '{calls}'\nif [ \"$(wc -l < '{calls}')\" -eq 1 ]; then kill -KILL $$; fi\nexec /bin/kill \"$@\"\n",
            calls = calls.display()
        ),
    )
    .expect("the program is written");
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("executable");
    }
    let mut extra = boot_args(&boot_file);
    extra.extend([
        "--kill-program".to_owned(),
        program.to_string_lossy().into_owned(),
    ]);
    let mut run = start(&Spec {
        lease: &lease,
        extra,
        script: WITH_GRANDCHILD,
    });
    let harness = run.pid("harness.pid");
    let grandchild = run.pid("grandchild.pid");

    let status = run.finish(Duration::from_secs(10));

    assert_eq!(status.code(), Some(3));
    assert_gone(harness);
    assert_gone(grandchild);
    let made = fs::read_to_string(&calls).expect("the calls are recorded");
    assert!(made.lines().count() >= 2, "the guard tried again: {made:?}");
}
