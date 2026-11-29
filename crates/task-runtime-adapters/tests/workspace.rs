//! The process workspace and the KVM stub: the spawn contract, the lease file, and the channel.

#![cfg(unix)]

mod support;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use support::at;
use support::{id, instance, lease};
use task_runtime_adapters::capabilities::Capabilities;
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_adapters::reference::workspace_kvm_stub::KvmWorkspace;
use task_runtime_adapters::reference::workspace_process::{
    ProcessWorkspace, ProcessWorkspaceConfig,
};
use task_runtime_adapters::traits::{StopOutcome, TrustedTime, WorkspaceAdapter, WorkspaceSpec};
use task_runtime_core::canonical;
use task_runtime_core::reason::ReasonCode;
use tempfile::TempDir;

/// A trusted clock at boot generation one, which the process workspace reports.
/// A process spawned while another test makes a pipe can inherit the end of that pipe, because the
/// system makes a pipe and marks it close-on-exec in two steps. Every test that spawns a process
/// runs behind this guard, so none spawns while another makes a pipe.
static SPAWNS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clock() -> Arc<dyn TrustedTime> {
    Arc::new(TestClock::new(at("2026-10-12T12:00:00.000+00:00"), 1_000))
}

/// The stand-in guard. It removes the two variables that the shell adds before it runs the
/// harness, so the harness sees only what the runtime passed in.
fn stand_in_guard() -> Vec<String> {
    [
        "/bin/sh",
        "-c",
        "shift 5; exec /usr/bin/env -u PWD -u SHLVL \"$@\"",
        "sh",
    ]
    .iter()
    .map(|part| (*part).to_owned())
    .collect()
}

fn config(state_dir: &Path, guard_command: Vec<String>) -> ProcessWorkspaceConfig {
    ProcessWorkspaceConfig {
        guard_command,
        drain_seconds: 0,
        state_dir: state_dir.to_owned(),
        instance: instance(),
    }
}

fn spec(workspace_dir: &Path, harness: &[&str]) -> WorkspaceSpec {
    WorkspaceSpec {
        task_id: id("task_0123456789abcdef0123456789abcdef"),
        run_epoch: 3,
        lease: lease(),
        workspace_dir: workspace_dir.to_owned(),
        harness_command: harness.iter().map(|part| (*part).to_owned()).collect(),
    }
}

#[tokio::test]
async fn the_process_workspace_passes_lines_both_ways_in_a_scrubbed_environment() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("the configuration is valid");

    let harness = [
        "/bin/sh",
        "-c",
        "read line; printf 'got:%s\\n' \"$line\"; exec /usr/bin/env -u PWD -u SHLVL",
    ];
    let mut handle = adapter
        .start(spec(&workspace, &harness))
        .await
        .expect("the workspace starts");
    // The boot generation comes from the trusted clock, which starts at one.
    let expected = task_runtime_core::profile::InstanceIdentity {
        boot_generation: 1,
        ..instance()
    };
    assert_eq!(handle.instance(), &expected);

    let channel = handle.channel();
    channel.send(b"hello").await.expect("a line is sent");
    assert_eq!(
        channel.recv().await,
        Ok(Some(b"got:hello".to_vec())),
        "the harness reads the line that was sent"
    );

    let mut names = BTreeSet::new();
    let mut values = Vec::new();
    while let Some(line) = channel.recv().await.expect("a line is read") {
        let text = String::from_utf8(line).expect("the environment is UTF-8");
        let (name, value) = text
            .split_once('=')
            .expect("an environment line has a value");
        names.insert(name.to_owned());
        values.push((name.to_owned(), value.to_owned()));
    }
    let expected: BTreeSet<String> = ["PATH", "HOME", "TASK_RUNTIME_WORKSPACE"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        names, expected,
        "only the three variables reach the harness"
    );
    let workspace_value = values
        .iter()
        .find(|(name, _)| name == "TASK_RUNTIME_WORKSPACE")
        .map(|(_, value)| value.clone());
    assert_eq!(
        workspace_value.as_deref(),
        Some(workspace.to_str().expect("UTF-8 path"))
    );

    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn the_lease_file_is_written_with_mode_0600() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let state = dir.path().join("state");
    let adapter = ProcessWorkspace::new(config(&state, stand_in_guard()), clock())
        .expect("valid configuration");

    let handle = adapter
        .start(spec(&workspace, &["/bin/sh", "-c", "exit 0"]))
        .await
        .expect("the workspace starts");

    let lease_path = state
        .join("leases")
        .join("task_0123456789abcdef0123456789abcdef-3.json");
    let metadata = fs::metadata(&lease_path).expect("the lease file exists");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::read(&lease_path).expect("the lease is readable"),
        canonical::bytes(&lease()).expect("the lease is canonical")
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_start_that_cannot_run_is_refused_before_it_spawns() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");

    assert_eq!(
        adapter.start(spec(&workspace, &[])).await.err(),
        Some(ReasonCode::InputAmbiguous),
        "an empty harness command is refused"
    );
    assert_eq!(
        adapter
            .start(spec(
                &dir.path().join("absent"),
                &["/bin/sh", "-c", "exit 0"]
            ))
            .await
            .err(),
        Some(ReasonCode::InputAmbiguous),
        "a workspace that is not a directory is refused"
    );

    let missing_guard = ProcessWorkspace::new(
        config(
            &dir.path().join("state"),
            vec!["/nonexistent/guard".to_owned()],
        ),
        clock(),
    )
    .expect("valid configuration");
    assert_eq!(
        missing_guard
            .start(spec(&workspace, &["/bin/sh", "-c", "exit 0"]))
            .await
            .err(),
        Some(ReasonCode::DependencyUnavailable),
        "a guard that does not spawn is an unavailable dependency"
    );
}

#[tokio::test]
async fn a_line_that_is_too_long_or_holds_a_line_break_is_refused() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");

    let mut handle = adapter
        .start(spec(
            &workspace,
            &["/usr/bin/head", "-c", "1100000", "/dev/zero"],
        ))
        .await
        .expect("the workspace starts");
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::InputAmbiguous),
        "a line over 1 MiB is refused"
    );
    handle.stop().await.expect("the workspace stops");

    let mut handle = adapter
        .start(spec(&workspace, &["/bin/sh", "-c", "cat"]))
        .await
        .expect("the workspace starts");
    assert_eq!(
        handle.channel().send(b"two\nlines").await,
        Err(ReasonCode::InputAmbiguous),
        "a line with a line break is refused before it is written"
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_workspace_that_ignores_its_stop_is_killed() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");
    let handle = adapter
        .start(spec(&workspace, &["/bin/sleep", "60"]))
        .await
        .expect("the workspace starts");
    let started = std::time::Instant::now();
    let outcome = handle.stop().await.expect("the workspace stops");
    assert_eq!(
        outcome,
        StopOutcome::Killed,
        "a child that ignores stop is killed"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "stop waits at most 5 seconds before it kills the child"
    );
}

#[tokio::test]
async fn the_kvm_workspace_declares_nothing_and_refuses_to_start() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = PathBuf::from(dir.path());
    let kvm = KvmWorkspace;
    assert_eq!(WorkspaceAdapter::capabilities(&kvm), Capabilities::none());
    assert_eq!(
        kvm.start(spec(&workspace, &["/bin/sh", "-c", "exit 0"]))
            .await
            .err(),
        Some(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn the_instance_is_available_before_start_and_carries_the_clock_boot() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let clock = Arc::new(TestClock::new(at("2026-10-12T12:00:00.000+00:00"), 1_000));
    clock.set(at("2026-10-12T12:00:00.000+00:00"), 0, 9);
    let adapter = ProcessWorkspace::new(
        config(&dir.path().join("state"), stand_in_guard()),
        clock.clone(),
    )
    .expect("valid configuration");

    let before_start = adapter
        .instance()
        .expect("the identity is known before start");
    assert_eq!(
        before_start.boot_generation, 9,
        "the boot comes from the clock"
    );
    assert_eq!(before_start.host_subject, instance().host_subject);

    let handle = adapter
        .start(spec(&workspace, &["/bin/sh", "-c", "exit 0"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.instance(), &before_start);
    handle.stop().await.expect("the workspace stops");

    let kvm = KvmWorkspace;
    assert_eq!(
        WorkspaceAdapter::instance(&kvm).err(),
        Some(ReasonCode::DependencyUnavailable),
        "the stub has no identity"
    );
}

/// Returns whether a process with the given identifier still exists.
fn process_exists(pid: u32) -> bool {
    std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[tokio::test]
async fn a_grandchild_that_outlives_its_parent_is_gone_after_stop() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");
    let harness = ["/bin/sh", "-c", "sleep 60 & echo \"pid:$!\"; read line"];
    let mut handle = adapter
        .start(spec(&workspace, &harness))
        .await
        .expect("the workspace starts");
    let line = handle
        .channel()
        .recv()
        .await
        .expect("the harness answers")
        .expect("a line names the grandchild");
    let text = String::from_utf8(line).expect("the line is UTF-8");
    let pid: u32 = text
        .strip_prefix("pid:")
        .expect("the line has the prefix")
        .parse()
        .expect("the grandchild identifier is a number");

    let outcome = handle.stop().await.expect("the workspace stops");
    assert!(
        matches!(outcome, StopOutcome::Exited(_)),
        "the harness exits on its own"
    );
    let mut gone = false;
    for _ in 0..50 {
        if !process_exists(pid) {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        gone,
        "the grandchild left the process group was not signalled"
    );
}

#[tokio::test]
async fn a_harness_that_exits_reports_its_status() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");
    let handle = adapter
        .start(spec(&workspace, &["/bin/sh", "-c", "exit 3"]))
        .await
        .expect("the workspace starts");
    assert_eq!(handle.stop().await, Ok(StopOutcome::Exited(Some(3))));
}

#[tokio::test]
async fn relative_paths_are_refused() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    assert_eq!(
        ProcessWorkspace::new(config(Path::new("state"), stand_in_guard()), clock()).err(),
        Some(ReasonCode::InputAmbiguous),
        "a relative state directory is refused"
    );
    assert_eq!(
        ProcessWorkspace::new(
            config(&dir.path().join("state"), vec!["sh".to_owned()]),
            clock()
        )
        .err(),
        Some(ReasonCode::InputAmbiguous),
        "a relative guard program is refused"
    );
    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");
    assert_eq!(
        adapter
            .start(spec(Path::new("work"), &["/bin/sh", "-c", "exit 0"]))
            .await
            .err(),
        Some(ReasonCode::InputAmbiguous),
        "a relative workspace directory is refused"
    );
}

#[tokio::test]
async fn the_lease_file_is_removed_on_stop_and_on_a_failed_spawn() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let state = dir.path().join("state");
    let lease_path = state
        .join("leases")
        .join("task_0123456789abcdef0123456789abcdef-3.json");

    let adapter = ProcessWorkspace::new(config(&state, stand_in_guard()), clock())
        .expect("valid configuration");
    let handle = adapter
        .start(spec(&workspace, &["/bin/sh", "-c", "exit 0"]))
        .await
        .expect("the workspace starts");
    let names: Vec<String> = fs::read_dir(state.join("leases"))
        .expect("the lease directory exists")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        names,
        vec!["task_0123456789abcdef0123456789abcdef-3.json".to_owned()],
        "no temporary file is left beside the lease"
    );
    handle.stop().await.expect("the workspace stops");
    assert!(!lease_path.exists(), "stop removes the lease file");

    let missing = ProcessWorkspace::new(
        config(&state, vec!["/nonexistent/guard".to_owned()]),
        clock(),
    )
    .expect("valid configuration");
    assert_eq!(
        missing
            .start(spec(&workspace, &["/bin/sh", "-c", "exit 0"]))
            .await
            .err(),
        Some(ReasonCode::DependencyUnavailable)
    );
    assert!(
        !lease_path.exists(),
        "a failed spawn removes the lease file"
    );
}

/// Starts a workspace whose harness runs the given shell script, and returns its handle.
async fn start_script(
    script: &str,
) -> (
    TempDir,
    Box<dyn task_runtime_adapters::traits::WorkspaceHandle>,
) {
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let state = dir.path().join("state");
    let adapter = ProcessWorkspace::new(config(&state, stand_in_guard()), clock())
        .expect("valid configuration");
    let handle = adapter
        .start(spec(&workspace, &["/bin/sh", "-c", script]))
        .await
        .expect("the workspace starts");
    (dir, handle)
}

#[tokio::test]
async fn a_line_of_exactly_the_bound_is_read() {
    let _spawns = SPAWNS.lock().await;
    let (_dir, mut handle) = start_script("head -c 1048576 /dev/zero; echo").await;
    let line = handle
        .channel()
        .recv()
        .await
        .expect("a line at the bound is read")
        .expect("the line is present");
    assert_eq!(line.len(), 1 << 20);
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_line_over_the_bound_refuses_every_later_read() {
    let _spawns = SPAWNS.lock().await;
    let (_dir, mut handle) = start_script("head -c 1100000 /dev/zero; echo; echo after").await;
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::InputAmbiguous),
        "a line over the bound is refused, even with a line break after it"
    );
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::InputAmbiguous),
        "the tail of the refused line is never returned as a line"
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_final_partial_line_is_refused_and_so_is_every_later_read() {
    let _spawns = SPAWNS.lock().await;
    let (_dir, mut handle) = start_script("printf partial").await;
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::InputAmbiguous)
    );
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::InputAmbiguous)
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_read_dropped_mid_line_loses_nothing() {
    let _spawns = SPAWNS.lock().await;
    // The harness prints the first part at once, then waits for a line before it prints the rest.
    // The read is dropped after a second, when the first part has been taken from the pipe.
    let (_dir, mut handle) = start_script("printf ab; read go; printf 'cd\\n'").await;
    let dropped =
        tokio::time::timeout(std::time::Duration::from_secs(1), handle.channel().recv()).await;
    assert!(
        dropped.is_err(),
        "the first read is still waiting for the line break"
    );
    handle
        .channel()
        .send(b"go")
        .await
        .expect("the harness is waiting for the line");
    assert_eq!(
        handle.channel().recv().await,
        Ok(Some(b"abcd".to_vec())),
        "the bytes taken by the dropped read are kept"
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_recv_after_the_end_returns_none_and_a_send_after_exit_is_refused() {
    let _spawns = SPAWNS.lock().await;
    let (_dir, mut handle) = start_script("exit 0").await;
    assert_eq!(handle.channel().recv().await, Ok(None));
    assert_eq!(handle.channel().recv().await, Ok(None), "the end is stable");
    assert_eq!(
        handle.channel().send(b"late").await,
        Err(ReasonCode::DependencyUnavailable),
        "a line sent to an exited harness is refused"
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_dropped_handle_leaves_no_group_member_and_no_lease_file() {
    let _spawns = SPAWNS.lock().await;
    let (dir, mut handle) = start_script("sleep 60 & echo \"pid:$!\"; read line").await;
    let lease_path = dir
        .path()
        .join("state")
        .join("leases")
        .join("task_0123456789abcdef0123456789abcdef-3.json");
    assert!(
        lease_path.exists(),
        "the lease exists while the handle lives"
    );
    let line = handle
        .channel()
        .recv()
        .await
        .expect("the harness answers")
        .expect("a line names the grandchild");
    let text = String::from_utf8(line).expect("the line is UTF-8");
    let pid: u32 = text
        .strip_prefix("pid:")
        .expect("the line has the prefix")
        .parse()
        .expect("the grandchild identifier is a number");

    drop(handle);
    assert!(
        !lease_path.exists(),
        "dropping the handle removes the lease"
    );
    let mut gone = false;
    for _ in 0..50 {
        if !process_exists(pid) {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(gone, "dropping the handle signals the whole group");
}

#[tokio::test]
async fn a_second_start_for_the_same_task_and_epoch_is_refused_and_keeps_the_first_lease() {
    let _spawns = SPAWNS.lock().await;
    let (dir, mut first) = start_script("read line").await;
    let lease_path = dir
        .path()
        .join("state")
        .join("leases")
        .join("task_0123456789abcdef0123456789abcdef-3.json");
    let before = fs::read(&lease_path).expect("the first lease is readable");

    let adapter =
        ProcessWorkspace::new(config(&dir.path().join("state"), stand_in_guard()), clock())
            .expect("valid configuration");
    assert_eq!(
        adapter
            .start(spec(&dir.path().join("work"), &["/bin/sh", "-c", "exit 0"]))
            .await
            .err(),
        Some(ReasonCode::InputAmbiguous),
        "an existing lease name refuses the second start"
    );
    assert_eq!(
        fs::read(&lease_path).expect("the first lease is still there"),
        before,
        "the refused start leaves the first lease untouched"
    );
    first
        .channel()
        .send(b"done")
        .await
        .expect("the first harness is alive");
    first.stop().await.expect("the first workspace stops");
    assert!(!lease_path.exists());
}

#[tokio::test]
async fn a_send_dropped_mid_write_poisons_the_channel() {
    let _spawns = SPAWNS.lock().await;
    // The harness never reads its input, so a line larger than the pipe buffer blocks, and the
    // send is dropped while the write is in progress.
    let (_dir, mut handle) = start_script("sleep 60").await;
    let line = vec![b'x'; 1 << 20];
    let dropped = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        handle.channel().send(&line),
    )
    .await;
    assert!(
        dropped.is_err(),
        "a write into a full pipe is still in progress"
    );
    assert_eq!(
        handle.channel().send(b"after").await,
        Err(ReasonCode::InputAmbiguous),
        "a send that finds a write in progress poisons the channel"
    );
    assert_eq!(
        handle.channel().recv().await,
        Err(ReasonCode::InputAmbiguous),
        "a poisoned channel refuses every later read"
    );
    handle.stop().await.expect("the workspace stops");
}

#[tokio::test]
async fn a_start_cancelled_before_it_completes_leaves_no_lease() {
    let _spawns = SPAWNS.lock().await;
    // A start that completes on its first poll is never cancelled, so the lease it creates is
    // always owned. A start that is cancelled before it completes must leave no lease behind.
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let state = dir.path().join("state");
    let lease_path = state
        .join("leases")
        .join("task_0123456789abcdef0123456789abcdef-3.json");
    let adapter = ProcessWorkspace::new(config(&state, stand_in_guard()), clock())
        .expect("valid configuration");
    match tokio::time::timeout(
        std::time::Duration::ZERO,
        adapter.start(spec(&workspace, &["/bin/sh", "-c", "read line"])),
    )
    .await
    {
        Ok(Ok(handle)) => {
            assert!(lease_path.exists(), "a completed start owns its lease");
            handle.stop().await.expect("the workspace stops");
        }
        Ok(Err(reason)) => panic!("the start was refused: {reason:?}"),
        Err(_cancelled) => {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(!lease_path.exists(), "a cancelled start leaves no lease");
        }
    }
}

#[tokio::test]
async fn a_recv_after_a_dropped_send_refuses() {
    let _spawns = SPAWNS.lock().await;
    // The harness prints a line at once and then never reads its input, so a line larger than the
    // pipe buffer blocks, and the send is dropped while its write is in progress.
    let (_dir, mut handle) = start_script("echo hi; sleep 60").await;
    let line = vec![b'x'; 1 << 20];
    let dropped = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        handle.channel().send(&line),
    )
    .await;
    assert!(
        dropped.is_err(),
        "a write into a full pipe is still in progress"
    );
    let read =
        tokio::time::timeout(std::time::Duration::from_secs(2), handle.channel().recv()).await;
    assert!(
        matches!(read, Ok(Err(ReasonCode::InputAmbiguous))),
        "a read after a send was dropped mid-write is refused, got {read:?}"
    );
    handle.stop().await.expect("the workspace stops");
}

/// A guard stand-in that runs the given shell script. The first argument after the script is the
/// path that the script uses as `$0`.
fn script_guard(script: &str, marker: &Path) -> Vec<String> {
    vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        marker.to_string_lossy().into_owned(),
    ]
}

#[tokio::test]
async fn the_guard_gets_the_drain_window_the_lease_path_and_the_harness_command() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let recorded = dir.path().join("arguments");
    let mut settings = config(
        &dir.path().join("state"),
        script_guard(r#"printf '%s\n' "$@" > "$0"; exit 0"#, &recorded),
    );
    settings.drain_seconds = 7;
    let adapter = ProcessWorkspace::new(settings, clock()).expect("valid configuration");

    let handle = adapter
        .start(spec(&workspace, &["/bin/true", "x"]))
        .await
        .expect("the workspace starts");
    handle.stop().await.expect("the workspace stops");

    let lease_path = dir
        .path()
        .join("state/leases/task_0123456789abcdef0123456789abcdef-3.json");
    let text = fs::read_to_string(&recorded).expect("the guard recorded its arguments");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            "--drain-seconds",
            "7",
            "--lease",
            lease_path.to_str().expect("utf-8"),
            "--",
            "/bin/true",
            "x"
        ]
    );
}

#[tokio::test]
async fn a_stop_asks_the_guard_to_stop_with_term_before_it_kills() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let marker = dir.path().join("guard");
    let adapter = ProcessWorkspace::new(
        config(
            &dir.path().join("state"),
            script_guard(
                r#"trap 'touch "$0.term"; exit 3' TERM; echo ready; while :; do /bin/sleep 0.1; done"#,
                &marker,
            ),
        ),
        clock(),
    )
    .expect("valid configuration");
    let mut handle = adapter
        .start(spec(&workspace, &["/bin/true"]))
        .await
        .expect("the workspace starts");
    handle
        .channel()
        .recv()
        .await
        .expect("the guard answers")
        .expect("the guard says it is ready");
    let started = std::time::Instant::now();

    let outcome = handle.stop().await.expect("the workspace stops");

    assert_eq!(outcome, StopOutcome::Exited(Some(3)));
    assert!(dir.path().join("guard.term").exists(), "the guard saw TERM");
    assert!(started.elapsed() < std::time::Duration::from_secs(9));
}

#[tokio::test]
async fn a_guard_that_ignores_term_is_killed_after_a_short_wait() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let marker = dir.path().join("guard");
    let adapter = ProcessWorkspace::new(
        config(
            &dir.path().join("state"),
            script_guard(
                r#"trap '' TERM; echo ready; while :; do /bin/sleep 0.1; done"#,
                &marker,
            ),
        ),
        clock(),
    )
    .expect("valid configuration");
    let mut handle = adapter
        .start(spec(&workspace, &["/bin/true"]))
        .await
        .expect("the workspace starts");
    handle
        .channel()
        .recv()
        .await
        .expect("the guard answers")
        .expect("the guard says it is ready");
    let started = std::time::Instant::now();

    let outcome = handle.stop().await.expect("the workspace stops");

    assert_eq!(outcome, StopOutcome::Killed);
    assert!(started.elapsed() < std::time::Duration::from_secs(12));
}

#[tokio::test]
async fn a_harness_that_exits_when_its_input_ends_is_not_sent_term_and_keeps_its_exit_code() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let marker = dir.path().join("guard");
    // The stand-in guard records a term signal, and runs the harness as its child.
    let adapter = ProcessWorkspace::new(
        config(
            &dir.path().join("state"),
            script_guard(
                r#"trap 'touch "$0.term"' TERM; shift 5; "$@"; exit $?"#,
                &marker,
            ),
        ),
        clock(),
    )
    .expect("valid configuration");
    let mut handle = adapter
        .start(spec(
            &workspace,
            &["/bin/sh", "-c", "echo ready; read line; exit 5"],
        ))
        .await
        .expect("the workspace starts");
    handle
        .channel()
        .recv()
        .await
        .expect("the harness answers")
        .expect("the harness is ready");

    let outcome = handle.stop().await.expect("the workspace stops");

    assert_eq!(outcome, StopOutcome::Exited(Some(5)));
    assert!(
        !dir.path().join("guard.term").exists(),
        "no term signal was sent"
    );
}

/// Waits until a process is gone, for at most `seconds`.
async fn wait_gone(pid: u32, seconds: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    while process_exists(pid) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    true
}

#[tokio::test]
async fn a_dropped_handle_asks_the_guard_to_stop_its_harness_and_leaves_the_guard_group_alone() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let marker = dir.path().join("guard");
    // The stand-in guard starts a harness in a group of its own, and on TERM it kills that group.
    let adapter = ProcessWorkspace::new(
        config(
            &dir.path().join("state"),
            script_guard(
                r#"set -m; /bin/sleep 60 & echo $! > "$0.harness"; trap 'kill -KILL -- -$(cat "$0.harness"); touch "$0.term"; exit 0' TERM; echo ready; while :; do /bin/sleep 0.1; done"#,
                &marker,
            ),
        ),
        clock(),
    )
    .expect("valid configuration");
    let mut handle = adapter
        .start(spec(&workspace, &["/bin/true"]))
        .await
        .expect("the workspace starts");
    handle
        .channel()
        .recv()
        .await
        .expect("the guard answers")
        .expect("the guard says it is ready");
    let harness: u32 = fs::read_to_string(dir.path().join("guard.harness"))
        .expect("the harness number is recorded")
        .trim()
        .parse()
        .expect("a number");
    assert!(process_exists(harness));

    drop(handle);

    assert!(wait_gone(harness, 5).await, "the harness is gone");
    assert!(dir.path().join("guard.term").exists(), "the guard saw TERM");
}

#[tokio::test]
async fn a_stop_kills_the_group_before_the_reap_so_a_member_that_ignores_term_is_gone() {
    let _spawns = SPAWNS.lock().await;
    let dir = TempDir::new().expect("a temporary directory");
    let workspace = dir.path().join("work");
    fs::create_dir_all(&workspace).expect("the workspace directory is created");
    let marker = dir.path().join("guard");
    // The leader ends on TERM. A member of its group ignores TERM and outlives the leader.
    let adapter = ProcessWorkspace::new(
        config(
            &dir.path().join("state"),
            script_guard(
                r#"trap 'exit 0' TERM; (trap '' TERM; exec /bin/sleep 60) & echo $! > "$0.member"; echo ready; while :; do /bin/sleep 0.1; done"#,
                &marker,
            ),
        ),
        clock(),
    )
    .expect("valid configuration");
    let mut handle = adapter
        .start(spec(&workspace, &["/bin/true"]))
        .await
        .expect("the workspace starts");
    handle
        .channel()
        .recv()
        .await
        .expect("the guard answers")
        .expect("the guard says it is ready");
    let member: u32 = fs::read_to_string(dir.path().join("guard.member"))
        .expect("the member number is recorded")
        .trim()
        .parse()
        .expect("a number");

    let outcome = handle.stop().await.expect("the workspace stops");

    assert!(matches!(
        outcome,
        StopOutcome::Exited(_) | StopOutcome::Killed
    ));
    assert!(
        wait_gone(member, 2).await,
        "the member is gone after the stop"
    );
}
