//! The state-directory lock: one holder per directory, released with its last clone.

mod support;

use std::path::Path;
use std::process::Command;
use support::*;
use task_runtime_core::reason::ReasonCode;
use task_runtime_runtime::statelock::StateDirLock;

const CHILD_DIR: &str = "TASK_RUNTIME_LOCK_CHILD_DIR";

/// A child process that starts while another test holds a lock briefly shares that lock's open
/// file, until the child runs its program. A test that drops a lock and takes it again must not
/// run beside a test that starts a child.
static NO_CHILD_BESIDE_A_RELEASE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    NO_CHILD_BESIDE_A_RELEASE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn a_second_acquire_on_a_held_directory_is_refused_and_names_the_directory() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("a temporary directory");
    let held = StateDirLock::acquire(dir.path()).expect("the first acquire succeeds");

    let refusal = StateDirLock::acquire(dir.path()).expect_err("the directory is held");

    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    assert!(
        refusal.message.contains(&dir.path().display().to_string()),
        "{}",
        refusal.message
    );
    assert_eq!(
        held.state_dir(),
        std::fs::canonicalize(dir.path()).expect("the directory resolves")
    );
}

#[test]
fn the_lock_file_is_private_to_its_owner() {
    let _serial = serial();
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let _held = StateDirLock::acquire(dir.path()).expect("the lock is taken");

    let mode = std::fs::metadata(dir.path().join("lock"))
        .expect("the lock file exists")
        .permissions()
        .mode();

    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn the_lock_is_free_only_after_the_last_clone_drops() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("a temporary directory");
    let first = StateDirLock::acquire(dir.path()).expect("the lock is taken");
    let second = first.clone();

    drop(first);
    let while_cloned = StateDirLock::acquire(dir.path());
    assert_eq!(
        while_cloned
            .expect_err("a clone still holds it")
            .reason_code,
        ReasonCode::DependencyUnavailable
    );

    drop(second);
    StateDirLock::acquire(dir.path()).expect("the last drop released the lock");
}

#[test]
fn another_directory_has_its_own_lock() {
    let _serial = serial();
    let one = tempfile::tempdir().expect("a temporary directory");
    let two = tempfile::tempdir().expect("a temporary directory");
    let _held = StateDirLock::acquire(one.path()).expect("the first lock is taken");

    StateDirLock::acquire(two.path()).expect("a different directory is free");
}

#[test]
fn another_process_cannot_take_a_held_directory() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("a temporary directory");
    let held = StateDirLock::acquire(dir.path()).expect("the lock is taken");

    let status = Command::new(std::env::current_exe().expect("the test binary path"))
        .args(["--exact", "child_tries_the_held_directory", "--nocapture"])
        .env(CHILD_DIR, dir.path())
        .status()
        .expect("the child runs");
    assert!(status.success(), "the child could not be refused");

    drop(held);
    let status = Command::new(std::env::current_exe().expect("the test binary path"))
        .args(["--exact", "child_takes_the_free_directory", "--nocapture"])
        .env(CHILD_DIR, dir.path())
        .status()
        .expect("the child runs");
    assert!(
        status.success(),
        "the child could not take a free directory"
    );
}

/// Runs only as the child of the test above.
#[test]
fn child_tries_the_held_directory() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let refusal = StateDirLock::acquire(Path::new(&dir)).expect_err("the parent holds the lock");
    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
}

/// Runs only as the child of the test above.
#[test]
fn child_takes_the_free_directory() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    StateDirLock::acquire(Path::new(&dir)).expect("the lock is free");
}

#[test]
fn a_runtime_refuses_a_lock_of_another_directory() {
    let _serial = serial();
    let h = Harness::build(Setup::default());
    let other = tempfile::tempdir().expect("a temporary directory");
    let foreign = StateDirLock::acquire(other.path()).expect("the lock is taken");

    let refusal = h
        .try_restart_with_lock(foreign)
        .err()
        .expect("the lock belongs to another directory");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
}

#[test]
fn a_runtime_accepts_a_clone_of_the_lock_of_its_directory() {
    let _serial = serial();
    let h = Harness::build(Setup::default());

    h.try_restart_with_lock(h.lock.clone())
        .map(drop)
        .expect("a clone of the lock of the same directory is accepted");
}

#[test]
fn a_directory_that_the_lock_creates_is_private_to_its_owner() {
    let _serial = serial();
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().expect("a temporary directory");
    let state = parent.path().join("state");

    let _held = StateDirLock::acquire(&state).expect("the lock is taken");

    let mode = std::fs::metadata(&state)
        .expect("the directory exists")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn two_spellings_of_one_directory_exclude_each_other() {
    let _serial = serial();
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(dir.path().join("inner")).expect("an inner directory");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &link).expect("a symlink");
    let dotted = dir.path().join("inner").join("..");

    let held = StateDirLock::acquire(&dotted).expect("the first spelling is taken");
    for spelling in [dir.path().to_path_buf(), link.clone()] {
        let refusal = StateDirLock::acquire(&spelling).expect_err("the same directory is held");
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    }
    drop(held);

    let held = StateDirLock::acquire(&link).expect("the link is taken");
    let refusal = StateDirLock::acquire(dir.path()).expect_err("the same directory is held");
    assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
    assert_eq!(
        held.state_dir(),
        std::fs::canonicalize(dir.path()).expect("resolves")
    );
}

#[test]
fn a_runtime_accepts_a_config_path_that_is_a_symlink_of_the_locked_directory() {
    let _serial = serial();
    let h = Harness::build(Setup::default());
    let link = h.dir.path().join("state-link");
    std::os::unix::fs::symlink(&h.state_dir, &link).expect("a symlink");

    h.try_restart_at(link, h.lock.clone())
        .map(drop)
        .expect("the same directory is accepted");
}

#[test]
fn a_runtime_refuses_a_config_path_that_resolves_to_another_directory() {
    let _serial = serial();
    let h = Harness::build(Setup::default());
    let other = h.dir.path().join("other-state");
    std::fs::create_dir(&other).expect("another directory");

    let refusal = h
        .try_restart_at(other, h.lock.clone())
        .err()
        .expect("the config names another directory");

    assert_eq!(refusal.reason_code, ReasonCode::InputAmbiguous);
}
