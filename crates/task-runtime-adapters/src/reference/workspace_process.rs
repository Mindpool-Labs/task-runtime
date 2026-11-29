//! The process workspace. A guard program runs the harness as a child process, with a scrubbed
//! environment, and the runtime talks to it over newline-ended lines.
//!
//! The guard leads its own process group. It starts the harness in a group of its own, and it stops
//! that group at the lease bound. A stop sends a term signal to the guard first, and the guard then
//! stops the harness group. A guard that does not end within a short wait is killed with its group
//! while the leader is still unreaped, so the group id cannot be reused in between. A handle that
//! is dropped without a stop sends the term signal to the guard first, waits a short time for it
//! to end, and kills the group once if it did not. It then removes the lease file. The guard
//! owns the child, so the drop can reach it. The group kill is a backstop: the guard program
//! enforces the stop bound of the harness. A child that leaves the harness group is outside what
//! the guard holds.
//!
//! A lease that a crashed process left behind blocks only its own task and run epoch. A resume of
//! that task starts in a new epoch, and the old lease file is left for the operator to remove.

use crate::capabilities::{Capabilities, Capability};
use crate::reference::create_exclusive_file;
use crate::traits::{
    Channel, StopOutcome, TrustedTime, WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec,
};
use async_trait::async_trait;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use task_runtime_core::canonical;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// The longest line that the channel reads, in bytes, not counting its line break.
const MAX_LINE_BYTES: usize = 1 << 20;

/// How long a stopped workspace may keep its output open before the guard gets a term signal.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// How long the group may take to empty after the kill, before the stop is an error.
const GROUP_EMPTY_WAIT: Duration = Duration::from_secs(1);

/// How long the output may stay open after the term signal, before the stop kills the group.
const TERM_WAIT: Duration = Duration::from_secs(2);

/// How long the leader may take to be reaped after the kill, before the stop is an error.
const REAP_WAIT: Duration = Duration::from_secs(5);

/// The settings of a process workspace.
///
/// The boot generation of `instance` is replaced at each call with the boot generation of the
/// trusted clock, so the configured value does not decide it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessWorkspaceConfig {
    /// The guard program and its leading arguments. The first member is an absolute path. The
    /// runtime appends the lease arguments and the harness command after them.
    pub guard_command: Vec<String>,
    /// The seconds that the guard waits between its drain signal and its kill at the lease bound.
    /// A lease in `terminate` mode has no drain.
    pub drain_seconds: u64,
    /// The absolute directory under which lease files are written.
    pub state_dir: PathBuf,
    /// The instance that every workspace of this adapter reports.
    pub instance: InstanceIdentity,
}

/// A workspace adapter that starts each harness as a guarded child process.
pub struct ProcessWorkspace {
    config: ProcessWorkspaceConfig,
    clock: Arc<dyn TrustedTime>,
}

impl ProcessWorkspace {
    /// Builds the adapter.
    ///
    /// The guard command must name a program by an absolute path, and the state directory must be
    /// absolute. Any other value is refused with `INPUT_AMBIGUOUS`.
    pub fn new(
        config: ProcessWorkspaceConfig,
        clock: Arc<dyn TrustedTime>,
    ) -> Result<Self, ReasonCode> {
        let program_is_absolute = config
            .guard_command
            .first()
            .is_some_and(|program| Path::new(program).is_absolute());
        if !program_is_absolute || !config.state_dir.is_absolute() {
            return Err(ReasonCode::InputAmbiguous);
        }
        // Without the signal program, a stop could not tell that the group is empty, so the
        // workspace is not offered at all.
        if !kill_program_is_executable() {
            return Err(ReasonCode::DependencyUnavailable);
        }
        Ok(Self { config, clock })
    }
}

/// The path of the lease file of one run: `<state_dir>/leases/<task_id>-<run_epoch>.json`.
fn lease_path(state_dir: &Path, task_id: &str, run_epoch: u64) -> PathBuf {
    state_dir
        .join("leases")
        .join(format!("{task_id}-{run_epoch}.json"))
}

/// Removes a file, and treats a file that is already absent as removed.
fn remove_if_present(path: &Path) -> Result<(), ReasonCode> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ReasonCode::DependencyUnavailable),
    }
}

/// The program that sends signals to a process group.
const KILL_PROGRAM: &str = "/bin/kill";

/// Returns whether the signal program is an executable file.
#[cfg(unix)]
fn kill_program_is_executable() -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(KILL_PROGRAM)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// Sends SIGKILL to every process of a process group, through the `kill` program.
///
/// The group is named by its leader's identifier. The leader must still be unreaped when this is
/// called, so that the identifier cannot belong to another group. The one other caller sends it
/// once, right after the reap. A group with no members left is
/// not an error: the program then exits with a failure status, and that status is accepted. A
/// failure to run the program is an error, because the group may still have members.
fn kill_group_blocking(group: u32) -> Result<(), ReasonCode> {
    signal_group_blocking(group, "-KILL")
}

/// Sends a signal to every process of a process group, through the `kill` program. The signal is
/// named with its leading dash, such as `-TERM`. The same rules as for the kill apply.
fn signal_group_blocking(group: u32, signal: &str) -> Result<(), ReasonCode> {
    std::process::Command::new(KILL_PROGRAM)
        .arg(signal)
        .arg("--")
        .arg(format!("-{group}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|_| ())
        .map_err(|_| ReasonCode::DependencyUnavailable)
}

/// Returns whether a process group still has a member. A failure to run the probe is an error,
/// because the group may still have members.
fn group_has_members(group: u32) -> Result<bool, ReasonCode> {
    std::process::Command::new(KILL_PROGRAM)
        .arg("-0")
        .arg("--")
        .arg(format!("-{group}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .map_err(|_| ReasonCode::DependencyUnavailable)
}

/// Owns the process group and the lease file of one started workspace.
///
/// Dropping an armed guard asks the guard program to stop with a term signal, kills the group once
/// if the program does not end, and removes the lease file, if this guard created it. A stop
/// disarms the guard after it has done its steps. The guard owns the child, and it forgets the
/// group after a reap, so a drop never signals a group whose leader was reaped.
struct LeaseGuard {
    lease: PathBuf,
    created: bool,
    group: Option<u32>,
    armed: bool,
    child: Option<Child>,
}

/// How long a dropped handle waits for the guard to end after the term signal.
const DROP_WAIT: Duration = Duration::from_secs(2);

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let (Some(group), Some(child)) = (self.group, self.child.as_mut()) {
            // The guard stops the harness group when it gets a term signal, and the harness
            // leads a group of its own, so a kill of the guard group alone would leave it.
            let _ = signal_group_blocking(group, "-TERM");
            let started = std::time::Instant::now();
            let mut ended = false;
            while started.elapsed() < DROP_WAIT {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    ended = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if !ended {
                // The leader is not reaped, so the group identifier names this group. One kill.
                let _ = kill_group_blocking(group);
                let _ = child.start_kill();
                let started = std::time::Instant::now();
                while started.elapsed() < Duration::from_secs(1) {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        if self.created {
            let _ = fs::remove_file(&self.lease);
        }
    }
}

#[async_trait]
impl WorkspaceAdapter for ProcessWorkspace {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        let reading = self.clock.now()?;
        let mut identity = self.config.instance.clone();
        identity.boot_generation = reading.boot_generation;
        Ok(identity)
    }

    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        if spec.harness_command.is_empty() {
            return Err(ReasonCode::InputAmbiguous);
        }
        if !spec.workspace_dir.is_absolute()
            || !fs::metadata(&spec.workspace_dir).is_ok_and(|metadata| metadata.is_dir())
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        let instance = WorkspaceAdapter::instance(self)?;

        let lease = lease_path(
            &self.config.state_dir,
            &spec.task_id.to_string(),
            spec.run_epoch,
        );
        let mut guard = LeaseGuard {
            lease: lease.clone(),
            created: false,
            group: None,
            armed: true,
            child: None,
        };
        let bytes = canonical::bytes(&spec.lease).map_err(|_| ReasonCode::InputAmbiguous)?;
        // No await point lies between the creation of the lease and the guard owning it.
        create_exclusive_file(&lease, &bytes, 0o600)?;
        guard.created = true;

        let mut arguments: Vec<OsString> = self
            .config
            .guard_command
            .iter()
            .map(OsString::from)
            .collect();
        arguments.push("--drain-seconds".into());
        arguments.push(self.config.drain_seconds.to_string().into());
        arguments.push("--lease".into());
        arguments.push(lease.clone().into_os_string());
        arguments.push("--".into());
        arguments.extend(spec.harness_command.iter().map(OsString::from));
        let program = arguments.remove(0);

        let mut command = Command::new(program);
        command.args(&arguments).env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        if let Some(home) = std::env::var_os("HOME") {
            command.env("HOME", home);
        }
        command
            .env("TASK_RUNTIME_WORKSPACE", &spec.workspace_dir)
            .current_dir(&spec.workspace_dir)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        let mut child = command
            .spawn()
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let group = child.id().ok_or(ReasonCode::DependencyUnavailable)?;
        // The guard owns the child from here, so a drop at any later point can reach it.
        guard.group = Some(group);
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        guard.child = Some(child);
        let stdin = stdin.ok_or(ReasonCode::DependencyUnavailable)?;
        let stdout = stdout.ok_or(ReasonCode::DependencyUnavailable)?;
        Ok(Box::new(ProcessHandle {
            guard,
            instance,
            channel: ProcessChannel {
                stdin: Some(stdin),
                stdout: BufReader::new(stdout),
                pending: Vec::new(),
                poisoned: false,
                writing: false,
            },
        }))
    }
}

struct ProcessHandle {
    guard: LeaseGuard,
    instance: InstanceIdentity,
    channel: ProcessChannel,
}

impl ProcessHandle {
    /// Reads the child's output until it ends, or until the limit passes. The bytes are
    /// discarded, because a stopped workspace no longer delivers them. Returns whether the output
    /// ended.
    async fn wait_for_output_end(&mut self, limit: Duration) -> bool {
        let drain = async {
            while let Ok(available) = self.channel.stdout.fill_buf().await {
                if available.is_empty() {
                    break;
                }
                let length = available.len();
                self.channel.stdout.consume(length);
            }
        };
        tokio::time::timeout(limit, drain).await.is_ok()
    }
}

#[async_trait]
impl WorkspaceHandle for ProcessHandle {
    fn instance(&self) -> &InstanceIdentity {
        &self.instance
    }

    fn channel(&mut self) -> &mut dyn Channel {
        &mut self.channel
    }

    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        let mut this = self;
        drop(this.channel.stdin.take());

        let group = this.guard.group.ok_or(ReasonCode::DependencyUnavailable)?;
        // A harness may end by itself when its input ends. The end of the output shows that the
        // guard and the harness ended, and it reaps nothing. No signal is sent while the wait
        // lasts, so a harness that ends by itself keeps its own exit code.
        if !this.wait_for_output_end(STOP_GRACE).await {
            // The guard stops its harness when it gets a term signal. The leader is not reaped
            // at any step before the reap below, so the group identifier names this group.
            let _ = tokio::task::spawn_blocking(move || signal_group_blocking(group, "-TERM"))
                .await
                .map_err(|_| ReasonCode::DependencyUnavailable)?;
            this.wait_for_output_end(TERM_WAIT).await;
        }
        // One kill goes to the group, always. A leader that ended and is not reaped is a zombie,
        // and it keeps the group identifier reserved. A kill that cannot run is an error only if
        // the check of the empty group below finds a member.
        let _ = tokio::task::spawn_blocking(move || kill_group_blocking(group))
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let child = this
            .guard
            .child
            .as_mut()
            .ok_or(ReasonCode::DependencyUnavailable)?;
        let _ = child.start_kill();
        let status = match tokio::time::timeout(REAP_WAIT, child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(_)) | Err(_) => return Err(ReasonCode::DependencyUnavailable),
        };
        // The leader is reaped, so its identifier may be reused. The guard forgets the group now,
        // and nothing signals the group by its identifier again.
        this.guard.group = None;

        // After the reap, only processes that are not the leader can remain. A process that was
        // just killed may still be a zombie for a moment, so the group is checked for a short
        // time. The check sends signal zero, which delivers nothing.
        let empty = tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            loop {
                // A probe that cannot run leaves the question open, so the stop is an error.
                if !group_has_members(group)? {
                    return Ok(true);
                }
                if started.elapsed() >= GROUP_EMPTY_WAIT {
                    return Ok(false);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .await
        .map_err(|_| ReasonCode::DependencyUnavailable)??;
        if !empty {
            return Err(ReasonCode::DependencyUnavailable);
        }

        remove_if_present(&this.guard.lease)?;
        this.guard.armed = false;
        Ok(match status.code() {
            Some(code) => StopOutcome::Exited(Some(code)),
            None => StopOutcome::Killed,
        })
    }
}

struct ProcessChannel {
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    /// The bytes of the line that is being read. A read that is dropped keeps them here.
    pending: Vec<u8>,
    /// Set after a refused read, a send that found a write in progress, or a failed write. Every
    /// later read and send is refused too.
    poisoned: bool,
    /// Set while a line is being written. A write that is dropped before it completes leaves it
    /// set, so the next send sees the partial write and poisons the channel.
    writing: bool,
}

impl ProcessChannel {
    /// Reads one newline-ended line without its line break.
    ///
    /// The bytes are moved into `pending` before the reader consumes them, and no await point sits
    /// between the two steps. A read that is dropped before it completes therefore loses nothing.
    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        loop {
            let available = self
                .stdout
                .fill_buf()
                .await
                .map_err(|_| ReasonCode::DependencyUnavailable)?;
            if available.is_empty() {
                return if self.pending.is_empty() {
                    Ok(None)
                } else {
                    Err(ReasonCode::InputAmbiguous)
                };
            }
            match available.iter().position(|byte| *byte == b'\n') {
                Some(index) => {
                    if self.pending.len() + index > MAX_LINE_BYTES {
                        return Err(ReasonCode::InputAmbiguous);
                    }
                    self.pending.extend_from_slice(&available[..index]);
                    self.stdout.consume(index + 1);
                    return Ok(Some(std::mem::take(&mut self.pending)));
                }
                None => {
                    let length = available.len();
                    if self.pending.len() + length > MAX_LINE_BYTES {
                        return Err(ReasonCode::InputAmbiguous);
                    }
                    self.pending.extend_from_slice(available);
                    self.stdout.consume(length);
                }
            }
        }
    }
}

#[async_trait]
impl Channel for ProcessChannel {
    /// Reads one line. This method is cancel-safe: a read that is dropped keeps the bytes it took.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        // A send that was dropped mid-write leaves the writing flag set, so the stream is
        // ambiguous for reads as well as for sends.
        if self.poisoned || self.writing {
            self.poisoned = true;
            return Err(ReasonCode::InputAmbiguous);
        }
        let result = self.read_line().await;
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Writes one line and its line break. This method is not cancel-safe: a send that is dropped
    /// during its write poisons the channel, so no later send joins its partial line.
    async fn send(&mut self, line: &[u8]) -> Result<(), ReasonCode> {
        if line.contains(&b'\n') {
            return Err(ReasonCode::InputAmbiguous);
        }
        if self.poisoned || self.writing {
            self.poisoned = true;
            return Err(ReasonCode::InputAmbiguous);
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(ReasonCode::DependencyUnavailable)?;
        let mut buffer = Vec::with_capacity(line.len() + 1);
        buffer.extend_from_slice(line);
        buffer.push(b'\n');
        self.writing = true;
        let written = match stdin.write_all(&buffer).await {
            Ok(()) => stdin.flush().await,
            Err(error) => Err(error),
        };
        match written {
            Ok(()) => {
                self.writing = false;
                Ok(())
            }
            Err(_) => {
                self.poisoned = true;
                Err(ReasonCode::DependencyUnavailable)
            }
        }
    }
}
