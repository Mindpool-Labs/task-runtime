//! The local profile guard: it reads a persisted execution lease, runs the harness as its child in
//! a process group of its own, and stops that group at the lease bound.
//!
//! The decisions are pure functions over numbers, so a test can pin each branch. The process
//! driver reads the clocks and the boot generation, calls the decisions, and sends the signals.
//!
//! The guard holds the harness by process group only. A child that leaves the group escapes the
//! stop. A `SIGKILL` of the guard itself cannot be handled, so it leaves the harness running.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use task_runtime_adapters::reference::trusted_time::system_boot_generation;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::{DrainState, ExecutionLease, RunningWorkMode};
use task_runtime_core::strict_json::{self, StrictMode};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::process::{Child, Command};
use tokio::signal::unix::{signal, SignalKind};

/// The exit status of a guard that refused to start the harness, or that stopped it.
pub const EXIT_STOPPED: i32 = 3;

/// The exit status of a guard that was given a bad argument or an unreadable lease.
pub const EXIT_USAGE: i32 = 2;

/// The largest difference, in milliseconds, between the wall time and the monotonic time since
/// the start before the guard treats time as uncertain.
pub const DISCONTINUITY_MS: u64 = 5_000;

/// The longest wait between two checks, in milliseconds.
const TICK_MS: u64 = 1_000;

/// The arguments of the guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardArgs {
    /// A file that holds the boot generation as a decimal number, or none to use the system boot
    /// generation.
    pub boot_generation_file: Option<PathBuf>,
    /// The seconds between the drain signal and the kill at the lease bound.
    pub drain_seconds: u64,
    /// The file that holds the lease.
    pub lease: PathBuf,
    /// The harness program and its arguments.
    pub command: Vec<String>,
    /// The program that sends the group signals. It is `/bin/kill` unless a test names another.
    /// The option is hidden and is not a documented argument.
    pub kill_program: Option<PathBuf>,
}

/// Why the arguments are not usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgError(pub String);

/// Parses the arguments that follow the program name.
///
/// The form is `[--boot-generation-file <path>] [--drain-seconds <n>] --lease <path> --
/// <command...>`. Each option may appear once. The lease and a command are required.
pub fn parse_args(args: &[String]) -> Result<GuardArgs, ArgError> {
    let mut boot_generation_file = None;
    let mut drain_seconds = None;
    let mut lease = None;
    let mut kill_program = None;
    let mut index = 0;
    while index < args.len() {
        let name = args[index].as_str();
        if name == "--" {
            let command = args[index + 1..].to_vec();
            if command.is_empty() {
                return Err(ArgError("no command follows `--`".to_owned()));
            }
            let Some(lease) = lease else {
                return Err(ArgError("`--lease` is required".to_owned()));
            };
            return Ok(GuardArgs {
                boot_generation_file,
                drain_seconds: drain_seconds.unwrap_or(0),
                lease,
                command,
                kill_program,
            });
        }
        let value = args
            .get(index + 1)
            .filter(|value| value.as_str() != "--")
            .ok_or_else(|| ArgError(format!("`{name}` needs a value")))?;
        match name {
            "--boot-generation-file" if boot_generation_file.is_none() => {
                boot_generation_file = Some(PathBuf::from(value));
            }
            "--drain-seconds" if drain_seconds.is_none() => {
                drain_seconds = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| ArgError("`--drain-seconds` is not a number".to_owned()))?,
                );
            }
            "--lease" if lease.is_none() => lease = Some(PathBuf::from(value)),
            "--kill-program" if kill_program.is_none() => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(ArgError(
                        "`--kill-program` needs an absolute path".to_owned(),
                    ));
                }
                kill_program = Some(path);
            }
            "--boot-generation-file" | "--drain-seconds" | "--lease" | "--kill-program" => {
                return Err(ArgError(format!("`{name}` is given twice")));
            }
            _ => return Err(ArgError(format!("`{name}` is not an argument"))),
        }
        index += 2;
    }
    Err(ArgError("`--` and a command are required".to_owned()))
}

/// Why the guard refuses to start the harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartRefusal {
    /// The lease is draining, stopped, or not active.
    NotLive,
    /// The boot generation is not the one of the lease, or it cannot be read.
    BootChanged,
    /// The wall clock is before the start of the lease.
    BeforeIssue,
    /// The wall clock is at or after the bound of the lease.
    Expired,
    /// A time in the lease cannot be converted.
    BadTime,
}

/// Returns the Unix milliseconds of an instant.
fn instant_millis(instant: Instant) -> Option<i128> {
    OffsetDateTime::parse(&instant.to_string(), &Rfc3339)
        .ok()
        .map(|parsed| parsed.unix_timestamp_nanos() / 1_000_000)
}

/// Decides whether the harness may start. Returns the milliseconds from the wall clock to the
/// bound.
pub fn decide_start(
    lease: &ExecutionLease,
    wall_now_ms: i128,
    boot_generation: Option<u64>,
) -> Result<u64, StartRefusal> {
    if lease.drain_state != DrainState::None
        || lease.drain_requested_at.is_some()
        || lease.stopped_at.is_some()
        || lease.reason_code != ReasonCode::LeaseActive
    {
        return Err(StartRefusal::NotLive);
    }
    if boot_generation != Some(lease.boot_generation) {
        return Err(StartRefusal::BootChanged);
    }
    let (Some(issued), Some(not_after)) = (
        instant_millis(lease.issued_at),
        instant_millis(lease.not_after),
    ) else {
        return Err(StartRefusal::BadTime);
    };
    if wall_now_ms < issued {
        return Err(StartRefusal::BeforeIssue);
    }
    if wall_now_ms >= not_after {
        return Err(StartRefusal::Expired);
    }
    u64::try_from(not_after - wall_now_ms).map_err(|_| StartRefusal::BadTime)
}

/// The time rules of one run, fixed at start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The milliseconds from start to the lease bound.
    pub remaining_ms: u64,
    /// The milliseconds of the drain window, or zero when the guard kills at the bound.
    pub drain_ms: u64,
    /// The boot generation that the lease records.
    pub boot_generation: u64,
}

impl Bound {
    /// Builds the rules from the lease, the drain seconds that the operator gave, and the
    /// milliseconds that remain at start. The drain window never exceeds the lease duration, and
    /// only a lease in `bounded_drain` mode has one.
    pub fn new(lease: &ExecutionLease, drain_seconds: u64, remaining_ms: u64) -> Self {
        let duration_ms = match (
            instant_millis(lease.issued_at),
            instant_millis(lease.not_after),
        ) {
            (Some(issued), Some(not_after)) => u64::try_from(not_after - issued).unwrap_or(0),
            _ => 0,
        };
        let drain_ms = match lease.running_work_mode {
            RunningWorkMode::BoundedDrain => drain_seconds.saturating_mul(1_000).min(duration_ms),
            RunningWorkMode::Terminate => 0,
        };
        Self {
            remaining_ms,
            drain_ms,
            boot_generation: lease.boot_generation,
        }
    }
}

/// Why the guard kills the harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopWhy {
    /// The monotonic time since start reached the bound.
    Bound,
    /// Time cannot be proved: the clocks disagree or the boot generation changed.
    UncertainTime,
}

/// What one tick decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing to do.
    Continue,
    /// Send `SIGTERM` to the harness group and let it drain.
    Drain,
    /// Send `SIGKILL` to the harness group.
    Kill(StopWhy),
}

/// What the guard measures at one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// The monotonic milliseconds since start.
    pub elapsed_ms: u64,
    /// The wall clock milliseconds since the start of the guard. A wall clock that stepped back
    /// gives a negative number.
    pub wall_elapsed_ms: i128,
    /// The boot generation now, or none when it cannot be read.
    pub boot_generation: Option<u64>,
}

/// Decides what a tick does. `drain_sent` is true once a drain signal went out.
///
/// Time is uncertain when the boot generation differs from the lease or cannot be read, or when
/// the wall time since the start and the monotonic time since the start differ by more than the
/// discontinuity bound. Both are measured against the start, so small gaps add up. Uncertain time
/// kills at once and skips any drain. Otherwise the earlier of the two clocks decides: the kill
/// comes when either has run the remaining time, and a drain signal comes once at the start of
/// the drain window.
pub fn decide_tick(bound: &Bound, drain_sent: bool, sample: &Sample) -> Decision {
    let gap = (sample.wall_elapsed_ms - i128::from(sample.elapsed_ms)).unsigned_abs();
    if gap > u128::from(DISCONTINUITY_MS) || sample.boot_generation != Some(bound.boot_generation) {
        return Decision::Kill(StopWhy::UncertainTime);
    }
    let wall_ms = u64::try_from(sample.wall_elapsed_ms.max(0)).unwrap_or(u64::MAX);
    let effective_ms = sample.elapsed_ms.max(wall_ms);
    if effective_ms >= bound.remaining_ms {
        return Decision::Kill(StopWhy::Bound);
    }
    if !drain_sent
        && bound.drain_ms > 0
        && effective_ms >= bound.remaining_ms.saturating_sub(bound.drain_ms)
    {
        return Decision::Drain;
    }
    Decision::Continue
}

/// Returns the milliseconds to wait before the next check: at most one second, and no longer than
/// the time to the next point where a decision changes.
pub fn next_wake_ms(bound: &Bound, drain_sent: bool, elapsed_ms: u64) -> u64 {
    let mut wait = TICK_MS;
    let drain_point = bound.remaining_ms.saturating_sub(bound.drain_ms);
    if !drain_sent && bound.drain_ms > 0 && drain_point > elapsed_ms {
        wait = wait.min(drain_point - elapsed_ms);
    }
    if bound.remaining_ms > elapsed_ms {
        wait = wait.min(bound.remaining_ms - elapsed_ms);
    }
    wait.max(1)
}

impl std::fmt::Display for StartRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotLive => "the lease is not live",
            Self::BootChanged => "the boot generation is not the one of the lease",
            Self::BeforeIssue => "the wall clock is before the start of the lease",
            Self::Expired => "the lease bound has passed",
            Self::BadTime => "a time in the lease cannot be read",
        })
    }
}

/// The program that sends signals to a process group.
const KILL_PROGRAM: &str = "/bin/kill";

/// The longest wait for the harness leader to end after the kill, in seconds.
const REAP_WAIT_SECONDS: u64 = 5;

/// The first wait, in milliseconds, between two tries to start the kill program. The wait grows
/// to at most the longest wait. There is no limit on the number of tries.
const KILL_BACKOFF_MS: u64 = 20;
const KILL_BACKOFF_MAX_MS: u64 = 1_000;

/// Writes one diagnostic line. A failure to write is ignored, so a diagnostic never stops a kill.
fn note(message: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "task-runtime-guard: {message}");
}

/// Reads the boot generation from the file, or from the system when there is no file. A file that
/// cannot be read or parsed gives none, which counts as a change.
fn read_boot(file: Option<&PathBuf>) -> Option<u64> {
    match file {
        Some(path) => std::fs::read_to_string(path).ok()?.trim().parse().ok(),
        None => system_boot_generation().ok(),
    }
}

fn wall_millis() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i128::try_from(since.as_millis()).ok())
        .unwrap_or(0)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Sends a signal to every process of a group, through the kill program. Returns whether the
/// program ran and succeeded.
fn signal_group(program: &std::path::Path, group: u32, name: &str) -> bool {
    std::process::Command::new(program)
        .arg(format!("-{name}"))
        .arg("--")
        .arg(format!("-{group}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Kills what is left of a group after its leader ended by itself and was reaped. It sends one
/// kill and nothing else, and a group with no member is not an error. The group identifier is no
/// longer held by the leader at this step.
fn kill_leftovers(program: &std::path::Path, group: u32) {
    signal_group(program, group, "KILL");
}

/// Stops the group, then reaps the leader, and returns the exit status of a stop.
///
/// The group kill goes first, while the leader is alive and unreaped, so the group identifier is
/// reserved. A kill program that ran has delivered the signal, or the group has no live member, so
/// there is no retry. A kill program that cannot start, or that a signal ends, leaves the group alive: the guard kills the
/// leader by its process number without reaping it, which keeps the identifier reserved, and
/// tries to start the program again with a growing wait, without limit. It neither exits nor
/// reaps until the program has run.
async fn kill_and_reap(child: &mut Child, program: &std::path::Path, group: u32) -> i32 {
    let mut backoff = KILL_BACKOFF_MS;
    while !kill_program_ran(program, group) {
        let _ = child.start_kill();
        tokio::time::sleep(Duration::from_millis(backoff)).await;
        backoff = (backoff * 2).min(KILL_BACKOFF_MAX_MS);
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(REAP_WAIT_SECONDS), child.wait()).await;
    EXIT_STOPPED
}

/// Sends `SIGKILL` to the group and returns whether the kill program ran to its own exit, whatever
/// its exit status was. A program that a signal ended may have sent nothing, so it has not run.
fn kill_program_ran(program: &std::path::Path, group: u32) -> bool {
    std::process::Command::new(program)
        .arg("-KILL")
        .arg("--")
        .arg(format!("-{group}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.code().is_some())
}

/// Runs the guard with the arguments that follow the program name, and returns its exit status.
///
/// The status is `2` for a bad argument, an unreadable or malformed lease, or a command that
/// cannot run, and `3` for a refusal to start or a stop by the guard. A harness that ends by
/// itself gives its own status, or `1` when a signal ended it.
pub fn main_with(args: &[String]) -> i32 {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(ArgError(message)) => {
            note(&message);
            return EXIT_USAGE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(failure) => {
            note(&format!("no runtime: {failure}"));
            return EXIT_USAGE;
        }
    };
    runtime.block_on(run(parsed))
}

/// Starts the harness under the lease and stops it at the lease bound.
///
/// The harness runs in a process group of its own, with the standard streams of the guard, so the
/// bridge lines pass through. Each tick reads the monotonic clock, the wall clock, and the boot
/// generation, and the decision functions say what to send. A `SIGTERM`, `SIGINT`, or `SIGHUP` to
/// the guard kills the group. Nothing here talks to the daemon.
pub async fn run(args: GuardArgs) -> i32 {
    let bytes = match std::fs::read(&args.lease) {
        Ok(bytes) => bytes,
        Err(failure) => {
            note(&format!("the lease cannot be read: {failure}"));
            return EXIT_USAGE;
        }
    };
    let lease: ExecutionLease = match strict_json::from_slice(&bytes, StrictMode::NoFloats) {
        Ok(lease) => lease,
        Err(reason) => {
            note(&format!("the lease is malformed: {reason}"));
            return EXIT_USAGE;
        }
    };
    let wall_start = wall_millis();
    let remaining_ms = match decide_start(
        &lease,
        wall_start,
        read_boot(args.boot_generation_file.as_ref()),
    ) {
        Ok(remaining_ms) => remaining_ms,
        Err(refusal) => {
            note(&format!("not started: {refusal}"));
            return EXIT_STOPPED;
        }
    };
    let (Ok(mut term), Ok(mut interrupt), Ok(mut hangup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    ) else {
        note("the signal handlers cannot be installed");
        return EXIT_USAGE;
    };
    let bound = Bound::new(&lease, args.drain_seconds, remaining_ms);
    let started = std::time::Instant::now();

    let mut child = match Command::new(&args.command[0])
        .args(&args.command[1..])
        .process_group(0)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(failure) => {
            note(&format!("the command cannot run: {failure}"));
            return EXIT_USAGE;
        }
    };
    let Some(group) = child.id() else {
        return EXIT_USAGE;
    };

    let kill_program = args
        .kill_program
        .clone()
        .unwrap_or_else(|| PathBuf::from(KILL_PROGRAM));
    let mut drain_sent = false;
    loop {
        let wait = next_wake_ms(&bound, drain_sent, millis(started.elapsed()));
        tokio::select! {
            status = child.wait() => {
                let code = status.ok().and_then(|status| status.code()).unwrap_or(1);
                kill_leftovers(&kill_program, group);
                return if drain_sent { EXIT_STOPPED } else { code };
            }
            _ = term.recv() => return kill_and_reap(&mut child, &kill_program, group).await,
            _ = interrupt.recv() => return kill_and_reap(&mut child, &kill_program, group).await,
            _ = hangup.recv() => return kill_and_reap(&mut child, &kill_program, group).await,
            () = tokio::time::sleep(Duration::from_millis(wait)) => {
                let elapsed = millis(started.elapsed());
                let wall = wall_millis();
                let sample = Sample {
                    elapsed_ms: elapsed,
                    wall_elapsed_ms: wall - wall_start,
                    boot_generation: read_boot(args.boot_generation_file.as_ref()),
                };
                match decide_tick(&bound, drain_sent, &sample) {
                    Decision::Continue => {}
                    Decision::Drain => {
                        drain_sent = true;
                        signal_group(&kill_program, group, "TERM");
                    }
                    Decision::Kill(why) => {
                        let code = kill_and_reap(&mut child, &kill_program, group).await;
                        note(&format!("stopped the harness: {why:?}"));
                        return code;
                    }
                }
            }
        }
    }
}
