//! The clock check that the system clock and the test clock share, and the system clock.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::{TimeReading, TrustedTime};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::OffsetDateTime;

/// The wire form of an instant with millisecond precision, in UTC.
const INSTANT_FORMAT: &[time::format_description::BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]+00:00");

/// The trusted-time reference of the system clock.
const SYSTEM_CLOCK_REF: &str = "system-clock/1";

/// Checks one clock reading against the first accepted reading and the reading before it.
///
/// The first reading always passes. A later reading is uncertain, and yields
/// `TRUSTED_TIME_UNCERTAIN`, in three cases:
///
/// - the boot generation differs from the anchor's;
/// - the monotonic count is below the previous reading's, or the wall clock is before it;
/// - the wall clock and the monotonic clock have moved apart since the anchor by more than
///   `max_skew_ms` milliseconds, in either direction.
///
/// Comparing against the anchor bounds the drift of many small steps, which would pass a check
/// against the previous reading alone. The anchor is held only in memory, so it does not survive a
/// restart of the process that holds it.
pub fn check_reading(
    anchor: Option<&TimeReading>,
    previous: Option<&TimeReading>,
    next: &TimeReading,
    max_skew_ms: u64,
) -> Result<(), ReasonCode> {
    let Some(anchor) = anchor else {
        return Ok(());
    };
    if anchor.boot_generation != next.boot_generation {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    if let Some(previous) = previous {
        if next.monotonic_ms < previous.monotonic_ms || next.instant < previous.instant {
            return Err(ReasonCode::TrustedTimeUncertain);
        }
    }
    let wall_elapsed = unix_millis(next.instant)? - unix_millis(anchor.instant)?;
    let monotonic_elapsed = i128::from(next.monotonic_ms) - i128::from(anchor.monotonic_ms);
    if (wall_elapsed - monotonic_elapsed).abs() > i128::from(max_skew_ms) {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    Ok(())
}

/// Checks a re-anchor candidate against the clock's history.
///
/// The candidate is refused, and the clock keeps its state, in four cases:
///
/// - the boot generation differs from the anchor's;
/// - the monotonic count is below the last accepted count;
/// - the wall clock is before the greatest accepted instant (the high-water mark);
/// - the signed drift against the anchor, `(wall - anchor wall) - (monotonic - anchor monotonic)`,
///   is below `-max_skew_ms`, which means the wall clock fell behind the elapsed monotonic time.
///
/// Only positive drift can be cleared, which is what a suspend produces.
pub(crate) fn check_reanchor(
    anchor: Option<&TimeReading>,
    previous: Option<&TimeReading>,
    high_water: Option<Instant>,
    next: &TimeReading,
    max_skew_ms: u64,
) -> Result<(), ReasonCode> {
    if let Some(anchor) = anchor {
        if anchor.boot_generation != next.boot_generation {
            return Err(ReasonCode::TrustedTimeUncertain);
        }
        let wall_elapsed = unix_millis(next.instant)? - unix_millis(anchor.instant)?;
        let monotonic_elapsed = i128::from(next.monotonic_ms) - i128::from(anchor.monotonic_ms);
        if wall_elapsed - monotonic_elapsed < -i128::from(max_skew_ms) {
            return Err(ReasonCode::TrustedTimeUncertain);
        }
    }
    if previous.is_some_and(|previous| next.monotonic_ms < previous.monotonic_ms) {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    if high_water.is_some_and(|high| next.instant < high) {
        return Err(ReasonCode::TrustedTimeUncertain);
    }
    Ok(())
}

/// Returns the whole milliseconds since the Unix epoch.
fn unix_millis(instant: Instant) -> Result<i128, ReasonCode> {
    let parsed = OffsetDateTime::parse(&instant.to_string(), &Rfc3339)
        .map_err(|_| ReasonCode::TrustedTimeUncertain)?;
    Ok(parsed.unix_timestamp_nanos() / 1_000_000)
}

/// The system clock. It reads the wall clock and a process-start monotonic count.
///
/// The boot identifier is read once, at construction. A host whose boot identifier cannot be
/// read gives no clock. The first accepted reading is the anchor. The anchor is kept only in
/// memory, so it does not survive a restart of the process.
pub struct SystemTrustedTime {
    max_skew_ms: u64,
    boot_generation: u64,
    boot_ref: String,
    #[cfg(not(target_os = "linux"))]
    started: std::time::Instant,
    #[cfg(target_os = "linux")]
    started: u64,
    state: Mutex<ClockState>,
}

#[derive(Default)]
struct ClockState {
    anchor: Option<TimeReading>,
    previous: Option<TimeReading>,
    high_water: Option<Instant>,
}

impl SystemTrustedTime {
    /// Builds the system clock with the given skew bound in milliseconds.
    pub fn new(max_skew_ms: u64) -> Result<Self, ReasonCode> {
        let boot_ref = read_boot_identifier()?;
        Ok(Self {
            max_skew_ms,
            boot_generation: boot_generation(&boot_ref),
            boot_ref,
            #[cfg(not(target_os = "linux"))]
            started: std::time::Instant::now(),
            #[cfg(target_os = "linux")]
            started: boot_ms()?,
            state: Mutex::new(ClockState::default()),
        })
    }
}

impl SystemTrustedTime {
    /// Reads both clocks. The caller holds the lock, so a reading and its place in the sequence
    /// are taken together.
    fn read(&self) -> Result<TimeReading, ReasonCode> {
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ReasonCode::TrustedTimeUncertain)?;
        Ok(TimeReading {
            instant: instant_from_duration(since_epoch)?,
            #[cfg(target_os = "linux")]
            monotonic_ms: boot_ms()?
                .checked_sub(self.started)
                .ok_or(ReasonCode::TrustedTimeUncertain)?,
            #[cfg(not(target_os = "linux"))]
            monotonic_ms: u64::try_from(self.started.elapsed().as_millis())
                .map_err(|_| ReasonCode::TrustedTimeUncertain)?,
            boot_generation: self.boot_generation,
            boot_ref: self.boot_ref.clone(),
            trusted_time_ref: SYSTEM_CLOCK_REF.to_owned(),
        })
    }
}

impl TrustedTime for SystemTrustedTime {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::TrustedTime])
    }

    fn now(&self) -> Result<TimeReading, ReasonCode> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let reading = self.read()?;
        check_reading(
            state.anchor.as_ref(),
            state.previous.as_ref(),
            &reading,
            self.max_skew_ms,
        )?;
        if state.anchor.is_none() {
            state.anchor = Some(reading.clone());
        }
        state.previous = Some(reading.clone());
        state.high_water = Some(reading.instant);
        Ok(reading)
    }

    /// Takes a new anchor from the current reading, on the same boot generation.
    ///
    /// A caller may re-anchor only after it has stopped all work that used the old readings. The
    /// re-anchor clears forward drift only. It is refused, and changes nothing, when the new
    /// reading is on another boot generation, when its monotonic count is below the last accepted
    /// count, when its wall clock is before the greatest accepted instant, or when the wall clock
    /// has fallen behind the elapsed monotonic time by more than the skew bound. The greatest
    /// accepted instant is held for the lifetime of the clock, and it does not survive a restart.
    fn reanchor(&self) -> Result<TimeReading, ReasonCode> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let reading = self.read()?;
        check_reanchor(
            state.anchor.as_ref(),
            state.previous.as_ref(),
            state.high_water,
            &reading,
            self.max_skew_ms,
        )?;
        state.anchor = Some(reading.clone());
        state.previous = Some(reading.clone());
        state.high_water = Some(reading.instant);
        Ok(reading)
    }
}

/// Converts a duration since the Unix epoch to an instant in the wire form.
fn instant_from_duration(since_epoch: Duration) -> Result<Instant, ReasonCode> {
    let nanos =
        i128::try_from(since_epoch.as_nanos()).map_err(|_| ReasonCode::TrustedTimeUncertain)?;
    let utc = OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| ReasonCode::TrustedTimeUncertain)?;
    let text = utc
        .format(INSTANT_FORMAT)
        .map_err(|_| ReasonCode::TrustedTimeUncertain)?;
    Instant::parse(&text)
}

/// Returns the boot generation of this host: the number that the system clock reports in each
/// reading. A program that runs beside the runtime, such as the guard, compares it with the boot
/// generation that a lease records. A host whose boot identifier cannot be read gives
/// `DEPENDENCY_UNAVAILABLE`.
pub fn system_boot_generation() -> Result<u64, ReasonCode> {
    read_boot_identifier().map(|boot_ref| boot_generation(&boot_ref))
}

/// Returns the first 8 bytes of the SHA-256 of the boot identifier, as a big-endian number,
/// masked to 53 bits.
fn boot_generation(boot_ref: &str) -> u64 {
    let digest = Sha256::digest(boot_ref.as_bytes());
    let mut first = [0_u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first) & ((1_u64 << 53) - 1)
}

#[cfg(target_os = "linux")]
fn read_boot_identifier() -> Result<String, ReasonCode> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| ReasonCode::DependencyUnavailable)?;
    non_empty(text)
}

#[cfg(target_os = "macos")]
fn read_boot_identifier() -> Result<String, ReasonCode> {
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.boottime"])
        .output()
        .map_err(|_| ReasonCode::DependencyUnavailable)?;
    if !output.status.success() {
        return Err(ReasonCode::DependencyUnavailable);
    }
    let text = String::from_utf8(output.stdout).map_err(|_| ReasonCode::DependencyUnavailable)?;
    non_empty(text)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_boot_identifier() -> Result<String, ReasonCode> {
    Err(ReasonCode::DependencyUnavailable)
}

/// Returns the trimmed text, or an unavailable dependency when nothing remains.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn non_empty(text: String) -> Result<String, ReasonCode> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        Err(ReasonCode::DependencyUnavailable)
    } else {
        Ok(trimmed.to_owned())
    }
}

#[cfg(target_os = "linux")]
fn boot_ms() -> Result<u64, ReasonCode> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    u64::try_from(i128::from(t.tv_sec) * 1000 + i128::from(t.tv_nsec) / 1_000_000)
        .map_err(|_| ReasonCode::TrustedTimeUncertain)
}
