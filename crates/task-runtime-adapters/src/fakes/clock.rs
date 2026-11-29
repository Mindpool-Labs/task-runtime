//! A trusted-time source whose readings a test sets.

use super::lock;
use crate::capabilities::{Capabilities, Capability};
use crate::reference::trusted_time::{check_reading, check_reanchor};
use crate::traits::{TimeReading, TrustedTime};
use async_trait::async_trait;
use std::sync::Mutex;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;

struct State {
    wall: Instant,
    monotonic_ms: u64,
    boot_generation: u64,
    anchor: Option<TimeReading>,
    accepted: Option<TimeReading>,
    high_water: Option<Instant>,
}

/// A clock whose wall, monotonic, and boot values a test sets.
///
/// Each reading passes the same check as the system clock. The first accepted reading is the
/// anchor, and the last accepted reading is the previous one. A refused reading moves neither.
pub struct TestClock {
    max_skew_ms: u64,
    state: Mutex<State>,
}

impl TestClock {
    /// Builds a clock at the given wall time, with monotonic count zero and boot generation one.
    pub fn new(wall: Instant, max_skew_ms: u64) -> Self {
        Self {
            max_skew_ms,
            state: Mutex::new(State {
                wall,
                monotonic_ms: 0,
                boot_generation: 1,
                anchor: None,
                accepted: None,
                high_water: None,
            }),
        }
    }

    /// Sets the wall time, the monotonic count, and the boot generation of the next reading.
    pub fn set(&self, wall: Instant, monotonic_ms: u64, boot_generation: u64) {
        let mut state = lock(&self.state);
        state.wall = wall;
        state.monotonic_ms = monotonic_ms;
        state.boot_generation = boot_generation;
    }
}

/// Returns the reading that the current values of the clock give.
fn reading_of(state: &State) -> TimeReading {
    TimeReading {
        instant: state.wall,
        monotonic_ms: state.monotonic_ms,
        boot_generation: state.boot_generation,
        boot_ref: "test-boot".to_owned(),
        trusted_time_ref: "test-clock/1".to_owned(),
    }
}

#[async_trait]
impl TrustedTime for TestClock {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::TrustedTime])
    }

    fn now(&self) -> Result<TimeReading, ReasonCode> {
        let mut state = lock(&self.state);
        let reading = reading_of(&state);
        check_reading(
            state.anchor.as_ref(),
            state.accepted.as_ref(),
            &reading,
            self.max_skew_ms,
        )?;
        if state.anchor.is_none() {
            state.anchor = Some(reading.clone());
        }
        state.accepted = Some(reading.clone());
        state.high_water = Some(reading.instant);
        Ok(reading)
    }

    /// Takes a new anchor from the current reading, on the same boot generation.
    ///
    /// A reading on another boot generation is refused, because a re-anchor does not clear a boot
    /// change.
    fn reanchor(&self) -> Result<TimeReading, ReasonCode> {
        let mut state = lock(&self.state);
        let reading = reading_of(&state);
        check_reanchor(
            state.anchor.as_ref(),
            state.accepted.as_ref(),
            state.high_water,
            &reading,
            self.max_skew_ms,
        )?;
        state.anchor = Some(reading.clone());
        state.accepted = Some(reading.clone());
        state.high_water = Some(reading.instant);
        Ok(reading)
    }
}
