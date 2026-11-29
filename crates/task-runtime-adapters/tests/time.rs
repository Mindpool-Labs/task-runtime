//! The clock rule and the system clock.

mod support;

use support::at;
use task_runtime_adapters::reference::trusted_time::check_reading;
use task_runtime_adapters::traits::TimeReading;
use task_runtime_core::reason::ReasonCode;

fn reading(wall: &str, monotonic_ms: u64, boot_generation: u64) -> TimeReading {
    TimeReading {
        instant: at(wall),
        monotonic_ms,
        boot_generation,
        boot_ref: "boot".to_owned(),
        trusted_time_ref: "system-clock/1".to_owned(),
    }
}

#[test]
fn check_reading_refuses_a_backward_wall_clock_a_backward_monotonic_clock_and_a_new_boot() {
    let anchor = reading("2026-10-12T12:00:00.000+00:00", 0, 1);
    assert_eq!(check_reading(None, None, &anchor, 1_000), Ok(()));

    let steady = reading("2026-10-12T12:00:01.000+00:00", 1_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&anchor), &steady, 1_000),
        Ok(())
    );

    let fast_monotonic = reading("2026-10-12T12:00:02.000+00:00", 4_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&anchor), &fast_monotonic, 1_000),
        Err(ReasonCode::TrustedTimeUncertain),
        "the wall clock falls behind the monotonic clock by more than the bound"
    );
    let at_bound = reading("2026-10-12T12:00:02.000+00:00", 3_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&anchor), &at_bound, 1_000),
        Ok(()),
        "a difference of exactly the bound passes"
    );

    let backward_wall = reading("2026-10-12T11:59:55.000+00:00", 5_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&anchor), &backward_wall, 1_000),
        Err(ReasonCode::TrustedTimeUncertain),
        "a backward wall clock is refused"
    );

    let previous = reading("2026-10-12T12:00:05.000+00:00", 5_000, 1);
    let backward_monotonic = reading("2026-10-12T12:00:05.500+00:00", 4_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&previous), &backward_monotonic, 1_000),
        Err(ReasonCode::TrustedTimeUncertain),
        "a monotonic count that goes down is refused"
    );

    let new_boot = reading("2026-10-12T12:00:01.000+00:00", 1_000, 2);
    assert_eq!(
        check_reading(Some(&anchor), Some(&anchor), &new_boot, 1_000),
        Err(ReasonCode::TrustedTimeUncertain),
        "a new boot generation is refused"
    );

    let forward_jump = reading("2026-10-12T12:00:30.000+00:00", 1_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&anchor), &forward_jump, 1_000),
        Err(ReasonCode::TrustedTimeUncertain),
        "a forward wall jump is refused"
    );
}

#[test]
fn check_reading_refuses_a_wall_clock_that_goes_back_within_the_bound() {
    let anchor = reading("2026-10-12T12:00:00.000+00:00", 0, 1);
    let previous = reading("2026-10-12T12:00:10.000+00:00", 10_000, 1);
    let back = reading("2026-10-12T12:00:09.000+00:00", 10_000, 1);
    assert_eq!(
        check_reading(Some(&anchor), Some(&previous), &back, 1_000),
        Err(ReasonCode::TrustedTimeUncertain),
        "the wall clock never moves back between two readings"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn two_threads_reading_a_steady_system_clock_never_see_uncertain_time() {
    use std::sync::Arc;
    use task_runtime_adapters::reference::trusted_time::SystemTrustedTime;
    use task_runtime_adapters::traits::TrustedTime;

    let clock = Arc::new(SystemTrustedTime::new(1_000).expect("the boot identifier is readable"));
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let clock = Arc::clone(&clock);
            std::thread::spawn(move || {
                for _ in 0..2_000 {
                    clock.now().expect("a steady clock reads as certain");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("the reading thread finished");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_system_clock_gives_two_readings_in_order() {
    use task_runtime_adapters::reference::trusted_time::SystemTrustedTime;
    use task_runtime_adapters::traits::TrustedTime;

    let clock = SystemTrustedTime::new(1_000).expect("the boot identifier is readable");
    let first = clock.now().expect("the first reading passes");
    let second = clock.now().expect("the second reading passes");
    assert!(first.instant <= second.instant);
    assert!(first.monotonic_ms <= second.monotonic_ms);
    assert_eq!(first.boot_generation, second.boot_generation);
    assert!(!first.boot_ref.is_empty());
    assert_eq!(first.trusted_time_ref, "system-clock/1");
    assert!(first.boot_generation < (1 << 53));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_exported_boot_generation_is_the_one_the_system_clock_reports() {
    use task_runtime_adapters::reference::trusted_time::{
        system_boot_generation, SystemTrustedTime,
    };
    use task_runtime_adapters::traits::TrustedTime;

    let clock = SystemTrustedTime::new(1_000).expect("the boot identifier is readable");
    let reading = clock.now().expect("the reading passes");
    assert_eq!(
        system_boot_generation().expect("the boot identifier is readable"),
        reading.boot_generation
    );
}
