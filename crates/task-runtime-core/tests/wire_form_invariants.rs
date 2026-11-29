//! Exhaustive checks on the two primitive wire forms that a digest is taken over.
//!
//! The in-module tests cover named spellings. These two sweep a whole input range, because a
//! single accepted byte at one position gives one value more than one wire spelling, and the
//! runtime rebuilds the approval binding from stored values and compares canonical bytes exactly.

use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;

/// Only `T` separates the date from the time. Any other byte there would give one instant a second
/// wire spelling that displays back as the `T` form.
#[test]
fn every_separator_byte_but_uppercase_t_is_ambiguous() {
    assert!(Instant::parse("2026-09-16T12:00:00.000+00:00").is_ok());
    for byte in 0u8..=127 {
        if byte == b'T' {
            continue;
        }
        let text = format!("2026-09-16{}12:00:00.000+00:00", byte as char);
        assert_eq!(
            Instant::parse(&text),
            Err(ReasonCode::InputAmbiguous),
            "byte {byte:#04x} was accepted as the date-time separator"
        );
    }
}

/// The gap is measured, not truncated. An instant that passed by less than a second is in the past,
/// so a caller reading `None` as expired cannot treat a lapsed grant, approval, or lease as live.
#[test]
fn a_backward_gap_under_one_second_has_no_duration() {
    let earlier = Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap();
    let later = Instant::parse("2026-09-16T12:00:00.500+00:00").unwrap();
    assert_eq!(later.seconds_until(earlier), None);
    assert_eq!(earlier.seconds_until(later), Some(0));
    assert_eq!(earlier.seconds_until(earlier), Some(0));
}
