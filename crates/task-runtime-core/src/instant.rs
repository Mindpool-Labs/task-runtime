//! UTC instants with one accepted wire representation.

use crate::reason::ReasonCode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Duration, OffsetDateTime};

const DISPLAY_FORMAT: &[time::format_description::BorrowedFormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]+00:00");

/// A UTC instant with millisecond precision.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Instant(OffsetDateTime);

impl Instant {
    /// Parses the exact RFC 3339 UTC millisecond form used by runtime records.
    pub fn parse(s: &str) -> Result<Self, ReasonCode> {
        let bytes = s.as_bytes();
        if bytes.len() != 29
            || bytes.get(10) != Some(&b'T')
            || bytes.get(19) != Some(&b'.')
            || !bytes[20..23].iter().all(u8::is_ascii_digit)
            || !s.ends_with("+00:00")
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        let parsed = OffsetDateTime::parse(s, &Rfc3339).map_err(|_| ReasonCode::InputAmbiguous)?;
        if parsed.offset() != time::UtcOffset::UTC {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self(parsed))
    }

    /// Returns an instant the given whole number of seconds later.
    pub fn plus_seconds(self, seconds: u64) -> Self {
        let bounded = i64::try_from(seconds).unwrap_or(i64::MAX);
        Self(self.0.saturating_add(Duration::seconds(bounded)))
    }

    /// Milliseconds since the Unix epoch, or zero before that epoch.
    pub fn unix_ms(self) -> u64 {
        u64::try_from(self.0.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
    }
    /// Returns the whole seconds since the Unix epoch, rounded down.
    pub fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }

    pub(crate) fn milliseconds_until(self, later: Self) -> Option<u64> {
        u64::try_from((later.0 - self.0).whole_milliseconds()).ok()
    }
    /// Returns the whole seconds until a later instant.
    pub fn seconds_until(self, later: Self) -> Option<u64> {
        if later < self {
            return None;
        }
        let seconds = (later.0 - self.0).whole_seconds();
        u64::try_from(seconds).ok()
    }
}

impl fmt::Display for Instant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.0.format(DISPLAY_FORMAT).map_err(|_| fmt::Error)?;
        formatter.write_str(&value)
    }
}

impl Serialize for Instant {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Instant {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;

    #[test]
    fn exact_utc_millisecond_form_round_trips() {
        let instant = Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap();
        assert_eq!(instant.to_string(), "2026-09-16T12:00:00.000+00:00");
        assert_eq!(
            instant.plus_seconds(7).to_string(),
            "2026-09-16T12:00:07.000+00:00"
        );
        assert_eq!(instant.seconds_until(instant.plus_seconds(7)), Some(7));
        assert_eq!(instant.plus_seconds(7).seconds_until(instant), None);
    }

    #[test]
    fn alternate_timestamp_forms_are_ambiguous() {
        for text in [
            "2026-09-16T12:00:00.000Z",
            "2026-09-16T12:00:00+00:00",
            "2026-09-16T12:00:00.00+00:00",
            "2026-09-16T12:00:00.0000+00:00",
            "2026-09-16T12:00:00.000+01:00",
        ] {
            assert_eq!(Instant::parse(text), Err(ReasonCode::InputAmbiguous));
        }
    }

    #[test]
    fn subsecond_backward_gap_is_expired() {
        let later = Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap();
        let earlier = Instant::parse("2026-09-16T12:00:00.500+00:00").unwrap();
        assert_eq!(earlier.seconds_until(later), None);
    }

    #[test]
    fn alternate_date_time_separators_are_ambiguous() {
        for separator in [' ', 't', '\0'] {
            let text = format!("2026-09-16{separator}12:00:00.000+00:00");
            assert_eq!(Instant::parse(&text), Err(ReasonCode::InputAmbiguous));
        }
    }
}
