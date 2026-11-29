//! Schema version parsing and compatibility checks.

use crate::reason::ReasonCode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// A major and minor schema version.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SchemaVersion {
    /// The compatibility-breaking version component.
    pub major: u16,
    /// The backward-compatible version component.
    pub minor: u16,
}

impl SchemaVersion {
    /// Parses two decimal components separated by one dot.
    pub fn parse(s: &str) -> Result<Self, ReasonCode> {
        let Some((major, minor)) = s.split_once('.') else {
            return Err(ReasonCode::InputAmbiguous);
        };
        if major.is_empty()
            || minor.is_empty()
            || major.len() > 5
            || minor.len() > 5
            || (major.len() > 1 && major.starts_with('0'))
            || (minor.len() > 1 && minor.starts_with('0'))
            || major.contains('.')
            || minor.contains('.')
            || !major.bytes().all(|byte| byte.is_ascii_digit())
            || !minor.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self {
            major: major.parse().map_err(|_| ReasonCode::InputAmbiguous)?,
            minor: minor.parse().map_err(|_| ReasonCode::InputAmbiguous)?,
        })
    }

    /// Checks whether a reader can accept this version.
    pub fn accepts(&self, reader_major: u16, _reader_minor: u16) -> Result<(), ReasonCode> {
        if self.major == reader_major {
            Ok(())
        } else {
            Err(ReasonCode::SchemaUnsupported)
        }
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

impl Serialize for SchemaVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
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
    use crate::instant::Instant;
    use crate::reason::ReasonCode;

    #[test]
    fn compatible_minor_is_accepted() {
        let reader = SchemaVersion::parse("1.0").unwrap();
        assert_eq!(reader.to_string(), "1.0");
        assert_eq!(
            SchemaVersion::parse("1.3")
                .unwrap()
                .accepts(reader.major, reader.minor),
            Ok(())
        );
        assert_eq!(
            SchemaVersion::parse("2.0")
                .unwrap()
                .accepts(reader.major, reader.minor),
            Err(ReasonCode::SchemaUnsupported)
        );
    }

    #[test]
    fn padded_or_oversized_components_are_ambiguous() {
        for text in ["01.0", "1.00", "00000.0", "1.00000", "000000.0", "1.000000"] {
            assert_eq!(SchemaVersion::parse(text), Err(ReasonCode::InputAmbiguous));
        }
    }

    #[test]
    fn serde_uses_the_exact_wire_forms() {
        let instant = Instant::parse("2026-09-16T12:00:00.000+00:00").unwrap();
        assert_eq!(
            serde_json::to_string(&instant).unwrap(),
            format!("\"{instant}\"")
        );
        for separator in [' ', 't', '\0'] {
            let wire = format!("2026-09-16{separator}12:00:00.000+00:00");
            let json = serde_json::to_string(&wire).unwrap();
            assert!(serde_json::from_str::<Instant>(&json).is_err());
        }

        let version = SchemaVersion::parse("1.0").unwrap();
        assert_eq!(serde_json::to_string(&version).unwrap(), "\"1.0\"");
        for text in ["01.0", "1.00", "00000.0", "1.00000", "000000.0", "1.000000"] {
            let json = format!("\"{text}\"");
            assert!(serde_json::from_str::<SchemaVersion>(&json).is_err());
        }
    }
}
