//! Validated identifiers supplied by an input or output boundary.

use crate::reason::ReasonCode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// A validated identifier with a lowercase prefix and 128-bit hexadecimal body.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Id(String);

impl Id {
    /// Parses an identifier after checking its complete wire shape.
    pub fn parse(s: &str) -> Result<Self, ReasonCode> {
        if s.len() > 64 {
            return Err(ReasonCode::InputAmbiguous);
        }
        let Some((prefix, body)) = s.split_once('_') else {
            return Err(ReasonCode::InputAmbiguous);
        };
        if prefix.is_empty()
            || !prefix.bytes().all(|byte| byte.is_ascii_lowercase())
            || body.len() != 32
            || !body
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self(s.to_owned()))
    }

    /// Returns the identifier prefix.
    pub fn prefix(&self) -> &str {
        self.0
            .split_once('_')
            .expect("a validated identifier always contains a separator")
            .0
    }

    /// Returns the complete identifier wire value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for Id {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Id {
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
    fn accepted_prefixes_round_trip() {
        for prefix in [
            "task", "grant", "apr", "act", "att", "op", "clm", "rsv", "rcpt", "ctx", "plc", "prof",
            "acc", "adm", "lease", "pol", "req", "imp", "cred", "pre",
        ] {
            let text = format!("{prefix}_0123456789abcdef0123456789abcdef");
            let id = Id::parse(&text).expect("listed prefix must parse");
            assert_eq!(id.prefix(), prefix);
            assert_eq!(id.as_str(), text);
            assert_eq!(id.to_string(), text);
            assert_eq!(serde_json::to_string(&id).unwrap(), format!("\"{text}\""));
            assert_eq!(
                serde_json::from_str::<Id>(&format!("\"{text}\"")).unwrap(),
                id
            );
        }
    }

    #[test]
    fn malformed_identifiers_are_ambiguous() {
        let too_long = format!("{}_{:0>32}", "a".repeat(32), "0");
        assert_eq!(too_long.len(), 65);
        for text in [
            too_long.as_str(),
            "task_0123456789abcdef0123456789abcdeF",
            "0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(Id::parse(text), Err(ReasonCode::InputAmbiguous));
        }
    }
}
