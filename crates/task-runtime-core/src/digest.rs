//! SHA-256 digests with an explicit suite prefix.

use crate::reason::ReasonCode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as ShaDigest, Sha256};
use std::fmt;

/// A SHA-256 digest represented as lowercase hexadecimal.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest {
    hex: String,
}

impl Digest {
    /// Computes a SHA-256 digest for the supplied bytes.
    pub fn sha256(bytes: &[u8]) -> Self {
        Self {
            hex: hex::encode(Sha256::digest(bytes)),
        }
    }

    /// Parses the supported digest suite and its exact hexadecimal form.
    pub fn parse(s: &str) -> Result<Self, ReasonCode> {
        let Some((suite, value)) = s.split_once(':') else {
            return Err(ReasonCode::InputAmbiguous);
        };
        if suite != "sha-256" {
            return Err(ReasonCode::SchemaUnsupported);
        }
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self {
            hex: value.to_owned(),
        })
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sha-256:{}", self.hex)
    }
}

impl Serialize for Digest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Digest {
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
    fn sha256_and_parse_use_one_wire_form() {
        let digest = Digest::sha256(b"abc");
        assert_eq!(
            digest.to_string(),
            "sha-256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Digest::parse(&digest.to_string()).unwrap(), digest);
        assert_eq!(
            serde_json::from_str::<Digest>(&serde_json::to_string(&digest).unwrap()).unwrap(),
            digest
        );
    }

    #[test]
    fn bad_digest_forms_fail_with_the_defined_reason() {
        assert_eq!(
            Digest::parse(&format!("sha-256:{}", "A".repeat(64))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            Digest::parse(&format!("sha-256:{}", "a".repeat(63))),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            Digest::parse(&format!("sha-512:{}", "a".repeat(64))),
            Err(ReasonCode::SchemaUnsupported)
        );
    }
}
