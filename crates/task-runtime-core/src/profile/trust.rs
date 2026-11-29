//! Publisher trust-source loading and validation.

use super::parse::require_object;
use crate::digest::Digest;
use crate::reason::ReasonCode;
use crate::records::{bounded_string, bounded_vec};
use crate::strict_json::{from_slice, StrictMode};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

/// One publisher and its accepted Ed25519 public key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherKey {
    /// The publisher identity.
    pub publisher: String,
    /// The 32-byte public key as lowercase hexadecimal.
    pub ed25519_public_key_hex: String,
}

/// One loaded snapshot of publisher trust configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustSource {
    /// The trust-source identity.
    pub id: String,
    /// The trust-source version.
    pub version: u64,
    /// The digest of the exact loaded bytes.
    pub digest: Digest,
    /// The listed publisher keys.
    pub publishers: Vec<PublisherKey>,
}

/// Loads and validates one publisher trust-source snapshot.
pub fn load_trust_source(bytes: &[u8]) -> Result<TrustSource, ReasonCode> {
    let value: Value = from_slice(bytes, StrictMode::NoFloats)?;
    require_object(&value, &[])?;
    if let Some(publishers) = value.get("publishers").and_then(Value::as_array) {
        for publisher_key in publishers {
            require_object(publisher_key, &[])?;
        }
    }
    let wire: TrustSourceWire = from_slice(bytes, StrictMode::NoFloats)?;
    let mut owners = HashMap::new();
    for publisher_key in &wire.publishers {
        validate_public_key(&publisher_key.ed25519_public_key_hex)?;
        if let Some(owner) = owners.insert(
            publisher_key.ed25519_public_key_hex.as_str(),
            publisher_key.publisher.as_str(),
        ) {
            if owner != publisher_key.publisher {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
    }
    Ok(TrustSource {
        id: wire.id,
        version: wire.version,
        digest: Digest::sha256(bytes),
        publishers: wire
            .publishers
            .into_iter()
            .map(PublisherKey::from)
            .collect(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustSourceWire {
    #[serde(deserialize_with = "bounded_string")]
    id: String,
    version: u64,
    #[serde(deserialize_with = "bounded_vec")]
    publishers: Vec<PublisherKeyWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublisherKeyWire {
    #[serde(deserialize_with = "bounded_string")]
    publisher: String,
    #[serde(deserialize_with = "bounded_string")]
    ed25519_public_key_hex: String,
}

impl From<PublisherKeyWire> for PublisherKey {
    fn from(value: PublisherKeyWire) -> Self {
        Self {
            publisher: value.publisher,
            ed25519_public_key_hex: value.ed25519_public_key_hex,
        }
    }
}

/// Checks a public key text and returns the key.
///
/// The text must be exactly 64 lowercase hexadecimal characters. The point must have a canonical
/// `y` coordinate, must decode, must not be a weak key, and must lie in the prime-order subgroup.
/// Anything else is `INPUT_AMBIGUOUS`.
pub fn validate_public_key(value: &str) -> Result<VerifyingKey, ReasonCode> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let decoded = hex::decode(value).map_err(|_| ReasonCode::InputAmbiguous)?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|_| ReasonCode::InputAmbiguous)?;
    if !has_canonical_y(&bytes) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| ReasonCode::InputAmbiguous)?;
    if key.is_weak() || !key.to_edwards().is_torsion_free() {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(key)
}

fn has_canonical_y(bytes: &[u8; 32]) -> bool {
    const FIELD_MODULUS: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    let mut y = *bytes;
    y[31] &= 0x7f;
    for index in (0..32).rev() {
        if y[index] != FIELD_MODULUS[index] {
            return y[index] < FIELD_MODULUS[index];
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFERENCE: &[u8] = include_bytes!("../../../../fixtures/trust/reference-1.json");
    const SHARED: &[u8] = include_bytes!("../../../../fixtures/trust/shared-key.json");
    const SMALL_ORDER: &[u8] = include_bytes!("../../../../fixtures/trust/small-order-key.json");
    const ROTATED: &[u8] = include_bytes!("../../../../fixtures/trust/rotated-2.json");

    #[test]
    fn struct_positions_decode_only_from_objects() {
        assert_eq!(
            load_trust_source(br#"["reference-trust",1,[]]"#),
            Err(ReasonCode::InputAmbiguous)
        );
        let element = br#"{"id":"reference-trust","version":1,"publishers":[["reference-publisher","d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"]]}"#;
        assert_eq!(load_trust_source(element), Err(ReasonCode::InputAmbiguous));
        for fixture in [REFERENCE, ROTATED] {
            assert_eq!(
                load_trust_source(fixture).unwrap().digest,
                Digest::sha256(fixture)
            );
        }
    }

    #[test]
    fn trust_source_retains_the_exact_snapshot_digest() {
        let trust = load_trust_source(REFERENCE).unwrap();
        assert_eq!(trust.id, "reference-trust");
        assert_eq!(trust.version, 1);
        assert_eq!(trust.digest, Digest::sha256(REFERENCE));
        assert_eq!(trust.publishers.len(), 1);
    }

    #[test]
    fn shared_and_small_order_keys_are_ambiguous() {
        assert_eq!(load_trust_source(SHARED), Err(ReasonCode::InputAmbiguous));
        assert_eq!(
            load_trust_source(SMALL_ORDER),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn unknown_members_and_noncanonical_keys_are_refused() {
        let unknown = br#"{"id":"trust","version":1,"publishers":[],"extra":true}"#;
        assert_eq!(
            load_trust_source(unknown),
            Err(ReasonCode::UnknownSecurityField)
        );
        let noncanonical = br#"{"id":"trust","version":1,"publishers":[{"publisher":"publisher","ed25519_public_key_hex":"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"}]}"#;
        assert_eq!(
            load_trust_source(noncanonical),
            Err(ReasonCode::InputAmbiguous)
        );
    }
}
