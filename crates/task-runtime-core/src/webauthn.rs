//! Offline verification of a WebAuthn assertion over a canonical statement.
//!
//! A credential signs one statement with a WebAuthn `get` ceremony. The verifier checks the
//! client data (type, challenge, origin, and cross-origin flag), the authenticator data (RP
//! identifier hash, the user-present and user-verified flags, and a sign counter that rises), and
//! the signature over `authenticatorData || SHA-256(clientDataJSON)`. Ed25519 and ES256 are
//! supported. ES256 accepts only the ASN.1 DER signature form and the uncompressed P-256 point.
//! The verifier reads no network state, so a caller can check an assertion offline.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use sha2::{Digest as _, Sha256};

use crate::reason::ReasonCode;

/// The minimum length of authenticator data: the RP hash, the flags, and the counter.
const MIN_AUTHENTICATOR_DATA: usize = 37;
/// The user-present flag.
const FLAG_USER_PRESENT: u8 = 0x01;
/// The user-verified flag.
const FLAG_USER_VERIFIED: u8 = 0x04;
/// The length of an uncompressed SEC1 P-256 point: the 0x04 tag, then X and Y.
const UNCOMPRESSED_POINT_LENGTH: usize = 65;
/// The tag byte of an uncompressed SEC1 point.
const UNCOMPRESSED_TAG: u8 = 0x04;

/// A public key of a credential, with its algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialKey {
    /// An Ed25519 key, given as its 32 bytes.
    Ed25519(VerifyingKey),
    /// A P-256 key for ES256, given as its uncompressed SEC1 point (65 bytes, leading 0x04).
    Es256(Vec<u8>),
}

impl CredentialKey {
    /// Reads an Ed25519 key of exactly 32 bytes.
    pub fn ed25519(bytes: &[u8]) -> Result<Self, ReasonCode> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| ReasonCode::CredentialUntrusted)?;
        VerifyingKey::from_bytes(&array)
            .map(Self::Ed25519)
            .map_err(|_| ReasonCode::CredentialUntrusted)
    }

    /// Reads a P-256 point in uncompressed SEC1 form. A compressed point is refused.
    pub fn es256(bytes: &[u8]) -> Result<Self, ReasonCode> {
        match bytes {
            [UNCOMPRESSED_TAG, ..] if bytes.len() == UNCOMPRESSED_POINT_LENGTH => {
                Ok(Self::Es256(bytes.to_vec()))
            }
            _ => Err(ReasonCode::CredentialUntrusted),
        }
    }
}

/// The values that an assertion must carry for this ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expectation<'a> {
    /// The relying party identifier, which is a host name.
    pub rp_id: &'a str,
    /// The origin that the ceremony ran at, for example `https://relying-party.example`.
    pub origin: &'a str,
    /// The challenge: the base64url text of the statement digest.
    pub challenge: &'a str,
}

/// One assertion as the authenticator returned it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assertion<'a> {
    /// The exact client data JSON bytes.
    pub client_data_json: &'a [u8],
    /// The exact authenticator data bytes.
    pub authenticator_data: &'a [u8],
    /// The signature. ES256 accepts only the ASN.1 DER form.
    pub signature: &'a [u8],
}

/// Verifies one assertion and returns the new sign counter.
///
/// `prior_sign_count` is the counter that the credential last stored. When either the stored or
/// the new counter is above zero, the new counter must be above the stored one. Every failure is
/// `STATEMENT_INVALID`.
pub fn verify_assertion(
    key: &CredentialKey,
    expectation: &Expectation<'_>,
    assertion: &Assertion<'_>,
    prior_sign_count: u32,
) -> Result<u32, ReasonCode> {
    let invalid = ReasonCode::StatementInvalid;
    check_client_data(assertion.client_data_json, expectation).ok_or(invalid)?;
    let data = assertion.authenticator_data;
    if data.len() < MIN_AUTHENTICATOR_DATA {
        return Err(invalid);
    }
    let rp_hash = Sha256::digest(expectation.rp_id.as_bytes());
    if data[..32] != rp_hash[..] {
        return Err(invalid);
    }
    let flags = data[32];
    if flags & FLAG_USER_PRESENT == 0 || flags & FLAG_USER_VERIFIED == 0 {
        return Err(invalid);
    }
    let counter = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    if (prior_sign_count > 0 || counter > 0) && counter <= prior_sign_count {
        return Err(invalid);
    }
    let client_hash = Sha256::digest(assertion.client_data_json);
    let mut signed = Vec::with_capacity(data.len() + client_hash.len());
    signed.extend_from_slice(data);
    signed.extend_from_slice(&client_hash);
    match key {
        CredentialKey::Ed25519(verifying) => {
            let signature = EdSignature::from_slice(assertion.signature).map_err(|_| invalid)?;
            verifying
                .verify_strict(&signed, &signature)
                .map_err(|_| invalid)?;
        }
        CredentialKey::Es256(point) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
                .verify(&signed, assertion.signature)
                .map_err(|_| invalid)?;
        }
    }
    Ok(counter)
}

/// Checks the type, challenge, origin, and cross-origin flag in the client data JSON.
///
/// A `crossOrigin` value of `true` is refused, and so is any value that is not a boolean.
fn check_client_data(bytes: &[u8], expectation: &Expectation<'_>) -> Option<()> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let kind = value.get("type")?.as_str()?;
    let challenge = value.get("challenge")?.as_str()?;
    let origin = value.get("origin")?.as_str()?;
    let cross_origin_ok = match value.get("crossOrigin") {
        None => true,
        Some(flag) => flag.as_bool() == Some(false),
    };
    (cross_origin_ok
        && kind == "webauthn.get"
        && challenge == expectation.challenge
        && origin == expectation.origin)
        .then_some(())
}

/// Refuses a credential that its own person accepts.
///
/// The accepting subject must differ from the person subject for the same identity source. A
/// credential that one person accepts for that person is refused as `CREDENTIAL_UNACCEPTED`.
pub fn check_self_acceptance(
    person_subject: &str,
    accepted_by_subject: &str,
) -> Result<(), ReasonCode> {
    if person_subject == accepted_by_subject {
        Err(ReasonCode::CredentialUnaccepted)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    const ORIGIN: &str = "https://relying-party.example";
    const RP: &str = "relying-party.example";

    fn client_data(challenge: &str, kind: &str) -> Vec<u8> {
        format!(
            "{{\"type\":\"{kind}\",\"challenge\":\"{challenge}\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":false}}"
        )
        .into_bytes()
    }

    fn authenticator_data(counter: u32, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(RP.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    fn sign_ed25519(key: &SigningKey, auth: &[u8], client: &[u8]) -> Vec<u8> {
        let mut signed = auth.to_vec();
        signed.extend_from_slice(&Sha256::digest(client));
        key.sign(&signed).to_bytes().to_vec()
    }

    fn expectation() -> Expectation<'static> {
        Expectation {
            rp_id: RP,
            origin: ORIGIN,
            challenge: "chal-1",
        }
    }

    #[test]
    fn a_valid_ed25519_assertion_verifies_and_returns_its_counter() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let key = CredentialKey::ed25519(signing.verifying_key().as_bytes()).unwrap();
        let client = client_data("chal-1", "webauthn.get");
        let auth = authenticator_data(5, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        let signature = sign_ed25519(&signing, &auth, &client);
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &auth,
            signature: &signature,
        };
        assert_eq!(verify_assertion(&key, &expectation(), &assertion, 4), Ok(5));
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 5),
            Err(ReasonCode::StatementInvalid)
        );
    }

    #[test]
    fn a_wrong_challenge_origin_type_or_rp_is_refused() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let key = CredentialKey::ed25519(signing.verifying_key().as_bytes()).unwrap();
        let auth = authenticator_data(1, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        let good = client_data("chal-1", "webauthn.get");
        let signature = sign_ed25519(&signing, &auth, &good);
        let check = |expectation: Expectation<'_>, client: &[u8]| {
            let assertion = Assertion {
                client_data_json: client,
                authenticator_data: &auth,
                signature: &signature,
            };
            verify_assertion(&key, &expectation, &assertion, 0)
        };
        let ok = expectation();
        assert!(check(ok, &good).is_ok());
        let other_challenge = Expectation {
            challenge: "chal-2",
            ..ok
        };
        assert!(check(other_challenge, &good).is_err());
        let other_origin = Expectation {
            origin: "https://evil.example",
            ..ok
        };
        assert!(check(other_origin, &good).is_err());
        let other_rp = Expectation {
            rp_id: "evil.example",
            ..ok
        };
        assert!(check(other_rp, &good).is_err());
        let wrong_type = client_data("chal-1", "webauthn.create");
        assert!(check(ok, &wrong_type).is_err());
    }

    #[test]
    fn a_cross_origin_ceremony_is_refused() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let key = CredentialKey::ed25519(signing.verifying_key().as_bytes()).unwrap();
        let auth = authenticator_data(1, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        let cross = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"chal-1\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":true}}"
        )
        .into_bytes();
        let signature = sign_ed25519(&signing, &auth, &cross);
        let assertion = Assertion {
            client_data_json: &cross,
            authenticator_data: &auth,
            signature: &signature,
        };
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 0),
            Err(ReasonCode::StatementInvalid)
        );
        let not_a_flag = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"chal-1\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":\"no\"}}"
        )
        .into_bytes();
        let signature = sign_ed25519(&signing, &auth, &not_a_flag);
        let assertion = Assertion {
            client_data_json: &not_a_flag,
            authenticator_data: &auth,
            signature: &signature,
        };
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 0),
            Err(ReasonCode::StatementInvalid)
        );
    }

    #[test]
    fn missing_user_flags_and_a_tampered_signature_are_refused() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let key = CredentialKey::ed25519(signing.verifying_key().as_bytes()).unwrap();
        let client = client_data("chal-1", "webauthn.get");
        let no_verify = authenticator_data(1, FLAG_USER_PRESENT);
        let signature = sign_ed25519(&signing, &no_verify, &client);
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &no_verify,
            signature: &signature,
        };
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 0),
            Err(ReasonCode::StatementInvalid)
        );
        let auth = authenticator_data(1, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        let mut bad = sign_ed25519(&signing, &auth, &client);
        bad[0] ^= 1;
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &auth,
            signature: &bad,
        };
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 0),
            Err(ReasonCode::StatementInvalid)
        );
    }

    #[test]
    fn a_zero_counter_is_allowed_only_when_nothing_was_stored() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let key = CredentialKey::ed25519(signing.verifying_key().as_bytes()).unwrap();
        let client = client_data("chal-1", "webauthn.get");
        let auth = authenticator_data(0, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        let signature = sign_ed25519(&signing, &auth, &client);
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &auth,
            signature: &signature,
        };
        assert_eq!(verify_assertion(&key, &expectation(), &assertion, 0), Ok(0));
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 3),
            Err(ReasonCode::StatementInvalid)
        );
    }

    fn p256_pair() -> (EcdsaKeyPair, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let public = pair.public_key().as_ref().to_vec();
        (pair, public)
    }

    #[test]
    fn a_valid_es256_assertion_verifies_only_in_der_form() {
        let (pair, public) = p256_pair();
        let rng = SystemRandom::new();
        let key = CredentialKey::es256(&public).unwrap();
        let client = client_data("chal-1", "webauthn.get");
        let auth = authenticator_data(2, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let der = pair.sign(&rng, &signed).unwrap();
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &auth,
            signature: der.as_ref(),
        };
        assert_eq!(verify_assertion(&key, &expectation(), &assertion, 1), Ok(2));
        let raw = &der.as_ref()[der.as_ref().len() - 64..];
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &auth,
            signature: raw,
        };
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 1),
            Err(ReasonCode::StatementInvalid)
        );
        let mut bad = der.as_ref().to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let assertion = Assertion {
            client_data_json: &client,
            authenticator_data: &auth,
            signature: &bad,
        };
        assert_eq!(
            verify_assertion(&key, &expectation(), &assertion, 1),
            Err(ReasonCode::StatementInvalid)
        );
    }

    #[test]
    fn a_self_accepted_credential_is_refused() {
        assert_eq!(
            check_self_acceptance("person-1", "person-1"),
            Err(ReasonCode::CredentialUnaccepted)
        );
        assert!(check_self_acceptance("person-1", "admin-1").is_ok());
    }

    #[test]
    fn a_key_of_the_wrong_length_or_form_is_untrusted() {
        assert_eq!(
            CredentialKey::ed25519(&[0u8; 31]),
            Err(ReasonCode::CredentialUntrusted)
        );
        assert_eq!(
            CredentialKey::es256(&[4u8; 10]),
            Err(ReasonCode::CredentialUntrusted)
        );
        let (_, public) = p256_pair();
        assert!(CredentialKey::es256(&public).is_ok());
        let compressed = [&[0x02u8][..], &public[1..33]].concat();
        assert_eq!(
            CredentialKey::es256(&compressed),
            Err(ReasonCode::CredentialUntrusted)
        );
    }
}
