//! RFC 9421 HTTP message signatures for the coordinator request profile.
//!
//! The profile signs five components in this order: `@method`, `@authority`, `@path`, `@query`,
//! and `content-digest`. It uses the Ed25519 algorithm and the tag `task-runtime-coordinator-v1`.
//! The signature window is at most 60 seconds, and the nonce is 16 to 128 characters from the
//! URL-safe alphabet. The signer and the verifier build the same signature base, so a change to
//! one of them fails the golden vector in the conformance kit.

use crate::base64::{standard_decode, standard_encode};
use crate::ed25519::{Signature, Signer, SigningKey, VerifyingKey};
use crate::reason::ReasonCode;
use sha2::{Digest as _, Sha256};

/// The tag that every coordinator signature carries.
pub const TAG: &str = "task-runtime-coordinator-v1";
/// The covered components, in the order the profile signs them.
const COVERED: &str = "(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\")";
/// The largest allowed difference between `expires` and `created`, in seconds.
pub const MAX_WINDOW_SECONDS: i64 = 60;
/// The label of the one signature that a request carries.
const LABEL: &str = "sig1";

/// The parameters of one signature: the key identifier, the window, and the nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureParams {
    keyid: String,
    created: i64,
    expires: i64,
    nonce: String,
}

impl SignatureParams {
    /// Builds the parameters. The window must be from 1 to 60 seconds, the key identifier must be
    /// from 1 to 128 characters of `A-Z`, `a-z`, `0-9`, `.`, `_`, and `-`, and the nonce must be
    /// from 16 to 128 characters of `A-Z`, `a-z`, `0-9`, `_`, and `-`.
    pub fn new(keyid: &str, created: i64, expires: i64, nonce: &str) -> Result<Self, ReasonCode> {
        let window = expires
            .checked_sub(created)
            .ok_or(ReasonCode::InputAmbiguous)?;
        if !(1..=MAX_WINDOW_SECONDS).contains(&window) || !valid_keyid(keyid) || !valid_nonce(nonce)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Self {
            keyid: keyid.to_owned(),
            created,
            expires,
            nonce: nonce.to_owned(),
        })
    }

    /// Returns the key identifier.
    pub fn keyid(&self) -> &str {
        &self.keyid
    }

    /// Returns the creation time, in Unix seconds.
    pub fn created(&self) -> i64 {
        self.created
    }

    /// Returns the expiry time, in Unix seconds.
    pub fn expires(&self) -> i64 {
        self.expires
    }

    /// Returns the nonce.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Returns the signature parameters text, without the label. It starts with the covered list.
    fn params_text(&self) -> String {
        format!(
            "{COVERED};alg=\"ed25519\";created={};expires={};keyid=\"{}\";nonce=\"{}\";tag=\"{TAG}\"",
            self.created, self.expires, self.keyid, self.nonce
        )
    }
}

fn valid_keyid(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_nonce(text: &str) -> bool {
    (16..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// The parts of one request that the signature covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestParts<'a> {
    /// The method. It must be an uppercase ASCII token, such as `GET` or `POST`.
    pub method: &'a str,
    /// The host name of the authority. It is written in lowercase in the base.
    pub authority: &'a str,
    /// The path, which starts with `/`.
    pub path: &'a str,
    /// The query text without the question mark, or `None` for no query.
    pub query: Option<&'a str>,
    /// The exact body bytes. An empty body is the empty slice.
    pub body: &'a [u8],
}

/// The header values that carry one signed request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedFields {
    /// The `Content-Digest` header value.
    pub content_digest: String,
    /// The `Signature-Input` header value.
    pub signature_input: String,
    /// The `Signature` header value.
    pub signature: String,
}

/// Returns the `Content-Digest` header value of a body: `sha-256=:<standard base64>:`.
pub fn content_digest(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    format!("sha-256=:{}:", standard_encode(digest.as_slice()))
}

/// Returns true when the method is a non-empty run of uppercase ASCII letters.
fn valid_method(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_uppercase())
}

/// Builds the signature base that both the signer and the verifier sign.
///
/// A method that is not an uppercase ASCII token is `INPUT_AMBIGUOUS`. It is never rewritten.
pub fn signature_base(
    parts: &RequestParts<'_>,
    digest: &str,
    params: &SignatureParams,
) -> Result<String, ReasonCode> {
    if !valid_method(parts.method) {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(format!(
        "\"@method\": {}\n\"@authority\": {}\n\"@path\": {}\n\"@query\": ?{}\n\"content-digest\": {}\n\"@signature-params\": {}",
        parts.method,
        parts.authority.to_ascii_lowercase(),
        parts.path,
        parts.query.unwrap_or(""),
        digest,
        params.params_text(),
    ))
}

/// Signs one request and returns its three header values.
pub fn sign(
    key: &SigningKey,
    parts: &RequestParts<'_>,
    params: &SignatureParams,
) -> Result<SignedFields, ReasonCode> {
    let digest = content_digest(parts.body);
    let base = signature_base(parts, &digest, params)?;
    let signature = key.sign(base.as_bytes()).to_bytes();
    Ok(SignedFields {
        content_digest: digest,
        signature_input: format!("{LABEL}={}", params.params_text()),
        signature: format!("{LABEL}=:{}:", standard_encode(&signature)),
    })
}

/// Verifies the signed fields of one request at the given Unix time.
///
/// The check passes only when the digest matches the body, the parameters are in the profile
/// form with the profile tag, the time is inside the window, and the signature verifies over the
/// rebuilt base. Every failure is `CoordinatorAuthRejected`.
pub fn verify(
    key: &VerifyingKey,
    parts: &RequestParts<'_>,
    fields: &SignedFields,
    now: i64,
) -> Result<SignatureParams, ReasonCode> {
    let rejected = ReasonCode::CoordinatorAuthRejected;
    if fields.content_digest != content_digest(parts.body) {
        return Err(rejected);
    }
    let params = parse_input(&fields.signature_input).ok_or(rejected)?;
    if now < params.created() || now >= params.expires() {
        return Err(rejected);
    }
    let base = signature_base(parts, &fields.content_digest, &params).map_err(|_| rejected)?;
    let encoded = fields
        .signature
        .strip_prefix("sig1=:")
        .and_then(|rest| rest.strip_suffix(':'))
        .ok_or(rejected)?;
    let bytes = standard_decode(encoded).map_err(|_| rejected)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| rejected)?;
    key.verify_strict(base.as_bytes(), &signature)
        .map_err(|_| rejected)?;
    Ok(params)
}

/// Reads a `Signature-Input` value that has exactly the profile form.
fn parse_input(text: &str) -> Option<SignatureParams> {
    let rest = text.strip_prefix(&format!("{LABEL}="))?;
    let rest = rest.strip_prefix(COVERED)?.strip_prefix(';')?;
    let members: Vec<&str> = rest.split(';').collect();
    let [alg, created, expires, keyid, nonce, tag] = members.as_slice() else {
        return None;
    };
    if *alg != "alg=\"ed25519\"" || *tag != format!("tag=\"{TAG}\"") {
        return None;
    }
    let created_text = created.strip_prefix("created=")?;
    let expires_text = expires.strip_prefix("expires=")?;
    let created_value: i64 = created_text.parse().ok()?;
    let expires_value: i64 = expires_text.parse().ok()?;
    if created_value.to_string() != created_text || expires_value.to_string() != expires_text {
        return None;
    }
    let keyid = keyid.strip_prefix("keyid=\"")?.strip_suffix('"')?;
    let nonce = nonce.strip_prefix("nonce=\"")?.strip_suffix('"')?;
    SignatureParams::new(keyid, created_value, expires_value, nonce).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn parts(body: &[u8]) -> RequestParts<'_> {
        RequestParts {
            method: "POST",
            authority: "Coordinator.Example",
            path: "/v1/coordination/approval-requests",
            query: None,
            body,
        }
    }

    #[test]
    fn the_signature_base_has_the_profile_lines_in_order() {
        let params =
            SignatureParams::new("kid-1", 1_700_000_000, 1_700_000_060, "abcdefghijklmnop")
                .unwrap();
        let body = b"{}";
        let digest = content_digest(body);
        let base = signature_base(&parts(body), &digest, &params).unwrap();
        let expected = format!(
            "\"@method\": POST\n\"@authority\": coordinator.example\n\"@path\": /v1/coordination/approval-requests\n\"@query\": ?\n\"content-digest\": {digest}\n\"@signature-params\": {COVERED};alg=\"ed25519\";created=1700000000;expires=1700000060;keyid=\"kid-1\";nonce=\"abcdefghijklmnop\";tag=\"{TAG}\""
        );
        assert_eq!(base, expected);
    }

    #[test]
    fn a_signed_request_verifies_and_a_tampered_one_does_not() {
        let signing = key();
        let params = SignatureParams::new("kid-1", 100, 160, "abcdefghijklmnop").unwrap();
        let body = b"{\"unit_id\":\"u-1\"}";
        let fields = sign(&signing, &parts(body), &params).unwrap();
        let verifying = signing.verifying_key();
        assert_eq!(
            verify(&verifying, &parts(body), &fields, 120).unwrap(),
            params
        );
        assert!(verify(&verifying, &parts(b"{}"), &fields, 120).is_err());
        let other_path = RequestParts {
            path: "/v1/coordination/grant-requests",
            ..parts(body)
        };
        assert!(verify(&verifying, &other_path, &fields, 120).is_err());
    }

    #[test]
    fn the_window_is_enforced_at_both_ends() {
        let signing = key();
        let params = SignatureParams::new("kid-1", 100, 160, "abcdefghijklmnop").unwrap();
        let fields = sign(&signing, &parts(b""), &params).unwrap();
        let verifying = signing.verifying_key();
        assert!(verify(&verifying, &parts(b""), &fields, 99).is_err());
        assert!(verify(&verifying, &parts(b""), &fields, 160).is_err());
        assert!(verify(&verifying, &parts(b""), &fields, 159).is_ok());
    }

    #[test]
    fn parameters_outside_the_profile_are_refused() {
        assert!(SignatureParams::new("kid-1", 100, 100, "abcdefghijklmnop").is_err());
        assert!(SignatureParams::new("kid-1", 100, 161, "abcdefghijklmnop").is_err());
        assert!(SignatureParams::new("", 100, 160, "abcdefghijklmnop").is_err());
        assert!(SignatureParams::new("kid 1", 100, 160, "abcdefghijklmnop").is_err());
        assert!(SignatureParams::new("kid-1", 100, 160, "short").is_err());
        assert!(SignatureParams::new("kid-1", 100, 160, "abcdefghijklmnop+").is_err());
    }

    #[test]
    fn a_foreign_tag_or_algorithm_is_refused() {
        let signing = key();
        let params = SignatureParams::new("kid-1", 100, 160, "abcdefghijklmnop").unwrap();
        let fields = sign(&signing, &parts(b""), &params).unwrap();
        let retagged = SignedFields {
            signature_input: fields.signature_input.replace(TAG, "other-tag"),
            ..fields.clone()
        };
        assert!(verify(&signing.verifying_key(), &parts(b""), &retagged, 120).is_err());
        let realg = SignedFields {
            signature_input: fields.signature_input.replace("ed25519", "rsa-pss"),
            ..fields
        };
        assert!(verify(&signing.verifying_key(), &parts(b""), &realg, 120).is_err());
    }

    #[test]
    fn a_method_that_is_not_uppercase_is_refused_not_rewritten() {
        let signing = key();
        let params = SignatureParams::new("kid-1", 100, 160, "abcdefghijklmnop").unwrap();
        for method in ["post", "Post", "", "PO ST"] {
            let lowered = RequestParts {
                method,
                ..parts(b"")
            };
            assert!(signature_base(&lowered, &content_digest(b""), &params).is_err());
            assert!(sign(&signing, &lowered, &params).is_err());
        }
        let fields = sign(&signing, &parts(b""), &params).unwrap();
        let lowered = RequestParts {
            method: "post",
            ..parts(b"")
        };
        assert!(verify(&signing.verifying_key(), &lowered, &fields, 120).is_err());
    }

    #[test]
    fn a_non_canonical_signature_is_refused_by_the_strict_check() {
        let signing = key();
        let params = SignatureParams::new("kid-1", 100, 160, "abcdefghijklmnop").unwrap();
        let fields = sign(&signing, &parts(b""), &params).unwrap();
        let encoded = fields
            .signature
            .strip_prefix("sig1=:")
            .and_then(|rest| rest.strip_suffix(':'))
            .unwrap();
        let mut bytes = standard_decode(encoded).unwrap();
        // The scalar part of an Ed25519 signature is little-endian. Adding the group order gives an
        // encoding that is not canonical, which the strict check refuses.
        let order: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for index in 0..32 {
            let sum = u16::from(bytes[32 + index]) + u16::from(order[index]) + carry;
            bytes[32 + index] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        let tampered = SignedFields {
            signature: format!("sig1=:{}:", standard_encode(&bytes)),
            ..fields
        };
        assert!(verify(&signing.verifying_key(), &parts(b""), &tampered, 120).is_err());
    }
}
