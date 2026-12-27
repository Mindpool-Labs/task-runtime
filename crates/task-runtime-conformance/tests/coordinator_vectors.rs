//! Golden vectors of the coordinator profile.
//!
//! The request signature and its digest were checked outside this workspace. The digest was
//! recomputed with a SHA-256 tool, and the Ed25519 signature was verified with OpenSSL over the
//! signature base that was written by hand. The grant challenge was recomputed the same way from
//! the canonical statement bytes. A change to the signer, the base builder, or the canonical
//! form fails one of these vectors.

use task_runtime_core::canonical;
use task_runtime_core::coordinator::{
    statement_challenge, GrantDecisionStatementV1, StatementDecision,
};
use task_runtime_core::ed25519::SigningKey;
use task_runtime_core::rfc9421::{sign, verify, RequestParts, SignatureParams, SignedFields};

const PUBLIC_KEY: [u8; 32] = [
    234, 74, 108, 99, 226, 156, 82, 10, 190, 245, 80, 123, 19, 46, 197, 249, 149, 71, 118, 174,
    190, 190, 123, 146, 66, 30, 234, 105, 20, 70, 210, 44,
];
const CONTENT_DIGEST: &str = "sha-256=:AVq9f1zFei3ZS3WQ8ErYCEJzkF7jPsXOvq5iJ2qX+GI=:";
const SIGNATURE_INPUT: &str = "sig1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");alg=\"ed25519\";created=1700000000;expires=1700000060;keyid=\"kid-1\";nonce=\"abcdefghijklmnop\";tag=\"task-runtime-coordinator-v1\"";
const SIGNATURE: &str = "sig1=:1+jnTkVObJoVk1HTVaC0ILTICETqO+GRCwYZqBrJxMQGVmp/35haCaZQguYuRCwAPc9MBzQZOn0B+9ObKorpAw==:";
const GRANT_JSON: &str = "{\"decision\":\"reject\",\"grant_request_id\":\"grant-1\",\"statement_kind\":\"GrantDecisionStatementV1\",\"tenant_id\":\"org-1\",\"unit_id\":\"unit-1\",\"valid_until\":null}";
const GRANT_CHALLENGE: &str = "eKR1LBGTkyqv6I_2U0NR9fhgVxCep1fpLCaE5o6vhdw";

fn golden_parts() -> RequestParts<'static> {
    RequestParts {
        method: "POST",
        authority: "Coordinator.Example",
        path: "/v1/coordination/approval-requests",
        query: None,
        body: b"{\"a\":1}",
    }
}

fn golden_params() -> SignatureParams {
    SignatureParams::new("kid-1", 1_700_000_000, 1_700_000_060, "abcdefghijklmnop").unwrap()
}

#[test]
fn the_request_signature_matches_the_golden_vector() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    assert_eq!(key.verifying_key().as_bytes(), &PUBLIC_KEY);
    let fields = sign(&key, &golden_parts(), &golden_params()).unwrap();
    assert_eq!(fields.content_digest, CONTENT_DIGEST);
    assert_eq!(fields.signature_input, SIGNATURE_INPUT);
    assert_eq!(fields.signature, SIGNATURE);
}

#[test]
fn the_golden_fields_verify_inside_the_window_and_fail_outside_it() {
    let key = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    let fields = SignedFields {
        content_digest: CONTENT_DIGEST.to_owned(),
        signature_input: SIGNATURE_INPUT.to_owned(),
        signature: SIGNATURE.to_owned(),
    };
    assert_eq!(
        verify(&key, &golden_parts(), &fields, 1_700_000_030).unwrap(),
        golden_params()
    );
    assert!(verify(&key, &golden_parts(), &fields, 1_700_000_060).is_err());
}

#[test]
fn the_grant_decision_challenge_matches_the_golden_vector() {
    let statement = GrantDecisionStatementV1 {
        statement_kind: "GrantDecisionStatementV1",
        tenant_id: "org-1".to_owned(),
        unit_id: "unit-1".to_owned(),
        grant_request_id: "grant-1".to_owned(),
        decision: StatementDecision::Reject,
        valid_until: None,
    };
    let bytes = canonical::bytes(&statement).unwrap();
    assert_eq!(std::str::from_utf8(&bytes).unwrap(), GRANT_JSON);
    assert_eq!(statement_challenge(&statement).unwrap(), GRANT_CHALLENGE);
}
