use super::*;
use std::{fs, os::unix::fs::symlink};
use task_runtime_core::ed25519::SigningKey;

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../fixtures/counterparty-signing-vector.json"
    ))
    .unwrap()
}
fn key() -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| i as u8))
}

#[test]
fn signing_vector_exact_bytes() {
    let v = vector();
    let u = &v["unsigned"];
    assert_eq!(
        hex::encode(canonical::bytes(u).unwrap()),
        v["unsigned_jcs_hex"]
    );
    let input = digest_input(u.clone()).unwrap();
    assert_eq!(hex::encode(&input), v["digest_input_hex"]);
    let digest = Digest::sha256(&input);
    assert_eq!(digest.to_string(), v["disclosure_digest"]);
    assert_eq!(message(&digest), v["message"]);
    assert_eq!(
        hex::encode(key().verifying_key().as_bytes()),
        v["ed25519_pub_hex"]
    );
    let mut signed = u.clone();
    signed["disclosure_digest"] = v["disclosure_digest"].clone();
    signed["signature"] = v["signature"].clone();
    assert_eq!(
        export::sign(u.clone(), "test_1", &key()).unwrap(),
        canonical::bytes(&signed).unwrap()
    );
    // The vector uses calls, which the disclosure schema excludes.
    assert!(disclosure::decode(u).is_err());
}

fn unsigned() -> Value {
    let mut u = vector()["unsigned"].take();
    for grant in u["grant_lineage"].as_array_mut().unwrap() {
        grant["budget_limits"] = json!({"operations":grant["budget_limits"]["calls"]});
    }
    u
}

fn check(u: Value) -> Value {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("proof");
    let trust = tmp.path().join("trust");
    fs::write(&path, export::sign(u, "test_1", &key()).unwrap()).unwrap();
    fs::write(&trust,format!("[[trusted_signers]]\norg_id={}\nkey_id=\"test_1\"\npurpose=\"counterparty_disclosure\"\ned25519_pub_hex={}\n",unsigned()["org_id"],vector()["ed25519_pub_hex"])).unwrap();
    let report = verify_counterparty(&path, &trust, None);
    let code = report.exit_status();
    if matches!(code, 2..=5) {
        assert_eq!(report.0["outcomes"], json!([]))
    }
    json!([code, report])
}

#[test]
fn signed_contradictions_and_ancestry() {
    let valid = check(unsigned());
    assert_eq!(valid[0], 0, "{valid}");
    assert_eq!(
        valid[1]["outcomes"][0]["attenuation_status"],
        "disclosed_fields_consistent"
    );
    for (ptr, value, code, reason) in [
        ("/schema_version", json!("2.0"), 4, "unsupported_version"),
        (
            "/grant_lineage/1/budget_limits",
            json!({}),
            2,
            "attenuation_widened",
        ),
        (
            "/org_id",
            json!(format!("org_{:032x}", 2)),
            3,
            "org_mismatch",
        ),
        (
            "/outcomes/0/approver_count",
            json!(2),
            2,
            "approver_count_mismatch",
        ),
        (
            "/outcomes/0/org_policy",
            Value::Null,
            2,
            "org_policy_inconsistent",
        ),
        (
            "/grant_lineage/1/actions",
            json!(["mcp.files.read", "mcp.files.write"]),
            2,
            "attenuation_widened",
        ),
        (
            "/grant_lineage/1/budget_limits",
            json!({"operations":11}),
            2,
            "attenuation_widened",
        ),
        (
            "/grant_lineage/1/budget_limits",
            json!({"tokens":1}),
            2,
            "attenuation_widened",
        ),
        (
            "/grant_lineage/1/not_before",
            json!("2026-09-30T23:59:59.000Z"),
            2,
            "attenuation_widened",
        ),
        (
            "/grant_lineage/1/expires_at",
            json!("2027-01-01T00:00:00.000Z"),
            2,
            "attenuation_widened",
        ),
        (
            "/grant_lineage/0/org_unit_id",
            json!(format!("ou_{:032x}", 2)),
            2,
            "attenuation_widened",
        ),
        (
            "/grant_lineage/0/policy_digest",
            json!(Digest::sha256(b"other")),
            7,
            "policy_digest_mismatch",
        ),
        ("/grant_lineage/1/depth", json!(9), 5, LIMIT),
        (
            "/outcomes/0/method",
            json!("mcp.files.read.more"),
            2,
            INVALID,
        ),
    ] {
        let mut u = unsigned();
        *u.pointer_mut(ptr).unwrap() = value;
        let result = check(u);
        assert_eq!(result[0], code, "{ptr} {result}");
        assert_eq!(result[1]["diagnostics"], json!([reason]), "{ptr}");
    }
    let mut u = unsigned();
    u["grant_lineage"][0] = u["grant_lineage"][1].clone();
    assert_eq!(check(u.clone())[0], 2);
    u["grant_lineage"].as_array_mut().unwrap().remove(0);
    let result = check(u);
    assert_eq!(result[0], 7);
    assert_eq!(result[1]["outcomes"][0]["attenuation_status"], "unverified");
}

#[test]
fn rejects_unsafe_or_changed_files() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("proof");
    let link = tmp.path().join("link");
    symlink(&path, &link).unwrap();
    assert!(publish(&link, b"bad").is_err());
    assert!(!path.exists());
    let proof = export::sign(unsigned(), "test_1", &key()).unwrap();
    publish(&path, &proof).unwrap();
    assert_eq!(verify_counterparty(&link, &path, None).exit_status(), 5);
    assert!(publish(&path, b"bad").is_err());
    assert_eq!(fs::read(&path).unwrap(), proof);
    let verify = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        verify_counterparty(&path, &link, None).0["diagnostics"][0].clone()
    };
    assert_eq!(verify(&[&proof[..], b"\n"].concat()), INVALID);
    assert_eq!(verify(&vec![0; 1048577]), LIMIT);
    assert_eq!(verify(&[b'['; 17]), LIMIT);
    let mut signed: Value = serde_json::from_slice(&proof).unwrap();
    signed["outcomes"][0]["approver_count"] = json!(2);
    assert_eq!(
        verify(&canonical::bytes(&signed).unwrap()),
        "digest_mismatch"
    );
    signed["signature"] = Value::Null;
    assert_eq!(
        verify(&canonical::bytes(&signed).unwrap()),
        "signature_missing"
    );
}

#[test]
fn method_and_nesting_limits() {
    assert!(method("merge"));
    assert!(method(&format!(
        "mcp.{}.{}",
        "a".repeat(32),
        "_".repeat(32)
    )));
    for name in [
        "mcp.files.read\n",
        "mcp..read",
        "mcp.files.",
        "mcp.Files.read",
        "merge.extra",
        "mcp.files.read.more",
        "mcp.files.é",
    ] {
        assert!(!method(name));
    }
    assert!(!method(&format!("mcp.{}.read", "a".repeat(33))));
    assert!(bundle::check_depth(
        format!(
            "{}\"[[[{}\"{}",
            "[".repeat(16),
            "[".repeat(20),
            "]".repeat(16)
        )
        .as_bytes()
    )
    .is_ok());
    assert!(bundle::check_depth(&[b'{'; 17]).is_err());
}

#[test]
fn limits_apply_before_projection() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let tmp = tempfile::tempdir().unwrap();
    let dir = crate::runner::copy_bundle(&fixtures, "signed-dispatch", tmp.path());
    let errors = || {
        let mut errors = vec![];
        bundle::load_limited(&dir, &mut errors, 254, true);
        errors
    };
    assert!(errors().is_empty());
    let chain = dir.join("chain.jsonl");
    fs::write(&chain, vec![b' '; 1048577]).unwrap();
    assert!(errors()
        .iter()
        .any(|e| matches!(e,super::super::Hard::Input(s) if s.contains("larger than"))));
    fs::copy(fixtures.join("bundles/signed-dispatch/chain.jsonl"), chain).unwrap();
    for i in 0..256 {
        fs::write(dir.join(i.to_string()), b"").unwrap();
    }
    assert!(errors()
        .iter()
        .any(|e| matches!(e,super::super::Hard::Input(s) if s.contains("oversized"))));
}
