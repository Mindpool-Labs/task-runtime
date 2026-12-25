use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}
fn run(dir: &Path, cmd: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_task-runtime"))
        .current_dir(dir)
        .env("TASK_RUNTIME_DISCLOSURE_KEY_FILE", dir.join("signer"))
        .args(["evidence", cmd])
        .args(args)
        .output()
        .unwrap()
}
fn export(dir: &Path, cmd: &str, bundle: &Path, out: &str) -> Output {
    let mut args = vec![
        "--bundle",
        bundle.to_str().unwrap(),
        "--trust",
        "trust.toml",
        "--history",
        "history.json",
        "--at",
        "2026-10-31T12:00:00Z",
        "--out",
        out,
    ];
    if cmd == "export-counterparty" {
        args.extend(["--sign-with", "test_1"])
    }
    run(dir, cmd, &args)
}
fn setup() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let v: Value = serde_json::from_slice(
        &fs::read(fixtures().join("counterparty-signing-vector.json")).unwrap(),
    )
    .unwrap();
    fs::write(dir.path().join("signer"), v["seed_hex"].as_str().unwrap()).unwrap();
    fs::copy(
        fixtures().join("trust/status-history.json"),
        dir.path().join("history.json"),
    )
    .unwrap();
    fs::write(
        dir.path().join("trust.toml"),
        format!(
            r#"
[[trusted_signers]]
org_id="org_00000000000000000000000000000001"
key_id="audit-key-1"
purpose="bundle_manifest"
ed25519_pub_hex="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
[[trusted_signers]]
org_id="org_00000000000000000000000000000001"
key_id="test_1"
purpose="counterparty_disclosure"
ed25519_pub_hex={}
"#,
            v["ed25519_pub_hex"]
        ),
    )
    .unwrap();
    dir
}
fn success(o: Output) {
    assert!(o.status.success(), "{o:?}")
}
#[test]
fn offline_exports() {
    let tmp = setup();
    let d = tmp.path();
    let b = fixtures().join("bundles/signed-dispatch");
    for cmd in ["export-counterparty", "export-ocsf"] {
        assert!(
            !export(d, cmd, &fixtures().join("bundles/unsigned-dispatch"), "bad")
                .status
                .success()
        );
        assert!(!d.join("bad").exists());
        success(export(d, cmd, &b, "first"));
        assert!(!export(d, cmd, &b, "first").status.success());
        fs::rename(d.join("first"), d.join(cmd)).unwrap();
    }
    success(export(d, "export-counterparty", &b, "second"));
    let read = |name: &str| fs::read_to_string(d.join(name)).unwrap();
    let raw = read("export-counterparty");
    for key in [
        "args_sha256",
        "normalized_target",
        "endpoint_url",
        "credential_ref",
        "response_digest",
        "bounded_result",
        "canonical_parameters",
        "details",
        "approver_subject",
        "nonce",
    ] {
        assert!(!raw.contains(key))
    }
    let a: Value = serde_json::from_str(&raw).unwrap();
    let c: Value = serde_json::from_str(&read("second")).unwrap();
    assert_eq!(a["outcomes"][0]["approver_count"], 1);
    assert_ne!(
        a["outcomes"][0]["approver_refs"],
        c["outcomes"][0]["approver_refs"]
    );
    let h = &a["source_chain_head"];
    let verify = |seq: &Value| {
        run(
            d,
            "verify-counterparty",
            &[
                "--disclosure",
                "second",
                "--trust",
                "trust.toml",
                "--json",
                "--expected-head",
                &format!("{}:{}", seq, h["hash"].as_str().unwrap()),
            ],
        )
    };
    let ok = verify(&h["seq"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&ok.stdout).unwrap()["expected_head_matched"],
        true
    );
    success(ok);
    assert_eq!(verify(&Value::from(1)).status.code(), Some(2));
    success(export(d, "export-ocsf", &b, "repeat"));
    assert_eq!(read("repeat"), read("export-ocsf"));
    let events: Vec<Value> = read("repeat")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(events.iter().any(|e| e["type_uid"] == 300501));
    assert!(events
        .iter()
        .any(|e| e["type_uid"] == 600399 && e["status_id"] == 1));
}

#[test]
fn scope_and_file_safety() {
    use std::os::unix::fs::symlink;
    let tmp = setup();
    let d = tmp.path();
    let b = fixtures().join("bundles/signed-dispatch");
    let trust = d.join("trust.toml");
    let original = fs::read_to_string(&trust).unwrap();
    let reject = |bundle: &Path| {
        for cmd in ["export-counterparty", "export-ocsf"] {
            assert!(!export(d, cmd, bundle, "bad").status.success());
            assert!(!d.join("bad").exists());
        }
    };
    for invalid in [
        original.replacen("00001", "00002", 1),
        original.replace("bundle_manifest", "counterparty_disclosure"),
        fs::read_to_string(fixtures().join("trust/keys.toml")).unwrap(),
    ] {
        fs::write(&trust, invalid).unwrap();
        reject(&b);
    }
    fs::write(&trust, &original).unwrap();
    symlink(b.parent().unwrap(), d.join("linked")).unwrap();
    reject(&d.join("linked/signed-dispatch"));
    symlink("missing", d.join("bad")).unwrap();
    reject(&b);
    assert!(!d.join("missing").exists());
    success(export(d, "export-counterparty", &b, "proof"));
    let verify = || {
        run(
            d,
            "verify-counterparty",
            &["--disclosure", "proof", "--trust", "trust.toml", "--json"],
        )
    };
    fs::write(
        &trust,
        original.replace("counterparty_disclosure", "bundle_manifest"),
    )
    .unwrap();
    assert_eq!(verify().status.code(), Some(3));
    fs::write(&trust, &original).unwrap();
    let mut proof: Value = serde_json::from_slice(&fs::read(d.join("proof")).unwrap()).unwrap();
    proof["signature"]["ed25519_hex"] = Value::String("0".repeat(128));
    fs::write(
        d.join("proof"),
        task_runtime_core::canonical::bytes(&proof).unwrap(),
    )
    .unwrap();
    let invalid = verify();
    assert_eq!(invalid.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&invalid.stdout).unwrap()["diagnostics"][0],
        "signature_invalid"
    );
}
