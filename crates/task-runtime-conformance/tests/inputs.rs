//! The limits and the safety rules for what the verifier reads.

mod common;

use common::*;
use std::fs::File;
use std::path::Path;
use task_runtime_conformance::verifier::{verify, Anchor, VerifierInputs};

fn inputs(dir: &Path) -> VerifierInputs {
    VerifierInputs {
        evaluation_time: instant("2026-11-28T12:00:00.000+00:00"),
        trust_store: Some(fixtures().join("trust/keys.toml")),
        status_history: Some(fixtures().join("trust/status-history.json")),
        verifier_policy: Some(dir.join("policy.json")),
        expected_head: None,
    }
}

fn setup(base: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bundle = copy_bundle(base, dir.path());
    std::fs::copy(
        fixtures().join("trust/verifier-policy.json"),
        dir.path().join("policy.json"),
    )
    .expect("the policy is copied");
    (dir, bundle)
}

fn grow(path: &Path, size: u64) {
    File::create(path)
        .expect("the file is made")
        .set_len(size)
        .expect("the file grows");
}

#[test]
fn the_bundle_path_is_a_directory_and_not_a_link() {
    let (dir, bundle) = setup("unsigned-dispatch");
    assert_eq!(verify(&bundle, &inputs(dir.path())).exit_status, 0);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&bundle, &link).expect("the link is made");
    assert_eq!(verify(&link, &inputs(dir.path())).exit_status, 5);
}

#[test]
fn a_file_above_its_limit_is_refused_before_it_is_read() {
    let limits: [(&str, u64); 3] = [
        ("manifest.json", 64 << 20),
        ("chain.jsonl", 1 << 30),
        ("records/actions/000001.json", 1 << 20),
    ];
    for (file, limit) in limits {
        let (dir, bundle) = setup("unsigned-dispatch");
        grow(&bundle.join(file), limit + 1);
        let report = verify(&bundle, &inputs(dir.path()));
        assert_eq!(report.exit_status, 5, "{file}");
        assert!(
            report.schema.detail.contains("larger than"),
            "{file}: {}",
            report.schema.detail
        );
    }
    // A file at its limit is read, and then it does not parse.
    let (dir, bundle) = setup("unsigned-dispatch");
    grow(&bundle.join("records/actions/000001.json"), 1 << 20);
    let report = verify(&bundle, &inputs(dir.path()));
    assert_eq!(report.exit_status, 5);
    assert!(
        report.schema.detail.contains("does not parse"),
        "{}",
        report.schema.detail
    );
}

#[test]
fn an_input_file_above_sixteen_mebibytes_is_refused() {
    for which in 0..3 {
        let (dir, bundle) = setup("unsigned-dispatch");
        let big = dir.path().join("big");
        grow(&big, (16 << 20) + 1);
        let mut given = inputs(dir.path());
        match which {
            0 => given.trust_store = Some(big),
            1 => given.status_history = Some(big),
            _ => given.verifier_policy = Some(big),
        }
        assert_eq!(verify(&bundle, &given).exit_status, 5, "input {which}");
    }
}

#[test]
fn an_input_file_that_is_a_link_or_a_directory_is_refused() {
    let (dir, bundle) = setup("unsigned-dispatch");
    let link = dir.path().join("keys-link.toml");
    std::os::unix::fs::symlink(fixtures().join("trust/keys.toml"), &link).expect("a link");
    let mut given = inputs(dir.path());
    given.trust_store = Some(link);
    assert_eq!(verify(&bundle, &given).exit_status, 5);
    given.trust_store = Some(dir.path().to_path_buf());
    assert_eq!(verify(&bundle, &given).exit_status, 5);
    given.trust_store = Some(dir.path().join("missing.toml"));
    assert_eq!(verify(&bundle, &given).exit_status, 5);
}

#[test]
fn a_report_names_the_digest_of_each_input_that_was_read() {
    let (dir, bundle) = setup("unsigned-dispatch");
    let report = verify(&bundle, &inputs(dir.path()));
    let value = serde_json::to_value(&report).expect("serializes");
    for member in [
        "trust_store_digest",
        "status_history_digest",
        "verifier_policy_digest",
    ] {
        assert!(value["external_inputs"][member]
            .as_str()
            .expect("a digest")
            .starts_with("sha-256:"));
    }
    let mut none = inputs(dir.path());
    none.trust_store = None;
    none.status_history = None;
    none.verifier_policy = None;
    let value = serde_json::to_value(verify(&bundle, &none)).expect("serializes");
    for member in [
        "trust_store_digest",
        "status_history_digest",
        "verifier_policy_digest",
    ] {
        assert!(value["external_inputs"][member].is_null(), "{member}");
    }
}

#[test]
fn an_anchor_has_a_seq_and_a_sha_256_hash() {
    let hash = format!("sha-256:{}", "a".repeat(64));
    let anchor = Anchor::parse(&format!("12:{hash}")).expect("an anchor");
    assert_eq!(anchor.seq, 12);
    assert_eq!(anchor.hash.to_string(), hash);
    for bad in [
        "",
        "12",
        ":sha-256:00",
        &format!("-1:{hash}"),
        &format!("1 :{hash}"),
        &format!("99999999999999999999999:{hash}"),
        &format!("1:sha-512:{}", "a".repeat(64)),
        &format!("1:sha-256:{}", "A".repeat(64)),
        "1:sha-256:abc",
    ] {
        assert!(Anchor::parse(bad).is_err(), "{bad}");
    }
}
