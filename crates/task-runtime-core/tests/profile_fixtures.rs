//! The shipped profile fixtures require boot evidence that matches the instance, and each reject
//! fixture fails with its own reason code and no other.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::parse_profile;
use task_runtime_core::reason::ReasonCode;

const NOW: &str = "2026-09-17T12:00:00.000+00:00";

fn profiles_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("fixtures/profiles"))
        .unwrap_or_default()
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

fn all_profile_files() -> Vec<PathBuf> {
    let mut files = json_files(&profiles_dir());
    files.extend(json_files(&profiles_dir().join("rejects")));
    files
}

#[test]
fn every_profile_fixture_requires_boot_evidence_that_matches_the_instance() {
    let files = all_profile_files();
    assert_eq!(files.len(), 17);
    for file in files {
        let profile: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let requirements = profile["admission_evidence_requirements"]
            .as_array()
            .unwrap_or_else(|| panic!("{}: requirements are a list", file.display()));
        assert_eq!(requirements.len(), 1, "{}", file.display());
        assert_eq!(
            requirements[0]["evidence_kind"],
            "boot",
            "{}",
            file.display()
        );
        assert_eq!(
            requirements[0]["expected"],
            serde_json::json!({"constraint": "matches-instance"}),
            "{}",
            file.display()
        );
    }
}

#[test]
fn each_reject_fixture_fails_with_its_own_reason_code() {
    let now = Instant::parse(NOW).unwrap();
    let rejects = profiles_dir().join("rejects");
    for (name, expected) in [
        ("unknown-major.json", ReasonCode::ProfileUnsupported),
        ("missing-isolation.json", ReasonCode::InputAmbiguous),
        ("expired.json", ReasonCode::ProfileExpired),
        ("digest-mismatch.json", ReasonCode::ProfileUntrusted),
        ("provenance-absent.json", ReasonCode::InputAmbiguous),
        ("provenance-empty-object.json", ReasonCode::InputAmbiguous),
        (
            "provenance-unknown-member.json",
            ReasonCode::UnknownSecurityField,
        ),
    ] {
        let bytes = fs::read(rejects.join(name)).unwrap();
        assert_eq!(parse_profile(&bytes, now), Err(expected), "{name}");
    }
}

#[test]
fn reject_fixtures_that_fail_after_parsing_keep_a_matching_digest() {
    // These fail at acceptance or at admission, so the reader must accept them first.
    let now = Instant::parse(NOW).unwrap();
    let rejects = profiles_dir().join("rejects");
    for name in [
        "forged-provenance.json",
        "trust-source-rotated.json",
        "provenance-path-mismatch.json",
        "withdrawn.json",
        "incompatible-class.json",
    ] {
        let bytes = fs::read(rejects.join(name)).unwrap();
        assert!(parse_profile(&bytes, now).is_ok(), "{name}");
    }
}

#[test]
fn edge_profiles_match_their_workflows_and_simulation_limits() {
    use serde_json::json;
    for (name, workflow, class, stop) in [
        (
            "motion",
            "edge-motion-envelope",
            "simulated-bounded-motion",
            "safe-stop-motion-envelope",
        ),
        (
            "observe",
            "edge-observe",
            "stationary-observation",
            "stop-workspace",
        ),
    ] {
        let bytes =
            fs::read(profiles_dir().join(format!("linux-aarch64-edge-{name}-1.json"))).unwrap();
        let profile = parse_profile(&bytes, Instant::parse(NOW).unwrap()).unwrap();
        let p: Value = serde_json::from_slice(&bytes).unwrap();
        let w: Value = serde_json::from_slice(
            &fs::read(profiles_dir().join(format!("../workflows/{workflow}-1.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(p["isolation"]["strength"], "process-confinement");
        assert_eq!(
            p["isolation"]["residual_access"],
            json!(["shared-linux-kernel"])
        );
        assert_eq!(
            p["isolation"]["non_claims"],
            json!([
                "hardware-attestation",
                "vm-isolation",
                "safety-plc",
                "cmvp-validated-fips",
                "physical-actuation"
            ])
        );
        assert_eq!(
            p["eligible_task_classes"]["consequence_classes"],
            json!([class])
        );
        assert_eq!(p["offline_behavior"]["local_stop_condition"], stop);
        assert_eq!(p["runtime_capabilities"]["kernel"], ">= 6.10");
        assert_eq!(p["runtime_capabilities"]["landlock_abi"], "v5");
        assert_eq!(w["task_requirements"]["runtime"], p["runtime_capabilities"]);
        assert_eq!(w["task_requirements"]["consequence_class"], class);
        task_runtime_core::profile::check_compatibility(
            &profile,
            &serde_json::from_value::<task_runtime_core::records::workflow::WorkflowContract>(w)
                .unwrap()
                .task_requirements,
        )
        .unwrap();
    }
}
