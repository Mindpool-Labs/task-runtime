//! The file-backed readers: the shipped fixtures, the refusals, and the values they return.

mod support;

use serde_json::{json, Value};
use std::fs;
use support::{config_fixture, core_fixture, id, write_file, GRANT, ORG, PROFILE};
use task_runtime_adapters::config;
use task_runtime_adapters::reference::identity::FileIdentitySource;
use task_runtime_adapters::reference::lifecycle::FileLifecycleStatus;
use task_runtime_adapters::reference::policy::FilePolicySource;
use task_runtime_adapters::reference::profile_source::FileProfileSource;
use task_runtime_adapters::reference::revocation::FileRevocationSource;
use task_runtime_adapters::traits::{
    ExecutionProfileSource, IdentitySource, LifecycleStatus, PolicySource, RevocationSource,
};
use task_runtime_core::profile::LifecycleStatusRead;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::strict_json::{self, StrictMode};
use tempfile::TempDir;

fn identity_from(text: &str) -> (TempDir, FileIdentitySource) {
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("role-map.toml");
    write_file(&path, text);
    (dir, FileIdentitySource { path })
}

#[tokio::test]
async fn each_fixture_file_parses() {
    let roles = FileIdentitySource {
        path: config_fixture("role-map.toml"),
    };
    let map = roles.role_map().await.expect("the role map fixture parses");
    assert_eq!(map.entries.len(), 7, "one entry for each standalone role");

    let policy_bytes = fs::read(config_fixture("policy-change-review-1.json"))
        .expect("the policy fixture is readable");
    let policy: PolicyRecord = strict_json::from_slice(&policy_bytes, StrictMode::NoFloats)
        .expect("the policy fixture parses");
    assert_eq!(policy.policy_digest, policy.digest().expect("digest"));

    let revocation = FileRevocationSource {
        path: config_fixture("revocation.json"),
    };
    assert_eq!(revocation.version(&id(ORG)).await, Ok(3));

    let lifecycle = FileLifecycleStatus {
        path: config_fixture("lifecycle.json"),
    };
    let reading = lifecycle
        .current()
        .await
        .expect("the lifecycle fixture reads");
    assert_eq!(reading.input.status, LifecycleStatusRead::Compatible);
    assert_eq!(reading.input.generation, 4);
    assert!(!reading.drain_requested);

    config::load(&config_fixture("adapters.toml")).expect("the adapters fixture parses");
}

#[tokio::test]
async fn a_role_map_refuses_a_duplicate_uid_an_unknown_role_and_an_unknown_key() {
    let cases = [
        "[[entries]]\nuid = 1\nroles = [\"issuer\"]\n\n[[entries]]\nuid = 1\nroles = [\"approver\"]\n",
        "[[entries]]\nuid = 1\nroles = [\"owner\"]\n",
        "[[entries]]\nuid = 1\nroles = [\"issuer\"]\nlegacy = true\n",
        "[[entries]]\nuid = 1\nroles = []\n",
        "extra = 1\n[[entries]]\nuid = 1\nroles = [\"issuer\"]\n",
    ];
    for text in cases {
        let (_dir, source) = identity_from(text);
        assert_eq!(
            source.role_map().await.err(),
            Some(ReasonCode::InputAmbiguous),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_person_subject_names_its_identity_source() {
    let entry = |subject: &str| {
        format!("[[entries]]\nuid = 1\nroles = [\"issuer\"]\nperson_subject = \"{subject}\"\n")
    };
    let (_dir, source) = identity_from(&entry("local:operator-1"));
    let map = source
        .role_map()
        .await
        .expect("a named subject is accepted");
    assert_eq!(
        map.entry(1).and_then(|entry| entry.person_subject.clone()),
        Some("local:operator-1".to_owned())
    );

    for subject in ["operator-1", ":operator-1", "local:", ""] {
        let (_dir, source) = identity_from(&entry(subject));
        assert_eq!(
            source.role_map().await.err(),
            Some(ReasonCode::InputAmbiguous),
            "subject {subject:?} must be refused"
        );
    }

    let (_dir, source) =
        identity_from("[[entries]]\nuid = 1\nroles = [\"issuer\"]\norg_ids = [\"org_xyz\"]\n");
    assert_eq!(
        source.role_map().await.err(),
        Some(ReasonCode::InputAmbiguous),
        "an organization identifier must be an Id"
    );
}

fn policy_copy(dir: &TempDir) -> FilePolicySource {
    let text = fs::read(config_fixture("policy-change-review-1.json"))
        .expect("the policy fixture is readable");
    write_file(
        &dir.path().join(format!("{ORG}.json")),
        std::str::from_utf8(&text).expect("the fixture is UTF-8"),
    );
    FilePolicySource {
        dir: dir.path().to_owned(),
    }
}

#[tokio::test]
async fn the_policy_file_must_carry_its_true_digest() {
    let dir = TempDir::new().expect("a temporary directory");
    let source = policy_copy(&dir);
    let record = source
        .current(&id(ORG))
        .await
        .expect("the policy reads with its true digest");
    assert_eq!(record.policy_digest, record.digest().expect("digest"));

    let path = dir.path().join(format!("{ORG}.json"));
    let mut value: Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("the fixture is JSON");
    value["policy_version"] = json!(2);
    write_file(&path, &value.to_string());
    assert_eq!(
        source.current(&id(ORG)).await.err(),
        Some(ReasonCode::InputAmbiguous),
        "an edited record no longer carries its digest"
    );

    let empty = TempDir::new().expect("a temporary directory");
    let absent = FilePolicySource {
        dir: empty.path().to_owned(),
    };
    assert_eq!(
        absent.current(&id(ORG)).await.err(),
        Some(ReasonCode::DependencyUnavailable),
        "a missing policy file is an unavailable dependency"
    );
}

#[tokio::test]
async fn an_org_without_a_revocation_version_fails_closed() {
    let source = FileRevocationSource {
        path: config_fixture("revocation.json"),
    };
    let other = id("org_00000000000000000000000000000002");
    assert_eq!(
        source.version(&other).await,
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn a_listed_grant_is_revoked() {
    let source = FileRevocationSource {
        path: config_fixture("revocation.json"),
    };
    assert_eq!(source.is_revoked(&id(GRANT)).await, Ok(true));
    let other = id("grt_00000000000000000000000000000002");
    assert_eq!(source.is_revoked(&other).await, Ok(false));
}

#[tokio::test]
async fn an_unreadable_lifecycle_file_reads_as_unreadable() {
    let dir = TempDir::new().expect("a temporary directory");
    let absent = FileLifecycleStatus {
        path: dir.path().join("missing.json"),
    };
    let reading = absent
        .current()
        .await
        .expect("a missing file is not an error");
    assert_eq!(reading.input.status, LifecycleStatusRead::Unreadable);
    assert_eq!(reading.input.generation, 0);
    assert!(!reading.drain_requested);

    let malformed_path = dir.path().join("malformed.json");
    write_file(&malformed_path, "{\"generation\": 4");
    let malformed = FileLifecycleStatus {
        path: malformed_path,
    };
    let read = malformed
        .current()
        .await
        .expect("a file that does not parse is not an error path");
    assert_eq!(
        read.input.status,
        LifecycleStatusRead::Unreadable,
        "a file that does not parse reads as unreadable"
    );
    assert_eq!(read.input.generation, 0);
}

#[tokio::test]
async fn a_drain_acknowledgement_is_written_whole() {
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("lifecycle.json");
    fs::copy(config_fixture("lifecycle.json"), &path).expect("the fixture is copied");
    let source = FileLifecycleStatus { path: path.clone() };
    let ack = dir.path().join("lifecycle.json.ack.json");

    source
        .acknowledge_drain(4, DrainState::Acknowledged)
        .await
        .expect("the acknowledgement is written");
    let first: Value = serde_json::from_slice(&fs::read(&ack).expect("ack exists"))
        .expect("the acknowledgement is JSON");
    assert_eq!(first, json!({"generation": 4, "state": "acknowledged"}));

    source
        .acknowledge_drain(5, DrainState::Stopped)
        .await
        .expect("a second acknowledgement replaces the first");
    let second: Value = serde_json::from_slice(&fs::read(&ack).expect("ack exists"))
        .expect("the acknowledgement is JSON");
    assert_eq!(second, json!({"generation": 5, "state": "stopped"}));

    let mut names: Vec<String> = fs::read_dir(dir.path())
        .expect("the directory is readable")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["lifecycle.json", "lifecycle.json.ack.json"],
        "no temporary file is left behind"
    );
}

#[tokio::test]
async fn a_profile_version_cannot_climb_out_of_its_directory() {
    let dir = TempDir::new().expect("a temporary directory");
    let profiles = dir.path().join("profiles");
    write_file(&profiles.join(PROFILE).join("1.json"), "{\"profile\":1}");
    write_file(&dir.path().join("outside.json"), "{\"outside\":true}");
    let source = FileProfileSource {
        profiles_dir: profiles,
        trust_path: core_fixture("trust/reference-1.json"),
    };

    assert_eq!(
        source.load(&id(PROFILE), "1").await,
        Ok(b"{\"profile\":1}".to_vec())
    );
    let long = "v".repeat(65);
    for version in ["../../outside", "1/../2", "", "A", long.as_str()] {
        assert_eq!(
            source.load(&id(PROFILE), version).await,
            Err(ReasonCode::InputAmbiguous),
            "version {version:?} must be refused"
        );
    }

    assert_eq!(
        source.load(&id(PROFILE), "..").await,
        Err(ReasonCode::DependencyUnavailable),
        "the version \"..\" names a file inside the directory, which is absent"
    );

    let trust = source
        .trust_source()
        .await
        .expect("the trust fixture loads");
    assert_eq!(trust.id, "reference-trust");

    let missing = FileProfileSource {
        profiles_dir: dir.path().join("profiles"),
        trust_path: dir.path().join("missing-trust.json"),
    };
    assert_eq!(
        missing.trust_source().await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
}

#[test]
fn the_origin_in_the_adapters_file_follows_the_origin_rule() {
    let text = fs::read_to_string(config_fixture("adapters.toml"))
        .expect("the adapters fixture is readable");
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("adapters.toml");

    let loaded = config::load(&config_fixture("adapters.toml")).expect("the fixture loads");
    assert_eq!(
        loaded.merge_change.origin.as_str(),
        "https://changes.example.com"
    );

    for origin in [
        "http://changes.example.com",
        "https://192.0.2.10",
        "https://changes.example.com:8443",
        "https://changes.example.com/path",
    ] {
        write_file(&path, &text.replace("https://changes.example.com", origin));
        assert_eq!(
            config::load(&path).err(),
            Some(ReasonCode::InputAmbiguous),
            "{origin} must be refused"
        );
    }

    write_file(
        &path,
        &text.replace(
            "credential_ref = \"merge-change-token\"",
            "credential_ref = \"../x\"",
        ),
    );
    assert_eq!(
        config::load(&path).err(),
        Some(ReasonCode::InputAmbiguous),
        "a credential reference must follow the credential rule"
    );

    write_file(&path, &format!("{text}\n[surprise]\nvalue = 1\n"));
    assert_eq!(
        config::load(&path).err(),
        Some(ReasonCode::InputAmbiguous),
        "an unknown table is refused"
    );
}

#[tokio::test]
async fn a_duplicate_uid_is_refused_on_its_own() {
    let (_dir, source) = identity_from(
        "[[entries]]\nuid = 7\nroles = [\"issuer\"]\n\n[[entries]]\nuid = 7\nroles = [\"issuer\"]\n",
    );
    assert_eq!(
        source.role_map().await.err(),
        Some(ReasonCode::InputAmbiguous),
        "two valid entries with one uid are refused by the uid rule alone"
    );
}

#[tokio::test]
async fn a_revocation_file_must_name_both_members() {
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("revocation.json");
    write_file(
        &path,
        &format!("{{\"orgs\": {{\"{ORG}\": {{\"version\": 3}}}}}}"),
    );
    let source = FileRevocationSource { path: path.clone() };
    assert_eq!(
        source.is_revoked(&id(GRANT)).await.err(),
        Some(ReasonCode::InputAmbiguous),
        "a file without revoked_grants is refused, not read as nothing revoked"
    );
    write_file(&path, &format!("{{\"revoked_grants\": [\"{GRANT}\"]}}"));
    assert_eq!(
        source.version(&id(ORG)).await.err(),
        Some(ReasonCode::InputAmbiguous),
        "a file without orgs is refused"
    );
}

#[tokio::test]
async fn the_policy_reader_passes_the_core_reason_code_through() {
    let dir = TempDir::new().expect("a temporary directory");
    let text = fs::read_to_string(config_fixture("policy-change-review-1.json"))
        .expect("the policy fixture is readable");
    let mut value: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    value["undeclared"] = json!(true);
    write_file(&dir.path().join(format!("{ORG}.json")), &value.to_string());
    let source = FilePolicySource {
        dir: dir.path().to_owned(),
    };
    assert_eq!(
        source.current(&id(ORG)).await.err(),
        Some(ReasonCode::UnknownSecurityField),
        "core's code for an unknown key is not rewritten"
    );
}

#[tokio::test]
async fn the_trust_reader_passes_the_core_reason_code_through() {
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("trust.json");
    let bytes = br#"{"id":"x","version":1,"publishers":[],"undeclared":1}"#;
    write_file(&path, std::str::from_utf8(bytes).expect("UTF-8"));
    let source = FileProfileSource {
        profiles_dir: dir.path().join("profiles"),
        trust_path: path,
    };
    let expected = task_runtime_core::profile::load_trust_source(bytes).err();
    assert!(expected.is_some(), "the core loader refuses the file");
    assert_eq!(source.trust_source().await.err(), expected);
}

#[test]
fn a_placement_that_names_another_endpoint_or_an_empty_string_is_refused() {
    let text = fs::read_to_string(config_fixture("adapters.toml"))
        .expect("the adapters fixture is readable");
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("adapters.toml");

    let other = text.replace(
        "endpoint_ref = \"inference/local-1\"\nmodel_ref",
        "endpoint_ref = \"inference/other\"\nmodel_ref",
    );
    assert_ne!(other, text, "the fixture changed");
    write_file(&path, &other);
    assert_eq!(
        config::load(&path).err(),
        Some(ReasonCode::InputAmbiguous),
        "the placement must name the configured inference endpoint"
    );

    for (from, to) in [
        ("model_ref = \"model/local-1\"", "model_ref = \"\""),
        (
            "placement_source_revision = \"1\"",
            "placement_source_revision = \"\"",
        ),
    ] {
        write_file(&path, &text.replace(from, to));
        assert_eq!(
            config::load(&path).err(),
            Some(ReasonCode::InputAmbiguous),
            "{to} must be refused"
        );
    }
}

#[test]
fn the_coordinator_section_is_optional_and_strict() {
    let text = fs::read_to_string(config_fixture("adapters.toml"))
        .expect("the adapters fixture is readable");
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("adapters.toml");
    let section = "\n[coordinator]\ncoordinator_id = \"coordinator-1\"\norigin = \"https://coordinator.example\"\nkeyid = \"request-key-1\"\ntimeout_ms = 5000\ncredential_ref = \"coordinator-request-key\"\n";

    write_file(&path, &text);
    let without = config::load(&path).expect("the fixture loads without a coordinator");
    assert!(without.coordinator.is_none());

    write_file(&path, &format!("{text}{section}"));
    let loaded = config::load(&path).expect("the coordinator section loads");
    let coordinator = loaded.coordinator.expect("the coordinator is configured");
    assert_eq!(coordinator.config.coordinator_id, "coordinator-1");
    assert_eq!(coordinator.config.keyid, "request-key-1");
    assert_eq!(coordinator.config.timeout_ms, 5_000);
    assert_eq!(coordinator.credential_ref, "coordinator-request-key");

    for (from, to) in [
        (
            "coordinator_id = \"coordinator-1\"",
            "coordinator_id = \"\"",
        ),
        (
            "coordinator_id = \"coordinator-1\"",
            "coordinator_id = \"co ordinator\"",
        ),
        (
            "origin = \"https://coordinator.example\"",
            "origin = \"http://coordinator.example\"",
        ),
        ("keyid = \"request-key-1\"", "keyid = \"bad key\""),
        ("timeout_ms = 5000", "timeout_ms = 0"),
        (
            "credential_ref = \"coordinator-request-key\"",
            "credential_ref = \"../key\"",
        ),
    ] {
        write_file(&path, &format!("{text}{}", section.replace(from, to)));
        assert_eq!(
            config::load(&path).err(),
            Some(ReasonCode::InputAmbiguous),
            "{to} must be refused"
        );
    }

    write_file(&path, &format!("{text}{}extra = 1\n", section));
    assert_eq!(
        config::load(&path).err(),
        Some(ReasonCode::InputAmbiguous),
        "an unknown key in the coordinator section is refused"
    );

    write_file(
        &path,
        &format!(
            "{text}{}",
            section.replace("coordinator_id = \"coordinator-1\"\n", "")
        ),
    );
    assert!(
        config::load(&path).is_err(),
        "a coordinator section without an identifier is refused"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_revocations_preserve_operator_symlink_and_updates() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("operator.json");
    fs::copy(config_fixture("revocation.json"), &target).unwrap();
    let path = dir.path().join("revocation.json");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let source = FileRevocationSource { path };
    source.revoke(&id(GRANT)).await.unwrap();
    assert!(source.path.is_symlink());
    let other = id("grt_00000000000000000000000000000077");
    let update = json!({"orgs":{(ORG):{"version":4}},"revoked_grants":[other]}).to_string();
    fs::write(&target, &update).unwrap();
    source.revoke(&id(GRANT)).await.unwrap();
    assert_eq!(fs::read_to_string(&source.path).unwrap(), update);
    for grant in [id(GRANT), other] {
        assert_eq!(source.is_revoked(&grant).await, Ok(true));
    }
}
