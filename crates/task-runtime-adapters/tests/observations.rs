//! The admission observation source: the file reader, the refusals, and the shipped fixture.

mod support;

use support::{config_fixture, write_file};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::fakes::observations::FakeObservations;
use task_runtime_adapters::reference::observations::FileObservationSource;
use task_runtime_adapters::traits::AdmissionEvidenceSource;
use task_runtime_core::digest::Digest;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::ComponentIdentity;

fn instance() -> InstanceIdentity {
    let component = |id: &str| ComponentIdentity {
        id: id.to_owned(),
        version: "1.0.0".to_owned(),
        digest: Digest::sha256(id.as_bytes()),
    };
    InstanceIdentity {
        host_subject: "host-a".to_owned(),
        workspace_subject: "workspace-a".to_owned(),
        boot_generation: 1,
        configuration_generation: 1,
        runtime_identity: component("runtime-a"),
        model_identity: None,
        adapter_identities: vec![component("adapter-a")],
    }
}

fn observation_text(extra_member: &str) -> String {
    format!(
        r#"[{{
            "evidence_type": "boot",
            "source": "operator-file",
            "subject": "1",
            "observed_at": "2026-10-31T11:55:00.000+00:00",
            "valid_from": "2026-10-31T00:00:00.000+00:00",
            "valid_until": "2026-11-30T00:00:00.000+00:00",
            "value": "observed",
            "digest": null,
            "verifier_result": "pass",
            "evidence_ref": "evidence/boot",
            "assurance_origin": "trusted_operator_report"{extra_member}
        }}]"#
    )
}

#[tokio::test]
async fn the_observation_file_refuses_an_unknown_key() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("observations.json");
    write_file(&path, &observation_text(r#", "nickname": "boot-a""#));
    let source = FileObservationSource { path };
    assert_eq!(
        source.observations(&instance()).await,
        Err(ReasonCode::InputAmbiguous)
    );
}

#[tokio::test]
async fn a_missing_observation_file_is_dependency_unavailable() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let source = FileObservationSource {
        path: dir.path().join("absent.json"),
    };
    assert_eq!(
        source.observations(&instance()).await,
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[test]
fn the_observation_source_is_object_safe() {
    fn assert_send_sync<T: ?Sized + Send + Sync>() {}
    let _: Option<Box<dyn AdmissionEvidenceSource>> = None;
    assert_send_sync::<dyn AdmissionEvidenceSource>();
}

#[tokio::test]
async fn the_shipped_observation_fixture_holds_one_boot_observation() {
    let source = FileObservationSource {
        path: config_fixture("observations.json"),
    };
    let observations = source
        .observations(&instance())
        .await
        .expect("the shipped fixture parses");
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].evidence_type, "boot");
    assert_eq!(observations[0].source, "operator-file");
    assert_eq!(observations[0].subject, "1");
}

#[tokio::test]
async fn the_fake_returns_its_observations_and_declares_its_capability() {
    let fake = FakeObservations::new(Vec::new());
    assert!(fake.capabilities().has(Capability::AdmissionEvidence));
    assert_eq!(fake.observations(&instance()).await, Ok(Vec::new()));
}
