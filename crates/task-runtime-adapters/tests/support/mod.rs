//! Fixtures shared by the adapter tests.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::sync::Arc;
use task_runtime_adapters::config::{InferenceConfig, MergeChangeConfig};
use task_runtime_adapters::fakes::transport::ScriptedTransport;
use task_runtime_adapters::traits::Secret;
use task_runtime_adapters::transport::{HttpResponse, HttpTransport, Origin, TransportError};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::ComponentIdentity;
use task_runtime_core::records::lease::{DrainState, ExecutionLease, RunningWorkMode};
use task_runtime_core::records::task_run::VersionedDigestRef;
use task_runtime_core::schema::SchemaVersion;

pub const ORIGIN: &str = "https://changes.example.com";
pub const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
pub const OTHER_HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";
pub const MERGE_REV: &str = "fedcba9876543210fedcba9876543210fedcba98";
pub const OPERATION: &str = "op_0123456789abcdef0123456789abcdef";
pub const ATTEMPT: &str = "att_0123456789abcdef0123456789abcdef";
pub const TOKEN: &str = "test-credential-value";

pub fn id(text: &str) -> Id {
    Id::parse(text).expect("fixture identifier is valid")
}

pub fn at(text: &str) -> Instant {
    Instant::parse(text).expect("fixture instant is valid")
}

pub fn merge_config() -> MergeChangeConfig {
    MergeChangeConfig {
        origin: Origin::parse(ORIGIN).expect("fixture origin is valid"),
        merge_methods: vec!["merge".to_owned(), "squash".to_owned()],
        timeout_ms: 10_000,
        credential_ref: "merge-change-token".to_owned(),
    }
}

pub fn inference_config() -> InferenceConfig {
    InferenceConfig {
        endpoint_ref: "inference/local-1".to_owned(),
        origin: Origin::parse("https://inference.example.com").expect("fixture origin is valid"),
        credential_ref: "inference-token".to_owned(),
        timeout_ms: 60_000,
    }
}

pub fn raw(repository: &str, change_number: u64, head: &str, method: &str) -> Value {
    json!({
        "repository": repository,
        "change_number": change_number,
        "head_revision": head,
        "merge_method": method,
    })
}

pub fn standard_raw() -> Value {
    raw("group/project", 42, HEAD, "merge")
}

pub fn secret() -> Secret {
    Secret::new(TOKEN.as_bytes().to_vec())
}

pub fn scripted(script: Vec<Result<HttpResponse, TransportError>>) -> Arc<ScriptedTransport> {
    Arc::new(ScriptedTransport::new(script))
}

pub fn as_transport(transport: &Arc<ScriptedTransport>) -> Option<Arc<dyn HttpTransport>> {
    let handle: Arc<dyn HttpTransport> = transport.clone();
    Some(handle)
}

pub fn reply(status: u16, body: &str) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        reconnect_sync: false,
        status,
        body: body.as_bytes().to_vec(),
    })
}

pub fn instance() -> InstanceIdentity {
    let component = ComponentIdentity {
        id: "runtime".to_owned(),
        version: "1".to_owned(),
        digest: Digest::sha256(b"runtime"),
    };
    InstanceIdentity {
        host_subject: "local:host-1".to_owned(),
        workspace_subject: "local:workspace-1".to_owned(),
        boot_generation: 7,
        configuration_generation: 2,
        runtime_identity: component,
        model_identity: None,
        adapter_identities: Vec::new(),
    }
}

pub fn lease() -> ExecutionLease {
    let reference = |text: &str, version: u64| VersionedDigestRef {
        id: id(text),
        version,
        digest: Digest::sha256(text.as_bytes()),
    };
    ExecutionLease {
        schema_version: SchemaVersion::parse("1.0").expect("fixture schema version"),
        lease_id: id("lease_0123456789abcdef0123456789abcdef"),
        org_id: id("org_00000000000000000000000000000001"),
        task_id: id("task_0123456789abcdef0123456789abcdef"),
        run_epoch: 1,
        execution_admission_ref: reference("adm_0123456789abcdef0123456789abcdef", 1),
        grant_refs: Vec::new(),
        policy_ref: reference("pol_0123456789abcdef0123456789abcdef", 1),
        issued_at: at("2026-10-12T12:00:00.000+00:00"),
        not_after: at("2026-10-12T12:05:00.000+00:00"),
        trusted_time_ref: "system-clock/1".to_owned(),
        boot_generation: 7,
        running_work_mode: RunningWorkMode::Terminate,
        local_enforcement_subject: "local:host-1".to_owned(),
        stop_condition: "not_after".to_owned(),
        lifecycle_generation: 4,
        drain_state: DrainState::None,
        drain_requested_at: None,
        stopped_at: None,
        reason_code: ReasonCode::Admitted,
        evidence_refs: Vec::new(),
    }
}

pub const ORG: &str = "org_00000000000000000000000000000001";
pub const GRANT: &str = "grt_00000000000000000000000000000001";
pub const PROFILE: &str = "prof_00000000000000000000000000000001";

/// Returns the path of a file under the shared configuration fixtures.
pub fn config_fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/config")
        .join(name)
}

/// Returns the path of a file under the core crate's fixtures.
pub fn core_fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

/// Writes a file, creating the directories above it.
pub fn write_file(path: &std::path::Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("the fixture directory is created");
    }
    std::fs::write(path, text).expect("the fixture file is written");
}

/// Asserts that a recorded request carries the bearer credential, and that the value matches.
///
/// The request holds only a digest of the header value, so the credential never appears in a
/// test's assertions.
pub fn assert_bearer(
    request: &task_runtime_adapters::fakes::transport::RecordedRequest,
    token: &str,
) {
    assert!(
        request.authorization_present,
        "the request carries a credential"
    );
    assert_eq!(
        request.authorization_digest,
        Some(task_runtime_core::digest::Digest::sha256(
            format!("Bearer {token}").as_bytes()
        ))
    );
}
