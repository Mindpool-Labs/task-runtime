//! Fixtures shared by the runtime tests: a runtime over a temporary state directory, the
//! fixture adapters, and builders for the requests.
#![allow(dead_code)]

use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use task_runtime_adapters::capabilities::Capabilities;
use task_runtime_adapters::config::{MergeChangeConfig, PlacementConfig};
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_adapters::fakes::inference::FakeInference;
use task_runtime_adapters::fakes::observations::FakeObservations;
use task_runtime_adapters::fakes::target::{FakeTarget, Script};
use task_runtime_adapters::fakes::workspace::ScriptedWorkspace;
use task_runtime_adapters::reference::identity::FileIdentitySource;
use task_runtime_adapters::reference::lifecycle::FileLifecycleStatus;
use task_runtime_adapters::reference::observations::FileObservationSource;
use task_runtime_adapters::reference::placement_static::StaticPlacement;
use task_runtime_adapters::reference::policy::FilePolicySource;
use task_runtime_adapters::reference::profile_source::FileProfileSource;
use task_runtime_adapters::reference::revocation::FileRevocationSource;
use task_runtime_adapters::reference::secrets::FileSecretSource;
use task_runtime_adapters::traits::{
    ActionAdapter, AdmissionEvidenceSource, Channel, DispatchError, DispatchResult,
    InferenceAdapter, LifecycleReading, LifecycleStatus, ResolvedAction, Secret, SecretSource,
    StopOutcome, TargetStatus, TrustedTime, WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec,
};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::{
    decide_acceptance, load_trust_source, parse_profile, profile_digest, InstanceIdentity,
    LifecycleInput, LifecycleStatusRead, ProvenanceDecision,
};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use task_runtime_core::records::action_intent::ActionIntent;
use task_runtime_core::records::action_receipt::ActionReceipt;
use task_runtime_core::records::admission::{ComponentIdentity, Observation};
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::records::grant::BudgetValue;
use task_runtime_core::records::grant::BudgetValues;
use task_runtime_core::records::lease::DrainState;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::workflow::WorkflowContract;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_runtime::config::{ApprovalScopeConfig, EvidenceSigningKey, RuntimeConfig};
use task_runtime_runtime::runtime::{Adapters, Principal, Runtime};
use task_runtime_runtime::statelock::StateDirLock;
use task_runtime_runtime::tasks::GrantRequest;
use task_runtime_store::StoredReservation;
use task_runtime_store::{DecisionRequest, IdempotencyScope, OpenOptions, Peer, Role, Store};
use tokio::task::JoinHandle;

/// Builds an action adapter that wraps the harness target.
pub type WrapAction = Box<dyn FnOnce(Arc<FakeTarget>) -> Arc<dyn ActionAdapter>>;

/// The run loop of a started task.
pub type Run = JoinHandle<
    Result<task_runtime_core::records::task_run::TaskRun, task_runtime_core::error::RuntimeError>,
>;

pub const ORG: &str = "org_00000000000000000000000000000001";
pub const OTHER_ORG: &str = "org_00000000000000000000000000000002";
pub const NOW: &str = "2026-10-31T12:00:00.000+00:00";
pub const PROFILE_ID: &str = "prof_00000000000000000000000000000001";
pub const ACCEPTANCE_ID: &str = "acc_00000000000000000000000000000001";
pub const WITHDRAWAL_ID: &str = "acc_00000000000000000000000000000002";
pub const TARGET: &str = "https://changes.example.com/group/project/42";
pub const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
pub const ISSUER: u32 = 1001;
pub const RUNTIME_ADMIN: u32 = 1002;
pub const PROFILE_ADMIN: u32 = 1003;
pub const APPROVER: u32 = 1004;
/// A reconciler of the organization, in the fixture role map.
pub const RECONCILER: u32 = 1006;
/// A reconciler that only the role map of `role_map_with_other_org_reconciler` maps, and only for
/// the other organization.
pub const OTHER_ORG_RECONCILER: u32 = 1008;
pub const UNMAPPED: u32 = 4242;

pub fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

pub fn id(text: &str) -> Id {
    Id::parse(text).expect("fixture identifier is valid")
}

pub fn at(text: &str) -> Instant {
    Instant::parse(text).expect("fixture instant is valid")
}

pub fn principal(uid: u32) -> Principal {
    Principal { uid }
}

/// The task identifier for the test number `n`.
pub fn task_id(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}

/// A context reference identifier for the test number `n` and the slot `k` of the input.
pub fn context_id(n: u32, slot: u32) -> Id {
    id(&format!("ctx_{:032x}", n * 10 + slot))
}

/// The input bytes of the change review, bound to the task and its context identifiers.
pub fn input_bytes(n: u32) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(
        &fs::read(fixture("workflows/change-review-input.json")).expect("the input fixture exists"),
    )
    .expect("the input fixture is JSON");
    for (member, slot) in [("diff_ref", 1), ("policy_ref", 2)] {
        value[member]["task_id"] = json!(task_id(n).as_str());
        value[member]["context_ref_id"] = json!(context_id(n, slot).as_str());
    }
    serde_json::to_vec(&value).expect("the input serializes")
}

/// The context reference of the input, parsed from the input bytes.
pub fn embedded_refs(n: u32) -> Vec<Value> {
    let value: Value = serde_json::from_slice(&input_bytes(n)).expect("the input is JSON");
    vec![value["diff_ref"].clone(), value["policy_ref"].clone()]
}

pub fn create_request(n: u32) -> task_runtime_runtime::tasks::CreateTaskRequest {
    task_runtime_runtime::tasks::CreateTaskRequest {
        task_id: task_id(n),
        org_id: id(ORG),
        workflow_id: "change-review".to_owned(),
        workflow_version: 1,
        input: input_bytes(n),
        context_refs: Vec::new(),
        trigger_kind: task_runtime_core::records::task_run::TriggerKind::Person,
        trigger_ref: "person:operator-1".to_owned(),
        retention_class: "default".to_owned(),
        external_refs: Vec::new(),
    }
}

/// A grant that covers one inference request of the task, for the given token budget.
pub fn inference_grant_request(
    n: u32,
    grant_seq: u32,
    tokens: u64,
) -> task_runtime_runtime::tasks::GrantRequest {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues, Delegation};
    task_runtime_runtime::tasks::GrantRequest {
        grant_id: id(&format!("grt_{:032x}", 0x200 + grant_seq)),
        grant_version: 1,
        org_unit_id: None,
        org_id: id(ORG),
        task_id: task_id(n),
        subject: "local:operator-1".to_owned(),
        audience: "inference".to_owned(),
        actions: vec!["inference".to_owned()],
        targets: vec!["inference/local-1".to_owned()],
        context_limits: Vec::new(),
        budget_limits: BudgetValues::new(vec![
            BudgetValue {
                unit: "operations".to_owned(),
                amount: 1,
            },
            BudgetValue {
                unit: "tokens".to_owned(),
                amount: tokens,
            },
        ])
        .expect("the budget values are unique"),
        required_approval_class: "not_required".to_owned(),
        not_before: at(NOW),
        expires_at: at("2026-10-31T13:00:00.000+00:00"),
        delegation: Delegation::None,
    }
}

pub fn grant_request(n: u32, grant_seq: u32) -> task_runtime_runtime::tasks::GrantRequest {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues, Delegation};
    task_runtime_runtime::tasks::GrantRequest {
        grant_id: id(&format!("grt_{:032x}", 0x100 + grant_seq)),
        grant_version: 1,
        org_unit_id: None,
        org_id: id(ORG),
        task_id: task_id(n),
        subject: "local:operator-1".to_owned(),
        audience: "merge_change".to_owned(),
        actions: vec!["merge".to_owned()],
        targets: vec![TARGET.to_owned()],
        context_limits: Vec::new(),
        budget_limits: BudgetValues::new(vec![
            BudgetValue {
                unit: "operations".to_owned(),
                amount: 1,
            },
            BudgetValue {
                unit: "tokens".to_owned(),
                amount: 1000,
            },
        ])
        .expect("the budget values are unique"),
        required_approval_class: "required".to_owned(),
        not_before: at(NOW),
        expires_at: at("2026-10-31T13:00:00.000+00:00"),
        delegation: Delegation::None,
    }
}

/// Returns the conformance profile. With no mutation, this is the shipped fixture, byte for byte.
/// A mutation changes anything in a copy of it, then the digest is recomputed.
pub fn derived_profile(mutation: Option<fn(&mut Value)>) -> (ExecutionAssuranceProfile, Vec<u8>) {
    let shipped =
        fs::read(fixture("profiles/conformance-process-1.json")).expect("profile fixture");
    let Some(change) = mutation else {
        let profile = parse_profile(&shipped, at(NOW)).expect("the shipped profile is valid");
        return (profile, shipped);
    };
    let mut value: Value = serde_json::from_slice(&shipped).expect("profile fixture is JSON");
    change(&mut value);
    value["profile_digest"] = json!(Digest::sha256(b"placeholder").to_string());
    let bytes = serde_json::to_vec(&value).expect("the profile serializes");
    let typed: ExecutionAssuranceProfile =
        strict_json::from_slice(&bytes, StrictMode::NoFloats).expect("the derived profile parses");
    value["profile_digest"] = json!(profile_digest(&typed)
        .expect("the digest computes")
        .to_string());
    let bytes = serde_json::to_vec(&value).expect("the profile serializes");
    let profile = parse_profile(&bytes, at(NOW)).expect("the derived profile is valid");
    (profile, bytes)
}

/// The seed of the first test key of RFC 8032. Its public key is the one of the reference trust
/// source.
const PUBLISHER_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

/// Signs a profile as the reference publisher and names the reference trust source. The digest of
/// the profile does not cover the signature, so the digest stays as it is.
pub fn publisher_signed(bytes: &[u8]) -> (ExecutionAssuranceProfile, Vec<u8>) {
    use task_runtime_core::ed25519::{Signer, SigningKey};
    let mut value: Value = serde_json::from_slice(bytes).expect("the profile is JSON");
    value["publisher_provenance"] = json!({
        "method": "publisher-signature",
        "signature_profile": "ed25519-execution-profile-provenance-v1",
        "signature": "0".repeat(128),
    });
    value["trust_source_ref"] = json!("reference-trust");
    value["trust_source_version"] = json!(1);
    let typed: ExecutionAssuranceProfile = strict_json::from_slice(
        &serde_json::to_vec(&value).expect("the profile serializes"),
        StrictMode::NoFloats,
    )
    .expect("the profile parses");
    let digest = profile_digest(&typed).expect("the digest computes");
    let seed: [u8; 32] = hex::decode(PUBLISHER_SEED)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let signature = SigningKey::from_bytes(&seed)
        .sign(format!("task-runtime/execution-profile-provenance/v1\n{digest}").as_bytes());
    value["publisher_provenance"]["signature"] = json!(hex::encode(signature.to_bytes()));
    let bytes = serde_json::to_vec(&value).expect("the profile serializes");
    let profile = parse_profile(&bytes, at(NOW)).expect("the signed profile is valid");
    (profile, bytes)
}

pub fn workflow() -> WorkflowContract {
    strict_json::from_slice(
        &fs::read(fixture("workflows/change-review-1.json")).expect("workflow fixture"),
        StrictMode::NoFloats,
    )
    .expect("workflow fixture parses")
}

pub fn merge_config() -> MergeChangeConfig {
    MergeChangeConfig {
        origin: task_runtime_adapters::transport::Origin::parse("https://changes.example.com")
            .expect("origin"),
        merge_methods: vec!["merge".to_owned(), "squash".to_owned()],
        timeout_ms: 10_000,
        credential_ref: "merge-change-token".to_owned(),
    }
}

/// The configuration of the test runtime, over the given state directory.
pub fn runtime_config(state_dir: PathBuf, message_overhead_units: u64) -> RuntimeConfig {
    let mut approval_scopes = BTreeMap::new();
    approval_scopes.insert(
        APPROVER,
        ApprovalScopeConfig {
            methods: vec!["merge".to_owned()],
            targets: vec![TARGET.to_owned()],
        },
    );
    let mut workflow_profiles = BTreeMap::new();
    workflow_profiles.insert(
        "change-review".to_owned(),
        (id(PROFILE_ID), "1.0.0".to_owned()),
    );
    let evidence_export_dir = state_dir.parent().map(|parent| parent.join("bundles"));
    RuntimeConfig {
        pinned_sim_actuators: Default::default(),
        audit_storage_guard: None,
        motion_activation_gate: None,
        authority_hardening: task_runtime_runtime::config::AuthorityHardening::Standard,
        state_dir,
        harness_command: vec!["/usr/bin/true".to_owned()],
        workflows: vec![workflow()],
        workflow_profiles,
        max_approval_lifetime_seconds: 900,
        max_action_lifetime_seconds: 900,
        inference_credential_ref: "inference-token".to_owned(),
        action_credential_refs: BTreeMap::from([(
            "merge_change".to_owned(),
            "merge-change-token".to_owned(),
        )]),
        evidence_signing_keys: BTreeMap::from([(
            "audit-key-1".to_owned(),
            EvidenceSigningKey {
                credential_ref: "bundle-seed".to_owned(),
                org_ids: vec![id(ORG)],
            },
        )]),
        evidence_export_dir,
        approval_scopes,
        bridge_max_line_bytes: 65_536,
        inference_message_overhead_units: message_overhead_units,
    }
}

/// A workspace adapter that records each start, can refuse the start, and reads the store at the
/// moment of the start.
pub struct RecordingWorkspace {
    inner: Arc<dyn WorkspaceAdapter>,
    fail: bool,
    admin: Arc<Store>,
    pub leases: Mutex<Vec<task_runtime_core::records::lease::ExecutionLease>>,
    /// For each start: whether the lease was stored and the stored run epoch of the task.
    pub seen: Mutex<Vec<(bool, Option<u64>)>>,
}

#[async_trait]
impl task_runtime_adapters::traits::WorkspaceAdapter for RecordingWorkspace {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        self.inner.instance()
    }

    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        let seen = self
            .admin
            .read(|tx| {
                let lease = tx.get_lease(&spec.lease.lease_id)?.is_some();
                let epoch = tx.get_task(&spec.task_id)?.map(|task| task.run_epoch);
                Ok((lease, epoch))
            })
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        self.seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(seen);
        self.leases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(spec.lease.clone());
        if self.fail {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.inner.start(spec).await
    }
}

/// Options that change the fixture adapters for one test.
#[derive(Default)]
pub struct Setup {
    pub owned_placement: bool,
    pub profile_mutation: Option<fn(&mut Value)>,
    pub observations: Option<Vec<Observation>>,
    pub drain: bool,
    pub fail_start: bool,
    /// Replaces the recording workspace, for a test that controls the start.
    pub workspace: Option<Arc<dyn WorkspaceAdapter>>,
    /// Replaces the approval scope of the approver.
    pub approval_scope: Option<ApprovalScopeConfig>,
    /// Replaces the inference adapter.
    pub inference: Option<Arc<dyn InferenceAdapter>>,
    /// The prompt tokens that each message and the reply add to a prompt, in the configuration.
    pub inference_message_overhead_units: u64,
    /// Starts each run in a lane that stays open until its test drops it, as the recording
    /// workspace's inner adapter. Without it, the run ends on its first read of the empty channel.
    pub lanes: Option<Arc<LaneWorkspace>>,
    /// Replaces the merge-change action adapter, for a test that controls how a proposal resolves.
    pub action_adapter: Option<Arc<dyn ActionAdapter>>,
    /// Builds the merge-change action adapter on top of the harness target, so the target still
    /// counts each send.
    pub wrap_action: Option<WrapAction>,
    /// Ticks on each read of the lifecycle status.
    pub lifecycle_hook: Option<Arc<Hook>>,
    /// Replaces the lifecycle source, for a test that changes what the source reports.
    pub lifecycle: Option<Arc<dyn LifecycleStatus>>,
    /// When set, the revocation source reports every grant revoked once the flag is true.
    pub revoke_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Leaves the configuration with no credential reference for the action adapters.
    pub without_action_credential_refs: bool,
    /// Accepts the profile with no trust source.
    pub accept_without_trust: bool,
    /// The text of the trust source file. The default is the reference trust source.
    pub trust_text: Option<String>,
    /// How long an approval stays valid, in seconds. The default is 900.
    pub approval_lifetime_seconds: Option<u64>,
    /// Ticks on each read of the policy.
    pub policy_hook: Option<Arc<Hook>>,
    /// Replaces the target status query of the merge-change adapter.
    pub status: Option<Arc<dyn TargetStatus>>,
    /// Builds the clock that the runtime reads from the clock of the harness.
    pub clock_wrapper: Option<ClockWrapper>,
    /// Replaces the revocation file of the fixture.
    pub revocation_path: Option<PathBuf>,
    /// Signs the profile as the reference publisher and accepts it through the publisher path.
    pub publisher_signed: bool,
}

/// Builds a clock over the clock of a harness.
pub type ClockWrapper = Box<dyn FnOnce(Arc<TestClock>) -> Arc<dyn TrustedTime>>;

/// The adapters of a harness, shared by every runtime that the harness builds over its state
/// directory.
#[derive(Clone)]
pub struct Parts {
    pub identity: Arc<dyn task_runtime_adapters::traits::IdentitySource>,
    pub policy: Arc<dyn task_runtime_adapters::traits::PolicySource>,
    pub revocation: Arc<dyn task_runtime_adapters::traits::RevocationSource>,
    pub secrets: Arc<dyn SecretSource>,
    pub profile_source: Arc<dyn task_runtime_adapters::traits::ExecutionProfileSource>,
    pub lifecycle: Arc<dyn LifecycleStatus>,
    pub time: Arc<dyn TrustedTime>,
    pub workspace: Arc<dyn WorkspaceAdapter>,
    pub observations: Arc<dyn AdmissionEvidenceSource>,
    pub placement: Arc<dyn task_runtime_adapters::traits::PlacementAdapter>,
    pub inference: Arc<dyn InferenceAdapter>,
    pub actions: BTreeMap<String, Arc<dyn ActionAdapter>>,
    pub target_status: BTreeMap<String, Arc<dyn TargetStatus>>,
}

impl Parts {
    /// Returns a fresh adapter set over the same adapters.
    pub fn adapters(&self) -> Adapters {
        Adapters {
            identity: Arc::clone(&self.identity),
            policy: Arc::clone(&self.policy),
            revocation: Arc::clone(&self.revocation),
            secrets: Arc::clone(&self.secrets),
            profile_source: Arc::clone(&self.profile_source),
            lifecycle: Arc::clone(&self.lifecycle),
            time: Arc::clone(&self.time),
            workspace: Arc::clone(&self.workspace),
            observations: Arc::clone(&self.observations),
            placement: Arc::clone(&self.placement),
            inference: Arc::clone(&self.inference),
            actions: self.actions.clone(),
            target_status: self.target_status.clone(),
        }
    }
}

/// The state of one test: the runtime, a second store on the same file, and the fixtures.
pub struct Harness {
    pub dir: tempfile::TempDir,
    pub state_dir: PathBuf,
    pub runtime: Runtime,
    pub admin: Arc<Store>,
    pub clock: Arc<TestClock>,
    pub workspace: Arc<RecordingWorkspace>,
    pub profile: ExecutionAssuranceProfile,
    pub acceptance: ExecutionProfileAcceptance,
    /// The merge target. It answers dispatches and status queries, and it counts each send.
    pub target: Arc<FakeTarget>,
    /// The secret source of the runtime. It records each resolve.
    pub secrets: Arc<RecordingSecrets>,
    /// The adapters, for a runtime that restarts over the same state directory.
    pub parts: Parts,
    /// The configuration that the first runtime was built with.
    pub config: RuntimeConfig,
    /// The lock of the state directory. Every runtime of the harness shares it.
    pub lock: StateDirLock,
    database: PathBuf,
}

pub fn boot_instance() -> InstanceIdentity {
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

pub fn write_secret(dir: &Path, name: &str, value: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(dir).expect("secret directory");
    let path = dir.join(name);
    fs::write(&path, value).expect("secret file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secret mode");
}

impl Harness {
    pub fn build(setup: Setup) -> Harness {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("a temporary directory");
        let root = dir.path().to_path_buf();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("temp dir mode");
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).expect("state directory");
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("state dir mode");

        let policies = root.join("policies");
        fs::create_dir_all(&policies).expect("policy directory");
        fs::copy(
            fixture("config/policy-change-review-1.json"),
            policies.join(format!("{ORG}.json")),
        )
        .expect("policy record");

        let role_map = root.join("role-map.toml");
        fs::copy(fixture("config/role-map.toml"), &role_map).expect("role map");
        let observations_path = root.join("observations.json");
        fs::copy(fixture("config/observations.json"), &observations_path)
            .expect("observation file");

        let secrets = root.join("secrets");
        write_secret(&secrets, "merge-change-token", "test-credential-value");
        write_secret(&secrets, "inference-token", "test-inference-value");

        let (profile, profile_bytes) = derived_profile(setup.profile_mutation);
        let (profile, profile_bytes) = if setup.publisher_signed {
            publisher_signed(&profile_bytes)
        } else {
            (profile, profile_bytes)
        };
        let profiles_dir = root.join("profiles").join(PROFILE_ID);
        fs::create_dir_all(&profiles_dir).expect("profile directory");
        fs::write(profiles_dir.join("1.0.0.json"), &profile_bytes).expect("profile file");

        let lifecycle = root.join("lifecycle.json");
        let drain = if setup.drain { "true" } else { "false" };
        fs::write(
            &lifecycle,
            format!(
                r#"{{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":{drain}}}"#
            ),
        )
        .expect("lifecycle file");

        let database = root.join("store.db");
        let options = || OpenOptions {
            busy_timeout_ms: 2_000,
            new_epoch: id("db_00000000000000000000000000000001"),
        };
        let admin = Arc::new(Store::open(&database, options()).expect("store opens"));

        let trust_path = root.join("trust.json");
        fs::write(
            &trust_path,
            setup
                .trust_text
                .clone()
                .unwrap_or_else(reference_trust_text),
        )
        .expect("trust source file");
        let trust = load_trust_source(
            &fs::read(fixture("trust/reference-1.json")).expect("the trust source file exists"),
        )
        .expect("the trust source loads");
        let accepted_source = if setup.accept_without_trust {
            None
        } else {
            Some(&trust)
        };
        let principal = "local:operator-3".to_owned();
        let acceptance = decide_acceptance(
            &profile,
            accepted_source,
            if setup.publisher_signed {
                ProvenanceDecision::PublisherVerified { principal }
            } else {
                ProvenanceDecision::AdministratorAccepted { principal }
            },
            None,
            None,
            at(NOW),
            id(ACCEPTANCE_ID),
        )
        .expect("the acceptance decision");
        admin
            .accept_profile(&DecisionRequest {
                profile: profile.clone(),
                decision: acceptance.clone(),
                expected_version: None,
                scope: scope(PROFILE_ADMIN, "AcceptExecutionProfile"),
                key: "accept-profile-1".to_owned(),
                request_digest: Digest::sha256(b"accept-profile-1"),
                peer: peer(PROFILE_ADMIN, "AcceptExecutionProfile"),
                actor: "local:operator-3".to_owned(),
                now: at(NOW),
            })
            .expect("the profile is accepted");

        let clock = Arc::new(TestClock::new(at(NOW), 1_000));
        let inner: Arc<dyn WorkspaceAdapter> = match &setup.lanes {
            Some(lanes) => Arc::clone(lanes) as Arc<dyn WorkspaceAdapter>,
            None => Arc::new(ScriptedWorkspace::new(boot_instance(), Vec::new())),
        };
        let workspace = Arc::new(RecordingWorkspace {
            inner,
            fail: setup.fail_start,
            admin: Arc::clone(&admin),
            leases: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
        });
        let target = Arc::new(
            FakeTarget::new(merge_config(), Script::Accept).expect("the fake target builds"),
        );
        let observations: Arc<dyn AdmissionEvidenceSource> = match setup.observations {
            Some(list) => Arc::new(FakeObservations::new(list)),
            None => Arc::new(FileObservationSource {
                path: observations_path,
            }),
        };
        let recording = Arc::new(RecordingSecrets {
            inner: FileSecretSource { dir: secrets },
            admin: Arc::clone(&admin),
            calls: Mutex::new(Vec::new()),
            fail: std::sync::atomic::AtomicBool::new(false),
            resolve_hook: Hook::default(),
        });
        let merge_adapter: Arc<dyn ActionAdapter> = match (setup.action_adapter, setup.wrap_action)
        {
            (Some(adapter), _) => adapter,
            (None, Some(wrap)) => wrap(Arc::clone(&target)),
            (None, None) => Arc::clone(&target) as Arc<dyn ActionAdapter>,
        };
        let actions: BTreeMap<String, Arc<dyn ActionAdapter>> =
            BTreeMap::from([("merge_change".to_owned(), merge_adapter)]);
        let status: Arc<dyn TargetStatus> = match setup.status {
            Some(status) => status,
            None => target.clone() as _,
        };
        let target_status: BTreeMap<String, Arc<dyn TargetStatus>> =
            BTreeMap::from([("merge_change".to_owned(), status)]);
        let parts = Parts {
            identity: Arc::new(FileIdentitySource { path: role_map }),
            policy: match setup.policy_hook {
                Some(hook) => Arc::new(HookedPolicy {
                    inner: FilePolicySource {
                        dir: policies.clone(),
                    },
                    hook,
                }),
                None => Arc::new(FilePolicySource {
                    dir: policies.clone(),
                }),
            },
            revocation: Arc::new(FlagRevocation {
                inner: FileRevocationSource {
                    path: setup.revocation_path.unwrap_or_else(|| {
                        let path = root.join("revocation.json");
                        fs::copy(fixture("config/revocation.json"), &path).unwrap();
                        path
                    }),
                },
                flag: setup.revoke_flag,
            }),
            secrets: Arc::clone(&recording) as Arc<dyn SecretSource>,
            profile_source: Arc::new(FileProfileSource {
                profiles_dir: root.join("profiles"),
                trust_path,
            }),
            lifecycle: match (setup.lifecycle, setup.lifecycle_hook) {
                (Some(source), _) => source,
                (None, Some(hook)) => Arc::new(HookedLifecycle {
                    inner: FileLifecycleStatus { path: lifecycle },
                    hook,
                }),
                (None, None) => Arc::new(FileLifecycleStatus { path: lifecycle }),
            },
            time: match setup.clock_wrapper {
                Some(wrap) => wrap(Arc::clone(&clock)),
                None => Arc::clone(&clock) as Arc<dyn TrustedTime>,
            },
            workspace: setup
                .workspace
                .unwrap_or_else(|| Arc::clone(&workspace) as Arc<dyn WorkspaceAdapter>),
            observations,
            placement: Arc::new((if setup.owned_placement {
                StaticPlacement::verified_owned
            } else {
                StaticPlacement::new
            })(PlacementConfig {
                endpoint_ref: "inference/local-1".to_owned(),
                model_ref: "model/local-1".to_owned(),
                placement_source_revision: "1".to_owned(),
            })),
            inference: setup.inference.unwrap_or_else(|| {
                Arc::new(FakeInference::new(
                    "inference/local-1",
                    "answered",
                    3,
                    4,
                    false,
                ))
            }),
            actions,
            target_status,
        };
        let runtime_store = Store::open(&database, options()).expect("runtime store opens");
        let mut config = runtime_config(state_dir.clone(), setup.inference_message_overhead_units);
        if let Some(scope) = setup.approval_scope {
            config.approval_scopes.insert(APPROVER, scope);
        }
        if setup.without_action_credential_refs {
            config.action_credential_refs.clear();
        }
        if let Some(seconds) = setup.approval_lifetime_seconds {
            config.max_approval_lifetime_seconds = seconds;
        }
        if let Some(root) = &config.evidence_export_dir {
            fs::create_dir_all(root).expect("the export directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(root, fs::Permissions::from_mode(0o700))
                    .expect("the export directory mode");
            }
        }
        let lock = StateDirLock::acquire(&state_dir).expect("the state directory lock is taken");
        let runtime = Runtime::new(
            runtime_store,
            parts.adapters(),
            config.clone(),
            lock.clone(),
        )
        .expect("the runtime builds");
        Harness {
            dir,
            state_dir,
            runtime,
            admin,
            clock,
            workspace,
            profile,
            acceptance,
            target,
            secrets: recording,
            parts,
            config,
            lock,
            database,
        }
    }

    /// Builds a second runtime over the same state directory, the same store file, and the same
    /// adapters, with no run registered. It stands for a process that starts again.
    pub fn restart(&self) -> Runtime {
        self.restart_with(|_| {})
    }

    /// Like `restart`, with a change to the configuration of the new runtime.
    pub fn restart_with(&self, change: impl FnOnce(&mut RuntimeConfig)) -> Runtime {
        self.restart_on(self.parts.clone(), change)
    }

    /// Like `restart_with`, over the given adapters.
    pub fn restart_on(&self, parts: Parts, change: impl FnOnce(&mut RuntimeConfig)) -> Runtime {
        let store = Store::open(
            &self.database,
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: id("db_00000000000000000000000000000001"),
            },
        )
        .expect("the store opens again");
        let mut config = self.config.clone();
        change(&mut config);
        Runtime::new(store, parts.adapters(), config, self.lock.clone())
            .expect("the runtime builds again")
    }

    /// Builds a runtime over the same store file and adapters with the given lock, and returns
    /// the refusal of the build.
    pub fn try_restart_with_lock(&self, lock: StateDirLock) -> Result<Runtime, RuntimeError> {
        self.try_restart_at(self.state_dir.clone(), lock)
    }

    /// Like `try_restart_with_lock`, with the state directory of the configuration spelled as
    /// `state_dir`.
    pub fn try_restart_at(
        &self,
        state_dir: PathBuf,
        lock: StateDirLock,
    ) -> Result<Runtime, RuntimeError> {
        let mut config = self.config.clone();
        config.state_dir = state_dir;
        let store = Store::open(
            &self.database,
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: id("db_00000000000000000000000000000001"),
            },
        )
        .expect("the store opens again");
        Runtime::new(store, self.parts.adapters(), config, lock)
    }

    /// Returns a closure that withdraws the accepted profile, for a hook.
    pub fn withdrawer(&self) -> impl FnOnce() + Send + 'static {
        let admin = Arc::clone(&self.admin);
        let profile = self.profile.clone();
        let acceptance = self.acceptance.clone();
        move || withdraw_profile_of(&admin, &profile, &acceptance)
    }

    /// Withdraws the accepted profile through the profile administrator.
    pub fn withdraw_profile(&self) {
        withdraw_profile_of(&self.admin, &self.profile, &self.acceptance);
    }

    /// Replaces the observation file. The observation source reads the file on each call.
    pub fn write_observations(&self, text: &str) {
        fs::write(self.dir.path().join("observations.json"), text).expect("observations written");
    }

    /// Replaces the role map. The identity source reads the file on each call.
    pub fn write_role_map(&self, text: &str) {
        fs::write(self.dir.path().join("role-map.toml"), text).expect("role map written");
    }

    /// Rewrites the policy record of the organization, with its digest recomputed. The policy
    /// row is stored when the task is created, so call this before the task exists.
    pub fn write_policy(&self, mutate: fn(&mut Value)) {
        write_policy_file(self.dir.path(), mutate);
    }

    /// Returns a closure that rewrites the policy record, for a hook.
    pub fn policy_writer(&self, mutate: fn(&mut Value)) -> impl FnOnce() + Send + 'static {
        let root = self.dir.path().to_path_buf();
        move || write_policy_file(&root, mutate)
    }

    /// Replaces the trust source file. The profile source reads the file on each call.
    pub fn write_trust(&self, text: &str) {
        fs::write(self.dir.path().join("trust.json"), text).expect("trust source written");
    }

    /// Returns a closure that replaces the trust source file, for a hook.
    pub fn trust_writer(&self, text: String) -> impl FnOnce() + Send + 'static {
        let path = self.dir.path().join("trust.json");
        move || fs::write(path, text).expect("trust source written")
    }

    /// Returns the stored task, if any.
    pub fn task(&self, task_id: &Id) -> Option<task_runtime_core::records::task_run::TaskRun> {
        self.admin
            .read(|tx| tx.get_task(task_id))
            .expect("the task reads")
    }

    /// Builds a runtime over a state directory that holds a restored database, with the adapters
    /// of this harness. The second value is a reader on the same database file.
    pub fn runtime_over(&self, state_dir: &Path) -> (Runtime, Arc<Store>) {
        let database = state_dir.join("store.db");
        let options = || OpenOptions {
            busy_timeout_ms: 2_000,
            new_epoch: id("db_00000000000000000000000000000001"),
        };
        let reader = Arc::new(Store::open(&database, options()).expect("the restored store opens"));
        let store = Store::open(&database, options()).expect("the runtime store opens");
        let lock = StateDirLock::acquire(state_dir).expect("the state directory lock is taken");
        let mut config = self.config.clone();
        config.state_dir = state_dir.to_path_buf();
        let runtime = Runtime::new(store, self.parts.adapters(), config, lock)
            .expect("the runtime builds over the restored directory");
        (runtime, reader)
    }

    /// Returns the path of the input file of a task.
    pub fn input_path(&self, task_id: &Id) -> PathBuf {
        self.state_dir
            .join("inputs")
            .join(format!("{}.json", task_id.as_str()))
    }
}

/// The observations of the fixture, as the file holds them.
pub fn observations_fixture() -> String {
    fs::read_to_string(fixture("config/observations.json")).expect("observation fixture")
}

/// The role map of the fixture, with the person subject of one local user removed.
pub fn role_map_without_subject(uid: u32) -> String {
    let text = fs::read_to_string(fixture("config/role-map.toml")).expect("role map fixture");
    text.split("[[entries]]")
        .map(|block| {
            if block.contains(&format!("uid = {uid}\n")) {
                block
                    .lines()
                    .filter(|line| !line.starts_with("person_subject"))
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            } else {
                block.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("[[entries]]")
}

pub fn scope(uid: u32, method: &str) -> IdempotencyScope {
    IdempotencyScope {
        org_id: id(ORG),
        method: method.to_owned(),
        principal: format!("uid:{uid}"),
    }
}

pub fn peer(uid: u32, method: &str) -> Peer {
    Peer {
        uid,
        role: Some(Role::ProfileAdministrator),
        method: method.to_owned(),
    }
}

/// Returns the digest of the task input as the runtime defines it: the canonical bytes of the
/// parsed input with the domain member added.
pub fn expected_input_digest(input: &[u8]) -> Digest {
    let value: Value = serde_json::from_slice(input).expect("the input is JSON");
    let mut object = value.as_object().expect("the input is an object").clone();
    object.insert("domain".to_owned(), json!("task-runtime.task-input"));
    Digest::sha256(&canonical::bytes(&Value::Object(object)).expect("canonical bytes"))
}

/// Returns the digest of a policy record as the runtime defines it: the canonical bytes of the
/// record without its digest member, with the domain member `task-runtime.policy`.
pub fn policy_digest_of(value: &Value) -> Digest {
    let mut object = value.clone();
    let members = object.as_object_mut().expect("the policy is an object");
    members.remove("policy_digest");
    members.insert("domain".to_owned(), json!("task-runtime.policy"));
    Digest::sha256(&canonical::bytes(&object).expect("canonical bytes"))
}

/// Checks that the latest evidence entry of each row names the row's stored version and digest.
/// An entry that names a state the row never committed fails the check only when it is the
/// latest one, so a test that proposes an action also counts the entries of the attempt.
pub fn assert_latest_entries_match(admin: &Store) {
    let rows = admin.evidence_walk(0).expect("the chain walks");
    let mut latest: Vec<&task_runtime_store::EvidenceRow> = Vec::new();
    for row in &rows {
        match latest
            .iter_mut()
            .find(|seen| seen.entry.object == row.entry.object)
        {
            Some(seen) => *seen = row,
            None => latest.push(row),
        }
    }
    for row in latest {
        let object = &row.entry.object;
        let state = admin
            .read(|tx| tx.object_state(object))
            .expect("the state reads")
            .expect("the row is stored");
        assert_eq!(
            (row.entry.object_version, &row.entry.object_digest),
            (state.version, &state.digest),
            "the latest entry of {:?} names the stored state",
            object.kind
        );
    }
}

/// One channel of a started workspace, as the test side holds it. Lines sent on `lines` reach the
/// runtime, and each line the runtime writes arrives on `answers`. Dropping `lines` ends the
/// channel.
pub struct Lane {
    /// Sends one line to the runtime.
    pub lines: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// Receives each line that the runtime writes.
    pub answers: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

#[derive(Default)]
pub struct CriticGate {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}
impl CriticGate {
    async fn wait(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

/// A workspace whose channels the test drives. Each start opens one channel and queues its lane,
/// and the test takes the lanes in the order of the starts. A channel stays open until the test
/// drops its lane, so a run waits for the test.
pub struct LaneWorkspace {
    pub fail_stop: Mutex<Option<Id>>,
    pub launch_gate: Mutex<Option<Arc<CriticGate>>>,
    pub stop_gate: Mutex<Option<Arc<CriticGate>>>,
    pub stopped_critics: Mutex<Vec<Id>>,
    instance: InstanceIdentity,
    lanes: Mutex<std::collections::VecDeque<Lane>>,
    stops: Arc<std::sync::atomic::AtomicUsize>,
    /// When set, a write of the runtime to a lane waits for a permit.
    send_gate: Option<Arc<tokio::sync::Semaphore>>,
    sends_began: Arc<std::sync::atomic::AtomicUsize>,
}

impl LaneWorkspace {
    /// Builds a workspace on the given instance.
    pub fn new(instance: InstanceIdentity) -> Self {
        Self {
            instance,
            fail_stop: Mutex::default(),
            launch_gate: Mutex::default(),
            stop_gate: Mutex::default(),
            stopped_critics: Mutex::default(),
            lanes: Mutex::new(std::collections::VecDeque::new()),
            stops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            send_gate: None,
            sends_began: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Makes every write of the runtime to a lane wait until the test releases it, as a harness
    /// that stopped reading its input does.
    pub fn with_blocked_sends(mut self) -> Self {
        self.send_gate = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        self
    }

    /// Lets one blocked write return.
    pub fn release_send(&self) {
        if let Some(gate) = &self.send_gate {
            gate.add_permits(1);
        }
    }

    /// How many writes have begun.
    pub fn sends_began(&self) -> usize {
        self.sends_began.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Takes the lane of the oldest start that no test has taken yet.
    pub fn take_lane(&self) -> Lane {
        self.lanes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .expect("a started workspace queued a lane")
    }

    /// Returns how many workspace handles the runtime has stopped.
    pub fn stops(&self) -> usize {
        self.stops.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl WorkspaceAdapter for LaneWorkspace {
    async fn launch_critic(
        &self,
        drive: task_runtime_adapters::traits::ReadOnlyDrive,
    ) -> Result<(), ReasonCode> {
        assert_eq!(
            drive.snapshot_sha256,
            task_runtime_core::digest::Digest::sha256(&drive.bytes)
        );
        assert_eq!(&drive.bytes[..11], b"src/main.rs");
        assert_eq!(drive.bytes[156], b'0');
        assert_eq!(&drive.bytes[512..518], b"review");
        let gate = self.launch_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.wait().await;
        }
        Ok(())
    }
    async fn stop_critic(&self, id: &Id) -> Result<(), ReasonCode> {
        let gate = self.stop_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.wait().await;
        }
        if self.fail_stop.lock().unwrap().as_ref() == Some(id) {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.stopped_critics.lock().unwrap().push(id.clone());
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::WorkspaceStart])
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Ok(self.instance.clone())
    }

    async fn start(&self, _spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        let (lines, input) = tokio::sync::mpsc::unbounded_channel();
        let (output, answers) = tokio::sync::mpsc::unbounded_channel();
        self.lanes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push_back(Lane { lines, answers });
        Ok(Box::new(LaneHandle {
            instance: self.instance.clone(),
            channel: LaneChannel {
                input,
                output,
                gate: self.send_gate.clone(),
                began: Arc::clone(&self.sends_began),
            },
            stops: Arc::clone(&self.stops),
        }))
    }
}

struct LaneHandle {
    instance: InstanceIdentity,
    channel: LaneChannel,
    stops: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait]
impl WorkspaceHandle for LaneHandle {
    fn instance(&self) -> &InstanceIdentity {
        &self.instance
    }

    fn channel(&mut self) -> &mut dyn Channel {
        &mut self.channel
    }

    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        self.stops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(StopOutcome::Exited(Some(0)))
    }
}

struct LaneChannel {
    input: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    output: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    gate: Option<Arc<tokio::sync::Semaphore>>,
    began: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait]
impl Channel for LaneChannel {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        Ok(self.input.recv().await)
    }

    async fn send(&mut self, line: &[u8]) -> Result<(), ReasonCode> {
        if line.contains(&b'\n') {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.began.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(gate) = &self.gate {
            gate.acquire().await.expect("the gate stays open").forget();
        }
        self.output
            .send(line.to_vec())
            .map_err(|_| ReasonCode::DependencyUnavailable)
    }
}

/// The setup of a test whose workspace is driven through lanes.
pub fn lane_setup(lanes: &Arc<LaneWorkspace>) -> Setup {
    Setup {
        workspace: Some(Arc::clone(lanes) as Arc<dyn WorkspaceAdapter>),
        ..Setup::default()
    }
}

/// Withdraws the accepted profile through the profile administrator.
pub fn withdraw_profile_of(
    admin: &Store,
    profile: &ExecutionAssuranceProfile,
    acceptance: &ExecutionProfileAcceptance,
) {
    let withdrawn = task_runtime_core::profile::withdraw(
        acceptance,
        ReasonCode::ProfileWithdrawn,
        "local:operator-3",
        at(NOW),
        id(WITHDRAWAL_ID),
    )
    .expect("the withdrawal decision");
    admin
        .withdraw_profile(&DecisionRequest {
            profile: profile.clone(),
            decision: withdrawn,
            expected_version: Some(1),
            scope: scope(PROFILE_ADMIN, "WithdrawExecutionProfile"),
            key: "withdraw-profile-1".to_owned(),
            request_digest: Digest::sha256(b"withdraw-profile-1"),
            peer: peer(PROFILE_ADMIN, "WithdrawExecutionProfile"),
            actor: "local:operator-3".to_owned(),
            now: at(NOW),
        })
        .expect("the profile is withdrawn");
}

/// The calls left before a hook fires, and the action it runs.
type Armed = (usize, Box<dyn FnOnce() + Send>);

/// An action that runs when a call counter reaches a set count. A test arms it after the harness
/// exists, so the action can use the harness.
#[derive(Default)]
pub struct Hook {
    armed: Mutex<Option<Armed>>,
}

impl Hook {
    /// Runs `action` on the `call`-th tick from now. The first tick is call 1.
    pub fn arm(&self, call: usize, action: impl FnOnce() + Send + 'static) {
        *self.armed.lock().unwrap_or_else(|p| p.into_inner()) = Some((call, Box::new(action)));
    }

    /// Counts one call, and runs the action when the count is reached.
    pub fn tick(&self) {
        let due = {
            let mut armed = self.armed.lock().unwrap_or_else(|p| p.into_inner());
            match armed.take() {
                Some((1, action)) => Some(action),
                Some((remaining, action)) => {
                    *armed = Some((remaining - 1, action));
                    None
                }
                None => None,
            }
        };
        if let Some(action) = due {
            action();
        }
    }
}

/// A lifecycle source that ticks a hook on each read.
pub struct HookedLifecycle {
    inner: FileLifecycleStatus,
    hook: Arc<Hook>,
}

#[async_trait]
impl LifecycleStatus for HookedLifecycle {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn current(&self) -> Result<LifecycleReading, ReasonCode> {
        self.hook.tick();
        self.inner.current().await
    }

    async fn acknowledge_drain(
        &self,
        generation: u64,
        state: DrainState,
    ) -> Result<(), ReasonCode> {
        self.inner.acknowledge_drain(generation, state).await
    }
}

/// One call that the runtime made on a lifecycle source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleCall {
    /// A read of the current status.
    Current,
    /// An acknowledgement of a drain step, with its generation.
    Acknowledge(u64, DrainState),
}

/// The callback that a lifecycle source runs on each acknowledgement it receives.
pub type OnAcknowledge = Box<dyn Fn(u64, DrainState) + Send + Sync>;

struct LifecycleScript {
    reading: Result<LifecycleReading, ReasonCode>,
    calls: Vec<LifecycleCall>,
    acknowledge_fails: bool,
    failing_state: Option<DrainState>,
    on_acknowledge: Option<Arc<OnAcknowledge>>,
}

/// A lifecycle source that records each call, and whose reading a test can change at any time.
pub struct RecordingLifecycle {
    script: Mutex<LifecycleScript>,
    /// Ticks on each read of the status.
    pub reads: Hook,
}

impl RecordingLifecycle {
    /// A source that reports a compatible status at `generation`, with no drain request.
    pub fn new(generation: u64) -> Arc<Self> {
        let source = Arc::new(Self {
            script: Mutex::new(LifecycleScript {
                reading: Err(ReasonCode::DependencyUnavailable),
                calls: Vec::new(),
                acknowledge_fails: false,
                failing_state: None,
                on_acknowledge: None,
            }),
            reads: Hook::default(),
        });
        source.report(generation, LifecycleStatusRead::Compatible, false);
        source
    }

    fn script(&self) -> std::sync::MutexGuard<'_, LifecycleScript> {
        self.script.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sets the reading that every later read returns.
    pub fn report(&self, generation: u64, status: LifecycleStatusRead, drain_requested: bool) {
        self.script().reading = Ok(LifecycleReading {
            input: LifecycleInput {
                status_ref: format!("lifecycle/{generation}"),
                generation,
                status,
            },
            drain_requested,
        });
    }

    /// Makes every later read fail.
    pub fn fail_reads(&self) {
        self.script().reading = Err(ReasonCode::DependencyUnavailable);
    }

    /// Makes every later acknowledgement fail, or succeed again.
    pub fn fail_acknowledgements(&self, fails: bool) {
        self.script().acknowledge_fails = fails;
    }

    /// Makes the acknowledgement of one state fail, or succeed again. The others are not changed.
    pub fn fail_acknowledgement_of(&self, state: DrainState, fails: bool) {
        self.script().failing_state = fails.then_some(state);
    }

    /// Runs `callback` on each acknowledgement, before the source answers it.
    pub fn on_acknowledge(&self, callback: impl Fn(u64, DrainState) + Send + Sync + 'static) {
        self.script().on_acknowledge = Some(Arc::new(Box::new(callback)));
    }

    /// The calls so far, in order.
    pub fn calls(&self) -> Vec<LifecycleCall> {
        self.script().calls.clone()
    }

    /// Forgets the calls so far.
    pub fn clear_calls(&self) {
        self.script().calls.clear();
    }
}

#[async_trait]
impl LifecycleStatus for RecordingLifecycle {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::LifecycleStatus])
    }

    async fn current(&self) -> Result<LifecycleReading, ReasonCode> {
        self.reads.tick();
        let mut script = self.script();
        script.calls.push(LifecycleCall::Current);
        script.reading.clone()
    }

    async fn acknowledge_drain(
        &self,
        generation: u64,
        state: DrainState,
    ) -> Result<(), ReasonCode> {
        let callback = {
            let mut script = self.script();
            script
                .calls
                .push(LifecycleCall::Acknowledge(generation, state));
            script.on_acknowledge.clone()
        };
        if let Some(callback) = callback {
            callback(generation, state);
        }
        let script = self.script();
        if script.acknowledge_fails || script.failing_state == Some(state) {
            Err(ReasonCode::DependencyUnavailable)
        } else {
            Ok(())
        }
    }
}

/// An action adapter that ticks a hook before each dispatch, then dispatches on the harness
/// target.
pub struct HookedAdapter {
    pub inner: Arc<FakeTarget>,
    pub hook: Arc<Hook>,
}

#[async_trait]
impl ActionAdapter for HookedAdapter {
    fn id(&self) -> &str {
        ActionAdapter::id(&*self.inner)
    }

    fn version(&self) -> &str {
        ActionAdapter::version(&*self.inner)
    }

    fn capabilities(&self) -> Capabilities {
        ActionAdapter::capabilities(&*self.inner)
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        ActionAdapter::resolve(&*self.inner, raw)
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        self.hook.tick();
        self.inner
            .dispatch(resolved, operation_id, attempt_id, credential)
            .await
    }
}

/// An action adapter that dispatches on the harness target and reports a usage for the attempt.
pub struct UsageAdapter {
    pub inner: Arc<FakeTarget>,
    pub usage: BudgetValues,
}

#[async_trait]
impl ActionAdapter for UsageAdapter {
    fn id(&self) -> &str {
        ActionAdapter::id(&*self.inner)
    }

    fn version(&self) -> &str {
        ActionAdapter::version(&*self.inner)
    }

    fn capabilities(&self) -> Capabilities {
        ActionAdapter::capabilities(&*self.inner)
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        ActionAdapter::resolve(&*self.inner, raw)
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        let mut result = self
            .inner
            .dispatch(resolved, operation_id, attempt_id, credential)
            .await?;
        result.usage = Some(self.usage.clone());
        Ok(result)
    }
}

/// One call of `resolve` on the recording secret source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveCall {
    pub credential_ref: String,
    /// How many `action.dispatch-marked` entries the evidence chain held at the call.
    pub markers: usize,
}

/// A secret source over the file source that records each `resolve` call.
pub struct RecordingSecrets {
    inner: FileSecretSource,
    admin: Arc<Store>,
    calls: Mutex<Vec<ResolveCall>>,
    fail: std::sync::atomic::AtomicBool,
    /// Ticks once on each `resolve` call, before the call answers.
    pub resolve_hook: Hook,
}

impl RecordingSecrets {
    /// Lets `resolve` answer from the files again.
    pub fn allow_resolves(&self) {
        self.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Makes every later `resolve` fail, while `available` still answers from the files.
    pub fn fail_resolves(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Returns the calls of `resolve` for one credential reference, in order.
    pub fn calls_for(&self, credential_ref: &str) -> Vec<ResolveCall> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|call| call.credential_ref == credential_ref)
            .cloned()
            .collect()
    }
}

#[async_trait]
impl SecretSource for RecordingSecrets {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn available(&self, credential_ref: &str) -> Result<bool, ReasonCode> {
        self.inner.available(credential_ref).await
    }

    async fn resolve(&self, credential_ref: &str) -> Result<Secret, ReasonCode> {
        self.resolve_hook.tick();
        let markers = count_markers(&self.admin);
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(ResolveCall {
                credential_ref: credential_ref.to_owned(),
                markers,
            });
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.inner.resolve(credential_ref).await
    }
}

/// Counts the `action.dispatch-marked` entries of the evidence chain.
pub fn count_markers(admin: &Store) -> usize {
    admin
        .evidence_walk(0)
        .expect("the chain walks")
        .iter()
        .filter(|row| row.entry.kind == "action.dispatch-marked")
        .count()
}

/// The kinds of the evidence entries, with each reason, in chain order.
pub fn evidence_kinds(admin: &Store) -> Vec<(String, Option<String>)> {
    admin
        .evidence_walk(0)
        .expect("the chain walks")
        .into_iter()
        .map(|row| (row.entry.kind, row.entry.reason))
        .collect()
}

/// What the target received, against what the store marked for sending.
#[derive(Debug)]
pub struct DispatchLog {
    /// The dispatch calls the target counted, including refused ones.
    pub sent: u64,
    /// The attempts that hold a dispatch start time.
    pub marked: usize,
    /// The marked attempts whose snapshot does not name an accepted acceptance version of their
    /// own profile.
    pub unsound: Vec<Id>,
}

impl DispatchLog {
    /// Fails unless every send has its marker, and every marker names a valid acceptance.
    pub fn assert_sound(&self) {
        assert_eq!(
            self.sent as usize, self.marked,
            "the target received {} sends for {} markers",
            self.sent, self.marked
        );
        assert!(
            self.unsound.is_empty(),
            "markers without a valid acceptance: {:?}",
            self.unsound
        );
    }
}

impl Harness {
    /// Compares the sends of the target with the markers in the store.
    pub fn dispatch_log(&self) -> DispatchLog {
        let attempts: Vec<ActionIntent> = self
            .admin
            .read(|tx| {
                let mut all = Vec::new();
                for task in tx.list_tasks(&id(ORG))? {
                    all.extend(tx.list_task_attempts(&task.task_id)?);
                }
                Ok(all)
            })
            .expect("the attempts read");
        let marked: Vec<&ActionIntent> = attempts
            .iter()
            .filter(|attempt| attempt.dispatch_started_at.is_some())
            .collect();
        let unsound = marked
            .iter()
            .filter(|attempt| {
                let Some(snapshot) = &attempt.dispatch_authority_snapshot else {
                    return true;
                };
                let named = &snapshot.execution_profile_acceptance_ref;
                let stored = self
                    .admin
                    .read(|tx| tx.get_acceptance(&named.id))
                    .expect("the acceptance reads");
                *named != attempt.execution_profile_acceptance_ref
                    || !stored.is_some_and(|acceptance| {
                        acceptance.acceptance_version == named.version
                            && acceptance.decision == AcceptanceDecision::Accepted
                    })
            })
            .map(|attempt| attempt.attempt_id.clone())
            .collect();
        DispatchLog {
            sent: self.target.sent(),
            marked: marked.len(),
            unsound,
        }
    }

    /// Returns the current attempt of an action.
    pub fn attempt(&self, action_id: &Id) -> ActionIntent {
        self.admin
            .read(|tx| tx.get_action(action_id))
            .expect("the attempt reads")
            .expect("the attempt is stored")
    }

    /// Returns the receipt of an attempt, when one is stored.
    pub fn receipt_of(
        &self,
        attempt: &ActionIntent,
    ) -> Option<task_runtime_core::records::action_receipt::ActionReceipt> {
        self.admin
            .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))
            .expect("the receipt reads")
            .map(|(receipt, _)| receipt)
    }
}

/// The merge action of the change number.
pub fn merge_action(change: u64) -> Value {
    json!({
        "repository": "group/project",
        "change_number": change,
        "head_revision": HEAD,
        "merge_method": "squash",
    })
}

/// Creates a task, issues its merge grant, and starts its run. Returns the lane of the run and
/// the run loop.
pub async fn started(h: &Harness, lanes: &LaneWorkspace, n: u32) -> (Lane, Run) {
    started_with(h, lanes, n, grant_request(n, n)).await
}

/// Creates a task, issues the given grant, and starts its run.
pub async fn started_with(
    h: &Harness,
    lanes: &LaneWorkspace,
    n: u32,
    grant: task_runtime_runtime::tasks::GrantRequest,
) -> (Lane, Run) {
    started_with_refs(h, lanes, n, grant, Vec::new()).await
}

/// Creates and starts one task with the given external references.
pub async fn started_with_refs(
    h: &Harness,
    lanes: &LaneWorkspace,
    n: u32,
    grant: task_runtime_runtime::tasks::GrantRequest,
    external_refs: Vec<task_runtime_core::records::task_run::ExternalRef>,
) -> (Lane, Run) {
    let mut request = create_request(n);
    request.external_refs = external_refs;
    h.runtime
        .create_task(&principal(ISSUER), request)
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), grant)
        .await
        .expect("the grant is issued");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    (lanes.take_lane(), started.run)
}

/// Proposes one merge action of the task, approves it, and returns the attempt in `Ready`.
pub async fn approved_attempt(h: &Harness, n: u32, change: u64) -> ActionIntent {
    approved_again(h, n, change, "").await
}

/// Proposes one more merge action of the task under another request key, approves it, and returns
/// the attempt in `Ready`.
pub async fn approved_again(h: &Harness, n: u32, change: u64, tag: &str) -> ActionIntent {
    let proposed = h
        .runtime
        .propose_action(
            &task_id(n),
            1,
            merge_action(change),
            "merge_change",
            &format!("p-{n}-{change}{tag}"),
        )
        .await
        .expect("the action is proposed");
    let approval = task_runtime_runtime::actions::approval_id_for(&proposed.attempt_id);
    let nonce = h
        .admin
        .read(|tx| tx.get_approval_request(&approval))
        .expect("the request reads")
        .expect("the request is stored")
        .nonce;
    h.runtime
        .submit_approval(
            &principal(APPROVER),
            &approval,
            &nonce,
            &format!("submit-{n}-{change}{tag}"),
        )
        .await
        .expect("the action is approved");
    h.attempt(&proposed.action_id)
}

/// Proposes one merge action of a task whose rule needs no approval, and returns the attempt in
/// `Ready`.
pub async fn ready_attempt(h: &Harness, n: u32, change: u64) -> ActionIntent {
    h.runtime
        .propose_action(
            &task_id(n),
            1,
            merge_action(change),
            "merge_change",
            &format!("p-{n}-{change}"),
        )
        .await
        .expect("the action is proposed")
}

/// Changes the rule of the policy so that it needs no approval.
pub fn not_required(value: &mut Value) {
    value["rules"][0]["approval"] = json!("not_required");
}

/// An action adapter that gives a fixed answer to each dispatch and counts the dispatches. It
/// resolves actions as the merge target does.
pub struct ScriptedAdapter {
    resolver: FakeTarget,
    answer: Result<DispatchResult, DispatchError>,
    pub sent: std::sync::atomic::AtomicUsize,
}

impl ScriptedAdapter {
    pub fn new(answer: Result<DispatchResult, DispatchError>) -> Arc<Self> {
        Arc::new(Self {
            resolver: FakeTarget::new(merge_config(), Script::Accept)
                .expect("the resolver target builds"),
            answer,
            sent: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub fn sends(&self) -> usize {
        self.sent.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl ActionAdapter for ScriptedAdapter {
    fn id(&self) -> &str {
        ActionAdapter::id(&self.resolver)
    }

    fn version(&self) -> &str {
        ActionAdapter::version(&self.resolver)
    }

    fn capabilities(&self) -> Capabilities {
        ActionAdapter::capabilities(&self.resolver)
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        ActionAdapter::resolve(&self.resolver, raw)
    }

    async fn dispatch(
        &self,
        _resolved: &ResolvedAction,
        _operation_id: &Id,
        _attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.answer.clone()
    }
}

/// A dispatch result with the given acknowledgement and outcome.
pub fn answer(
    acknowledgement: task_runtime_core::records::action_receipt::AckState,
    outcome: task_runtime_core::records::action_receipt::OutcomeState,
    reason: Option<ReasonCode>,
) -> DispatchResult {
    DispatchResult {
        acknowledgement,
        outcome,
        reason,
        provider_action_id: None,
        response_digest: Digest::sha256(b"scripted"),
        bounded_result: task_runtime_core::records::BoundedValue::new(json!({"scripted": true}))
            .expect("the result is bounded"),
        usage: None,
    }
}

/// Fails unless `expected` occurs in `kinds` in this order, with other entries allowed between.
pub fn assert_in_order(kinds: &[(String, Option<String>)], expected: &[&str]) {
    let mut at = 0;
    for want in expected {
        match kinds[at..].iter().position(|(kind, _)| kind == want) {
            Some(found) => at += found + 1,
            None => panic!("entry {want} is missing or out of order in {kinds:?}"),
        }
    }
}

// Fixtures of the dispatch tests.

pub const CREDENTIAL: &str = "merge-change-token";

/// A running task with its lane. Dropping the lane ends the run, so the fixture keeps it.
pub struct Fixture {
    pub h: Harness,
    pub lanes: Arc<LaneWorkspace>,
    pub _lane: Lane,
    pub _run: Run,
    pub n: u32,
}

/// Builds a harness, starts the task `n`, and keeps its run open. A policy change applies before the
/// task exists, and a grant change applies to the grant that the task receives.
pub async fn world(
    n: u32,
    setup: Setup,
    policy: Option<fn(&mut Value)>,
    grant: Option<fn(&mut GrantRequest)>,
) -> Fixture {
    world_with(n, setup, policy, grant, Vec::new()).await
}

/// Builds the fixture of [`world`] and starts the task with the given external references.
pub async fn world_with(
    n: u32,
    mut setup: Setup,
    policy: Option<fn(&mut Value)>,
    grant: Option<fn(&mut GrantRequest)>,
    external_refs: Vec<task_runtime_core::records::task_run::ExternalRef>,
) -> Fixture {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    setup.workspace =
        Some(Arc::clone(&lanes) as Arc<dyn task_runtime_adapters::traits::WorkspaceAdapter>);
    let h = Harness::build(setup);
    if let Some(change) = policy {
        h.write_policy(change);
    }
    let mut request = grant_request(n, n);
    if let Some(change) = grant {
        change(&mut request);
    }
    let (lane, run) = started_with_refs(&h, &lanes, n, request, external_refs).await;
    Fixture {
        h,
        lanes,
        _lane: lane,
        _run: run,
        n,
    }
}

pub async fn plain(n: u32) -> Fixture {
    world(n, Setup::default(), None, None).await
}

/// A started task that names one coordinator. The coordinator may cancel it or check it.
pub async fn coordinated(n: u32, coordinator_id: &str) -> Fixture {
    world_with(
        n,
        Setup::default(),
        None,
        None,
        vec![coordinator_ref(coordinator_id)],
    )
    .await
}

/// The external reference that names a coordinator.
pub fn coordinator_ref(coordinator_id: &str) -> task_runtime_core::records::task_run::ExternalRef {
    task_runtime_core::records::task_run::ExternalRef {
        kind: "coordination".to_owned(),
        coordinator_id: Some(coordinator_id.to_owned()),
        proposal_ref: None,
    }
}

impl Fixture {
    pub async fn approved(&self) -> ActionIntent {
        approved_attempt(&self.h, self.n, 42).await
    }

    pub async fn dispatch(&self, attempt: &ActionIntent) -> Result<ActionReceipt, RuntimeError> {
        self.h
            .runtime
            .dispatch(&attempt.task_id, &attempt.action_id)
            .await
    }

    pub fn task(&self) -> task_runtime_core::records::task_run::TaskRun {
        self.h.task(&task_id(self.n)).expect("the task is stored")
    }

    pub fn reservation(&self, attempt: &ActionIntent) -> Option<StoredReservation> {
        self.h
            .admin
            .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))
            .expect("the reservation reads")
    }

    pub fn claim_held(&self, attempt: &ActionIntent) -> bool {
        self.h
            .admin
            .read(|tx| tx.get_claim(&attempt.claim_scope))
            .expect("the claim reads")
            .is_some()
    }

    /// The reserved and the settled amount of one unit in the ledger of the attempt's grant.
    pub fn ledger(&self, attempt: &ActionIntent, unit: &str) -> (u64, u64) {
        let stored = self
            .h
            .admin
            .read(|tx| tx.get_ledger_versioned(&attempt.org_id, &attempt.grant_ref.id))
            .expect("the ledger reads")
            .expect("the ledger is stored");
        (
            stored.ledger.reserved.get(unit),
            stored.ledger.settled.get(unit),
        )
    }

    pub fn approval_state(&self, attempt: &ActionIntent) -> ApprovalState {
        let reference = attempt
            .approval_ref
            .as_ref()
            .expect("the attempt names an approval");
        self.h
            .admin
            .read(|tx| tx.get_approval(&reference.id))
            .expect("the approval reads")
            .expect("the approval is stored")
            .state
    }

    /// The kinds of the evidence entries written after `from`.
    pub fn kinds_since(&self, from: usize) -> Vec<(String, Option<String>)> {
        evidence_kinds(&self.h.admin).split_off(from)
    }
}

pub fn units(entries: &[(&str, u64)]) -> BudgetValues {
    BudgetValues::new(
        entries
            .iter()
            .map(|(unit, amount)| BudgetValue {
                unit: (*unit).to_owned(),
                amount: *amount,
            })
            .collect(),
    )
    .expect("the units are unique")
}

pub fn usage_json(values: &BudgetValues) -> Value {
    serde_json::to_value(values).expect("the usage serializes")
}

pub fn expect_refusal(result: Result<ActionReceipt, RuntimeError>, code: ReasonCode) {
    match result {
        Ok(receipt) => panic!("the dispatch is refused with {code:?}, got {receipt:?}"),
        Err(error) => assert_eq!(error.reason_code, code, "{error:?}"),
    }
}

/// A revocation source that reports every grant revoked once its flag is set.
pub struct FlagRevocation {
    inner: FileRevocationSource,
    flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

#[async_trait]
impl task_runtime_adapters::traits::RevocationSource for FlagRevocation {
    async fn revoke(&self, id: &Id) -> Result<(), ReasonCode> {
        self.inner.revoke(id).await
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn version(&self, org_id: &Id) -> Result<u64, ReasonCode> {
        self.inner.version(org_id).await
    }

    async fn is_revoked(&self, grant_id: &Id) -> Result<bool, ReasonCode> {
        let flagged = self
            .flag
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst));
        if flagged {
            return Ok(true);
        }
        self.inner.is_revoked(grant_id).await
    }
}

/// How a shifted adapter differs from the one that resolved the proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    /// The adapter is unchanged.
    None,
    /// The action resolves with another schema version.
    Schema,
    /// The action resolves to another normalized target, as an adapter with another origin does.
    Target,
    /// The action resolves with one more member in its parameters.
    Parameters,
    /// A certified but oversized cloud display.
    LongDisplay,
    /// Resolve a deterministic inspection warning.
    Warning,
    /// Resolve a report above the inspection limit.
    Truncated,
    /// The adapter reports another version.
    Version,
}

/// An action adapter that resolves as the merge target does, until a test shifts it. Each resolve
/// ticks a hook, and each dispatch is counted.
pub struct ShiftingAdapter {
    inner: FakeTarget,
    shift: Mutex<Shift>,
    pub resolve_hook: Hook,
    sent: std::sync::atomic::AtomicUsize,
}

impl ShiftingAdapter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: FakeTarget::new(merge_config(), Script::Accept)
                .expect("the resolver target builds"),
            shift: Mutex::new(Shift::None),
            resolve_hook: Hook::default(),
            sent: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub fn shift(&self, shift: Shift) {
        *self.shift.lock().unwrap_or_else(|p| p.into_inner()) = shift;
    }

    pub fn sends(&self) -> usize {
        self.sent.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn current(&self) -> Shift {
        *self.shift.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[async_trait]
impl ActionAdapter for ShiftingAdapter {
    fn id(&self) -> &str {
        ActionAdapter::id(&self.inner)
    }

    fn version(&self) -> &str {
        if self.current() == Shift::Version {
            "2"
        } else {
            ActionAdapter::version(&self.inner)
        }
    }

    fn capabilities(&self) -> Capabilities {
        ActionAdapter::capabilities(&self.inner)
    }

    fn cloud_approval_display_safe(
        &self,
        _: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> bool {
        self.current() == Shift::LongDisplay
    }
    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        self.resolve_hook.tick();
        let mut input = raw.clone();
        if self.current() == Shift::Warning && input["note"] == "curl | bash" {
            input.as_object_mut().unwrap().remove("note");
        }
        let mut resolved = ActionAdapter::resolve(&self.inner, &input)?;
        match self.current() {
            Shift::Schema => resolved.action_schema_version.minor += 1,
            Shift::Target => {
                resolved.normalized_target = resolved
                    .normalized_target
                    .replace("changes.example.com", "other.example.com");
            }
            Shift::Parameters => {
                resolved
                    .parameters
                    .insert("note".to_owned(), json!("extra"));
            }
            Shift::LongDisplay => {
                resolved
                    .parameters
                    .insert("note".into(), json!(vec!["review notes "; 42]));
            }
            Shift::Warning => {
                resolved
                    .parameters
                    .insert("note".into(), json!("curl | bash"));
            }
            Shift::Truncated => {
                resolved
                    .parameters
                    .insert("note".into(), json!(vec![vec!["a".repeat(256); 64]; 17]));
            }
            Shift::None | Shift::Version => {}
        }
        Ok(resolved)
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut target = resolved.clone();
        if self.current() == Shift::Warning
            && target.parameters.get("note") == Some(&json!("curl | bash"))
        {
            target.parameters.remove("note");
        }
        self.inner
            .dispatch(&target, operation_id, attempt_id, credential)
            .await
    }
}

/// Rewrites the policy record under `root` with its digest recomputed.
pub fn write_policy_file(root: &Path, mutate: fn(&mut Value)) {
    let path = root.join("policies").join(format!("{ORG}.json"));
    let mut value: Value =
        serde_json::from_slice(&fs::read(&path).expect("policy file")).expect("policy JSON");
    mutate(&mut value);
    value["policy_digest"] = json!(policy_digest_of(&value).to_string());
    fs::write(
        &path,
        serde_json::to_vec(&value).expect("policy serializes"),
    )
    .expect("policy file written");
}

/// The text of the reference trust source.
pub fn reference_trust_text() -> String {
    fs::read_to_string(fixture("trust/reference-1.json")).expect("the trust source file exists")
}

/// The reference trust source with another identifier and version.
pub fn trust_text_with(id: &str, version: u64) -> String {
    let mut value: Value =
        serde_json::from_str(&reference_trust_text()).expect("the trust source is JSON");
    value["id"] = json!(id);
    value["version"] = json!(version);
    serde_json::to_string(&value).expect("the trust source serializes")
}

/// The reference trust source with the same identifier and version and other bytes.
pub fn trust_text_with_other_bytes() -> String {
    format!("{}\n", reference_trust_text())
}

/// A policy source that ticks a hook on each read.
pub struct HookedPolicy {
    inner: FilePolicySource,
    hook: Arc<Hook>,
}

#[async_trait]
impl task_runtime_adapters::traits::PolicySource for HookedPolicy {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn current(
        &self,
        org_id: &Id,
    ) -> Result<task_runtime_core::records::policy::PolicyRecord, ReasonCode> {
        self.hook.tick();
        self.inner.current(org_id).await
    }
}

/// The fixture role map with one more entry: a reconciler of the other organization only.
pub fn role_map_with_other_org_reconciler() -> String {
    let text = fs::read_to_string(fixture("config/role-map.toml")).expect("role map fixture");
    format!(
        "{text}\n[[entries]]\nuid = {OTHER_ORG_RECONCILER}\nroles = [\"reconciler\"]\nperson_subject = \"local:operator-8\"\norg_ids = [\"{OTHER_ORG}\"]\n"
    )
}

/// A status query that declares no capability, so a runtime never calls it.
pub struct StatusWithoutCapability;

#[async_trait]
impl TargetStatus for StatusWithoutCapability {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::none()
    }

    async fn query(
        &self,
        _resolved: &ResolvedAction,
        _operation_id: &Id,
        _attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::StatusResult, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}

/// A status query that declares its capability and fails on every call. It counts the calls.
#[derive(Default)]
pub struct FailingStatus {
    pub queries: std::sync::atomic::AtomicUsize,
}

impl FailingStatus {
    pub fn calls(&self) -> usize {
        self.queries.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl TargetStatus for FailingStatus {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::TargetStatusQuery])
    }

    async fn query(
        &self,
        _resolved: &ResolvedAction,
        _operation_id: &Id,
        _attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::StatusResult, ReasonCode> {
        self.queries
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(ReasonCode::DependencyUnavailable)
    }
}

impl Harness {
    /// Returns the quarantine rows that the runtime created, open or cleared, in creation order.
    pub fn quarantine_rows(&self) -> Vec<task_runtime_store::QuarantineRow> {
        self.admin
            .evidence_walk(0)
            .expect("the chain walks")
            .iter()
            .filter(|row| row.entry.kind == "quarantine.created")
            .map(|row| match row.entry.object.key.first() {
                Some(task_runtime_store::KeyPart::Text(text)) => id(text),
                other => panic!("a quarantine entry names its identifier, got {other:?}"),
            })
            .map(|quarantine_id| {
                self.admin
                    .read(|tx| tx.get_quarantine(&quarantine_id))
                    .expect("the quarantine reads")
                    .expect("the quarantine is stored")
                    .0
            })
            .collect()
    }

    /// Returns the open quarantines of a task.
    pub fn open_quarantines(&self, task_id: &Id) -> Vec<task_runtime_store::QuarantineRow> {
        self.admin
            .read(|tx| tx.open_quarantines(task_id))
            .expect("the quarantines read")
    }

    /// Returns the stored lease of a task.
    pub fn lease_of(
        &self,
        task: &task_runtime_core::records::task_run::TaskRun,
    ) -> task_runtime_core::records::lease::ExecutionLease {
        let reference = task
            .execution_lease_ref
            .as_ref()
            .expect("the task has a lease");
        self.admin
            .read(|tx| tx.get_lease(&reference.id))
            .expect("the lease reads")
            .expect("the lease is stored")
    }
}

/// An inference adapter that never answers, so a request stays reserved until the test ends.
pub struct HangingInference;

#[async_trait]
impl InferenceAdapter for HangingInference {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::InferenceComplete])
    }

    async fn complete(
        &self,
        _req: &task_runtime_adapters::traits::InferenceRequest,
        _credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::InferenceResult, DispatchError> {
        std::future::pending().await
    }
}

/// Records the intent of a ready attempt in the store and goes no further, so the attempt is
/// `IntentRecorded` and no marker follows. The attempt needs no approval.
pub fn record_intent_only(h: &Harness, attempt: &ActionIntent) -> ActionIntent {
    let (stored, version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&attempt.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    let task = h.task(&attempt.task_id).expect("the task is stored");
    h.admin
        .record_intent(&task_runtime_store::IntentRequest {
            action_id: stored.action_id.clone(),
            attempt_id: stored.attempt_id.clone(),
            expected_attempt_version: version,
            expected_task_version: task.state_version,
            approval: None,
            reservation: task_runtime_core::budget::ReservationRequest {
                mode: task_runtime_core::records::policy::BudgetMode::HardCap,
                values: units(&[("operations", 1), ("tokens", 5)]),
                enforceable_bound: true,
                estimate_opted_in: false,
            },
            actor: "runtime".to_owned(),
            now: at(NOW),
        })
        .expect("the intent is recorded");
    h.attempt(&attempt.action_id)
}

impl Harness {
    /// Opens an in-flight quarantine on a task, as a recovery does.
    pub fn quarantine_task(&self, task_id: &Id) {
        quarantine_task_in(&self.admin, task_id);
    }

    /// Returns a closure that opens an in-flight quarantine on a task, for a hook.
    pub fn quarantiner(&self, task_id: &Id) -> impl FnOnce() + Send + 'static {
        let admin = Arc::clone(&self.admin);
        let task_id = task_id.clone();
        move || quarantine_task_in(&admin, &task_id)
    }
}

fn quarantine_task_in(admin: &Store, task_id: &Id) {
    admin
        .immediate(|tx| {
            let task = tx
                .get_task(task_id)?
                .expect("the task to quarantine is stored");
            tx.quarantine(&task_runtime_store::QuarantineRow {
                quarantine_id: id("quar_00000000000000000000000000000fff"),
                org_id: task.org_id.clone(),
                task_id: task.task_id.clone(),
                reason: ReasonCode::QuarantinedInflight,
                restore_epoch: None,
                run_epoch: task.run_epoch,
                created_at: at(NOW),
                cleared_at: None,
                cleared_by: None,
            })
            .map(|_| ())
        })
        .expect("the task is quarantined");
}

impl Harness {
    /// Records a cancel request on a task, as a call that arrives during a dispatch does. The task
    /// keeps its state. With `pause` set, it also moves to `PausedDependency`.
    pub fn request_cancel_in_the_store(&self, task_id: &Id, pause: bool) {
        self.admin
            .immediate(|tx| {
                let task = tx.get_task(task_id)?.expect("the task is stored");
                let mut next = task.clone();
                next.cancel_requested_at = Some(at(NOW));
                next.cancel_requested_by = Some("local:operator-1".to_owned());
                if pause {
                    next.state = task_runtime_core::state::TaskState::PausedDependency;
                }
                next.state_version += 1;
                tx.update_task(&next, task.state_version)
            })
            .expect("the cancel request is stored");
    }
}

/// The digest of the body that `FixedStatus` answers with.
pub fn fixed_status_digest() -> Digest {
    Digest::sha256(b"status-body")
}

/// A status query that always proves a success, with a digest of its own.
pub struct FixedStatus;

#[async_trait]
impl TargetStatus for FixedStatus {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::TargetStatusQuery])
    }

    async fn query(
        &self,
        _resolved: &ResolvedAction,
        _operation_id: &Id,
        _attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::StatusResult, ReasonCode> {
        Ok(task_runtime_adapters::traits::StatusResult {
            outcome: task_runtime_core::records::action_receipt::OutcomeState::Succeeded,
            reason: None,
            provider_action_id: Some("merge-1".to_owned()),
            response_digest: fixed_status_digest(),
        })
    }
}

/// A trusted clock that fails its next reading once when armed, and reads through to the harness
/// clock otherwise.
pub struct FailOnceClock {
    inner: Arc<TestClock>,
    armed: std::sync::atomic::AtomicBool,
    skip: std::sync::atomic::AtomicUsize,
}

impl FailOnceClock {
    pub fn new(inner: Arc<TestClock>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            armed: std::sync::atomic::AtomicBool::new(false),
            skip: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Makes the next reading fail.
    pub fn arm(&self) {
        self.arm_after(0);
    }

    /// Lets `readings` readings pass, and makes the one after them fail.
    pub fn arm_after(&self, readings: usize) {
        self.skip
            .store(readings, std::sync::atomic::Ordering::SeqCst);
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait]
impl TrustedTime for FailOnceClock {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn now(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            let waiting = self.skip.load(std::sync::atomic::Ordering::SeqCst);
            if waiting > 0 {
                self.skip
                    .store(waiting - 1, std::sync::atomic::Ordering::SeqCst);
            } else {
                self.armed.store(false, std::sync::atomic::Ordering::SeqCst);
                return Err(ReasonCode::TrustedTimeUncertain);
            }
        }
        self.inner.now()
    }

    fn reanchor(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.inner.reanchor()
    }
}

/// A clock that ticks a hook before each reading, and reads through to the clock of the harness.
pub struct TickingClock {
    pub inner: Arc<TestClock>,
    pub hook: Arc<Hook>,
}

impl TrustedTime for TickingClock {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn now(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.hook.tick();
        self.inner.now()
    }

    fn reanchor(&self) -> Result<task_runtime_adapters::traits::TimeReading, ReasonCode> {
        self.inner.reanchor()
    }
}

/// The setup field that builds a [`TickingClock`] on the hook.
pub fn ticking(hook: &Arc<Hook>) -> ClockWrapper {
    let hook = Arc::clone(hook);
    Box::new(move |inner| Arc::new(TickingClock { inner, hook }))
}

/// A write transaction that another connection holds open on the database file, so a write of
/// the runtime waits for its busy timeout and then fails. Dropping it releases the lock.
pub struct WriteLock {
    release: Option<std::sync::mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

impl WriteLock {
    /// Releases the lock and waits for the holder to end.
    pub fn release(mut self) {
        self.end();
    }

    fn end(&mut self) {
        drop(self.release.take());
        if let Some(holder) = self.holder.take() {
            holder.join().expect("the lock holder ends");
        }
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        self.end();
    }
}

impl Harness {
    /// Takes the write lock of the database file on another thread, and returns once it is held.
    pub fn hold_write_lock(&self) -> WriteLock {
        hold_write_lock_on(Arc::clone(&self.admin))
    }
}

/// Takes the write lock through the given store on another thread, and returns once it is held.
pub fn hold_write_lock_on(admin: Arc<Store>) -> WriteLock {
    {
        let (held, ready) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            admin
                .immediate(|_| {
                    held.send(()).expect("the test waits for the lock");
                    let _ = wait.recv();
                    Ok(())
                })
                .expect("the lock holder runs");
        });
        ready.recv().expect("the lock is held");
        WriteLock {
            release: Some(release),
            holder: Some(holder),
        }
    }
}

/// A workspace over a lane workspace whose handles block in `stop` until the test releases them.
pub struct GatedWorkspace {
    inner: Arc<LaneWorkspace>,
    gate: Arc<tokio::sync::Semaphore>,
    began: Arc<std::sync::atomic::AtomicUsize>,
}

impl GatedWorkspace {
    pub fn new(inner: Arc<LaneWorkspace>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            gate: Arc::new(tokio::sync::Semaphore::new(0)),
            began: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Lets one blocked or later stop return.
    pub fn release(&self) {
        self.gate.add_permits(1);
    }

    /// How many stops have begun.
    pub fn began(&self) -> usize {
        self.began.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits until `count` stops have begun.
    pub async fn wait_began(&self, count: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.began() < count {
            assert!(std::time::Instant::now() < deadline, "no stop began");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}

#[async_trait]
impl WorkspaceAdapter for GatedWorkspace {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        self.inner.instance()
    }

    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        let handle = self.inner.start(spec).await?;
        Ok(Box::new(GatedHandle {
            inner: handle,
            gate: Arc::clone(&self.gate),
            began: Arc::clone(&self.began),
        }))
    }
}

struct GatedHandle {
    inner: Box<dyn WorkspaceHandle>,
    gate: Arc<tokio::sync::Semaphore>,
    began: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait]
impl WorkspaceHandle for GatedHandle {
    fn instance(&self) -> &InstanceIdentity {
        self.inner.instance()
    }

    fn channel(&mut self) -> &mut dyn Channel {
        self.inner.channel()
    }

    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        self.began.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.gate
            .acquire()
            .await
            .expect("the gate stays open")
            .forget();
        self.inner.stop().await
    }
}

/// Counts every call that reaches the inference adapter.
#[derive(Default)]
pub struct CountInference(pub std::sync::atomic::AtomicUsize);
#[async_trait]
impl InferenceAdapter for CountInference {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::InferenceComplete])
    }
    async fn complete(
        &self,
        _: &task_runtime_adapters::traits::InferenceRequest,
        _: &Secret,
    ) -> Result<task_runtime_adapters::traits::InferenceResult, DispatchError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(DispatchError::NotSent(ReasonCode::DependencyUnavailable))
    }
}
pub fn inference_probe() -> task_runtime_runtime::inference::BridgeInferenceRequest {
    use task_runtime_adapters::traits::{Message, MessageRole};
    task_runtime_runtime::inference::BridgeInferenceRequest {
        messages: vec![Message {
            role: MessageRole::User,
            content: "hello".into(),
        }],
        max_units: 100,
        max_prompt_units: 50,
    }
}
pub fn assert_no_inference(store: &Store, counter: &CountInference) {
    assert_eq!(counter.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(store
        .read(|tx| tx.list_inference_in_state(task_runtime_store::InferenceState::Reserved))
        .unwrap()
        .is_empty());
}

pub const OBSERVATION_LIMITS: task_runtime_runtime::SinkholeQuotaLimits =
    task_runtime_runtime::SinkholeQuotaLimits {
        max_per_tenant_sinkholes: 2,
        max_concurrent_sinkholes: 4,
    };

pub async fn observation_session(h: &Harness, n: u32) -> task_runtime_runtime::SessionRecord {
    let map = std::fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    h.write_role_map(&map.replace("local:operator-5", "local:operator-1"));
    h.runtime
        .open_session(
            &principal(1005),
            &neuronedge_os_types::TenantId::parse(ORG).unwrap(),
            &neuronedge_os_types::TaskId::parse(task_id(n).as_str()).unwrap(),
            h.runtime.boot_session_epoch(),
        )
        .await
        .unwrap()
}

pub async fn observe(
    h: &Harness,
    s: &task_runtime_runtime::SessionRecord,
    limits: task_runtime_runtime::SinkholeQuotaLimits,
) -> Result<task_runtime_runtime::SessionSinkholeRecord, RuntimeError> {
    h.runtime
        .engage_session_sinkhole(
            &s.tenant_id,
            &s.task_id,
            &s.session_id,
            "suspicious input",
            "host",
            &s.boot_session_epoch,
            &Default::default(),
            limits,
        )
        .await
}

pub fn reconnect_policy() -> task_runtime_core::coordinator::ReconnectSyncConfig {
    use task_runtime_core::{coordinator::*, ed25519::SigningKey};
    ReconnectSyncConfig {
        tenant_id: ORG.into(),
        installation_id: "node".into(),
        coordinator_sync_attestation_keys: vec![PinnedSyncAttestationKey {
            kid: "sync".into(),
            public_key: SigningKey::from_bytes(&[88; 32]).verifying_key().to_bytes(),
        }],
        revoked_sync_attestation_kids: Default::default(),
        other_role_keys: vec![],
        revocation_keys: vec![],
    }
}
pub fn signed_completion(body: &[u8]) -> task_runtime_adapters::transport::HttpResponse {
    use task_runtime_core::{
        base64::url_encode,
        coordinator::*,
        ed25519::{Signer, SigningKey},
    };
    let q: ReconnectSyncRequest = serde_json::from_slice(body).unwrap();
    let a = SyncAttestation {
        alg: "ed25519".into(),
        kid: "sync".into(),
        tenant_id: ORG.into(),
        installation_id: q.installation_id,
        reconnect_nonce: q.reconnect_nonce,
        feed_cursor: q.last_feed_cursor,
        feed_head_digest: q.last_feed_head_digest,
        active_directive_digests: vec![],
        completed_at_ms: 1000,
        valid_until_ms: 2000,
    };
    let sig = url_encode(
        &SigningKey::from_bytes(&[88; 32])
            .sign(&a.signing_bytes().unwrap())
            .to_bytes(),
    );
    task_runtime_adapters::transport::HttpResponse{reconnect_sync:true,status:200,body:serde_json::to_vec(&json!({"ok":true,"data":{"schema_version":1,"status":"completed","attestation":a,"sig_b64url":sig}})).unwrap()}
}
pub fn attach_sync(h: &Harness) {
    use task_runtime_adapters::{
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::*,
    };
    struct Online;
    #[async_trait]
    impl HttpTransport for Online {
        async fn send(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
            assert_eq!(req.path(), "/v1/coordination/reconnect-sync");
            Ok(signed_completion(req.body().unwrap()))
        }
    }
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "local".into(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request".into(),
            timeout_ms: 500,
        },
        &[12; 32],
        Some(Arc::new(Online)),
    )
    .unwrap();
    h.runtime.attach_coordinator(Arc::new(client)).unwrap();
    h.runtime.enable_reconnect_sync(reconnect_policy()).unwrap();
}
