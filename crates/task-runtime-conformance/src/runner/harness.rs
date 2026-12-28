//! The world of one conformance case: a runtime over a temporary state directory, the reference
//! file adapters over copies of the fixtures, and in-memory stand-ins for the target, the
//! workspace, and the secret source.
//!
//! A helper here panics when the world itself cannot be built. The runner reports such a panic as
//! a failed case, with its message.

use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use task_runtime_adapters::capabilities::{Capabilities, Capability};
use task_runtime_adapters::config::{MergeChangeConfig, PlacementConfig};
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_adapters::fakes::inference::FakeInference;
use task_runtime_adapters::fakes::observations::FakeObservations;
use task_runtime_adapters::fakes::target::{FakeTarget, Script};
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
    InferenceAdapter, LifecycleStatus, ResolvedAction, Secret, SecretSource, StatusResult,
    StopOutcome, TargetStatus, TrustedTime, WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::{
    decide_acceptance, load_trust_source, parse_profile, profile_digest, InstanceIdentity,
    ProvenanceDecision,
};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::action_intent::ActionIntent;
use task_runtime_core::records::action_receipt::{ActionReceipt, OutcomeState};
use task_runtime_core::records::admission::{ComponentIdentity, Observation};
use task_runtime_core::records::grant::{BudgetValue, BudgetValues, Delegation};
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{TaskRun, TriggerKind};
use task_runtime_core::records::workflow::WorkflowContract;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_runtime::config::{ApprovalScopeConfig, EvidenceSigningKey, RuntimeConfig};
use task_runtime_runtime::runtime::{Adapters, Principal, Runtime};
use task_runtime_runtime::statelock::StateDirLock;
use task_runtime_runtime::tasks::{CreateTaskRequest, GrantRequest};
use task_runtime_store::{
    DecisionRequest, IdempotencyScope, OpenOptions, Peer, QuarantineRow, Role, Store,
    StoredReservation,
};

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
pub const RECONCILER: u32 = 1006;
pub const AUDITOR: u32 = 1007;
pub const UNMAPPED: u32 = 4242;
pub const CREDENTIAL: &str = "merge-change-token";
pub const CREDENTIAL_VALUE: &str = "conformance-credential-value";
pub const INFERENCE_VALUE: &str = "conformance-inference-value";
pub const SEED_VALUE: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const DATABASE_EPOCH: &str = "db_00000000000000000000000000000001";

pub fn id(text: &str) -> Id {
    Id::parse(text).expect("a fixture identifier is valid")
}

pub fn at(text: &str) -> Instant {
    Instant::parse(text).expect("a fixture instant is valid")
}

pub fn principal(uid: u32) -> Principal {
    Principal { uid }
}

pub fn task_id(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}

pub fn context_id(n: u32, slot: u32) -> Id {
    id(&format!("ctx_{:032x}", n * 10 + slot))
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

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The paths of the committed fixtures.
#[derive(Clone, Debug)]
pub struct Fixtures {
    root: PathBuf,
}

impl Fixtures {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    pub fn read(&self, relative: &str) -> Vec<u8> {
        fs::read(self.path(relative))
            .unwrap_or_else(|_| panic!("the fixture {relative} is readable"))
    }

    pub fn json(&self, relative: &str) -> Value {
        serde_json::from_slice(&self.read(relative))
            .unwrap_or_else(|_| panic!("the fixture {relative} is JSON"))
    }

    /// The input bytes of the change review, bound to the task `n` and its context identifiers.
    pub fn input_bytes(&self, n: u32) -> Vec<u8> {
        let mut value = self.json("workflows/change-review-input.json");
        for (member, slot) in [("diff_ref", 1), ("policy_ref", 2)] {
            value[member]["task_id"] = json!(task_id(n).as_str());
            value[member]["context_ref_id"] = json!(context_id(n, slot).as_str());
        }
        serde_json::to_vec(&value).expect("the input serializes")
    }

    pub fn create_request(&self, n: u32) -> CreateTaskRequest {
        CreateTaskRequest {
            task_id: task_id(n),
            org_id: id(ORG),
            workflow_id: "change-review".to_owned(),
            workflow_version: 1,
            input: self.input_bytes(n),
            context_refs: Vec::new(),
            trigger_kind: TriggerKind::Person,
            trigger_ref: "person:operator-1".to_owned(),
            retention_class: "default".to_owned(),
            external_refs: Vec::new(),
        }
    }

    pub fn workflow(&self) -> WorkflowContract {
        strict_json::from_slice(
            &self.read("workflows/change-review-1.json"),
            StrictMode::NoFloats,
        )
        .expect("the workflow fixture parses")
    }

    /// The conformance profile, changed by `mutation` with its digest recomputed.
    pub fn profile(
        &self,
        mutation: Option<fn(&mut Value)>,
    ) -> (ExecutionAssuranceProfile, Vec<u8>) {
        let shipped = self.read("profiles/conformance-process-1.json");
        let Some(change) = mutation else {
            let profile = parse_profile(&shipped, at(NOW)).expect("the shipped profile is valid");
            return (profile, shipped);
        };
        let mut value: Value = serde_json::from_slice(&shipped).expect("the profile is JSON");
        change(&mut value);
        value["profile_digest"] = json!(Digest::sha256(b"placeholder").to_string());
        let typed: ExecutionAssuranceProfile = strict_json::from_slice(
            &serde_json::to_vec(&value).expect("the profile serializes"),
            StrictMode::NoFloats,
        )
        .expect("the derived profile parses");
        value["profile_digest"] = json!(profile_digest(&typed).expect("a digest").to_string());
        let bytes = serde_json::to_vec(&value).expect("the profile serializes");
        let profile = parse_profile(&bytes, at(NOW)).expect("the derived profile is valid");
        (profile, bytes)
    }
}

pub fn grant_request(n: u32, grant_seq: u32) -> GrantRequest {
    GrantRequest {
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
        budget_limits: units(&[("operations", 1), ("tokens", 1000)]),
        required_approval_class: "required".to_owned(),
        not_before: at(NOW),
        expires_at: at("2026-10-31T13:00:00.000+00:00"),
        delegation: Delegation::None,
    }
}

pub fn inference_grant_request(n: u32, grant_seq: u32, tokens: u64) -> GrantRequest {
    GrantRequest {
        grant_id: id(&format!("grt_{:032x}", 0x200 + grant_seq)),
        audience: "inference".to_owned(),
        actions: vec!["inference".to_owned()],
        targets: vec!["inference/local-1".to_owned()],
        budget_limits: units(&[("operations", 1), ("tokens", tokens)]),
        required_approval_class: "not_required".to_owned(),
        ..grant_request(n, grant_seq)
    }
}

pub fn merge_config() -> MergeChangeConfig {
    MergeChangeConfig {
        origin: task_runtime_adapters::transport::Origin::parse("https://changes.example.com")
            .expect("an origin"),
        merge_methods: vec!["merge".to_owned(), "squash".to_owned()],
        timeout_ms: 10_000,
        credential_ref: CREDENTIAL.to_owned(),
    }
}

pub fn merge_action(change: u64) -> Value {
    json!({
        "repository": "group/project",
        "change_number": change,
        "head_revision": HEAD,
        "merge_method": "squash",
    })
}

pub fn boot_instance() -> InstanceIdentity {
    let component = |name: &str| ComponentIdentity {
        id: name.to_owned(),
        version: "1.0.0".to_owned(),
        digest: Digest::sha256(name.as_bytes()),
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

fn write_secret(dir: &Path, name: &str, value: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(dir).expect("the secret directory");
    let path = dir.join(name);
    fs::write(&path, value).expect("the secret file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("the secret mode");
}

pub fn scope(uid: u32, method: &str) -> IdempotencyScope {
    IdempotencyScope {
        org_id: id(ORG),
        method: method.to_owned(),
        principal: format!("uid:{uid}"),
    }
}

pub fn peer(uid: u32, role: Option<Role>, method: &str) -> Peer {
    Peer {
        uid,
        role,
        method: method.to_owned(),
    }
}

/// Returns the digest of a policy record: the canonical bytes without its digest member, with the
/// domain member `task-runtime.policy`.
fn policy_digest_of(value: &Value) -> Digest {
    let mut object = value.clone();
    let members = object.as_object_mut().expect("the policy is an object");
    members.remove("policy_digest");
    members.insert("domain".to_owned(), json!("task-runtime.policy"));
    Digest::sha256(&task_runtime_core::canonical::bytes(&object).expect("canonical bytes"))
}

/// Changes the rule of the policy so that it needs no approval.
pub fn not_required(value: &mut Value) {
    value["rules"][0]["approval"] = json!("not_required");
}

/// Changes the rule of the policy to estimate mode.
pub fn estimate(value: &mut Value) {
    value["rules"][0]["budget_mode"] = json!("estimate");
}

/// Options that change the adapters of one world.
#[derive(Default)]
pub struct Setup {
    pub profile_mutation: Option<fn(&mut Value)>,
    pub observations: Option<Vec<Observation>>,
    pub drain: bool,
    pub action_adapter: Option<Arc<dyn ActionAdapter>>,
    pub status: Option<Arc<dyn TargetStatus>>,
    pub lifecycle: Option<Arc<dyn LifecycleStatus>>,
    pub inference: Option<Arc<dyn InferenceAdapter>>,
    pub revoke_flag: Option<Arc<AtomicBool>>,
    pub without_trust: bool,
    pub inference_message_overhead_units: u64,
}

/// The adapters of a world, shared by every runtime built over its state directory.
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

/// The state of one case: the runtime, a second store on the same file, and the stand-ins.
pub struct Harness {
    pub fixtures: Fixtures,
    /// Keeps the temporary directory of the case until the harness drops.
    _dir: tempfile::TempDir,
    pub state_dir: PathBuf,
    pub runtime: Runtime,
    pub admin: Arc<Store>,
    pub clock: Arc<TestClock>,
    pub lanes: Arc<LaneWorkspace>,
    pub profile: ExecutionAssuranceProfile,
    pub acceptance: ExecutionProfileAcceptance,
    pub target: Arc<FakeTarget>,
    pub secrets: Arc<RecordingSecrets>,
    pub parts: Parts,
    pub config: RuntimeConfig,
    pub lock: StateDirLock,
    database: PathBuf,
}

fn options() -> OpenOptions {
    OpenOptions {
        busy_timeout_ms: 2_000,
        new_epoch: id(DATABASE_EPOCH),
    }
}

impl Harness {
    pub fn build(fixtures: &Fixtures, setup: Setup) -> Harness {
        let fixtures = fixtures.clone();
        let dir = tempfile::tempdir().expect("a temporary directory");
        let root = dir
            .path()
            .canonicalize()
            .expect("the temporary directory resolves");
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).expect("the state directory");

        let policies = root.join("policies");
        fs::create_dir_all(&policies).expect("the policy directory");
        fs::copy(
            fixtures.path("config/policy-change-review-1.json"),
            policies.join(format!("{ORG}.json")),
        )
        .expect("the policy record");
        let role_map = root.join("role-map.toml");
        fs::copy(fixtures.path("config/role-map.toml"), &role_map).expect("the role map");
        let observations_path = root.join("observations.json");
        fs::copy(
            fixtures.path("config/observations.json"),
            &observations_path,
        )
        .expect("the observation file");
        let revocation_path = root.join("revocation.json");
        fs::copy(fixtures.path("config/revocation.json"), &revocation_path)
            .expect("the revocation file");

        let secrets_dir = root.join("secrets");
        write_secret(&secrets_dir, CREDENTIAL, CREDENTIAL_VALUE);
        write_secret(&secrets_dir, "inference-token", INFERENCE_VALUE);
        write_secret(&secrets_dir, "bundle-seed", SEED_VALUE);

        let (profile, profile_bytes) = fixtures.profile(setup.profile_mutation);
        let profiles_dir = root.join("profiles").join(PROFILE_ID);
        fs::create_dir_all(&profiles_dir).expect("the profile directory");
        fs::write(profiles_dir.join("1.0.0.json"), &profile_bytes).expect("the profile file");

        let lifecycle_path = root.join("lifecycle.json");
        let drain = if setup.drain { "true" } else { "false" };
        fs::write(
            &lifecycle_path,
            format!(
                r#"{{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":{drain}}}"#
            ),
        )
        .expect("the lifecycle file");

        let database = state_dir.join("store.db");
        let admin = Arc::new(Store::open(&database, options()).expect("the store opens"));

        let trust_path = root.join("trust.json");
        fs::copy(fixtures.path("trust/reference-1.json"), &trust_path)
            .expect("the trust source file");
        let trust = load_trust_source(&fixtures.read("trust/reference-1.json"))
            .expect("the trust source loads");
        let acceptance = decide_acceptance(
            &profile,
            if setup.without_trust {
                None
            } else {
                Some(&trust)
            },
            ProvenanceDecision::AdministratorAccepted {
                principal: "local:operator-3".to_owned(),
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
                peer: peer(
                    PROFILE_ADMIN,
                    Some(Role::ProfileAdministrator),
                    "AcceptExecutionProfile",
                ),
                actor: "local:operator-3".to_owned(),
                now: at(NOW),
            })
            .expect("the profile is accepted");

        let clock = Arc::new(TestClock::new(at(NOW), 1_000));
        let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
        let target =
            Arc::new(FakeTarget::new(merge_config(), Script::Accept).expect("the target builds"));
        let observations: Arc<dyn AdmissionEvidenceSource> = match setup.observations {
            Some(list) => Arc::new(FakeObservations::new(list)),
            None => Arc::new(FileObservationSource {
                path: observations_path,
            }),
        };
        let secrets = Arc::new(RecordingSecrets {
            inner: FileSecretSource { dir: secrets_dir },
            calls: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
        });
        let merge_adapter = setup
            .action_adapter
            .unwrap_or_else(|| Arc::clone(&target) as Arc<dyn ActionAdapter>);
        let status = setup
            .status
            .unwrap_or_else(|| Arc::clone(&target) as Arc<dyn TargetStatus>);
        let parts = Parts {
            identity: Arc::new(FileIdentitySource { path: role_map }),
            policy: Arc::new(FilePolicySource { dir: policies }),
            revocation: Arc::new(FlagRevocation {
                inner: FileRevocationSource {
                    path: revocation_path,
                },
                flag: setup.revoke_flag,
            }),
            secrets: Arc::clone(&secrets) as Arc<dyn SecretSource>,
            profile_source: Arc::new(FileProfileSource {
                profiles_dir: root.join("profiles"),
                trust_path,
            }),
            lifecycle: setup.lifecycle.unwrap_or_else(|| {
                Arc::new(FileLifecycleStatus {
                    path: lifecycle_path,
                })
            }),
            time: Arc::clone(&clock) as Arc<dyn TrustedTime>,
            workspace: Arc::clone(&lanes) as Arc<dyn WorkspaceAdapter>,
            observations,
            placement: Arc::new(StaticPlacement::new(PlacementConfig {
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
            actions: BTreeMap::from([("merge_change".to_owned(), merge_adapter)]),
            target_status: BTreeMap::from([("merge_change".to_owned(), status)]),
        };
        let config = runtime_config(
            &fixtures,
            state_dir.clone(),
            root.join("bundles"),
            setup.inference_message_overhead_units,
        );
        fs::create_dir_all(root.join("bundles")).expect("the export directory");
        let lock = StateDirLock::acquire(&state_dir).expect("the state directory lock");
        let runtime = Runtime::new(
            Store::open(&database, options()).expect("the runtime store opens"),
            parts.adapters(),
            config.clone(),
            lock.clone(),
        )
        .expect("the runtime builds");
        Harness {
            fixtures,
            _dir: dir,
            state_dir,
            runtime,
            admin,
            clock,
            lanes,
            profile,
            acceptance,
            target,
            secrets,
            parts,
            config,
            lock,
            database,
        }
    }

    /// A second runtime over the same state, as a process that starts again.
    pub fn restart(&self) -> Runtime {
        self.restart_on(self.parts.clone())
    }

    /// A second runtime over the same state and the given adapters.
    pub fn restart_on(&self, parts: Parts) -> Runtime {
        Runtime::new(
            Store::open(&self.database, options()).expect("the store opens again"),
            parts.adapters(),
            self.config.clone(),
            self.lock.clone(),
        )
        .expect("the runtime builds again")
    }

    /// A runtime over a state directory that holds a restored database, and a reader of it.
    pub fn runtime_over(&self, state_dir: &Path) -> (Runtime, Arc<Store>) {
        let database = state_dir.join("store.db");
        let reader = Arc::new(Store::open(&database, options()).expect("the restored store"));
        let store = Store::open(&database, options()).expect("the restored store");
        let lock = StateDirLock::acquire(state_dir).expect("the restored directory lock");
        let mut config = self.config.clone();
        config.state_dir = state_dir.to_path_buf();
        let runtime = Runtime::new(store, self.parts.adapters(), config, lock)
            .expect("the runtime builds over the restored directory");
        (runtime, reader)
    }

    pub fn root(&self) -> PathBuf {
        self.state_dir
            .parent()
            .expect("the state directory has a parent")
            .to_path_buf()
    }

    /// Rewrites the policy record of the organization with its digest recomputed.
    pub fn write_policy(&self, mutate: fn(&mut Value)) {
        let path = self.root().join("policies").join(format!("{ORG}.json"));
        let mut value: Value =
            serde_json::from_slice(&fs::read(&path).expect("the policy file")).expect("JSON");
        mutate(&mut value);
        value["policy_digest"] = json!(policy_digest_of(&value).to_string());
        fs::write(
            &path,
            serde_json::to_vec(&value).expect("the policy serializes"),
        )
        .expect("the policy file is written");
    }

    /// Replaces the observation file. The observation source reads it on each call.
    pub fn write_observations(&self, text: &str) {
        fs::write(self.root().join("observations.json"), text).expect("observations written");
    }

    /// Replaces the lifecycle file. The lifecycle source reads it on each call.
    pub fn write_lifecycle(&self, generation: u64, compatible: bool, drain: bool) {
        fs::write(
            self.root().join("lifecycle.json"),
            format!(
                r#"{{"status_ref":"lifecycle/{generation}","generation":{generation},"compatible":{compatible},"drain_requested":{drain}}}"#
            ),
        )
        .expect("the lifecycle file is written");
    }

    /// Withdraws the accepted profile through the profile administrator.
    pub fn withdraw_profile(&self) {
        let withdrawn = task_runtime_core::profile::withdraw(
            &self.acceptance,
            ReasonCode::ProfileWithdrawn,
            "local:operator-3",
            at(NOW),
            id(WITHDRAWAL_ID),
        )
        .expect("the withdrawal decision");
        self.admin
            .withdraw_profile(&DecisionRequest {
                profile: self.profile.clone(),
                decision: withdrawn,
                expected_version: Some(1),
                scope: scope(PROFILE_ADMIN, "WithdrawExecutionProfile"),
                key: "withdraw-profile-1".to_owned(),
                request_digest: Digest::sha256(b"withdraw-profile-1"),
                peer: peer(
                    PROFILE_ADMIN,
                    Some(Role::ProfileAdministrator),
                    "WithdrawExecutionProfile",
                ),
                actor: "local:operator-3".to_owned(),
                now: at(NOW),
            })
            .expect("the profile is withdrawn");
    }

    pub fn task(&self, task_id: &Id) -> Option<TaskRun> {
        self.admin
            .read(|tx| tx.get_task(task_id))
            .expect("the task reads")
    }

    pub fn attempt(&self, action_id: &Id) -> ActionIntent {
        self.admin
            .read(|tx| tx.get_action(action_id))
            .expect("the attempt reads")
            .expect("the attempt is stored")
    }

    pub fn attempts_of(&self, task_id: &Id) -> Vec<ActionIntent> {
        self.admin
            .read(|tx| tx.list_task_attempts(task_id))
            .expect("the attempts read")
    }

    pub fn receipt_of(&self, attempt: &ActionIntent) -> Option<ActionReceipt> {
        self.admin
            .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))
            .expect("the receipt reads")
            .map(|(receipt, _)| receipt)
    }

    pub fn reservation(&self, attempt: &ActionIntent) -> Option<StoredReservation> {
        self.admin
            .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))
            .expect("the reservation reads")
    }

    pub fn claim_held(&self, attempt: &ActionIntent) -> bool {
        self.admin
            .read(|tx| tx.get_claim(&attempt.claim_scope))
            .expect("the claim reads")
            .is_some()
    }

    /// The reserved and the settled amount of one unit in the ledger of the attempt's grant.
    pub fn ledger(&self, attempt: &ActionIntent, unit: &str) -> (u64, u64) {
        let stored = self
            .admin
            .read(|tx| tx.get_ledger_versioned(&attempt.org_id, &attempt.grant_ref.id))
            .expect("the ledger reads")
            .expect("the ledger is stored");
        (
            stored.ledger.reserved.get(unit),
            stored.ledger.settled.get(unit),
        )
    }

    /// The kinds of the evidence entries, with each reason, in chain order.
    pub fn evidence_kinds(&self) -> Vec<(String, Option<String>)> {
        self.admin
            .evidence_walk(0)
            .expect("the chain walks")
            .into_iter()
            .map(|row| (row.entry.kind, row.entry.reason))
            .collect()
    }

    /// The quarantine rows that the runtime created, in creation order.
    pub fn quarantine_rows(&self) -> Vec<QuarantineRow> {
        self.admin
            .evidence_walk(0)
            .expect("the chain walks")
            .iter()
            .filter(|row| row.entry.kind == "quarantine.created")
            .filter_map(|row| match row.entry.object.key.first() {
                Some(task_runtime_store::KeyPart::Text(text)) => Some(id(text)),
                _ => None,
            })
            .filter_map(|quarantine_id| {
                self.admin
                    .read(|tx| tx.get_quarantine(&quarantine_id))
                    .expect("the quarantine reads")
                    .map(|(row, _)| row)
            })
            .collect()
    }

    /// Counts the sends that the target received against the attempts that hold a marker.
    pub fn sends_and_markers(&self) -> (u64, usize) {
        let marked = self
            .admin
            .read(|tx| {
                let mut all = Vec::new();
                for task in tx.list_tasks(&id(ORG))? {
                    all.extend(tx.list_task_attempts(&task.task_id)?);
                }
                Ok(all)
            })
            .expect("the attempts read")
            .iter()
            .filter(|attempt| attempt.dispatch_started_at.is_some())
            .count();
        (self.target.sent(), marked)
    }

    /// Creates the task `n`, issues `grant`, and starts its run. The lane keeps the run open.
    pub async fn started_with(&self, n: u32, grant: GrantRequest) -> Running {
        self.runtime
            .create_task(&principal(ISSUER), self.fixtures.create_request(n))
            .await
            .expect("the task is created");
        self.runtime
            .issue_grant(&principal(ISSUER), &task_id(n), grant)
            .await
            .expect("the grant is issued");
        let started = self
            .runtime
            .start_task(&principal(ISSUER), &task_id(n))
            .await
            .expect("the task starts");
        Running {
            lane: self.lanes.take_lane(),
            run: started.run,
        }
    }

    pub async fn started(&self, n: u32) -> Running {
        self.started_with(n, grant_request(n, n)).await
    }

    /// Proposes one merge action of the task and returns the stored attempt.
    pub async fn propose(
        &self,
        n: u32,
        change: u64,
        key: &str,
    ) -> Result<ActionIntent, RuntimeError> {
        self.runtime
            .propose_action(&task_id(n), 1, merge_action(change), "merge_change", key)
            .await
    }

    /// The nonce of the approval request of an attempt.
    pub fn nonce_of(&self, attempt: &ActionIntent) -> String {
        let approval = task_runtime_runtime::actions::approval_id_for(&attempt.attempt_id);
        self.admin
            .read(|tx| tx.get_approval_request(&approval))
            .expect("the request reads")
            .expect("the request is stored")
            .nonce
    }

    /// Proposes one merge action, approves it, and returns the attempt in `Ready`.
    pub async fn approved(&self, n: u32, change: u64, tag: &str) -> ActionIntent {
        let proposed = self
            .propose(n, change, &format!("p-{n}-{change}{tag}"))
            .await
            .expect("the action is proposed");
        let approval = task_runtime_runtime::actions::approval_id_for(&proposed.attempt_id);
        let nonce = self.nonce_of(&proposed);
        self.runtime
            .submit_approval(
                &principal(APPROVER),
                &approval,
                &nonce,
                &format!("submit-{n}-{change}{tag}"),
            )
            .await
            .expect("the action is approved");
        self.attempt(&proposed.action_id)
    }

    pub async fn dispatch(&self, attempt: &ActionIntent) -> Result<ActionReceipt, RuntimeError> {
        self.runtime
            .dispatch(&attempt.task_id, &attempt.action_id)
            .await
    }

    /// Records a cancel request on a task in the store, as a call that arrives during a dispatch.
    pub fn request_cancel_in_the_store(&self, task_id: &Id) {
        self.admin
            .immediate(|tx| {
                let task = tx.get_task(task_id)?.expect("the task is stored");
                let mut next = task.clone();
                next.cancel_requested_at = Some(at(NOW));
                next.cancel_requested_by = Some("local:operator-1".to_owned());
                next.state_version += 1;
                tx.update_task(&next, task.state_version)
            })
            .expect("the cancel request is stored");
    }

    /// Records the intent of a ready attempt in the store, presenting `approval`, and goes no
    /// further, so no marker follows.
    pub fn try_record_intent(
        &self,
        attempt: &ActionIntent,
        approval: Option<task_runtime_store::ApprovalUse>,
    ) -> Result<task_runtime_store::IntentOutcome, task_runtime_store::StoreError> {
        let (stored, version) = self
            .admin
            .read(|tx| tx.get_action_versioned(&attempt.action_id))
            .expect("the attempt reads")
            .expect("the attempt is stored");
        let task = self.task(&attempt.task_id).expect("the task is stored");
        self.admin
            .record_intent(&task_runtime_store::IntentRequest {
                action_id: stored.action_id.clone(),
                attempt_id: stored.attempt_id.clone(),
                expected_attempt_version: version,
                expected_task_version: task.state_version,
                approval,
                reservation: task_runtime_core::budget::ReservationRequest {
                    mode: task_runtime_core::records::policy::BudgetMode::HardCap,
                    values: units(&[("operations", 1), ("tokens", 5)]),
                    enforceable_bound: true,
                    estimate_opted_in: false,
                },
                actor: "runtime".to_owned(),
                now: at(NOW),
            })
    }

    /// Records the intent of a ready attempt that needs no approval, and goes no further.
    pub fn record_intent_only(&self, attempt: &ActionIntent) -> ActionIntent {
        self.try_record_intent(attempt, None)
            .expect("the intent is recorded");
        self.attempt(&attempt.action_id)
    }
}

/// A started run. Dropping the lane ends the run, so the case keeps it.
pub struct Running {
    pub lane: Lane,
    pub run: tokio::task::JoinHandle<Result<TaskRun, RuntimeError>>,
}

fn runtime_config(
    fixtures: &Fixtures,
    state_dir: PathBuf,
    export_dir: PathBuf,
    message_overhead_units: u64,
) -> RuntimeConfig {
    RuntimeConfig {
        pinned_sim_actuators: Default::default(),
        audit_storage_guard: None,
        motion_activation_gate: None,
        authority_hardening: task_runtime_runtime::config::AuthorityHardening::Standard,
        state_dir,
        harness_command: vec!["/usr/bin/true".to_owned()],
        workflows: vec![fixtures.workflow()],
        workflow_profiles: BTreeMap::from([(
            "change-review".to_owned(),
            (id(PROFILE_ID), "1.0.0".to_owned()),
        )]),
        max_approval_lifetime_seconds: 900,
        max_action_lifetime_seconds: 900,
        inference_credential_ref: "inference-token".to_owned(),
        action_credential_refs: BTreeMap::from([(
            "merge_change".to_owned(),
            CREDENTIAL.to_owned(),
        )]),
        evidence_signing_keys: BTreeMap::from([(
            "audit-key-1".to_owned(),
            EvidenceSigningKey {
                credential_ref: "bundle-seed".to_owned(),
                org_ids: vec![id(ORG)],
            },
        )]),
        evidence_export_dir: Some(export_dir),
        approval_scopes: BTreeMap::from([(
            APPROVER,
            ApprovalScopeConfig {
                methods: vec!["merge".to_owned()],
                targets: vec![TARGET.to_owned()],
            },
        )]),
        bridge_max_line_bytes: 65_536,
        inference_message_overhead_units: message_overhead_units,
    }
}

/// One channel of a started workspace, as the case holds it.
pub struct Lane {
    lines: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    answers: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

/// The longest time that a case waits for the answer to one bridge request.
pub const BRIDGE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

impl Lane {
    /// Sends one bridge request line and returns the answer line, parsed. A runtime that does
    /// not answer within [`BRIDGE_WAIT`] fails the case.
    pub async fn ask(&mut self, request: &Value) -> Value {
        self.ask_within(request, BRIDGE_WAIT).await
    }

    /// Sends one bridge request line and waits at most `wait` for the answer line.
    pub async fn ask_within(&mut self, request: &Value, wait: std::time::Duration) -> Value {
        self.lines
            .send(serde_json::to_vec(request).expect("the request serializes"))
            .expect("the runtime reads the line");
        let answer = tokio::time::timeout(wait, self.answers.recv())
            .await
            .unwrap_or_else(|_| panic!("the runtime did not answer within {wait:?}"))
            .expect("the runtime answers");
        serde_json::from_slice(&answer).expect("the answer is JSON")
    }
}

/// The reason code of a bridge refusal, or `None` when the answer is not a refusal.
pub fn refusal_code(answer: &Value) -> Option<&str> {
    if answer["ok"] != json!(false) {
        return None;
    }
    answer["error"]["reason_code"].as_str()
}

/// A workspace whose channels stay open until the case drops their lanes.
pub struct LaneWorkspace {
    instance: Mutex<InstanceIdentity>,
    lanes: Mutex<VecDeque<Lane>>,
}

impl LaneWorkspace {
    pub fn new(instance: InstanceIdentity) -> Self {
        Self {
            instance: Mutex::new(instance),
            lanes: Mutex::new(VecDeque::new()),
        }
    }

    /// Changes the instance that the workspace reports from now on.
    pub fn set_instance(&self, instance: InstanceIdentity) {
        *lock(&self.instance) = instance;
    }

    pub fn take_lane(&self) -> Lane {
        lock(&self.lanes)
            .pop_front()
            .expect("a started workspace queued a lane")
    }
}

#[async_trait]
impl WorkspaceAdapter for LaneWorkspace {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Ok(lock(&self.instance).clone())
    }

    async fn start(&self, _spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        let (lines, input) = tokio::sync::mpsc::unbounded_channel();
        let (output, answers) = tokio::sync::mpsc::unbounded_channel();
        lock(&self.lanes).push_back(Lane { lines, answers });
        Ok(Box::new(LaneHandle {
            instance: lock(&self.instance).clone(),
            channel: LaneChannel { input, output },
        }))
    }
}

struct LaneHandle {
    instance: InstanceIdentity,
    channel: LaneChannel,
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
        Ok(StopOutcome::Exited(Some(0)))
    }
}

struct LaneChannel {
    input: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    output: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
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
        self.output
            .send(line.to_vec())
            .map_err(|_| ReasonCode::DependencyUnavailable)
    }
}

/// A secret source over the file source that records each `resolve` call.
pub struct RecordingSecrets {
    inner: FileSecretSource,
    calls: Mutex<Vec<String>>,
    fail: AtomicBool,
}

impl RecordingSecrets {
    /// Makes every later `resolve` fail, or answer from the files again.
    pub fn fail_resolves(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    /// How many times the credential was resolved.
    pub fn resolves_of(&self, credential_ref: &str) -> usize {
        lock(&self.calls)
            .iter()
            .filter(|call| call.as_str() == credential_ref)
            .count()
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
        lock(&self.calls).push(credential_ref.to_owned());
        if self.fail.load(Ordering::SeqCst) {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.inner.resolve(credential_ref).await
    }
}

/// A revocation source that reports every grant revoked once its flag is set.
pub struct FlagRevocation {
    inner: FileRevocationSource,
    flag: Option<Arc<AtomicBool>>,
}

#[async_trait]
impl task_runtime_adapters::traits::RevocationSource for FlagRevocation {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    async fn version(&self, org_id: &Id) -> Result<u64, ReasonCode> {
        self.inner.version(org_id).await
    }

    async fn is_revoked(&self, grant_id: &Id) -> Result<bool, ReasonCode> {
        if self
            .flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Ok(true);
        }
        self.inner.is_revoked(grant_id).await
    }
}

/// An action adapter whose dispatch never returns, so the process can stop after the marker and
/// before any receipt. It counts the sends that began.
pub struct HangingAdapter {
    resolver: FakeTarget,
    pub began: AtomicUsize,
}

impl HangingAdapter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            resolver: FakeTarget::new(merge_config(), Script::Accept).expect("the resolver"),
            began: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl ActionAdapter for HangingAdapter {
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
        self.began.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

/// An inference adapter whose completion never returns, so its reservation stays held.
pub struct HangingInference {
    pub began: AtomicUsize,
}

impl HangingInference {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            began: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl InferenceAdapter for HangingInference {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::InferenceComplete])
    }

    async fn complete(
        &self,
        _req: &task_runtime_adapters::traits::InferenceRequest,
        _credential: &Secret,
    ) -> Result<task_runtime_adapters::traits::InferenceResult, DispatchError> {
        self.began.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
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
    ) -> Result<StatusResult, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}

/// A status query that declares its capability and fails on every call. It counts the calls.
#[derive(Default)]
pub struct FailingStatus {
    pub queries: AtomicUsize,
}

#[async_trait]
impl TargetStatus for FailingStatus {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::TargetStatusQuery])
    }

    async fn query(
        &self,
        _resolved: &ResolvedAction,
        _operation_id: &Id,
        _attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<StatusResult, ReasonCode> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        Err(ReasonCode::DependencyUnavailable)
    }
}

/// A status query that proves an outcome.
pub struct FixedStatus(pub OutcomeState);

#[async_trait]
impl TargetStatus for FixedStatus {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::TargetStatusQuery])
    }

    async fn query(
        &self,
        _resolved: &ResolvedAction,
        _operation_id: &Id,
        _attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<StatusResult, ReasonCode> {
        Ok(StatusResult {
            outcome: self.0,
            reason: (self.0 == OutcomeState::Failed).then_some(ReasonCode::TargetConflict),
            provider_action_id: (self.0 == OutcomeState::Succeeded).then(|| "merge-1".to_owned()),
            response_digest: Digest::sha256(b"status-body"),
        })
    }
}

/// An adapter that answers like a missing dependency of each kind, for the fail-closed checks.
pub struct Unavailable;

#[async_trait]
impl task_runtime_adapters::traits::IdentitySource for Unavailable {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::RoleMap])
    }

    async fn role_map(&self) -> Result<task_runtime_adapters::traits::RoleMap, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}

#[async_trait]
impl task_runtime_adapters::traits::RevocationSource for Unavailable {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::RevocationStatus])
    }

    async fn version(&self, _org_id: &Id) -> Result<u64, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }

    async fn is_revoked(&self, _grant_id: &Id) -> Result<bool, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}

#[async_trait]
impl task_runtime_adapters::traits::PolicySource for Unavailable {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::PolicyCurrent])
    }

    async fn current(
        &self,
        _org_id: &Id,
    ) -> Result<task_runtime_core::records::policy::PolicyRecord, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}

#[async_trait]
impl LifecycleStatus for Unavailable {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::LifecycleStatus])
    }

    async fn current(&self) -> Result<task_runtime_adapters::traits::LifecycleReading, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }

    async fn acknowledge_drain(
        &self,
        _generation: u64,
        _state: task_runtime_core::records::lease::DrainState,
    ) -> Result<(), ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}

/// Opens an in-flight quarantine on a task, as a recovery does.
pub fn quarantine_task(admin: &Store, task_id: &Id) {
    admin
        .immediate(|tx| {
            let task = tx
                .get_task(task_id)?
                .expect("the task to quarantine is stored");
            tx.quarantine(&QuarantineRow {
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

/// Waits until `condition` holds, for at most five seconds.
pub async fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !condition() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[should_panic(expected = "the runtime did not answer within")]
    async fn a_bridge_request_with_no_answer_fails_at_its_deadline() {
        let (lines, _read) = tokio::sync::mpsc::unbounded_channel();
        let (_answer, answers) = tokio::sync::mpsc::unbounded_channel();
        let mut lane = Lane { lines, answers };
        let _ = lane
            .ask_within(&json!({"op": "ping"}), std::time::Duration::from_millis(50))
            .await;
    }
}
