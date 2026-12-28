//! A daemon over a temporary state directory, with the fixture adapters. Each test connection is
//! one end of a kernel Unix socket pair, and the server reads the credentials of the peer from the
//! kernel as it does for an accepted connection. The peer is the user that runs the test, so the
//! role map names that user.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use task_runtime_adapters::capabilities::{Capabilities, Capability};
use task_runtime_adapters::config::{MergeChangeConfig, PlacementConfig};
use task_runtime_adapters::fakes::clock::TestClock;
use task_runtime_adapters::fakes::inference::FakeInference;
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
    ActionAdapter, Channel, StopOutcome, TargetStatus, WorkspaceAdapter, WorkspaceHandle,
    WorkspaceSpec,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::local_api::{decode_response, encode_line, Call, ResponseFrame};
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::ComponentIdentity;
use task_runtime_core::records::workflow::WorkflowContract;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_daemon::server::{serve_incoming, ServeError, ServeOptions};
use task_runtime_runtime::config::{ApprovalScopeConfig, EvidenceSigningKey, RuntimeConfig};
use task_runtime_runtime::runtime::{Adapters, Runtime};
use task_runtime_runtime::statelock::StateDirLock;
use task_runtime_store::{OpenOptions, Store};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

pub const ORG: &str = "org_00000000000000000000000000000001";
pub const NOW: &str = "2026-10-31T12:00:00.000+00:00";
pub const PROFILE_ID: &str = "prof_00000000000000000000000000000001";
pub const TARGET: &str = "https://changes.example.com/group/project/42";
pub const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
/// The seed of the first test key of RFC 8032. The trust store fixture names its public key.
pub const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
pub const ALL_ROLES: &str = r#"["issuer", "runtime_administrator", "profile_administrator", "approver", "reconciler", "audit_consumer"]"#;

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

pub fn task_id(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}

pub fn context_id(n: u32, slot: u32) -> Id {
    id(&format!("ctx_{:032x}", n * 10 + slot))
}

/// The user that runs the test: the owner of a file that the test creates.
pub fn current_uid(dir: &Path) -> u32 {
    let probe = dir.join("uid-probe");
    fs::write(&probe, b"").expect("the probe file");
    fs::metadata(&probe).expect("the probe metadata").uid()
}

/// The input text of the change review, bound to the task and its context identifiers.
pub fn input_text(n: u32) -> String {
    let mut value: Value = serde_json::from_slice(
        &fs::read(fixture("workflows/change-review-input.json")).expect("the input fixture"),
    )
    .expect("the input fixture is JSON");
    for (member, slot) in [("diff_ref", 1), ("policy_ref", 2)] {
        value[member]["task_id"] = json!(task_id(n).as_str());
        value[member]["context_ref_id"] = json!(context_id(n, slot).as_str());
    }
    serde_json::to_string(&value).expect("the input serializes")
}

/// The parameters of `task.create` for the test number `n`.
pub fn create_params(n: u32) -> Value {
    json!({
        "task_id": task_id(n),
        "org_id": ORG,
        "workflow_id": "change-review",
        "workflow_version": 1,
        "input_json": input_text(n),
        "trigger_kind": "person",
        "trigger_ref": "person:operator-1",
        "retention_class": "default",
    })
}

/// The parameters of `task.grant` for the test number `n`.
pub fn grant_params(n: u32) -> Value {
    json!({
        "grant_id": format!("grt_{:032x}", 0x100 + n),
        "grant_version": 1,
        "org_id": ORG,
        "task_id": task_id(n),
        "subject": "local:operator-1",
        "audience": "merge_change",
        "actions": ["merge"],
        "targets": [TARGET],
        "budget_limits": [
            {"unit": "operations", "amount": 1},
            {"unit": "tokens", "amount": 1000},
        ],
        "required_approval_class": "required",
        "not_before": NOW,
        "expires_at": "2026-10-31T13:00:00.000+00:00",
        "delegation": "none",
    })
}

/// The proposal of the merge action that the harness of a task would send.
pub fn proposal(change: u64) -> Value {
    json!({
        "repository": "group/project",
        "change_number": change,
        "head_revision": HEAD,
        "merge_method": "squash",
    })
}

fn workflow() -> WorkflowContract {
    strict_json::from_slice(
        &fs::read(fixture("workflows/change-review-1.json")).expect("workflow fixture"),
        StrictMode::NoFloats,
    )
    .expect("workflow fixture parses")
}

fn merge_config() -> MergeChangeConfig {
    MergeChangeConfig {
        origin: task_runtime_adapters::transport::Origin::parse("https://changes.example.com")
            .expect("origin"),
        merge_methods: vec!["merge".to_owned(), "squash".to_owned()],
        timeout_ms: 10_000,
        credential_ref: "merge-change-token".to_owned(),
    }
}

fn boot_instance() -> InstanceIdentity {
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

/// A workspace whose harness stays silent until the runtime stops it, so a started task keeps
/// running while the test drives it.
struct OpenWorkspace {
    instance: InstanceIdentity,
}

struct OpenHandle {
    instance: InstanceIdentity,
    channel: SilentChannel,
}

struct SilentChannel;

#[async_trait::async_trait]
impl Channel for SilentChannel {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        std::future::pending().await
    }

    async fn send(&mut self, _line: &[u8]) -> Result<(), ReasonCode> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl WorkspaceHandle for OpenHandle {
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

#[async_trait::async_trait]
impl WorkspaceAdapter for OpenWorkspace {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Ok(self.instance.clone())
    }

    async fn start(&self, _spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        Ok(Box::new(OpenHandle {
            instance: self.instance.clone(),
            channel: SilentChannel,
        }))
    }
}

fn write_secret(dir: &Path, name: &str, value: &str) {
    fs::create_dir_all(dir).expect("secret directory");
    let path = dir.join(name);
    fs::write(&path, value).expect("secret file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("secret mode");
}

/// The role map text that gives the user the roles, as a TOML array.
pub fn role_map_for(uid: u32, roles: &str) -> String {
    format!(
        "[[entries]]\nuid = {uid}\nroles = {roles}\nperson_subject = \"local:operator-1\"\norg_ids = [\"{ORG}\"]\n"
    )
}

/// A daemon that serves one runtime over a temporary state directory.
pub struct Daemon {
    pub dir: tempfile::TempDir,
    pub root: PathBuf,
    pub bundles: PathBuf,
    pub uid: u32,
    pub runtime: Runtime,
    role_map: PathBuf,
    incoming: mpsc::Sender<UnixStream>,
    stop: Option<oneshot::Sender<()>>,
    served: Option<JoinHandle<Result<(), ServeError>>>,
}

impl Daemon {
    /// Builds the runtime and serves it with every role mapped to the user that runs the test.
    pub async fn start() -> Daemon {
        Daemon::start_with(ServeOptions::new).await
    }

    /// Builds the runtime and serves it with the limits that `options` gives.
    pub async fn start_with(options: impl FnOnce(PathBuf) -> ServeOptions) -> Daemon {
        Self::start_configured(options, Vec::new()).await
    }

    pub async fn start_configured(
        options: impl FnOnce(PathBuf) -> ServeOptions,
        org_config: Vec<task_runtime_core::org_policy::OrgConfig>,
    ) -> Daemon {
        let dir = tempfile::tempdir().expect("a temporary directory");
        // The runtime compares the canonical state directory with the one that its lock guards.
        let root = fs::canonicalize(dir.path()).expect("the root is canonical");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("private root");
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).expect("state directory");
        let uid = current_uid(&root);

        let policies = root.join("policies");
        fs::create_dir_all(&policies).expect("policy directory");
        fs::copy(
            fixture("config/policy-change-review-1.json"),
            policies.join(format!("{ORG}.json")),
        )
        .expect("policy record");
        let role_map = root.join("role-map.toml");
        fs::write(&role_map, role_map_for(uid, ALL_ROLES)).expect("role map");
        let observations = root.join("observations.json");
        fs::copy(fixture("config/observations.json"), &observations).expect("observations");
        let secrets = root.join("secrets");
        write_secret(&secrets, "merge-change-token", "test-credential-value");
        write_secret(&secrets, "inference-token", "test-inference-value");
        write_secret(&secrets, "bundle-seed", SEED);
        let profiles = root.join("profiles").join(PROFILE_ID);
        fs::create_dir_all(&profiles).expect("profile directory");
        fs::copy(
            fixture("profiles/conformance-process-1.json"),
            profiles.join("1.0.0.json"),
        )
        .expect("profile file");
        let trust = root.join("trust.json");
        fs::copy(fixture("trust/reference-1.json"), &trust).expect("trust source");
        let lifecycle = root.join("lifecycle.json");
        fs::write(
            &lifecycle,
            r#"{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":false}"#,
        )
        .expect("lifecycle file");
        let bundles = root.join("bundles");
        fs::create_dir_all(&bundles).expect("bundle directory");

        let store = Store::open(
            &state_dir.join("store.db"),
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: id("db_00000000000000000000000000000001"),
            },
        )
        .expect("the store opens")
        .with_org_config(org_config)
        .unwrap();
        let target =
            Arc::new(FakeTarget::new(merge_config(), Script::Accept).expect("the target builds"));
        let adapters = Adapters {
            identity: Arc::new(FileIdentitySource {
                path: role_map.clone(),
            }),
            policy: Arc::new(FilePolicySource { dir: policies }),
            revocation: Arc::new(FileRevocationSource {
                path: fixture("config/revocation.json"),
            }),
            secrets: Arc::new(FileSecretSource { dir: secrets }),
            profile_source: Arc::new(FileProfileSource {
                profiles_dir: root.join("profiles"),
                trust_path: trust,
            }),
            lifecycle: Arc::new(FileLifecycleStatus { path: lifecycle }),
            time: Arc::new(TestClock::new(at(NOW), 1_000)),
            workspace: Arc::new(OpenWorkspace {
                instance: boot_instance(),
            }),
            observations: Arc::new(FileObservationSource { path: observations }),
            placement: Arc::new(StaticPlacement::new(PlacementConfig {
                endpoint_ref: "inference/local-1".to_owned(),
                model_ref: "model/local-1".to_owned(),
                placement_source_revision: "1".to_owned(),
            })),
            inference: Arc::new(FakeInference::new(
                "inference/local-1",
                "answered",
                3,
                4,
                false,
            )),
            actions: BTreeMap::from([(
                "merge_change".to_owned(),
                Arc::clone(&target) as Arc<dyn ActionAdapter>,
            )]),
            target_status: BTreeMap::from([(
                "merge_change".to_owned(),
                target as Arc<dyn TargetStatus>,
            )]),
        };
        let config = RuntimeConfig {
            pinned_sim_actuators: Default::default(),
            audit_storage_guard: None,
            motion_activation_gate: None,
            authority_hardening: task_runtime_runtime::config::AuthorityHardening::Standard,
            state_dir: state_dir.clone(),
            harness_command: vec!["/usr/bin/true".to_owned()],
            workflows: vec![workflow()],
            workflow_profiles: BTreeMap::from([(
                "change-review".to_owned(),
                (id(PROFILE_ID), "1.0.0".to_owned()),
            )]),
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
            evidence_export_dir: Some(bundles.clone()),
            approval_scopes: BTreeMap::from([(
                uid,
                ApprovalScopeConfig {
                    methods: vec!["merge".to_owned()],
                    targets: vec![TARGET.to_owned()],
                },
            )]),
            bridge_max_line_bytes: 65_536,
            inference_message_overhead_units: 0,
        };
        let lock = StateDirLock::acquire(&state_dir).expect("the state directory lock");
        let runtime = Runtime::new(store, adapters, config, lock).expect("the runtime builds");

        let (incoming, accepted) = mpsc::channel::<UnixStream>(16);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let served = tokio::spawn(serve_incoming(
            accepted,
            runtime.clone(),
            options(root.join("unused.sock")),
            async move {
                let _ = stop_rx.await;
            },
        ));
        Daemon {
            dir,
            root,
            bundles,
            uid,
            runtime,
            role_map,
            incoming,
            stop: Some(stop_tx),
            served: Some(served),
        }
    }

    /// Replaces the role map. The runtime reads it again on each call.
    pub fn write_role_map(&self, text: &str) {
        fs::write(&self.role_map, text).expect("the role map is written");
    }

    /// Opens a connection to the daemon, or returns `None` when the daemon accepts no more.
    pub async fn try_connect(&self) -> Option<Client> {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        self.incoming.send(server).await.ok()?;
        Some(Client::over(client))
    }

    /// Opens a connection to the daemon and returns its blocking client end.
    pub async fn connect_std(&self) -> std::os::unix::net::UnixStream {
        let (client, server) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
        server.set_nonblocking(true).expect("a nonblocking end");
        let server = UnixStream::from_std(server).expect("a Tokio stream");
        self.incoming
            .send(server)
            .await
            .expect("the daemon accepts");
        client
    }

    /// Opens a connection to the daemon.
    pub async fn connect(&self) -> Client {
        self.try_connect().await.expect("the daemon accepts")
    }

    /// Sends one call on a new connection and returns the answer.
    pub async fn call(&self, method: &str, params: Value) -> ResponseFrame {
        self.connect().await.call(method, params).await
    }

    /// Sends one call and returns its result, or panics with the refusal.
    pub async fn ok(&self, method: &str, params: Value) -> Value {
        let answer = self.call(method, params).await;
        assert!(answer.ok, "{method} was refused: {:?}", answer.error);
        answer.result.expect("a result")
    }

    /// Stops the server and waits for it.
    pub async fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(served) = self.served.take() {
            served
                .await
                .expect("the server task ends")
                .expect("the server stops cleanly");
        }
    }
}

/// One client connection.
pub struct Client {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    next: u64,
}

impl Client {
    /// Connects to a socket path.
    pub async fn connect(path: &Path) -> Client {
        Client::over(UnixStream::connect(path).await.expect("the socket accepts"))
    }

    /// Wraps a connected stream.
    pub fn over(stream: UnixStream) -> Client {
        let (reader, writer) = stream.into_split();
        Client {
            reader: BufReader::new(reader),
            writer,
            next: 0,
        }
    }

    /// Writes raw bytes.
    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.expect("the write");
        self.writer.flush().await.expect("the flush");
    }

    /// Reads one answer line, or `None` when the daemon closed the connection.
    pub async fn read(&mut self) -> Option<ResponseFrame> {
        let mut line = Vec::new();
        let read = self
            .reader
            .read_until(b'\n', &mut line)
            .await
            .expect("the read");
        if read == 0 {
            return None;
        }
        Some(decode_response(&line).expect("the answer is one strict frame"))
    }

    /// Sends one call and reads its answer.
    pub async fn call(&mut self, method: &str, params: Value) -> ResponseFrame {
        self.next += 1;
        let id = format!("r{}", self.next);
        let frame = json!({"v": 1, "id": id, "method": method, "params": params});
        let mut line = serde_json::to_vec(&frame).expect("the frame serializes");
        line.push(b'\n');
        self.send_raw(&line).await;
        let answer = self.read().await.expect("an answer");
        assert_eq!(answer.id.as_deref(), Some(id.as_str()));
        answer
    }

    /// Sends one typed call and reads its answer.
    pub async fn typed(&mut self, call: Call) -> ResponseFrame {
        self.next += 1;
        let frame = call
            .into_frame(format!("t{}", self.next))
            .expect("the call has a frame");
        self.send_raw(&encode_line(&frame).expect("the frame encodes"))
            .await;
        self.read().await.expect("an answer")
    }
}

/// Returns the reason code of a refusal.
pub fn reason(answer: &ResponseFrame) -> &str {
    assert!(!answer.ok, "the call succeeded: {:?}", answer.result);
    &answer.error.as_ref().expect("an error").reason_code
}
