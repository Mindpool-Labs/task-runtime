//! The daemon configuration file, and the runtime that it builds from the reference adapters.
//!
//! The file is TOML. Every relative path is resolved against the directory of the file. Unknown
//! keys are refused. The action and inference adapters are built without an outbound transport,
//! so they declare no send capability and every call that would reach a remote endpoint is
//! refused with `DEPENDENCY_UNAVAILABLE`.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use task_runtime_adapters::config::AdapterConfigs;
use task_runtime_adapters::reference::identity::FileIdentitySource;
use task_runtime_adapters::reference::inference_openai::OpenAiInference;
use task_runtime_adapters::reference::lifecycle::FileLifecycleStatus;
use task_runtime_adapters::reference::observations::FileObservationSource;
use task_runtime_adapters::reference::placement_static::StaticPlacement;
use task_runtime_adapters::reference::policy::FilePolicySource;
use task_runtime_adapters::reference::profile_source::FileProfileSource;
use task_runtime_adapters::reference::revocation::FileRevocationSource;
use task_runtime_adapters::reference::secrets::FileSecretSource;
use task_runtime_adapters::reference::target_merge_change::MergeChange;
use task_runtime_adapters::reference::trusted_time::SystemTrustedTime;
use task_runtime_adapters::reference::workspace_process::{
    ProcessWorkspace, ProcessWorkspaceConfig,
};
use task_runtime_adapters::traits::{ActionAdapter, TargetStatus, TrustedTime};
use task_runtime_core::ids::Id;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::records::admission::ComponentIdentity;
use task_runtime_core::records::workflow::WorkflowContract;
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_runtime::config::{ApprovalScopeConfig, EvidenceSigningKey, RuntimeConfig};
use task_runtime_runtime::ids::mint;
use task_runtime_runtime::runtime::{Adapters, Runtime};
use task_runtime_runtime::statelock::StateDirLock;
use task_runtime_store::{OpenOptions, Store};

/// The name of the database file inside the state directory.
pub const DATABASE_FILE: &str = "store.db";

/// Why the configuration is not usable.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file cannot be read.
    #[error("the configuration file cannot be read: {0}")]
    Read(String),
    /// The file does not parse, or holds a value that is refused.
    #[error("the configuration is refused: {0}")]
    Invalid(String),
    /// A runtime part cannot be built.
    #[error("the runtime cannot be built: {0}")]
    Build(String),
}

fn invalid(text: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(text.into())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRefFile {
    profile_id: Id,
    profile_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    methods: Vec<String>,
    targets: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningKeyFile {
    credential_ref: String,
    org_ids: Vec<Id>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstanceFile {
    host_subject: String,
    workspace_subject: String,
    configuration_generation: u64,
    runtime_identity: ComponentIdentity,
    model_identity: Option<ComponentIdentity>,
    #[serde(default)]
    adapter_identities: Vec<ComponentIdentity>,
}

fn default_socket_mode() -> u32 {
    0o600
}

fn default_tick_ms() -> u64 {
    1_000
}

fn default_busy_timeout_ms() -> u64 {
    5_000
}

fn default_skew_ms() -> u64 {
    5_000
}

fn default_bridge_line() -> usize {
    65_536
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonFile {
    #[serde(default)]
    defense_telemetry_opt_in: bool,
    defense_telemetry_tenant_id: Option<String>,
    #[serde(default)]
    org_policy: Vec<task_runtime_core::org_policy::OrgConfig>,
    mcp: Option<CatalogFile>,
    state_dir: PathBuf,
    socket_path: PathBuf,
    #[serde(default = "default_socket_mode")]
    socket_mode: u32,
    role_map: PathBuf,
    policy_dir: PathBuf,
    revocation: PathBuf,
    secrets_dir: PathBuf,
    profiles_dir: PathBuf,
    trust: PathBuf,
    lifecycle: PathBuf,
    observations: PathBuf,
    adapters: PathBuf,
    workflows: Vec<PathBuf>,
    #[serde(default)]
    workflow_profiles: BTreeMap<String, ProfileRefFile>,
    harness_command: Vec<String>,
    guard_command: Vec<String>,
    drain_seconds: u64,
    instance: InstanceFile,
    max_approval_lifetime_seconds: u64,
    max_action_lifetime_seconds: u64,
    #[serde(default = "default_bridge_line")]
    bridge_max_line_bytes: usize,
    #[serde(default)]
    inference_message_overhead_units: u64,
    evidence_export_dir: Option<PathBuf>,
    #[serde(default)]
    evidence_signing_keys: BTreeMap<String, SigningKeyFile>,
    #[serde(default)]
    approval_scopes: BTreeMap<String, ScopeFile>,
    #[serde(default = "default_skew_ms")]
    max_clock_skew_ms: u64,
    #[serde(default = "default_busy_timeout_ms")]
    busy_timeout_ms: u64,
    #[serde(default = "default_tick_ms")]
    tick_ms: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogFile {
    path: PathBuf,
    public_key: String,
    signature: String,
    #[serde(default)]
    dev: bool,
}
/// The paths of the file sources that the reference adapters read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourcePaths {
    /// The role map file.
    pub role_map: PathBuf,
    /// The directory of policy records.
    pub policy_dir: PathBuf,
    /// The revocation file.
    pub revocation: PathBuf,
    /// The directory of credentials.
    pub secrets_dir: PathBuf,
    /// The directory of execution profiles.
    pub profiles_dir: PathBuf,
    /// The publisher trust file.
    pub trust: PathBuf,
    /// The lifecycle status file.
    pub lifecycle: PathBuf,
    /// The admission observation file.
    pub observations: PathBuf,
}

/// The checked daemon configuration.
#[derive(Clone, Debug)]
pub struct DaemonConfig {
    defense_telemetry_opt_in: bool,
    defense_telemetry_tenant_id: Option<String>,
    org_policy: Vec<task_runtime_core::org_policy::OrgConfig>,
    mcp: Option<CatalogFile>,
    /// The socket path of the local API.
    pub socket_path: PathBuf,
    /// The mode of the socket.
    pub socket_mode: u32,
    /// The file sources of the reference adapters.
    pub sources: SourcePaths,
    /// The settings of the outbound reference adapters.
    pub adapters: AdapterConfigs,
    /// The guard program and its leading arguments.
    pub guard_command: Vec<String>,
    /// The seconds between the drain signal of the guard and its kill.
    pub drain_seconds: u64,
    /// The instance that every workspace reports. The boot generation comes from the clock.
    pub instance: InstanceIdentity,
    /// The skew bound of the system clock, in milliseconds.
    pub max_clock_skew_ms: u64,
    /// The busy timeout of the database, in milliseconds.
    pub busy_timeout_ms: u64,
    /// The interval of the lease and lifecycle checks, in milliseconds.
    pub tick_ms: u64,
    /// The configuration of the runtime.
    pub runtime: RuntimeConfig,
}

fn resolve(base: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn read_workflow(path: &Path) -> Result<WorkflowContract, ConfigError> {
    let bytes = std::fs::read(path)
        .map_err(|failure| ConfigError::Read(format!("{}: {failure}", path.display())))?;
    strict_json::from_slice(&bytes, StrictMode::NoFloats)
        .map_err(|_| invalid(format!("the workflow {} does not parse", path.display())))
}

impl DaemonConfig {
    /// Reads and checks the configuration file at `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|failure| ConfigError::Read(format!("{}: {failure}", path.display())))?;
        let base = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::parse(&text, &base)
    }

    /// Checks the text of a configuration file. Relative paths resolve against `base`.
    pub fn parse(text: &str, base: &Path) -> Result<Self, ConfigError> {
        let file: DaemonFile =
            toml::from_str(text).map_err(|failure| invalid(failure.message().to_owned()))?;
        let state_dir = resolve(base, file.state_dir);
        let socket_path = resolve(base, file.socket_path);
        if !state_dir.is_absolute() || !socket_path.is_absolute() {
            return Err(invalid(
                "the state directory and the socket path must be absolute",
            ));
        }
        if !crate::server::ALLOWED_SOCKET_MODES.contains(&file.socket_mode) {
            return Err(invalid("the socket mode must be 0o600 or 0o660"));
        }
        if file.tick_ms == 0 {
            return Err(invalid("the tick interval must be positive"));
        }
        let adapters_path = resolve(base, file.adapters);
        let adapters = task_runtime_adapters::config::load(&adapters_path).map_err(|reason| {
            invalid(format!(
                "the adapters file {} is refused: {reason}",
                adapters_path.display()
            ))
        })?;
        let workflows = file
            .workflows
            .into_iter()
            .map(|path| read_workflow(&resolve(base, path)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut approval_scopes = BTreeMap::new();
        for (uid, scope) in file.approval_scopes {
            let uid: u32 = uid
                .parse()
                .map_err(|_| invalid(format!("the approval scope key {uid} is not a uid")))?;
            approval_scopes.insert(
                uid,
                ApprovalScopeConfig {
                    methods: scope.methods,
                    targets: scope.targets,
                },
            );
        }
        let runtime = RuntimeConfig {
            pinned_sim_actuators: Default::default(),
            audit_storage_guard: None,
            motion_activation_gate: None,
            authority_hardening: task_runtime_runtime::config::AuthorityHardening::Standard,
            state_dir,
            harness_command: file.harness_command,
            workflows,
            workflow_profiles: file
                .workflow_profiles
                .into_iter()
                .map(|(workflow, reference)| {
                    (workflow, (reference.profile_id, reference.profile_version))
                })
                .collect(),
            max_approval_lifetime_seconds: file.max_approval_lifetime_seconds,
            max_action_lifetime_seconds: file.max_action_lifetime_seconds,
            inference_credential_ref: adapters.inference_openai.credential_ref.clone(),
            action_credential_refs: BTreeMap::from([(
                "merge_change".to_owned(),
                adapters.merge_change.credential_ref.clone(),
            )]),
            evidence_signing_keys: file
                .evidence_signing_keys
                .into_iter()
                .map(|(key_id, key)| {
                    (
                        key_id,
                        EvidenceSigningKey {
                            credential_ref: key.credential_ref,
                            org_ids: key.org_ids,
                        },
                    )
                })
                .collect(),
            evidence_export_dir: file.evidence_export_dir.map(|path| resolve(base, path)),
            approval_scopes,
            bridge_max_line_bytes: file.bridge_max_line_bytes,
            inference_message_overhead_units: file.inference_message_overhead_units,
        };
        Ok(Self {
            defense_telemetry_opt_in: file.defense_telemetry_opt_in,
            defense_telemetry_tenant_id: file.defense_telemetry_tenant_id,
            org_policy: file.org_policy,
            mcp: file.mcp.map(|mut c| {
                c.path = resolve(base, c.path);
                c
            }),
            socket_path,
            socket_mode: file.socket_mode,
            sources: SourcePaths {
                role_map: resolve(base, file.role_map),
                policy_dir: resolve(base, file.policy_dir),
                revocation: resolve(base, file.revocation),
                secrets_dir: resolve(base, file.secrets_dir),
                profiles_dir: resolve(base, file.profiles_dir),
                trust: resolve(base, file.trust),
                lifecycle: resolve(base, file.lifecycle),
                observations: resolve(base, file.observations),
            },
            adapters,
            guard_command: file.guard_command,
            drain_seconds: file.drain_seconds,
            instance: InstanceIdentity {
                host_subject: file.instance.host_subject,
                workspace_subject: file.instance.workspace_subject,
                boot_generation: 0,
                configuration_generation: file.instance.configuration_generation,
                runtime_identity: file.instance.runtime_identity,
                model_identity: file.instance.model_identity,
                adapter_identities: file.instance.adapter_identities,
            },
            max_clock_skew_ms: file.max_clock_skew_ms,
            busy_timeout_ms: file.busy_timeout_ms,
            tick_ms: file.tick_ms,
            runtime,
        })
    }

    /// Takes the lock of the state directory, opens the database, and builds the runtime over
    /// the reference adapters.
    pub fn build_runtime(&self) -> Result<Runtime, ConfigError> {
        let clock: Arc<dyn TrustedTime> = Arc::new(
            SystemTrustedTime::new(self.max_clock_skew_ms).map_err(|reason| {
                ConfigError::Build(format!("the system clock is refused: {reason}"))
            })?,
        );
        self.build_with_clock(clock)
    }

    fn build_with_clock(&self, clock: Arc<dyn TrustedTime>) -> Result<Runtime, ConfigError> {
        let build = |text: String| ConfigError::Build(text);
        let state_dir = &self.runtime.state_dir;
        let lock = StateDirLock::acquire(state_dir).map_err(|failure| build(failure.message))?;
        let store = Store::open(
            &state_dir.join(DATABASE_FILE),
            OpenOptions {
                busy_timeout_ms: self.busy_timeout_ms,
                new_epoch: mint("db").map_err(|reason| build(reason.to_string()))?,
            },
        )
        .and_then(|store| store.with_org_config(self.org_policy.clone()))
        .map_err(|failure| build(format!("the database does not open: {failure:?}")))?;
        let workspace = ProcessWorkspace::new(
            ProcessWorkspaceConfig {
                guard_command: self.guard_command.clone(),
                drain_seconds: self.drain_seconds,
                state_dir: state_dir.clone(),
                instance: self.instance.clone(),
            },
            Arc::clone(&clock),
        )
        .map_err(|reason| build(format!("the process workspace is refused: {reason}")))?;
        let merge = Arc::new(
            MergeChange::new(self.adapters.merge_change.clone(), None)
                .map_err(|reason| build(format!("the merge adapter is refused: {reason}")))?,
        );
        let inference = OpenAiInference::new(self.adapters.inference_openai.clone(), None)
            .map_err(|reason| build(format!("the inference adapter is refused: {reason}")))?;
        let sources = &self.sources;
        let mut adapters = Adapters {
            identity: Arc::new(FileIdentitySource {
                path: sources.role_map.clone(),
            }),
            policy: Arc::new(FilePolicySource {
                dir: sources.policy_dir.clone(),
            }),
            revocation: Arc::new(FileRevocationSource {
                path: sources.revocation.clone(),
            }),
            secrets: Arc::new(FileSecretSource {
                dir: sources.secrets_dir.clone(),
            }),
            profile_source: Arc::new(FileProfileSource {
                profiles_dir: sources.profiles_dir.clone(),
                trust_path: sources.trust.clone(),
            }),
            lifecycle: Arc::new(FileLifecycleStatus {
                path: sources.lifecycle.clone(),
            }),
            time: clock,
            workspace: Arc::new(workspace),
            observations: Arc::new(FileObservationSource {
                path: sources.observations.clone(),
            }),
            placement: Arc::new(StaticPlacement::new(self.adapters.placement_static.clone())),
            inference: Arc::new(inference),
            actions: BTreeMap::from([(
                "merge_change".to_owned(),
                Arc::clone(&merge) as Arc<dyn ActionAdapter>,
            )]),
            target_status: BTreeMap::from([(
                "merge_change".to_owned(),
                merge as Arc<dyn TargetStatus>,
            )]),
        };
        if let Some(c) = &self.mcp {
            let bytes =
                std::fs::read(&c.path).map_err(|_| build("cannot read MCP catalog".into()))?;
            let catalog = task_runtime_adapters::reference::target_mcp::McpToolAction::signed(
                &bytes,
                &c.public_key,
                &c.signature,
                c.dev,
            )
            .map_err(|_| build("invalid MCP catalog".into()))?;
            adapters
                .actions
                .insert(task_runtime_core::mcp::ADAPTER.into(), Arc::new(catalog));
        }
        Runtime::new(store, adapters, self.runtime.clone(), lock)
            .map_err(|failure| build(failure.message))
    }

    /// Attaches the coordinator client when the adapters file configures one.
    ///
    /// The request key is the secret of the configured name, and it must hold exactly 32 bytes.
    /// Without a configured coordinator, the call changes nothing.
    pub async fn attach_coordinator(&self, runtime: &Runtime) -> Result<(), ConfigError> {
        use task_runtime_adapters::traits::SecretSource as _;
        let Some(settings) = &self.adapters.coordinator else {
            return Ok(());
        };
        let build = |text: String| ConfigError::Build(text);
        let source = FileSecretSource {
            dir: self.sources.secrets_dir.clone(),
        };
        let secret = source
            .resolve(&settings.credential_ref)
            .await
            .map_err(|reason| build(format!("the coordinator key is refused: {reason}")))?;
        let seed: [u8; 32] = secret
            .expose()
            .try_into()
            .map_err(|_| build("the coordinator key is not 32 bytes".to_owned()))?;
        let transport = task_runtime_adapters::reference::http_transport::RustlsHttpTransport::new(
        )
        .map_err(|reason| build(format!("the coordinator transport is refused: {reason}")))?;
        let client = task_runtime_adapters::reference::coordinator::HttpCoordinatorClient::new(
            settings.config.clone(),
            &seed,
            Some(Arc::new(transport)),
        )
        .map_err(|reason| build(format!("the coordinator client is refused: {reason}")))?;
        runtime
            .set_defense_telemetry_opt_in(if self.defense_telemetry_opt_in {
                Some(self.defense_telemetry_tenant_id.as_deref().ok_or_else(|| {
                    build("defense telemetry requires defense_telemetry_tenant_id".into())
                })?)
            } else {
                None
            })
            .map_err(|failure| build(failure.message))?;
        runtime
            .attach_coordinator(Arc::new(client))
            .map_err(|failure| build(failure.message))?;
        if let Some(policy) = settings.reconnect_sync.clone() {
            self.enable_reconnect_sync(runtime, policy)?;
        }
        Ok(())
    }

    fn enable_reconnect_sync(
        &self,
        runtime: &Runtime,
        mut policy: task_runtime_core::coordinator::ReconnectSyncConfig,
    ) -> Result<(), ConfigError> {
        let build = ConfigError::Build;
        let trust = task_runtime_core::profile::load_trust_source(
            &std::fs::read(&self.sources.trust).map_err(|e| build(e.to_string()))?,
        )
        .map_err(|e| build(e.to_string()))?;
        if policy.other_role_keys.is_empty() {
            return Err(build(
                "declare the other signing roles for reconnect sync".into(),
            ));
        }
        if let Some(c) = &self.mcp {
            let key = task_runtime_core::profile::validate_public_key(&c.public_key)
                .map_err(|e| build(e.to_string()))?;
            policy
                .other_role_keys
                .push(task_runtime_core::coordinator::PinnedSyncAttestationKey {
                    kid: "mcp-catalog".into(),
                    public_key: key.to_bytes(),
                });
        }
        for (index, publisher) in trust.publishers.into_iter().enumerate() {
            let key =
                task_runtime_core::profile::validate_public_key(&publisher.ed25519_public_key_hex)
                    .map_err(|e| build(e.to_string()))?;
            policy
                .other_role_keys
                .push(task_runtime_core::coordinator::PinnedSyncAttestationKey {
                    kid: format!("{}#{index}", publisher.publisher),
                    public_key: key.to_bytes(),
                });
        }
        runtime
            .enable_reconnect_sync(policy)
            .map_err(|failure| build(failure.message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
    }

    fn sample(extra: &str) -> String {
        let root = fixtures();
        format!(
            r#"
state_dir = "/var/lib/task-runtime"
socket_path = "/run/task-runtime/api.sock"
socket_mode = 0o660
role_map = "{root}/config/role-map.toml"
policy_dir = "policies"
revocation = "{root}/config/revocation.json"
secrets_dir = "secrets"
profiles_dir = "{root}/profiles"
trust = "{root}/trust/reference-1.json"
lifecycle = "{root}/config/lifecycle.json"
observations = "{root}/config/observations.json"
adapters = "{root}/config/adapters.toml"
workflows = ["{root}/workflows/change-review-1.json"]
harness_command = ["/usr/bin/true"]
guard_command = ["/usr/libexec/task-runtime-guard"]
drain_seconds = 5
max_approval_lifetime_seconds = 900
max_action_lifetime_seconds = 900
{extra}

[workflow_profiles.change-review]
profile_id = "prof_00000000000000000000000000000001"
profile_version = "1.0.0"

[approval_scopes."1004"]
methods = ["merge"]
targets = ["https://changes.example.com/group/project/42"]

[instance]
host_subject = "host-a"
workspace_subject = "workspace-a"
configuration_generation = 1
runtime_identity = {{ id = "runtime-a", version = "1.0.0", digest = "sha-256:{zeros}" }}
"#,
            root = root.display(),
            zeros = "0".repeat(64),
        )
    }

    #[test]
    fn a_complete_file_parses_and_resolves_relative_paths() {
        let config = DaemonConfig::parse(&sample(""), Path::new("/etc/task-runtime")).unwrap();
        assert_eq!(config.socket_mode, 0o660);
        assert_eq!(
            config.sources.policy_dir,
            Path::new("/etc/task-runtime/policies")
        );
        assert_eq!(config.runtime.workflows.len(), 1);
        assert!(config.runtime.approval_scopes.contains_key(&1004));
        assert_eq!(
            config.runtime.action_credential_refs.get("merge_change"),
            Some(&config.adapters.merge_change.credential_ref)
        );
        assert_eq!(config.tick_ms, 1_000);
    }

    #[test]
    fn an_unknown_key_or_a_loose_socket_mode_is_refused() {
        assert!(matches!(
            DaemonConfig::parse(&sample("unknown_key = 1"), Path::new("/etc")),
            Err(ConfigError::Invalid(_))
        ));
        let loose = sample("").replace("socket_mode = 0o660", "socket_mode = 0o666");
        assert!(matches!(
            DaemonConfig::parse(&loose, Path::new("/etc")),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn a_configured_coordinator_section_reaches_the_daemon_config() {
        let plain = DaemonConfig::parse(&sample(""), Path::new("/etc")).unwrap();
        assert!(
            plain.adapters.coordinator.is_none(),
            "no section, no coordinator"
        );

        let dir = tempfile::tempdir().unwrap();
        let text = std::fs::read_to_string(fixtures().join("config/adapters.toml")).unwrap();
        let section = "\n[coordinator]\ncoordinator_id = \"coordinator-1\"\norigin = \"https://coordinator.example\"\nkeyid = \"request-key-1\"\ntimeout_ms = 5000\ncredential_ref = \"coordinator-request-key\"\n";
        let adapters = dir.path().join("adapters.toml");
        std::fs::write(&adapters, format!("{text}{section}")).unwrap();
        let fixture_adapters = fixtures().join("config/adapters.toml");
        let daemon = sample("").replace(
            &fixture_adapters.display().to_string(),
            &adapters.display().to_string(),
        );
        let config = DaemonConfig::parse(&daemon, Path::new("/etc")).unwrap();
        let coordinator = config
            .adapters
            .coordinator
            .expect("the coordinator is configured");
        assert_eq!(coordinator.config.coordinator_id, "coordinator-1");
        assert_eq!(coordinator.config.keyid, "request-key-1");
        assert_eq!(coordinator.credential_ref, "coordinator-request-key");
    }

    #[test]
    fn reconnect_accepts_rotating_publisher_keys_and_separates_mcp() {
        use task_runtime_adapters::reference::coordinator::{
            CoordinatorConfig, HttpCoordinatorClient,
        };
        use task_runtime_core::{
            coordinator::{PinnedSyncAttestationKey, ReconnectSyncConfig},
            ed25519::SigningKey,
        };

        let public = |seed| {
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
        };
        let dir = tempfile::tempdir().unwrap();
        let mut config = DaemonConfig::parse(&sample(""), dir.path()).unwrap();
        config.runtime.state_dir = dir.path().join("state");
        let clock = task_runtime_adapters::fakes::clock::TestClock::new(
            task_runtime_core::instant::Instant::parse("2026-10-31T12:00:00.000+00:00").unwrap(),
            1000,
        );
        let runtime = config.build_with_clock(Arc::new(clock)).unwrap();
        let client = HttpCoordinatorClient::new(
            CoordinatorConfig {
                coordinator_id: "coordinator-1".into(),
                origin: config.adapters.merge_change.origin.clone(),
                keyid: "request".into(),
                timeout_ms: 5000,
            },
            &[4; 32],
            None,
        )
        .unwrap();
        runtime.attach_coordinator(Arc::new(client)).unwrap();
        config.sources.trust = dir.path().join("trust.json");
        let publishers = [1, 2].map(|seed| {
            serde_json::json!({
                "publisher":"rotating", "ed25519_public_key_hex":hex::encode(public(seed))
            })
        });
        std::fs::write(
            &config.sources.trust,
            serde_json::json!({
                "id":"trust","version":1,"publishers":publishers
            })
            .to_string(),
        )
        .unwrap();
        let catalog = |seed| CatalogFile {
            path: Default::default(),
            public_key: hex::encode(public(seed)),
            signature: String::new(),
            dev: false,
        };
        let policy = ReconnectSyncConfig {
            tenant_id: "org_00000000000000000000000000000001".into(),
            installation_id: "node".into(),
            coordinator_sync_attestation_keys: vec![PinnedSyncAttestationKey {
                kid: "sync".into(),
                public_key: public(5),
            }],
            other_role_keys: vec![PinnedSyncAttestationKey {
                kid: "pack".into(),
                public_key: public(6),
            }],
            revoked_sync_attestation_kids: Default::default(),
            revocation_keys: vec![],
        };
        config.mcp = Some(catalog(2));
        assert!(config
            .enable_reconnect_sync(&runtime, policy.clone())
            .is_err());
        config.mcp = Some(catalog(3));
        config.enable_reconnect_sync(&runtime, policy).unwrap();
        assert!(runtime.reconnect_fence_closed());
    }

    #[test]
    fn a_relative_state_directory_needs_an_absolute_base() {
        let relative = sample("").replace("\"/var/lib/task-runtime\"", "\"state\"");
        assert!(matches!(
            DaemonConfig::parse(&relative, Path::new("etc")),
            Err(ConfigError::Invalid(_))
        ));
    }
}
