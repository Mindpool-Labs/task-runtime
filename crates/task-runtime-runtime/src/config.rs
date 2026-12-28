//! The configuration of the runtime: its state directory, its workflows, and its limits.

use std::collections::BTreeMap;
use std::path::PathBuf;
use task_runtime_core::ids::Id;
use task_runtime_core::records::workflow::WorkflowContract;

/// What one approver may approve: the methods and the normalized targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalScopeConfig {
    /// The action methods the approver may approve.
    pub methods: Vec<String>,
    /// The normalized targets the approver may approve.
    pub targets: Vec<String>,
}

/// A key that signs evidence bundles: the credential that holds its seed, and the organizations
/// whose tasks it may sign for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSigningKey {
    /// The reference of the credential that holds the seed. The secret source resolves it to the
    /// seed, which is 64 lowercase hex characters.
    pub credential_ref: String,
    /// The organizations whose bundles the key may sign.
    pub org_ids: Vec<Id>,
}

/// The settings of one runtime.
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// Installation configuration keyed by simulator robot identifier.
    pub pinned_sim_actuators: BTreeMap<String, task_runtime_core::motion::PinnedSimActuatorConfig>,
    /// Override the database filesystem probe for capacity tests.
    pub audit_storage_guard: Option<std::sync::Arc<dyn crate::motion::AuditStorageProbe>>,
    /// Optional host activation gate checked before motion envelope challenge, open, and setpoint evaluation.
    pub motion_activation_gate: Option<std::sync::Arc<dyn crate::motion::MotionActivationGate>>,
    /// Required proof of authority before writes.
    pub authority_hardening: AuthorityHardening,
    /// The absolute state directory. The input, output, and workspace directories lie below it.
    pub state_dir: PathBuf,
    /// The command that starts the harness in a workspace.
    pub harness_command: Vec<String>,
    /// The workflow contracts that the runtime runs.
    pub workflows: Vec<WorkflowContract>,
    /// The execution profile of each workflow, by workflow identifier: the profile identifier and
    /// its version.
    pub workflow_profiles: BTreeMap<String, (Id, String)>,
    /// How long an approval stays valid, in seconds.
    pub max_approval_lifetime_seconds: u64,
    /// How long an action attempt stays valid, in seconds.
    pub max_action_lifetime_seconds: u64,
    /// The reference of the credential for inference requests.
    pub inference_credential_ref: String,
    /// The reference of the credential of each action adapter, by adapter identifier.
    pub action_credential_refs: BTreeMap<String, String>,
    /// The signing keys of evidence bundles, by key identifier. An empty map allows no signature.
    pub evidence_signing_keys: BTreeMap<String, EvidenceSigningKey>,
    /// The absolute directory that holds the evidence bundles. It must exist, it must not be a
    /// symbolic link, and it must not lie inside the state directory. `None` refuses every export.
    pub evidence_export_dir: Option<PathBuf>,
    /// The scope of each approver, by its uid.
    pub approval_scopes: BTreeMap<u32, ApprovalScopeConfig>,
    /// The longest line that the bridge accepts, in bytes.
    pub bridge_max_line_bytes: usize,
    /// The prompt tokens that each message and the reply add beyond their text, such as the chat
    /// template of the endpoint. The prompt bound of a request counts them.
    pub inference_message_overhead_units: u64,
}

pub use crate::hardware::{
    AuthorityHardening, EnrolledHardwareKey, HardwareKeyAlgorithm, NeuronEdgeOsStrictConfig,
};
