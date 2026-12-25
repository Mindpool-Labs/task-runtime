//! The wire form of the local API that the daemon serves on its Unix socket.
//!
//! A connection carries newline-ended JSON frames. The client writes one
//! [`RequestFrame`](crate::local_api::RequestFrame) on one line, and the daemon answers with one
//! [`ResponseFrame`](crate::local_api::ResponseFrame) on one line. A frame is at most
//! [`MAX_FRAME_BYTES`](crate::local_api::MAX_FRAME_BYTES) long, with its line break. Every frame
//! names [`PROTOCOL_VERSION`](crate::local_api::PROTOCOL_VERSION) in `v`.
//!
//! A request names a method and its parameters. [`Call`](crate::local_api::Call) is the typed form
//! of both. A parameter object refuses a member that it does not declare. The peer never names its
//! own identity or role: the daemon takes the user of the peer from the kernel.

use crate::error::RuntimeError;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::context_ref::TaskContextRef;
use crate::records::grant::{BudgetValues, Delegation};
use crate::records::task_run::{ExternalRef, TriggerKind};
use crate::strict_json::{self, StrictMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The version of the frame form. A frame with another version is refused.
pub const PROTOCOL_VERSION: u32 = 1;

/// The longest frame, in bytes, with its line break.
pub const MAX_LOCAL_IPC_FRAME_BYTES: usize = 2 << 20;
/// Common frame limit for local readers and writers.
pub const MAX_FRAME_BYTES: usize = MAX_LOCAL_IPC_FRAME_BYTES;

/// The longest request identifier, in bytes.
pub const MAX_REQUEST_ID_BYTES: usize = 64;

/// The name of every method, in the order of [`Call`].
pub const METHODS: [&str; 42] = [
    "org_policy.apply",
    "org_policy.show",
    "org_policy.clear_restore_fence",
    "org_budget.snapshot",
    "org_action.approve",
    "mcp.open",
    "mcp.list",
    "mcp.call",
    "mcp.cancel",
    "health",
    "status",
    "profile.accept",
    "profile.withdraw",
    "profile.list",
    "profile.show",
    "task.create",
    "task.grant",
    "task.revoke",
    "task.start",
    "task.resume",
    "task.cancel",
    "task.list",
    "task.show",
    "approval.list",
    "approval.show",
    "approval.approve",
    "approval.deny",
    "authority.evaluate",
    "authority.binding",
    "reconcile.query",
    "reconcile.record",
    "reconcile.release",
    "reconcile.clear_quarantine",
    "recover",
    "evidence.export",
    "backup",
    "restore.begin",
    "coordinator.status",
    "coordinator.poll",
    "coordinator.credentials.list",
    "coordinator.credentials.accept",
    "coordinator.credentials.withdraw",
];

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// One request line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFrame {
    /// The version of the frame form.
    pub v: u32,
    /// The identifier that the answer repeats. The client chooses it.
    pub id: String,
    /// The name of the method.
    pub method: String,
    /// The parameters of the method. A missing member is an empty object.
    #[serde(default = "empty_object")]
    pub params: Value,
}

/// One response line. `result` is present when `ok` is true, and `error` when it is false.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseFrame {
    /// The version of the frame form.
    pub v: u32,
    /// The identifier of the request, or `None` when the request did not parse.
    pub id: Option<String>,
    /// Whether the call succeeded.
    pub ok: bool,
    /// The result of a call that succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// The refusal of a call that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireError>,
}

impl ResponseFrame {
    /// Builds the answer of a call that succeeded.
    pub fn success(id: String, result: Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id: Some(id),
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    /// Builds the answer of a call that failed.
    pub fn failure(id: Option<String>, error: &RuntimeError) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            id,
            ok: false,
            result: None,
            error: Some(WireError::from(error)),
        }
    }
}

/// A refusal as a frame carries it. The members are those of [`RuntimeError`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    /// The stable reason code.
    pub reason_code: String,
    /// A safe description for an operator.
    pub message: String,
    /// The identifier that traces the call.
    pub correlation_id: String,
    /// The object state, when the caller can observe it.
    pub state: Option<String>,
    /// The object state version, when the caller can observe it.
    pub state_version: Option<u64>,
    /// Whether the identical request may be sent again.
    pub retryable: bool,
    /// The condition that can make a retry safe.
    pub retry_condition: String,
}

impl From<&RuntimeError> for WireError {
    fn from(error: &RuntimeError) -> Self {
        Self {
            reason_code: error.reason_code.to_string(),
            message: error.message.clone(),
            correlation_id: error.correlation_id.as_str().to_owned(),
            state: error.state.clone(),
            state_version: error.state_version,
            retryable: error.retryable,
            retry_condition: error.retry_condition.to_owned(),
        }
    }
}

/// The parameters of a method that takes none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// The provenance path of a profile acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenancePath {
    /// The administrator accepts the publisher claim without a signature check.
    Administrator,
    /// The publisher signature is verified against the trust source.
    Publisher,
}

/// Names one execution profile version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileParams {
    /// The profile identifier.
    pub profile_id: Id,
    /// The profile version.
    pub profile_version: String,
}

/// The parameters of `profile.accept`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileAcceptParams {
    /// The profile identifier.
    pub profile_id: Id,
    /// The profile version.
    pub profile_version: String,
    /// The provenance path of the decision.
    pub provenance: ProvenancePath,
    /// The idempotency key of the request.
    pub idempotency_key: String,
}

/// The signature algorithm of a coordinator credential key, as the wire names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAlgorithm {
    /// Ed25519, with a 32-byte key.
    Ed25519,
    /// ES256, with a P-256 SEC1 point.
    Es256,
}

/// The parameters of `coordinator.credentials.accept`. The key is URL-safe base64 without padding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorCredentialAcceptParams {
    /// The credential identifier, as the authenticator reports it.
    pub credential_id: String,
    /// The identity source of the person.
    pub identity_source: String,
    /// The subject of the person that owns the credential.
    pub person_subject: String,
    /// The signature algorithm of the key.
    pub key_algorithm: CredentialAlgorithm,
    /// The public key, in URL-safe base64 without padding.
    pub public_key: String,
    /// The relying party identifier of the ceremony.
    pub rp_id: String,
    /// The origin of the ceremony.
    pub origin: String,
}

/// The parameters of `coordinator.credentials.withdraw`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorCredentialWithdrawParams {
    /// The credential identifier.
    pub credential_id: String,
}

/// The parameters of `profile.withdraw`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileWithdrawParams {
    /// The profile identifier.
    pub profile_id: Id,
    /// The profile version.
    pub profile_version: String,
    /// The idempotency key of the request.
    pub idempotency_key: String,
}

/// The parameters of `task.create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCreateParams {
    /// The identifier of the new task.
    pub task_id: Id,
    /// The organization that owns the task.
    pub org_id: Id,
    /// The workflow that the task runs.
    pub workflow_id: String,
    /// The workflow version that the task pins.
    pub workflow_version: u64,
    /// The exact text of the strict JSON input of the workflow.
    pub input_json: String,
    /// Context references listed beside the input.
    #[serde(default)]
    pub context_refs: Vec<TaskContextRef>,
    /// How the task was triggered.
    pub trigger_kind: TriggerKind,
    /// The trigger reference.
    pub trigger_ref: String,
    /// The customer retention class of the task.
    pub retention_class: String,
    /// Optional external references (such as a bound coordinator identifier).
    #[serde(default)]
    pub external_refs: Vec<ExternalRef>,
}

/// The parameters of `task.grant`: one authority grant for a task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskGrantParams {
    /// Unit charged for operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_unit_id: Option<String>,
    /// The grant identifier.
    pub grant_id: Id,
    /// The grant version.
    pub grant_version: u64,
    /// The organization of the task.
    pub org_id: Id,
    /// The task that the grant is for.
    pub task_id: Id,
    /// The subject that the grant covers.
    pub subject: String,
    /// The audience that the grant covers.
    pub audience: String,
    /// The actions that the grant covers.
    pub actions: Vec<String>,
    /// The targets that the grant covers.
    pub targets: Vec<String>,
    /// The context limits of the grant.
    #[serde(default)]
    pub context_limits: Vec<String>,
    /// The budget that the grant allows, by unit.
    pub budget_limits: BudgetValues,
    /// The approval class that the grant requires.
    pub required_approval_class: String,
    /// The first instant that the grant is valid.
    pub not_before: Instant,
    /// The instant after which the grant is not valid.
    pub expires_at: Instant,
    /// The delegation of the grant.
    pub delegation: Delegation,
}

/// Names one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskParams {
    /// The task identifier.
    pub task_id: Id,
}

/// The parameters of `task.revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRevokeParams {
    /// The task identifier.
    pub task_id: Id,
    /// The grant that leaves the task.
    pub grant_id: Id,
}

/// Names one organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgParams {
    /// The organization identifier.
    pub org_id: Id,
}

/// Names one approval request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalParams {
    /// The approval identifier.
    pub approval_id: Id,
}

/// The parameters of `approval.approve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalApproveParams {
    /// The approval identifier.
    pub approval_id: Id,
    /// The nonce of the request, as `approval.show` gave it.
    pub nonce: String,
    /// The idempotency key of the request.
    pub idempotency_key: String,
}

/// The parameters of `approval.deny`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDenyParams {
    /// The approval identifier.
    pub approval_id: Id,
    /// The nonce of the request, as `approval.show` gave it.
    pub nonce: String,
}

/// The parameters of `authority.evaluate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateParams {
    /// The task whose authority is evaluated.
    pub task_id: Id,
    /// The action adapter that resolves the proposal.
    pub adapter_id: String,
    /// The proposed action. It is an object with no authority member.
    pub proposal: Value,
}

/// The parameters of `authority.binding`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingParams {
    /// The task of the action.
    pub task_id: Id,
    /// The action whose binding is rebuilt.
    pub action_id: Id,
}

/// Names one action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionParams {
    /// The action identifier.
    pub action_id: Id,
}

/// The outcome that an operator records for an attempt in reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedOutcome {
    /// The action succeeded.
    Succeeded,
    /// The action failed.
    Failed,
}

/// The parameters of `reconcile.record`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileRecordParams {
    /// The action identifier.
    pub action_id: Id,
    /// The outcome that the operator established.
    pub outcome: RecordedOutcome,
    /// A reference to the evidence of the operator, 1 to 256 bytes.
    pub evidence_ref: String,
}

/// The parameters of `reconcile.release`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileReleaseParams {
    /// The action identifier.
    pub action_id: Id,
    /// The authoritative usage for every reserved unit, or `None` when the usage is not known.
    pub usage: Option<BudgetValues>,
}

/// The parameters of `evidence.export`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportParams {
    /// The task whose evidence is exported.
    pub task_id: Id,
    /// The name of the bundle directory, one path component.
    pub name: String,
    /// The identifier of the signing key, or `None` for an unsigned bundle.
    pub sign_with: Option<String>,
}

/// The parameters of `backup`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupParams {
    /// The absolute path of the backup directory. It must not exist.
    pub dest: String,
}

/// A local issuer selects a root or delegated grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpOpen {
    /// UID permitted to use the channel. Defaults to the issuer.
    #[serde(default)]
    pub holder_uid: Option<u32>,
    /// Authority grant identifier.
    pub grant_id: Id,
}
/// A capability held by the calling UID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCancel {
    /// Opaque channel.
    pub mcp_channel_handle: String,
}
/// Listing uses the same capability as cancellation.
pub type McpList = McpCancel;
/// No authority or destination headers are supplied by the guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCall {
    /// Opaque channel.
    pub mcp_channel_handle: String,
    /// Signed service slug.
    pub service: String,
    /// Signed tool name.
    pub tool: String,
    /// Omission means an empty object. Explicit null is rejected by the broker.
    #[serde(default = "empty_object")]
    pub arguments: Value,
}
/// A local organization operation. The authenticated peer supplies the person identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgApply {
    /// Original UTF-8 JSON, including all whitespace.
    pub bundle_json: String,
    /// Detached signature.
    pub signature: crate::org_policy::OrgSignature,
}
/// Organization selection for local inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgQuery {
    /// Optional for peers with one organization.
    pub org_id: Option<Id>,
    /// Unit filter.
    pub unit: Option<String>,
    /// UTC month filter.
    pub period: Option<String>,
}
/// Restore clearance for a specific database and revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgClear {
    /// Organization scope.
    pub org_id: Id,
    /// Expected database epoch.
    pub database_epoch: Id,
    /// Expected new revision.
    pub policy_revision: u64,
}
/// An additional decision on a specific action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgVote {
    /// Action identifier.
    pub action_id: Id,
    /// Exact attempt.
    pub attempt_id: Id,
    /// Digest reviewed by this person.
    pub binding_core_digest: crate::digest::Digest,
}
/// One call: a method with its parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params")]
pub enum Call {
    /// Install a signed policy.
    #[serde(rename = "org_policy.apply")]
    OrgApply(OrgApply),
    /// Read the current policy.
    #[serde(rename = "org_policy.show")]
    OrgShow(OrgQuery),
    /// Inspect monthly limits.
    #[serde(rename = "org_budget.snapshot")]
    OrgSnapshot(OrgQuery),
    /// Release a restore fence.
    #[serde(rename = "org_policy.clear_restore_fence")]
    OrgClear(OrgClear),
    /// Approve an exact attempt.
    #[serde(rename = "org_action.approve")]
    OrgApprove(OrgVote),
    /// Open a new generation.
    #[serde(rename = "mcp.open")]
    McpOpen(McpOpen),
    /// Inspect the signed tools of a live handle.
    #[serde(rename = "mcp.list")]
    McpList(McpList),
    /// Invoke one tool.
    #[serde(rename = "mcp.call")]
    McpCall(McpCall),
    /// Retire a channel.
    #[serde(rename = "mcp.cancel")]
    McpCancel(McpCancel),
    /// Answers that the daemon serves.
    #[serde(rename = "health")]
    Health(Empty),
    /// Returns the state of the runtime and the roles of the peer.
    #[serde(rename = "status")]
    Status(Empty),
    /// Accepts one execution profile version.
    #[serde(rename = "profile.accept")]
    ProfileAccept(ProfileAcceptParams),
    /// Withdraws the current acceptance of one execution profile version.
    #[serde(rename = "profile.withdraw")]
    ProfileWithdraw(ProfileWithdrawParams),
    /// Lists the execution profiles of the configured workflows.
    #[serde(rename = "profile.list")]
    ProfileList(Empty),
    /// Returns one execution profile version and its decisions.
    #[serde(rename = "profile.show")]
    ProfileShow(ProfileParams),
    /// Creates a task.
    #[serde(rename = "task.create")]
    TaskCreate(TaskCreateParams),
    /// Issues an authority grant to a task.
    #[serde(rename = "task.grant")]
    TaskGrant(TaskGrantParams),
    /// Removes a grant from a task.
    #[serde(rename = "task.revoke")]
    TaskRevoke(TaskRevokeParams),
    /// Starts a ready task.
    #[serde(rename = "task.start")]
    TaskStart(TaskParams),
    /// Resumes a task that is paused on a dependency.
    #[serde(rename = "task.resume")]
    TaskResume(TaskParams),
    /// Cancels a task.
    #[serde(rename = "task.cancel")]
    TaskCancel(TaskParams),
    /// Lists the tasks of an organization.
    #[serde(rename = "task.list")]
    TaskList(OrgParams),
    /// Returns one task with its attempts, grants, and open quarantines.
    #[serde(rename = "task.show")]
    TaskShow(TaskParams),
    /// Lists the approval requests of an organization that wait for a decision.
    #[serde(rename = "approval.list")]
    ApprovalList(OrgParams),
    /// Returns one approval request with the binding that it covers.
    #[serde(rename = "approval.show")]
    ApprovalShow(ApprovalParams),
    /// Approves a request.
    #[serde(rename = "approval.approve")]
    ApprovalApprove(ApprovalApproveParams),
    /// Denies a request.
    #[serde(rename = "approval.deny")]
    ApprovalDeny(ApprovalDenyParams),
    /// Evaluates a proposed action against the authority of its task, and writes nothing.
    #[serde(rename = "authority.evaluate")]
    AuthorityEvaluate(EvaluateParams),
    /// Rebuilds the approval binding of an action from the current records.
    #[serde(rename = "authority.binding")]
    AuthorityBinding(BindingParams),
    /// Asks the target about an attempt in reconciliation.
    #[serde(rename = "reconcile.query")]
    ReconcileQuery(ActionParams),
    /// Records the outcome that an operator established.
    #[serde(rename = "reconcile.record")]
    ReconcileRecord(ReconcileRecordParams),
    /// Releases an attempt as known to have had no effect.
    #[serde(rename = "reconcile.release")]
    ReconcileRelease(ReconcileReleaseParams),
    /// Clears the open restore quarantine of a task.
    #[serde(rename = "reconcile.clear_quarantine")]
    ReconcileClearQuarantine(TaskParams),
    /// Resolves the work that a stopped process left open.
    #[serde(rename = "recover")]
    Recover(Empty),
    /// Writes the evidence bundle of one task.
    #[serde(rename = "evidence.export")]
    EvidenceExport(ExportParams),
    /// Writes a backup of the state.
    #[serde(rename = "backup")]
    Backup(BackupParams),
    /// Begins the restore that an offline restore prepared.
    #[serde(rename = "restore.begin")]
    RestoreBegin(Empty),
    /// Returns the feed position and the credential count of the coordinator link.
    #[serde(rename = "coordinator.status")]
    CoordinatorStatus(Empty),
    /// Reads the coordinator feed once.
    #[serde(rename = "coordinator.poll")]
    CoordinatorPoll(Empty),
    /// Lists the stored coordinator credentials.
    #[serde(rename = "coordinator.credentials.list")]
    CoordinatorCredentialsList(Empty),
    /// Accepts one coordinator credential.
    #[serde(rename = "coordinator.credentials.accept")]
    CoordinatorCredentialsAccept(CoordinatorCredentialAcceptParams),
    /// Withdraws one coordinator credential.
    #[serde(rename = "coordinator.credentials.withdraw")]
    CoordinatorCredentialsWithdraw(CoordinatorCredentialWithdrawParams),
}

impl Call {
    /// Builds the request frame of this call.
    pub fn into_frame(self, id: impl Into<String>) -> Result<RequestFrame, ReasonCode> {
        let Ok(Value::Object(mut members)) = serde_json::to_value(&self) else {
            return Err(ReasonCode::InputAmbiguous);
        };
        let (Some(Value::String(method)), Some(params)) =
            (members.remove("method"), members.remove("params"))
        else {
            return Err(ReasonCode::InputAmbiguous);
        };
        Ok(RequestFrame {
            v: PROTOCOL_VERSION,
            id: id.into(),
            method,
            params,
        })
    }

    /// Reads the call of a request frame.
    ///
    /// A version other than [`PROTOCOL_VERSION`], or a method that [`METHODS`] does not list, is
    /// `SCHEMA_UNSUPPORTED`. An identifier that is empty or longer than
    /// [`MAX_REQUEST_ID_BYTES`], or parameters that the method does not accept, are
    /// `INPUT_AMBIGUOUS`.
    pub fn from_frame(frame: &RequestFrame) -> Result<Call, ReasonCode> {
        if frame.v != PROTOCOL_VERSION {
            return Err(ReasonCode::SchemaUnsupported);
        }
        if frame.id.is_empty() || frame.id.len() > MAX_REQUEST_ID_BYTES {
            return Err(ReasonCode::InputAmbiguous);
        }
        if !METHODS.contains(&frame.method.as_str()) {
            return Err(ReasonCode::SchemaUnsupported);
        }
        let mut members = serde_json::Map::new();
        members.insert("method".to_owned(), Value::String(frame.method.clone()));
        members.insert("params".to_owned(), frame.params.clone());
        serde_json::from_value(Value::Object(members)).map_err(|_| ReasonCode::InputAmbiguous)
    }
}

/// Reads one request line, with or without its line break, through the strict JSON reader.
///
/// A line that is longer than [`MAX_FRAME_BYTES`], that is not strict JSON, or that is not a
/// request frame is `INPUT_AMBIGUOUS`.
pub fn decode_request(line: &[u8]) -> Result<RequestFrame, ReasonCode> {
    let frame: RequestFrame = decode(line, StrictMode::NoFloats)?;
    // The strict decoder checks lexical forms first. Check the source span as well,
    // since reserialization removes whitespace and shortens escape sequences.
    if frame.method == "mcp.call" {
        if let Some(args) = frame.params.get("arguments") {
            let span = member_span(line, "params")
                .and_then(|params| member_span(params, "arguments"))
                .ok_or(ReasonCode::InputAmbiguous)?;
            if !args.is_object() || span.len() > crate::mcp::MAX_ARGS {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
    }
    Ok(frame)
}

// Only used after strict validation. Let the JSON decoder skip complete values
// so escaped keys, nested objects and punctuation inside strings keep their meaning.
fn member_span<'a>(object: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let mut rest = object.trim_ascii_start().strip_prefix(b"{")?;
    loop {
        let mut keys = serde_json::Deserializer::from_slice(rest).into_iter::<String>();
        let key = keys.next()?.ok()?;
        rest = rest[keys.byte_offset()..]
            .trim_ascii_start()
            .strip_prefix(b":")?
            .trim_ascii_start();
        let mut values =
            serde_json::Deserializer::from_slice(rest).into_iter::<serde::de::IgnoredAny>();
        values.next()?.ok()?;
        let (value, tail) = rest.split_at(values.byte_offset());
        if key == name {
            return Some(value);
        }
        rest = tail.trim_ascii_start().strip_prefix(b",")?;
    }
}

/// Reads one response line, with or without its line break, through the strict JSON reader.
pub fn decode_response(line: &[u8]) -> Result<ResponseFrame, ReasonCode> {
    decode(line, StrictMode::FloatsAllowed)
}

fn decode<T: serde::de::DeserializeOwned>(line: &[u8], mode: StrictMode) -> Result<T, ReasonCode> {
    if line.len() > MAX_FRAME_BYTES {
        return Err(ReasonCode::InputAmbiguous);
    }
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    strict_json::from_slice(line, mode).map_err(|_| ReasonCode::InputAmbiguous)
}

/// A writer that holds at most `limit` bytes and fails on the first write that would pass it.
///
/// The JSON writer stops at that failure, so a frame that is too long is never held in full.
#[derive(Debug)]
pub struct BoundedWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedWriter {
    /// Returns an empty writer that holds at most `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    /// Returns the bytes written.
    pub fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl std::io::Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let room = self.limit.saturating_sub(self.bytes.len());
        if data.len() > room {
            return Err(std::io::Error::other("the frame exceeds the bound"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Writes one frame as one line with its line break.
///
/// A frame that is longer than [`MAX_FRAME_BYTES`] is `INPUT_AMBIGUOUS`. The JSON goes through a
/// [`BoundedWriter`], so the writer stops at the bound and never holds a longer frame. The JSON
/// writer never writes a raw line break, so the line holds exactly one.
pub fn encode_line<T: Serialize>(frame: &T) -> Result<Vec<u8>, ReasonCode> {
    // One byte of the bound stays free for the line break.
    let mut writer = BoundedWriter::new(MAX_FRAME_BYTES - 1);
    serde_json::to_writer(&mut writer, frame).map_err(|_| ReasonCode::InputAmbiguous)?;
    let mut line = writer.into_inner();
    line.push(b'\n');
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(text: &str) -> Id {
        Id::parse(text).unwrap()
    }

    fn task() -> Id {
        id("task_00000000000000000000000000000001")
    }

    #[test]
    fn a_call_survives_its_frame_and_its_line() {
        let calls = [
            Call::Health(Empty {}),
            Call::TaskShow(TaskParams { task_id: task() }),
            Call::ApprovalApprove(ApprovalApproveParams {
                approval_id: id("apr_00000000000000000000000000000001"),
                nonce: "n".to_owned(),
                idempotency_key: "k".to_owned(),
            }),
            Call::ReconcileRelease(ReconcileReleaseParams {
                action_id: id("act_00000000000000000000000000000001"),
                usage: None,
            }),
        ];
        for call in calls {
            let frame = call.clone().into_frame("7").unwrap();
            assert!(METHODS.contains(&frame.method.as_str()));
            let line = encode_line(&frame).unwrap();
            assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1);
            let read = decode_request(&line).unwrap();
            assert_eq!(read, frame);
            assert_eq!(Call::from_frame(&read).unwrap(), call);
        }
    }

    #[test]
    fn the_wire_form_of_a_request_is_pinned() {
        let frame = Call::TaskShow(TaskParams { task_id: task() })
            .into_frame("a1")
            .unwrap();
        assert_eq!(
            String::from_utf8(encode_line(&frame).unwrap()).unwrap(),
            "{\"v\":1,\"id\":\"a1\",\"method\":\"task.show\",\
             \"params\":{\"task_id\":\"task_00000000000000000000000000000001\"}}\n"
        );
    }

    #[test]
    fn missing_parameters_are_an_empty_object() {
        let frame = decode_request(br#"{"v":1,"id":"1","method":"health"}"#).unwrap();
        assert_eq!(Call::from_frame(&frame).unwrap(), Call::Health(Empty {}));
    }

    #[test]
    fn another_version_or_an_unknown_method_is_unsupported() {
        let mut frame = Call::Health(Empty {}).into_frame("1").unwrap();
        frame.v = 2;
        assert_eq!(Call::from_frame(&frame), Err(ReasonCode::SchemaUnsupported));
        frame.v = PROTOCOL_VERSION;
        frame.method = "task.delete".to_owned();
        assert_eq!(Call::from_frame(&frame), Err(ReasonCode::SchemaUnsupported));
    }

    #[test]
    fn undeclared_or_missing_parameters_are_refused() {
        let mut frame = Call::TaskShow(TaskParams { task_id: task() })
            .into_frame("1")
            .unwrap();
        frame.params["role"] = json!("issuer");
        assert_eq!(Call::from_frame(&frame), Err(ReasonCode::InputAmbiguous));
        frame.params = json!({});
        assert_eq!(Call::from_frame(&frame), Err(ReasonCode::InputAmbiguous));
        let mut health = Call::Health(Empty {}).into_frame("1").unwrap();
        health.params = json!({"uid": 0});
        assert_eq!(Call::from_frame(&health), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn a_bad_request_identifier_is_refused() {
        let mut frame = Call::Health(Empty {}).into_frame("").unwrap();
        assert_eq!(Call::from_frame(&frame), Err(ReasonCode::InputAmbiguous));
        frame.id = "x".repeat(MAX_REQUEST_ID_BYTES + 1);
        assert_eq!(Call::from_frame(&frame), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn a_line_that_is_not_one_strict_frame_is_refused() {
        for line in [
            &b"not json"[..],
            br#"{"v":1,"id":"1","method":"health","extra":1}"#,
            br#"{"v":1,"id":"1","id":"2","method":"health"}"#,
            br#"{"v":1.5,"id":"1","method":"health"}"#,
            br#"[1]"#,
            b"",
        ] {
            assert_eq!(decode_request(line), Err(ReasonCode::InputAmbiguous));
        }
        let long = vec![b' '; MAX_FRAME_BYTES + 1];
        assert_eq!(decode_request(&long), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn every_listed_method_names_a_call() {
        for method in METHODS {
            let frame = RequestFrame {
                v: PROTOCOL_VERSION,
                id: "1".to_owned(),
                method: method.to_owned(),
                params: json!({"no_such_member": true}),
            };
            // A listed method reaches its parameters, which refuse the unknown member.
            assert_eq!(Call::from_frame(&frame), Err(ReasonCode::InputAmbiguous));
        }
    }

    #[test]
    fn a_line_at_the_bound_encodes_and_one_past_it_is_refused() {
        // The JSON of a string is the text and two quotes; the line break follows.
        let at_bound = "x".repeat(MAX_FRAME_BYTES - 3);
        let line = encode_line(&at_bound).unwrap();
        assert_eq!(line.len(), MAX_FRAME_BYTES);
        let past = "x".repeat(MAX_FRAME_BYTES - 2);
        assert_eq!(encode_line(&past), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn the_bounded_writer_stops_at_its_limit() {
        use std::io::Write;
        let mut writer = BoundedWriter::new(4);
        assert_eq!(writer.write(b"abc").unwrap(), 3);
        assert!(writer.write(b"de").is_err());
        assert_eq!(writer.write(b"d").unwrap(), 1);
        assert!(writer.write(b"e").is_err());
        assert_eq!(writer.into_inner(), b"abcd");
    }

    #[test]
    fn a_large_answer_fails_without_its_full_text() {
        // Many members, each well under the bound, together pass it.
        let members: serde_json::Map<String, Value> = (0..4096)
            .map(|index| (format!("k{index}"), json!("y".repeat(512))))
            .collect();
        let frame = ResponseFrame::success("1".to_owned(), Value::Object(members));
        assert_eq!(encode_line(&frame), Err(ReasonCode::InputAmbiguous));
    }

    #[test]
    fn a_failure_carries_the_members_of_the_error() {
        let error = RuntimeError::new(
            ReasonCode::AuthRoleDenied,
            id("cor_00000000000000000000000000000001"),
            "the peer lacks the role",
        );
        let frame = ResponseFrame::failure(Some("9".to_owned()), &error);
        let read = decode_response(&encode_line(&frame).unwrap()).unwrap();
        assert_eq!(read, frame);
        let wire = read.error.unwrap();
        assert_eq!(wire.reason_code, "AUTH_ROLE_DENIED");
        assert!(!wire.retryable);
        assert!(read.result.is_none());
    }
}
