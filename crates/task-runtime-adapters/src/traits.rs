//! The traits through which the runtime reaches its outside edges, and the values they exchange.
//!
//! Every trait is object safe. Each one is `Send + Sync`, except the two channel traits, which
//! are `Send` only: their methods take a mutable handle that one owner holds.

use crate::capabilities::Capabilities;
use async_trait::async_trait;
use serde_json::{Map, Value};
use std::fmt;
use std::path::PathBuf;
use task_runtime_core::coordinator::{
    ApprovalRequestBody, AuthorityDecision, AuthorityQuery, DefenseTelemetryBatch,
    DefenseTelemetryReply, ExportHeadAnchorError, ExportHeadChallengeReply, FeedPage,
    GrantRequestBody, ProjectionBatch, ProjectionReply, RevocationDirectiveFeedPage,
    RevocationPollError, SubmitExportHeadAnchorReply,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::{InstanceIdentity, LifecycleInput, TrustSource};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::records::admission::Observation;
use task_runtime_core::records::grant::BudgetValues;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::records::BoundedValue;
use task_runtime_core::roles::Role;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::workspace_coord::{PublishTakeoverDescriptorBody, WorkspaceFeedPage};
use zeroize::Zeroizing;

/// One entry of the role map: the roles and organizations granted to one local user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleMapEntry {
    /// The local user identifier of the authenticated peer.
    pub uid: u32,
    /// The roles granted to the user.
    pub roles: Vec<Role>,
    /// The identity source and subject of the person behind the user, when one is named.
    pub person_subject: Option<String>,
    /// The organizations the user may act for.
    pub org_ids: Vec<Id>,
}

/// The configured role map. A source returns it as it is configured at the time of the call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleMap {
    /// The entries, one for each local user.
    pub entries: Vec<RoleMapEntry>,
}

impl RoleMap {
    /// Returns the entry of a local user identifier, when one is configured.
    pub fn entry(&self, uid: u32) -> Option<&RoleMapEntry> {
        self.entries.iter().find(|entry| entry.uid == uid)
    }
}

/// A credential value. The bytes are zeroed when the value is dropped, and the value prints a
/// fixed marker in place of its bytes.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Wraps the credential bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns the credential bytes. Only code that sends the credential calls this.
    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(<redacted>)")
    }
}

/// One read of the external lifecycle status, with the drain request that accompanies it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleReading {
    /// The lifecycle input that admission uses.
    pub input: LifecycleInput,
    /// Whether the external coordinator asked running work to drain.
    pub drain_requested: bool,
}

/// One reading of trusted time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeReading {
    /// The wall-clock instant.
    pub instant: Instant,
    /// The monotonic count in milliseconds. It starts when the clock is built, not at the boot.
    pub monotonic_ms: u64,
    /// The boot generation of the host.
    pub boot_generation: u64,
    /// The boot identifier text that the generation came from.
    pub boot_ref: String,
    /// The qualified trusted-time source that produced the reading.
    pub trusted_time_ref: String,
}

/// The request that asks a placement adapter for one decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementRequest {
    /// The placement reference identifier to record.
    pub placement_ref_id: Id,
    /// The task that owns the decision.
    pub task_id: Id,
    /// The action or inference that the decision places.
    pub action_or_inference_id: Id,
    /// The time of the decision.
    pub now: Instant,
}

/// The workspace request: the run that starts, its lease, and the program it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSpec {
    /// The task that the workspace serves.
    pub task_id: Id,
    /// The local run epoch of the task.
    pub run_epoch: u64,
    /// The lease that bounds the run.
    pub lease: ExecutionLease,
    /// The directory in which the harness runs.
    pub workspace_dir: PathBuf,
    /// The harness program and its arguments.
    pub harness_command: Vec<String>,
}

/// The role of one chat message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageRole {
    /// An instruction from the operator.
    System,
    /// A message from the user.
    User,
    /// A message from the model.
    Assistant,
}

impl MessageRole {
    /// Returns the wire name of the role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }
}

/// One chat message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The role of the message author.
    pub role: MessageRole,
    /// The text of the message.
    pub content: String,
}

/// A request for one chat completion. Every member is required, and the type has no default.
///
/// One inference unit is one token, either a prompt token or a generated token. The total bound
/// is `max_units`, and the prompt bound is `max_prompt_units`, so the generated bound is the
/// difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceRequest {
    /// The endpoint that must serve the request.
    pub endpoint_ref: String,
    /// The model that the endpoint runs.
    pub model_ref: String,
    /// The messages, in order. The list is not empty.
    pub messages: Vec<Message>,
    /// The bound on prompt plus generated units, from 2 to 2^53 - 1.
    pub max_units: u64,
    /// The bound on prompt units, from 1 to `max_units - 1`. The generated bound is the rest.
    pub max_prompt_units: u64,
    /// The digest of the context that the request was built from.
    pub context_digest: Digest,
}

/// The answer to one chat completion, with its units counted by kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceResult {
    /// The generated text.
    pub text: String,
    /// The prompt tokens that the endpoint reports as used. The count can exceed the prompt bound.
    pub prompt_units: u64,
    /// The generated tokens that the endpoint reports as used.
    pub completion_units: u64,
    /// Whether generation stopped at the generated bound.
    pub truncated: bool,
    /// The SHA-256 digest of the exact response body.
    pub response_digest: Digest,
}

impl InferenceResult {
    /// Returns the prompt and generated units together, saturating at the largest value.
    pub fn units_used(&self) -> u64 {
        self.prompt_units.saturating_add(self.completion_units)
    }
}

/// An action after its raw input is resolved to a normalized form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAction {
    /// The action method name.
    pub method: String,
    /// The normalized target, which names the origin, the resource, and the change.
    pub normalized_target: String,
    /// The parameters, in their fixed order.
    pub parameters: Map<String, Value>,
    /// Whether the parameters are safe to show to an operator.
    pub display_safe: bool,
    /// The version of the action schema that resolved the input.
    pub action_schema_version: SchemaVersion,
}

/// The result of one dispatch that the target answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchResult {
    /// Whether the target accepted the request.
    pub acknowledgement: AckState,
    /// The known outcome of the action.
    pub outcome: OutcomeState,
    /// The reason for a rejection or a failure, when one applies.
    pub reason: Option<ReasonCode>,
    /// The identifier that the target gave the action, when it gave one.
    pub provider_action_id: Option<String>,
    /// The SHA-256 digest of the exact response body.
    pub response_digest: Digest,
    /// The bounded result that the runtime records.
    pub bounded_result: BoundedValue,
    /// The usage that the target reports for the attempt, when it reports one. With none, the
    /// runtime settles the units it reserved.
    pub usage: Option<BudgetValues>,
}

/// A dispatch that did not produce a known answer that the caller can record as an outcome.
///
/// `NotSent` means that the adapter sent nothing: a missing transport, an action that it did not
/// resolve, a credential it cannot use, or a request it cannot build. `Rejected` means that the
/// target answered with a refusal that proves nothing ran, and it keeps the digest of that answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchError {
    /// The adapter sent nothing, for the stated local reason.
    NotSent(ReasonCode),
    /// The target refused the request, and nothing ran.
    Rejected {
        /// The reason that the target gave.
        reason: ReasonCode,
        /// The SHA-256 digest of the exact refusal body.
        response_digest: Digest,
    },
    /// The response is unknown. The caller must reconcile before it retries.
    Transport,
    /// The request timed out. The caller must reconcile before it retries.
    Timeout,
}

/// Reads the role map of the local peers.
#[async_trait]
pub trait IdentitySource: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Reads the role map as it is configured now.
    async fn role_map(&self) -> Result<RoleMap, ReasonCode>;
}

/// Reads the policy of an organization.
#[async_trait]
pub trait PolicySource: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Reads the current policy record of the organization.
    async fn current(&self, org_id: &Id) -> Result<PolicyRecord, ReasonCode>;
}

/// Reads the revocation state of an organization and its grants.
#[async_trait]
pub trait RevocationSource: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Returns the revocation version of the organization.
    async fn version(&self, org_id: &Id) -> Result<u64, ReasonCode>;
    /// Returns whether the grant is revoked.
    async fn is_revoked(&self, grant_id: &Id) -> Result<bool, ReasonCode>;
    /// Persist a local revocation. Read-only sources cannot acknowledge a new revocation.
    async fn revoke(&self, id: &Id) -> Result<(), ReasonCode> {
        if self.is_revoked(id).await? {
            Ok(())
        } else {
            Err(ReasonCode::DependencyUnavailable)
        }
    }
}

/// Resolves credential references. A reference names one credential.
#[async_trait]
pub trait SecretSource: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Returns whether the credential exists. It never reads the value.
    ///
    /// The check covers presence, the file type, the mode, and a length above zero, and it reads no
    /// bytes. A value that holds only a line break passes this check, and `resolve` may still refuse
    /// it. The caller then sends nothing.
    async fn available(&self, credential_ref: &str) -> Result<bool, ReasonCode>;
    /// Returns the value of the credential.
    async fn resolve(&self, credential_ref: &str) -> Result<Secret, ReasonCode>;
}

/// Loads execution profiles and the publisher trust source.
#[async_trait]
pub trait ExecutionProfileSource: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Returns the exact bytes of one profile version.
    async fn load(&self, profile_id: &Id, version: &str) -> Result<Vec<u8>, ReasonCode>;
    /// Returns the current publisher trust source.
    async fn trust_source(&self) -> Result<TrustSource, ReasonCode>;
}

/// Reads and acknowledges the external lifecycle status.
#[async_trait]
pub trait LifecycleStatus: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Reads the lifecycle status now.
    async fn current(&self) -> Result<LifecycleReading, ReasonCode>;
    /// Records that the runtime saw a drain request at the given generation and state.
    async fn acknowledge_drain(&self, generation: u64, state: DrainState)
        -> Result<(), ReasonCode>;
}

/// Reads the admission observations of a workspace instance.
#[async_trait]
pub trait AdmissionEvidenceSource: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Returns the observations for the instance, as the source holds them now.
    async fn observations(
        &self,
        instance: &InstanceIdentity,
    ) -> Result<Vec<Observation>, ReasonCode>;
}

/// Reads trusted time.
#[async_trait]
pub trait TrustedTime: Send + Sync {
    /// Returns the capabilities of this source.
    fn capabilities(&self) -> Capabilities;
    /// Reads the clock. A reading that breaks the clock rules is an error, not a time.
    fn now(&self) -> Result<TimeReading, ReasonCode>;
    /// Takes a new anchor from the current reading, on the same boot generation.
    ///
    /// A caller may re-anchor only after it has stopped all work that used the old readings. The
    /// re-anchor clears forward drift only. It is refused, and the clock keeps its state, when the
    /// new reading is on another boot generation, when its monotonic count is below the last
    /// accepted count, when its wall clock is before the greatest accepted instant, or when the wall
    /// clock has fallen behind the elapsed monotonic time by more than the skew bound. The greatest
    /// accepted instant is held for the lifetime of the clock, and it does not survive a restart.
    fn reanchor(&self) -> Result<TimeReading, ReasonCode>;
}

/// A line channel to a running workspace. A line never holds a line break.
///
/// `recv` is cancel-safe: a read that is dropped before it completes keeps the bytes it took, and
/// the next read returns them. `send` is not cancel-safe: a send that is dropped during its write
/// poisons the channel, and every later send and read then fails.
#[async_trait]
pub trait Channel: Send {
    /// Reads one line without its line break. Returns `None` at the end of the input.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode>;
    /// Writes one line and its line break. A line that holds a line break is refused.
    async fn send(&mut self, line: &[u8]) -> Result<(), ReasonCode>;
}

/// How a stopped workspace ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// The harness exited on its own, with its exit code when the platform reports one.
    Exited(Option<i32>),
    /// The process ended by a signal. The runtime sent the signal in `stop`, or another signal
    /// ended the process before `stop` was called.
    Killed,
}

/// A running workspace. The owner reads its channel and stops it once.
///
/// The channel reads are cancel-safe: a read that is dropped before it completes keeps the bytes
/// it had taken, and the next read returns them.
#[async_trait]
pub trait WorkspaceHandle: Send {
    /// Returns the instance that the workspace runs on.
    fn instance(&self) -> &InstanceIdentity;
    /// Returns the line channel of the workspace.
    fn channel(&mut self) -> &mut dyn Channel;
    /// Stops the workspace and reports how it ended.
    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode>;
}

/// Starts workspaces.
#[async_trait]
pub trait WorkspaceAdapter: Send + Sync {
    /// Prepare immutable files before acquiring dispatch authority.
    async fn stage_critic(&self, _drive: &ReadOnlyDrive) -> Result<(), ReasonCode> {
        Ok(())
    }
    /// Hand off a previously staged drive.
    async fn launch_staged_critic(&self, drive: ReadOnlyDrive) -> Result<(), ReasonCode> {
        self.launch_critic(drive).await
    }
    /// Launches an isolated Critic with a read-only data drive. Unsupported hosts refuse.
    async fn launch_critic(&self, _drive: ReadOnlyDrive) -> Result<(), ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
    /// Stops a Critic by its stable handle, including after a host restart.
    async fn stop_critic(&self, _child: &Id) -> Result<(), ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
    /// Returns the capabilities of this adapter.
    fn capabilities(&self) -> Capabilities;
    /// Returns the instance that a workspace of this adapter runs on. The identity is known
    /// before a workspace starts, so the runtime can derive the lease from it.
    fn instance(&self) -> Result<InstanceIdentity, ReasonCode>;
    /// Starts one workspace for the given spec.
    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode>;
}

/// Supply classification from the host endpoint registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplyTier {
    /// Host-verified owned endpoint.
    Owned,
    /// Registered without proof of local ownership.
    External,
}

/// Chooses placements.
#[async_trait]
pub trait PlacementAdapter: Send + Sync {
    /// Looks up the exact endpoint and model in the host registry. Unknown pairs fail closed.
    fn supply_tier(&self, _endpoint: &str, _model: &str) -> Option<SupplyTier> {
        None
    }

    /// Queries feasible endpoint identities without advancing workflow placement.
    async fn feasible(
        &self,
        _request: PlacementRequest,
    ) -> Result<Vec<PlacementDecisionRef>, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
    /// Selects a primary or review endpoint from a bounded set.
    async fn place_v2(
        &self,
        _req: PlacementRequest,
        _bounds: PlacementV2,
    ) -> Result<PlacementDecisionRef, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
    /// Returns the capabilities of this adapter.
    fn capabilities(&self) -> Capabilities;
    /// Returns the placement decision for one request.
    async fn place(&self, req: PlacementRequest) -> Result<PlacementDecisionRef, ReasonCode>;
}

/// Completes chat requests on a model endpoint.
#[async_trait]
pub trait InferenceAdapter: Send + Sync {
    /// Returns the capabilities of this adapter.
    fn capabilities(&self) -> Capabilities;
    /// Sends one chat request and returns its text and used units.
    async fn complete(
        &self,
        req: &InferenceRequest,
        credential: &Secret,
    ) -> Result<InferenceResult, DispatchError>;
}

/// Resolves raw action input and dispatches the resolved action to its target.
#[async_trait]
pub trait ActionAdapter: Send + Sync {
    /// Certify that all decision fields fit the Class M/S cloud display schema.
    /// Other actions require local approval.
    fn cloud_approval_display_safe(
        &self,
        _action: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> bool {
        false
    }

    /// Signed MCP catalog, available only to the host broker.
    fn mcp(&self) -> Option<&crate::reference::target_mcp::McpToolAction> {
        None
    }
    /// Establish a credential-free authenticated connection to a pinned service.
    async fn mcp_connect(
        &self,
        server: &crate::reference::target_mcp::McpServerConfig,
    ) -> Result<Box<dyn crate::reference::target_mcp::Stream>, ReasonCode> {
        crate::reference::target_mcp::connect(server).await
    }
    /// Returns the identifier of the adapter.
    fn id(&self) -> &str;
    /// Returns the version of the adapter.
    fn version(&self) -> &str;
    /// Returns the capabilities of this adapter.
    fn capabilities(&self) -> Capabilities;
    /// Resolves raw input to a normalized action. Refused input is never sent.
    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode>;
    /// True only when strict egress owns credential resolution and the runtime
    /// must never read a general-purpose target credential.
    fn broker_managed_credentials(&self) -> bool {
        false
    }

    /// Optional canonical egress commitment. The runtime invokes this only after
    /// checking the approval binding, and repeats it at checkpoint verification.
    fn action_commitment(
        &self,
        _intent: &task_runtime_core::records::action_intent::ActionIntent,
        _cost: &BudgetValues,
    ) -> Result<Option<[u8; 32]>, ReasonCode> {
        Ok(None)
    }

    /// Send with the original verified permit, if strict mode issued one.
    /// The adapters crate does not depend on the receipt provider. A permit-aware
    /// adapter must downcast the borrowed object to the provider's sealed type.
    async fn dispatch_with_permit(
        &self,
        resolved: &ResolvedAction,
        intent: &task_runtime_core::records::action_intent::ActionIntent,
        _cost: &BudgetValues,
        credential: &Secret,
        _permit: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<DispatchResult, DispatchError> {
        self.dispatch(
            resolved,
            &intent.operation_id,
            &intent.attempt_id,
            credential,
        )
        .await
    }

    /// Sends one attempt of the resolved action to its target. The operation identifier is the
    /// idempotency key, and the attempt identifier fences the attempt.
    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError>;
}

/// The answer of a target about one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusResult {
    /// The known outcome of the operation.
    pub outcome: OutcomeState,
    /// The reason for a failure, when one applies. The runtime supplies the receipt's reason code
    /// for the other outcomes.
    pub reason: Option<ReasonCode>,
    /// The identifier that the target gave the merged change, when it gave one.
    pub provider_action_id: Option<String>,
    /// The SHA-256 digest of the exact status body.
    pub response_digest: Digest,
}

/// Queries the target about one attempt of one operation.
///
/// The target records each attempt before it acts on the request, and it closes an attempt whose
/// status is asked before any record of it exists. `KnownNoEffect` means that this attempt did not
/// run, and the target refuses the attempt if its request arrives later. Each attempt has its own
/// answer, so an answer for one attempt says nothing about another attempt of the same operation.
#[async_trait]
pub trait TargetStatus: Send + Sync {
    /// Returns the identifier of the target adapter.
    fn id(&self) -> &str;
    /// Returns the capabilities of this query.
    fn capabilities(&self) -> Capabilities;
    /// Returns the answer for one attempt of one operation on the resolved action.
    async fn query(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<StatusResult, ReasonCode>;
}

/// The optional external coordinator: its feed, its request endpoints, and its authority check.
///
/// Each call sends one exchange. A failed exchange returns its reason code and changes nothing in
/// the runtime. The runtime treats every value that comes back as a request to check, never as a
/// decision that it applies on its own.
#[async_trait]
pub trait CoordinatorClient: Send + Sync {
    /// Transport signing identity for role separation.
    fn request_key(&self) -> Option<(&str, [u8; 32])> {
        None
    }
    /// Whether the latest successful feed or authority exchange advertised sync.
    fn supports_reconnect_sync(&self) -> bool {
        false
    }
    /// Submit one signed reconnect challenge.
    async fn reconnect_sync(
        &self,
        _request: &task_runtime_core::coordinator::ReconnectSyncRequest,
    ) -> Result<task_runtime_core::coordinator::ReconnectSyncReply, ReasonCode> {
        Err(ReasonCode::CoordinatorUnavailable)
    }
    /// Submit typed safe state acknowledgements.
    async fn submit_safe_state_acks(
        &self,
        _body: &task_runtime_core::coordinator::SafeStateAcks,
    ) -> Result<(), ReasonCode> {
        Err(ReasonCode::CoordinatorUnavailable)
    }

    /// True when successful exchanges use signed requests over verified transport.
    fn authenticated_exchanges(&self) -> bool {
        false
    }
    /// Returns the identifier of the coordinator that this client talks to.
    fn coordinator_id(&self) -> &str;
    /// Returns the capabilities of this client.
    fn capabilities(&self) -> Capabilities;
    /// Discover and poll the optional relay directly.
    async fn poll_revocation_directives(
        &self,
        _after_epoch: u64,
        _limit: u32,
    ) -> Result<RevocationDirectiveFeedPage, RevocationPollError> {
        Err(RevocationPollError::UnsupportedByCoordinator)
    }
    /// Reads the feed after a position, up to `limit` items.
    async fn poll(&self, after: u64, limit: u32) -> Result<FeedPage, ReasonCode>;
    /// Submits an approval request.
    async fn submit_approval_request(&self, body: &ApprovalRequestBody) -> Result<(), ReasonCode>;
    /// Submits a grant request.
    async fn submit_grant_request(&self, body: &GrantRequestBody) -> Result<(), ReasonCode>;
    /// Submit validated edge observations.
    async fn submit_edge_projections(
        &self,
        _events: &[task_runtime_core::coordinator::EdgeProjection],
    ) -> Result<ProjectionReply, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
    /// Submits one projection batch.
    async fn submit_projections(
        &self,
        batch: &ProjectionBatch,
    ) -> Result<ProjectionReply, ReasonCode>;
    /// Request a nonce and the last anchored position.
    async fn request_export_head_challenge(
        &self,
    ) -> Result<ExportHeadChallengeReply, ExportHeadAnchorError> {
        Err(ExportHeadAnchorError::Unsupported)
    }
    /// Submit signed heads bound to a single challenge.
    async fn submit_export_head_anchor(
        &self,
        _body_json: Vec<u8>,
    ) -> Result<SubmitExportHeadAnchorReply, ExportHeadAnchorError> {
        Err(ExportHeadAnchorError::Unsupported)
    }
    /// Send an opt-in batch only after capability negotiation.
    async fn submit_defense_telemetry(
        &self,
        _batch: &DefenseTelemetryBatch,
    ) -> Result<DefenseTelemetryReply, ReasonCode> {
        Err(ReasonCode::CoordinatorUnavailable)
    }
    /// Asks the coordinator whether the named authority stands now.
    async fn current_authority(
        &self,
        query: &AuthorityQuery,
    ) -> Result<AuthorityDecision, ReasonCode>;
    /// Reads the workspace coordination feed after a position, up to `limit` items.
    async fn poll_workspace_items(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<WorkspaceFeedPage, ReasonCode>;
    /// Publishes an opaque signed browser takeover descriptor for an authorized request.
    async fn publish_takeover_descriptor(
        &self,
        body: &PublishTakeoverDescriptorBody,
    ) -> Result<(), ReasonCode>;
}

/// A secondary read-only drive built from regular files supplied as bytes.
#[derive(Clone, Debug)]
pub struct ReadOnlyDrive {
    /// Child identity used for launch and teardown.
    pub child_id: Id,
    /// Digest of the complete USTAR block image.
    pub snapshot_sha256: task_runtime_core::digest::Digest,
    /// Sector-aligned regular files with UTF-8 text. No guest disk is mounted.
    pub bytes: Vec<u8>,
}

/// A host placement request with a verified prefix generation.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlacementV2 {
    /// Wire version, always two.
    pub schema_version: u8,
    /// Monotonic replacement count.
    pub prefix_epoch: u64,
    /// Authorized endpoint identities.
    pub endpoints: Vec<String>,
    /// A host review signal, set only for a Critic.
    pub review_requested: bool,
}
