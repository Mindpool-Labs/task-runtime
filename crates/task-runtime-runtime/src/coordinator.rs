//! The optional external coordinator: the feed poll, the authority preflight, the projection
//! flush, the request submissions, and the local credential administration.
//!
//! The runtime does not need the coordinator. Without it, every task keeps its local state, and
//! the runtime starts no task that a preflight would have to check. The coordinator changes a task
//! in three ways only:
//!
//! 1. A `cancel_request` item, or a refused coordinator, cancels the non-terminal work that names
//!    this coordinator. A task that names another coordinator, or none, is never touched.
//! 2. A preflight that the coordinator refuses for a retryable reason pauses the task on its
//!    dependency. A terminal refusal cancels the task.
//! 3. A withdrawn credential cancels the non-terminal work of every unit that the credential
//!    backed.
//!
//! A decision item must carry a WebAuthn assertion that verifies under a credential that is still
//! accepted. An item that fails the check is recorded as rejected and changes nothing. A cancel
//! that an item asks for is written as a pending cancellation in the same transaction as the item,
//! and the cancellation is applied after that transaction commits. A crash between the two steps
//! leaves the pending row, and the next poll or the next start applies it.

use crate::error::{error, from_reason};
use crate::runtime::{principal_actor, Principal, Runtime};
use std::sync::{atomic::Ordering, Arc};
use task_runtime_adapters::capabilities::Capability;
use task_runtime_adapters::traits::CoordinatorClient;
use task_runtime_core::base64::url_decode;
use task_runtime_core::canonical;
use task_runtime_core::coordinator::{
    statement_challenge, ApprovalRequestBody, ApprovalStatementV1, AuthorityQuery,
    CoordinatorFeedItem, Decision, FeedItemType, GrantDecisionStatementV1, GrantRequestBody,
    ProjectionBatch, ProjectionEvent, StatementDecision,
};
use task_runtime_core::coordinator::{
    AuthorityDecision, DefenseTelemetryBatch, DEFENSE_TELEMETRY_CAPABILITY,
    EXPORT_HEAD_ANCHOR_CAPABILITY, SINKHOLE_TELEMETRY_CAPABILITY,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::roles::Role;
use task_runtime_core::state::TaskState;
use task_runtime_core::webauthn::{verify_assertion, Assertion, CredentialKey, Expectation};
use task_runtime_store::{
    CancelCause, CredentialRecord, CredentialState, ImportedItem, ImportedOutcome, KeyAlgorithm,
    StoreError, Tx,
};

/// The actor that the runtime writes into evidence for coordinator-driven changes.
pub const COORDINATOR_ACTOR: &str = "coordinator";
/// The number of feed items that one poll asks for.
const POLL_LIMIT: u32 = 50;
/// The number of projection events that one flush sends.
const PROJECTION_BATCH: u32 = 20;
/// The longest item identifier and unit identifier that the runtime accepts, in bytes.
const MAX_IDENTITY_BYTES: usize = 256;
/// The states in which a task can still be cancelled.
const OPEN_STATES: [TaskState; 6] = [
    TaskState::Created,
    TaskState::Ready,
    TaskState::Running,
    TaskState::PausedApproval,
    TaskState::PausedDependency,
    TaskState::ReconcileNeeded,
];

/// The result of one poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollReport {
    /// The feed position after the poll, as the store holds it.
    pub cursor: u64,
    /// The number of items that the poll read and recorded.
    pub imported: usize,
    /// The number of recorded items that were applied.
    pub applied: usize,
    /// The number of recorded items that were refused.
    pub rejected: usize,
    /// The number of seconds that the coordinator asks the caller to wait before the next poll.
    pub poll_after_seconds: u64,
}

/// The outcome of one authority preflight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Preflight {
    /// The coordinator confirmed the authority. The task may proceed.
    Allowed,
    /// The task paused on its dependency with this reason. A later resume may start it.
    Paused(ReasonCode),
    /// The task was cancelled with this reason.
    Cancelled(ReasonCode),
}

/// The values that accept one credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialAcceptance {
    /// The credential identifier, as the authenticator reports it.
    pub credential_id: String,
    /// The identity source of the person.
    pub identity_source: String,
    /// The subject of the person that owns the credential.
    pub person_subject: String,
    /// The signature algorithm of the key.
    pub key_algorithm: KeyAlgorithm,
    /// The public key bytes.
    pub public_key: Vec<u8>,
    /// The relying party identifier of the ceremony.
    pub rp_id: String,
    /// The origin of the ceremony.
    pub origin: String,
}

/// The state of the coordinator link that the runtime holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorStatus {
    /// The feed position that the runtime has read.
    pub cursor: u64,
    /// The number of credentials that are stored, whatever their state.
    pub credentials: usize,
}

/// The coordinator service. It holds the runtime and one client.
pub struct CoordinatorService {
    runtime: Runtime,
    client: Arc<dyn CoordinatorClient>,
    coordinator_id: String,
}

/// The verdict of one feed item, with the write that its verdict needs.
struct Verdict {
    outcome: ImportedOutcome,
    reason_code: Option<String>,
    credential_id: Option<String>,
    sign_count: Option<u32>,
    /// True when the assertion reported a zero sign counter. Such a statement settles only while
    /// the stored counter is still zero.
    asserted_zero: bool,
}

fn accepted() -> Verdict {
    Verdict {
        outcome: ImportedOutcome::Applied,
        reason_code: None,
        credential_id: None,
        sign_count: None,
        asserted_zero: false,
    }
}

fn refused(reason: ReasonCode) -> Verdict {
    Verdict {
        outcome: ImportedOutcome::Rejected,
        reason_code: Some(reason.to_string()),
        credential_id: None,
        sign_count: None,
        asserted_zero: false,
    }
}

/// Returns true when the task names the coordinator and names no other one.
///
/// A task with no coordinator reference, or with a reference to another coordinator, is not in
/// the scope of this coordinator.
fn names_coordinator(task: &TaskRun, coordinator_id: &str) -> bool {
    let mut named = false;
    for reference in &task.external_refs {
        match reference.coordinator_id.as_deref() {
            Some(id) if id == coordinator_id => named = true,
            Some(_) => return false,
            None => {}
        }
    }
    named
}

fn text<'a>(payload: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    payload.get(key).and_then(serde_json::Value::as_str)
}

fn decision_of(payload: &serde_json::Value) -> Option<StatementDecision> {
    match text(payload, "decision")? {
        "approve" => Some(StatementDecision::Approve),
        "reject" => Some(StatementDecision::Reject),
        _ => None,
    }
}

fn credential_key(record: &CredentialRecord) -> Result<CredentialKey, ReasonCode> {
    match record.key_algorithm {
        KeyAlgorithm::Ed25519 => CredentialKey::ed25519(&record.public_key),
        KeyAlgorithm::Es256 => CredentialKey::es256(&record.public_key),
    }
}

/// Returns the digest of the canonical payload of an item, in the `sha-256:` form.
fn payload_digest(item: &CoordinatorFeedItem) -> Result<String, RuntimeError> {
    let payload = canonical::bytes(&item.payload).map_err(from_reason)?;
    Ok(Digest::sha256(&payload).to_string())
}

/// Refuses an item whose identifiers are empty or too long. Nothing is written for such an item.
fn validate_identity(item: &CoordinatorFeedItem) -> Result<(), RuntimeError> {
    let usable = |value: &str| (1..=MAX_IDENTITY_BYTES).contains(&value.len());
    if usable(&item.item_id)
        && (usable(&item.unit_id) || item.item_type == FeedItemType::GrantSubtreeRevocation)
    {
        Ok(())
    } else {
        Err(from_reason(ReasonCode::InputAmbiguous))
    }
}

/// Compare a normalized deadline and the local clock in the same units.
fn expired(deadline: u64, now: u64) -> bool {
    deadline <= now
}
fn valid_until_ms(value: u64) -> u64 {
    if value >= 1_000_000_000_000 {
        value
    } else {
        value.saturating_mul(1000)
    }
}

impl CoordinatorService {
    /// Builds the service. The client must declare the coordinator exchange capability. The
    /// service names the coordinator that the client reports.
    pub fn new(runtime: Runtime, client: Arc<dyn CoordinatorClient>) -> Result<Self, RuntimeError> {
        client
            .capabilities()
            .require(Capability::CoordinatorExchange)
            .map_err(from_reason)?;
        let coordinator_id = client.coordinator_id().to_owned();
        Ok(Self {
            runtime,
            client,
            coordinator_id,
        })
    }

    /// Returns the identifier of the coordinator that this service talks to.
    pub fn coordinator_id(&self) -> &str {
        &self.coordinator_id
    }

    /// Applies every pending cancellation of this coordinator, and returns how many tasks it
    /// cancelled. A pending row whose task is missing, terminal, or outside the scope of its
    /// coordinator is removed without a cancel. A cancel that fails keeps its row for the next drain.
    pub async fn drain_pending_cancellations(&self) -> Result<usize, RuntimeError> {
        self.drain_cancellations_for(Some(&self.coordinator_id))
            .await
    }

    async fn drain_cancellations_for(
        &self,
        coordinator_filter: Option<&str>,
    ) -> Result<usize, RuntimeError> {
        let pending = self.runtime.read(|tx| tx.pending_cancellations())?;
        let mut cancelled = 0;
        for row in pending {
            if let Some(expected) = coordinator_filter {
                if row.coordinator_id != expected {
                    continue;
                }
            }
            if let Ok(task_id) = Id::parse(&row.task_id) {
                if let Some(pre) = self.runtime.read(|tx| tx.get_task(&task_id))? {
                    if names_coordinator(&pre, &row.coordinator_id) && !pre.state.is_terminal() {
                        let cause = if row.cause == CancelCause::CoordinatorRefused.as_str() {
                            task_runtime_core::motion::StopReason::CoordinatorRefused
                        } else if row.cause == CancelCause::PreflightRefused.as_str()
                            || row.cause == CancelCause::CredentialWithdrawn.as_str()
                        {
                            task_runtime_core::motion::StopReason::GrantRevoked
                        } else {
                            task_runtime_core::motion::StopReason::Cancelled
                        };
                        self.runtime.stop_if_present(&task_id, cause);
                    }
                }
                let _guard = self.runtime.handoff(&task_id).lock_owned().await;
                let task = self.runtime.read(|tx| tx.get_task(&task_id))?;
                if let Some(task) = task {
                    if names_coordinator(&task, &row.coordinator_id) && !task.state.is_terminal() {
                        if row.cause == CancelCause::CoordinatorRefused.as_str() {
                            self.runtime.stop_if_present(
                                &task_id,
                                task_runtime_core::motion::StopReason::CoordinatorRefused,
                            );
                        }
                        if row.cause == CancelCause::PreflightRefused.as_str()
                            || row.cause == CancelCause::CredentialWithdrawn.as_str()
                        {
                            self.runtime.stop_if_present(
                                &task_id,
                                task_runtime_core::motion::StopReason::GrantRevoked,
                            );
                        }
                        self.runtime
                            .cancel_authorized(&row.actor, task, row.actor.clone())?;
                        cancelled += 1;
                    }
                }
            }
            self.runtime
                .immediate(|tx| tx.complete_pending_cancellation(&row.task_id))?;
        }
        Ok(cancelled)
    }

    /// Reads the feed once, after the stored cursor, and records each item in order.
    ///
    /// The poll first applies any pending cancellation that an earlier crash left. A refused
    /// coordinator cancels the open tasks that name it, and the call returns the refusal.
    /// Positions can skip items delivered to other installations.
    pub async fn poll_once(&self, principal: &Principal) -> Result<PollReport, RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CoordinatorAdapter)
            .await?;
        self.runtime.drain_revocations().await?;
        self.drain_pending_cancellations().await?;
        self.runtime.reset_legacy_head(&self.coordinator_id)?;
        let generation = self.runtime.connection_generation();
        let start = self
            .runtime
            .read(|tx| tx.coordinator_cursor(&self.coordinator_id))?;
        let sent = self.runtime.time().ok();
        let page = match self
            .client
            .poll(start, POLL_LIMIT)
            .await
            .inspect_err(|_| self.runtime.coordinator_disconnected())
        {
            Ok(page) => page,
            Err(ReasonCode::CoordinatorRefused) => {
                self.runtime.stop_coordinator_motion(
                    &self.coordinator_id,
                    task_runtime_core::motion::StopReason::CoordinatorRefused,
                );
                self.schedule_open_tasks(CancelCause::CoordinatorRefused)
                    .await?;
                return Err(from_reason(ReasonCode::CoordinatorRefused));
            }
            Err(reason) => {
                if reason == ReasonCode::CoordinatorAuthRejected {
                    self.runtime.stop_coordinator_motion(
                        &self.coordinator_id,
                        crate::motion::stop_cause(reason),
                    );
                }
                return Err(from_reason(reason));
            }
        };
        let received = self.runtime.time().ok();
        let mut report = PollReport {
            cursor: start,
            imported: 0,
            applied: 0,
            rejected: 0,
            poll_after_seconds: page.poll_after_seconds,
        };
        let mut cursor = start;
        for item in &page.items {
            if item.feed_seq <= cursor {
                self.runtime.coordinator_disconnected();
                return Err(from_reason(ReasonCode::IdempotencyConflict));
            }
            let subtree = item.item_type == FeedItemType::GrantSubtreeRevocation;
            let guard = match (subtree, Id::parse(&item.unit_id)) {
                (true, Ok(id)) => Some(self.runtime.handoff(&id).lock_owned().await),
                _ => None,
            };
            let outcome = self.import(item, cursor, generation)?;
            if subtree && outcome == ImportedOutcome::Applied {
                let command: task_runtime_core::coordinator::SubtreeRevocation =
                    serde_json::from_value(item.payload.clone())
                        .map_err(|_| from_reason(ReasonCode::InputAmbiguous))?;
                let id = Id::parse(&item.unit_id).map_err(from_reason)?;
                self.runtime
                    .stop_if_present(&id, task_runtime_core::motion::StopReason::GrantRevoked);
                self.runtime.inner.gateway.revoke(&command.target_grant_id);
                self.runtime
                    .cancel_imported_motion(&self.runtime.load_task(&id)?)?;
            }
            drop(guard);
            self.drain_pending_cancellations().await?;
            if subtree && outcome == ImportedOutcome::Applied {
                self.runtime.drain_revocations().await?;
            }
            match outcome {
                ImportedOutcome::Applied => report.applied += 1,
                ImportedOutcome::Rejected => report.rejected += 1,
            }
            report.imported += 1;
            cursor = item.feed_seq;
        }
        if self.runtime.feed_polled(
            generation,
            &self.client,
            received.as_ref().map(|r| r.monotonic_ms),
            page.poll_after_seconds,
        )? {
            if let Err(sync_error) = self.runtime.reconnect_sync().await {
                // Preserve the sync error even if delivery also fails.
                let _ = self.flush_projections(principal).await;
                return Err(sync_error);
            }
        }
        report.cursor = self
            .runtime
            .read(|tx| tx.coordinator_cursor(&self.coordinator_id))?;
        if let (true, Some(start), Some(end)) =
            (self.client.authenticated_exchanges(), sent, received)
        {
            self.runtime
                .inner
                .motion
                .healthy(&self.coordinator_id, &start, &end);
        }
        self.flush_projections(principal).await?;
        Ok(report)
    }

    /// Checks one task with the coordinator before it starts, or while it runs.
    ///
    /// The task must name this coordinator, and the query must name the task as its unit. An
    /// allowed decision returns `Allowed`, unless its `valid_until` has passed, which pauses the
    /// task. A retryable refusal, a rejected signature, or a failure that is not a refusal pauses
    /// the task on its dependency. A terminal refusal cancels the task.
    pub async fn preflight_authority(
        &self,
        principal: &Principal,
        task_id: &Id,
        query: &AuthorityQuery,
    ) -> Result<Preflight, RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CoordinatorAdapter)
            .await?;
        let task = self.runtime.load_task(task_id)?;
        if !names_coordinator(&task, &self.coordinator_id) {
            return Err(from_reason(ReasonCode::CoordinatorDenied));
        }
        if query.unit_id != task_id.as_str() {
            return Err(from_reason(ReasonCode::InputAmbiguous));
        }
        let mut query = query.clone();
        if let Some(id) = &query.approval_id {
            if !self
                .runtime
                .read(|tx| tx.approval_submitted(&self.coordinator_id, id, &query.unit_id))?
            {
                query.approval_id = None;
            }
        }
        let answer = self
            .client
            .current_authority(&query)
            .await
            .inspect_err(|_| self.runtime.coordinator_disconnected());
        let received = self.runtime.time()?;
        let now = received.instant.unix_ms();
        if self
            .runtime
            .inner
            .coordinator
            .get()
            .is_some_and(|c| Arc::ptr_eq(c, &self.client))
        {
            self.runtime.note_capability(answer.as_ref().ok(), now);
        }
        match answer {
            Ok(decision) if decision.decision == Decision::Allow => {
                if decision
                    .valid_until
                    .is_some_and(|until| expired(valid_until_ms(until), now))
                {
                    self.pause(&task, ReasonCode::CoordinatorUnavailable)?;
                    return Ok(Preflight::Paused(ReasonCode::CoordinatorUnavailable));
                }
                self.runtime.coordinator_healthy(received.monotonic_ms);
                Ok(Preflight::Allowed)
            }
            Ok(decision) if decision.retryable => {
                self.runtime.coordinator_disconnected();
                self.pause(&task, ReasonCode::CoordinatorUnavailable)?;
                Ok(Preflight::Paused(ReasonCode::CoordinatorUnavailable))
            }
            Ok(_) => {
                self.schedule_cancel(
                    std::slice::from_ref(&task.task_id),
                    CancelCause::PreflightRefused,
                )
                .await?;
                Ok(Preflight::Cancelled(ReasonCode::CoordinatorDenied))
            }
            Err(ReasonCode::CoordinatorAuthRejected) => {
                self.pause(&task, ReasonCode::CoordinatorAuthRejected)?;
                Ok(Preflight::Paused(ReasonCode::CoordinatorAuthRejected))
            }
            Err(ReasonCode::CoordinatorRefused) => {
                self.schedule_cancel(
                    std::slice::from_ref(&task.task_id),
                    CancelCause::CoordinatorRefused,
                )
                .await?;
                Ok(Preflight::Cancelled(ReasonCode::CoordinatorRefused))
            }
            Err(_) => {
                self.pause(&task, ReasonCode::CoordinatorUnavailable)?;
                Ok(Preflight::Paused(ReasonCode::CoordinatorUnavailable))
            }
        }
    }

    /// Queues one projection event for the coordinator. The event is checked first, and then it
    /// joins the outbox. A repeated event with the same bytes is accepted once.
    pub fn queue_projection(&self, event: &ProjectionEvent) -> Result<(), RuntimeError> {
        event.validate().map_err(from_reason)?;
        let bytes = canonical::bytes(event).map_err(from_reason)?;
        let now = self.runtime.time()?.instant;
        self.runtime.immediate(|tx| {
            tx.enqueue_projection_event(
                &self.coordinator_id,
                &event.event_id,
                &event.unit_id,
                &bytes,
                now,
            )
        })
    }

    /// Sends up to twenty queued projection events in one batch, and removes them when the
    /// coordinator accepts the batch. Freeze events are sent first. Permanent display
    /// refusals are isolated and retained locally. Returns the number accepted.
    pub async fn flush_projections(&self, principal: &Principal) -> Result<usize, RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CoordinatorAdapter)
            .await?;
        let rows = self
            .runtime
            .read(|tx| tx.queued_projection_events(&self.coordinator_id, PROJECTION_BATCH))?;
        if rows.is_empty() {
            return Ok(0);
        }
        let freeze = rows[0].freeze;
        let rows: Vec<_> = rows
            .into_iter()
            .take_while(|r| r.freeze == freeze)
            .collect();
        use task_runtime_core::coordinator::{ProjectionReply::*, ProjectionStatus::*};
        let mut events = Vec::new();
        let mut pending = Vec::new();
        for row in rows {
            match serde_json::from_slice::<ProjectionEvent>(&row.event_json) {
                Ok(e) if e.event_id == row.event_id && e.validate().is_ok() => {
                    events.push(e);
                    pending.push(row);
                }
                _ if !freeze => self
                    .runtime
                    .immediate(|tx| tx.reject_display(&self.coordinator_id, row.outbox_seq))?,
                _ => return Err(from_reason(ReasonCode::InputAmbiguous)),
            }
        }
        if events.is_empty() {
            return Ok(0);
        }
        let batch = ProjectionBatch::new(events).map_err(from_reason)?;
        let results = match self
            .client
            .submit_projections(&batch)
            .await
            .inspect_err(|_| self.runtime.coordinator_disconnected())
        {
            Ok(Decisions(results)) => results,
            Ok(InvalidPayload) if freeze => return Err(from_reason(ReasonCode::InputAmbiguous)),
            Ok(InvalidPayload) => {
                let mut results = Vec::new();
                for event in batch.events {
                    let id = event.event_id.clone();
                    let single = ProjectionBatch::new(vec![event]).map_err(from_reason)?;
                    match self
                        .client
                        .submit_projections(&single)
                        .await
                        .inspect_err(|_| self.runtime.coordinator_disconnected())
                    {
                        Ok(Decisions(mut data)) if data.len() == 1 && data[0].event_id == id => {
                            results.append(&mut data)
                        }
                        Ok(Decisions(_)) => {
                            return Err(from_reason(ReasonCode::CoordinatorUnavailable))
                        }
                        Ok(InvalidPayload) => {
                            results.push(task_runtime_core::coordinator::ProjectionResult {
                                event_id: id,
                                status: Refused,
                                retryable: false,
                            })
                        }
                        Err(e) => return Err(from_reason(e)),
                    }
                }
                results
            }
            Err(e) => return Err(from_reason(e)),
        };
        // Check the complete identity set before making any acknowledgement durable.
        if results.len() != pending.len() {
            return Err(from_reason(ReasonCode::CoordinatorUnavailable));
        }
        let mut sent = Vec::new();
        let mut rejected = Vec::new();
        let mut blocked = false;
        for row in pending {
            let result = results
                .iter()
                .find(|x| x.event_id == row.event_id)
                .ok_or_else(|| from_reason(ReasonCode::CoordinatorUnavailable))?;
            match result.status {
                Accepted | Duplicate => sent.push(row.outbox_seq),
                Retryable => (),
                Conflict | Refused if result.retryable => (),
                Conflict | Refused if freeze => blocked = true,
                Conflict | Refused => rejected.push(row.outbox_seq),
            }
        }
        self.runtime.immediate(|tx| {
            for seq in rejected {
                tx.reject_display(&self.coordinator_id, seq)?;
            }
            tx.remove_sent_projection_events(&self.coordinator_id, &sent)
        })?;
        if blocked {
            return Err(from_reason(ReasonCode::CoordinatorRefused));
        }
        Ok(sent.len())
    }

    /// Submits an approval request for a task that names this coordinator.
    pub async fn submit_approval_request(
        &self,
        principal: &Principal,
        body: &ApprovalRequestBody,
    ) -> Result<(), RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CoordinatorAdapter)
            .await?;
        self.require_coordinated_unit(&body.unit_id)?;
        let mut verified = body.clone();
        verified.action_summary = self.runtime.read(|tx| {
            let a = self.check_cloud_approval(
                tx,
                &body.unit_id,
                &body.approval_id,
                &body.core_digest,
                None,
                StatementDecision::Approve,
            )?;
            // Derive the display from the certified fields. Never forward caller-supplied text.
            let summary = Runtime::cloud_summary(&a)?;
            String::from_utf8(summary).map_err(|_| ReasonCode::AuthorityDenied.into())
        })?;
        self.client
            .submit_approval_request(&verified)
            .await
            .inspect_err(|_| self.runtime.coordinator_disconnected())
            .map_err(from_reason)?;
        self.runtime.immediate(|tx| {
            tx.record_approval_submission(&self.coordinator_id, &verified.approval_id)
        })
    }

    fn check_cloud_approval(
        &self,
        tx: &Tx<'_>,
        unit: &str,
        id: &str,
        digest: &str,
        tenant: Option<&str>,
        decision: StatementDecision,
    ) -> Result<task_runtime_core::records::action_intent::ActionIntent, StoreError> {
        let deny = ReasonCode::AuthorityDenied;
        let id = Id::parse(id).map_err(|_| deny)?;
        let request = tx.get_approval_request(&id)?.ok_or(deny)?;
        let (a, _) = tx.get_action_versioned(&request.action_id)?.ok_or(deny)?;
        use task_runtime_core::records::action_intent::ActionState;
        if request.task_id.as_str() != unit
            || a.task_id != request.task_id
            || a.org_id != request.org_id
            || tenant.is_some_and(|owner| owner != a.org_id.as_str())
            || a.attempt_id != request.attempt_id
            || !(a.state == ActionState::ApprovalPending
                || (a.state == ActionState::Ready
                    && a.approval_ref.as_ref().is_some_and(|r| r.id == id)))
            || tx.binding(&a)?.to_string() != digest
        {
            return Err(deny.into());
        }
        // A signed refusal grants no authority. Keep its provenance even if the display is unsafe.
        if decision == StatementDecision::Reject {
            return Ok(a);
        }
        let live = crate::defense::Inspection::check(&self.runtime, tx, &a, Some(&id))?;
        let pinned = tx.approval_inspection_binding(&id)?.ok_or(deny)?;
        if !live.classes.is_empty()
            || !pinned.cloud_display_safe
            || !pinned.warnings.is_empty()
            || pinned.payload_truncated
            || !self.runtime.display_safe(&a)
        {
            return Err(deny.into());
        }
        Ok(a)
    }

    /// Import a signed grant decision with local issuer approval.
    pub async fn import_root(
        &self,
        principal: &Principal,
        request_id: &str,
        grant: crate::tasks::GrantRequest,
    ) -> Result<task_runtime_core::records::grant::AuthorityGrant, RuntimeError> {
        self.require_coordinated_unit(grant.task_id.as_str())?;
        self.runtime
            .issue_root(
                principal,
                &grant.task_id.clone(),
                grant,
                Some((&self.coordinator_id, request_id)),
            )
            .await
    }
    /// Submits a grant request for a task that names this coordinator.
    pub async fn submit_grant_request(
        &self,
        principal: &Principal,
        body: &GrantRequestBody,
    ) -> Result<(), RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CoordinatorAdapter)
            .await?;
        self.require_coordinated_unit(&body.unit_id)?;
        self.client
            .submit_grant_request(body)
            .await
            .inspect_err(|_| self.runtime.coordinator_disconnected())
            .map_err(from_reason)
    }

    /// Accepts one credential for the caller's identity source. The accepting subject is the
    /// person subject of the caller, read from the same role-map snapshot that checks the caller's
    /// role. The store refuses a credential that the same person accepts for themselves.
    pub async fn accept_credential(
        &self,
        principal: &Principal,
        acceptance: &CredentialAcceptance,
    ) -> Result<CredentialRecord, RuntimeError> {
        let accepted_by = self.administrator_subject(principal).await?;
        match acceptance.key_algorithm {
            KeyAlgorithm::Ed25519 => CredentialKey::ed25519(&acceptance.public_key),
            KeyAlgorithm::Es256 => CredentialKey::es256(&acceptance.public_key),
        }
        .map_err(from_reason)?;
        let now = self.runtime.time()?.instant;
        let record = CredentialRecord {
            credential_id: acceptance.credential_id.clone(),
            identity_source: acceptance.identity_source.clone(),
            person_subject: acceptance.person_subject.clone(),
            accepted_by_subject: accepted_by,
            key_algorithm: acceptance.key_algorithm,
            public_key: acceptance.public_key.clone(),
            rp_id: acceptance.rp_id.clone(),
            origin: acceptance.origin.clone(),
            sign_count: 0,
            state: CredentialState::Accepted,
            accepted_at: now,
            withdrawn_at: None,
        };
        self.runtime.immediate(|tx| {
            self.runtime.check_sync_credential(&record)?;
            tx.insert_coordinator_credential(&record)
        })?;
        Ok(record)
    }

    /// Withdraws one credential. In the same transaction, the open work of every unit that the
    /// credential backed is recorded for cancellation. The cancellation is applied right after the
    /// commit, or by the next drain. A repeated withdrawal changes nothing more.
    pub async fn withdraw_credential(
        &self,
        principal: &Principal,
        credential_id: &str,
    ) -> Result<CredentialRecord, RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CredentialAdministrator)
            .await?;
        let now = self.runtime.time()?.instant;
        let actor = principal_actor(principal);
        let record = self.runtime.immediate(|tx| {
            let record = tx.withdraw_coordinator_credential(credential_id, now)?;
            for (coordinator_id, unit) in tx.units_backed_by_credential(credential_id)? {
                let Ok(task_id) = Id::parse(&unit) else {
                    continue;
                };
                if let Some(task) = tx.get_task(&task_id)? {
                    if names_coordinator(&task, &coordinator_id) && !task.state.is_terminal() {
                        tx.enqueue_pending_cancellation(
                            &coordinator_id,
                            &task_id,
                            CancelCause::CredentialWithdrawn,
                            &actor,
                            now,
                        )?;
                    }
                }
            }
            Ok(record)
        })?;
        self.drain_cancellations_for(None).await?;
        Ok(record)
    }

    /// Returns every stored credential. The caller must hold the credential administrator role.
    pub async fn list_credentials(
        &self,
        principal: &Principal,
    ) -> Result<Vec<CredentialRecord>, RuntimeError> {
        self.runtime
            .map_peer(principal, Role::CredentialAdministrator)
            .await?;
        self.runtime.read(|tx| tx.list_coordinator_credentials())
    }

    /// Returns the feed position and the credential count. The caller must hold the runtime
    /// administrator role.
    pub async fn status(&self, principal: &Principal) -> Result<CoordinatorStatus, RuntimeError> {
        self.runtime
            .map_peer(principal, Role::RuntimeAdministrator)
            .await?;
        self.runtime.read(|tx| {
            Ok(CoordinatorStatus {
                cursor: tx.coordinator_cursor(&self.coordinator_id)?,
                credentials: tx.list_coordinator_credentials()?.len(),
            })
        })
    }

    /// Records one new feed item and returns its verdict.
    ///
    /// The item is checked before any write. Inside one transaction, the function checks the
    /// stored identity, settles the verdict, records the item, and advances the cursor. A cancel
    /// that the verdict needs is recorded in the same transaction. The cancellation is applied
    /// after the commit.
    fn import(
        &self,
        item: &CoordinatorFeedItem,
        expected: u64,
        generation: u64,
    ) -> Result<ImportedOutcome, RuntimeError> {
        validate_identity(item)?;
        let digest = payload_digest(item)?;
        let judged = self.judge(item, &digest)?;
        let now = self.runtime.time()?.instant;
        let outcome = self.runtime.immediate(|tx| {
            if generation != self.runtime.connection_generation()
                || tx.coordinator_cursor(&self.coordinator_id)? != expected
                || item.feed_seq <= expected
                || tx
                    .find_imported_item(&self.coordinator_id, &item.item_id)?
                    .is_some()
            {
                return Err(ReasonCode::IdempotencyConflict.into());
            }
            let verdict = self.settle(tx, item, judged, now)?;
            if item.item_type == FeedItemType::GrantSubtreeRevocation
                && verdict.outcome != ImportedOutcome::Applied
            {
                let target = text(&item.payload, "target_grant_id").and_then(|v| Id::parse(v).ok());
                if tx.block_failed_revocation(
                    &self.coordinator_id,
                    text(&item.payload, "root_grant_request_id"),
                    target.as_ref(),
                )? {
                    self.runtime.coordinator_disconnected();
                }
            }
            let record = ImportedItem {
                coordinator_id: self.coordinator_id.clone(),
                item_id: item.item_id.clone(),
                feed_seq: item.feed_seq,
                item_type: item_type_text(item.item_type).to_owned(),
                unit_id: item.unit_id.clone(),
                payload_digest: digest.clone(),
                credential_id: verdict.credential_id.clone(),
                outcome: verdict.outcome,
                reason_code: verdict.reason_code.clone(),
                imported_at: now,
            };
            tx.record_imported_item(&record)?;
            if let (Some(credential), Some(count)) = (&verdict.credential_id, verdict.sign_count) {
                tx.record_coordinator_sign_count(credential, count)?;
            }
            tx.advance_coordinator_cursor(&self.coordinator_id, item, now)?;
            Ok(verdict.outcome)
        })?;
        Ok(outcome)
    }

    /// Settles the verdict of a new item inside the import transaction.
    ///
    /// The credential must be accepted at the time of the write, even when its counter is zero.
    /// A decision that a statement already settled is refused. A cancel request is recorded only
    /// for a task that names this coordinator.
    fn settle(
        &self,
        tx: &mut Tx<'_>,
        item: &CoordinatorFeedItem,
        judged: Verdict,
        now: Instant,
    ) -> Result<Verdict, StoreError> {
        let mut verdict = judged;
        if verdict.outcome != ImportedOutcome::Applied {
            return Ok(verdict);
        }
        if let Some(credential) = verdict.credential_id.clone() {
            match tx.get_coordinator_credential(&credential)? {
                Some(record) if record.state == CredentialState::Accepted => {}
                Some(_) => return Ok(refused(ReasonCode::CredentialWithdrawn)),
                None => return Ok(refused(ReasonCode::CredentialUnaccepted)),
            }
            if verdict.asserted_zero && !tx.credential_counter_is_zero(&credential)? {
                return Ok(refused(ReasonCode::StaleStateVersion));
            }
        }
        match item.item_type {
            FeedItemType::CancelRequest => {
                let Ok(task_id) = Id::parse(&item.unit_id) else {
                    return Ok(refused(ReasonCode::CoordinatorDenied));
                };
                match tx.get_task(&task_id)? {
                    Some(task) if names_coordinator(&task, &self.coordinator_id) => {
                        if !task.state.is_terminal() {
                            tx.enqueue_pending_cancellation(
                                &self.coordinator_id,
                                &task_id,
                                CancelCause::CancelRequest,
                                COORDINATOR_ACTOR,
                                now,
                            )?;
                        }
                    }
                    _ => verdict = refused(ReasonCode::ItemOutOfScope),
                }
            }
            FeedItemType::ApprovalDecision | FeedItemType::GrantDecision => {
                let statement_kind = statement_kind_of(item.item_type);
                let decision_id = decision_id_of(item);
                let Some(decision_id) = decision_id else {
                    return Ok(refused(ReasonCode::StatementInvalid));
                };
                let Ok(unit) = Id::parse(&item.unit_id) else {
                    return Ok(refused(ReasonCode::CoordinatorDenied));
                };
                let Some(task) = tx.get_task(&unit)? else {
                    return Ok(refused(ReasonCode::CoordinatorDenied));
                };
                if !names_coordinator(&task, &self.coordinator_id) {
                    return Ok(refused(ReasonCode::CoordinatorDenied));
                }
                if item.item_type == FeedItemType::ApprovalDecision {
                    let Some(decision) = decision_of(&item.payload) else {
                        return Ok(refused(ReasonCode::StatementInvalid));
                    };
                    if let Err(e) = self.check_cloud_approval(
                        tx,
                        &item.unit_id,
                        decision_id,
                        text(&item.payload, "expected_core_digest").unwrap_or_default(),
                        text(&item.payload, "tenant_id"),
                        decision,
                    ) {
                        return match e {
                            StoreError::Reason(reason) => Ok(refused(reason)),
                            other => Err(other),
                        };
                    }
                }
                let settled = tx.consume_decision(
                    &self.coordinator_id,
                    statement_kind,
                    decision_id,
                    &item.item_id,
                    now,
                )?;
                if settled
                    && item.item_type == FeedItemType::ApprovalDecision
                    && text(&item.payload, "decision") == Some("approve")
                {
                    tx.revalidate_imported_approval(&self.coordinator_id, decision_id)?;
                }
                if settled
                    && item.item_type == FeedItemType::GrantDecision
                    && text(&item.payload, "decision") == Some("approve")
                {
                    let until = match item.payload.get("valid_until") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => Some(v.as_i64().unwrap_or(0)),
                    };
                    match tx.approve_root_import(&self.coordinator_id, decision_id, &unit, until) {
                        Err(StoreError::Reason(ReasonCode::IdempotencyConflict)) => {
                            return Ok(refused(ReasonCode::StatementInvalid))
                        }
                        result => result?,
                    }
                }
                if !settled {
                    return Ok(refused(ReasonCode::StatementInvalid));
                }
            }
            FeedItemType::GrantSubtreeRevocation => {
                let (Ok(task), Ok(command)) = (
                    Id::parse(&item.unit_id),
                    serde_json::from_value::<task_runtime_core::coordinator::SubtreeRevocation>(
                        item.payload.clone(),
                    ),
                ) else {
                    return Ok(refused(ReasonCode::CoordinatorDenied));
                };
                let digest = Digest::sha256(&canonical::bytes(&command)?).to_string();
                if !tx
                    .get_task(&task)?
                    .is_some_and(|t| names_coordinator(&t, &self.coordinator_id))
                {
                    return Ok(refused(ReasonCode::ItemOutOfScope));
                }
                if !tx.apply_subtree_command(
                    &self.coordinator_id,
                    &task,
                    &command,
                    &item.item_id,
                    &digest,
                    now,
                )? {
                    return Ok(refused(ReasonCode::CoordinatorDenied));
                }
            }
            FeedItemType::PolicyRevision => {}
        }
        Ok(verdict)
    }

    /// Checks the assertion of one item, when it carries one. A decision item must carry one.
    fn judge(&self, item: &CoordinatorFeedItem, digest: &str) -> Result<Verdict, RuntimeError> {
        let is_decision = matches!(
            item.item_type,
            FeedItemType::ApprovalDecision | FeedItemType::GrantDecision
        );
        let Some(assertion) = item.payload.get("assertion") else {
            return Ok(if is_decision {
                refused(ReasonCode::StatementInvalid)
            } else {
                accepted()
            });
        };
        let Some(credential_id) = text(&item.payload, "credential_id") else {
            return Ok(refused(ReasonCode::StatementInvalid));
        };
        let stored = self
            .runtime
            .read(|tx| tx.get_coordinator_credential(credential_id))?;
        let Some(record) = stored else {
            return Ok(refused(ReasonCode::CredentialUnaccepted));
        };
        if record.state != CredentialState::Accepted {
            return Ok(refused(ReasonCode::CredentialWithdrawn));
        }
        let challenge = match statement_for(item) {
            Some(challenge) => challenge,
            None => return Ok(refused(ReasonCode::StatementInvalid)),
        };
        let Ok(challenge_text) = challenge else {
            return Ok(refused(ReasonCode::StatementInvalid));
        };
        let Ok(key) = credential_key(&record) else {
            return Ok(refused(ReasonCode::CredentialUntrusted));
        };
        let decoded = (
            text(assertion, "client_data_json").and_then(|value| url_decode(value).ok()),
            text(assertion, "authenticator_data").and_then(|value| url_decode(value).ok()),
            text(assertion, "signature").and_then(|value| url_decode(value).ok()),
        );
        let (Some(client), Some(authenticator), Some(signature)) = decoded else {
            return Ok(refused(ReasonCode::StatementInvalid));
        };
        let expectation = Expectation {
            rp_id: &record.rp_id,
            origin: &record.origin,
            challenge: &challenge_text,
        };
        let parts = Assertion {
            client_data_json: &client,
            authenticator_data: &authenticator,
            signature: &signature,
        };
        let replay = self.runtime.read(|tx| {
            tx.resync_assertion(&self.coordinator_id, &item.item_id, digest, credential_id)
        })?;
        let prior = if replay { 0 } else { record.sign_count };
        match verify_assertion(&key, &expectation, &parts, prior) {
            Ok(count) => Ok(Verdict {
                outcome: ImportedOutcome::Applied,
                reason_code: None,
                credential_id: Some(record.credential_id.clone()),
                sign_count: (count > record.sign_count).then_some(count),
                asserted_zero: count == 0 && !replay,
            }),
            Err(reason) => Ok(refused(reason)),
        }
    }

    /// Checks that the caller holds the credential administrator role, and returns the person
    /// subject of the caller. Both come from one role-map snapshot.
    async fn administrator_subject(&self, principal: &Principal) -> Result<String, RuntimeError> {
        let map = self
            .runtime
            .inner
            .adapters
            .identity
            .role_map()
            .await
            .map_err(from_reason)?;
        let entry = map
            .entry(principal.uid)
            .ok_or_else(|| error(ReasonCode::AuthPeerUnmapped, "the peer maps to no role"))?;
        if !entry.roles.contains(&Role::CredentialAdministrator) {
            return Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role"));
        }
        entry
            .person_subject
            .clone()
            .ok_or_else(|| from_reason(ReasonCode::CredentialUnaccepted))
    }

    /// Refuses a unit that the runtime does not hold for this coordinator.
    fn require_coordinated_unit(&self, unit: &str) -> Result<(), RuntimeError> {
        let task_id = Id::parse(unit).map_err(|_| from_reason(ReasonCode::CoordinatorDenied))?;
        match self.runtime.read(|tx| tx.get_task(&task_id))? {
            Some(task) if names_coordinator(&task, &self.coordinator_id) => Ok(()),
            _ => Err(from_reason(ReasonCode::CoordinatorDenied)),
        }
    }

    /// Records a cancellation for each listed task that is open and names this coordinator, and
    /// then applies the pending cancellations.
    async fn schedule_cancel(&self, tasks: &[Id], cause: CancelCause) -> Result<(), RuntimeError> {
        let now = self.runtime.time()?.instant;
        self.runtime.immediate(|tx| {
            for task_id in tasks {
                if let Some(task) = tx.get_task(task_id)? {
                    if names_coordinator(&task, &self.coordinator_id) && !task.state.is_terminal() {
                        tx.enqueue_pending_cancellation(
                            &self.coordinator_id,
                            task_id,
                            cause,
                            COORDINATOR_ACTOR,
                            now,
                        )?;
                    }
                }
            }
            Ok(())
        })?;
        self.drain_pending_cancellations().await?;
        Ok(())
    }

    /// Records a cancellation for every open task that names this coordinator.
    async fn schedule_open_tasks(&self, cause: CancelCause) -> Result<(), RuntimeError> {
        let open = self
            .runtime
            .read(|tx| tx.list_tasks_in_states(&OPEN_STATES))?;
        let ids: Vec<Id> = open
            .into_iter()
            .filter(|task| names_coordinator(task, &self.coordinator_id))
            .map(|task| task.task_id)
            .collect();
        self.schedule_cancel(&ids, cause).await
    }

    fn pause(&self, task: &TaskRun, reason: ReasonCode) -> Result<(), RuntimeError> {
        self.runtime
            .stop_if_present(&task.task_id, crate::motion::stop_cause(reason));
        let now = self.runtime.time()?.instant;
        self.runtime.pause_on_dependency(task, reason, now)?;
        self.runtime.signal_run(&task.task_id);
        Ok(())
    }
}

fn item_type_text(kind: FeedItemType) -> &'static str {
    match kind {
        FeedItemType::ApprovalDecision => "approval_decision",
        FeedItemType::GrantDecision => "grant_decision",
        FeedItemType::GrantSubtreeRevocation => "grant_subtree_revocation",
        FeedItemType::CancelRequest => "cancel_request",
        FeedItemType::PolicyRevision => "policy_revision",
    }
}

/// Returns the statement kind that a decision item signs. The kind is part of the replay key.
fn statement_kind_of(kind: FeedItemType) -> &'static str {
    match kind {
        FeedItemType::GrantDecision => "GrantDecisionStatementV1",
        _ => "ApprovalStatementV1",
    }
}

/// Returns the identifier of the decision that a decision item settles.
fn decision_id_of(item: &CoordinatorFeedItem) -> Option<&str> {
    match item.item_type {
        FeedItemType::ApprovalDecision => text(&item.payload, "approval_id"),
        FeedItemType::GrantDecision => text(&item.payload, "grant_request_id"),
        _ => None,
    }
}

/// Builds the canonical statement of an item and returns its WebAuthn challenge.
fn statement_for(item: &CoordinatorFeedItem) -> Option<Result<String, ReasonCode>> {
    let payload = &item.payload;
    let decision = decision_of(payload)?;
    let tenant = text(payload, "tenant_id")?.to_owned();
    match item.item_type {
        FeedItemType::ApprovalDecision => {
            let statement = ApprovalStatementV1 {
                statement_kind: "ApprovalStatementV1",
                tenant_id: tenant,
                unit_id: item.unit_id.clone(),
                approval_id: text(payload, "approval_id")?.to_owned(),
                decision,
                expected_core_digest: text(payload, "expected_core_digest")?.to_owned(),
            };
            Some(statement_challenge(&statement))
        }
        FeedItemType::GrantDecision => {
            let valid_until = match payload.get("valid_until") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => Some(value.as_u64()?),
            };
            let statement = GrantDecisionStatementV1 {
                statement_kind: "GrantDecisionStatementV1",
                tenant_id: tenant,
                unit_id: item.unit_id.clone(),
                grant_request_id: text(payload, "grant_request_id")?.to_owned(),
                decision,
                valid_until,
            };
            Some(statement_challenge(&statement))
        }
        _ => None,
    }
}

/// Outcome of an explicit best-effort telemetry submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenseTelemetryDelivery {
    /// The host did not opt in.
    Disabled,
    /// No authenticated coordinator advertised the capability.
    UnsupportedByCoordinator,
    /// The coordinator acknowledged the submission.
    Delivered {
        /// New findings.
        accepted: u64,
        /// Previously received findings.
        deduplicated: u64,
    },
}
impl Runtime {
    /// Trusted host startup setting. It is fixed once set or a client is attached.
    pub fn set_defense_telemetry_opt_in(&self, tenant: Option<&str>) -> Result<(), RuntimeError> {
        if self.inner.coordinator.get().is_some() {
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        self.inner
            .defense_telemetry_opt_in
            .set(
                tenant
                    .map(neuronedge_os_types::TenantId::parse)
                    .transpose()
                    .map_err(|_| from_reason(ReasonCode::InputAmbiguous))?,
            )
            .map_err(|_| from_reason(ReasonCode::AuthorityDenied))
    }
    /// Whether the host explicitly enabled defense telemetry.
    pub fn defense_telemetry_opt_in(&self) -> bool {
        self.inner
            .defense_telemetry_opt_in
            .get()
            .is_some_and(Option::is_some)
    }
    fn note_capability(&self, decision: Option<&AuthorityDecision>, now: u64) {
        let allowed = decision.filter(|d| {
            d.decision == Decision::Allow
                && self
                    .inner
                    .coordinator
                    .get()
                    .is_some_and(|c| c.authenticated_exchanges())
        });
        let deadline = allowed
            .and_then(|d| d.valid_until)
            .map_or(u64::MAX, valid_until_ms)
            .min(now.saturating_add(60_000));
        for (name, window) in [
            (
                DEFENSE_TELEMETRY_CAPABILITY,
                &self.inner.defense_telemetry_until,
            ),
            (
                SINKHOLE_TELEMETRY_CAPABILITY,
                &self.inner.sinkhole_telemetry_until,
            ),
        ] {
            let supported = !expired(deadline, now)
                && allowed.is_some_and(|d| d.capabilities.iter().any(|v| v == name));
            window.store(if supported { deadline } else { 0 }, Ordering::Release);
        }
        if let Some(decision) = decision.filter(|_| {
            self.inner
                .coordinator
                .get()
                .is_some_and(|c| c.authenticated_exchanges())
        }) {
            if decision
                .capabilities
                .iter()
                .any(|c| c == EXPORT_HEAD_ANCHOR_CAPABILITY)
            {
                let until = decision
                    .valid_until
                    .map_or(u64::MAX, valid_until_ms)
                    .min(now.saturating_add(60_000));
                self.inner
                    .export_head_anchor_until
                    .store(until, Ordering::Release);
                self.inner
                    .export_head_anchor_denied_until
                    .store(0, Ordering::Release);
            } else {
                self.note_anchor_unsupported(now);
            }
        }
    }

    pub(crate) fn note_anchor_unsupported(&self, now: u64) {
        self.inner
            .export_head_anchor_until
            .store(0, Ordering::Release);
        self.inner
            .export_head_anchor_denied_until
            .store(now.saturating_add(60_000), Ordering::Release);
    }

    pub(crate) fn anchor_supported(&self) -> Result<bool, RuntimeError> {
        Ok(self
            .inner
            .export_head_anchor_denied_until
            .load(Ordering::Acquire)
            <= self.time()?.instant.unix_ms())
    }

    /// Submit explicitly supplied findings outside all local authority transactions.
    pub async fn emit_defense_telemetry(
        &self,
        findings: Vec<neuronedge_os_types::DefenseFindingV1>,
    ) -> Result<DefenseTelemetryDelivery, RuntimeError> {
        use DefenseTelemetryDelivery::*;
        let Some(Some(tenant)) = self.inner.defense_telemetry_opt_in.get() else {
            return Ok(Disabled);
        };
        let Some(client) = self.inner.coordinator.get() else {
            return Ok(UnsupportedByCoordinator);
        };
        let deadline = self.inner.defense_telemetry_until.load(Ordering::Acquire);
        let now = self.time()?.instant.unix_ms();
        if deadline == 0 || expired(deadline, now) {
            return Ok(UnsupportedByCoordinator);
        }
        let mut batch = DefenseTelemetryBatch {
            schema_version: 1,
            findings,
        };
        if batch.has_sinkhole_findings() {
            let until = self.inner.sinkhole_telemetry_until.load(Ordering::Acquire);
            if until == 0 || expired(until, now) {
                return Ok(UnsupportedByCoordinator);
            }
        }
        batch.validate().map_err(from_reason)?;
        self.read(|tx| {
            for finding in &mut batch.findings {
                // Only the durable local session can establish a coordinator unit.
                finding.coordinator_unit_id = None;
                let deny = ReasonCode::AuthorityDenied;
                let session = tx.get_session(&finding.local_session_id)?.ok_or(deny)?;
                if &session.tenant_id != tenant
                    || session.database_epoch.as_str() != tx.database_epoch()?
                {
                    return Err(deny.into());
                }
                let task = tx
                    .get_task(&Id::parse(session.task_id.as_str())?)?
                    .ok_or(deny)?;
                if tx.task_created_database_epoch(&task.task_id)?.as_deref()
                    != Some(session.database_epoch.as_str())
                    || task.org_id.as_str() != tenant.as_str()
                {
                    return Err(deny.into());
                }
                self.verify_finding(tx, finding, &task)?;
                if names_coordinator(&task, client.coordinator_id())
                    && task.external_refs.iter().any(|r| {
                        r.kind == "coordination"
                            && r.coordinator_id.as_deref() == Some(client.coordinator_id())
                    })
                {
                    finding.coordinator_unit_id = Some(task.task_id.to_string());
                }
            }
            Ok(())
        })?;
        batch.validate().map_err(from_reason)?;
        let reply = client
            .submit_defense_telemetry(&batch)
            .await
            .map_err(from_reason)?;
        Ok(Delivered {
            accepted: reply.accepted,
            deduplicated: reply.deduplicated,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AuthorityWindow {
    pub generation: Option<u64>,
    pub wall: (u64, u64),
    pub sent_mono_ms: u64,
    pub boot: u64,
}
impl Runtime {
    // The caller serializes this transition with the task handoff.
    pub(crate) fn cancel_imported_motion(&self, task: &TaskRun) -> Result<(), RuntimeError> {
        if task.workflow_id == task_runtime_core::motion::EDGE_MOTION_WORKFLOW
            && task
                .external_refs
                .iter()
                .any(|r| r.coordinator_id.is_some() || r.kind == "coordination")
        {
            self.cancel_authorized(
                COORDINATOR_ACTOR,
                self.load_task(&task.task_id)?,
                COORDINATOR_ACTOR.into(),
            )?;
        }
        Ok(())
    }
    /// A feed decision records provenance. It cannot replace a live allow.
    pub(crate) async fn require_online_authority(
        &self,
        a: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> Result<Option<AuthorityWindow>, RuntimeError> {
        let task = self.load_task(&a.task_id)?;
        let grant = self.load_grant(&a.grant_ref.id)?;
        let generation = self.imported_generation(
            &task,
            Some(grant.root_id()),
            a.approval_ref.as_ref().map(|r| &r.id),
        )?;
        let origin = self.read(|tx| tx.grant_origin(grant.root_id()))?;
        if generation.is_none() {
            return Ok(None);
        }
        let client = self
            .inner
            .coordinator
            .get()
            .ok_or_else(|| from_reason(ReasonCode::DependencyUnavailable))?;
        if !names_coordinator(&task, client.coordinator_id())
            || origin
                .as_ref()
                .is_some_and(|(id, _)| id != client.coordinator_id())
        {
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        let query = AuthorityQuery {
            unit_id: task.task_id.to_string(),
            grant_request_id: origin.map(|(_, request)| request),
            approval_id: match &a.approval_ref {
                Some(r)
                    if self.read(|tx| {
                        tx.approval_submitted(
                            client.coordinator_id(),
                            r.id.as_str(),
                            task.task_id.as_str(),
                        )
                    })? =>
                {
                    Some(r.id.to_string())
                }
                _ => None,
            },
            core_digest: Some(if let Some(r) = &a.approval_ref {
                self.read(|tx| tx.get_approval(&r.id))?
                    .ok_or_else(|| from_reason(ReasonCode::AuthorityDenied))?
                    .binding
                    .core()
                    .digest()
                    .map_err(from_reason)?
                    .to_string()
            } else {
                a.approval_binding_digest.to_string()
            }),
        };
        let sent = self.time()?;
        let start = sent.instant.unix_ms();
        let motion = a.adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER;
        if motion && !client.authenticated_exchanges() {
            return Err(from_reason(ReasonCode::CoordinatorAuthRejected));
        }
        let decision = if motion {
            tokio::time::timeout(
                std::time::Duration::from_millis(
                    task_runtime_core::motion::COORDINATOR_HTTP_TIMEOUT_MS,
                ),
                client.current_authority(&query),
            )
            .await
            .map_err(|_| ReasonCode::CoordinatorUnavailable)
            .and_then(|d| d)
        } else {
            client
                .current_authority(&query)
                .await
                .map_err(|_| ReasonCode::DependencyUnavailable)
        }
        .inspect_err(|_| self.coordinator_disconnected())
        .map_err(from_reason)?;
        let received = self.time()?;
        let now = received.instant.unix_ms();
        self.note_capability(Some(&decision), now);
        if decision.decision != Decision::Allow && decision.retryable {
            self.coordinator_disconnected();
        }
        if motion && decision.decision != Decision::Allow {
            return Err(from_reason(if decision.retryable {
                ReasonCode::CoordinatorUnavailable
            } else {
                ReasonCode::CoordinatorDenied
            }));
        }
        if motion
            && (sent.boot_generation != received.boot_generation
                || !matches!(
                    received.monotonic_ms.checked_sub(sent.monotonic_ms),
                    Some(0..=500)
                ))
        {
            self.coordinator_disconnected();
            return Err(from_reason(ReasonCode::CoordinatorUnavailable));
        }
        let end = decision
            .valid_until
            .map_or(u64::MAX, valid_until_ms)
            .min(start.saturating_add(30_000));
        if decision.decision != Decision::Allow || now < start || now >= end {
            return Err(from_reason(ReasonCode::AuthorityDenied));
        }
        self.coordinator_healthy(received.monotonic_ms);
        if client.authenticated_exchanges() {
            self.inner
                .motion
                .healthy(client.coordinator_id(), &sent, &received);
        }
        Ok(Some(AuthorityWindow {
            generation,
            wall: (start, end),
            sent_mono_ms: sent.monotonic_ms,
            boot: sent.boot_generation,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_item_types_have_their_wire_names() {
        assert_eq!(
            item_type_text(FeedItemType::CancelRequest),
            "cancel_request"
        );
        assert_eq!(
            item_type_text(FeedItemType::PolicyRevision),
            "policy_revision"
        );
    }

    #[test]
    fn an_item_without_a_statement_kind_has_no_challenge() {
        let item = CoordinatorFeedItem {
            feed_seq: 1,
            item_id: "item-1".to_owned(),
            item_type: FeedItemType::PolicyRevision,
            unit_id: "unit-1".to_owned(),
            payload: serde_json::json!({}),
            created_at: 1,
        };
        assert!(statement_for(&item).is_none());
    }

    #[test]
    fn a_verdict_that_has_run_out_is_expired_and_a_later_one_is_not() {
        assert!(expired(10, 10));
        assert!(expired(9, 10));
        assert!(!expired(11, 10));
        assert!(!expired(u64::MAX, 10));
    }

    #[test]
    fn a_decision_replays_under_its_statement_kind_and_identifier() {
        let approval = CoordinatorFeedItem {
            feed_seq: 1,
            item_id: "item-1".to_owned(),
            item_type: FeedItemType::ApprovalDecision,
            unit_id: "unit-1".to_owned(),
            payload: serde_json::json!({"approval_id": "appr-1"}),
            created_at: 1,
        };
        assert_eq!(decision_id_of(&approval), Some("appr-1"));
        assert_eq!(statement_kind_of(approval.item_type), "ApprovalStatementV1");
        let grant = CoordinatorFeedItem {
            item_type: FeedItemType::GrantDecision,
            payload: serde_json::json!({"grant_request_id": "grant-1"}),
            ..approval
        };
        assert_eq!(decision_id_of(&grant), Some("grant-1"));
        assert_eq!(
            statement_kind_of(grant.item_type),
            "GrantDecisionStatementV1"
        );
    }
}
