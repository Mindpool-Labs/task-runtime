//! The harness bridge: the line protocol of a started run. Each request line is answered in turn,
//! and the run ends when the harness finishes, when the harness closes its channel, or when a cancel
//! request arrives.

use crate::actions::{approval_id_for, attempt_object, not_running};
use crate::error::{error, from_reason};
use crate::files;
use crate::ids::mint;
use crate::inference::{BridgeInferenceRequest, TOKEN_UNIT};
use crate::runtime::{chain, task_object, Runtime, RUNTIME_ACTOR};
use crate::tasks::{cancel_record, stop_live_lease};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use task_runtime_adapters::traits::{Message, MessageRole, WorkspaceHandle};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::context_ref::{AuthorityRelevance, ContextKind, TaskContextRef};
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::records::workflow::{
    ChangeReviewActionOutcome, ChangeReviewResultV1, ProposedMergeAction,
};
use task_runtime_core::state::{
    action_transition, task_transition, ActionEvent, TaskEvent, TaskState,
};
use task_runtime_core::strict_json::{self, StrictMode};
use task_runtime_store::{InferenceState, KeyPart, ObjectKind, ObjectRef, StoreError, Tx};
use tokio::sync::Notify;

/// The operations of the bridge, each with the members it accepts besides `op` and `id`.
const OPERATIONS: [(&str, &[&str]); 9] = [
    ("poll_interrupts", &[]),
    ("ack_interrupt", &["interrupt_seq"]),
    ("request_critic", &["authorization_id", "files", "role"]),
    ("get_task_context", &[]),
    (
        "request_inference",
        &["messages", "max_units", "max_prompt_units"],
    ),
    (
        "propose_action",
        &["adapter_id", "action", "request_idempotency_key"],
    ),
    ("get_action", &["action_id"]),
    ("record_checkpoint", &["checkpoint"]),
    ("finish", &["result"]),
];

/// The longest request identifier, in bytes.
const MAX_ID_BYTES: usize = 64;

/// Why the request loop of a run ended.
enum Ended {
    /// The harness sent a finish request that the runtime accepted.
    Finished,
    /// A cancel request signaled the run.
    Signaled,
    /// The channel ended, or it failed, before the harness finished.
    Closed,
}

/// Only host-generated identifiers and closed status codes are public at every destination.
/// No target-controlled receipt field participates in this projection.
#[derive(serde::Serialize)]
struct HostProjectedResult<'a> {
    action_id: &'a Id,
    attempt_id: &'a Id,
    state: ActionState,
    outcome_state: Option<task_runtime_core::records::action_receipt::OutcomeState>,
    outcome_reason_code: Option<ReasonCode>,
}

/// The answer to one request line.
struct Reply {
    /// The identifier that the request named, or null when no valid identifier was read.
    id: Value,
    /// The result of the operation, or the refusal.
    outcome: Result<Value, RuntimeError>,
    /// Whether the operation finished the run.
    finished: bool,
}

impl Reply {
    fn refused(id: Value, refusal: RuntimeError) -> Self {
        Self {
            id,
            outcome: Err(refusal),
            finished: false,
        }
    }
}

/// The wire form of a checkpoint. Its validation is the one of the context reference record.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCheckpoint {
    context_ref_id: Option<Id>,
    customer_uri: String,
    content_digest: Digest,
    media_type: String,
    size_bound: u64,
    redaction_class: String,
}

/// The wire form of a message.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMessage {
    role: WireRole,
    content: String,
}

/// The wire form of a message role.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireRole {
    System,
    User,
    Assistant,
}

/// Returns whether the text is a request identifier: one to 64 bytes of letters, digits, `.`,
/// `_`, and `-`.
pub(crate) fn valid_id(text: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a Value, RuntimeError> {
    members.get(name).ok_or_else(|| {
        error(
            ReasonCode::InputAmbiguous,
            format!("the member {name} is missing"),
        )
    })
}

fn text_member(members: &Map<String, Value>, name: &str) -> Result<String, RuntimeError> {
    member(members, name)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            error(
                ReasonCode::InputAmbiguous,
                format!("the member {name} is not text"),
            )
        })
}

fn unsigned_member(members: &Map<String, Value>, name: &str) -> Result<u64, RuntimeError> {
    member(members, name)?.as_u64().ok_or_else(|| {
        error(
            ReasonCode::InputAmbiguous,
            format!("the member {name} is not an unsigned integer"),
        )
    })
}

fn host_identity(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(name, v)| {
            matches!(name.as_str(), "task_id" | "parent_task_id" | "run_epoch") || host_identity(v)
        }),
        Value::Array(items) => items.iter().any(host_identity),
        _ => false,
    }
}

/// Reads a wire value through the strict reader, so that an unlisted member is refused.
fn typed<T: DeserializeOwned>(value: &Value) -> Result<T, RuntimeError> {
    let bytes = strict_json::to_vec(value);
    strict_json::from_slice(&bytes, StrictMode::NoFloats).map_err(from_reason)
}

/// Builds a record from a value that the runtime assembled, and refuses it when the record rejects
/// it.
fn record<T: DeserializeOwned>(value: Value) -> Result<T, RuntimeError> {
    serde_json::from_value(value).map_err(|_| {
        error(
            ReasonCode::InputAmbiguous,
            "the record does not satisfy its contract",
        )
    })
}

fn inference_request(members: &Map<String, Value>) -> Result<BridgeInferenceRequest, RuntimeError> {
    let wire: Vec<WireMessage> = typed(member(members, "messages")?)?;
    let messages = wire
        .into_iter()
        .map(|message| Message {
            role: match message.role {
                WireRole::System => MessageRole::System,
                WireRole::User => MessageRole::User,
                WireRole::Assistant => MessageRole::Assistant,
            },
            content: message.content,
        })
        .collect();
    Ok(BridgeInferenceRequest {
        messages,
        max_units: unsigned_member(members, "max_units")?,
        max_prompt_units: unsigned_member(members, "max_prompt_units")?,
    })
}

/// Returns the record of a task that ends in `state` at `now`, with no open action.
fn ended_record(task: &TaskRun, state: TaskState, now: Instant) -> TaskRun {
    let mut next = task.clone();
    next.state = state;
    next.state_version = task.state_version + 1;
    next.terminal_at = Some(now);
    next.active_action_id = None;
    next.updated_at = now;
    next
}

/// Serializes one answer line.
fn response_bytes(reply: &Reply, pending: Vec<Value>) -> Vec<u8> {
    let mut body = match &reply.outcome {
        Ok(result) => json!({"id": reply.id, "ok": true, "result": result}),
        Err(refusal) => json!({"id": reply.id, "ok": false, "error": refusal}),
    };
    if !pending.is_empty() {
        body["pending_interrupts"] = Value::Array(pending);
    }
    strict_json::to_vec(&body)
}

impl Runtime {
    /// Runs the request loop of one started task, then stops its workspace.
    ///
    /// The loop waits for a request line or the cancel signal. A channel that ends or fails before
    /// the harness finishes ends the task as the harness ended without a result. The workspace is
    /// stopped on every path, and the stored task is returned.
    pub(crate) async fn run_loop(
        &self,
        task_id: Id,
        run_epoch: u64,
        mut handle: Box<dyn WorkspaceHandle>,
        notify: Arc<Notify>,
    ) -> Result<TaskRun, RuntimeError> {
        let ended = self
            .serve(&task_id, run_epoch, handle.as_mut(), &notify)
            .await;
        let outcome = match ended {
            Ended::Closed => self.end_without_finish(&task_id),
            Ended::Finished | Ended::Signaled => Ok(()),
        };
        // The run keeps its entry until its workspace has stopped, so a stop that is still in
        // progress counts as a run that is still there.
        let (stopped, children) =
            tokio::join!(handle.stop(), self.stop_children(&task_id, run_epoch));
        self.forget_run(&task_id, &notify);
        stopped.map_err(from_reason)?;
        children?;
        outcome?;
        self.load_task(&task_id)
    }

    /// Answers each request line in turn, until the run ends.
    async fn serve(
        &self,
        task_id: &Id,
        run_epoch: u64,
        handle: &mut dyn WorkspaceHandle,
        notify: &Notify,
    ) -> Ended {
        let max_bytes = self.inner.config.bridge_max_line_bytes;
        loop {
            let line = tokio::select! {
                biased;
                _ = notify.notified() => return Ended::Signaled,
                read = handle.channel().recv() => read,
            };
            let line = match line {
                Ok(Some(line)) => line,
                Ok(None) | Err(_) => return Ended::Closed,
            };
            // Once handed off, a request must finish settlement or child cleanup.
            // Only channel I/O can be cancelled by a stop.
            let reply = self.reply(task_id, run_epoch, &line, max_bytes).await;
            // A request that ended the task, such as a finish, has stopped the lease already. The
            // run signals itself before it writes, so a harness that never reads the reply does
            // not keep the run from its stop. A write that is ready still wins.
            if reply.finished
                || self
                    .load_task(task_id)
                    .is_ok_and(|task| task.state.is_terminal())
            {
                notify.notify_one();
            }
            // A harness that stopped reading its input must
            // not keep the run from its stop, so a signal that arrives while the write is
            // blocked ends the loop. A write that is ready wins over a signal that is waiting.
            let Ok(pending) = self.pending_interrupts(task_id, run_epoch) else {
                return Ended::Closed;
            };
            let bytes = response_bytes(&reply, pending);
            let sent = tokio::select! {
                biased;
                sent = handle.channel().send(&bytes) => sent,
                _ = notify.notified() => return Ended::Signaled,
            };
            if sent.is_err() {
                return Ended::Closed;
            }
            if reply.finished {
                return Ended::Finished;
            }
        }
    }

    /// Reads one request line and runs its operation.
    async fn reply(&self, task_id: &Id, run_epoch: u64, line: &[u8], max_bytes: usize) -> Reply {
        if line.len() > max_bytes {
            return Reply::refused(
                Value::Null,
                error(
                    ReasonCode::InputAmbiguous,
                    "the line is longer than the bound",
                ),
            );
        }
        let value: Value = match strict_json::from_slice(line, StrictMode::NoFloats) {
            Ok(value) => value,
            Err(_) => {
                return Reply::refused(
                    Value::Null,
                    error(ReasonCode::InputAmbiguous, "the line is not strict JSON"),
                )
            }
        };
        let Some(members) = value.as_object() else {
            return Reply::refused(
                Value::Null,
                error(ReasonCode::InputAmbiguous, "the line is not an object"),
            );
        };
        let Some(request_id) = members
            .get("id")
            .and_then(Value::as_str)
            .filter(|text| valid_id(text))
        else {
            return Reply::refused(
                Value::Null,
                error(ReasonCode::InputAmbiguous, "the identifier is not valid"),
            );
        };
        let id = json!(request_id);
        if host_identity(&value) {
            return Reply::refused(id, from_reason(ReasonCode::UnknownSecurityField));
        }
        let Some(op) = members.get("op").and_then(Value::as_str) else {
            return Reply::refused(
                id,
                error(ReasonCode::InputAmbiguous, "the operation is missing"),
            );
        };
        let Some((_, allowed)) = OPERATIONS.iter().find(|(name, _)| *name == op) else {
            return Reply::refused(
                id,
                error(ReasonCode::InputAmbiguous, "the operation is not known"),
            );
        };
        let unlisted = members
            .keys()
            .any(|key| !matches!(key.as_str(), "op" | "id") && !allowed.contains(&key.as_str()));
        if unlisted {
            return Reply::refused(
                id,
                error(
                    ReasonCode::UnknownSecurityField,
                    "a member is not listed for the operation",
                ),
            );
        }
        match self.route(op, task_id, run_epoch, members).await {
            Ok((result, finished)) => Reply {
                id,
                outcome: Ok(result),
                finished,
            },
            Err(refusal) => Reply::refused(id, refusal),
        }
    }

    /// Runs one operation. The flag is true when the operation finished the run.
    async fn route(
        &self,
        op: &str,
        task_id: &Id,
        run_epoch: u64,
        members: &Map<String, Value>,
    ) -> Result<(Value, bool), RuntimeError> {
        match op {
            "poll_interrupts" => Ok((self.receipt(task_id, run_epoch, None)?, false)),
            "ack_interrupt" => Ok((
                self.receipt(
                    task_id,
                    run_epoch,
                    Some(unsigned_member(members, "interrupt_seq")?),
                )?,
                false,
            )),
            "request_critic" => {
                if members.get("role").is_some_and(|r| r != "critic") {
                    return Err(from_reason(ReasonCode::AuthRoleDenied));
                }
                let child = self
                    .request_critic(
                        task_id,
                        run_epoch,
                        &text_member(members, "authorization_id")?,
                        typed(member(members, "files")?)?,
                    )
                    .await?;
                Ok((json!({"child_id":child}), false))
            }
            "get_task_context" => Ok((self.task_context(task_id)?, false)),
            "request_inference" => {
                let request = inference_request(members)?;
                let answer = self.request_inference(task_id, run_epoch, request).await?;
                Ok((
                    json!({
                        "inference_id": answer.inference_id.as_str(),
                        "text": answer.text,
                        "prompt_units": answer.prompt_units,
                        "completion_units": answer.completion_units,
                        "truncated": answer.truncated,
                    }),
                    false,
                ))
            }
            "propose_action" => {
                let adapter_id = text_member(members, "adapter_id")?;
                let key = text_member(members, "request_idempotency_key")?;
                let action = member(members, "action")?.clone();
                let intent = self
                    .propose_action(task_id, run_epoch, action, &adapter_id, &key)
                    .await?;
                Ok((proposal_result(&intent), false))
            }
            "get_action" => Ok((self.action_status(task_id, members)?, false)),
            "record_checkpoint" => Ok((
                self.record_checkpoint(task_id, run_epoch, member(members, "checkpoint")?)?,
                false,
            )),
            "finish" => Ok((
                self.finish_task(task_id, run_epoch, member(members, "result")?)?,
                true,
            )),
            _ => Err(error(
                ReasonCode::InputAmbiguous,
                "the operation is not known",
            )),
        }
    }

    /// Returns the task binding of the run: the workflow, the run epoch, the input, and the current
    /// version of each context reference in task order. The input file must hash to the task's
    /// input digest.
    fn task_context(&self, task_id: &Id) -> Result<Value, RuntimeError> {
        let task = self.load_task(task_id)?;
        let input = if task.workflow_id == task_runtime_core::motion::EDGE_OBSERVE_WORKFLOW {
            json!(self.edge_input::<task_runtime_core::motion::EdgeObserveInputV1>(&task)?)
        } else if task.workflow_id == task_runtime_core::motion::EDGE_MOTION_WORKFLOW {
            json!(self.edge_input::<task_runtime_core::motion::EdgeMotionEnvelopeInputV1>(&task)?)
        } else if task.workflow_id == task_runtime_core::mcp::WORKFLOW {
            json!(self.mcp_input(&task)?)
        } else {
            json!(self.stored_input(&task)?)
        };
        let refs = self.read(|tx| {
            task.context_refs
                .iter()
                .map(|id| {
                    tx.current_context_ref(id)?
                        .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))
                })
                .collect::<Result<Vec<TaskContextRef>, StoreError>>()
        })?;
        Ok(json!({
            "workflow_id": task.workflow_id,
            "workflow_version": task.workflow_version,
            "run_epoch": task.run_epoch,
            "input": input,
            "context_refs": refs,
        }))
    }

    /// Returns the state of one action of this task. An action of another task is refused with the
    /// same message as an unknown one.
    fn action_status(
        &self,
        task_id: &Id,
        members: &Map<String, Value>,
    ) -> Result<Value, RuntimeError> {
        let action_id = Id::parse(&text_member(members, "action_id")?).map_err(|_| {
            error(
                ReasonCode::InputAmbiguous,
                "the action identifier is not valid",
            )
        })?;
        let (attempt, _) = self
            .read(|tx| tx.get_action_versioned(&action_id))?
            .filter(|(attempt, _)| attempt.task_id == *task_id)
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the action is not stored"))?;
        let receipt = self
            .read(|tx| tx.get_receipt_for(&attempt.action_id, &attempt.attempt_id))?
            .map(|(receipt, _)| receipt);
        let mut projected = json!(HostProjectedResult {
            action_id: &attempt.action_id,
            attempt_id: &attempt.attempt_id,
            state: attempt.state,
            outcome_state: receipt.as_ref().map(|r| r.outcome_state),
            outcome_reason_code: receipt.as_ref().and_then(|r| r.outcome_reason_code)
        });
        if projected["outcome_state"] == "unknown" && self.governed(task_id, attempt.run_epoch)? {
            projected["outcome_state"] = json!("outcome_uncertain");
        }
        Ok(projected)
    }

    /// Records a checkpoint as a context reference of the task. The task must be running at the
    /// run epoch of the bridge, with no open action, because a checkpoint changes the binding of an
    /// open action. A reference that names an existing checkpoint of the task is stored as its next
    /// version. A new reference is listed on the task. The task is read again inside the
    /// transaction, so a change made after the first read is seen.
    fn record_checkpoint(
        &self,
        task_id: &Id,
        run_epoch: u64,
        value: &Value,
    ) -> Result<Value, RuntimeError> {
        let task = self.load_task(task_id)?;
        let checkpoint: WireCheckpoint = typed(value)?;
        let (context_ref_id, version, is_new) = match &checkpoint.context_ref_id {
            None => (mint("ctx").map_err(from_reason)?, 1, true),
            Some(existing) => match self.read(|tx| tx.current_context_ref(existing))? {
                None => (existing.clone(), 1, true),
                Some(current) => {
                    if current.task_id != task.task_id || current.kind != ContextKind::Checkpoint {
                        return Err(error(
                            ReasonCode::InputAmbiguous,
                            "the context reference is not a checkpoint of the task",
                        ));
                    }
                    (existing.clone(), current.version + 1, false)
                }
            },
        };
        let now = self.time()?.instant;
        let reference: TaskContextRef = record(json!({
            "schema_version": "1.0",
            "context_ref_id": context_ref_id,
            "task_id": task.task_id,
            "kind": ContextKind::Checkpoint,
            "version": version,
            "customer_uri": checkpoint.customer_uri,
            "content_digest": checkpoint.content_digest,
            "media_type": checkpoint.media_type,
            "size_bound": checkpoint.size_bound,
            "retention_class": task.retention_class,
            "redaction_class": checkpoint.redaction_class,
            "created_at": now,
            "authority_relevance": AuthorityRelevance::InvalidatesResume,
        }))?;
        let actor = format!("bridge:{}", task.task_id.as_str());
        let mut refusal = None;
        let written = self.immediate(|tx| {
            let current = tx
                .get_task(&task.task_id)?
                .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
            if current.state != TaskState::Running || current.run_epoch != run_epoch {
                refusal = Some(not_running(&current));
                return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
            }
            if current.active_action_id.is_some() {
                refusal = Some(error(
                    ReasonCode::InputAmbiguous,
                    "the task has an open action",
                ));
                return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
            }
            tx.insert_context_ref(&reference)?;
            chain(
                tx,
                "context-ref.inserted",
                context_ref_object(&context_ref_id, version)?,
                &actor,
                None,
                now,
                None,
            )?;
            if is_new {
                let mut next = current.clone();
                next.context_refs.push(context_ref_id.clone());
                next.state_version = current.state_version + 1;
                next.updated_at = now;
                tx.update_task(&next, current.state_version)?;
                chain(
                    tx,
                    "task.updated",
                    task_object(&next.task_id)?,
                    &actor,
                    None,
                    now,
                    None,
                )?;
            }
            Ok(())
        });
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        written?;
        Ok(json!({"context_ref_id": context_ref_id.as_str(), "version": version}))
    }

    /// Finishes the run with its result. The task must be running with no open action. The result
    /// is written to the output file under the file lock, after the task is read as running. An
    /// output reference is recorded only when the task ends, so a task that has one is refused
    /// before the file is touched. A file left by an earlier run that stopped before its record is
    /// replaced. The output is recorded as a context reference, and the task succeeds and its lease
    /// stops, in one transaction. The file is removed when that transaction fails, unless the call
    /// kept a file with the same bytes.
    fn finish_task(
        &self,
        task_id: &Id,
        run_epoch: u64,
        value: &Value,
    ) -> Result<Value, RuntimeError> {
        let _claim = self.claim_files();
        let task = self.load_task(task_id)?;
        if task.state != TaskState::Running || task.run_epoch != run_epoch {
            return Err(not_running(&task));
        }
        if task.active_action_id.is_some() {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task has an open action",
            ));
        }
        let result: ChangeReviewResultV1 = typed(value)?;
        self.check_recorded(&task, &result)?;
        let bytes = canonical::bytes(&result).map_err(from_reason)?;
        let path = self.output_path(task_id);
        let wrote = files::write_unclaimed(&path, &bytes).map_err(from_reason)?;
        let outcome = self.record_output(&task, &bytes);
        if outcome.is_err() && wrote {
            let _ = std::fs::remove_file(&path);
        }
        outcome
    }

    /// Checks the claims of a result against the records. A non-null action outcome must name a
    /// receipt of this task, and the proposed action must equal the parameters of that attempt.
    /// The inference units must equal the tokens settled for the task. The host time has no record
    /// yet, so it is not checked. The newest receipted attempt is the newest attempt of the task,
    /// over every attempt of every action in insertion order, that holds a receipt. When one
    /// exists, the outcome must be present and must name it, even if a later attempt closed
    /// without a receipt, such as a denial or a retry that a denial followed. When no attempt
    /// holds a receipt, a null outcome passes.
    fn check_recorded(
        &self,
        task: &TaskRun,
        result: &ChangeReviewResultV1,
    ) -> Result<(), RuntimeError> {
        let newest_receipted = self.read(|tx| {
            let mut newest = None;
            for attempt in tx.list_task_attempts(&task.task_id)? {
                if tx
                    .get_receipt_for(&attempt.action_id, &attempt.attempt_id)?
                    .is_some()
                {
                    newest = Some(attempt);
                }
            }
            Ok(newest)
        })?;
        match &result.action_outcome {
            None => {
                if newest_receipted.is_some() {
                    return Err(unrecorded(
                        "the closed action of the task has no recorded outcome",
                    ));
                }
            }
            Some(outcome) => {
                if outcome.reconciliation_state.is_some() {
                    return Err(unrecorded("the reconciliation state has no record"));
                }
                self.check_action_outcome(
                    task,
                    outcome,
                    result.proposed_action.as_ref(),
                    newest_receipted.as_ref(),
                )?;
            }
        }
        let settled = self.settled_tokens(task)?;
        if settled != result.inference_units_used {
            return Err(unrecorded(
                "the inference units do not match the settled tokens",
            ));
        }
        Ok(())
    }

    /// Checks one action outcome. The receipt must be stored for an attempt of this task, found
    /// among every attempt of the task, so an attempt that a retry followed is found too. That
    /// attempt must be the newest receipted attempt of the task. The attempt must be closed in the
    /// state of the outcome, and the proposed action must equal the resolved parameters of the
    /// attempt.
    fn check_action_outcome(
        &self,
        task: &TaskRun,
        outcome: &ChangeReviewActionOutcome,
        proposed: Option<&ProposedMergeAction>,
        newest_receipted: Option<&ActionIntent>,
    ) -> Result<(), RuntimeError> {
        let receipt = self
            .read(|tx| tx.get_receipt(&outcome.receipt_ref))?
            .ok_or_else(|| unrecorded("the action receipt is not stored"))?;
        let attempt = self
            .read(|tx| tx.list_task_attempts(&task.task_id))?
            .into_iter()
            .find(|attempt| {
                attempt.action_id == receipt.action_id && attempt.attempt_id == receipt.attempt_id
            })
            .ok_or_else(|| unrecorded("the receipt names no attempt of the task"))?;
        if newest_receipted.is_some_and(|newest| newest.attempt_id != attempt.attempt_id) {
            return Err(unrecorded(
                "the outcome names an attempt that is not the latest",
            ));
        }
        if !closed_state(attempt.state) || attempt.state != outcome.state {
            return Err(unrecorded("the attempt is not closed in the outcome state"));
        }
        let proposed = proposed.ok_or_else(|| unrecorded("no proposed action is named"))?;
        let parameters = serde_json::to_value(proposed).map_err(|_| {
            error(
                ReasonCode::InputAmbiguous,
                "the proposed action does not serialize",
            )
        })?;
        if &parameters != attempt.canonical_parameters.as_value() {
            return Err(unrecorded("the proposed action differs from the attempt"));
        }
        Ok(())
    }

    /// Returns the tokens settled for the inference requests of the task, over every state.
    fn settled_tokens(&self, task: &TaskRun) -> Result<u64, RuntimeError> {
        self.read(|tx| settled_tokens_in(tx, task))
    }

    /// Records the output of a finished run, the reference to it, and the end of the task, in one
    /// transaction with the stop of the lease.
    fn record_output(&self, task: &TaskRun, bytes: &[u8]) -> Result<Value, RuntimeError> {
        let now = self.time()?.instant;
        let output_id = mint("ctx").map_err(from_reason)?;
        let reference: TaskContextRef = record(json!({
            "schema_version": "1.0",
            "context_ref_id": output_id,
            "task_id": task.task_id,
            "kind": ContextKind::Output,
            "version": 1,
            "customer_uri": format!("file:outputs/{}.json", task.task_id.as_str()),
            "content_digest": Digest::sha256(bytes),
            "media_type": "application/json",
            "size_bound": bytes.len(),
            "retention_class": task.retention_class,
            "redaction_class": "result",
            "created_at": now,
            "authority_relevance": AuthorityRelevance::None,
        }))?;
        let state = task_transition(task.state, &TaskEvent::Succeeded).map_err(from_reason)?;
        let mut next = ended_record(task, state, now);
        next.context_refs.push(output_id.clone());
        let lease = task
            .execution_lease_ref
            .as_ref()
            .map(|reference| reference.id.clone());
        let actor = format!("bridge:{}", task.task_id.as_str());
        self.immediate(|tx| {
            tx.insert_context_ref(&reference)?;
            chain(
                tx,
                "context-ref.inserted",
                context_ref_object(&output_id, 1)?,
                &actor,
                None,
                now,
                None,
            )?;
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            if let Some(lease_id) = &lease {
                stop_live_lease(tx, lease_id, &actor, now)?;
            }
            Ok(())
        })?;
        Ok(json!({"task_state": next.state}))
    }

    /// Closes the task when the harness ended without a finish. A running task fails, and its open
    /// attempt is closed: an attempt that is not yet sent is recorded as known to have no effect,
    /// and a proposal that waits for approval is cancelled. An attempt that may have reached its
    /// target keeps its state, and the task records a cancel request by the runtime, unless a cancel
    /// request is already recorded; that request keeps its subject and its time. A task paused
    /// for approval is cancelled, and its request is cancelled with it. A task that already ended
    /// keeps its state. In every case the live lease of the task stops.
    fn end_without_finish(&self, task_id: &Id) -> Result<(), RuntimeError> {
        let task = self.load_task(task_id)?;
        let open = match &task.active_action_id {
            None => None,
            Some(action_id) => Some(
                self.read(|tx| tx.get_action_versioned(action_id))?
                    .ok_or_else(|| {
                        error(ReasonCode::InputAmbiguous, "the open action is not stored")
                    })?,
            ),
        };
        let now = self.time()?.instant;
        match (task.state, open) {
            (TaskState::Running, None) => {
                let state = task_transition(task.state, &TaskEvent::Failed).map_err(from_reason)?;
                let next = ended_record(&task, state, now);
                self.end_task(&task, next, None, now)
            }
            (TaskState::Running, Some((attempt, version)))
                if matches!(
                    attempt.state,
                    ActionState::Ready | ActionState::IntentRecorded
                ) =>
            {
                let state = task_transition(task.state, &TaskEvent::Failed).map_err(from_reason)?;
                let next = ended_record(&task, state, now);
                self.close_before_dispatch(RUNTIME_ACTOR, &task, next, &attempt, version)
                    .map(|_| ())
            }
            (TaskState::Running, Some((attempt, version)))
                if matches!(
                    attempt.state,
                    ActionState::Proposed | ActionState::ApprovalPending
                ) =>
            {
                let state =
                    action_transition(attempt.state, &ActionEvent::Cancel).map_err(from_reason)?;
                let mut closed = attempt;
                closed.state = state;
                let state = task_transition(task.state, &TaskEvent::Failed).map_err(from_reason)?;
                let next = ended_record(&task, state, now);
                self.end_task(&task, next, Some((closed, version)), now)
            }
            (state, Some((attempt, _)))
                if matches!(
                    state,
                    TaskState::Running | TaskState::PausedDependency | TaskState::ReconcileNeeded
                ) && matches!(
                    attempt.state,
                    ActionState::Dispatching
                        | ActionState::Acknowledged
                        | ActionState::ReconcileNeeded
                ) =>
            {
                if task.cancel_requested_at.is_some() {
                    return self.stop_lease_of(&task, now);
                }
                let state = task_transition(
                    task.state,
                    &TaskEvent::CancelRequested {
                        has_ambiguous_action: true,
                    },
                )
                .map_err(from_reason)?;
                let next = cancel_record(&task, state, RUNTIME_ACTOR.to_owned(), now);
                self.end_task(&task, next, None, now)
            }
            (TaskState::PausedApproval, Some((attempt, version)))
                if attempt.state == ActionState::ApprovalPending =>
            {
                let state =
                    action_transition(attempt.state, &ActionEvent::Cancel).map_err(from_reason)?;
                let mut closed = attempt;
                closed.state = state;
                self.close_task(
                    RUNTIME_ACTOR,
                    &task,
                    RUNTIME_ACTOR.to_owned(),
                    now,
                    Some((closed, version)),
                )
                .map(|_| ())
            }
            (state, None) if state.is_terminal() => {
                self.stop_lease_of(&task, now)?;
                Ok(())
            }
            _ => {
                self.stop_lease_of(&task, now)?;
                Err(error(
                    ReasonCode::InputAmbiguous,
                    "the task ends in a state the bridge does not close",
                ))
            }
        }
    }

    /// Stores the end of a task and, when one is given, the closing of its open attempt, then stops
    /// the live lease of the task. All of it is one transaction.
    fn end_task(
        &self,
        task: &TaskRun,
        next: TaskRun,
        closing: Option<(ActionIntent, u64)>,
        now: Instant,
    ) -> Result<(), RuntimeError> {
        let lease = task
            .execution_lease_ref
            .as_ref()
            .map(|reference| reference.id.clone());
        self.immediate(|tx| {
            if let Some((attempt, version)) = &closing {
                tx.update_action(attempt, *version)?;
                chain(
                    tx,
                    "action.updated",
                    attempt_object(&attempt.action_id, &attempt.attempt_id)?,
                    RUNTIME_ACTOR,
                    None,
                    now,
                    None,
                )?;
            }
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&next.task_id)?,
                RUNTIME_ACTOR,
                None,
                now,
                None,
            )?;
            if let Some(lease_id) = &lease {
                stop_live_lease(tx, lease_id, RUNTIME_ACTOR, now)?;
            }
            Ok(())
        })
    }

    /// Stops the lease of a task when it is still live.
    fn stop_lease_of(&self, task: &TaskRun, now: Instant) -> Result<(), RuntimeError> {
        match &task.execution_lease_ref {
            None => Ok(()),
            Some(reference) => {
                let lease_id = reference.id.clone();
                self.immediate(|tx| stop_live_lease(tx, &lease_id, RUNTIME_ACTOR, now))
            }
        }
    }

    /// Returns the file of the output of a task.
    fn output_path(&self, task_id: &Id) -> std::path::PathBuf {
        self.inner
            .config
            .state_dir
            .join("outputs")
            .join(format!("{}.json", task_id.as_str()))
    }
}

/// The refusal of a result whose claims do not match the records.
fn unrecorded(message: &str) -> RuntimeError {
    error(ReasonCode::InputAmbiguous, message)
}

/// Returns whether an attempt in this state has ended.
fn closed_state(state: ActionState) -> bool {
    matches!(
        state,
        ActionState::Succeeded
            | ActionState::Failed
            | ActionState::KnownNoEffect
            | ActionState::Denied
            | ActionState::Cancelled
    )
}

/// Sums the tokens that the reservations of the task's inference requests have settled.
fn settled_tokens_in(tx: &Tx<'_>, task: &TaskRun) -> Result<u64, task_runtime_store::StoreError> {
    let mut total = 0u64;
    for state in [
        InferenceState::Reserved,
        InferenceState::Unknown,
        InferenceState::Settled,
    ] {
        for row in tx.list_inference_in_state(state)? {
            if row.task_id != task.task_id {
                continue;
            }
            if let Some(reservation) = tx.get_reservation(&row.reservation_id)? {
                total = total.saturating_add(reservation.settled.get(TOKEN_UNIT));
            }
        }
    }
    Ok(total)
}

/// Returns the bridge result of a proposal. The approval identifier is named when the attempt
/// waits for approval.
fn proposal_result(intent: &ActionIntent) -> Value {
    let approval = (intent.state == ActionState::ApprovalPending)
        .then(|| approval_id_for(&intent.attempt_id).as_str().to_owned());
    json!({
        "action_id": intent.action_id.as_str(),
        "attempt_id": intent.attempt_id.as_str(),
        "state": intent.state,
        "approval_id": approval,
    })
}

/// Returns the object of a context reference version.
fn context_ref_object(context_ref_id: &Id, version: u64) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(
        ObjectKind::ContextRefs,
        vec![
            KeyPart::Text(context_ref_id.as_str().to_owned()),
            KeyPart::Integer(version),
        ],
    )
}
