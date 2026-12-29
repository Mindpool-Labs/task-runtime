//! Proposals: the evaluation of a proposed action, the attempt that records it, and the approval
//! request that a required rule opens.

use crate::bridge::valid_id;
use crate::error::{error, from_reason};
use crate::ids::{mint, nonce};
use crate::runtime::{chain, task_object, Runtime};
use crate::tasks::insert_policy_if_absent;
use serde_json::{json, Value};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState, ClaimScope};
use task_runtime_core::records::approval::ApprovalRecordRef;
use task_runtime_core::records::policy::ApprovalClass;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::records::BoundedValue;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::state::{
    action_transition, task_transition, ActionEvent, TaskEvent, TaskState,
};
use task_runtime_store::{
    ApprovalRequest, EvidenceEntry, KeyPart, ObjectKind, ObjectRef, StoreError, Tx,
};

/// The prefix of an approval identifier.
const APPROVAL_PREFIX: &str = "apr";

/// Returns the approval identifier of an attempt. It is the attempt's identifier with the approval
/// prefix, so the approver and the bridge find the request from the attempt they hold.
pub fn approval_id_for(attempt_id: &Id) -> Id {
    let hex = attempt_id
        .as_str()
        .split_once('_')
        .map(|(_, hex)| hex)
        .unwrap_or_default();
    Id::parse(&format!("{APPROVAL_PREFIX}_{hex}"))
        .expect("an attempt identifier carries 32 hex characters")
}

/// Returns the digest of an API request: the canonical bytes of the method, its parameters, and the
/// domain `task-runtime.api-request`.
pub(crate) fn request_digest(method: &str, params: Value) -> Result<Digest, RuntimeError> {
    let value = json!({
        "domain": "task-runtime.api-request",
        "method": method,
        "params": params,
    });
    canonical::bytes(&value)
        .map(|bytes| Digest::sha256(&bytes))
        .map_err(from_reason)
}

/// Returns the object of an attempt row.
pub(crate) fn attempt_object(action_id: &Id, attempt_id: &Id) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(
        ObjectKind::Actions,
        vec![
            KeyPart::Text(action_id.as_str().to_owned()),
            KeyPart::Text(attempt_id.as_str().to_owned()),
        ],
    )
}

/// Returns the refusal of a proposal on a task that is not running at the epoch.
pub(crate) fn not_running(task: &TaskRun) -> RuntimeError {
    let mut refusal = error(
        ReasonCode::StaleStateVersion,
        "the task is not running at this epoch",
    );
    refusal.state = Some(format!("{:?}", task.state));
    refusal.state_version = Some(task.state_version);
    refusal
}

/// Records one refused proposal. The entry names the request and its refusal, and changes no row.
fn record_denial(
    tx: &mut Tx<'_>,
    task: &TaskRun,
    key: &str,
    digest: Digest,
    refusal: ReasonCode,
    now: task_runtime_core::instant::Instant,
) -> Result<(), StoreError> {
    let actor = format!("bridge:{}", task.task_id.as_str());
    tx.evidence_append(&EvidenceEntry {
        kind: "propose.request-denied".to_owned(),
        object: ObjectRef::new(
            ObjectKind::DeniedRequest,
            vec![
                KeyPart::Text("propose_action".to_owned()),
                KeyPart::Text(actor.clone()),
                KeyPart::Text(key.to_owned()),
            ],
        )?,
        object_version: 0,
        object_digest: digest,
        actor,
        reason: Some(refusal.to_string()),
        at: now,
        details: None,
    })?;
    Ok(())
}

impl Runtime {
    /// Proposes an action for a running task, on behalf of its harness.
    ///
    /// The task must be running at `run_epoch`, and it must have no open action. The authority
    /// is evaluated first. A refusal writes no action row and records one `denied_request` entry.
    /// An accepted proposal is recorded as `Proposed`. A rule that needs approval then waits in
    /// `ApprovalPending`, with one approval request, and pauses the task. Any other rule moves the
    /// attempt to `Ready`.
    pub async fn propose_action(
        &self,
        task_id: &Id,
        run_epoch: u64,
        raw: Value,
        adapter_id: &str,
        request_idempotency_key: &str,
    ) -> Result<ActionIntent, RuntimeError> {
        self.propose_bound(
            task_id,
            run_epoch,
            raw,
            adapter_id,
            request_idempotency_key,
            None,
            None,
        )
        .await
    }
    /// Propose using only the grant held by this authenticated channel.
    pub async fn propose_delegated(
        &self,
        c: &crate::delegation::GrantChannel,
        run_epoch: u64,
        raw: Value,
        adapter: &str,
        key: &str,
    ) -> Result<ActionIntent, RuntimeError> {
        let g = self.pinned(c)?;
        self.propose_bound(&g.task_id, run_epoch, raw, adapter, key, Some(c), None)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn propose_bound(
        &self,
        task_id: &Id,
        run_epoch: u64,
        raw: Value,
        adapter_id: &str,
        request_idempotency_key: &str,
        channel: Option<&crate::delegation::GrantChannel>,
        mcp: Option<crate::mcp::Proposal>,
    ) -> Result<ActionIntent, RuntimeError> {
        self.refuse_while_restoring()?;
        if (adapter_id == task_runtime_core::mcp::ADAPTER) != mcp.is_some() {
            return Err(from_reason(ReasonCode::GrantMissing));
        }
        if !valid_id(request_idempotency_key) {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the request identifier is not valid",
            ));
        }
        self.read(|tx| tx.require_task_execution(task_id))?;
        let task = self.load_task(task_id)?;
        let proposal = request_digest(
            "propose_action",
            json!({"adapter_id": adapter_id, "action": raw.clone()}),
        )?;
        let stored = self.read(|tx| tx.list_actions(task_id))?;
        if let Some(attempt) = stored
            .into_iter()
            .find(|attempt| attempt.request_idempotency_key == request_idempotency_key)
        {
            return if attempt.request_digest == proposal
                && match channel {
                    Some(c) => attempt.grant_ref.id == c.grant_id && attempt.subject == c.subject,
                    None => self.load_grant(&attempt.grant_ref.id)?.lineage.is_none(),
                } {
                Ok(attempt)
            } else {
                Err(from_reason(ReasonCode::IdempotencyConflict))
            };
        }
        if task.state != TaskState::Running || task.run_epoch != run_epoch {
            return Err(not_running(&task));
        }
        if task.active_action_id.is_some() {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the task has an open action",
            ));
        }
        let action_id = mint("act").map_err(from_reason)?;
        let attempt_id = mint("att").map_err(from_reason)?;
        let operation_id = mint("op").map_err(from_reason)?;
        let now = self.time()?.instant;
        let evaluation = match self
            .evaluate_bound(&task, &raw, adapter_id, &action_id, &operation_id, channel)
            .await
        {
            Ok(evaluation) => evaluation,
            Err(refusal) => {
                let code = refusal.reason_code;
                self.immediate(|tx| {
                    record_denial(
                        tx,
                        &task,
                        request_idempotency_key,
                        proposal.clone(),
                        code,
                        now,
                    )
                })?;
                return Err(refusal);
            }
        };
        let required = evaluation.rule.approval == ApprovalClass::Required;
        let proposed = ActionIntent {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            action_id: action_id.clone(),
            attempt_id: attempt_id.clone(),
            operation_id: operation_id.clone(),
            org_id: task.org_id.clone(),
            task_id: task.task_id.clone(),
            run_epoch: task.run_epoch,
            execution_profile_ref: task
                .execution_profile_ref
                .clone()
                .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no profile"))?,
            execution_profile_acceptance_ref: task
                .execution_profile_acceptance_ref
                .clone()
                .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the task has no acceptance"))?,
            adapter_id: adapter_id.to_owned(),
            adapter_version: evaluation.core.adapter.version.clone(),
            action_schema_version: evaluation.resolved.action_schema_version,
            method: evaluation.resolved.method.clone(),
            normalized_target: evaluation.resolved.normalized_target.clone(),
            canonical_parameters: BoundedValue::new(Value::Object(
                evaluation.resolved.parameters.clone(),
            ))
            .map_err(from_reason)?,
            approval_binding_digest: match &evaluation.not_required {
                Some(binding) => binding.digest().map_err(from_reason)?,
                None => evaluation.core.digest().map_err(from_reason)?,
            },
            context_digest: evaluation.core.context.digest.clone(),
            subject: evaluation.grant.subject.clone(),
            audience: adapter_id.to_owned(),
            grant_ref: ApprovalRecordRef {
                id: evaluation.grant.grant_id.clone(),
                version: evaluation.grant.grant_version,
                digest: evaluation.grant.grant_digest.clone(),
            },
            policy_ref: ApprovalRecordRef {
                id: evaluation.policy.policy_id.clone(),
                version: evaluation.policy.policy_version,
                digest: evaluation.policy.policy_digest.clone(),
            },
            approval_ref: None,
            claim_id: mint("clm").map_err(from_reason)?,
            claim_scope: ClaimScope {
                org_id: task.org_id.clone(),
                task_id: task.task_id.clone(),
                operation_id: operation_id.clone(),
            },
            budget_reservation_id: mint("rsv").map_err(from_reason)?,
            budget_mode: evaluation.budget.mode,
            dispatch_authority_snapshot: None,
            state: ActionState::Proposed,
            intent_recorded_at: now,
            dispatch_started_at: None,
            expires_at: now.plus_seconds(self.inner.config.max_action_lifetime_seconds),
            request_idempotency_key: request_idempotency_key.to_owned(),
            request_digest: proposal,
        };
        if adapter_id == task_runtime_core::motion::EDGE_MOTION_ADAPTER {
            self.motion_preflight(&task, &proposed).await?;
        }
        let mut pending = proposed.clone();
        let next_state = if required {
            action_transition(ActionState::Proposed, &ActionEvent::NeedApproval)
        } else {
            action_transition(ActionState::Proposed, &ActionEvent::PolicyNoApproval)
        };
        pending.state = next_state.map_err(from_reason)?;
        let approval_id = approval_id_for(&attempt_id);
        let request = ApprovalRequest {
            approval_id: approval_id.clone(),
            org_id: task.org_id.clone(),
            task_id: task.task_id.clone(),
            action_id: action_id.clone(),
            attempt_id: attempt_id.clone(),
            nonce: mcp
                .as_ref()
                .map(|p| p.binding.approval_nonce.clone())
                .unwrap_or_else(nonce),
            created_at: now,
        };
        let mut next = task.clone();
        next.active_action_id = Some(action_id.clone());
        next.state = if required {
            task_transition(task.state, &TaskEvent::ApprovalRequired).map_err(from_reason)?
        } else {
            task.state
        };
        next.state_version = task.state_version + 1;
        next.updated_at = now;
        let actor = format!("bridge:{}", task.task_id.as_str());
        let _handoff = if let Some(p) = &mcp {
            let guard = self.handoff(task_id).lock_owned().await;
            if !self.inner.gateway.active(&p.generation) {
                return Err(from_reason(ReasonCode::GrantRevoked));
            }
            Some(guard)
        } else {
            None
        };
        let sealed = mcp
            .map(|p| p.seal(&self.inner.gateway, &attempt_id))
            .transpose()?;
        #[cfg(test)]
        crate::containment_races::before_write().await;
        self.immediate(|tx| {
            tx.require_task_execution(task_id)?;
            if let Some((e, c)) = &sealed {
                tx.insert_mcp(e, c)?;
            }
            insert_policy_if_absent(tx, &evaluation.policy, &actor, now)?;
            tx.insert_action(&proposed)?;
            evaluation.inspection.pin(
                self,
                &evaluation.core,
                tx,
                &proposed,
                required.then_some(&approval_id),
            )?;
            if let Some(binding) = &evaluation.not_required {
                tx.pin_org_binding(&proposed, binding)?;
            }
            if required {
                tx.insert_approval_request(&request)?;
                chain(
                    tx,
                    "approval-request.inserted",
                    ObjectRef::new(
                        ObjectKind::ApprovalRequests,
                        vec![KeyPart::Text(approval_id.as_str().to_owned())],
                    )?,
                    &actor,
                    None,
                    now,
                    None,
                )?;
            }
            tx.update_action(&pending, 0)?;
            chain(
                tx,
                "action.proposed",
                attempt_object(&action_id, &attempt_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            tx.update_task(&next, task.state_version)?;
            chain(
                tx,
                "task.updated",
                task_object(&task.task_id)?,
                &actor,
                None,
                now,
                None,
            )
        })?;
        Ok(pending)
    }
}
