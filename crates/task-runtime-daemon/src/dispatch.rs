//! The dispatch of one local API call to the runtime, and the JSON form of each answer.
//!
//! The daemon passes the principal that the kernel names for the peer. Every runtime call checks
//! the role map again, so this module adds no authority of its own: it only maps the parameters
//! of a call to the runtime types, and the runtime records to JSON.

use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;
use task_runtime_core::base64;
use task_runtime_core::budget::Settlement;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::local_api::{Call, CredentialAlgorithm, ProvenancePath, RecordedOutcome};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::state::action::ActionOutcome;
use task_runtime_runtime::coordinator::CredentialAcceptance;
use task_runtime_runtime::error::{error, from_reason};
use task_runtime_runtime::export::{ExportOptions, RedactionClass};
use task_runtime_runtime::inspect::{PeerView, PendingApproval, TaskInspection};
use task_runtime_runtime::profiles::{ProfileDetail, ProfileSummary, ProvenanceChoice};
use task_runtime_runtime::recovery::RecoveryReport;
use task_runtime_runtime::runtime::{Principal, Runtime};
use task_runtime_runtime::tasks::{CreateTaskRequest, GrantRequest};
use task_runtime_store::{CredentialRecord, CredentialState, KeyAlgorithm, QuarantineRow};

/// Converts a record to JSON. A record that does not convert is an ambiguous answer.
fn to_json<T: Serialize>(value: &T) -> Result<Value, RuntimeError> {
    serde_json::to_value(value).map_err(|_| from_reason(ReasonCode::InputAmbiguous))
}

fn outcome_name(outcome: ActionOutcome) -> &'static str {
    match outcome {
        ActionOutcome::Succeeded => "succeeded",
        ActionOutcome::Failed => "failed",
        ActionOutcome::KnownNoEffect => "known_no_effect",
    }
}

fn peer_json(peer: &PeerView) -> Value {
    json!({
        "uid": peer.uid,
        "roles": peer.roles,
        "org_ids": peer.org_ids,
    })
}

fn quarantine_json(row: &QuarantineRow) -> Value {
    json!({
        "quarantine_id": row.quarantine_id,
        "org_id": row.org_id,
        "task_id": row.task_id,
        "reason": row.reason.to_string(),
        "restore_epoch": row.restore_epoch,
        "run_epoch": row.run_epoch,
        "created_at": row.created_at,
        "cleared_at": row.cleared_at,
        "cleared_by": row.cleared_by,
    })
}

fn inspection_json(inspection: &TaskInspection) -> Result<Value, RuntimeError> {
    Ok(json!({
        "task": to_json(&inspection.task)?,
        "attempts": to_json(&inspection.attempts)?,
        "grants": to_json(&inspection.grants)?,
        "open_quarantines": inspection
            .open_quarantines
            .iter()
            .map(quarantine_json)
            .collect::<Vec<_>>(),
    }))
}

fn pending_json(pending: &PendingApproval) -> Value {
    json!({
        "approval_id": pending.approval_id,
        "task_id": pending.task_id,
        "action_id": pending.action_id,
        "attempt_id": pending.attempt_id,
        "method": pending.method,
        "normalized_target": pending.normalized_target,
        "created_at": pending.created_at,
        "expires_at": pending.expires_at,
    })
}

fn recovery_json(report: &RecoveryReport) -> Value {
    json!({
        "closed": report.closed,
        "quarantined": report.quarantined,
        "paused": report.paused,
        "resolved": report
            .resolved
            .iter()
            .map(|(action_id, outcome)| json!({
                "action_id": action_id,
                "outcome": outcome_name(*outcome),
            }))
            .collect::<Vec<_>>(),
        "manual": report.manual,
        "cancelled": report.cancelled,
    })
}

fn summary_json(summary: &ProfileSummary) -> Result<Value, RuntimeError> {
    Ok(json!({
        "workflow_id": summary.workflow_id,
        "profile_id": summary.profile_id,
        "profile_version": summary.profile_version,
        "stored": summary.stored,
        "current": to_json(&summary.current)?,
    }))
}

fn detail_json(detail: &ProfileDetail) -> Result<Value, RuntimeError> {
    Ok(json!({
        "profile": to_json(&detail.profile)?,
        "acceptances": to_json(&detail.acceptances)?,
        "current": to_json(&detail.current)?,
    }))
}

/// Runs one call for the principal, and returns the JSON result of the call.
///
/// A start or a resume leaves the run loop of the task running inside the daemon, and the answer
/// holds the task as it is stored after the call.
pub async fn handle(
    runtime: &Runtime,
    principal: &Principal,
    call: Call,
) -> Result<Value, RuntimeError> {
    match call {
        Call::OrgApply(x) => runtime.org_apply(principal, x).await,
        Call::OrgShow(x) => runtime.org_inspect(principal, x, false).await,
        Call::OrgSnapshot(x) => runtime.org_inspect(principal, x, true).await,
        Call::OrgClear(x) => runtime.org_clear(principal, x).await,
        Call::OrgApprove(x) => runtime.org_approve(principal, x).await,
        Call::McpOpen(x) => {
            runtime
                .mcp_open_for(principal, &x.grant_id, x.holder_uid)
                .await
        }
        Call::McpList(x) => runtime.mcp_list(principal, &x.mcp_channel_handle),
        Call::McpCancel(x) => {
            runtime.mcp_cancel(principal, &x.mcp_channel_handle).await?;
            Ok(json!({}))
        }
        Call::McpCall(x) => {
            runtime
                .mcp_call(
                    principal,
                    &x.mcp_channel_handle,
                    &x.service,
                    &x.tool,
                    Some(&task_runtime_core::strict_json::to_vec(&x.arguments)),
                )
                .await
        }
        Call::Health(_) => {
            runtime.peer(principal).await?;
            Ok(json!({"serving": true}))
        }
        Call::Status(_) => {
            let status = runtime.status(principal).await?;
            Ok(json!({
                "software_version": status.software_version,
                "database_epoch": status.database_epoch,
                "restore_pending": status.restore_pending,
                "peer": peer_json(&status.peer),
            }))
        }
        Call::ProfileAccept(params) => {
            let provenance = match params.provenance {
                ProvenancePath::Administrator => ProvenanceChoice::Administrator,
                ProvenancePath::Publisher => ProvenanceChoice::Publisher,
            };
            let decision = runtime
                .accept_profile_as(
                    principal,
                    &params.profile_id,
                    &params.profile_version,
                    provenance,
                    &params.idempotency_key,
                )
                .await?;
            to_json(&decision)
        }
        Call::ProfileWithdraw(params) => {
            let decision = runtime
                .withdraw_profile_as(
                    principal,
                    &params.profile_id,
                    &params.profile_version,
                    &params.idempotency_key,
                )
                .await?;
            to_json(&decision)
        }
        Call::ProfileList(_) => {
            let profiles = runtime.list_profiles(principal).await?;
            let list = profiles
                .iter()
                .map(summary_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!({ "profiles": list }))
        }
        Call::ProfileShow(params) => {
            let detail = runtime
                .show_profile(principal, &params.profile_id, &params.profile_version)
                .await?;
            detail_json(&detail)
        }
        Call::TaskCreate(params) => {
            let request = CreateTaskRequest {
                task_id: params.task_id,
                org_id: params.org_id,
                workflow_id: params.workflow_id,
                workflow_version: params.workflow_version,
                input: params.input_json.into_bytes(),
                context_refs: params.context_refs,
                trigger_kind: params.trigger_kind,
                trigger_ref: params.trigger_ref,
                retention_class: params.retention_class,
                external_refs: params.external_refs,
            };
            let task = runtime.create_task(principal, request).await?;
            to_json(&task)
        }
        Call::TaskGrant(params) => {
            let task_id = params.task_id.clone();
            let request = GrantRequest {
                org_unit_id: params.org_unit_id,
                grant_id: params.grant_id,
                grant_version: params.grant_version,
                org_id: params.org_id,
                task_id: params.task_id,
                subject: params.subject,
                audience: params.audience,
                actions: params.actions,
                targets: params.targets,
                context_limits: params.context_limits,
                budget_limits: params.budget_limits,
                required_approval_class: params.required_approval_class,
                not_before: params.not_before,
                expires_at: params.expires_at,
                delegation: params.delegation,
            };
            let grant = runtime.issue_grant(principal, &task_id, request).await?;
            to_json(&grant)
        }
        Call::TaskRevoke(params) => {
            let task = runtime
                .revoke_grant(principal, &params.task_id, &params.grant_id)
                .await?;
            to_json(&task)
        }
        Call::TaskStart(params) => {
            let started = runtime.start_task(principal, &params.task_id).await?;
            to_json(&started.task)
        }
        Call::TaskResume(params) => {
            let started = runtime.resume_task(principal, &params.task_id).await?;
            to_json(&started.task)
        }
        Call::TaskCancel(params) => {
            let task = runtime.cancel_task(principal, &params.task_id).await?;
            to_json(&task)
        }
        Call::TaskList(params) => {
            let tasks = runtime.list_tasks(principal, &params.org_id).await?;
            Ok(json!({ "tasks": to_json(&tasks)? }))
        }
        Call::TaskShow(params) => {
            let inspection = runtime.inspect_task(principal, &params.task_id).await?;
            inspection_json(&inspection)
        }
        Call::ApprovalList(params) => {
            let pending = runtime
                .list_approval_requests(principal, &params.org_id)
                .await?;
            Ok(json!({
                "approvals": pending.iter().map(pending_json).collect::<Vec<_>>(),
            }))
        }
        Call::ApprovalShow(params) => {
            let view = runtime
                .get_approval_request(principal, &params.approval_id)
                .await?;
            let mut response = json!({
                "approval_id": view.approval_id,
                "nonce": view.nonce,
                "stale_inspection": view.stale_inspection,
                "inspection_digest": view.inspection_digest,
                "inspector_version": view.inspector_version,
                "payload_truncated": view.payload_truncated,
                "inspection_warnings": view.inspection_warnings,
                "entropy_milli_bits": view.entropy_milli_bits,
                "cloud_approval_eligible": view.cloud_approval_eligible,
                "taint_classes": view.taint_classes,
                "taint_set_digest": view.taint_set_digest,
                "defense_policy_digest": view.defense_policy_digest,
                "core": to_json(&view.core)?,
                "core_digest": view.core_digest.to_string(),
            });
            if let Some(details) = view.mcp {
                response.as_object_mut().unwrap().extend(details);
            }
            Ok(response)
        }
        Call::ApprovalApprove(params) => {
            let approval = runtime
                .submit_approval(
                    principal,
                    &params.approval_id,
                    &params.nonce,
                    &params.idempotency_key,
                )
                .await?;
            to_json(&approval)
        }
        Call::ApprovalDeny(params) => {
            let approval = runtime
                .deny_approval(principal, &params.approval_id, &params.nonce)
                .await?;
            to_json(&approval)
        }
        Call::AuthorityEvaluate(params) => {
            let evaluation = runtime
                .evaluate_as(
                    principal,
                    &params.task_id,
                    &params.proposal,
                    &params.adapter_id,
                )
                .await?;
            Ok(json!({
                "policy_rule_ref": evaluation.policy_rule_ref,
                "grant": to_json(&evaluation.grant)?,
                "rule": to_json(&evaluation.rule)?,
                "core": to_json(&evaluation.core)?,
                "approval_required": evaluation.not_required.is_none(),
                "not_required": to_json(&evaluation.not_required)?,
            }))
        }
        Call::AuthorityBinding(params) => {
            let binding = runtime
                .inspect_binding(principal, &params.task_id, &params.action_id)
                .await?;
            to_json(&binding)
        }
        Call::ReconcileQuery(params) => {
            let attempt = runtime.query_target(principal, &params.action_id).await?;
            to_json(&attempt)
        }
        Call::ReconcileRecord(params) => {
            let outcome = match params.outcome {
                RecordedOutcome::Succeeded => ActionOutcome::Succeeded,
                RecordedOutcome::Failed => ActionOutcome::Failed,
            };
            let receipt = runtime
                .record_reconciliation(principal, &params.action_id, outcome, &params.evidence_ref)
                .await?;
            to_json(&receipt)
        }
        Call::ReconcileRelease(params) => {
            let settlement = match params.usage {
                Some(usage) => Settlement::Known(usage),
                None => Settlement::Unknown,
            };
            let receipt = runtime
                .release_known_no_effect(principal, &params.action_id, settlement)
                .await?;
            to_json(&receipt)
        }
        Call::ReconcileClearQuarantine(params) => {
            runtime
                .clear_restore_quarantine(principal, &params.task_id)
                .await?;
            Ok(json!({ "task_id": params.task_id, "cleared": true }))
        }
        Call::Recover(_) => {
            let report = runtime.recover_as(principal).await?;
            Ok(recovery_json(&report))
        }
        Call::EvidenceExport(params) => {
            let bundle = runtime
                .export_evidence(
                    principal,
                    &params.task_id,
                    &params.name,
                    ExportOptions {
                        redaction_class: RedactionClass::Default,
                        sign_with: params.sign_with,
                    },
                )
                .await?;
            Ok(json!({
                "path": bundle.path.to_string_lossy(),
                "manifest": to_json(&bundle.manifest)?,
            }))
        }
        Call::Backup(params) => {
            let dest = Path::new(&params.dest);
            if !dest.is_absolute() {
                return Err(error(
                    ReasonCode::InputAmbiguous,
                    "the backup destination is not absolute",
                ));
            }
            let manifest = runtime.backup(principal, dest).await?;
            Ok(json!({
                "path": params.dest,
                "manifest": to_json(&manifest)?,
            }))
        }
        Call::RestoreBegin(_) => {
            let report = runtime.begin_restore(principal).await?;
            Ok(json!({
                "restore_epoch": report.restore_epoch,
                "quarantined": report.quarantined,
                "expired_approvals": report.expired_approvals,
                "recovery": recovery_json(&report.recovery),
            }))
        }
        Call::CoordinatorStatus(_) => {
            let status = runtime.coordinator()?.status(principal).await?;
            Ok(json!({
                "cursor": status.cursor,
                "credentials": status.credentials,
            }))
        }
        Call::CoordinatorPoll(_) => {
            let report = runtime.coordinator()?.poll_once(principal).await?;
            Ok(json!({
                "cursor": report.cursor,
                "imported": report.imported,
                "applied": report.applied,
                "rejected": report.rejected,
                "poll_after_seconds": report.poll_after_seconds,
            }))
        }
        Call::CoordinatorCredentialsList(_) => {
            let list = runtime.coordinator()?.list_credentials(principal).await?;
            let items: Vec<Value> = list.iter().map(credential_json).collect();
            Ok(json!({ "credentials": items }))
        }
        Call::CoordinatorCredentialsAccept(params) => {
            let public_key = base64::url_decode(&params.public_key).map_err(from_reason)?;
            let acceptance = CredentialAcceptance {
                credential_id: params.credential_id,
                identity_source: params.identity_source,
                person_subject: params.person_subject,
                key_algorithm: match params.key_algorithm {
                    CredentialAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
                    CredentialAlgorithm::Es256 => KeyAlgorithm::Es256,
                },
                public_key,
                rp_id: params.rp_id,
                origin: params.origin,
            };
            let record = runtime
                .coordinator()?
                .accept_credential(principal, &acceptance)
                .await?;
            Ok(credential_json(&record))
        }
        Call::CoordinatorCredentialsWithdraw(params) => {
            let record = runtime
                .coordinator()?
                .withdraw_credential(principal, &params.credential_id)
                .await?;
            Ok(credential_json(&record))
        }
    }
}

/// The JSON form of one stored coordinator credential. The public key is not part of it.
fn credential_json(record: &CredentialRecord) -> Value {
    let state = match record.state {
        CredentialState::Accepted => "accepted",
        CredentialState::Withdrawn => "withdrawn",
    };
    json!({
        "credential_id": record.credential_id,
        "identity_source": record.identity_source,
        "person_subject": record.person_subject,
        "accepted_by_subject": record.accepted_by_subject,
        "key_algorithm": record.key_algorithm.as_str(),
        "sign_count": record.sign_count,
        "state": state,
        "accepted_at": record.accepted_at.to_string(),
        "withdrawn_at": record.withdrawn_at.map(|at| at.to_string()),
    })
}
