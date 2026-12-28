//! Operation without a dependency: fail-closed reads, offline work, restore, and the absence of
//! secrets and payloads from what the runtime writes.

use super::super::harness::*;
use super::super::{ensure, refused, same, Ctx, Outcome};
use crate::verifier::report::AxisResult;
use crate::verifier::{verify, VerifierInputs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use task_runtime_adapters::fakes::inference::FakeInference;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::{InferenceAdapter, Message, MessageRole, TargetStatus};
use task_runtime_core::error::RuntimeError;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::OutcomeState;
use task_runtime_core::records::approval::ApprovalState;
use task_runtime_core::state::{ActionOutcome, TaskState};
use task_runtime_runtime::actions::approval_id_for;
use task_runtime_runtime::backup::verify_backup;
use task_runtime_runtime::export::{ExportOptions, RedactionClass};
use task_runtime_runtime::inference::BridgeInferenceRequest;
use task_runtime_runtime::restore::restore_state;

fn code<T: std::fmt::Debug>(
    result: Result<T, RuntimeError>,
    what: &str,
) -> Result<ReasonCode, String> {
    match result {
        Ok(value) => Err(format!("{what}: expected a refusal, got {value:?}")),
        Err(error) => Ok(error.reason_code),
    }
}

/// Fails unless no send reached the target and the attempt holds no marker.
fn nothing_sent(h: &Harness, attempt: &ActionIntent, what: &str) -> Outcome {
    same(h.target.sent(), 0, &format!("{what}: sends"))?;
    same(
        h.attempt(&attempt.action_id).dispatch_started_at,
        None,
        &format!("{what}: the marker"),
    )?;
    Ok(String::new())
}

fn inputs(fixtures: &Fixtures, trust: bool) -> VerifierInputs {
    VerifierInputs {
        evaluation_time: at(NOW),
        trust_store: trust.then(|| fixtures.path("trust/keys.toml")),
        status_history: Some(fixtures.path("trust/status-history.json")),
        verifier_policy: None,
        expected_head: None,
    }
}

fn export_options(sign: bool) -> ExportOptions {
    ExportOptions {
        redaction_class: RedactionClass::Default,
        sign_with: sign.then(|| "audit-key-1".to_owned()),
    }
}

/// Every regular file below `dir`, with its bytes.
fn files_below(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                if let Ok(bytes) = std::fs::read(&path) {
                    found.push((path, bytes));
                }
            }
        }
    }
    found
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// CONF-015: an unavailable identity, revocation, policy, secret, profile evidence, lifecycle, or
/// target-status source refuses the work and sends nothing.
pub async fn conf_015(ctx: Arc<Ctx>) -> Outcome {
    let mut seen = Vec::new();

    // Identity: no task is created and no approval is accepted.
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let proposed = h
        .propose(1, 42, "p-1")
        .await
        .map_err(|e| format!("{e:?}"))?;
    let blind = h.restart_on(Parts {
        identity: Arc::new(Unavailable),
        ..h.parts.clone()
    });
    let reason = code(
        blind
            .create_task(&principal(ISSUER), ctx.fixtures.create_request(2))
            .await,
        "a create without the identity source",
    )?;
    seen.push(format!("identity {reason:?}"));
    ensure(h.task(&task_id(2)).is_none(), "no task is stored")?;
    let approval = approval_id_for(&proposed.attempt_id);
    code(
        blind
            .submit_approval(
                &principal(APPROVER),
                &approval,
                &h.nonce_of(&proposed),
                "s-1",
            )
            .await,
        "an approval without the identity source",
    )?;
    same(
        h.attempt(&proposed.action_id).state,
        ActionState::ApprovalPending,
        "the attempt without the identity source",
    )?;

    // Revocation, policy, and secrets: the dispatch is refused before any send.
    for (name, swap) in [
        ("revocation", 0_u8),
        ("policy", 1),
        ("secrets", 2),
        ("revoked grant", 3),
    ] {
        let flag = Arc::new(AtomicBool::new(false));
        let h = Harness::build(
            &ctx.fixtures,
            Setup {
                revoke_flag: Some(Arc::clone(&flag)),
                ..Setup::default()
            },
        );
        let _run = h.started(3).await;
        let attempt = h.approved(3, 42, "").await;
        let runtime = match swap {
            0 => h.restart_on(Parts {
                revocation: Arc::new(Unavailable),
                ..h.parts.clone()
            }),
            1 => h.restart_on(Parts {
                policy: Arc::new(Unavailable),
                ..h.parts.clone()
            }),
            2 => {
                h.secrets.fail_resolves(true);
                h.runtime.clone()
            }
            _ => {
                flag.store(true, Ordering::SeqCst);
                h.runtime.clone()
            }
        };
        let result = runtime.dispatch(&attempt.task_id, &attempt.action_id).await;
        let reason = match result {
            // A credential that cannot be read is found after the intent, so the attempt closes
            // as known to have had no effect.
            Ok(receipt) if swap == 2 => {
                same(
                    receipt.outcome_state,
                    OutcomeState::KnownNoEffect,
                    "the receipt without the secret source",
                )?;
                receipt
                    .outcome_reason_code
                    .ok_or("the receipt names its reason")?
            }
            other => code(other, &format!("a dispatch without the {name} source"))?,
        };
        seen.push(format!("{name} {reason:?}"));
        same(h.target.sent(), 0, &format!("{name}: sends"))?;
        if swap != 2 {
            nothing_sent(&h, &attempt, name)?;
        }
    }

    // Profile evidence and lifecycle: the run does not start, so no workspace starts.
    for (name, broken) in [("profile evidence", 0_u8), ("lifecycle", 1)] {
        let setup = if broken == 1 {
            Setup {
                lifecycle: Some(Arc::new(Unavailable)),
                ..Setup::default()
            }
        } else {
            Setup::default()
        };
        let h = Harness::build(&ctx.fixtures, setup);
        if broken == 0 {
            h.write_observations("{");
        }
        h.runtime
            .create_task(&principal(ISSUER), ctx.fixtures.create_request(4))
            .await
            .map_err(|e| format!("{e:?}"))?;
        h.runtime
            .issue_grant(&principal(ISSUER), &task_id(4), grant_request(4, 4))
            .await
            .map_err(|e| format!("{e:?}"))?;
        let reason = code(
            h.runtime
                .start_task(&principal(ISSUER), &task_id(4))
                .await
                .map(|started| started.task.state),
            &format!("a start without the {name} source"),
        )?;
        seen.push(format!("{name} {reason:?}"));
        let task = h.task(&task_id(4)).ok_or("the task is stored")?;
        ensure(
            task.state != TaskState::Running,
            &format!("the task does not run without the {name} source"),
        )?;
    }

    // Target status: the attempt stays in reconciliation and nothing is closed.
    let failing: Arc<dyn TargetStatus> = Arc::new(FailingStatus::default());
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            status: Some(failing),
            ..Setup::default()
        },
    );
    let _run = h.started(5).await;
    let attempt = h.approved(5, 42, "").await;
    h.target.set_script(Script::LostResponseAfterAccept);
    let _ = h.dispatch(&attempt).await;
    same(
        h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded,
        "the attempt after a lost answer",
    )?;
    let entries = h.evidence_kinds().len();
    let queried = h
        .runtime
        .query_target(&principal(RECONCILER), &attempt.action_id)
        .await
        .map_err(|e| format!("{e:?}"))?;
    same(
        queried.state,
        ActionState::ReconcileNeeded,
        "the attempt after a failed query",
    )?;
    same(
        h.evidence_kinds().len(),
        entries,
        "entries after a failed query",
    )?;
    let report = h.restart().recover().await.map_err(|e| format!("{e:?}"))?;
    ensure(report.resolved.is_empty(), "recovery resolves nothing")?;
    same(
        h.attempt(&attempt.action_id).state,
        ActionState::ReconcileNeeded,
        "the attempt after recovery",
    )?;
    same(
        seen.join(", ").as_str(),
        "identity DependencyUnavailable, revocation DependencyUnavailable, \
         policy DependencyUnavailable, secrets DependencyUnavailable, revoked grant GrantRevoked, \
         profile evidence InputAmbiguous, lifecycle DependencyUnavailable",
        "the refusal codes",
    )?;
    seen.push("target status leaves reconciliation".to_owned());
    Ok(seen.join(", "))
}

/// CONF-016: create, approve, dispatch, recover, export, and verify finish with in-process
/// adapters and local files only.
pub async fn conf_016(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    let receipt = h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(
        receipt.outcome_state,
        OutcomeState::Succeeded,
        "the dispatch",
    )?;
    let report = h.restart().recover().await.map_err(|e| format!("{e:?}"))?;
    ensure(
        report.manual.is_empty() && report.quarantined.is_empty(),
        "recovery after the dispatch needs no operator",
    )?;
    let mut details = Vec::new();
    for sign in [false, true] {
        let name = if sign { "signed-1" } else { "unsigned-1" };
        let bundle = h
            .runtime
            .export_evidence(&principal(AUDITOR), &task_id(1), name, export_options(sign))
            .await
            .map_err(|e| format!("the export {name}: {e:?}"))?;
        let verified = verify(&bundle.path, &inputs(&ctx.fixtures, sign));
        same(
            verified.exit_status,
            0,
            &format!("the verification of {name}"),
        )?;
        same(verified.chain.result, AxisResult::Valid, "the chain axis")?;
        same(verified.dispatches.len(), 1, "the dispatches of the bundle")?;
        if sign {
            same(
                verified.signature.result,
                AxisResult::Valid,
                "the signature axis",
            )?;
            same(
                verified.key_trust.result,
                AxisResult::Valid,
                "the key trust axis",
            )?;
        }
        details.push(name);
    }
    Ok(format!(
        "the task ran, recovered, and exported {} bundles that verify offline",
        details.len()
    ))
}

/// CONF-017: a restore of a backup taken before a recorded effect quarantines the task and expires
/// the approvals that were usable, until the target status reconciles the effect.
pub async fn conf_017(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    let parent = h.root().join("backups");
    std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
    let backup = parent.join("pending");
    h.runtime
        .backup(&principal(RUNTIME_ADMIN), &backup)
        .await
        .map_err(|e| format!("the backup: {e:?}"))?;
    verify_backup(&backup).map_err(|e| format!("the backup check: {e:?}"))?;
    h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    same(h.target.sent(), 1, "sends after the backup")?;

    let restored = h.root().join("restored");
    restore_state(&backup, &restored).map_err(|e| format!("the restore: {e:?}"))?;
    let (runtime, reader) = h.runtime_over(&restored);
    refused(
        runtime.dispatch(&task_id(1), &attempt.action_id).await,
        ReasonCode::QuarantinedRestore,
        "a dispatch before the restore begins",
    )?;
    let report = runtime
        .begin_restore(&principal(RUNTIME_ADMIN))
        .await
        .map_err(|e| format!("the restore begins: {e:?}"))?;
    let approval = approval_id_for(&attempt.attempt_id);
    same(
        &report.quarantined,
        &vec![task_id(1)],
        "the quarantined tasks",
    )?;
    same(
        &report.expired_approvals,
        &vec![approval.clone()],
        "the expired approvals",
    )?;
    ensure(
        report.recovery.closed.is_empty(),
        "nothing is closed as no effect",
    )?;
    same(
        &report.recovery.resolved,
        &vec![(attempt.action_id.clone(), ActionOutcome::Succeeded)],
        "the reconciled attempt",
    )?;
    same(h.target.sent(), 1, "sends after the restore")?;
    let stored = reader
        .read(|tx| tx.get_approval(&approval))
        .map_err(|e| format!("{e:?}"))?
        .ok_or("the approval is stored")?;
    same(
        stored.state,
        ApprovalState::Expired,
        "the approval of the backup",
    )?;
    let task = reader
        .read(|tx| tx.get_task(&task_id(1)))
        .map_err(|e| format!("{e:?}"))?
        .ok_or("the task is stored")?;
    same(task.state, TaskState::PausedDependency, "the restored task")?;
    refused(
        runtime.dispatch(&task_id(1), &attempt.action_id).await,
        ReasonCode::QuarantinedRestore,
        "the old attempt after restore",
    )?;
    same(h.target.sent(), 1, "sends after the refused dispatch")?;
    runtime
        .clear_restore_quarantine(&principal(RECONCILER), &task_id(1))
        .await
        .map_err(|e| format!("the quarantine clears: {e:?}"))?;
    let issuer = principal(ISSUER);
    refused(
        runtime.resume_task(&issuer, &task_id(1)).await.map(drop),
        ReasonCode::QuarantinedRestore,
        "resume after clearing the quarantine",
    )?;
    runtime
        .create_task(&issuer, ctx.fixtures.create_request(2))
        .await
        .map_err(|e| format!("create a fresh task: {e:?}"))?;
    runtime
        .issue_grant(&issuer, &task_id(2), grant_request(2, 2))
        .await
        .map_err(|e| format!("grant for fresh task: {e:?}"))?;
    let started = runtime
        .start_task(&issuer, &task_id(2))
        .await
        .map_err(|e| format!("start fresh task: {e:?}"))?;
    same(started.task.state, TaskState::Running, "the new task")?;
    let _lane = h.lanes.take_lane();
    let _run = started.run;
    same(h.target.sent(), 1, "sends after starting fresh work")?;
    Ok("Restore expired the approval and reconciled the effect without a second send. The old task remained fenced and a fresh task started.".to_owned())
}

/// CONF-020: no secret and no payload appears in the evidence, the state files, the refusals, or
/// the default evidence bundle.
pub async fn conf_020(ctx: Arc<Ctx>) -> Outcome {
    const PROMPT: &str = "payload-sentinel-prompt-4d2c";
    let answering: Arc<dyn InferenceAdapter> = Arc::new(FakeInference::new(
        "inference/local-1",
        "answered",
        3,
        4,
        false,
    ));
    let h = Harness::build(
        &ctx.fixtures,
        Setup {
            inference: Some(answering),
            ..Setup::default()
        },
    );
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    let nonce = h.nonce_of(&attempt);
    h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    let _running = h.started_with(2, inference_grant_request(2, 2, 1000)).await;
    h.runtime
        .request_inference(
            &task_id(2),
            1,
            BridgeInferenceRequest {
                messages: vec![Message {
                    role: MessageRole::User,
                    content: PROMPT.to_owned(),
                }],
                max_units: 256,
                max_prompt_units: 56,
            },
        )
        .await
        .map_err(|e| format!("{e:?}"))?;

    let mut refusals = Vec::new();
    h.secrets.fail_resolves(true);
    refusals.push(format!(
        "{:?}",
        h.runtime
            .export_evidence(
                &principal(AUDITOR),
                &task_id(1),
                "refused-1",
                export_options(true)
            )
            .await
    ));
    h.secrets.fail_resolves(false);
    let bundle = h
        .runtime
        .export_evidence(
            &principal(AUDITOR),
            &task_id(1),
            "default-1",
            export_options(true),
        )
        .await
        .map_err(|e| format!("the export: {e:?}"))?;
    let second = h
        .runtime
        .export_evidence(
            &principal(AUDITOR),
            &task_id(2),
            "default-2",
            export_options(false),
        )
        .await
        .map_err(|e| format!("the export: {e:?}"))?;

    let chain = format!(
        "{:?}",
        h.admin.evidence_walk(0).map_err(|e| format!("{e:?}"))?
    );
    let state = files_below(&h.state_dir);
    let mut bundles = files_below(&bundle.path);
    bundles.extend(files_below(&second.path));
    ensure(
        !state.is_empty() && !bundles.is_empty(),
        "the files are read",
    )?;
    for secret in [CREDENTIAL_VALUE, INFERENCE_VALUE, SEED_VALUE] {
        ensure(!chain.contains(secret), "a secret in the evidence chain")?;
        for (path, bytes) in state.iter().chain(bundles.iter()) {
            ensure(
                !contains(bytes, secret),
                &format!("a secret in {}", path.display()),
            )?;
        }
        ensure(
            refusals.iter().all(|text| !text.contains(secret)),
            "a secret in a refusal",
        )?;
    }
    ensure(!chain.contains(PROMPT), "the prompt in the evidence chain")?;
    for (path, bytes) in state.iter().chain(bundles.iter()) {
        ensure(
            !contains(bytes, PROMPT),
            &format!("the prompt in {}", path.display()),
        )?;
    }
    for (path, bytes) in &bundles {
        ensure(
            !contains(bytes, &nonce),
            &format!("a raw approval nonce in {}", path.display()),
        )?;
    }
    Ok(format!(
        "3 secrets, the prompt, and the approval nonce are absent from the chain, {} state files, {} bundle files, and the refusals",
        state.len(),
        bundles.len()
    ))
}
