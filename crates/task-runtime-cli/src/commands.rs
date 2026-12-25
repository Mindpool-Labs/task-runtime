//! The run of one command line: the request that each subcommand sends, the offline
//! subcommands, the output, and the exit status.
//!
//! | status | meaning |
//! |---|---|
//! | 0 | the call succeeded |
//! | 1 | the daemon refused the call |
//! | 2 | the command line or a local input file is not usable |
//! | 3 | the daemon cannot be reached, is not the expected user, or sent no valid answer |
//!
//! `evidence verify` exits with the status of the verifier report instead.

use crate::args::{
    ApprovalCommand, AuthorityCommand, BackupArgs, Cli, Command, CoordinatorCommand,
    EvidenceCommand, KeyAlgorithmArg, Outcome, ProfileCommand, Provenance, ReconcileCommand,
    RestoreCommand, TaskCommand, TriggerKind, VerifyArgs,
};
use crate::client::{Client, ClientError};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use task_runtime_conformance::verifier::report::{Axis, AxisResult, VerifierReport};
use task_runtime_conformance::verifier::{verify, Anchor, VerifierInputs};
use task_runtime_core::instant::Instant;
use task_runtime_core::local_api::{ResponseFrame, MAX_FRAME_BYTES};
use task_runtime_core::strict_json::{self, StrictMode};

/// The exit status of a call that succeeded.
pub const EXIT_OK: u8 = 0;
/// The exit status of a call that the daemon refused.
pub const EXIT_REFUSED: u8 = 1;
/// The exit status of an unusable command line or local input.
pub const EXIT_USAGE: u8 = 2;
/// The exit status of a daemon that cannot be reached.
pub const EXIT_UNREACHABLE: u8 = 3;

/// Opens a connection to the socket path.
pub type Connect<'a> = &'a dyn Fn(&Path) -> io::Result<UnixStream>;

/// What one subcommand does.
enum Plan {
    Export(crate::args::ExportArgs, Option<String>),
    Disclosure(PathBuf, PathBuf, Option<Anchor>),
    /// Sends one call to the daemon.
    Call(&'static str, Value),
    /// Verifies a bundle offline.
    Verify(VerifyArgs),
    /// Verifies a backup offline.
    BackupVerify(PathBuf),
    /// Copies a backup into a state directory offline.
    RestorePrepare(PathBuf, PathBuf),
}

/// A local input that cannot be used.
struct Usage(String);

/// Reads a local input file of at most [`MAX_FRAME_BYTES`]. The read stops one byte past the
/// bound, so a larger file is refused before it is held in full.
fn read_bytes(path: &Path) -> Result<Vec<u8>, Usage> {
    let cannot =
        |failure: io::Error| Usage(format!("{} cannot be read: {failure}", path.display()));
    let file = std::fs::File::open(path).map_err(cannot)?;
    let limit = u64::try_from(MAX_FRAME_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(cannot)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Usage(format!(
            "{} is larger than {MAX_FRAME_BYTES} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn read_text(path: &Path) -> Result<String, Usage> {
    String::from_utf8(read_bytes(path)?)
        .map_err(|_| Usage(format!("{} is not UTF-8 text", path.display())))
}

/// Reads a local JSON input through the strict JSON reader, so a duplicate member, a number out
/// of range, or a fraction is refused instead of changed on its way to the daemon.
fn read_json(path: &Path) -> Result<Value, Usage> {
    strict_json::from_slice(&read_bytes(path)?, StrictMode::NoFloats)
        .map_err(|_| Usage(format!("{} is not strict JSON", path.display())))
}

fn absolute(path: PathBuf) -> Result<PathBuf, Usage> {
    if path.is_absolute() {
        return Ok(path);
    }
    std::env::current_dir()
        .map(|dir| dir.join(path))
        .map_err(|failure| Usage(format!("the current directory is unknown: {failure}")))
}

fn trigger_name(kind: TriggerKind) -> &'static str {
    match kind {
        TriggerKind::Person => "person",
        TriggerKind::Event => "event",
        TriggerKind::Schedule => "schedule",
    }
}

fn plan(command: Command) -> Result<Plan, Usage> {
    use Plan::Call;
    Ok(match command {
        Command::OrgPolicy(crate::args::OrgPolicyCommand::Apply { file, sig }) => {
            let raw = read_text(&file)?;
            if raw.len() > task_runtime_core::org_policy::MAX_BYTES {
                return Err(Usage("policy exceeds 65536 bytes".into()));
            }
            Call(
                "org_policy.apply",
                json!({"bundle_json":raw,"signature":read_json(&sig)?}),
            )
        }
        Command::OrgPolicy(crate::args::OrgPolicyCommand::Show { org_id }) => {
            Call("org_policy.show", json!({"org_id":org_id}))
        }
        Command::OrgBudget(crate::args::OrgBudgetCommand::Status {
            org_id,
            unit,
            period,
        }) => Call(
            "org_budget.snapshot",
            json!({"org_id":org_id,"unit":unit,"period":period}),
        ),
        Command::Health => Call("health", json!({})),
        Command::Status => Call("status", json!({})),
        Command::Recover => Call("recover", json!({})),
        Command::Coordinator(command) => match command {
            CoordinatorCommand::Status => Call("coordinator.status", json!({})),
            CoordinatorCommand::Poll => Call("coordinator.poll", json!({})),
            CoordinatorCommand::ListCredentials => Call("coordinator.credentials.list", json!({})),
            CoordinatorCommand::AcceptCredential {
                credential_id,
                identity_source,
                person_subject,
                key_algorithm,
                public_key,
                rp_id,
                origin,
            } => Call(
                "coordinator.credentials.accept",
                json!({
                    "credential_id": credential_id,
                    "identity_source": identity_source,
                    "person_subject": person_subject,
                    "key_algorithm": match key_algorithm {
                        KeyAlgorithmArg::Ed25519 => "ed25519",
                        KeyAlgorithmArg::Es256 => "es256",
                    },
                    "public_key": public_key,
                    "rp_id": rp_id,
                    "origin": origin,
                }),
            ),
            CoordinatorCommand::WithdrawCredential { credential_id } => Call(
                "coordinator.credentials.withdraw",
                json!({"credential_id": credential_id}),
            ),
        },
        Command::Profile(command) => match command {
            ProfileCommand::List => Call("profile.list", json!({})),
            ProfileCommand::Show(profile) => Call(
                "profile.show",
                json!({"profile_id": profile.profile_id, "profile_version": profile.profile_version}),
            ),
            ProfileCommand::Accept {
                profile,
                provenance,
                key,
            } => Call(
                "profile.accept",
                json!({
                    "profile_id": profile.profile_id,
                    "profile_version": profile.profile_version,
                    "provenance": match provenance {
                        Provenance::Administrator => "administrator",
                        Provenance::Publisher => "publisher",
                    },
                    "idempotency_key": key,
                }),
            ),
            ProfileCommand::Withdraw { profile, key } => Call(
                "profile.withdraw",
                json!({
                    "profile_id": profile.profile_id,
                    "profile_version": profile.profile_version,
                    "idempotency_key": key,
                }),
            ),
        },
        Command::Task(command) => match command {
            TaskCommand::Create {
                task_id,
                org,
                workflow,
                workflow_version,
                input,
                context_refs,
                trigger_kind,
                trigger_ref,
                retention_class,
                coordinator,
                proposal_ref,
            } => {
                let context_refs = match context_refs {
                    Some(path) => read_json(&path)?,
                    None => json!([]),
                };
                let external_refs = match coordinator {
                    Some(coordinator_id) => json!([{
                        "kind": "coordinator",
                        "coordinator_id": coordinator_id,
                        "proposal_ref": proposal_ref,
                    }]),
                    None => json!([]),
                };
                Call(
                    "task.create",
                    json!({
                        "task_id": task_id,
                        "org_id": org,
                        "workflow_id": workflow,
                        "workflow_version": workflow_version,
                        "input_json": read_text(&input)?,
                        "context_refs": context_refs,
                        "trigger_kind": trigger_name(trigger_kind),
                        "trigger_ref": trigger_ref,
                        "retention_class": retention_class,
                        "external_refs": external_refs,
                    }),
                )
            }
            TaskCommand::Grant { file } => Call("task.grant", read_json(&file)?),
            TaskCommand::Revoke { task_id, grant_id } => Call(
                "task.revoke",
                json!({"task_id": task_id, "grant_id": grant_id}),
            ),
            TaskCommand::Start { task_id } => Call("task.start", json!({"task_id": task_id})),
            TaskCommand::Resume { task_id } => Call("task.resume", json!({"task_id": task_id})),
            TaskCommand::Cancel { task_id } => Call("task.cancel", json!({"task_id": task_id})),
            TaskCommand::List { org } => Call("task.list", json!({"org_id": org})),
            TaskCommand::Show { task_id } => Call("task.show", json!({"task_id": task_id})),
        },
        Command::Approval(command) => match command {
            ApprovalCommand::List { org } => Call("approval.list", json!({"org_id": org})),
            ApprovalCommand::Show { approval_id } => {
                Call("approval.show", json!({"approval_id": approval_id}))
            }
            ApprovalCommand::Approve {
                approval_id,
                nonce,
                key,
            } => Call(
                "approval.approve",
                json!({"approval_id": approval_id, "nonce": nonce, "idempotency_key": key}),
            ),
            ApprovalCommand::Deny { approval_id, nonce } => Call(
                "approval.deny",
                json!({"approval_id": approval_id, "nonce": nonce}),
            ),
        },
        Command::Authority(command) => match command {
            AuthorityCommand::Evaluate {
                task_id,
                adapter,
                proposal,
            } => Call(
                "authority.evaluate",
                json!({"task_id": task_id, "adapter_id": adapter, "proposal": read_json(&proposal)?}),
            ),
            AuthorityCommand::Binding { task_id, action_id } => Call(
                "authority.binding",
                json!({"task_id": task_id, "action_id": action_id}),
            ),
        },
        Command::Evidence(command) => match command {
            EvidenceCommand::Export {
                task_id,
                name,
                sign_with,
            } => Call(
                "evidence.export",
                json!({"task_id": task_id, "name": name, "sign_with": sign_with}),
            ),
            EvidenceCommand::Verify(args) => Plan::Verify(args),
            EvidenceCommand::ExportCounterparty { source, sign_with } => {
                Plan::Export(source, Some(sign_with))
            }
            EvidenceCommand::ExportOcsf(source) => Plan::Export(source, None),
            EvidenceCommand::VerifyCounterparty {
                disclosure,
                trust,
                expected_head,
            } => Plan::Disclosure(
                disclosure,
                trust,
                expected_head
                    .as_deref()
                    .map(Anchor::parse)
                    .transpose()
                    .map_err(Usage)?,
            ),
        },
        Command::Backup(BackupArgs { dest, verify }) => {
            let dest = absolute(dest)?;
            if verify {
                Plan::BackupVerify(dest)
            } else {
                Call("backup", json!({"dest": dest.to_string_lossy()}))
            }
        }
        Command::Restore(command) => match command {
            RestoreCommand::Prepare { backup, state_dir } => {
                Plan::RestorePrepare(absolute(backup)?, absolute(state_dir)?)
            }
            RestoreCommand::Begin => Call("restore.begin", json!({})),
        },
        Command::Reconcile(command) => match command {
            ReconcileCommand::Query { action_id } => {
                Call("reconcile.query", json!({"action_id": action_id}))
            }
            ReconcileCommand::Record {
                action_id,
                outcome,
                evidence_ref,
            } => Call(
                "reconcile.record",
                json!({
                    "action_id": action_id,
                    "outcome": match outcome {
                        Outcome::Succeeded => "succeeded",
                        Outcome::Failed => "failed",
                    },
                    "evidence_ref": evidence_ref,
                }),
            ),
            ReconcileCommand::Release { action_id, usage } => {
                let usage = match usage {
                    Some(path) => read_json(&path)?,
                    None => Value::Null,
                };
                Call(
                    "reconcile.release",
                    json!({"action_id": action_id, "usage": usage}),
                )
            }
            ReconcileCommand::ClearQuarantine { task_id } => {
                Call("reconcile.clear_quarantine", json!({"task_id": task_id}))
            }
        },
    })
}

/// Returns `text` with each control character written as an escape, line breaks included, so a
/// value from the daemon, a bundle, or a local input cannot add a line to the output or drive the
/// terminal.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            out.extend(character.escape_unicode());
        } else {
            out.push(character);
        }
    }
    out
}

/// Writes a JSON value. The pretty form keeps its own line breaks; the JSON writer escapes each
/// line break inside a string, and [`plain`] escapes each other control character on a line.
fn print_value(out: &mut dyn Write, json: bool, value: &Value) {
    let text = if json {
        serde_json::to_string(value)
    } else {
        serde_json::to_string_pretty(value)
    };
    for line in text.unwrap_or_default().split('\n') {
        let _ = writeln!(out, "{}", plain(line));
    }
}

fn print_answer(
    out: &mut dyn Write,
    err: &mut dyn Write,
    json: bool,
    answer: &ResponseFrame,
) -> u8 {
    // The client checked the shape of the answer; a shape that is not one success or one
    // refusal still exits as an invalid answer.
    let error = match (answer.ok, &answer.result, &answer.error) {
        (true, Some(result), None) => {
            print_value(out, json, result);
            return EXIT_OK;
        }
        (false, None, Some(error)) => error,
        _ => {
            let _ = writeln!(err, "task-runtime: the daemon sent no valid answer");
            return EXIT_UNREACHABLE;
        }
    };
    if json {
        print_value(
            out,
            true,
            &json!({"error": serde_json::to_value(error).unwrap_or(Value::Null)}),
        );
    } else {
        let _ = writeln!(
            err,
            "{}",
            plain(&format!(
                "task-runtime: {}: {} (correlation {})",
                error.reason_code, error.message, error.correlation_id
            ))
        );
    }
    EXIT_REFUSED
}

fn axis_line(name: &str, axis: &Axis) -> String {
    let result = match axis.result {
        AxisResult::Valid => "valid",
        AxisResult::Invalid => "invalid",
        AxisResult::Unknown => "unknown",
        AxisResult::NotApplicable => "not_applicable",
    };
    let code = axis
        .reason_code
        .as_deref()
        .map(|code| format!(" [{code}]"))
        .unwrap_or_default();
    plain(&format!("{name:<13} {result}{code}: {}", axis.detail))
}

fn print_report(out: &mut dyn Write, json: bool, report: &VerifierReport) {
    if json {
        let _ = out.write_all(&report.to_canonical_bytes());
        let _ = out.write_all(b"\n");
        return;
    }
    for (name, axis) in [
        ("schema", &report.schema),
        ("chain", &report.chain),
        ("signature", &report.signature),
        ("key_trust", &report.key_trust),
        ("freshness", &report.freshness),
        ("completeness", &report.completeness),
    ] {
        let _ = writeln!(out, "{}", axis_line(name, axis));
    }
    let _ = writeln!(out, "dispatches    {}", report.dispatches.len());
    let _ = writeln!(out, "exit status   {}", report.exit_status);
}

fn run_verify(args: VerifyArgs, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let Ok(evaluation_time) = Instant::parse(&args.at) else {
        let _ = writeln!(
            err,
            "task-runtime: --at is not an instant of the form YYYY-MM-DDTHH:MM:SS.mmm+00:00"
        );
        return EXIT_USAGE;
    };
    let expected_head = match args.expected_head.as_deref().map(Anchor::parse) {
        Some(Ok(anchor)) => Some(anchor),
        Some(Err(text)) => {
            let _ = writeln!(err, "task-runtime: {text}");
            return EXIT_USAGE;
        }
        None => None,
    };
    let report = verify(
        &args.bundle,
        &VerifierInputs {
            evaluation_time,
            trust_store: args.trust,
            status_history: args.history,
            verifier_policy: args.policy,
            expected_head,
        },
    );
    print_report(out, json, &report);
    report.exit_status
}

fn print_manifest<T: serde::Serialize>(
    out: &mut dyn Write,
    err: &mut dyn Write,
    json: bool,
    result: Result<T, task_runtime_core::error::RuntimeError>,
) -> u8 {
    match result {
        Ok(manifest) => {
            print_value(
                out,
                json,
                &serde_json::to_value(manifest).unwrap_or(Value::Null),
            );
            EXIT_OK
        }
        Err(failure) => {
            let _ = writeln!(
                err,
                "{}",
                plain(&format!(
                    "task-runtime: {}: {}",
                    failure.reason_code, failure.message
                ))
            );
            EXIT_REFUSED
        }
    }
}

/// Runs one parsed command line and returns its exit status. `connect` opens the socket.
pub fn run(cli: Cli, connect: Connect<'_>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let plan = match plan(cli.command) {
        Ok(plan) => plan,
        Err(Usage(text)) => {
            let _ = writeln!(err, "{}", plain(&format!("task-runtime: {text}")));
            return EXIT_USAGE;
        }
    };
    let (method, params) = match plan {
        Plan::Call(method, params) => (method, params),
        Plan::Disclosure(path, trust, head) => {
            let report = task_runtime_conformance::verifier::counterparty::verify_counterparty(
                &path,
                &trust,
                head.as_ref(),
            );
            print_value(out, cli.json, &json!(report));
            return report.exit_status();
        }
        Plan::Export(args, key) => {
            if let Err(text) = run_export(args, key) {
                let _ = writeln!(err, "task-runtime: {text}");
                return EXIT_USAGE;
            }
            return EXIT_OK;
        }
        Plan::Verify(args) => return run_verify(args, cli.json, out, err),
        Plan::BackupVerify(dir) => {
            let checked = task_runtime_runtime::backup::verify_backup(&dir);
            return print_manifest(out, err, cli.json, checked);
        }
        Plan::RestorePrepare(backup, state_dir) => {
            let prepared = task_runtime_runtime::restore::restore_state(&backup, &state_dir);
            return print_manifest(out, err, cli.json, prepared);
        }
    };
    if let Err(failure) = crate::client::request("cli-0".to_owned(), method, params.clone()) {
        let _ = writeln!(
            err,
            "{}",
            plain(&format!(
                "task-runtime: the {method} request is refused: {failure}"
            ))
        );
        return EXIT_USAGE;
    }
    let answer = connect(&cli.socket)
        .map_err(ClientError::from)
        .and_then(|stream| Client::new(stream, cli.daemon_uid))
        .and_then(|mut client| client.call(method, params));
    match answer {
        Ok(answer) => print_answer(out, err, cli.json, &answer),
        Err(ClientError::Request(text)) => {
            let _ = writeln!(
                err,
                "{}",
                plain(&format!(
                    "task-runtime: the {method} request is refused: {text}"
                ))
            );
            EXIT_USAGE
        }
        Err(failure) => {
            let _ = writeln!(
                err,
                "{}",
                plain(&format!(
                    "task-runtime: {} ({})",
                    failure,
                    cli.socket.display()
                ))
            );
            EXIT_UNREACHABLE
        }
    }
}

fn run_export(args: crate::args::ExportArgs, key: Option<String>) -> Result<(), &'static str> {
    use time::{
        format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime,
        UtcOffset,
    };
    let utc = OffsetDateTime::parse(&args.at, &Rfc3339)
        .map_err(|_| "invalid --at")?
        .checked_to_offset(UtcOffset::UTC)
        .ok_or("invalid --at")?;
    let text = utc
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]+00:00"
        ))
        .map_err(|_| "invalid --at")?;
    let at = Instant::parse(&text).map_err(|_| "invalid --at")?;
    if let Some(id) = key {
        let seed = std::env::var_os("TASK_RUNTIME_DISCLOSURE_KEY_FILE")
            .ok_or("set TASK_RUNTIME_DISCLOSURE_KEY_FILE to the local hex seed file")?;
        task_runtime_conformance::verifier::counterparty::export_counterparty(
            &args.bundle,
            &args.trust,
            &args.history,
            at,
            &id,
            Path::new(&seed),
            &args.out,
        )
    } else {
        task_runtime_conformance::ocsf::export_ocsf(
            &args.bundle,
            &args.trust,
            &args.history,
            at,
            &args.out,
        )
    }
}
