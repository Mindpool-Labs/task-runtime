//! Verifies an exported evidence bundle offline.
//!
//! The process exit status is the exit status of the report. A fault in the command line is
//! status 5, because status 2 means that a bundle was tampered with.
#![forbid(unsafe_code)]

use clap::Parser;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use task_runtime_conformance::verifier::report::{Axis, AxisResult, VerifierReport};
use task_runtime_conformance::verifier::{verify, Anchor, VerifierInputs};
use task_runtime_core::instant::Instant;

/// Checks an evidence bundle from files alone.
#[derive(Parser)]
#[command(name = "task-runtime-verify", version)]
struct Cli {
    /// The bundle directory.
    bundle: PathBuf,
    /// The time at which the current status is read, as `YYYY-MM-DDTHH:MM:SS.mmm+00:00`.
    #[arg(long)]
    at: String,
    /// The trust store: a flat TOML table of key identifiers and public keys.
    #[arg(long)]
    trust: Option<PathBuf>,
    /// The status history: a JSON file of profile intervals and trust source windows.
    #[arg(long)]
    history: Option<PathBuf>,
    /// The policy: a JSON file with `require_signature`, `require_freshness`, `max_age_seconds`.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// A row that the reader kept outside the bundle, as `<seq>:sha-256:<64 hex>`.
    #[arg(long)]
    expected_head: Option<String>,
    /// Writes the report as one RFC 8785 JSON object.
    #[arg(long)]
    json: bool,
}

fn usage_failure(text: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr().lock(), "task-runtime-verify: {text}");
    ExitCode::from(5)
}

/// Returns `text` with each control character written as an escape. A detail can hold a file name
/// of the bundle, and a control character in it must not add a line to the output or drive the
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

fn line(name: &str, axis: &Axis) -> String {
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

fn print_text(out: &mut impl Write, report: &VerifierReport) {
    let _ = writeln!(out, "{}", line("schema", &report.schema));
    let _ = writeln!(out, "{}", line("chain", &report.chain));
    let _ = writeln!(out, "{}", line("signature", &report.signature));
    let _ = writeln!(out, "{}", line("key_trust", &report.key_trust));
    let _ = writeln!(out, "{}", line("freshness", &report.freshness));
    let _ = writeln!(out, "{}", line("completeness", &report.completeness));
    for dispatch in &report.dispatches {
        let overall = serde_json::to_value(dispatch.at_dispatch.overall.result)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default();
        let text = format!(
            "dispatch      {} {} at {}: {overall}",
            dispatch.action_id, dispatch.attempt_id, dispatch.dispatch_recorded_at
        );
        let _ = writeln!(out, "{}", plain(&text));
    }
    let _ = writeln!(out, "exit status   {}", report.exit_status);
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(failure) => {
            let help = !failure.use_stderr();
            let _ = failure.print();
            return if help {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(5)
            };
        }
    };
    let Ok(evaluation_time) = Instant::parse(&cli.at) else {
        return usage_failure("--at is not an instant of the form YYYY-MM-DDTHH:MM:SS.mmm+00:00");
    };
    let expected_head = match cli.expected_head.as_deref().map(Anchor::parse) {
        Some(Ok(anchor)) => Some(anchor),
        Some(Err(text)) => return usage_failure(&text),
        None => None,
    };
    let report = verify(
        &cli.bundle,
        &VerifierInputs {
            evaluation_time,
            trust_store: cli.trust,
            status_history: cli.history,
            verifier_policy: cli.policy,
            expected_head,
        },
    );
    let mut out = std::io::stdout().lock();
    if cli.json {
        let _ = out.write_all(&report.to_canonical_bytes());
        let _ = out.write_all(b"\n");
    } else {
        print_text(&mut out, &report);
    }
    ExitCode::from(report.exit_status)
}
