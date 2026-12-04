//! Runs the core conformance cases offline and reports the result of each.
//!
//! The exit status is 0 when every selected case passes and the whole report is written, 1 when a
//! case fails, and 2 when the command line or the fixture directory is refused or the report
//! cannot be written.
#![forbid(unsafe_code)]

use clap::Parser;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use task_runtime_conformance::runner::{run, CaseStatus, ConformanceReport, Options};

/// Runs the conformance cases CONF-001 to CONF-031 against the runtime and the committed fixtures.
#[derive(Parser)]
#[command(name = "task-runtime-conformance", version)]
struct Cli {
    /// The fixture directory of the repository.
    #[arg(long, default_value = "./fixtures")]
    fixtures: PathBuf,
    /// Runs only this case, such as `CONF-007`. Repeat the flag to run several cases.
    #[arg(long = "case", value_name = "CONF-XXX")]
    cases: Vec<String>,
    /// Writes the report as one RFC 8785 JSON object.
    #[arg(long)]
    json: bool,
}

/// Returns `text` with each control character written as an escape, so a detail cannot add a
/// line to the output or drive the terminal.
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

fn print_text(out: &mut impl Write, report: &ConformanceReport) -> std::io::Result<()> {
    for case in &report.cases {
        let status = match case.status {
            CaseStatus::Passed => "pass",
            CaseStatus::Failed => "FAIL",
        };
        writeln!(out, "{} {status}: {}", case.id, plain(&case.detail))?;
    }
    writeln!(
        out,
        "summary: {} total, {} passed, {} failed",
        report.summary.total, report.summary.passed, report.summary.failed
    )
}

/// Writes the report in the selected form and flushes it.
fn write_report(
    out: &mut impl Write,
    report: &ConformanceReport,
    json: bool,
) -> std::io::Result<()> {
    if json {
        let bytes = report.to_canonical_bytes().map_err(std::io::Error::other)?;
        out.write_all(&bytes)?;
        out.write_all(b"\n")?;
    } else {
        print_text(out, report)?;
    }
    out.flush()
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
                ExitCode::from(2)
            };
        }
    };
    let report = match run(&Options {
        fixtures: cli.fixtures,
        cases: cli.cases,
    }) {
        Ok(report) => report,
        Err(refusal) => {
            let _ = writeln!(
                std::io::stderr().lock(),
                "task-runtime-conformance: {refusal}"
            );
            return ExitCode::from(2);
        }
    };
    if let Err(failure) = write_report(&mut std::io::stdout().lock(), &report, cli.json) {
        let _ = writeln!(
            std::io::stderr().lock(),
            "task-runtime-conformance: the report cannot be written: {failure}"
        );
        return ExitCode::from(2);
    }
    if report.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use task_runtime_conformance::runner::{CaseReport, Summary, REPORT_SCHEMA_VERSION};

    /// A writer that fails at the chosen step.
    struct Failing {
        fail_write: bool,
        written: Vec<u8>,
    }

    impl Write for Failing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                return Err(std::io::Error::other("the output is closed"));
            }
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("the output cannot flush"))
        }
    }

    fn report() -> ConformanceReport {
        ConformanceReport {
            schema_version: REPORT_SCHEMA_VERSION,
            cases: vec![CaseReport {
                id: "CONF-001".to_owned(),
                status: CaseStatus::Passed,
                detail: "a pass".to_owned(),
            }],
            summary: Summary {
                total: 1,
                passed: 1,
                failed: 0,
            },
        }
    }

    #[test]
    fn a_failed_write_or_flush_is_reported_in_both_forms() {
        for json in [false, true] {
            let mut closed = Failing {
                fail_write: true,
                written: Vec::new(),
            };
            assert!(
                write_report(&mut closed, &report(), json).is_err(),
                "{json}"
            );
            let mut unflushed = Failing {
                fail_write: false,
                written: Vec::new(),
            };
            assert!(
                write_report(&mut unflushed, &report(), json).is_err(),
                "{json}"
            );
            assert!(!unflushed.written.is_empty());
        }
        let mut out = Vec::new();
        assert!(write_report(&mut out, &report(), true).is_ok());
        assert!(out.ends_with(b"}\n"));
    }
}
