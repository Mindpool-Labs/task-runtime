//! The offline conformance runner: the core cases `CONF-001` to `CONF-031`, each run against the
//! runtime crates and the committed fixtures, and the report that the command prints.
//!
//! Each case runs on its own thread with its own single-threaded async runtime and its own
//! temporary state directory, so one case cannot change the world of another. A case passes when
//! every check in it holds. A check that fails, a panic while the world is built, or a case that
//! does not finish within [`CASE_DEADLINE`] fails the case with a detail that names the cause.
//! A stalled case therefore cannot stop the cases after it from running.

mod bundle_cases;
mod cases;
mod harness;

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use task_runtime_core::strict_json::{self, StrictMode};

pub use bundle_cases::{anchor_of, copy_bundle, copy_tree, inputs_of, reseal, rows_of, tamper};

/// The version of the report form.
pub const REPORT_SCHEMA_VERSION: &str = "1";

/// The longest time that one case may run. A case that runs longer fails.
pub const CASE_DEADLINE: Duration = Duration::from_secs(300);

/// The time that the runner waits beyond [`CASE_DEADLINE`] for a case whose thread does not
/// yield, such as one blocked in a system call, before it reports the case as failed and leaves
/// the thread behind.
pub const CASE_GRACE: Duration = Duration::from_secs(10);

/// The result of one case.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    /// Every check of the case held.
    Passed,
    /// A check of the case did not hold.
    Failed,
}

/// The report of one case.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseReport {
    /// The case identifier, such as `CONF-001`.
    pub id: String,
    /// The result.
    pub status: CaseStatus,
    /// What the case checked when it passed, or the check that failed.
    pub detail: String,
}

/// The counts of a run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    /// The number of cases run.
    pub total: u64,
    /// The number of cases that passed.
    pub passed: u64,
    /// The number of cases that failed.
    pub failed: u64,
}

/// The report of a run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConformanceReport {
    /// The version of the report form.
    pub schema_version: &'static str,
    /// One report for each case run, in identifier order.
    pub cases: Vec<CaseReport>,
    /// The counts.
    pub summary: Summary,
}

/// Why a report is refused.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReportError {
    /// The bytes are not one strict JSON object of the report form.
    #[error("the report is not a version 1 conformance report")]
    Malformed,
    /// The report names no case.
    #[error("the report names no case")]
    Empty,
    /// The report names a case that does not exist.
    #[error("the report names the case {0}, which does not exist")]
    UnknownCase(String),
    /// A case appears twice, or out of identifier order.
    #[error("the case {0} appears twice or out of identifier order")]
    Order(String),
    /// The summary does not equal the counts of the case results.
    #[error("the summary does not equal the counts of the case results")]
    Summary,
    /// The report cannot be written as canonical JSON.
    #[error("the report cannot be written as canonical JSON")]
    Canonical,
}

/// The form of a report as it is read, before its rules are checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadReport {
    schema_version: String,
    cases: Vec<CaseReport>,
    summary: Summary,
}

impl ConformanceReport {
    /// Checks the rules that the schema cannot state: the report names at least one case, each
    /// case exists and appears once in identifier order, and the summary equals the counts of the
    /// case results.
    pub fn check(&self) -> Result<(), ReportError> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(ReportError::Malformed);
        }
        if self.cases.is_empty() {
            return Err(ReportError::Empty);
        }
        let ids = case_ids();
        let mut last: Option<usize> = None;
        for case in &self.cases {
            let Some(index) = ids.iter().position(|id| *id == case.id) else {
                return Err(ReportError::UnknownCase(case.id.clone()));
            };
            if last.is_some_and(|before| index <= before) {
                return Err(ReportError::Order(case.id.clone()));
            }
            last = Some(index);
        }
        let total = self.cases.len() as u64;
        let passed = self
            .cases
            .iter()
            .filter(|case| case.status == CaseStatus::Passed)
            .count() as u64;
        let counted = Summary {
            total,
            passed,
            failed: total - passed,
        };
        if self.summary != counted {
            return Err(ReportError::Summary);
        }
        Ok(())
    }

    /// Returns whether the report holds and every case in it passed. The answer comes from the
    /// case results, not from the summary alone.
    pub fn all_passed(&self) -> bool {
        self.check().is_ok()
            && self
                .cases
                .iter()
                .all(|case| case.status == CaseStatus::Passed)
    }

    /// Reads a report from its JSON bytes and checks it with [`ConformanceReport::check`].
    pub fn from_slice(bytes: &[u8]) -> Result<ConformanceReport, ReportError> {
        let value = strict_json::from_slice(bytes, StrictMode::NoFloats)
            .map_err(|_| ReportError::Malformed)?;
        let read: ReadReport = serde_json::from_value(value).map_err(|_| ReportError::Malformed)?;
        if read.schema_version != REPORT_SCHEMA_VERSION {
            return Err(ReportError::Malformed);
        }
        let report = ConformanceReport {
            schema_version: REPORT_SCHEMA_VERSION,
            cases: read.cases,
            summary: read.summary,
        };
        report.check()?;
        Ok(report)
    }

    /// Returns the report as one RFC 8785 JSON object.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ReportError> {
        let value = serde_json::to_value(self).map_err(|_| ReportError::Canonical)?;
        task_runtime_core::canonical::bytes(&value).map_err(|_| ReportError::Canonical)
    }
}

/// What a run needs.
#[derive(Clone, Debug)]
pub struct Options {
    /// The fixture directory of the repository.
    pub fixtures: PathBuf,
    /// The cases to run. An empty list runs every case.
    pub cases: Vec<String>,
}

/// A refusal of a run before any case started.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RunError {
    /// A selected case identifier names no case.
    #[error("the case {0} does not exist; the cases are CONF-001 to CONF-031")]
    UnknownCase(String),
    /// The fixture directory does not hold the committed fixtures.
    #[error("the fixture directory {0} does not hold the committed fixtures")]
    Fixtures(String),
}

/// The context of one case.
pub(crate) struct Ctx {
    pub(crate) fixtures: harness::Fixtures,
}

/// The outcome of one case: the detail of a pass, or the check that failed.
pub(crate) type Outcome = Result<String, String>;

/// The future of one case.
pub(crate) type CaseFuture = Pin<Box<dyn Future<Output = Outcome>>>;

/// One case: its identifier and its body.
pub(crate) struct Case {
    pub(crate) id: &'static str,
    pub(crate) run: fn(Arc<Ctx>) -> CaseFuture,
}

/// Returns the identifiers of every case, in order.
pub fn case_ids() -> Vec<&'static str> {
    cases::all().iter().map(|case| case.id).collect()
}

/// Fails with `what` unless `condition` holds.
pub(crate) fn ensure(condition: bool, what: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(what.to_owned())
    }
}

/// Fails unless `found` equals `expected`, with both values in the detail.
pub(crate) fn same<T: PartialEq + std::fmt::Debug>(
    found: T,
    expected: T,
    what: &str,
) -> Result<(), String> {
    if found == expected {
        Ok(())
    } else {
        Err(format!("{what}: found {found:?}, expected {expected:?}"))
    }
}

/// Fails unless `result` is a refusal with `code`.
pub(crate) fn refused<T: std::fmt::Debug>(
    result: Result<T, task_runtime_core::error::RuntimeError>,
    code: task_runtime_core::reason::ReasonCode,
    what: &str,
) -> Result<(), String> {
    match result {
        Ok(value) => Err(format!(
            "{what}: expected a refusal with {code:?}, got {value:?}"
        )),
        Err(error) if error.reason_code == code => Ok(()),
        Err(error) => Err(format!(
            "{what}: expected {code:?}, got {:?}",
            error.reason_code
        )),
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "the case panicked".to_owned()
    }
}

/// What the thread of a case sends back: the outcome, or the payload of a panic.
type Finished = std::thread::Result<Outcome>;

fn run_one(case: &Case, ctx: &Arc<Ctx>, deadline: Duration, grace: Duration) -> CaseReport {
    let ctx = Arc::clone(ctx);
    let body = case.run;
    let (sender, receiver) = mpsc::channel::<Finished>();
    let spawned = std::thread::Builder::new()
        .name(case.id.to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let finished = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "the async runtime of the case cannot start".to_owned())?;
                let outcome = runtime.block_on(async {
                    tokio::time::timeout(deadline, body(ctx))
                        .await
                        .unwrap_or_else(|_| Err(late(deadline)))
                });
                runtime.shutdown_timeout(grace);
                outcome
            }));
            let _ = sender.send(finished);
        });
    let (status, detail) = match spawned.map(|_| receiver.recv_timeout(deadline + grace)) {
        Ok(Ok(Ok(Ok(detail)))) => (CaseStatus::Passed, detail),
        Ok(Ok(Ok(Err(detail)))) => (CaseStatus::Failed, detail),
        Ok(Ok(Err(payload))) => (
            CaseStatus::Failed,
            format!("the case stopped: {}", panic_text(payload.as_ref())),
        ),
        Ok(Err(mpsc::RecvTimeoutError::Timeout)) => (CaseStatus::Failed, late(deadline)),
        Ok(Err(mpsc::RecvTimeoutError::Disconnected)) => (
            CaseStatus::Failed,
            "the thread of the case ended without a result".to_owned(),
        ),
        Err(_) => (
            CaseStatus::Failed,
            "the thread of the case cannot start".to_owned(),
        ),
    };
    CaseReport {
        id: case.id.to_owned(),
        status,
        detail,
    }
}

fn late(deadline: Duration) -> String {
    format!(
        "the case did not finish within its deadline of {} seconds",
        deadline.as_secs_f64()
    )
}

/// Runs `selected` in order, each within `deadline`, and returns the report.
fn run_cases(
    selected: &[&Case],
    ctx: &Arc<Ctx>,
    deadline: Duration,
    grace: Duration,
) -> ConformanceReport {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let reports: Vec<CaseReport> = selected
        .iter()
        .map(|case| run_one(case, ctx, deadline, grace))
        .collect();
    std::panic::set_hook(previous);
    let passed = reports
        .iter()
        .filter(|report| report.status == CaseStatus::Passed)
        .count() as u64;
    let total = reports.len() as u64;
    ConformanceReport {
        schema_version: REPORT_SCHEMA_VERSION,
        cases: reports,
        summary: Summary {
            total,
            passed,
            failed: total - passed,
        },
    }
}

fn check_fixtures(root: &Path) -> Result<(), RunError> {
    let required = [
        "bundles/cases.json",
        "config/role-map.toml",
        "profiles/conformance-process-1.json",
        "workflows/change-review-1.json",
        "admission",
        "canonical",
        "trust/keys.toml",
    ];
    if required.iter().all(|relative| root.join(relative).exists()) {
        Ok(())
    } else {
        Err(RunError::Fixtures(root.display().to_string()))
    }
}

/// Runs the selected cases and returns the report.
///
/// A panic inside a case fails that case. The panic message goes into the detail of the case, and
/// the default panic output is held back while the run lasts. A case that runs longer than
/// [`CASE_DEADLINE`] fails, and the run goes on with the next case.
pub fn run(options: &Options) -> Result<ConformanceReport, RunError> {
    let all = cases::all();
    for wanted in &options.cases {
        if !all.iter().any(|case| case.id == wanted) {
            return Err(RunError::UnknownCase(wanted.clone()));
        }
    }
    let root = options
        .fixtures
        .canonicalize()
        .map_err(|_| RunError::Fixtures(options.fixtures.display().to_string()))?;
    check_fixtures(&root)?;
    let ctx = Arc::new(Ctx {
        fixtures: harness::Fixtures::new(root),
    });
    let selected: Vec<&Case> = all
        .iter()
        .filter(|case| options.cases.is_empty() || options.cases.iter().any(|id| id == case.id))
        .collect();
    Ok(run_cases(&selected, &ctx, CASE_DEADLINE, CASE_GRACE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn ctx() -> Arc<Ctx> {
        Arc::new(Ctx {
            fixtures: harness::Fixtures::new(PathBuf::new()),
        })
    }

    #[test]
    fn a_stalled_case_fails_at_its_deadline_and_the_later_cases_still_run() {
        let cases = [
            Case {
                id: "CONF-001",
                run: |_| Box::pin(std::future::pending()),
            },
            Case {
                id: "CONF-002",
                run: |_| {
                    Box::pin(async {
                        std::thread::sleep(Duration::from_secs(60));
                        Ok("the thread blocked".to_owned())
                    })
                },
            },
            Case {
                id: "CONF-003",
                run: |_| Box::pin(async { Ok("the case ran".to_owned()) }),
            },
        ];
        let selected: Vec<&Case> = cases.iter().collect();
        let started = Instant::now();
        let report = run_cases(
            &selected,
            &ctx(),
            Duration::from_millis(100),
            Duration::from_millis(200),
        );
        assert!(started.elapsed() < Duration::from_secs(20));
        let statuses: Vec<CaseStatus> = report.cases.iter().map(|case| case.status).collect();
        assert_eq!(
            statuses,
            vec![CaseStatus::Failed, CaseStatus::Failed, CaseStatus::Passed]
        );
        for case in &report.cases[..2] {
            assert!(case.detail.contains("deadline"), "{}", case.detail);
        }
        assert_eq!(report.cases[2].detail, "the case ran");
        assert_eq!(report.check(), Ok(()));
        assert!(!report.all_passed());
    }

    #[test]
    fn a_panicking_case_fails_with_its_message() {
        let cases = [Case {
            id: "CONF-001",
            run: |_| Box::pin(async { panic!("a check broke") }),
        }];
        let selected: Vec<&Case> = cases.iter().collect();
        let report = run_cases(&selected, &ctx(), CASE_DEADLINE, CASE_GRACE);
        assert_eq!(report.cases[0].status, CaseStatus::Failed);
        assert!(report.cases[0].detail.contains("a check broke"));
    }
}
