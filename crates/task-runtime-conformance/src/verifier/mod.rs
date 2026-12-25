//! The offline verifier of an evidence bundle.
//!
//! The verifier reads files and nothing else. It opens no database and no socket, and it reads no
//! clock: the evaluation time is an input. Every failure is a report with an exit status.
//!
//! | status | meaning |
//! |---|---|
//! | 0 | every check that the inputs allow passed |
//! | 2 | the bundle does not agree with itself, or a signature or an anchor does not hold |
//! | 3 | the bundle holds, and the inputs do not prove what the policy asks for |
//! | 4 | an input has a schema version that the verifier does not read |
//! | 5 | an input cannot be read, or is malformed or unsafe |
//! | 6 | a dispatch was not authorized at the time of its marker |

pub(crate) mod bundle;
pub(crate) mod chain;
pub mod counterparty;
mod dispatch;
mod governance;
pub mod report;
mod signature;
mod trust;

use report::{
    Axis, AxisResult, ExternalInputs, SignatureOutcome, Verdict, VerifierReport,
    REPORT_SCHEMA_VERSION,
};
use std::path::{Path, PathBuf};
use task_runtime_core::instant::Instant;
use task_runtime_store::EntryHash;
use trust::Policy;

/// A failure that stops the verifier before it can judge the bundle.
#[derive(Clone, Debug)]
pub(crate) enum Hard {
    /// An input is unreadable, oversized, malformed, or unsafe.
    Input(String),
    /// An input has a schema version or a digest suite that the verifier does not read.
    Schema(String),
}

/// A `(seq, hash)` pair that the reader kept outside the bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Anchor {
    /// The position of the row.
    pub seq: u64,
    /// The hash of the row.
    pub hash: EntryHash,
}

impl Anchor {
    /// Parses `<seq>:sha-256:<64 hex>`.
    pub fn parse(text: &str) -> Result<Anchor, String> {
        let (seq, hash) = text
            .split_once(':')
            .ok_or_else(|| "an anchor has the form <seq>:sha-256:<hex>".to_owned())?;
        if seq.is_empty() || !seq.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("the seq of an anchor is a whole number".to_owned());
        }
        let seq: u64 = seq
            .parse()
            .map_err(|_| "the seq of an anchor is too large".to_owned())?;
        let hash = EntryHash::parse(hash)
            .map_err(|_| "the hash of an anchor is sha-256:<64 lowercase hex>".to_owned())?;
        Ok(Anchor { seq, hash })
    }

    fn text(&self) -> String {
        format!("{}:{}", self.seq, self.hash)
    }
}

/// What the verifier takes besides the bundle.
#[derive(Clone, Debug)]
pub struct VerifierInputs {
    /// The time at which the current status is read.
    pub evaluation_time: Instant,
    /// The trust store file, or `None`.
    pub trust_store: Option<PathBuf>,
    /// The status history file, or `None`.
    pub status_history: Option<PathBuf>,
    /// The policy file, or `None`.
    pub verifier_policy: Option<PathBuf>,
    /// The anchor, or `None`.
    pub expected_head: Option<Anchor>,
}

fn not_run() -> Axis {
    Axis::unknown(None, "not evaluated")
}

/// The report of a verification that stopped on a hard failure.
fn stopped(
    hards: &[Hard],
    inputs: &VerifierInputs,
    external: ExternalInputs,
    ids: (Option<String>, Option<String>),
) -> VerifierReport {
    let schema = hards.iter().any(|hard| matches!(hard, Hard::Schema(_)));
    let input = hards.iter().any(|hard| matches!(hard, Hard::Input(_)));
    let (code, status) = if input {
        ("INPUT_AMBIGUOUS", 5)
    } else {
        ("SCHEMA_UNSUPPORTED", 4)
    };
    debug_assert!(schema || input);
    let wanted = |hard: &&Hard| matches!(hard, Hard::Input(_)) == input;
    let detail = hards
        .iter()
        .filter(wanted)
        .map(|hard| match hard {
            Hard::Input(text) | Hard::Schema(text) => text.as_str(),
        })
        .collect::<Vec<_>>()
        .join("; ");
    let _ = inputs;
    VerifierReport {
        schema_version: REPORT_SCHEMA_VERSION,
        bundle_id: ids.0,
        task_id: ids.1,
        schema: Axis::invalid(Some(code), detail),
        chain: not_run(),
        signature: not_run(),
        key_trust: not_run(),
        freshness: not_run(),
        completeness: not_run(),
        dispatches: Vec::new(),
        external_inputs: external,
        exit_status: status,
    }
}

/// Keeps the value of an input file and its digest, or records why the file stopped the verifier.
fn keep<T>(
    result: Result<trust::Input<T>, Hard>,
    digest: &mut Option<String>,
    hards: &mut Vec<Hard>,
) -> Option<T> {
    match result {
        Ok(input) => {
            *digest = Some(input.digest);
            Some(input.value)
        }
        Err(hard) => {
            hards.push(hard);
            None
        }
    }
}

/// Verifies the bundle in `bundle`. It never panics and never returns an error: every failure is
/// a report with an exit status.
pub fn verify(bundle: &Path, inputs: &VerifierInputs) -> VerifierReport {
    let mut hards = Vec::new();
    let loaded = bundle::load(bundle, &mut hards);
    evaluate(&loaded, inputs, hards, None).0
}

fn evaluate(
    loaded: &bundle::Loaded,
    inputs: &VerifierInputs,
    mut hards: Vec<Hard>,
    pinned: Option<trust::KeyStore>,
) -> (VerifierReport, Vec<chain::Row>) {
    let mut external = ExternalInputs {
        trust_store_digest: None,
        status_history_digest: None,
        verifier_policy_digest: None,
        evaluation_time: inputs.evaluation_time,
        anchor: inputs.expected_head.as_ref().map(Anchor::text),
    };

    let mut policy: Policy = match &inputs.verifier_policy {
        Some(path) => keep(
            trust::load_policy(path),
            &mut external.verifier_policy_digest,
            &mut hards,
        )
        .unwrap_or_default(),
        None => Policy::default(),
    };
    let history = inputs.status_history.as_ref().and_then(|path| {
        keep(
            if pinned.is_some() {
                trust::load_history_limited(path, true)
            } else {
                trust::load_history(path)
            },
            &mut external.status_history_digest,
            &mut hards,
        )
    });
    policy.require_signature |= pinned.is_some();
    let keys = pinned.or_else(|| {
        inputs.trust_store.as_ref().and_then(|path| {
            keep(
                trust::load_keys(path),
                &mut external.trust_store_digest,
                &mut hards,
            )
        })
    });
    let ids = loaded
        .manifest
        .as_ref()
        .map(|manifest| {
            (
                Some(manifest.bundle_id.to_string()),
                Some(manifest.task_id.to_string()),
            )
        })
        .unwrap_or((None, None));
    let rows = loaded
        .chain_bytes
        .as_deref()
        .map(|bytes| chain::parse_rows(bytes, &mut hards))
        .unwrap_or_default();
    let Some(manifest) = loaded.manifest.as_ref().filter(|_| hards.is_empty()) else {
        return (stopped(&hards, inputs, external, ids), rows);
    };

    let reports =
        dispatch::Evidence::new(loaded, history.as_ref()).reports(&rows, inputs.evaluation_time);
    let (dispatches, dispatch_failure) = match reports {
        Ok(reports) => (reports, None),
        Err(dispatch::DispatchFailure::Chain(text)) => (Vec::new(), Some(text)),
        Err(dispatch::DispatchFailure::Hard(hard)) => {
            return (stopped(&[hard], inputs, external, ids), rows);
        }
    };

    let schema = if loaded.mismatches.is_empty() {
        Axis::valid("every file is listed, and its size and digest match the manifest")
    } else {
        Axis::invalid(None, loaded.mismatches.join("; "))
    };
    let mut chain_axis = chain::check(loaded, &rows);
    if let (AxisResult::Valid, Some(text)) = (chain_axis.result, dispatch_failure) {
        chain_axis = Axis::invalid(None, text);
    }
    let outcome = signature::check(manifest, keys.as_ref());
    let (signature_axis, key_trust) = outcome.axes();
    let (freshness, completeness) = match &inputs.expected_head {
        Some(anchor) => chain::anchor_axes(&rows, anchor),
        None => (
            age_axis(
                manifest.exported_at,
                inputs.evaluation_time,
                &policy,
                &outcome,
            ),
            chain::no_anchor_completeness(),
        ),
    };

    let mut report = VerifierReport {
        schema_version: REPORT_SCHEMA_VERSION,
        bundle_id: ids.0,
        task_id: ids.1,
        schema,
        chain: chain_axis,
        signature: signature_axis,
        key_trust,
        freshness,
        completeness,
        dispatches,
        external_inputs: external,
        exit_status: 0,
    };
    report.exit_status = exit_status(&report, &policy, outcome.is_signed());
    (report, rows)
}

/// The freshness axis when no anchor was given. An old bundle is `unknown`, never `invalid`.
fn age_axis(
    exported_at: Instant,
    at: Instant,
    policy: &Policy,
    outcome: &SignatureOutcome,
) -> Axis {
    if *outcome != SignatureOutcome::Verified {
        return Axis::unknown(
            Some("NO_ANCHOR"),
            "no anchor was given, and the age of a bundle with no trusted signature proves nothing",
        );
    }
    let Some(maximum) = policy.max_age_seconds else {
        return Axis::unknown(
            Some("NO_ANCHOR"),
            "no anchor was given, and the policy sets no maximum age",
        );
    };
    let within = exported_at <= at && at <= exported_at.plus_seconds(maximum);
    if within {
        Axis::valid(format!(
            "the signed bundle was exported within {maximum} seconds before the evaluation time, as the policy allows"
        ))
    } else {
        Axis::unknown(
            Some("BUNDLE_AGE_UNKNOWN"),
            format!("the bundle is older than {maximum} seconds at the evaluation time, or was exported after it"),
        )
    }
}

/// The exit status: the first rule that applies. A hard failure was handled before this point.
fn exit_status(report: &VerifierReport, policy: &Policy, signed: bool) -> u8 {
    let invalid = |axis: &Axis| axis.result == AxisResult::Invalid;
    if invalid(&report.chain)
        || invalid(&report.schema)
        || invalid(&report.signature)
        || invalid(&report.freshness)
    {
        return 2;
    }
    let overall = |wanted: Verdict| {
        report
            .dispatches
            .iter()
            .any(|dispatch| dispatch.at_dispatch.overall.result == wanted)
    };
    if overall(Verdict::Invalid) {
        return 6;
    }
    let valid = |axis: &Axis| axis.result == AxisResult::Valid;
    if (signed && !valid(&report.key_trust))
        || (policy.require_signature && !valid(&report.signature))
        || (policy.require_freshness && !valid(&report.freshness))
        || overall(Verdict::Unknown)
    {
        return 3;
    }
    0
}
