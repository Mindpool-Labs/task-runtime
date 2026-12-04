//! The evidence bundle: the committed verifier matrix, and the contents of an exported bundle with
//! the separation of dispatch-time validity from current status.

use super::super::bundle_cases::{copy_bundle, inputs_of, read_json, tamper};
use super::super::harness::*;
use super::super::{ensure, same, Ctx, Outcome};
use crate::verifier::report::{AxisResult, Status, Verdict};
use crate::verifier::{verify, VerifierInputs};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use task_runtime_runtime::export::{ExportOptions, RedactionClass};

const AXES: [&str; 6] = [
    "schema",
    "chain",
    "signature",
    "key_trust",
    "freshness",
    "completeness",
];

/// CONF-018: every case of `bundles/cases.json` gives its exit status and its axis results, and
/// the dispatch-time verdict stays apart from the current status.
pub async fn conf_018(ctx: Arc<Ctx>) -> Outcome {
    let root = ctx.fixtures.path("");
    let all = read_json(&ctx.fixtures.path("bundles/cases.json"));
    let cases = all["cases"]
        .as_array()
        .ok_or("the matrix lists its cases")?;
    ensure(!cases.is_empty(), "the matrix holds cases")?;
    let mut failures = Vec::new();
    let mut statuses: BTreeMap<u64, usize> = BTreeMap::new();
    let mut names = BTreeSet::new();
    for case in cases {
        let name = case["name"].as_str().ok_or("a case has a name")?;
        ensure(
            names.insert(name.to_owned()),
            &format!("the name {name} is distinct"),
        )?;
        let base = case["base"].as_str().ok_or("a case names its bundle")?;
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let bundle = copy_bundle(&root, base, dir.path());
        for edit in case["tamper"].as_array().into_iter().flatten() {
            tamper(&bundle, edit);
        }
        let inputs = inputs_of(&root, case, &all, dir.path());
        let report = serde_json::to_value(verify(&bundle, &inputs)).map_err(|e| e.to_string())?;
        for axis in AXES {
            ensure(
                report[axis]["result"].is_string(),
                &format!("{name}: the report holds the {axis} axis"),
            )?;
        }
        let status = report["exit_status"].as_u64().unwrap_or(u64::MAX);
        ensure(
            [0, 2, 3, 4, 5, 6].contains(&status),
            &format!("{name}: the exit status {status} is defined"),
        )?;
        *statuses.entry(status).or_default() += 1;
        for (pointer, expected) in case["expect"]
            .as_object()
            .ok_or("a case has expectations")?
        {
            let found = report.pointer(pointer).unwrap_or(&Value::Null);
            if found != expected {
                failures.push(format!("{name}: {pointer} is {found}, expected {expected}"));
            }
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("; "));
    }
    let summary = statuses
        .iter()
        .map(|(status, count)| format!("{count} with {status}"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!("{} cases pass: {summary}", cases.len()))
}

fn history_inputs(fixtures: &Fixtures, history: Option<&str>, at_text: &str) -> VerifierInputs {
    VerifierInputs {
        evaluation_time: at(at_text),
        trust_store: None,
        status_history: history.map(|name| fixtures.path(&format!("trust/{name}"))),
        verifier_policy: None,
        expected_head: None,
    }
}

/// CONF-026: an export holds the profile, the acceptance with its trust source, the admission
/// evidence, the lease, and the dispatch snapshot, and the verifier reports the dispatch-time
/// verdict apart from the current status.
pub async fn conf_026(ctx: Arc<Ctx>) -> Outcome {
    let h = Harness::build(&ctx.fixtures, Setup::default());
    let _run = h.started(1).await;
    let attempt = h.approved(1, 42, "").await;
    h.dispatch(&attempt).await.map_err(|e| format!("{e:?}"))?;
    let bundle = h
        .runtime
        .export_evidence(
            &principal(AUDITOR),
            &task_id(1),
            "contents-1",
            ExportOptions {
                redaction_class: RedactionClass::Default,
                sign_with: None,
            },
        )
        .await
        .map_err(|e| format!("the export: {e:?}"))?;
    let manifest = read_json(&bundle.path.join("manifest.json"));
    let records = manifest["records"]
        .as_array()
        .ok_or("the manifest lists records")?;
    let kinds: BTreeSet<&str> = records
        .iter()
        .filter_map(|record| record["object"]["kind"].as_str())
        .collect();
    for kind in [
        "profiles",
        "acceptances",
        "admission_evidence",
        "leases",
        "actions",
        "receipts",
    ] {
        ensure(kinds.contains(kind), &format!("the bundle holds {kind}"))?;
    }
    let record_of = |kind: &str| -> Result<Value, String> {
        let path = records
            .iter()
            .find(|record| record["object"]["kind"] == kind)
            .and_then(|record| record["path"].as_str())
            .ok_or(format!("a {kind} record"))?;
        Ok(read_json(&bundle.path.join(path)))
    };
    let acceptance = record_of("acceptances")?;
    ensure(
        acceptance["trust_source_ref"].is_string() && acceptance["trust_source_digest"].is_string(),
        "the acceptance names its trust source",
    )?;
    let action = record_of("actions")?;
    ensure(
        action["dispatch_authority_snapshot"].is_object(),
        "the action holds its dispatch snapshot",
    )?;
    ensure(
        action["dispatch_started_at"].is_string(),
        "the action holds its dispatch marker",
    )?;
    ensure(
        action["execution_profile_ref"].is_object()
            && action["execution_profile_acceptance_ref"].is_object(),
        "the action names its profile and its acceptance",
    )?;

    let current = verify(
        &bundle.path,
        &history_inputs(
            &ctx.fixtures,
            Some("status-history.json"),
            "2026-11-28T12:00:00.000+00:00",
        ),
    );
    same(
        current.exit_status,
        0,
        "the verification with a current history",
    )?;
    let dispatch = current
        .dispatches
        .first()
        .ok_or("the report lists the dispatch")?;
    same(
        dispatch.at_dispatch.overall.result,
        Verdict::Valid,
        "the verdict at dispatch",
    )?;
    same(
        dispatch.current_status.support,
        Status::Valid,
        "the current support",
    )?;
    ensure(
        !dispatch.at_dispatch.overall.evidence_refs.is_empty()
            || !dispatch
                .at_dispatch
                .admission_evidence_validity
                .evidence_refs
                .is_empty(),
        "the verdict names its evidence",
    )?;

    let later = verify(
        &bundle.path,
        &history_inputs(
            &ctx.fixtures,
            Some("status-history-withdrawn-later.json"),
            "2026-11-28T12:00:00.000+00:00",
        ),
    );
    same(
        later.exit_status,
        0,
        "the verification after a later withdrawal",
    )?;
    let dispatch = later
        .dispatches
        .first()
        .ok_or("the report lists the dispatch")?;
    same(
        dispatch.at_dispatch.overall.result,
        Verdict::Valid,
        "the verdict at dispatch after a later withdrawal",
    )?;
    same(
        dispatch.current_status.withdrawal,
        Status::Withdrawn,
        "the current withdrawal status",
    )?;

    let missing = verify(
        &bundle.path,
        &history_inputs(&ctx.fixtures, None, "2026-11-28T12:00:00.000+00:00"),
    );
    let dispatch = missing
        .dispatches
        .first()
        .ok_or("the report lists the dispatch")?;
    same(
        dispatch.at_dispatch.overall.result,
        Verdict::Unknown,
        "the verdict at dispatch without a history",
    )?;
    same(
        dispatch.current_status.support,
        Status::Unknown,
        "the current support without a history",
    )?;
    same(
        missing.completeness.result == AxisResult::Valid,
        false,
        "completeness is never valid",
    )?;
    Ok("the bundle holds the six record kinds, and the verifier keeps the dispatch-time verdict apart from a later withdrawal and a missing history".to_owned())
}
