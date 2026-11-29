//! The rules of the six values and of the current status, one at a time. Each test reads a
//! committed bundle, changes one parsed record in memory, and judges the marker again.

use super::*;
use crate::verifier::bundle::{self, Loaded};
use crate::verifier::chain::{self, Row};
use crate::verifier::trust;
use std::path::{Path, PathBuf};
use task_runtime_core::records::admission::AssuranceOrigin;
use task_runtime_core::records::BoundedValue;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("an instant")
}

const EVALUATION: &str = "2026-11-28T12:00:00.000+00:00";

fn load(name: &str) -> (Loaded, Vec<Row>) {
    let mut hards = Vec::new();
    let loaded = bundle::load(&fixtures().join("bundles").join(name), &mut hards);
    let rows = chain::parse_rows(loaded.chain_bytes.as_deref().expect("a chain"), &mut hards);
    assert!(hards.is_empty(), "{hards:?}");
    (loaded, rows)
}

fn history_named(name: &str) -> History {
    trust::load_history(&fixtures().join("trust").join(name))
        .unwrap_or_else(|_| panic!("the history reads"))
        .value
}

fn history() -> History {
    history_named("status-history.json")
}

fn report(loaded: &Loaded, rows: &[Row], history: Option<&History>) -> DispatchReport {
    Evidence::new(loaded, history)
        .reports(rows, at(EVALUATION))
        .expect("the reports build")
        .remove(0)
}

fn acceptance_of(loaded: &mut Loaded) -> &mut ExecutionProfileAcceptance {
    loaded
        .records
        .iter_mut()
        .find_map(|record| match &mut record.parsed {
            Parsed::Acceptance(acceptance) => Some(acceptance.as_mut()),
            _ => None,
        })
        .expect("an acceptance")
}

fn admission_of(loaded: &mut Loaded) -> &mut ExecutionAdmissionEvidence {
    loaded
        .records
        .iter_mut()
        .find_map(|record| match &mut record.parsed {
            Parsed::Admission(admission) => Some(admission.as_mut()),
            _ => None,
        })
        .expect("an admission")
}

fn lease_record(loaded: &mut Loaded) -> &mut Record {
    loaded
        .records
        .iter_mut()
        .find(|record| matches!(record.parsed, Parsed::Lease(_)))
        .expect("a lease")
}

fn lease_of(loaded: &mut Loaded) -> &mut ExecutionLease {
    match &mut lease_record(loaded).parsed {
        Parsed::Lease(lease) => lease.as_mut(),
        _ => unreachable!("the record is a lease"),
    }
}

fn attempt_of(loaded: &mut Loaded) -> &mut ActionIntent {
    loaded
        .records
        .iter_mut()
        .find_map(|record| match &mut record.parsed {
            Parsed::Action(attempt) => Some(attempt.as_mut()),
            _ => None,
        })
        .expect("an attempt")
}

fn profile_of(loaded: &mut Loaded) -> &mut ExecutionAssuranceProfile {
    loaded
        .records
        .iter_mut()
        .find_map(|record| match &mut record.parsed {
            Parsed::Profile(profile) => Some(profile.as_mut()),
            _ => None,
        })
        .expect("a profile")
}

fn verdicts(report: &DispatchReport) -> Vec<Verdict> {
    let at_dispatch = &report.at_dispatch;
    vec![
        at_dispatch.publisher_provenance.result,
        at_dispatch.local_acceptance.result,
        at_dispatch.withdrawal_status.result,
        at_dispatch.admission_evidence_validity.result,
        at_dispatch.lease_validity.result,
        at_dispatch.lifecycle_status.result,
        at_dispatch.overall.result,
    ]
}

/// A change of the lease record is a state that the marker can name only when the snapshot carries
/// the new digest. This writes that digest into the snapshot, as a marker over that state would.
fn name_the_lease_state_in_the_snapshot(loaded: &mut Loaded) {
    let record = lease_record(loaded);
    let version = record.entry.object_version;
    let digest = match &record.parsed {
        Parsed::Lease(lease) => record_reference_digest(lease.as_ref()).expect("a digest"),
        _ => unreachable!("the record is a lease"),
    };
    record.digest = Some(digest.clone());
    let snapshot = attempt_of(loaded)
        .dispatch_authority_snapshot
        .as_mut()
        .expect("a snapshot");
    snapshot.execution_lease_ref.digest = digest;
    snapshot.execution_lease_ref.version = version;
}

#[test]
fn an_untouched_bundle_holds_every_value() {
    let (loaded, rows) = load("unsigned-dispatch");
    let history = history();
    assert_eq!(
        verdicts(&report(&loaded, &rows, Some(&history))),
        [Verdict::Valid; 7]
    );
}

#[test]
fn a_rejected_or_withdrawn_acceptance_is_invalid_with_its_own_reason() {
    for decision in [AcceptanceDecision::Rejected, AcceptanceDecision::Withdrawn] {
        let (mut loaded, rows) = load("unsigned-dispatch");
        let acceptance = acceptance_of(&mut loaded);
        acceptance.decision = decision;
        acceptance.reason_code = ReasonCode::ProfileUntrusted;
        let history = history();
        let found = report(&loaded, &rows, Some(&history));
        assert_eq!(found.at_dispatch.local_acceptance.result, Verdict::Invalid);
        assert_eq!(
            found.at_dispatch.local_acceptance.reason_code.as_deref(),
            Some("PROFILE_UNTRUSTED")
        );
        assert_eq!(found.at_dispatch.overall.result, Verdict::Invalid);
    }
}

#[test]
fn the_acceptance_window_holds_the_marker_from_its_decision_to_its_expiry() {
    let history = history();
    let (mut late, rows) = load("unsigned-dispatch");
    let decided = acceptance_of(&mut late).decided_at;
    acceptance_of(&mut late).decided_at = decided.plus_seconds(1);
    assert_eq!(
        report(&late, &rows, Some(&history))
            .at_dispatch
            .local_acceptance
            .result,
        Verdict::Invalid
    );
    let (mut expired, rows) = load("unsigned-dispatch");
    acceptance_of(&mut expired).expires_at = decided;
    assert_eq!(
        report(&expired, &rows, Some(&history))
            .at_dispatch
            .local_acceptance
            .result,
        Verdict::Invalid
    );
}

#[test]
fn an_acceptance_that_the_bundle_does_not_hold_leaves_two_values_unknown() {
    let (mut loaded, rows) = load("unsigned-dispatch");
    loaded
        .records
        .retain(|record| !matches!(record.parsed, Parsed::Acceptance(_)));
    let history = history();
    let found = report(&loaded, &rows, Some(&history));
    assert_eq!(found.at_dispatch.local_acceptance.result, Verdict::Unknown);
    assert_eq!(
        found.at_dispatch.publisher_provenance.result,
        Verdict::Unknown
    );
    assert_eq!(found.at_dispatch.overall.result, Verdict::Unknown);
    assert_eq!(found.current_status.acceptance, Status::Unknown);
}

#[test]
fn the_admission_must_admit_inside_its_window_with_passing_observations() {
    let history = history();
    type Change = fn(&mut ExecutionAdmissionEvidence);
    let cases: [(&str, Change); 5] = [
        ("denied", |a| a.admission_result = AdmissionResult::Denied),
        ("after the window", |a| a.valid_until = a.admitted_at),
        ("failed observation", |a| {
            a.observations[0].verifier_result = "fail".to_owned()
        }),
        ("observation window over", |a| {
            a.observations[0].valid_from = at("2026-10-31T11:00:00.000+00:00");
            a.observations[0].valid_until = at("2026-10-31T11:59:59.000+00:00");
        }),
        ("observation window not begun", |a| {
            a.observations[0].valid_from = at("2026-10-31T12:00:01.000+00:00");
        }),
    ];
    for (name, change) in cases {
        let (mut loaded, rows) = load("unsigned-dispatch");
        change(admission_of(&mut loaded));
        let found = report(&loaded, &rows, Some(&history));
        assert_eq!(
            found.at_dispatch.admission_evidence_validity.result,
            Verdict::Invalid,
            "{name}"
        );
    }
}

#[test]
fn an_origin_that_the_requirement_does_not_allow_is_invalid() {
    let (mut loaded, rows) = load("unsigned-dispatch");
    let requirements = serde_json::json!([{
        "accepted_source": "operator-file", "evidence_kind": "boot",
        "expected": {"constraint": "matches-instance"}, "freshness_seconds": 3600,
        "on_missing_or_invalid": "deny", "verifier_profile": "hardware-attested"
    }]);
    profile_of(&mut loaded).admission_evidence_requirements =
        BoundedValue::new(requirements).expect("bounded");
    admission_of(&mut loaded).observations[0].assurance_origin =
        AssuranceOrigin::TrustedOperatorReport;
    let history = history();
    let found = report(&loaded, &rows, Some(&history));
    assert_eq!(
        found.at_dispatch.admission_evidence_validity.result,
        Verdict::Invalid
    );
    admission_of(&mut loaded).observations[0].assurance_origin =
        AssuranceOrigin::VerifiedMeasurement;
    let found = report(&loaded, &rows, Some(&history));
    assert_eq!(
        found.at_dispatch.admission_evidence_validity.result,
        Verdict::Valid
    );
}

#[test]
fn an_admission_that_the_bundle_does_not_hold_is_unknown() {
    let (mut loaded, rows) = load("unsigned-dispatch");
    loaded
        .records
        .retain(|record| !matches!(record.parsed, Parsed::Admission(_)));
    let history = history();
    let found = report(&loaded, &rows, Some(&history));
    assert_eq!(
        found.at_dispatch.admission_evidence_validity.result,
        Verdict::Unknown
    );
    assert_eq!(found.current_status.evidence, Status::Unknown);
}

#[test]
fn the_lease_must_hold_the_marker_name_the_admission_and_allow_a_dispatch() {
    let history = history();
    let lease_result = |loaded: &Loaded, rows: &[Row]| {
        report(loaded, rows, Some(&history))
            .at_dispatch
            .lease_validity
    };

    let (mut ended, rows) = load("unsigned-dispatch");
    let issued = lease_of(&mut ended).issued_at;
    lease_of(&mut ended).not_after = issued;
    name_the_lease_state_in_the_snapshot(&mut ended);
    assert_eq!(lease_result(&ended, &rows).result, Verdict::Invalid);

    let (mut draining, rows) = load("unsigned-dispatch");
    lease_of(&mut draining).drain_state = DrainState::Requested;
    name_the_lease_state_in_the_snapshot(&mut draining);
    assert_eq!(lease_result(&draining, &rows).result, Verdict::Invalid);

    let (mut other, rows) = load("unsigned-dispatch");
    lease_of(&mut other).execution_admission_ref.version += 1;
    name_the_lease_state_in_the_snapshot(&mut other);
    assert_eq!(lease_result(&other, &rows).result, Verdict::Invalid);

    let (mut missing, rows) = load("unsigned-dispatch");
    missing
        .records
        .retain(|record| !matches!(record.parsed, Parsed::Lease(_)));
    let found = lease_result(&missing, &rows);
    assert_eq!(found.result, Verdict::Unknown);
    assert_eq!(found.reason_code.as_deref(), Some("LEASE_STATE_NOT_HELD"));
}

#[test]
fn a_drained_lease_is_rebuilt_to_its_first_state_and_not_beyond() {
    let history = history();
    let (loaded, rows) = load("drained-dispatch");
    let found = report(&loaded, &rows, Some(&history));
    assert_eq!(found.at_dispatch.lease_validity.result, Verdict::Valid);
    // Without the admission the first generation is unknown, so the state is not proven.
    let (mut without, rows) = load("drained-dispatch");
    without
        .records
        .retain(|record| !matches!(record.parsed, Parsed::Admission(_)));
    let found = report(&without, &rows, Some(&history));
    assert_eq!(found.at_dispatch.lease_validity.result, Verdict::Unknown);
    // A change of a member that no update may change is not a drain, and is not explained.
    let (mut edited, rows) = load("drained-dispatch");
    lease_of(&mut edited).boot_generation += 1;
    let found = report(&edited, &rows, Some(&history));
    assert_eq!(found.at_dispatch.lease_validity.result, Verdict::Unknown);
}

#[test]
fn every_member_that_an_update_may_change_has_a_first_value() {
    let (mut loaded, _) = load("unsigned-dispatch");
    let admission = admission_of(&mut loaded).clone();
    for member in lease_mutable_members() {
        assert!(
            first_value(member, &admission).is_some(),
            "the lease member {member} has no first value, so the state of a lease cannot be rebuilt"
        );
    }
}

#[test]
fn the_lifecycle_generations_must_agree_and_the_profile_must_be_supported() {
    let history = history();
    let (mut loaded, rows) = load("unsigned-dispatch");
    attempt_of(&mut loaded)
        .dispatch_authority_snapshot
        .as_mut()
        .expect("a snapshot")
        .lifecycle_generation += 1;
    let found = report(&loaded, &rows, Some(&history));
    assert_eq!(found.at_dispatch.lifecycle_status.result, Verdict::Invalid);
    let (loaded, rows) = load("unsigned-dispatch");
    let withdrawn = history_named("status-history-withdrawn-before.json");
    let found = report(&loaded, &rows, Some(&withdrawn));
    assert_eq!(found.at_dispatch.lifecycle_status.result, Verdict::Invalid);
    assert_eq!(found.at_dispatch.withdrawal_status.result, Verdict::Invalid);
}

#[test]
fn a_snapshot_that_says_withdrawn_is_invalid_with_or_without_a_history() {
    let (mut loaded, rows) = load("unsigned-dispatch");
    attempt_of(&mut loaded)
        .dispatch_authority_snapshot
        .as_mut()
        .expect("a snapshot")
        .withdrawal_status = "withdrawn".to_owned();
    assert_eq!(
        report(&loaded, &rows, None)
            .at_dispatch
            .withdrawal_status
            .result,
        Verdict::Invalid
    );
}

#[test]
fn a_marker_that_disagrees_with_its_attempt_is_a_chain_failure() {
    let evaluate =
        |loaded: &Loaded, rows: &[Row]| Evidence::new(loaded, None).reports(rows, at(EVALUATION));
    let (mut moved, rows) = load("unsigned-dispatch");
    attempt_of(&mut moved).dispatch_started_at = Some(at("2026-10-31T12:00:01.000+00:00"));
    assert!(matches!(
        evaluate(&moved, &rows),
        Err(DispatchFailure::Chain(_))
    ));
    let (mut bare, rows) = load("unsigned-dispatch");
    attempt_of(&mut bare).dispatch_authority_snapshot = None;
    assert!(matches!(
        evaluate(&bare, &rows),
        Err(DispatchFailure::Chain(_))
    ));
    let (mut gone, rows) = load("unsigned-dispatch");
    gone.records
        .retain(|record| !matches!(record.parsed, Parsed::Action(_)));
    assert!(matches!(
        evaluate(&gone, &rows),
        Err(DispatchFailure::Chain(_))
    ));
}

#[test]
fn an_attempt_that_holds_a_dispatch_has_exactly_one_marker_row() {
    let evaluate =
        |loaded: &Loaded, rows: &[Row]| Evidence::new(loaded, None).reports(rows, at(EVALUATION));
    let (loaded, mut rows) = load("unsigned-dispatch");
    assert!(evaluate(&loaded, &rows).is_ok());
    let marker = rows
        .iter()
        .position(|row| row.entry.kind == MARKER_KIND)
        .expect("a marker row");
    let twin = Row {
        seq: rows[marker].seq,
        prev_hash: rows[marker].prev_hash.clone(),
        hash: rows[marker].hash.clone(),
        entry: rows[marker].entry.clone(),
    };
    rows.insert(marker + 1, twin);
    assert!(matches!(
        evaluate(&loaded, &rows),
        Err(DispatchFailure::Chain(text)) if text.contains("more than one")
    ));
    rows.remove(marker + 1);
    rows.remove(marker);
    assert!(matches!(
        evaluate(&loaded, &rows),
        Err(DispatchFailure::Chain(text)) if text.contains("no marker")
    ));
}

#[test]
fn a_snapshot_that_does_not_name_exactly_one_admission_stops_the_verifier() {
    let (mut loaded, rows) = load("unsigned-dispatch");
    let snapshot = attempt_of(&mut loaded)
        .dispatch_authority_snapshot
        .as_mut()
        .expect("a snapshot");
    let again = snapshot.admission_evidence_refs[0].clone();
    snapshot.admission_evidence_refs.push(again);
    let found = Evidence::new(&loaded, None).reports(&rows, at(EVALUATION));
    assert!(matches!(found, Err(DispatchFailure::Hard(Hard::Input(_)))));
    attempt_of(&mut loaded)
        .dispatch_authority_snapshot
        .as_mut()
        .expect("a snapshot")
        .admission_evidence_refs
        .clear();
    let found = Evidence::new(&loaded, None).reports(&rows, at(EVALUATION));
    assert!(matches!(found, Err(DispatchFailure::Hard(Hard::Input(_)))));
}

#[test]
fn the_evaluation_time_changes_the_current_status_and_never_the_marker_values() {
    let (loaded, rows) = load("unsigned-dispatch");
    let history = history();
    let evidence = Evidence::new(&loaded, Some(&history));
    let early = evidence
        .reports(&rows, at("2026-11-28T12:00:00.000+00:00"))
        .expect("reports")
        .remove(0);
    let late = evidence
        .reports(&rows, at("2026-12-15T12:00:00.000+00:00"))
        .expect("reports")
        .remove(0);
    assert_eq!(early.at_dispatch, late.at_dispatch);
    assert_eq!(early.current_status.evidence, Status::Valid);
    assert_eq!(late.current_status.evidence, Status::Expired);
}

#[test]
fn the_current_status_reads_the_newest_acceptance() {
    let history = history();
    for (decision, expected) in [
        (AcceptanceDecision::Withdrawn, Status::Withdrawn),
        (AcceptanceDecision::Rejected, Status::Invalid),
        (AcceptanceDecision::Accepted, Status::Valid),
    ] {
        let (mut loaded, rows) = load("unsigned-dispatch");
        acceptance_of(&mut loaded).decision = decision;
        let found = report(&loaded, &rows, Some(&history));
        assert_eq!(found.current_status.acceptance, expected);
    }
    let (mut loaded, rows) = load("unsigned-dispatch");
    let expiry = acceptance_of(&mut loaded).expires_at;
    let found = Evidence::new(&loaded, Some(&history))
        .reports(&rows, expiry)
        .expect("reports")
        .remove(0);
    assert_eq!(found.current_status.acceptance, Status::Expired);
}

#[test]
fn every_requirement_needs_an_observation_that_answers_it_inside_its_freshness() {
    let history = history();
    let admission_value = |loaded: &Loaded, rows: &[Row]| {
        report(loaded, rows, Some(&history))
            .at_dispatch
            .admission_evidence_validity
    };
    // An observation that matches no requirement leaves the requirement unanswered.
    let (mut other, rows) = load("unsigned-dispatch");
    admission_of(&mut other).observations[0].source = "another-source".to_owned();
    let found = admission_value(&other, &rows);
    assert_eq!(found.result, Verdict::Invalid);
    // No observation at all.
    let (mut none, rows) = load("unsigned-dispatch");
    admission_of(&mut none).observations.clear();
    assert_eq!(admission_value(&none, &rows).result, Verdict::Invalid);
    // Two observations answer one requirement: ambiguous.
    let (mut twice, rows) = load("unsigned-dispatch");
    let copy = admission_of(&mut twice).observations[0].clone();
    admission_of(&mut twice).observations.push(copy);
    assert_eq!(admission_value(&twice, &rows).result, Verdict::Invalid);
    // The observation is older than the freshness of the requirement, inside its window.
    let (mut old, rows) = load("unsigned-dispatch");
    admission_of(&mut old).observations[0].observed_at = at("2026-10-31T10:00:00.000+00:00");
    assert_eq!(admission_value(&old, &rows).result, Verdict::Invalid);
    // An extra observation that answers no requirement is not what the runtime wrote: it stores
    // only the observations that matched. The value is invalid, whether the extra one passes or not.
    for result in ["pass", "fail"] {
        let (mut extra, rows) = load("unsigned-dispatch");
        let mut stray = admission_of(&mut extra).observations[0].clone();
        stray.source = "unrelated".to_owned();
        stray.verifier_result = result.to_owned();
        admission_of(&mut extra).observations.push(stray);
        let found = admission_value(&extra, &rows);
        assert_eq!(found.result, Verdict::Invalid, "{result}");
        assert!(found.detail.contains("answers no requirement"), "{result}");
    }
}

#[test]
fn the_publisher_path_needs_the_three_values_of_a_publisher_check() {
    let history = history();
    for (text, expected) in [
        ("verified by publisher", Verdict::Valid),
        ("verified", Verdict::Invalid),
        ("verified by", Verdict::Invalid),
        ("verified by the publisher", Verdict::Invalid),
        ("", Verdict::Invalid),
    ] {
        let (mut loaded, rows) = load("unsigned-dispatch");
        acceptance_of(&mut loaded).publisher_provenance_result = text.to_owned();
        let found = report(&loaded, &rows, Some(&history));
        assert_eq!(
            found.at_dispatch.publisher_provenance.result, expected,
            "{text:?}"
        );
    }
}

#[test]
fn the_trust_source_must_be_listed_with_a_window_that_holds_the_marker() {
    let found = |name: &str| {
        let (loaded, rows) = load("unsigned-dispatch");
        let history = history_named(name);
        report(&loaded, &rows, Some(&history))
            .at_dispatch
            .publisher_provenance
    };
    assert_eq!(
        found("status-history-without-trust-source.json").result,
        Verdict::Unknown
    );
    assert_eq!(
        found("status-history-trust-source-ended-at-marker.json").result,
        Verdict::Invalid
    );
    assert_eq!(
        found("status-history-trust-source-ends-after-marker.json").result,
        Verdict::Valid
    );
    assert_eq!(
        found("status-history-other-trust-digest.json").result,
        Verdict::Invalid
    );
}

#[test]
fn the_acceptance_and_the_admission_name_the_profile_of_the_attempt() {
    let history = history();
    let other_digest = task_runtime_core::digest::Digest::sha256(b"another profile");
    let (mut acceptance, rows) = load("unsigned-dispatch");
    acceptance_of(&mut acceptance).execution_profile_ref.digest = other_digest.clone();
    let found = report(&acceptance, &rows, Some(&history));
    assert_eq!(found.at_dispatch.local_acceptance.result, Verdict::Invalid);
    assert_eq!(
        found.at_dispatch.publisher_provenance.result,
        Verdict::Invalid
    );
    assert_eq!(found.at_dispatch.overall.result, Verdict::Invalid);
    let (mut admission, rows) = load("unsigned-dispatch");
    admission_of(&mut admission).execution_profile_ref.version = "9.9.9".to_owned();
    let found = report(&admission, &rows, Some(&history));
    assert_eq!(
        found.at_dispatch.admission_evidence_validity.result,
        Verdict::Invalid
    );
    assert_eq!(found.at_dispatch.overall.result, Verdict::Invalid);
}
