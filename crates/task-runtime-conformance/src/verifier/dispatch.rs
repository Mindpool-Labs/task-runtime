//! One report for each dispatch marker: six values judged at the time of the marker, and the
//! state of the same authority at the evaluation time.
//!
//! The function that judges the marker takes the marker time and no other time, so the
//! evaluation time can never change a value of `at_dispatch`.

use super::bundle::{Loaded, Parsed, Record};
use super::chain::Row;
use super::report::{AtDispatch, CurrentStatus, DispatchReport, DispatchValue, Status, Verdict};
use super::trust::{History, IntervalStatus, TrustSourceState};
use super::Hard;
use serde_json::Value;
use task_runtime_core::instant::Instant;
use task_runtime_core::profile::{
    check_observation, AdmissionEvidenceRequirements, ObservationFault,
};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use task_runtime_core::records::action_intent::{ActionIntent, DispatchAuthoritySnapshot};
use task_runtime_core::records::admission::{AdmissionResult, ExecutionAdmissionEvidence};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{record_reference_digest, VersionedDigestRef};
use task_runtime_store::{lease_mutable_members, KeyPart, ObjectKind};

/// The marker kind of the evidence chain.
const MARKER_KIND: &str = "action.dispatch-marked";

/// Why the dispatch reports cannot be made.
#[derive(Debug)]
pub enum DispatchFailure {
    /// The bundle does not agree with itself: the chain axis is invalid.
    Chain(String),
    /// An input stops the verifier.
    Hard(Hard),
}

/// The value that a member of a lease has when the lease is issued, for each member that an update
/// may change. A member with no known first value makes the state of the lease unprovable.
fn first_value(member: &str, admission: &ExecutionAdmissionEvidence) -> Option<Value> {
    Some(match member {
        "drain_state" => serde_json::to_value(DrainState::None).ok()?,
        "drain_requested_at" | "stopped_at" => Value::Null,
        "reason_code" => Value::String(ReasonCode::LeaseActive.to_string()),
        "evidence_refs" => Value::Array(Vec::new()),
        // The lease is issued with the lifecycle generation that the admission read.
        "lifecycle_generation" => Value::from(admission.lifecycle_generation),
        _ => return None,
    })
}

/// What the judgement reads: the records of the bundle and the history of the profile.
pub struct Evidence<'a> {
    loaded: &'a Loaded,
    history: Option<&'a History>,
}

struct Marker<'a> {
    attempt: &'a ActionIntent,
    snapshot: &'a DispatchAuthoritySnapshot,
    admission_ref: &'a VersionedDigestRef,
    time: Instant,
}

fn value(
    result: Verdict,
    code: Option<&str>,
    time: Instant,
    refs: &[&str],
    detail: impl Into<String>,
) -> DispatchValue {
    DispatchValue {
        result,
        reason_code: code.map(str::to_owned),
        evaluated_at: time,
        evidence_refs: refs.iter().map(|path| (*path).to_owned()).collect(),
        detail: detail.into(),
    }
}

impl<'a> Evidence<'a> {
    /// Builds the evidence of one bundle and an optional history.
    pub fn new(loaded: &'a Loaded, history: Option<&'a History>) -> Self {
        Self { loaded, history }
    }

    fn acceptance(
        &self,
        reference: &VersionedDigestRef,
    ) -> Option<(&'a ExecutionProfileAcceptance, &'a Record)> {
        self.loaded
            .records
            .iter()
            .find_map(|record| match &record.parsed {
                Parsed::Acceptance(found)
                    if found.acceptance_id == reference.id
                        && found.acceptance_version == reference.version
                        && record.digest.as_ref() == Some(&reference.digest) =>
                {
                    Some((found.as_ref(), record))
                }
                _ => None,
            })
    }

    fn admission(
        &self,
        reference: &VersionedDigestRef,
    ) -> Option<(&'a ExecutionAdmissionEvidence, &'a Record)> {
        self.loaded
            .records
            .iter()
            .find_map(|record| match &record.parsed {
                Parsed::Admission(found)
                    if found.admission_id == reference.id
                        && record.digest.as_ref() == Some(&reference.digest) =>
                {
                    Some((found.as_ref(), record))
                }
                _ => None,
            })
    }

    fn lease(&self, reference: &VersionedDigestRef) -> Option<(&'a ExecutionLease, &'a Record)> {
        self.loaded
            .records
            .iter()
            .find_map(|record| match &record.parsed {
                Parsed::Lease(found) if found.lease_id == reference.id => {
                    Some((found.as_ref(), record))
                }
                _ => None,
            })
    }

    fn profile(
        &self,
        id: &str,
        version: &str,
    ) -> Option<(&'a ExecutionAssuranceProfile, &'a Record)> {
        self.loaded
            .records
            .iter()
            .find_map(|record| match &record.parsed {
                Parsed::Profile(found)
                    if found.profile_id.as_str() == id && found.profile_version == version =>
                {
                    Some((found.as_ref(), record))
                }
                _ => None,
            })
    }

    fn action(&self, action_id: &str, attempt_id: &str) -> Option<&'a ActionIntent> {
        self.loaded
            .records
            .iter()
            .find_map(|record| match &record.parsed {
                Parsed::Action(found)
                    if found.action_id.as_str() == action_id
                        && found.attempt_id.as_str() == attempt_id =>
                {
                    Some(found.as_ref())
                }
                _ => None,
            })
    }

    fn profile_status(&self, attempt: &ActionIntent, time: Instant) -> Option<IntervalStatus> {
        let reference = &attempt.execution_profile_ref;
        self.history?.profile_status(
            reference.id.as_str(),
            &reference.version,
            &reference.digest,
            time,
        )
    }

    fn history_gap(&self, attempt: &ActionIntent) -> (Option<&'static str>, &'static str) {
        let Some(history) = self.history else {
            return (
                Some("STATUS_HISTORY_MISSING"),
                "no status history was given",
            );
        };
        let reference = &attempt.execution_profile_ref;
        if history.lists_profile(reference.id.as_str(), &reference.version, &reference.digest) {
            (None, "no interval of the profile holds the time")
        } else {
            (None, "the status history does not list the profile")
        }
    }

    /// Judges the six values at the time of the marker. It takes no other time.
    fn at_dispatch(&self, marker: &Marker<'_>) -> AtDispatch {
        let time = marker.time;
        let acceptance = self.local_acceptance(marker);
        let provenance = self.publisher_provenance(marker);
        let withdrawal = self.withdrawal_status(marker);
        let (admission_value, admission) = self.admission_validity(marker);
        let (lease_value, lease) = self.lease_validity(marker, admission);
        let lifecycle = self.lifecycle_status(marker, admission, lease.as_ref());
        let all = [
            &provenance,
            &acceptance,
            &withdrawal,
            &admission_value,
            &lease_value,
            &lifecycle,
        ];
        let overall = if all.iter().all(|v| v.result == Verdict::Valid) {
            value(
                Verdict::Valid,
                None,
                time,
                &[],
                "all six values hold at the marker",
            )
        } else if all.iter().any(|v| v.result == Verdict::Invalid) {
            value(
                Verdict::Invalid,
                None,
                time,
                &[],
                "a value does not hold at the marker",
            )
        } else {
            value(
                Verdict::Unknown,
                None,
                time,
                &[],
                "the inputs do not decide every value",
            )
        };
        AtDispatch {
            publisher_provenance: provenance,
            local_acceptance: acceptance,
            withdrawal_status: withdrawal,
            admission_evidence_validity: admission_value,
            lease_validity: lease_value,
            lifecycle_status: lifecycle,
            overall,
        }
    }

    fn local_acceptance(&self, marker: &Marker<'_>) -> DispatchValue {
        let time = marker.time;
        let reference = &marker.attempt.execution_profile_acceptance_ref;
        let Some((acceptance, record)) = self.acceptance(reference) else {
            return value(
                Verdict::Unknown,
                None,
                time,
                &[],
                "the acceptance that the attempt names is not in the bundle",
            );
        };
        let path = [record.entry.path.as_str()];
        if acceptance.execution_profile_ref != marker.attempt.execution_profile_ref {
            return value(
                Verdict::Invalid,
                Some("INPUT_AMBIGUOUS"),
                time,
                &path,
                "the acceptance names another profile than the attempt",
            );
        }
        if acceptance.decision != AcceptanceDecision::Accepted {
            return value(
                Verdict::Invalid,
                Some(&acceptance.reason_code.to_string()),
                time,
                &path,
                "the acceptance that the attempt names is not an acceptance",
            );
        }
        if time < acceptance.decided_at || time >= acceptance.expires_at {
            return value(
                Verdict::Invalid,
                Some("PROFILE_EXPIRED"),
                time,
                &path,
                "the marker is outside the window of the acceptance",
            );
        }
        value(
            Verdict::Valid,
            None,
            time,
            &path,
            "the acceptance holds at the marker",
        )
    }

    fn publisher_provenance(&self, marker: &Marker<'_>) -> DispatchValue {
        let time = marker.time;
        let reference = &marker.attempt.execution_profile_acceptance_ref;
        let Some((acceptance, record)) = self.acceptance(reference) else {
            return value(
                Verdict::Unknown,
                None,
                time,
                &[],
                "the acceptance that the attempt names is not in the bundle",
            );
        };
        let path = [record.entry.path.as_str()];
        if acceptance.execution_profile_ref != marker.attempt.execution_profile_ref {
            return value(
                Verdict::Invalid,
                Some("INPUT_AMBIGUOUS"),
                time,
                &path,
                "the acceptance names another profile than the attempt",
            );
        }
        if acceptance.decision_method == "explicit-administrator" {
            return value(
                Verdict::Valid,
                Some("ADMINISTRATOR_ACCEPTED"),
                time,
                &path,
                "an administrator accepted the profile; no publisher signature was checked",
            );
        }
        if acceptance.publisher_provenance_result.split(' ').count() != 3 {
            return value(
                Verdict::Invalid,
                Some("INPUT_AMBIGUOUS"),
                time,
                &path,
                "the acceptance does not carry the three values of a publisher check",
            );
        }
        let Some(history) = self.history else {
            return value(
                Verdict::Unknown,
                Some("STATUS_HISTORY_MISSING"),
                time,
                &path,
                "no status history was given",
            );
        };
        match history.trust_source(
            &acceptance.trust_source_ref,
            acceptance.trust_source_version,
            &acceptance.trust_source_digest,
            time,
        ) {
            TrustSourceState::InForce => value(
                Verdict::Valid,
                None,
                time,
                &path,
                "the acceptance carries the result of the publisher check, and the history lists the trust source in force; the verifier did not repeat the signature check",
            ),
            TrustSourceState::NotListed => value(Verdict::Unknown, None, time, &path, "the status history does not list the trust source"),
            TrustSourceState::OtherDigest => value(Verdict::Invalid, Some("PROFILE_TRUST_SOURCE_CHANGED"), time, &path, "the status history lists the trust source with another digest"),
            TrustSourceState::OutsideWindow => value(Verdict::Invalid, Some("PROFILE_UNTRUSTED"), time, &path, "no window of the trust source holds the marker"),
        }
    }

    fn withdrawal_status(&self, marker: &Marker<'_>) -> DispatchValue {
        let time = marker.time;
        match marker.snapshot.withdrawal_status.as_str() {
            "not_withdrawn" => {}
            "withdrawn" => {
                return value(
                    Verdict::Invalid,
                    Some("PROFILE_WITHDRAWN"),
                    time,
                    &[],
                    "the snapshot of the marker says the profile is withdrawn",
                )
            }
            _ => {
                return value(
                    Verdict::Invalid,
                    Some("INPUT_AMBIGUOUS"),
                    time,
                    &[],
                    "the snapshot of the marker has an unknown withdrawal status",
                )
            }
        }
        match self.profile_status(marker.attempt, time) {
            Some(IntervalStatus::Supported) => value(
                Verdict::Valid,
                None,
                time,
                &[],
                "the history lists the profile as supported at the marker",
            ),
            Some(IntervalStatus::Withdrawn) => value(
                Verdict::Invalid,
                Some("PROFILE_WITHDRAWN"),
                time,
                &[],
                "the history lists the profile as withdrawn at the marker",
            ),
            None => {
                let (code, detail) = self.history_gap(marker.attempt);
                value(Verdict::Unknown, code, time, &[], detail)
            }
        }
    }

    fn admission_validity(
        &self,
        marker: &Marker<'_>,
    ) -> (DispatchValue, Option<&'a ExecutionAdmissionEvidence>) {
        let time = marker.time;
        let Some((admission, record)) = self.admission(marker.admission_ref) else {
            return (
                value(
                    Verdict::Unknown,
                    None,
                    time,
                    &[],
                    "the admission that the snapshot names is not in the bundle",
                ),
                None,
            );
        };
        let mut refs = vec![record.entry.path.as_str()];
        if admission.execution_profile_ref != marker.attempt.execution_profile_ref {
            return (
                value(
                    Verdict::Invalid,
                    Some("INPUT_AMBIGUOUS"),
                    time,
                    &refs,
                    "the admission names another profile than the attempt",
                ),
                Some(admission),
            );
        }
        if admission.admission_result != AdmissionResult::Admitted {
            return (
                value(
                    Verdict::Invalid,
                    Some("PRE_DISPATCH_CHECK_DENIED"),
                    time,
                    &refs,
                    "the admission did not admit",
                ),
                Some(admission),
            );
        }
        if time < admission.admitted_at || time >= admission.valid_until {
            return (
                value(
                    Verdict::Invalid,
                    Some("PROFILE_EVIDENCE_STALE"),
                    time,
                    &refs,
                    "the marker is outside the window of the admission",
                ),
                Some(admission),
            );
        }
        let reference = &admission.execution_profile_ref;
        let Some((profile, profile_record)) =
            self.profile(reference.id.as_str(), &reference.version)
        else {
            return (
                value(
                    Verdict::Unknown,
                    None,
                    time,
                    &refs,
                    "the profile of the admission is not in the bundle",
                ),
                Some(admission),
            );
        };
        refs.push(profile_record.entry.path.as_str());
        let Ok(requirements) =
            AdmissionEvidenceRequirements::try_from(&profile.admission_evidence_requirements)
        else {
            return (
                value(
                    Verdict::Invalid,
                    Some("INPUT_AMBIGUOUS"),
                    time,
                    &refs,
                    "the evidence requirements of the profile do not read",
                ),
                Some(admission),
            );
        };
        for requirement in &requirements.0 {
            let candidates: Vec<_> = admission
                .observations
                .iter()
                .filter(|observation| {
                    observation.evidence_type == requirement.evidence_kind
                        && observation.source == requirement.accepted_source
                })
                .collect();
            let fault = match candidates.as_slice() {
                [observation] => check_observation(requirement, observation, time).err().map(
                    |fault| match fault {
                        ObservationFault::Stale => (
                            "PROFILE_EVIDENCE_STALE",
                            "an observation is outside its window or older than its requirement allows",
                        ),
                        ObservationFault::Rejected => (
                            "PROFILE_EVIDENCE_STALE",
                            "an observation does not pass, or its origin is not allowed",
                        ),
                    },
                ),
                [] => Some(("PROFILE_EVIDENCE_STALE", "a requirement has no observation")),
                _ => Some(("INPUT_AMBIGUOUS", "a requirement has more than one observation")),
            };
            if let Some((code, detail)) = fault {
                return (
                    value(Verdict::Invalid, Some(code), time, &refs, detail),
                    Some(admission),
                );
            }
        }
        let answers_a_requirement =
            |observation: &task_runtime_core::records::admission::Observation| {
                requirements.0.iter().any(|requirement| {
                    observation.evidence_type == requirement.evidence_kind
                        && observation.source == requirement.accepted_source
                })
            };
        if !admission.observations.iter().all(answers_a_requirement) {
            return (
                value(
                    Verdict::Invalid,
                    Some("INPUT_AMBIGUOUS"),
                    time,
                    &refs,
                    "an observation answers no requirement of the profile",
                ),
                Some(admission),
            );
        }
        (
            value(
                Verdict::Valid,
                None,
                time,
                &refs,
                "the admission holds, and every requirement has an observation that holds at the marker",
            ),
            Some(admission),
        )
    }

    /// Returns the lease as it stood at the marker, when the bundle proves that state.
    ///
    /// The bundle holds the last state of the lease. When the snapshot names that state, it is
    /// proven. When the record is later, the verifier sets the members that an update may change
    /// back to their first values and compares the digest of the result with the snapshot.
    fn lease_at_marker(
        &self,
        marker: &Marker<'_>,
        admission: Option<&ExecutionAdmissionEvidence>,
    ) -> Option<(ExecutionLease, &'a Record)> {
        let reference = &marker.snapshot.execution_lease_ref;
        let (lease, record) = self.lease(reference)?;
        let version = record.entry.object_version;
        if reference.version == version && record.digest.as_ref() == Some(&reference.digest) {
            return Some((lease.clone(), record));
        }
        if reference.version >= version {
            return None;
        }
        let mut rebuilt = serde_json::to_value(lease).ok()?;
        let members = rebuilt.as_object_mut()?;
        for member in lease_mutable_members() {
            members.insert((*member).to_owned(), first_value(member, admission?)?);
        }
        let rebuilt: ExecutionLease = serde_json::from_value(rebuilt).ok()?;
        (record_reference_digest(&rebuilt).ok()? == reference.digest).then_some((rebuilt, record))
    }

    fn lease_validity(
        &self,
        marker: &Marker<'_>,
        admission: Option<&ExecutionAdmissionEvidence>,
    ) -> (DispatchValue, Option<ExecutionLease>) {
        let time = marker.time;
        let Some((lease, record)) = self.lease_at_marker(marker, admission) else {
            return (
                value(
                    Verdict::Unknown,
                    Some("LEASE_STATE_NOT_HELD"),
                    time,
                    &[],
                    "the bundle does not prove the state of the lease at the marker",
                ),
                None,
            );
        };
        let path = [record.entry.path.as_str()];
        let verdict = if time < lease.issued_at || time >= lease.not_after {
            Some((
                "EXECUTION_LEASE_EXPIRED",
                "the marker is outside the window of the lease",
            ))
        } else if lease.execution_admission_ref != *marker.admission_ref {
            Some((
                "INPUT_AMBIGUOUS",
                "the lease does not name the admission of the snapshot",
            ))
        } else if lease.drain_state != DrainState::None
            || lease.drain_requested_at.is_some()
            || lease.stopped_at.is_some()
            || lease.reason_code != ReasonCode::LeaseActive
        {
            Some((
                "EXECUTION_LEASE_EXPIRED",
                "the lease did not allow a dispatch at the marker",
            ))
        } else {
            None
        };
        let result = match verdict {
            Some((code, detail)) => value(Verdict::Invalid, Some(code), time, &path, detail),
            None => value(
                Verdict::Valid,
                None,
                time,
                &path,
                "the lease held at the marker and allowed a dispatch",
            ),
        };
        (result, Some(lease))
    }

    fn lifecycle_status(
        &self,
        marker: &Marker<'_>,
        admission: Option<&ExecutionAdmissionEvidence>,
        lease: Option<&ExecutionLease>,
    ) -> DispatchValue {
        let time = marker.time;
        let generations = [
            Some(marker.snapshot.lifecycle_generation),
            admission.map(|admission| admission.lifecycle_generation),
            lease.map(|lease| lease.lifecycle_generation),
        ];
        let known: Vec<u64> = generations.iter().flatten().copied().collect();
        if known.windows(2).any(|pair| pair[0] != pair[1]) {
            return value(
                Verdict::Invalid,
                Some("INPUT_AMBIGUOUS"),
                time,
                &[],
                "the lifecycle generations of the snapshot, the admission, and the lease differ",
            );
        }
        match self.profile_status(marker.attempt, time) {
            Some(IntervalStatus::Withdrawn) => value(
                Verdict::Invalid,
                Some("PROFILE_WITHDRAWN"),
                time,
                &[],
                "the history lists the profile as withdrawn at the marker",
            ),
            Some(IntervalStatus::Supported) if known.len() == 3 => value(
                Verdict::Valid,
                None,
                time,
                &[],
                "the generations agree and the history lists the profile as supported",
            ),
            Some(IntervalStatus::Supported) => value(
                Verdict::Unknown,
                None,
                time,
                &[],
                "a record that carries a lifecycle generation is not held",
            ),
            None => {
                let (code, detail) = self.history_gap(marker.attempt);
                value(Verdict::Unknown, code, time, &[], detail)
            }
        }
    }

    /// Reads the state of the same authority at the evaluation time. It never feeds `at_dispatch`.
    fn current_status(&self, marker: &Marker<'_>, evaluation: Instant) -> CurrentStatus {
        let history_status = match self.profile_status(marker.attempt, evaluation) {
            Some(IntervalStatus::Supported) => Status::Valid,
            Some(IntervalStatus::Withdrawn) => Status::Withdrawn,
            None => Status::Unknown,
        };
        let reference = &marker.attempt.execution_profile_ref;
        let newest = self
            .loaded
            .records
            .iter()
            .filter_map(|record| match &record.parsed {
                Parsed::Acceptance(acceptance)
                    if acceptance.execution_profile_ref == *reference =>
                {
                    Some(acceptance.as_ref())
                }
                _ => None,
            })
            .max_by_key(|acceptance| acceptance.acceptance_version);
        let acceptance = match newest {
            None => Status::Unknown,
            Some(acceptance) => match acceptance.decision {
                AcceptanceDecision::Withdrawn => Status::Withdrawn,
                AcceptanceDecision::Rejected => Status::Invalid,
                AcceptanceDecision::Accepted if acceptance.expires_at <= evaluation => {
                    Status::Expired
                }
                AcceptanceDecision::Accepted => Status::Valid,
            },
        };
        let evidence = match self.admission(marker.admission_ref) {
            None => Status::Unknown,
            Some((admission, _)) if admission.valid_until <= evaluation => Status::Expired,
            Some(_) => Status::Valid,
        };
        CurrentStatus {
            support: history_status,
            acceptance,
            withdrawal: history_status,
            evidence,
        }
    }

    /// An attempt that holds a dispatch time or a snapshot was marked once, and the file holds
    /// that marker. A bundle with no marker row, or with two, was edited.
    fn markers_match_attempts(&self, rows: &[Row]) -> Result<(), DispatchFailure> {
        for record in &self.loaded.records {
            let Parsed::Action(attempt) = &record.parsed else {
                continue;
            };
            if attempt.dispatch_started_at.is_none()
                && attempt.dispatch_authority_snapshot.is_none()
            {
                continue;
            }
            let key = [
                KeyPart::Text(attempt.action_id.as_str().to_owned()),
                KeyPart::Text(attempt.attempt_id.as_str().to_owned()),
            ];
            let marked = rows
                .iter()
                .filter(|row| {
                    row.entry.kind == MARKER_KIND
                        && row.entry.object.kind == ObjectKind::Actions
                        && row.entry.object.key == key
                })
                .count();
            let path = &record.entry.path;
            match marked {
                1 => {}
                0 => {
                    return Err(DispatchFailure::Chain(format!(
                        "{path} holds a dispatch, and the file has no marker row about it"
                    )))
                }
                _ => {
                    return Err(DispatchFailure::Chain(format!(
                    "{path} holds a dispatch, and the file has more than one marker row about it"
                )))
                }
            }
        }
        Ok(())
    }

    /// Builds one report for each marker row, in `seq` order.
    pub fn reports(
        &self,
        rows: &[Row],
        evaluation: Instant,
    ) -> Result<Vec<DispatchReport>, DispatchFailure> {
        self.markers_match_attempts(rows)?;
        let mut reports = Vec::new();
        for row in rows.iter().filter(|row| row.entry.kind == MARKER_KIND) {
            let chain = |text: &str| {
                DispatchFailure::Chain(format!("the marker at seq {}: {text}", row.seq))
            };
            let (kind, key) = (&row.entry.object.kind, &row.entry.object.key);
            let (ObjectKind::Actions, [KeyPart::Text(action_id), KeyPart::Text(attempt_id)]) =
                (kind, key.as_slice())
            else {
                return Err(chain("is not about an attempt"));
            };
            let attempt = self
                .action(action_id, attempt_id)
                .ok_or_else(|| chain("names an attempt that the bundle does not hold"))?;
            if attempt.dispatch_started_at != Some(row.entry.at) {
                return Err(chain(
                    "has a time that differs from the dispatch time of the attempt",
                ));
            }
            let snapshot = attempt
                .dispatch_authority_snapshot
                .as_ref()
                .ok_or_else(|| chain("is about an attempt that holds no snapshot"))?;
            let [admission_ref] = snapshot.admission_evidence_refs.as_slice() else {
                return Err(DispatchFailure::Hard(Hard::Input(format!(
                    "the snapshot of the marker at seq {} names {} admissions, not one",
                    row.seq,
                    snapshot.admission_evidence_refs.len()
                ))));
            };
            let marker = Marker {
                attempt,
                snapshot,
                admission_ref,
                time: row.entry.at,
            };
            reports.push(DispatchReport {
                action_id: action_id.clone(),
                attempt_id: attempt_id.clone(),
                dispatch_recorded_at: marker.time,
                execution_profile_ref: serde_json::to_value(&attempt.execution_profile_ref)
                    .unwrap_or(Value::Null),
                execution_profile_acceptance_ref: serde_json::to_value(
                    &attempt.execution_profile_acceptance_ref,
                )
                .unwrap_or(Value::Null),
                execution_admission_ref: serde_json::to_value(admission_ref).unwrap_or(Value::Null),
                execution_lease_ref: serde_json::to_value(&snapshot.execution_lease_ref)
                    .unwrap_or(Value::Null),
                at_dispatch: self.at_dispatch(&marker),
                current_status: self.current_status(&marker, evaluation),
            });
        }
        Ok(reports)
    }
}

#[cfg(test)]
mod tests;
