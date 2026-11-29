//! The report of a verification: the result of each axis, the report of each dispatch, the
//! inputs that came from outside the bundle, and the exit status.

use serde::Serialize;
use serde_json::Value;
use task_runtime_core::canonical;
use task_runtime_core::instant::Instant;

/// The version of the report form.
pub const REPORT_SCHEMA_VERSION: &str = "1";

/// The result of one axis.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AxisResult {
    /// The axis holds.
    Valid,
    /// The axis does not hold.
    Invalid,
    /// The inputs do not decide the axis.
    Unknown,
    /// The axis does not apply to this bundle.
    NotApplicable,
}

/// One axis of the report: a result, a reason, and a sentence of detail.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Axis {
    /// The result.
    pub result: AxisResult,
    /// A reason code, or `None`. Most are the wire names of `ReasonCode`.
    pub reason_code: Option<String>,
    /// A sentence that says what the result rests on.
    pub detail: String,
}

impl Axis {
    /// An axis that holds.
    pub fn valid(detail: impl Into<String>) -> Axis {
        Axis {
            result: AxisResult::Valid,
            reason_code: None,
            detail: detail.into(),
        }
    }

    /// An axis that does not hold.
    pub fn invalid(code: Option<&str>, detail: impl Into<String>) -> Axis {
        Axis {
            result: AxisResult::Invalid,
            reason_code: code.map(str::to_owned),
            detail: detail.into(),
        }
    }

    /// An axis that the inputs do not decide.
    pub fn unknown(code: Option<&str>, detail: impl Into<String>) -> Axis {
        Axis {
            result: AxisResult::Unknown,
            reason_code: code.map(str::to_owned),
            detail: detail.into(),
        }
    }

    /// An axis that does not apply.
    pub fn not_applicable(detail: impl Into<String>) -> Axis {
        Axis {
            result: AxisResult::NotApplicable,
            reason_code: None,
            detail: detail.into(),
        }
    }
}

/// The result of one value of a dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The value holds at the time of the dispatch.
    Valid,
    /// The value does not hold at the time of the dispatch.
    Invalid,
    /// The inputs do not decide the value.
    Unknown,
}

/// One value of a dispatch, judged at the time of the dispatch marker.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DispatchValue {
    /// The result.
    pub result: Verdict,
    /// A reason code, or `None`.
    pub reason_code: Option<String>,
    /// The time of the dispatch marker.
    pub evaluated_at: Instant,
    /// The bundle paths of the files that the result rests on.
    pub evidence_refs: Vec<String>,
    /// A sentence that says what the result rests on.
    pub detail: String,
}

/// The six values of one dispatch and their combination.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AtDispatch {
    /// What the acceptance recorded about the publisher.
    pub publisher_provenance: DispatchValue,
    /// The local acceptance of the profile.
    pub local_acceptance: DispatchValue,
    /// The withdrawal state of the profile.
    pub withdrawal_status: DispatchValue,
    /// The admission evidence.
    pub admission_evidence_validity: DispatchValue,
    /// The execution lease.
    pub lease_validity: DispatchValue,
    /// The lifecycle generation and the support state.
    pub lifecycle_status: DispatchValue,
    /// All six together.
    pub overall: DispatchValue,
}

/// A state of one item at the evaluation time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The item holds now.
    Valid,
    /// The item is withdrawn now.
    Withdrawn,
    /// The item ran out.
    Expired,
    /// The item is rejected.
    Invalid,
    /// The inputs do not decide it.
    Unknown,
}

/// The state of the authority of a dispatch at the evaluation time. It never changes a value of
/// `at_dispatch`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentStatus {
    /// The support state of the profile.
    pub support: Status,
    /// The newest acceptance of the profile.
    pub acceptance: Status,
    /// The withdrawal state of the profile.
    pub withdrawal: Status,
    /// The admission evidence.
    pub evidence: Status,
}

/// The report of one dispatch marker.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DispatchReport {
    /// The action.
    pub action_id: String,
    /// The attempt.
    pub attempt_id: String,
    /// The time of the marker.
    pub dispatch_recorded_at: Instant,
    /// The profile that the attempt names.
    pub execution_profile_ref: Value,
    /// The acceptance that the attempt names.
    pub execution_profile_acceptance_ref: Value,
    /// The admission that the marker snapshot names.
    pub execution_admission_ref: Value,
    /// The lease that the marker snapshot names.
    pub execution_lease_ref: Value,
    /// The values at the time of the marker.
    pub at_dispatch: AtDispatch,
    /// The state at the evaluation time.
    pub current_status: CurrentStatus,
}

/// What came from outside the bundle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExternalInputs {
    /// The digest of the trust store file, or `None` when none was given.
    pub trust_store_digest: Option<String>,
    /// The digest of the status history file, or `None`.
    pub status_history_digest: Option<String>,
    /// The digest of the policy file, or `None`.
    pub verifier_policy_digest: Option<String>,
    /// The evaluation time.
    pub evaluation_time: Instant,
    /// The anchor as given, or `None`.
    pub anchor: Option<String>,
}

/// What the check of the signature found. The report derives both of its signature axes from one
/// value, so a valid signature never sits beside a key that is not trusted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignatureOutcome {
    /// The manifest carries no signature.
    Unsigned,
    /// The key is trusted and the signature verifies.
    Verified,
    /// The key is trusted and the signature does not verify.
    Forged,
    /// No trusted key decides the signature. The text says why.
    KeyUntrusted(String),
}

impl SignatureOutcome {
    /// Returns the `signature` axis and the `key_trust` axis.
    pub fn axes(&self) -> (Axis, Axis) {
        match self {
            Self::Unsigned => (
                Axis::not_applicable("the manifest has no signature"),
                Axis::not_applicable("the manifest has no signature"),
            ),
            Self::Verified => (
                Axis::valid("the signature verifies over the manifest digest"),
                Axis::valid("the key identifier names a key in the trust store"),
            ),
            Self::Forged => (
                Axis::invalid(None, "the signature does not verify under the trusted key"),
                Axis::valid("the key identifier names a key in the trust store"),
            ),
            Self::KeyUntrusted(why) => (
                Axis::unknown(
                    Some("KEY_TRUST_MISSING"),
                    format!("the signature cannot be checked: {why}"),
                ),
                Axis::unknown(Some("KEY_TRUST_MISSING"), why.clone()),
            ),
        }
    }

    /// Returns whether the manifest is signed.
    pub fn is_signed(&self) -> bool {
        !matches!(self, Self::Unsigned)
    }
}

/// The report of a verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerifierReport {
    /// The version of the report form.
    pub schema_version: &'static str,
    /// The bundle, or `None` when the manifest cannot be read.
    pub bundle_id: Option<String>,
    /// The task, or `None` when the manifest cannot be read.
    pub task_id: Option<String>,
    /// The files, their listing, and their digests.
    pub schema: Axis,
    /// The evidence rows and the binding of the records.
    pub chain: Axis,
    /// The signature over the manifest digest.
    pub signature: Axis,
    /// The trust in the signing key.
    pub key_trust: Axis,
    /// Whether the bundle is the newest state.
    pub freshness: Axis,
    /// Whether the chain file holds every row.
    pub completeness: Axis,
    /// One report for each dispatch marker, in `seq` order.
    pub dispatches: Vec<DispatchReport>,
    /// The inputs from outside the bundle.
    pub external_inputs: ExternalInputs,
    /// The process exit status.
    pub exit_status: u8,
}

impl VerifierReport {
    /// Returns the report as one RFC 8785 object.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_value(self)
            .ok()
            .and_then(|value| canonical::bytes(&value).ok())
            .unwrap_or_default()
    }
}
