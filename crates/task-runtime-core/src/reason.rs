//! Stable reasons and the condition required before retry.

use serde::Serialize;

/// A category of condition that can make retry safe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retry {
    /// The same operation cannot be retried.
    NotRetryable,
    /// Local configuration or caller identity must change.
    AfterConfigurationChange,
    /// Accepted authority must be refreshed.
    AfterFreshAuthority,
    /// The caller must read the current state after a conflict.
    Conflict,
    /// Policy or an enforceable usage bound must change.
    AfterPolicyOrBoundChange,
    /// The dependency must be checked again.
    AfterDependencyCheck,
    /// The resolved execution profile must receive fresh admission.
    AfterFreshAdmission,
    /// Work must start in a new run epoch.
    NewRunEpoch,
    /// The exact required approval must be supplied or read.
    ExactApproval,
    /// An authoritative reconciliation must complete.
    ReconciliationRequired,
    /// Typed adapter policy must explicitly allow a retry.
    NeverAutomatic,
    /// Recovery must complete before dispatch.
    AfterRecovery,
    /// A specified backoff and fresh coordinator check must complete.
    Backoff,
    /// A new signed statement or decision is required.
    NewStatement,
}

/// A stable machine-readable reason for a runtime decision or failure.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, thiserror::Error)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    /// Recovery requires a newer policy and administrator clearance.
    #[error("ORG_RESTORE_FENCE_ACTIVE")]
    OrgRestoreFenceActive,
    /// The attempt lacks independent approvals.
    #[error("ORG_THRESHOLD_UNSATISFIED")]
    OrgThresholdUnsatisfied,
    /// A unit has insufficient operations remaining.
    #[error("ORG_BUDGET_EXCEEDED")]
    OrgBudgetExceeded,
    /// A unit lacks an envelope for the charge month.
    #[error("ORG_BUDGET_ENVELOPE_MISSING")]
    OrgBudgetEnvelopeMissing,
    /// The signing key or grant issuer lacks authority.
    #[error("ORG_ISSUER_UNAUTHORIZED")]
    OrgIssuerUnauthorized,
    /// An ancestor or the selected unit is frozen.
    #[error("ORG_UNIT_FROZEN")]
    OrgUnitFrozen,
    /// The selected unit does not exist.
    #[error("ORG_UNIT_UNKNOWN")]
    OrgUnitUnknown,
    /// A unit with open reservations cannot be moved or removed.
    #[error("ORG_POLICY_OPEN_RESERVATIONS")]
    OrgPolicyOpenReservations,
    /// The revision conflicts with an installed policy.
    #[error("ORG_POLICY_CONFLICT")]
    OrgPolicyConflict,
    /// No current policy satisfies the configured revision floor.
    #[error("ORG_POLICY_EXPIRED")]
    OrgPolicyExpired,
    /// The policy and the request name different organizations.
    #[error("ORG_POLICY_ORG_MISMATCH")]
    OrgPolicyOrgMismatch,
    /// No authorized local compaction supply is available.
    #[error("COMPACTION_DENIED")]
    CompactionDenied,
    /// The peer has no local principal mapping.
    #[error("AUTH_PEER_UNMAPPED")]
    AuthPeerUnmapped,
    /// The local principal lacks the required role.
    #[error("AUTH_ROLE_DENIED")]
    AuthRoleDenied,
    /// A required independent authorization was missing or refused.
    #[error("AUTHORITY_DENIED")]
    AuthorityDenied,
    /// The schema or digest suite is unsupported.
    #[error("SCHEMA_UNSUPPORTED")]
    SchemaUnsupported,
    /// The input has more than one valid interpretation or violates its exact form.
    #[error("INPUT_AMBIGUOUS")]
    InputAmbiguous,
    /// A security record contains an unknown field.
    #[error("UNKNOWN_SECURITY_FIELD")]
    UnknownSecurityField,
    /// An idempotency key was reused with different input.
    #[error("IDEMPOTENCY_CONFLICT")]
    IdempotencyConflict,
    /// A state version is no longer current.
    #[error("STALE_STATE_VERSION")]
    StaleStateVersion,
    /// The inspected taint set or defense policy changed.
    #[error("STALE_INSPECTION")]
    StaleInspection,
    /// Required grant authority is absent.
    #[error("GRANT_MISSING")]
    GrantMissing,
    /// Grant authority has expired.
    #[error("GRANT_EXPIRED")]
    GrantExpired,
    /// Grant authority has been revoked.
    #[error("GRANT_REVOKED")]
    GrantRevoked,
    /// The policy bound to authority has changed.
    #[error("POLICY_CHANGED")]
    PolicyChanged,
    /// The exact required approval is absent.
    #[error("APPROVAL_REQUIRED")]
    ApprovalRequired,
    /// Approval authority has expired.
    #[error("APPROVAL_EXPIRED")]
    ApprovalExpired,
    /// Approval does not bind the proposed operation digest.
    #[error("APPROVAL_DIGEST_MISMATCH")]
    ApprovalDigestMismatch,
    /// Approval authority has already been consumed.
    #[error("APPROVAL_CONSUMED")]
    ApprovalConsumed,
    /// The required budget cannot be reserved.
    #[error("BUDGET_UNAVAILABLE")]
    BudgetUnavailable,
    /// The price needed for an enforceable budget is unknown.
    #[error("PRICE_UNKNOWN")]
    PriceUnknown,
    /// The required usage bound cannot be enforced.
    #[error("USAGE_BOUND_UNENFORCEABLE")]
    UsageBoundUnenforceable,
    /// A required dependency is unavailable.
    #[error("DEPENDENCY_UNAVAILABLE")]
    DependencyUnavailable,
    /// Target authorization cannot be checked.
    #[error("TARGET_AUTHORIZATION_UNAVAILABLE")]
    TargetAuthorizationUnavailable,
    /// The execution profile lacks an accepted trust basis.
    #[error("PROFILE_UNTRUSTED")]
    ProfileUntrusted,
    /// The trust source for the execution profile has changed.
    #[error("PROFILE_TRUST_SOURCE_CHANGED")]
    ProfileTrustSourceChanged,
    /// The execution profile has been withdrawn.
    #[error("PROFILE_WITHDRAWN")]
    ProfileWithdrawn,
    /// The execution profile uses unsupported capabilities.
    #[error("PROFILE_UNSUPPORTED")]
    ProfileUnsupported,
    /// The execution profile has expired.
    #[error("PROFILE_EXPIRED")]
    ProfileExpired,
    /// The execution profile is incompatible with the work.
    #[error("PROFILE_INCOMPATIBLE")]
    ProfileIncompatible,
    /// Required execution profile evidence is stale.
    #[error("PROFILE_EVIDENCE_STALE")]
    ProfileEvidenceStale,
    /// The resolved execution profile instance has changed.
    #[error("PROFILE_INSTANCE_CHANGED")]
    ProfileInstanceChanged,
    /// Compatible lifecycle status cannot be established.
    #[error("LIFECYCLE_STATUS_UNAVAILABLE")]
    LifecycleStatusUnavailable,
    /// The execution lease has expired.
    #[error("EXECUTION_LEASE_EXPIRED")]
    ExecutionLeaseExpired,
    /// Trusted time cannot be established.
    #[error("TRUSTED_TIME_UNCERTAIN")]
    TrustedTimeUncertain,
    /// The lifecycle requires running work to drain.
    #[error("LIFECYCLE_DRAIN_REQUIRED")]
    LifecycleDrainRequired,
    /// A pre-dispatch authority or admission check denied the attempt.
    #[error("PRE_DISPATCH_CHECK_DENIED")]
    PreDispatchCheckDenied,
    /// A pre-dispatch check did not complete.
    #[error("PRE_DISPATCH_INTERRUPTED")]
    PreDispatchInterrupted,
    /// The target denied the typed operation.
    #[error("TARGET_DENIED")]
    TargetDenied,
    /// The target reported a typed conflict.
    #[error("TARGET_CONFLICT")]
    TargetConflict,
    /// A proposal exceeds the simulation limits.
    #[error("ENVELOPE_BOUNDS_EXCEEDED")]
    EnvelopeBoundsExceeded,
    /// The envelope no longer accepts setpoints.
    #[error("ENVELOPE_CLOSED")]
    EnvelopeClosed,
    /// The effect outcome cannot be established.
    #[error("OUTCOME_UNKNOWN")]
    OutcomeUnknown,
    /// The effect requires authoritative reconciliation.
    #[error("RECONCILIATION_REQUIRED")]
    ReconciliationRequired,
    /// Restored state is quarantined until recovery completes.
    #[error("QUARANTINED_RESTORE")]
    QuarantinedRestore,
    /// In-flight state is quarantined until recovery completes.
    #[error("QUARANTINED_INFLIGHT")]
    QuarantinedInflight,
    /// The authority coordinator is unavailable.
    #[error("COORDINATOR_UNAVAILABLE")]
    CoordinatorUnavailable,
    /// The authority coordinator rejected request authentication.
    #[error("COORDINATOR_AUTH_REJECTED")]
    CoordinatorAuthRejected,
    /// The authority coordinator refused the installation, key, or organization.
    #[error("COORDINATOR_REFUSED")]
    CoordinatorRefused,
    /// The authority coordinator denied the authority request.
    #[error("COORDINATOR_DENIED")]
    CoordinatorDenied,
    /// A signed authority statement is invalid.
    #[error("STATEMENT_INVALID")]
    StatementInvalid,
    /// The signing credential is not accepted.
    #[error("CREDENTIAL_UNACCEPTED")]
    CredentialUnaccepted,
    /// The signing credential has been withdrawn.
    #[error("CREDENTIAL_WITHDRAWN")]
    CredentialWithdrawn,
    /// The signing credential has been suspended.
    #[error("CREDENTIAL_SUSPENDED")]
    CredentialSuspended,
    /// The signing credential has expired.
    #[error("CREDENTIAL_EXPIRED")]
    CredentialExpired,
    /// The signing credential is not trusted.
    #[error("CREDENTIAL_UNTRUSTED")]
    CredentialUntrusted,
    /// A signed grant decision is invalid for its schema, credential, or policy.
    #[error("GRANT_DECISION_INVALID")]
    GrantDecisionInvalid,
    /// Credential acceptance could not verify the required attestation.
    #[error("ATTESTATION_UNTRUSTED")]
    AttestationUntrusted,
    /// An imported item names work or authority outside coordinator scope.
    #[error("ITEM_OUT_OF_SCOPE")]
    ItemOutOfScope,
    /// The local profile decision accepted the profile.
    #[error("ACCEPTED")]
    Accepted,
    /// Admission was granted for this instance.
    #[error("ADMITTED")]
    Admitted,
    /// The execution lease is inside its bound.
    #[error("LEASE_ACTIVE")]
    LeaseActive,
    /// The lease ended without expiry, daemon loss, time uncertainty, or maintenance.
    #[error("NORMAL_STOP")]
    NormalStop,
}

impl ReasonCode {
    /// Returns the category of condition required before retry.
    pub fn retry(&self) -> Retry {
        match self {
            Self::AuthPeerUnmapped
            | Self::OrgIssuerUnauthorized
            | Self::AuthorityDenied
            | Self::AuthRoleDenied
            | Self::CoordinatorAuthRejected
            | Self::AttestationUntrusted => Retry::AfterConfigurationChange,
            Self::SchemaUnsupported
            | Self::OrgPolicyOrgMismatch
            | Self::InputAmbiguous
            | Self::UnknownSecurityField
            | Self::CoordinatorRefused
            | Self::CoordinatorDenied
            | Self::ItemOutOfScope
            | Self::Accepted
            | Self::Admitted
            | Self::LeaseActive
            | Self::EnvelopeClosed
            | Self::EnvelopeBoundsExceeded
            | Self::NormalStop => Retry::NotRetryable,
            Self::OrgPolicyConflict
            | Self::OrgPolicyOpenReservations
            | Self::IdempotencyConflict
            | Self::StaleStateVersion => Retry::Conflict,
            Self::GrantMissing
            | Self::GrantExpired
            | Self::GrantRevoked
            | Self::OrgPolicyExpired
            | Self::OrgUnitUnknown
            | Self::OrgUnitFrozen
            | Self::PolicyChanged
            | Self::PreDispatchCheckDenied
            | Self::StaleInspection
            | Self::PreDispatchInterrupted => Retry::AfterFreshAuthority,
            Self::OrgThresholdUnsatisfied
            | Self::ApprovalRequired
            | Self::ApprovalExpired
            | Self::ApprovalDigestMismatch
            | Self::ApprovalConsumed => Retry::ExactApproval,
            Self::CompactionDenied
            | Self::OrgBudgetEnvelopeMissing
            | Self::OrgBudgetExceeded
            | Self::BudgetUnavailable
            | Self::PriceUnknown
            | Self::UsageBoundUnenforceable => Retry::AfterPolicyOrBoundChange,
            Self::DependencyUnavailable | Self::TargetAuthorizationUnavailable => {
                Retry::AfterDependencyCheck
            }
            Self::ProfileUntrusted
            | Self::ProfileTrustSourceChanged
            | Self::ProfileWithdrawn
            | Self::ProfileUnsupported
            | Self::ProfileExpired
            | Self::ProfileIncompatible
            | Self::ProfileEvidenceStale
            | Self::ProfileInstanceChanged
            | Self::LifecycleStatusUnavailable => Retry::AfterFreshAdmission,
            Self::ExecutionLeaseExpired
            | Self::TrustedTimeUncertain
            | Self::LifecycleDrainRequired => Retry::NewRunEpoch,
            Self::TargetDenied | Self::TargetConflict => Retry::NeverAutomatic,
            Self::OutcomeUnknown | Self::ReconciliationRequired => Retry::ReconciliationRequired,
            Self::OrgRestoreFenceActive | Self::QuarantinedRestore | Self::QuarantinedInflight => {
                Retry::AfterRecovery
            }
            Self::CoordinatorUnavailable => Retry::Backoff,
            Self::StatementInvalid
            | Self::CredentialUnaccepted
            | Self::CredentialWithdrawn
            | Self::CredentialSuspended
            | Self::CredentialExpired
            | Self::CredentialUntrusted
            | Self::GrantDecisionInvalid => Retry::NewStatement,
        }
    }

    /// Returns the exact condition text that governs retry for this reason.
    pub fn retry_condition(&self) -> &'static str {
        match self {
            Self::AuthPeerUnmapped | Self::OrgIssuerUnauthorized | Self::AuthorityDenied | Self::AuthRoleDenied => {
                "Not retryable until local role configuration or caller principal changes."
            }
            Self::SchemaUnsupported | Self::OrgPolicyOrgMismatch | Self::InputAmbiguous | Self::UnknownSecurityField => {
                "Not retryable with the same payload."
            }
            Self::OrgPolicyConflict | Self::OrgPolicyOpenReservations | Self::IdempotencyConflict | Self::StaleStateVersion => {
                "Conflict; caller must read current state. Never retry a changed payload under the same key."
            }
            Self::StaleInspection | Self::GrantMissing | Self::GrantExpired | Self::GrantRevoked | Self::OrgPolicyExpired | Self::OrgUnitUnknown | Self::OrgUnitFrozen | Self::PolicyChanged => {
                "Retry only after accepted fresh authority; no automatic grant substitution."
            }
            Self::OrgThresholdUnsatisfied | Self::ApprovalRequired
            | Self::ApprovalExpired
            | Self::ApprovalDigestMismatch
            | Self::ApprovalConsumed => {
                "Pause for the exact required approval or read the existing bound claim."
            }
            Self::CompactionDenied | Self::OrgBudgetEnvelopeMissing | Self::OrgBudgetExceeded | Self::BudgetUnavailable | Self::PriceUnknown | Self::UsageBoundUnenforceable => {
                "Retry only after policy or enforceable bound changes."
            }
            Self::DependencyUnavailable | Self::TargetAuthorizationUnavailable => {
                "Retry only after a fresh dependency check."
            }
            Self::ProfileUntrusted
            | Self::ProfileTrustSourceChanged
            | Self::ProfileWithdrawn
            | Self::ProfileUnsupported
            | Self::ProfileExpired
            | Self::ProfileIncompatible
            | Self::ProfileEvidenceStale
            | Self::ProfileInstanceChanged
            | Self::LifecycleStatusUnavailable => {
                "Retry only after local acceptance of a supported compatible profile under the current trust source, current non-withdrawn status, fresh admission for the resolved instance, and fresh required evidence."
            }
            Self::ExecutionLeaseExpired
            | Self::TrustedTimeUncertain
            | Self::LifecycleDrainRequired => {
                "No new privileged or billable work. Retry only in a new run epoch after fresh authority, admission, lease, trusted time, and compatible lifecycle status."
            }
            Self::PreDispatchCheckDenied | Self::PreDispatchInterrupted => {
                "The attempt is known no-effect only when no `Dispatching` marker exists. Read the exact underlying reason, settle cost independently, and obtain fresh authority before an allowed retry."
            }
            Self::EnvelopeClosed | Self::EnvelopeBoundsExceeded => "An envelope cannot resume after a stop.",
Self::TargetDenied | Self::TargetConflict => {
                "Follow the typed adapter policy; do not generalize as transient."
            }
            Self::OutcomeUnknown | Self::ReconciliationRequired => {
                "Never automatic; authoritative query or named manual reconciliation required."
            }
            Self::OrgRestoreFenceActive | Self::QuarantinedRestore | Self::QuarantinedInflight => {
                "Never dispatch until recovery completes."
            }
            Self::CoordinatorUnavailable => {
                "No attempt is created and the task pauses in `PausedDependency`; retry under the coordinator back-off, including a signature the coordinator refused as expired or not yet valid and a `deny` with `retryable` `true`. Imported authority never dispatches offline."
            }
            Self::CoordinatorAuthRejected => {
                "The coordinator rejected the request signature as invalid; the task pauses until a signed poll of that coordinator succeeds or local key configuration changes."
            }
            Self::CoordinatorRefused => {
                "The coordinator refused the installation, key, or organization; all authority imported from it becomes unusable, and every task that holds it records a durable cancellation request and closes as `Cancelled` after reconciliation."
            }
            Self::CoordinatorDenied => {
                "No attempt is created; the denied authority becomes unusable, and every task that holds it records a durable cancellation request and closes as `Cancelled` after reconciliation. Replacement work needs a new task."
            }
            Self::StatementInvalid
            | Self::CredentialUnaccepted
            | Self::CredentialWithdrawn
            | Self::CredentialSuspended
            | Self::CredentialExpired
            | Self::CredentialUntrusted => {
                "Not retryable with the same statement; a new statement from an accepted, current, trust-listed credential is required."
            }
            Self::GrantDecisionInvalid => {
                "The signed grant decision is outside its schema, the issuer credential scope, or the accepted local policy; not retryable with the same item."
            }
            Self::AttestationUntrusted => {
                "Credential acceptance refused: the attestation is not a verified `packed` attestation over the recorded client data hash that chains to the authenticator trust list; enroll a trust-listed key."
            }
            Self::ItemOutOfScope => {
                "Import recorded with no effect: an authority-reducing item named work or authority that its coordinator did not bring in."
            }
            Self::Accepted | Self::Admitted | Self::LeaseActive | Self::NormalStop => {
                "Not retryable; the result succeeded and there is nothing to retry."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_has_the_specified_spelling_and_retry_rule() {
        let rows = [
            (
                ReasonCode::AuthorityDenied,
                "AUTHORITY_DENIED",
                Retry::AfterConfigurationChange,
            ),
            (
                ReasonCode::AuthPeerUnmapped,
                "AUTH_PEER_UNMAPPED",
                Retry::AfterConfigurationChange,
            ),
            (
                ReasonCode::AuthRoleDenied,
                "AUTH_ROLE_DENIED",
                Retry::AfterConfigurationChange,
            ),
            (
                ReasonCode::SchemaUnsupported,
                "SCHEMA_UNSUPPORTED",
                Retry::NotRetryable,
            ),
            (
                ReasonCode::InputAmbiguous,
                "INPUT_AMBIGUOUS",
                Retry::NotRetryable,
            ),
            (
                ReasonCode::UnknownSecurityField,
                "UNKNOWN_SECURITY_FIELD",
                Retry::NotRetryable,
            ),
            (
                ReasonCode::IdempotencyConflict,
                "IDEMPOTENCY_CONFLICT",
                Retry::Conflict,
            ),
            (
                ReasonCode::StaleStateVersion,
                "STALE_STATE_VERSION",
                Retry::Conflict,
            ),
            (
                ReasonCode::GrantMissing,
                "GRANT_MISSING",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::GrantExpired,
                "GRANT_EXPIRED",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::GrantRevoked,
                "GRANT_REVOKED",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::PolicyChanged,
                "POLICY_CHANGED",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::ApprovalRequired,
                "APPROVAL_REQUIRED",
                Retry::ExactApproval,
            ),
            (
                ReasonCode::ApprovalExpired,
                "APPROVAL_EXPIRED",
                Retry::ExactApproval,
            ),
            (
                ReasonCode::ApprovalDigestMismatch,
                "APPROVAL_DIGEST_MISMATCH",
                Retry::ExactApproval,
            ),
            (
                ReasonCode::ApprovalConsumed,
                "APPROVAL_CONSUMED",
                Retry::ExactApproval,
            ),
            (
                ReasonCode::BudgetUnavailable,
                "BUDGET_UNAVAILABLE",
                Retry::AfterPolicyOrBoundChange,
            ),
            (
                ReasonCode::PriceUnknown,
                "PRICE_UNKNOWN",
                Retry::AfterPolicyOrBoundChange,
            ),
            (
                ReasonCode::UsageBoundUnenforceable,
                "USAGE_BOUND_UNENFORCEABLE",
                Retry::AfterPolicyOrBoundChange,
            ),
            (
                ReasonCode::DependencyUnavailable,
                "DEPENDENCY_UNAVAILABLE",
                Retry::AfterDependencyCheck,
            ),
            (
                ReasonCode::TargetAuthorizationUnavailable,
                "TARGET_AUTHORIZATION_UNAVAILABLE",
                Retry::AfterDependencyCheck,
            ),
            (
                ReasonCode::ProfileUntrusted,
                "PROFILE_UNTRUSTED",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileTrustSourceChanged,
                "PROFILE_TRUST_SOURCE_CHANGED",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileWithdrawn,
                "PROFILE_WITHDRAWN",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileUnsupported,
                "PROFILE_UNSUPPORTED",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileExpired,
                "PROFILE_EXPIRED",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileIncompatible,
                "PROFILE_INCOMPATIBLE",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileEvidenceStale,
                "PROFILE_EVIDENCE_STALE",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ProfileInstanceChanged,
                "PROFILE_INSTANCE_CHANGED",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::LifecycleStatusUnavailable,
                "LIFECYCLE_STATUS_UNAVAILABLE",
                Retry::AfterFreshAdmission,
            ),
            (
                ReasonCode::ExecutionLeaseExpired,
                "EXECUTION_LEASE_EXPIRED",
                Retry::NewRunEpoch,
            ),
            (
                ReasonCode::TrustedTimeUncertain,
                "TRUSTED_TIME_UNCERTAIN",
                Retry::NewRunEpoch,
            ),
            (
                ReasonCode::LifecycleDrainRequired,
                "LIFECYCLE_DRAIN_REQUIRED",
                Retry::NewRunEpoch,
            ),
            (
                ReasonCode::PreDispatchCheckDenied,
                "PRE_DISPATCH_CHECK_DENIED",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::StaleInspection,
                "STALE_INSPECTION",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::PreDispatchInterrupted,
                "PRE_DISPATCH_INTERRUPTED",
                Retry::AfterFreshAuthority,
            ),
            (
                ReasonCode::TargetDenied,
                "TARGET_DENIED",
                Retry::NeverAutomatic,
            ),
            (
                ReasonCode::TargetConflict,
                "TARGET_CONFLICT",
                Retry::NeverAutomatic,
            ),
            (
                ReasonCode::OutcomeUnknown,
                "OUTCOME_UNKNOWN",
                Retry::ReconciliationRequired,
            ),
            (
                ReasonCode::ReconciliationRequired,
                "RECONCILIATION_REQUIRED",
                Retry::ReconciliationRequired,
            ),
            (
                ReasonCode::QuarantinedRestore,
                "QUARANTINED_RESTORE",
                Retry::AfterRecovery,
            ),
            (
                ReasonCode::QuarantinedInflight,
                "QUARANTINED_INFLIGHT",
                Retry::AfterRecovery,
            ),
            (
                ReasonCode::CoordinatorUnavailable,
                "COORDINATOR_UNAVAILABLE",
                Retry::Backoff,
            ),
            (
                ReasonCode::CoordinatorAuthRejected,
                "COORDINATOR_AUTH_REJECTED",
                Retry::AfterConfigurationChange,
            ),
            (
                ReasonCode::CoordinatorRefused,
                "COORDINATOR_REFUSED",
                Retry::NotRetryable,
            ),
            (
                ReasonCode::CoordinatorDenied,
                "COORDINATOR_DENIED",
                Retry::NotRetryable,
            ),
            (
                ReasonCode::StatementInvalid,
                "STATEMENT_INVALID",
                Retry::NewStatement,
            ),
            (
                ReasonCode::CredentialUnaccepted,
                "CREDENTIAL_UNACCEPTED",
                Retry::NewStatement,
            ),
            (
                ReasonCode::CredentialWithdrawn,
                "CREDENTIAL_WITHDRAWN",
                Retry::NewStatement,
            ),
            (
                ReasonCode::CredentialSuspended,
                "CREDENTIAL_SUSPENDED",
                Retry::NewStatement,
            ),
            (
                ReasonCode::CredentialExpired,
                "CREDENTIAL_EXPIRED",
                Retry::NewStatement,
            ),
            (
                ReasonCode::CredentialUntrusted,
                "CREDENTIAL_UNTRUSTED",
                Retry::NewStatement,
            ),
            (
                ReasonCode::GrantDecisionInvalid,
                "GRANT_DECISION_INVALID",
                Retry::NewStatement,
            ),
            (
                ReasonCode::AttestationUntrusted,
                "ATTESTATION_UNTRUSTED",
                Retry::AfterConfigurationChange,
            ),
            (
                ReasonCode::ItemOutOfScope,
                "ITEM_OUT_OF_SCOPE",
                Retry::NotRetryable,
            ),
            (ReasonCode::Accepted, "ACCEPTED", Retry::NotRetryable),
            (ReasonCode::Admitted, "ADMITTED", Retry::NotRetryable),
            (ReasonCode::LeaseActive, "LEASE_ACTIVE", Retry::NotRetryable),
            (
                ReasonCode::EnvelopeBoundsExceeded,
                "ENVELOPE_BOUNDS_EXCEEDED",
                Retry::NotRetryable,
            ),
            (
                ReasonCode::EnvelopeClosed,
                "ENVELOPE_CLOSED",
                Retry::NotRetryable,
            ),
            (ReasonCode::NormalStop, "NORMAL_STOP", Retry::NotRetryable),
        ];
        // This count guards row drift, not variant coverage: it counts `rows`, not the enum, so a
        // variant added without a row here is still untested. Add the row when adding a variant.
        assert_eq!(rows.len(), 61);
        for (reason, spelling, retry) in rows {
            assert_eq!(reason.to_string(), spelling);
            assert_eq!(
                serde_json::to_string(&reason).unwrap(),
                format!("\"{spelling}\"")
            );
            assert_eq!(reason.retry(), retry);
            assert!(!reason.retry_condition().is_empty());
        }
    }
}
