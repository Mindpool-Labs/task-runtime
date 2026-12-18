//! Strict interrupt envelopes for a host-bound run.
use crate::digest::Digest;
use serde::{Deserialize, Serialize};

/// Closed unit values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    /// Operations.
    Operations,
    /// Tokens.
    Tokens,
}
/// Closed directive code values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectiveCode {
    /// Operation approved.
    OperationApproved,
    /// Operation denied.
    OperationDenied,
    /// Scope narrowed.
    ScopeNarrowed,
}
/// Closed revocation reason code values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReasonCode {
    /// Policy changed.
    PolicyChanged,
    /// Grant revoked.
    GrantRevoked,
    /// Operator revoked.
    OperatorRevoked,
    /// Lease expired.
    LeaseExpired,
}
/// Closed guard reason code values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardReasonCode {
    /// Origin not allowed.
    OriginNotAllowed,
    /// Method not allowed.
    MethodNotAllowed,
    /// Navigation blocked.
    NavigationBlocked,
    /// Download blocked.
    DownloadBlocked,
    /// Form submit requires approval.
    FormSubmitRequiresApproval,
    /// Mutation requires approval.
    MutationRequiresApproval,
    /// Credential boundary blocked.
    CredentialBoundaryBlocked,
    /// Dom injection suspected.
    DomInjectionSuspected,
    /// Budget exhausted.
    BudgetExhausted,
    /// Grant expired.
    GrantExpired,
    /// Grant revoked.
    GrantRevoked,
    /// Takeover active.
    TakeoverActive,
    /// Input ambiguous.
    InputAmbiguous,
    /// Invalid signature.
    InvalidSignature,
    /// Invalid grant.
    InvalidGrant,
    /// Invalid approval.
    InvalidApproval,
    /// Deadline expired.
    DeadlineExpired,
    /// Replay.
    Replay,
    /// Invalid ledger.
    InvalidLedger,
    /// Ledger full.
    LedgerFull,
    /// Background request denied.
    BackgroundRequestDenied,
    /// Uninspectable request body.
    UninspectableRequestBody,
    /// Read only.
    ReadOnly,
    /// Action denied.
    ActionDenied,
    /// Stale element.
    StaleElement,
    /// Invalid request.
    InvalidRequest,
}
/// Closed allowed alternative code values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedAlternativeCode {
    /// Read only snapshot.
    ReadOnlySnapshot,
    /// Request operator approval.
    RequestOperatorApproval,
    /// Use allowlisted origin.
    UseAllowlistedOrigin,
    /// Wait for takeover end.
    WaitForTakeoverEnd,
    /// Abort action.
    AbortAction,
    /// None.
    None,
}
/// Closed advisory values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Advisory {
    /// Advisory.
    Advisory,
}
/// Closed directive values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Directive {
    /// Directive.
    Directive,
}
/// Closed halt values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Halt {
    /// Halt.
    Halt,
}
/// Closed drain values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Drain {
    /// Drain.
    Drain,
}
/// Data for budget_watermark.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetWatermark {
    /// Unit.
    pub unit: Unit,
    /// Budget used ppm.
    pub budget_used_ppm: u64,
    /// Remaining units.
    pub remaining_units: u64,
}
/// Data for lease_expiring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseExpiring {
    /// Lease expires at ms.
    pub lease_expires_at_ms: u64,
}
/// Data for approver_directive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverDirective {
    /// Directive code.
    pub directive_code: DirectiveCode,
    /// Pending operation digest.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_digest"
    )]
    pub pending_operation_digest: Option<Digest>,
    /// Applied policy generation.
    pub applied_policy_generation: u64,
}
/// Data for browser_guard_intercept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserGuardIntercept {
    /// Guard reason code.
    pub guard_reason_code: GuardReasonCode,
    /// Allowed alternative code.
    pub allowed_alternative_code: AllowedAlternativeCode,
}
/// Data for policy_revoked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevoked {
    /// Revocation reason code.
    pub revocation_reason_code: RevocationReasonCode,
    /// Revoked generation.
    pub revoked_generation: u64,
}
fn present_digest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Digest>, D::Error> {
    Digest::deserialize(d).map(Some)
}
/// The kind fixes both severity and payload shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Interrupt {
    /// Budget watermark.
    BudgetWatermark {
        /// Delivery priority.
        severity: Advisory,
        /// Host data.
        payload: BudgetWatermark,
    },
    /// Lease expiring.
    LeaseExpiring {
        /// Delivery priority.
        severity: Drain,
        /// Host data.
        payload: LeaseExpiring,
        /// Last permitted instant.
        effective_deadline_ms: u64,
    },
    /// Approver directive.
    ApproverDirective {
        /// Delivery priority.
        severity: Directive,
        /// Host data.
        payload: ApproverDirective,
    },
    /// Browser guard intercept.
    BrowserGuardIntercept {
        /// Delivery priority.
        severity: Directive,
        /// Host data.
        payload: BrowserGuardIntercept,
    },
    /// Policy revoked.
    PolicyRevoked {
        /// Delivery priority.
        severity: Halt,
        /// Host data.
        payload: PolicyRevoked,
    },
}
/// An interrupt with a checked deadline and consistent browser codes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Interrupt", into = "Interrupt", deny_unknown_fields)]
pub struct BridgeInterruptV1(Interrupt);
impl BridgeInterruptV1 {
    /// Returns the validated event.
    pub fn event(&self) -> &Interrupt {
        &self.0
    }
}
impl TryFrom<Interrupt> for BridgeInterruptV1 {
    type Error = &'static str;
    fn try_from(value: Interrupt) -> Result<Self, Self::Error> {
        match &value {
            Interrupt::LeaseExpiring {
                payload,
                effective_deadline_ms,
                ..
            } if *effective_deadline_ms > payload.lease_expires_at_ms => {
                return Err("deadline exceeds lease")
            }
            Interrupt::BrowserGuardIntercept { payload, .. } => {
                use AllowedAlternativeCode as A;
                use GuardReasonCode::*;
                let expected = match payload.guard_reason_code {
                    OriginNotAllowed => A::UseAllowlistedOrigin,
                    FormSubmitRequiresApproval | MutationRequiresApproval => {
                        A::RequestOperatorApproval
                    }
                    TakeoverActive => A::WaitForTakeoverEnd,
                    ReadOnly | StaleElement => A::ReadOnlySnapshot,
                    GrantRevoked => A::None,
                    _ => A::AbortAction,
                };
                if payload.allowed_alternative_code != expected {
                    return Err("inconsistent alternative");
                }
            }
            _ => {}
        }
        Ok(Self(value))
    }
}
impl From<BridgeInterruptV1> for Interrupt {
    fn from(event: BridgeInterruptV1) -> Self {
        event.0
    }
}
