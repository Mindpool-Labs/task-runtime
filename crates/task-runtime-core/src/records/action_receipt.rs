//! Action receipts keep bounded target evidence and settlement state.

use super::grant::BudgetValues;
use super::{
    bounded_string, bounded_strings, optional_bounded_string, optional_reason_code,
    required_option, schema_v1, BoundedValue,
};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// Target acknowledgement state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckState {
    /// The target accepted the request.
    Accepted,
    /// The target rejected the request.
    Rejected,
    /// The acknowledgement is unknown.
    Unknown,
}

/// Known action outcome state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeState {
    /// Evidence proves no effect occurred.
    KnownNoEffect,
    /// The action succeeded.
    Succeeded,
    /// The action failed.
    Failed,
    /// The outcome is unknown.
    Unknown,
}

/// Claim or approval disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityDisposition {
    /// The authority remains held.
    Retained,
    /// The authority was released.
    Released,
    /// The authority was consumed.
    Consumed,
}

/// Budget reservation disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationDisposition {
    /// The reservation remains held.
    Held,
    /// The reservation was released.
    Released,
    /// Some reserved amount was settled.
    Partial,
    /// Usage exceeded the reservation.
    Overage,
    /// Settlement is unknown.
    Unknown,
}

/// Bounded evidence for one action attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReceipt {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The receipt identifier.
    pub receipt_id: Id,
    /// The logical action identifier.
    pub action_id: Id,
    /// The attempt identifier.
    pub attempt_id: Id,
    /// The operation identifier.
    pub operation_id: Id,
    /// The target provider identifier.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub provider_id: Option<String>,
    /// The provider action identifier.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub provider_action_id: Option<String>,
    /// The provider idempotency reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub provider_idempotency_ref: Option<String>,
    /// The target acknowledgement state.
    pub acknowledgement_state: AckState,
    /// The known action outcome.
    pub outcome_state: OutcomeState,
    /// The target status query reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub status_query_ref: Option<String>,
    /// The stable outcome reason.
    #[serde(deserialize_with = "optional_reason_code")]
    pub outcome_reason_code: Option<ReasonCode>,
    /// The logical claim disposition.
    pub claim_disposition: AuthorityDisposition,
    /// The approval disposition.
    pub approval_disposition: AuthorityDisposition,
    /// The bounded target response digest.
    #[serde(deserialize_with = "required_option")]
    pub response_digest: Option<Digest>,
    /// The bounded target result.
    #[serde(deserialize_with = "required_option")]
    pub bounded_result: Option<BoundedValue>,
    /// The response redaction class.
    #[serde(deserialize_with = "bounded_string")]
    pub redaction_class: String,
    /// Settled attempt usage.
    pub usage_settlement: BudgetValues,
    /// The budget reservation disposition.
    pub reservation_disposition: ReservationDisposition,
    /// The target observation time.
    pub observed_at: Instant,
    /// The local durable commit time.
    pub durable_at: Instant,
    /// Bounded evidence references.
    #[serde(deserialize_with = "bounded_strings")]
    pub evidence_refs: Vec<String>,
    /// Present only for child authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<super::grant::DelegatedReceipt>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_enums_use_required_wire_spellings() {
        assert_eq!(
            serde_json::to_string(&AckState::Accepted).unwrap(),
            "\"accepted\""
        );
        assert_eq!(
            serde_json::to_string(&OutcomeState::KnownNoEffect).unwrap(),
            "\"known_no_effect\""
        );
    }
}
