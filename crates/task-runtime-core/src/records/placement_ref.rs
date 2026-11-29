//! Placement references preserve one external routing decision and its evidence.

use super::{bounded_string, optional_bounded_string, schema_v1, BoundedValue};
use crate::ids::Id;
use crate::instant::Instant;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// A bounded reference to one placement decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementDecisionRef {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The placement reference identifier.
    pub placement_ref_id: Id,
    /// The owning task identifier.
    pub task_id: Id,
    /// The action or inference identifier.
    pub action_or_inference_id: Id,
    /// The generic placement source.
    #[serde(deserialize_with = "bounded_string")]
    pub placement_source: String,
    /// The exact placement-source revision.
    #[serde(deserialize_with = "bounded_string")]
    pub placement_source_revision: String,
    /// The policy reference used for placement.
    #[serde(deserialize_with = "bounded_string")]
    pub policy_ref: String,
    /// The native placement decision reference.
    #[serde(deserialize_with = "bounded_string")]
    pub decision_ref: String,
    /// The selected endpoint reference.
    #[serde(deserialize_with = "bounded_string")]
    pub endpoint_ref: String,
    /// The selected model reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub model_ref: Option<String>,
    /// The quality evidence reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub quality_ref: Option<String>,
    /// The economics evidence reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub economics_ref: Option<String>,
    /// The bounded pre-dispatch estimate.
    pub estimate: BoundedValue,
    /// The observed usage reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub actual_usage_ref: Option<String>,
    /// The decision time.
    pub created_at: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use crate::strict_json::{from_slice, StrictMode};

    #[test]
    fn unknown_placement_field_is_rejected() {
        assert_eq!(
            from_slice::<PlacementDecisionRef>(
                br#"{"schema_version":"1.0","legacy_revision":"old"}"#,
                StrictMode::NoFloats,
            ),
            Err(ReasonCode::UnknownSecurityField)
        );
    }
}
