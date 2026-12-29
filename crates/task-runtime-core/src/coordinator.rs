//! Wire forms of the optional external coordinator: the feed, the request bodies, the response
//! envelope, the authority decision, and the statements that a credential signs.
//!
//! The coordinator is optional. The runtime never depends on it for its own state. Its values
//! reach a task only through the authority checks and the imported items of the runtime.

use crate::base64::url_encode;
use crate::canonical;
use crate::digest::Digest;
use crate::reason::ReasonCode;
use crate::strict_json::{self, StrictMode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// The largest number of events that one projection batch carries.
pub const MAX_PROJECTION_EVENTS: usize = 20;
/// The shortest and longest governed grant lifetime that a grant request may ask for, in seconds.
pub const GRANT_TTL_RANGE: std::ops::RangeInclusive<u64> = 60..=86_400;

/// The kind of one item in the coordinator feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedItemType {
    /// An approver decided an approval request.
    ApprovalDecision,
    /// A grant request was decided.
    GrantDecision,
    /// Revoke one imported grant and its descendants.
    GrantSubtreeRevocation,
    /// The coordinator asks the runtime to cancel the unit.
    CancelRequest,
    /// The coordinator published a new policy revision.
    PolicyRevision,
}

/// One item of the coordinator feed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct CoordinatorFeedItem {
    /// The position of the item in the feed. It rises by one for each item.
    pub feed_seq: u64,
    /// The identifier of the item.
    pub item_id: String,
    /// The kind of the item.
    pub item_type: FeedItemType,
    /// The unit of work that the item concerns.
    pub unit_id: String,
    /// The payload. Its shape depends on the kind.
    pub payload: Value,
    /// The Unix time at which the coordinator created the item.
    pub created_at: u64,
}

/// One page of the coordinator feed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct FeedPage {
    /// The items after the requested position, in feed order.
    pub items: Vec<CoordinatorFeedItem>,
    /// The highest position that the coordinator has issued.
    pub last_seq: u64,
    /// The number of seconds before the next poll.
    pub poll_after_seconds: u64,
}

/// The verdict of one preflight authority check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// The authority stands.
    Allow,
    /// The authority does not stand.
    Deny,
}

/// The answer of the coordinator to one preflight authority check.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AuthorityDecision {
    /// Features advertised by the coordinator. Older coordinators omit this field.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// The verdict.
    pub decision: Decision,
    /// Whether a later check may succeed without a change in the request.
    pub retryable: bool,
    /// The coordinator reason. It is kept as text, and the runtime maps it to a stable code.
    pub reason_code: String,
    /// The Unix time until which the verdict holds, when the coordinator gives one.
    pub valid_until: Option<u64>,
}

/// Capability required before sending any defense finding.
pub const DEFENSE_TELEMETRY_CAPABILITY: &str = "defense_telemetry_v1";

/// Bounded, opt-in defense findings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefenseTelemetryBatch {
    /// Wire format version, currently one.
    pub schema_version: u8,
    /// One to sixteen validated findings.
    pub findings: Vec<neuronedge_os_types::DefenseFindingV1>,
}
impl DefenseTelemetryBatch {
    /// Reject malformed or oversized submissions before transport.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        if self.schema_version != 1 || !(1..=16).contains(&self.findings.len()) {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.findings
            .iter()
            .try_for_each(|finding| finding.validate().map_err(|_| ReasonCode::InputAmbiguous))
    }
}

/// Coordinator acknowledgement of an optional submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefenseTelemetryReply {
    /// Newly accepted findings.
    pub accepted: u64,
    /// Findings previously received.
    pub deduplicated: u64,
}

/// The error object of a failed response.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ErrorBody {
    /// The coordinator error code.
    pub code: String,
    /// Whether a later attempt may succeed.
    pub retryable: bool,
    /// The number of seconds the coordinator asks the caller to wait, when it asks.
    pub retry_after_seconds: Option<u64>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    ok: bool,
    data: Option<T>,
    error: Option<ErrorBody>,
}

/// Maps a coordinator error code to the stable reason code of the runtime.
///
/// Only the explicit terminal refusal codes map to `COORDINATOR_REFUSED`. A signature rejection
/// maps to `COORDINATOR_AUTH_REJECTED`. Every other code, known or not, maps to
/// `COORDINATOR_UNAVAILABLE`, so an unknown answer pauses work and never cancels it.
pub fn map_error_code(code: &str) -> ReasonCode {
    match code {
        "SIGNATURE_INVALID" => ReasonCode::CoordinatorAuthRejected,
        "COORDINATOR_REFUSED" | "TENANT_CLOSED" | "TENANT_NOT_ACTIVE" => {
            ReasonCode::CoordinatorRefused
        }
        _ => ReasonCode::CoordinatorUnavailable,
    }
}

/// Reads one response body of the coordinator envelope.
///
/// A 200 response with `ok: true` returns its `data`. A response with `ok: false` returns the
/// mapped error code, except that an error with `retryable: true` is always
/// `COORDINATOR_UNAVAILABLE`. Any other shape, or a 200 response that lacks `data`, is
/// `COORDINATOR_UNAVAILABLE`, because the runtime cannot tell what the coordinator decided.
pub fn read_envelope<T: DeserializeOwned>(status: u16, body: &[u8]) -> Result<T, ReasonCode> {
    let envelope: Envelope<T> = strict_json::from_slice(body, StrictMode::FloatsAllowed)
        .map_err(|_| ReasonCode::CoordinatorUnavailable)?;
    match (status, envelope.ok, envelope.data, envelope.error) {
        (200, true, Some(data), None) => Ok(data),
        (_, false, None, Some(error)) if status != 200 => Err(if error.retryable {
            ReasonCode::CoordinatorUnavailable
        } else {
            map_error_code(&error.code)
        }),
        _ => Err(ReasonCode::CoordinatorUnavailable),
    }
}

/// Returns the coordinator form of a digest: `sha-256:` and the URL-safe base64 of the bytes.
pub fn coordinator_digest(digest: &Digest) -> Result<String, ReasonCode> {
    let text = digest.to_string();
    let hex_part = text
        .strip_prefix("sha-256:")
        .ok_or(ReasonCode::InputAmbiguous)?;
    let bytes = hex::decode(hex_part).map_err(|_| ReasonCode::InputAmbiguous)?;
    Ok(format!("sha-256:{}", url_encode(&bytes)))
}

/// The body of an approval request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalRequestBody {
    /// The approval identifier that the runtime chose.
    pub approval_id: String,
    /// The unit of work.
    pub unit_id: String,
    /// The coordinator digest of the operation that needs approval.
    pub core_digest: String,
    /// A short summary of the action, for the approver.
    pub action_summary: String,
    /// The key that makes a repeated submission safe.
    pub idempotency_key: String,
}

/// The body of a grant request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GrantRequestBody {
    /// The grant request identifier that the runtime chose.
    pub grant_request_id: String,
    /// The unit of work.
    pub unit_id: String,
    /// A short summary of the scope, for the approver.
    pub scope_summary: String,
    /// The requested lifetime, from 60 to 86400 seconds.
    pub requested_ttl_seconds: u64,
    /// The key that makes a repeated submission safe.
    pub idempotency_key: String,
}

/// The coordinator decision for a single event.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionStatus {
    /// Stored.
    Accepted,
    /// Already stored.
    Duplicate,
    /// Identifier reused with different bytes.
    Conflict,
    /// Refused by the coordinator.
    Refused,
    /// Try again later.
    Retryable,
}
/// A decision bound to its event identifier.
#[derive(Deserialize)]
pub struct ProjectionResult {
    /// Original event identifier.
    pub event_id: String,
    /// Disposition for this event only.
    #[serde(rename = "outcome", alias = "status", alias = "result")]
    pub status: ProjectionStatus,
    /// A temporary refusal stays in the queue.
    #[serde(default)]
    pub retryable: bool,
}
/// Distinguish a malformed batch from transport and credential errors.
pub enum ProjectionReply {
    /// The coordinator identified individual events.
    Decisions(Vec<ProjectionResult>),
    /// Only this explicit permanent error allows isolation of malformed payloads.
    InvalidPayload,
}

/// Decode projection results without interpreting a credential refusal as an event decision.
pub fn read_projection_reply(status: u16, body: &[u8]) -> Result<ProjectionReply, ReasonCode> {
    let envelope: Envelope<ProjectionResults> =
        strict_json::from_slice(body, StrictMode::FloatsAllowed)
            .map_err(|_| ReasonCode::CoordinatorUnavailable)?;
    match (status, envelope.ok, envelope.data, envelope.error) {
        (200, true, Some(data), None) => Ok(ProjectionReply::Decisions(data.results)),
        (_, false, None, Some(e)) if status != 200 && !e.retryable => {
            if e.code == "INVALID_PROJECTION_PAYLOAD" {
                Ok(ProjectionReply::InvalidPayload)
            } else {
                Err(map_error_code(&e.code))
            }
        }
        _ => Err(ReasonCode::CoordinatorUnavailable),
    }
}
/// Successful projection response data.
#[derive(Deserialize)]
struct ProjectionResults {
    /// One result per submitted event, in any order.
    pub results: Vec<ProjectionResult>,
}
/// One event of a projection batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionEvent {
    /// The identifier of the event.
    pub event_id: String,
    /// The unit of work.
    pub unit_id: String,
    /// The event kind, as text.
    pub event_type: String,
    /// A short summary of the event.
    pub summary: String,
    /// The action that the event concerns, when it concerns one.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub action_id: Option<String>,
    /// The reconciliation state, when the event carries one.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reconciliation_state: Option<String>,
    /// The content digest, when the event carries one.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub content_digest: Option<String>,
    /// The Unix time at which the event was recorded.
    pub recorded_at: u64,
    /// Scalar metadata. A nested value is not allowed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub metadata: Option<Map<String, Value>>,
}

/// A projection batch: between 1 and 20 events, schema version 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProjectionBatch {
    /// The schema version of the batch. It is always 1.
    pub schema_version: u8,
    /// The events, in the order they were recorded.
    pub events: Vec<ProjectionEvent>,
}

impl ProjectionEvent {
    /// Checks the event before it is queued or sent. The identifiers must not be empty, and each
    /// metadata value must be a scalar: a nested object or array is `INPUT_AMBIGUOUS`.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        if self.event_id.is_empty() || self.unit_id.is_empty() {
            return Err(ReasonCode::InputAmbiguous);
        }
        let nested = self
            .metadata
            .iter()
            .flat_map(Map::values)
            .any(|value| value.is_object() || value.is_array());
        if nested {
            Err(ReasonCode::InputAmbiguous)
        } else {
            Ok(())
        }
    }
}

impl ProjectionBatch {
    /// Builds a batch. A batch that has no event, or more than 20, is `INPUT_AMBIGUOUS`. Each
    /// event must pass [`ProjectionEvent::validate`].
    pub fn new(events: Vec<ProjectionEvent>) -> Result<Self, ReasonCode> {
        if events.is_empty() || events.len() > MAX_PROJECTION_EVENTS {
            return Err(ReasonCode::InputAmbiguous);
        }
        for event in &events {
            event.validate()?;
        }
        Ok(Self {
            schema_version: 1,
            events,
        })
    }
}

/// The body of a current-authority request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuthorityQuery {
    /// The unit of work.
    pub unit_id: String,
    /// The grant request that the authority rests on, when one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_request_id: Option<String>,
    /// The approval that the authority rests on, when one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// The coordinator digest of the operation, when the authority covers one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_digest: Option<String>,
}

/// The statement that an approver signs for one approval decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApprovalStatementV1 {
    /// The statement kind. It is always `ApprovalStatementV1`.
    pub statement_kind: &'static str,
    /// The tenant of the approval.
    pub tenant_id: String,
    /// The unit of work.
    pub unit_id: String,
    /// The approval identifier.
    pub approval_id: String,
    /// The decision.
    pub decision: StatementDecision,
    /// The coordinator digest of the operation that was reviewed.
    pub expected_core_digest: String,
}

/// The statement that an approver signs for one grant decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GrantDecisionStatementV1 {
    /// The statement kind. It is always `GrantDecisionStatementV1`.
    pub statement_kind: &'static str,
    /// The tenant of the grant.
    pub tenant_id: String,
    /// The unit of work.
    pub unit_id: String,
    /// The grant request identifier.
    pub grant_request_id: String,
    /// The decision.
    pub decision: StatementDecision,
    /// The Unix time at which the grant ends, or `None` for no end.
    pub valid_until: Option<u64>,
}

/// The two decisions that a statement can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatementDecision {
    /// The approver approves.
    Approve,
    /// The approver rejects.
    Reject,
}

/// Returns the WebAuthn challenge of a statement: base64url without padding of the SHA-256 digest
/// of its RFC 8785 canonical bytes.
pub fn statement_challenge<T: Serialize>(statement: &T) -> Result<String, ReasonCode> {
    let bytes = canonical::bytes(statement)?;
    Ok(url_encode(Sha256::digest(&bytes).as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_success_envelope_returns_its_data() {
        let body = br#"{"ok":true,"data":{"items":[],"last_seq":4,"poll_after_seconds":5},"meta":{"timestamp":"2026-12-06T00:00:00.000+00:00"}}"#;
        let page: FeedPage = read_envelope(200, body).unwrap();
        assert_eq!(page.last_seq, 4);
        assert!(page.items.is_empty());
    }

    #[test]
    fn an_unknown_or_retryable_error_is_unavailable_and_never_a_refusal() {
        let unknown =
            br#"{"ok":false,"error":{"code":"SOMETHING_NEW","retryable":false},"meta":{}}"#;
        let result: Result<FeedPage, ReasonCode> = read_envelope(400, unknown);
        assert_eq!(result.unwrap_err(), ReasonCode::CoordinatorUnavailable);
        let retryable =
            br#"{"ok":false,"error":{"code":"TENANT_CLOSED","retryable":true},"meta":{}}"#;
        let result: Result<FeedPage, ReasonCode> = read_envelope(403, retryable);
        assert_eq!(result.unwrap_err(), ReasonCode::CoordinatorUnavailable);
    }

    #[test]
    fn an_error_envelope_maps_its_code() {
        let body = br#"{"ok":false,"error":{"code":"SIGNATURE_INVALID","retryable":false},"meta":{"timestamp":"2026-12-06T00:00:00.000+00:00"}}"#;
        let result: Result<FeedPage, ReasonCode> = read_envelope(401, body);
        assert_eq!(result.unwrap_err(), ReasonCode::CoordinatorAuthRejected);
    }

    #[test]
    fn the_error_codes_map_to_the_contract_reasons() {
        assert_eq!(
            map_error_code("SIGNATURE_EXPIRED"),
            ReasonCode::CoordinatorUnavailable
        );
        assert_eq!(
            map_error_code("RATE_LIMITED"),
            ReasonCode::CoordinatorUnavailable
        );
        assert_eq!(
            map_error_code("TENANT_CLOSED"),
            ReasonCode::CoordinatorRefused
        );
        assert_eq!(
            map_error_code("TENANT_NOT_ACTIVE"),
            ReasonCode::CoordinatorRefused
        );
        assert_eq!(
            map_error_code("SOMETHING_NEW"),
            ReasonCode::CoordinatorUnavailable
        );
    }

    #[test]
    fn a_malformed_or_inconsistent_envelope_is_unavailable() {
        let result: Result<FeedPage, ReasonCode> = read_envelope(200, b"not json");
        assert_eq!(result.unwrap_err(), ReasonCode::CoordinatorUnavailable);
        let result: Result<FeedPage, ReasonCode> = read_envelope(200, br#"{"ok":true,"meta":{}}"#);
        assert_eq!(result.unwrap_err(), ReasonCode::CoordinatorUnavailable);
    }

    #[test]
    fn a_projection_batch_has_one_to_twenty_flat_events() {
        let event = ProjectionEvent {
            event_id: "e-1".to_owned(),
            unit_id: "u-1".to_owned(),
            event_type: "task.started".to_owned(),
            summary: "started".to_owned(),
            action_id: None,
            reconciliation_state: None,
            content_digest: None,
            recorded_at: 10,
            metadata: None,
        };
        assert!(ProjectionBatch::new(vec![]).is_err());
        assert!(ProjectionBatch::new(vec![event.clone(); 21]).is_err());
        assert!(ProjectionBatch::new(vec![event.clone(); 20]).is_ok());
        let mut nested = event.clone();
        nested.metadata = Some(serde_json::from_value(json!({"bad": {"x": 1}})).unwrap());
        assert!(ProjectionBatch::new(vec![nested]).is_err());
        let mut nested_array = event.clone();
        nested_array.metadata = Some(serde_json::from_value(json!({"bad": [1]})).unwrap());
        assert!(nested_array.validate().is_err());
        let mut scalars = event.clone();
        scalars.metadata =
            Some(serde_json::from_value(json!({"n": 1, "s": "x", "b": true, "z": null})).unwrap());
        assert!(scalars.validate().is_ok());
        let mut unnamed = event;
        unnamed.event_id = String::new();
        assert!(unnamed.validate().is_err());
    }

    #[test]
    fn the_coordinator_digest_uses_url_base64() {
        let digest = Digest::sha256(b"");
        assert_eq!(
            coordinator_digest(&digest).unwrap(),
            "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn the_approval_statement_challenge_is_pinned() {
        let statement = ApprovalStatementV1 {
            statement_kind: "ApprovalStatementV1",
            tenant_id: "org-1".to_owned(),
            unit_id: "unit-1".to_owned(),
            approval_id: "appr-1".to_owned(),
            decision: StatementDecision::Approve,
            expected_core_digest: "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU".to_owned(),
        };
        let bytes = canonical::bytes(&statement).unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            r#"{"approval_id":"appr-1","decision":"approve","expected_core_digest":"sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU","statement_kind":"ApprovalStatementV1","tenant_id":"org-1","unit_id":"unit-1"}"#
        );
        assert_eq!(
            statement_challenge(&statement).unwrap(),
            "VTZSvPyStIJk95yg0hmhtZC4dBq9Do_nqFCrOOgDdMU"
        );
    }
}

/// Authenticated coordinator request to revoke a previously imported subtree.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubtreeRevocation {
    /// Grant at the top of the affected subtree.
    pub target_grant_id: crate::ids::Id,
    /// Signed approval that supplied the root.
    pub root_grant_request_id: String,
    /// Replay key scoped to this coordinator.
    pub command_id: String,
    /// Exclusive expiry.
    pub exp_unix: i64,
}
