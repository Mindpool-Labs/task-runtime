//! Wire forms of the optional external coordinator: the feed, the request bodies, the response
//! envelope, the authority decision, and the statements that a credential signs.
//!
//! The coordinator is optional. The runtime never depends on it for its own state. Its values
//! reach a task only through the authority checks and the imported items of the runtime.

mod reconnect;
use crate::base64::url_encode;
use crate::canonical;
use crate::digest::Digest;
use crate::reason::ReasonCode;
use crate::strict_json::{self, StrictMode};
pub use reconnect::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

pub use neuronedge_os_types::MAX_REVOCATION_FEED_BYTES;
/// Opt-in revocation feed capability.
pub const REVOCATION_RELAY_CAPABILITY: &str = "revocation_relay_v1";

/// One bounded page from the relay. The host authenticates each directive separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationDirectiveFeedPage {
    /// Structurally valid tenant-wide directives, in delivery order.
    pub directives: Vec<neuronedge_os_types::RevocationDirectiveV1>,
    /// Highest in-range epoch, including rejected items. This is only a cursor.
    pub max_page_epoch: Option<u64>,
    /// Items rejected before authentication.
    pub rejected_count: usize,
    /// Another page is available.
    pub has_more: bool,
    /// Suggested delay before polling again.
    pub poll_after_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationEnvelope {
    ok: bool,
    data: RawRevocationPage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRevocationPage {
    schema_version: u8,
    directives: Vec<Value>,
    has_more: bool,
    poll_after_seconds: u64,
}

/// Distinguish discovery, backoff and authentication failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationPollError {
    /// No relay route.
    UnsupportedByCoordinator,
    /// Retry after backoff.
    RateLimited,
    /// Authentication or authorization failed.
    Forbidden,
    /// Invalid page or failed exchange.
    Transport(ReasonCode),
}

/// Bound the response before strict envelope decoding.
pub fn parse_revocation_feed_response(
    status: u16,
    body: &[u8],
) -> Result<RevocationDirectiveFeedPage, RevocationPollError> {
    use RevocationPollError::*;
    match status {
        404 | 405 => return Err(UnsupportedByCoordinator),
        429 => return Err(RateLimited),
        401 | 403 => return Err(Forbidden),
        _ => {}
    }
    if body.len() > MAX_REVOCATION_FEED_BYTES {
        return Err(Transport(ReasonCode::InputAmbiguous));
    }
    let RevocationEnvelope { ok, data } = strict_json::from_batch_slice(body)
        .map_err(|_| Transport(ReasonCode::CoordinatorUnavailable))?;
    if status != 200
        || !ok
        || data.schema_version != 1
        || data.directives.len() > 20
        || !(1..=3600).contains(&data.poll_after_seconds)
    {
        return Err(Transport(ReasonCode::InputAmbiguous));
    }
    let count = data.directives.len();
    let max_page_epoch = data
        .directives
        .iter()
        .filter_map(|item| item.get("revocation_epoch")?.as_u64())
        .filter(|epoch| (1..=neuronedge_os_types::MAX_SAFE_JS_INT).contains(epoch))
        .max();
    let directives: Vec<_> = data
        .directives
        .into_iter()
        .filter_map(|item| {
            strict_json::from_value::<neuronedge_os_types::RevocationDirectiveV1>(item).ok()
        })
        .filter(|d| {
            matches!(
                d.scope,
                neuronedge_os_types::RevocationScopeV1::TenantAllActiveSessions {}
            )
        })
        .collect();
    Ok(RevocationDirectiveFeedPage {
        rejected_count: count - directives.len(),
        directives,
        max_page_epoch,
        has_more: data.has_more,
        poll_after_seconds: data.poll_after_seconds,
    })
}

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

/// Head before the first item.
pub const EMPTY_FEED_HEAD: &str =
    "sha-256:0000000000000000000000000000000000000000000000000000000000000000";

/// Hash all six wire fields, including the creation time and position.
pub fn feed_item_digest(item: &CoordinatorFeedItem) -> String {
    Digest::sha256(&serde_jcs::to_vec(item).expect("JSON feed item")).to_string()
}

/// One item of the coordinator feed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct CoordinatorFeedItem {
    /// The position of the item in the feed. It strictly increases and may skip positions.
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

/// Coordinator support for challenge-bound ledger heads.
pub const EXPORT_HEAD_ANCHOR_CAPABILITY: &str = "export_head_anchor_v1";
/// Additional permission to send sinkhole findings.
pub const SINKHOLE_TELEMETRY_CAPABILITY: &str = "sinkhole_telemetry_v1";

const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

/// A single-use challenge for a signed export head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportHeadChallengeReply {
    /// Protocol version, currently one.
    pub schema_version: u8,
    /// Coordinator challenge identifier.
    pub challenge_id: String,
    /// Lowercase hexadecimal auditor nonce.
    pub auditor_nonce_hex: String,
    /// Previously anchored position, if any.
    pub required_prefix_seq: Option<u64>,
    /// Expiration time in Unix milliseconds.
    pub expires_at_ms: u64,
}
impl ExportHeadChallengeReply {
    /// Check the challenge before using its fields to sign a head.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        let hex = |s: &str, n| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.schema_version != 1
            || !self
                .challenge_id
                .strip_prefix("ehc_")
                .is_some_and(|s| hex(s, 32))
            || !hex(&self.auditor_nonce_hex, 64)
            || self
                .required_prefix_seq
                .is_some_and(|n| !(1..=MAX_SAFE_INT).contains(&n))
            || self.expires_at_ms > MAX_SAFE_INT
        {
            return Err(ReasonCode::CoordinatorUnavailable);
        }
        Ok(())
    }
}

/// Integrity established by the coordinator for this anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExportHeadAnchorIntegrityStatus {
    /// First observed head.
    VerifiedBaseline,
    /// Continuity verified.
    Verified,
    /// Epoch link verified with an unproven gap.
    EpochLinkedUnprovenGap,
}

/// Coordinator acknowledgement of a signed head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitExportHeadAnchorReply {
    /// Protocol version, currently one.
    pub schema_version: u8,
    /// Result of the continuity check.
    pub integrity_status: ExportHeadAnchorIntegrityStatus,
}
impl SubmitExportHeadAnchorReply {
    /// Reject unknown protocol versions.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        if self.schema_version != 1 {
            return Err(ReasonCode::CoordinatorUnavailable);
        }
        Ok(())
    }
}

/// Failures of an anchor exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportHeadAnchorError {
    /// A fresh challenge is required.
    StaleChallengeConflict,
    /// The submitted ledger contradicts a previous anchor.
    ContinuityViolation,
    /// Invalid or expired signature.
    SignatureInvalid,
    /// Access denied or tenant closed.
    Forbidden,
    /// Endpoint unavailable on this coordinator.
    Unsupported,
    /// Coordinator rate limit reached.
    RateLimited,
    /// Other transport or protocol failure.
    Transport(ReasonCode),
}

/// Decode an anchor response. Both status and code must agree for a rejection.
pub fn read_anchor_reply<T: DeserializeOwned>(
    status: u16,
    body: &[u8],
) -> Result<T, ExportHeadAnchorError> {
    use ExportHeadAnchorError::*;
    #[derive(Deserialize)]
    struct Rejection {
        code: String,
    }
    #[derive(Deserialize)]
    struct Reply<T> {
        ok: bool,
        data: Option<T>,
        error: Option<Rejection>,
    }
    let unavailable = Transport(ReasonCode::CoordinatorUnavailable);
    let reply: Reply<T> =
        strict_json::from_slice(body, StrictMode::FloatsAllowed).map_err(|_| unavailable)?;
    match (reply.ok, reply.data, reply.error) {
        (true, Some(data), None) if status == 200 => Ok(data),
        (false, None, Some(error)) => Err(match (status, error.code.as_str()) {
            (409, "CONFLICT") => StaleChallengeConflict,
            (409, "LEDGER_CONTINUITY_VIOLATION") => ContinuityViolation,
            (401, "SIGNATURE_INVALID" | "SIGNATURE_EXPIRED") => SignatureInvalid,
            (403, "FORBIDDEN" | "TENANT_CLOSED") => Forbidden,
            (404, "NOT_FOUND") => Unsupported,
            (429, "RATE_LIMITED") => RateLimited,
            _ => unavailable,
        }),
        _ => Err(unavailable),
    }
}

/// Bounded, opt-in defense findings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefenseTelemetryBatch {
    /// Wire format version, currently one.
    pub schema_version: u8,
    /// One to sixteen validated findings.
    #[serde(serialize_with = "serialize_findings")]
    pub findings: Vec<neuronedge_os_types::DefenseFindingV1>,
}
impl DefenseTelemetryBatch {
    /// Whether the batch requires additional sinkhole consent.
    pub fn has_sinkhole_findings(&self) -> bool {
        self.findings.iter().any(is_sinkhole)
    }
    /// Reject malformed or oversized submissions before transport.
    pub fn validate(&self) -> Result<(), ReasonCode> {
        if self.schema_version != 1 || !(1..=16).contains(&self.findings.len()) {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.findings.iter().try_for_each(|finding| {
            if is_sinkhole(finding) {
                sinkhole_wire(finding).map(drop)
            } else {
                finding.validate().map_err(|_| ReasonCode::InputAmbiguous)
            }
        })
    }
}

fn is_sinkhole(f: &neuronedge_os_types::DefenseFindingV1) -> bool {
    use neuronedge_os_types::DefenseEventKind::*;
    matches!(f.kind, SinkholeEngaged | SinkholeClosed)
}

// The pinned finding serializer accepts only the original event kinds.
// Keep its field bounds and omission rules for the negotiated extension.
fn sinkhole_wire(f: &neuronedge_os_types::DefenseFindingV1) -> Result<Value, ReasonCode> {
    use neuronedge_os_types::{ATLAS_CATALOG_VERSION, OCSF_DETECTION_FINDING_CLASS_UID};
    if f.schema_version != 1
        || !(1..=MAX_SAFE_INT).contains(&f.receipt_seq)
        || !(1..=MAX_SAFE_INT).contains(&f.occurred_at_ms.get())
        || f.friction_score > MAX_SAFE_INT
        || f.ocsf_class_uid != OCSF_DETECTION_FINDING_CLASS_UID
        || !(1..=6).contains(&f.severity_id)
        || f.atlas_version != ATLAS_CATALOG_VERSION
        || f.coordinator_unit_id.as_ref().is_some_and(|id| {
            !(1..=128).contains(&id.len())
                || id.contains("..")
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        })
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let mut v = serde_json::json!({
        "schema_version":f.schema_version,"event_id":f.event_id,"receipt_seq":f.receipt_seq,
        "receipt_hash":f.receipt_hash.to_oags_string(),"occurred_at_ms":f.occurred_at_ms,
        "local_session_id":f.local_session_id,"ocsf_class_uid":f.ocsf_class_uid,
        "severity_id":f.severity_id,"kind":f.kind.wire(),"atlas_version":f.atlas_version,
        "friction_score":f.friction_score,"taint_classes":f.taint_classes
    });
    if let Some(id) = &f.coordinator_unit_id {
        v["coordinator_unit_id"] = Value::String(id.clone());
    }
    if let Some(id) = f.atlas_ttp_id {
        v["atlas_ttp_id"] = id.wire().into();
    }
    if let Some(state) = f.containment_disposition {
        v["containment_disposition"] = state.wire().into();
    }
    bounded_sinkhole(v)
}

fn bounded_sinkhole(v: Value) -> Result<Value, ReasonCode> {
    neuronedge_os_types::DefenseFindingV1::check_raw_len(
        &serde_json::to_vec(&v).map_err(|_| ReasonCode::InputAmbiguous)?,
    )
    .map_err(|_| ReasonCode::InputAmbiguous)?;
    Ok(v)
}

fn serialize_findings<S: serde::Serializer>(
    findings: &[neuronedge_os_types::DefenseFindingV1],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::{Error, SerializeSeq};
    let mut seq = serializer.serialize_seq(Some(findings.len()))?;
    for f in findings {
        if is_sinkhole(f) {
            seq.serialize_element(
                &sinkhole_wire(f).map_err(|_| S::Error::custom("invalid sinkhole finding"))?,
            )?;
        } else {
            seq.serialize_element(f)?;
        }
    }
    seq.end()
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
    fn revocation_feed_is_strict_bounded_and_tenant_wide() {
        use RevocationPollError::*;
        let directive = json!({"schema_version":1,"directive_id":format!("rdir_{}","01".repeat(16)),
            "tenant_id":format!("ten_{}","02".repeat(16)),"revocation_epoch":7,
            "scope":{"kind":"tenant_all_active_sessions"},"target_installation_id":null,
            "issued_at_ms":1735500000000u64,"expires_at_ms":1735503600000u64,
            "reason_code":"emergency_fleet_halt","authority_key_id":"rev_ciso_01","signature_hex":"00".repeat(64)});
        let mut page = json!({"ok":true,"data":{"schema_version":1,"directives":[directive.clone()],"has_more":false,"poll_after_seconds":30}});
        let parse =
            |v: &Value| parse_revocation_feed_response(200, &serde_json::to_vec(v).unwrap());
        assert_eq!(parse(&page).unwrap().directives[0].revocation_epoch, 7);
        let mut bytes = serde_json::to_vec(&page).unwrap();
        bytes.resize(MAX_REVOCATION_FEED_BYTES, b' ');
        assert!(parse_revocation_feed_response(200, &bytes).is_ok());
        bytes.push(b' ');
        assert!(parse_revocation_feed_response(200, &bytes).is_err());
        let duplicate = page
            .to_string()
            .replace(r#""ok":true"#, r#""ok":true,"ok":true"#);
        assert!(parse_revocation_feed_response(200, duplicate.as_bytes()).is_err());
        let nested = page.to_string().replace(
            r#""revocation_epoch":7"#,
            r#""revocation_epoch":7,"revocation_epoch":8"#,
        );
        assert!(parse_revocation_feed_response(200, nested.as_bytes()).is_err());
        let mut oversized = directive.clone();
        oversized["revocation_epoch"] = json!(neuronedge_os_types::MAX_SAFE_JS_INT + 1);
        let mut mixed = page.clone();
        mixed["data"]["directives"] = json!([oversized, directive]);
        let parsed = parse(&mixed).unwrap();
        assert_eq!(parsed.rejected_count, 1);
        assert_eq!(parsed.max_page_epoch, Some(7));
        assert_eq!(parsed.directives.len(), 1);
        let mut missing = directive.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("target_installation_id");
        let mut extra = directive.clone();
        extra["scope"]["extra"] = json!(true);
        for mut bad in [missing, extra] {
            bad["revocation_epoch"] = json!(17);
            let mut mixed = page.clone();
            mixed["data"]["directives"] = json!([directive, bad, directive]);
            let parsed = parse(&mixed).unwrap();
            assert_eq!(parsed.rejected_count, 1);
            assert_eq!(parsed.max_page_epoch, Some(17));
            assert_eq!(parsed.directives.len(), 2);
            assert!(parsed.directives.iter().all(|d| d.revocation_epoch == 7));
        }
        for (field, value) in [
            ("poll_after_seconds", json!(0)),
            ("poll_after_seconds", json!(3601)),
            ("schema_version", json!(2)),
            ("extra", json!(false)),
            ("directives", json!(vec![directive; 21])),
        ] {
            let mut invalid = page.clone();
            invalid["data"][field] = value;
            assert!(parse(&invalid).is_err());
        }
        for scope in [
            json!({"kind":"task","task_id":format!("task_{}","03".repeat(16))}),
            json!({"kind":"session","task_id":format!("task_{}","03".repeat(16)),"session_id":format!("sess_{}","04".repeat(16))}),
        ] {
            page["data"]["directives"][0]["scope"] = scope;
            assert!(
                serde_json::from_value::<neuronedge_os_types::RevocationDirectiveV1>(
                    page["data"]["directives"][0].clone()
                )
                .is_ok()
            );
            let rejected = parse(&page).unwrap();
            assert!(rejected.directives.is_empty());
            assert_eq!(rejected.rejected_count, 1);
            assert_eq!(rejected.max_page_epoch, Some(7));
        }
        for (status, error) in [
            (404, UnsupportedByCoordinator),
            (405, UnsupportedByCoordinator),
            (429, RateLimited),
            (401, Forbidden),
            (403, Forbidden),
        ] {
            assert_eq!(parse_revocation_feed_response(status, b""), Err(error));
        }
    }

    #[test]
    fn sinkhole_wire_enforces_field_and_encoded_size_limits() {
        use neuronedge_os_types::*;
        let finding = DefenseFindingV1 {
            schema_version: 1,
            event_id: DefenseEventId::parse(&format!("dfe_{:032x}", 1)).unwrap(),
            receipt_seq: 1,
            receipt_hash: Sha256Digest::from_bytes([1; 32]),
            occurred_at_ms: TimestampMs::new(1).unwrap(),
            local_session_id: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
            coordinator_unit_id: Some("x".repeat(128)),
            ocsf_class_uid: OCSF_DETECTION_FINDING_CLASS_UID,
            severity_id: 4,
            kind: DefenseEventKind::SinkholeEngaged,
            atlas_version: ATLAS_CATALOG_VERSION.into(),
            atlas_ttp_id: None,
            friction_score: 0,
            taint_classes: Default::default(),
            containment_disposition: None,
        };
        let mut wire = sinkhole_wire(&finding).unwrap();
        let remaining = 4096 - serde_json::to_vec(&wire).unwrap().len();
        wire["coordinator_unit_id"] = json!("x".repeat(128 + remaining));
        assert!(bounded_sinkhole(wire.clone()).is_ok());
        wire["coordinator_unit_id"] = json!("x".repeat(129 + remaining));
        assert_eq!(bounded_sinkhole(wire), Err(ReasonCode::InputAmbiguous));
        for i in 0..13 {
            let mut f = finding.clone();
            match i {
                0 => f.schema_version = 2,
                1 => f.receipt_seq = 0,
                2 => f.receipt_seq = super::MAX_SAFE_INT + 1,
                3 => f.friction_score = super::MAX_SAFE_INT + 1,
                4 => f.ocsf_class_uid = 0,
                5 => f.severity_id = 0,
                6 => f.severity_id = 7,
                7 => f.atlas_version.clear(),
                8 => f.coordinator_unit_id = Some(String::new()),
                9 => f.coordinator_unit_id = Some("x".repeat(129)),
                10 => f.coordinator_unit_id = Some("a..b".into()),
                11 => f.coordinator_unit_id = Some("a/b".into()),
                _ => f.coordinator_unit_id = Some("x".repeat(4097)),
            }
            assert_eq!(sinkhole_wire(&f), Err(ReasonCode::InputAmbiguous));
        }
    }

    #[test]
    fn anchor_challenge_bounds_and_closed_replies() {
        let valid = json!({"schema_version":1,"challenge_id":format!("ehc_{}","ab".repeat(16)),
            "auditor_nonce_hex":"ef".repeat(32),"required_prefix_seq":MAX_SAFE_INT,"expires_at_ms":MAX_SAFE_INT});
        let parse = |v| serde_json::from_value::<ExportHeadChallengeReply>(v);
        parse(valid.clone()).unwrap().validate().unwrap();
        for (field, value) in [
            ("schema_version", json!(2)),
            ("challenge_id", json!(format!("ehc_{}", "A".repeat(32)))),
            ("challenge_id", json!("ehc_a")),
            ("auditor_nonce_hex", json!("A".repeat(64))),
            ("auditor_nonce_hex", json!("0".repeat(63))),
            ("required_prefix_seq", json!(0)),
            ("required_prefix_seq", json!(MAX_SAFE_INT + 1)),
            ("expires_at_ms", json!(MAX_SAFE_INT + 1)),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert!(parse(bad).unwrap().validate().is_err());
        }
        let mut extra = valid;
        extra["extra"] = json!(1);
        assert!(parse(extra).is_err());
        for bad in [
            json!({"schema_version":1,"integrity_status":"unknown"}),
            json!({"schema_version":1,"integrity_status":"verified","extra":true}),
        ] {
            assert!(serde_json::from_value::<SubmitExportHeadAnchorReply>(bad).is_err());
        }
    }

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
