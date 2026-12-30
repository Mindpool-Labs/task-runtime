//! The HTTP client of the optional external coordinator.
//!
//! Every exchange is signed with the RFC 9421 profile of the core crate, and it carries the
//! `Content-Digest`, `Signature-Input`, and `Signature` headers. The client sends each request
//! through the transport that the caller supplies. Without a transport it declares no capability
//! and sends nothing.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::CoordinatorClient;
use crate::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin, TransportError,
};
use async_trait::async_trait;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};
use task_runtime_core::base64::url_encode;
use task_runtime_core::coordinator::{
    read_anchor_reply, read_envelope, ApprovalRequestBody, AuthorityDecision, AuthorityQuery,
    DefenseTelemetryBatch, DefenseTelemetryReply, ExportHeadAnchorError, ExportHeadChallengeReply,
    FeedPage, GrantRequestBody, ProjectionBatch, ProjectionReply, RevocationDirectiveFeedPage,
    RevocationPollError, SubmitExportHeadAnchorReply, DEFENSE_TELEMETRY_CAPABILITY,
    EXPORT_HEAD_ANCHOR_CAPABILITY, GRANT_TTL_RANGE, SINKHOLE_TELEMETRY_CAPABILITY,
};
use task_runtime_core::coordinator::{ReconnectSyncReply, ReconnectSyncRequest, SafeStateAcks};
use task_runtime_core::ed25519::SigningKey;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::rfc9421::{sign, RequestParts, SignatureParams};
use task_runtime_core::strict_json;
use task_runtime_core::workspace_coord::{PublishTakeoverDescriptorBody, WorkspaceFeedPage};

const REVOCATIONS: &str = "/v1/coordination/revocation-directives";
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_RESPONSE_BYTES: u64 = 1_048_576;
const WINDOW_SECONDS: i64 = 60;
const MAX_POLL_LIMIT: u32 = 50;

/// Returns the current Unix time in seconds. A clock before the epoch reads as zero.
pub fn system_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// The source of the Unix time that each signature window starts from.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Returns true when the text is a coordinator identifier: 1 to 128 characters of `A-Z`, `a-z`,
/// `0-9`, `.`, `_`, and `-`.
pub fn valid_coordinator_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// The settings of the coordinator client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorConfig {
    /// The identifier of the coordinator. A task names it to bind its work to this coordinator.
    pub coordinator_id: String,
    /// The HTTPS origin of the coordinator.
    pub origin: Origin,
    /// The key identifier that the coordinator uses to find the request key.
    pub keyid: String,
    /// The timeout of one exchange, in milliseconds, from 1 to 120000.
    pub timeout_ms: u64,
}

/// The HTTP coordinator client.
pub struct HttpCoordinatorClient {
    config: CoordinatorConfig,
    key: SigningKey,
    transport: Option<Arc<dyn HttpTransport>>,
    clock: Clock,
    reconnect: AtomicBool,
}

impl HttpCoordinatorClient {
    /// Builds the client from its settings, its Ed25519 request key seed, and its transport.
    ///
    /// The coordinator identifier must pass [`valid_coordinator_id`], the key identifier must be
    /// a valid signature key identifier, and the timeout must be from 1 to 120000 milliseconds.
    /// Otherwise the call is `INPUT_AMBIGUOUS`.
    pub fn new(
        config: CoordinatorConfig,
        seed: &[u8; 32],
        transport: Option<Arc<dyn HttpTransport>>,
    ) -> Result<Self, ReasonCode> {
        if !(1..=MAX_TIMEOUT_MS).contains(&config.timeout_ms)
            || !valid_coordinator_id(&config.coordinator_id)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        SignatureParams::new(&config.keyid, 0, 1, "0123456789abcdef")?;
        Ok(Self {
            config,
            key: SigningKey::from_bytes(seed),
            transport,
            clock: Arc::new(system_unix_seconds),
            reconnect: AtomicBool::new(false),
        })
    }

    /// Replaces the clock. A test uses it to fix the signature window.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Sends one signed exchange and returns the response, or the reason it failed.
    async fn exchange(
        &self,
        method: HttpMethod,
        path: &str,
        query: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<HttpResponse, ReasonCode> {
        let transport = self
            .transport
            .as_ref()
            .ok_or(ReasonCode::DependencyUnavailable)?;
        let now = (self.clock)();
        let nonce = random_nonce();
        let params = SignatureParams::new(&self.config.keyid, now, now + WINDOW_SECONDS, &nonce)?;
        let method_text = match method {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        };
        let empty = Vec::new();
        let signed_body = body.as_deref().unwrap_or(&empty);
        let parts = RequestParts {
            method: method_text,
            authority: self.config.origin.host(),
            path,
            query,
            body: signed_body,
        };
        let fields = sign(&self.key, &parts, &params)?;
        let target = match query {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        };
        let mut request = HttpRequest::new(
            method,
            self.config.origin.clone(),
            target,
            body,
            self.config.timeout_ms,
            if path == REVOCATIONS {
                task_runtime_core::coordinator::MAX_REVOCATION_FEED_BYTES as u64
            } else {
                MAX_RESPONSE_BYTES
            },
        )
        .with_header("Content-Digest", &fields.content_digest)?
        .with_header("Signature-Input", &fields.signature_input)?
        .with_header("Signature", &fields.signature)?;
        if path == "/v1/coordination/current-authority" {
            request = request.with_header(
                "X-NeuronEdge-Client-Capabilities",
                &[
                    DEFENSE_TELEMETRY_CAPABILITY,
                    EXPORT_HEAD_ANCHOR_CAPABILITY,
                    SINKHOLE_TELEMETRY_CAPABILITY,
                ]
                .join(", "),
            )?;
        }
        if method == HttpMethod::Post {
            request = request.with_header("Content-Type", "application/json")?;
        }
        transport.send(request).await.map_err(|error| match error {
            TransportError::Timeout | TransportError::Transport => {
                ReasonCode::CoordinatorUnavailable
            }
        })
    }

    /// Sends a write and reads its envelope, which must carry data.
    async fn write(&self, path: &str, body: Vec<u8>) -> Result<(), ReasonCode> {
        let response = self
            .exchange(HttpMethod::Post, path, None, Some(body))
            .await?;
        read_envelope::<Value>(response.status, &response.body).map(|_| ())
    }
}

/// Returns a fresh nonce of 24 random bytes, in the URL-safe alphabet with no padding.
fn random_nonce() -> String {
    use rand::RngExt;
    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    url_encode(&bytes)
}

#[async_trait]
impl CoordinatorClient for HttpCoordinatorClient {
    fn request_key(&self) -> Option<(&str, [u8; 32])> {
        Some((&self.config.keyid, self.key.verifying_key().to_bytes()))
    }
    fn supports_reconnect_sync(&self) -> bool {
        self.reconnect.load(Ordering::Acquire)
    }
    async fn reconnect_sync(
        &self,
        request: &ReconnectSyncRequest,
    ) -> Result<ReconnectSyncReply, ReasonCode> {
        let body = strict_json::to_vec(request);
        if request.schema_version != 1
            || request.installation_id.is_empty()
            || body.len() > 4096
            || request.reconnect_nonce.len() != 32
            || !request
                .reconnect_nonce
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || task_runtime_core::digest::Digest::parse(&request.last_feed_head_digest).is_err()
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        let r = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/reconnect-sync",
                None,
                Some(body),
            )
            .await?;
        match r.status {
            401 | 403 => Err(ReasonCode::CoordinatorAuthRejected),
            200 if r.body.len() <= MAX_RESPONSE_BYTES as usize => read_envelope(200, &r.body),
            _ => Err(ReasonCode::CoordinatorUnavailable),
        }
    }
    async fn submit_safe_state_acks(&self, request: &SafeStateAcks) -> Result<(), ReasonCode> {
        let body = request.body()?;
        self.write("/v1/coordination/safe-state-acks", body).await
    }
    fn authenticated_exchanges(&self) -> bool {
        self.transport.is_some()
    }
    fn coordinator_id(&self) -> &str {
        &self.config.coordinator_id
    }

    fn capabilities(&self) -> Capabilities {
        if self.transport.is_some() {
            Capabilities::of(&[Capability::CoordinatorExchange])
        } else {
            Capabilities::none()
        }
    }

    async fn poll_revocation_directives(
        &self,
        after_epoch: u64,
        limit: u32,
    ) -> Result<RevocationDirectiveFeedPage, RevocationPollError> {
        if !(1..=20).contains(&limit) {
            return Err(RevocationPollError::Transport(ReasonCode::InputAmbiguous));
        }
        let query = format!("after_epoch={after_epoch}&limit={limit}");
        let response = self
            .exchange(HttpMethod::Get, REVOCATIONS, Some(&query), None)
            .await
            .map_err(RevocationPollError::Transport)?;
        task_runtime_core::coordinator::parse_revocation_feed_response(
            response.status,
            &response.body,
        )
    }

    async fn poll(&self, after: u64, limit: u32) -> Result<FeedPage, ReasonCode> {
        if !(1..=MAX_POLL_LIMIT).contains(&limit) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let query = format!("after={after}&limit={limit}");
        let response = self
            .exchange(
                HttpMethod::Get,
                "/v1/coordination/items",
                Some(&query),
                None,
            )
            .await?;
        let result = read_envelope(response.status, &response.body)?;
        self.reconnect
            .store(response.reconnect_sync, Ordering::Release);
        Ok(result)
    }

    async fn submit_approval_request(&self, body: &ApprovalRequestBody) -> Result<(), ReasonCode> {
        self.write(
            "/v1/coordination/approval-requests",
            strict_json::to_vec(body),
        )
        .await
    }

    async fn submit_grant_request(&self, body: &GrantRequestBody) -> Result<(), ReasonCode> {
        if !GRANT_TTL_RANGE.contains(&body.requested_ttl_seconds) {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.write("/v1/coordination/grant-requests", strict_json::to_vec(body))
            .await
    }

    async fn submit_edge_projections(
        &self,
        events: &[task_runtime_core::coordinator::EdgeProjection],
    ) -> Result<ProjectionReply, ReasonCode> {
        if !(1..=20).contains(&events.len()) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let body = strict_json::to_vec(&serde_json::json!({"schema_version":1,"events":events}));
        let response = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/projections",
                None,
                Some(body),
            )
            .await?;
        task_runtime_core::coordinator::read_projection_reply(response.status, &response.body)
    }
    async fn submit_projections(
        &self,
        batch: &ProjectionBatch,
    ) -> Result<ProjectionReply, ReasonCode> {
        let response = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/projections",
                None,
                Some(strict_json::to_vec(batch)),
            )
            .await?;
        task_runtime_core::coordinator::read_projection_reply(response.status, &response.body)
    }

    async fn request_export_head_challenge(
        &self,
    ) -> Result<ExportHeadChallengeReply, ExportHeadAnchorError> {
        let response = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/export-head-challenge",
                None,
                Some(b"{}".to_vec()),
            )
            .await
            .map_err(ExportHeadAnchorError::Transport)?;
        let reply: ExportHeadChallengeReply = read_anchor_reply(response.status, &response.body)?;
        reply.validate().map_err(ExportHeadAnchorError::Transport)?;
        Ok(reply)
    }
    async fn submit_export_head_anchor(
        &self,
        body_json: Vec<u8>,
    ) -> Result<SubmitExportHeadAnchorReply, ExportHeadAnchorError> {
        let response = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/export-head-anchor",
                None,
                Some(body_json),
            )
            .await
            .map_err(ExportHeadAnchorError::Transport)?;
        let reply: SubmitExportHeadAnchorReply =
            read_anchor_reply(response.status, &response.body)?;
        reply.validate().map_err(ExportHeadAnchorError::Transport)?;
        Ok(reply)
    }

    async fn submit_defense_telemetry(
        &self,
        batch: &DefenseTelemetryBatch,
    ) -> Result<DefenseTelemetryReply, ReasonCode> {
        batch.validate()?;
        let response = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/defense-telemetry",
                None,
                Some(strict_json::to_vec(batch)),
            )
            .await?;
        read_envelope(response.status, &response.body)
    }

    async fn current_authority(
        &self,
        query: &AuthorityQuery,
    ) -> Result<AuthorityDecision, ReasonCode> {
        let response = self
            .exchange(
                HttpMethod::Post,
                "/v1/coordination/current-authority",
                None,
                Some(strict_json::to_vec(query)),
            )
            .await?;
        let result = read_envelope(response.status, &response.body)?;
        self.reconnect
            .store(response.reconnect_sync, Ordering::Release);
        Ok(result)
    }

    async fn poll_workspace_items(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<WorkspaceFeedPage, ReasonCode> {
        if !(1..=MAX_POLL_LIMIT).contains(&limit) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let query = format!("after={after}&limit={limit}");
        let response = self
            .exchange(
                HttpMethod::Get,
                "/v1/coordination/workspace-items",
                Some(&query),
                None,
            )
            .await?;
        read_envelope(response.status, &response.body)
    }

    async fn publish_takeover_descriptor(
        &self,
        body: &PublishTakeoverDescriptorBody,
    ) -> Result<(), ReasonCode> {
        if body.signed_descriptor.len() < 32 || body.signed_descriptor.len() > 1024 {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.write(
            "/v1/coordination/takeover-descriptors",
            strict_json::to_vec(body),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes::transport::ScriptedTransport;
    use crate::transport::HttpResponse;
    use task_runtime_core::coordinator::{Decision, FeedItemType};
    use task_runtime_core::ed25519::VerifyingKey;
    use task_runtime_core::rfc9421::{verify, RequestParts, SignedFields};

    const SEED: [u8; 32] = [11u8; 32];

    fn config() -> CoordinatorConfig {
        CoordinatorConfig {
            coordinator_id: "coordinator-1".to_owned(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request-key-1".to_owned(),
            timeout_ms: 5_000,
        }
    }

    fn client(
        script: Vec<Result<HttpResponse, TransportError>>,
    ) -> (HttpCoordinatorClient, Arc<ScriptedTransport>) {
        let transport = Arc::new(ScriptedTransport::new(script));
        let shared: Arc<dyn HttpTransport> = transport.clone();
        let client = HttpCoordinatorClient::new(config(), &SEED, Some(shared))
            .unwrap()
            .with_clock(Arc::new(|| 1_700_000_000));
        (client, transport)
    }

    fn ok(status: u16, body: &str) -> Result<HttpResponse, TransportError> {
        Ok(HttpResponse {
            reconnect_sync: false,
            status,
            body: body.as_bytes().to_vec(),
        })
    }

    fn verifying() -> VerifyingKey {
        SigningKey::from_bytes(&SEED).verifying_key()
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .unwrap()
    }

    #[tokio::test]
    async fn anchor_errors_require_matching_status_and_code() {
        use crate::fakes::coordinator::{rejection, success};
        use ExportHeadAnchorError::*;
        let unavailable = Transport(ReasonCode::CoordinatorUnavailable);
        for (status, code, expected) in [
            (409, "CONFLICT", StaleChallengeConflict),
            (409, "LEDGER_CONTINUITY_VIOLATION", ContinuityViolation),
            (401, "SIGNATURE_INVALID", SignatureInvalid),
            (401, "SIGNATURE_EXPIRED", SignatureInvalid),
            (403, "FORBIDDEN", Forbidden),
            (403, "TENANT_CLOSED", Forbidden),
            (404, "NOT_FOUND", Unsupported),
            (429, "RATE_LIMITED", RateLimited),
            (409, "FORBIDDEN", unavailable),
            (500, "CONFLICT", unavailable),
        ] {
            let (c, _) = client(vec![rejection(status, code), rejection(status, code)]);
            assert_eq!(
                c.request_export_head_challenge().await.unwrap_err(),
                expected
            );
            assert_eq!(
                c.submit_export_head_anchor(vec![]).await.unwrap_err(),
                expected
            );
        }
        let (c, _) = client(vec![
            success(
                serde_json::json!({"schema_version":1,"challenge_id":"bad","auditor_nonce_hex":"00".repeat(32),"expires_at_ms":1}),
            ),
            success(serde_json::json!({"schema_version":2,"integrity_status":"verified"})),
            ok(409, r#"{"ok":true,"error":{"code":"CONFLICT"}}"#),
        ]);
        assert_eq!(
            c.request_export_head_challenge().await.unwrap_err(),
            unavailable
        );
        assert_eq!(
            c.submit_export_head_anchor(vec![]).await.unwrap_err(),
            unavailable
        );
        assert_eq!(
            c.request_export_head_challenge().await.unwrap_err(),
            unavailable
        );
    }

    #[tokio::test]
    async fn revocation_poll_discovers_the_route_directly() {
        let (client, transport) = client(vec![ok(404, "")]);
        for limit in [0, 21] {
            assert!(client.poll_revocation_directives(42, limit).await.is_err());
        }
        assert_eq!(
            client.poll_revocation_directives(42, 20).await,
            Err(RevocationPollError::UnsupportedByCoordinator)
        );
        let sent = transport.requests();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].method, HttpMethod::Get);
        assert_eq!(
            sent[0].path,
            "/v1/coordination/revocation-directives?after_epoch=42&limit=20"
        );
        assert!(!header(&sent[0].headers, "Signature").is_empty());
    }

    #[tokio::test]
    async fn a_poll_is_a_signed_get_that_verifies_under_the_request_key() {
        let page = r#"{"ok":true,"data":{"items":[{"feed_seq":1,"item_id":"item-1","item_type":"cancel_request","unit_id":"unit-1","payload":{},"created_at":1700000000}],"last_seq":1,"poll_after_seconds":5},"meta":{}}"#;
        let (client, transport) = client(vec![ok(200, page)]);
        let result = client.poll(0, 50).await.unwrap();
        assert_eq!(result.items[0].item_type, FeedItemType::CancelRequest);
        let sent = transport.requests();
        assert_eq!(sent[0].method, HttpMethod::Get);
        assert_eq!(sent[0].path, "/v1/coordination/items?after=0&limit=50");
        assert_eq!(sent[0].body, None);
        let fields = SignedFields {
            content_digest: header(&sent[0].headers, "Content-Digest").to_owned(),
            signature_input: header(&sent[0].headers, "Signature-Input").to_owned(),
            signature: header(&sent[0].headers, "Signature").to_owned(),
        };
        let parts = RequestParts {
            method: "GET",
            authority: "coordinator.example",
            path: "/v1/coordination/items",
            query: Some("after=0&limit=50"),
            body: &[],
        };
        let params = verify(&verifying(), &parts, &fields, 1_700_000_001).unwrap();
        assert_eq!(params.keyid(), "request-key-1");
        assert!(!sent[0].authorization_present);
    }

    #[tokio::test]
    async fn a_grant_request_carries_a_digest_of_its_exact_body() {
        let (client, transport) = client(vec![ok(200, r#"{"ok":true,"data":{},"meta":{}}"#)]);
        let body = GrantRequestBody {
            grant_request_id: "grant-1".to_owned(),
            unit_id: "unit-1".to_owned(),
            scope_summary: "read one file".to_owned(),
            requested_ttl_seconds: 600,
            idempotency_key: "key-1".to_owned(),
        };
        client.submit_grant_request(&body).await.unwrap();
        let sent = transport.requests();
        assert_eq!(sent[0].path, "/v1/coordination/grant-requests");
        let bytes = sent[0].body.clone().unwrap();
        assert_eq!(
            header(&sent[0].headers, "Content-Digest"),
            task_runtime_core::rfc9421::content_digest(&bytes)
        );
        assert_eq!(header(&sent[0].headers, "Content-Type"), "application/json");
    }

    #[tokio::test]
    async fn an_out_of_range_grant_lifetime_is_refused_before_any_exchange() {
        let (client, transport) = client(vec![]);
        let body = GrantRequestBody {
            grant_request_id: "grant-1".to_owned(),
            unit_id: "unit-1".to_owned(),
            scope_summary: "x".to_owned(),
            requested_ttl_seconds: 59,
            idempotency_key: "key-1".to_owned(),
        };
        assert_eq!(
            client.submit_grant_request(&body).await,
            Err(ReasonCode::InputAmbiguous)
        );
        assert!(transport.requests().is_empty());
    }

    #[tokio::test]
    async fn the_authority_check_reads_the_decision_and_maps_refusals() {
        let allow = r#"{"ok":true,"data":{"decision":"allow","retryable":false,"reason_code":"OK","valid_until":null},"meta":{}}"#;
        let (client, _) = client(vec![
            ok(200, allow),
            ok(
                403,
                r#"{"ok":false,"error":{"code":"TENANT_CLOSED","retryable":false},"meta":{}}"#,
            ),
            Err(TransportError::Timeout),
        ]);
        let query = AuthorityQuery {
            unit_id: "unit-1".to_owned(),
            grant_request_id: None,
            approval_id: None,
            core_digest: None,
        };
        let decision = client.current_authority(&query).await.unwrap();
        assert_eq!(decision.decision, Decision::Allow);
        assert_eq!(
            client.current_authority(&query).await.unwrap_err(),
            ReasonCode::CoordinatorRefused
        );
        assert_eq!(
            client.current_authority(&query).await.unwrap_err(),
            ReasonCode::CoordinatorUnavailable
        );
    }

    #[tokio::test]
    async fn a_client_without_a_transport_declares_nothing_and_sends_nothing() {
        let client = HttpCoordinatorClient::new(config(), &SEED, None).unwrap();
        assert!(!client.capabilities().has(Capability::CoordinatorExchange));
        assert_eq!(
            client.poll(0, 1).await.unwrap_err(),
            ReasonCode::DependencyUnavailable
        );
    }

    #[test]
    fn a_timeout_outside_the_bound_is_refused() {
        let mut bad = config();
        bad.timeout_ms = 0;
        assert!(HttpCoordinatorClient::new(bad, &SEED, None).is_err());
    }

    #[test]
    fn an_unusable_coordinator_identifier_is_refused() {
        let mut bad = config();
        bad.coordinator_id = String::new();
        assert!(HttpCoordinatorClient::new(bad, &SEED, None).is_err());
        let mut spaced = config();
        spaced.coordinator_id = "coordinator 1".to_owned();
        assert!(HttpCoordinatorClient::new(spaced, &SEED, None).is_err());
        let client = HttpCoordinatorClient::new(config(), &SEED, None).unwrap();
        assert_eq!(client.coordinator_id(), "coordinator-1");
    }

    #[tokio::test]
    async fn workspace_feed_poll_and_takeover_descriptor_publish_are_rfc9421_signed() {
        let page = r#"{"ok":true,"data":{"items":[{"feed_seq":2,"item_id":"wi-1","item_type":"takeover_request","unit_id":"unit-1","payload":{"takeover_request_id":"tk_01"},"created_at":1700000000}],"last_seq":2,"poll_after_seconds":5},"meta":{}}"#;
        let (client, transport) = client(vec![
            ok(200, page),
            ok(200, r#"{"ok":true,"data":{},"meta":{}}"#),
        ]);
        let feed = client.poll_workspace_items(0, 25).await.unwrap();
        assert_eq!(feed.items.len(), 1);
        assert_eq!(
            feed.items[0].item_type,
            task_runtime_core::workspace_coord::WorkspaceFeedItemType::TakeoverRequest
        );
        let body = PublishTakeoverDescriptorBody {
            workspace_task_id: "wt-1".to_owned(),
            unit_id: "unit-1".to_owned(),
            takeover_request_id: "tk_01".to_owned(),
            signed_descriptor: "a".repeat(64),
            expires_at: 1_700_000_060,
        };
        client.publish_takeover_descriptor(&body).await.unwrap();
        let sent = transport.requests();
        assert_eq!(
            sent[0].path,
            "/v1/coordination/workspace-items?after=0&limit=25"
        );
        assert_eq!(sent[1].path, "/v1/coordination/takeover-descriptors");
        assert!(!sent[0].authorization_present);
        assert!(!sent[1].authorization_present);
    }

    #[tokio::test]
    async fn reconnect_and_ack_writes_are_signed_and_bounded() {
        use task_runtime_core::coordinator::{SafeStateAck, EMPTY_FEED_HEAD};
        let mut feed = ok(
            200,
            r#"{"ok":true,"data":{"items":[],"last_seq":0,"poll_after_seconds":1}}"#,
        )
        .unwrap();
        feed.reconnect_sync = true;
        let (client, transport) = client(vec![
            Ok(feed),
            ok(404, ""),
            ok(200, r#"{"ok":true,"data":{}}"#),
        ]);
        client.poll(0, 1).await.unwrap();
        assert!(client.supports_reconnect_sync());
        let mut sync = ReconnectSyncRequest {
            schema_version: 1,
            installation_id: "node".into(),
            reconnect_nonce: "a".repeat(32),
            last_feed_cursor: 0,
            last_feed_head_digest: EMPTY_FEED_HEAD.into(),
        };
        let mut ack = SafeStateAcks {
            schema_version: 1,
            acks: vec![SafeStateAck {
                ack_id: format!("sack_{}", "a".repeat(32)),
                installation_id: "node".into(),
                task_id: "task".into(),
                attempt_id: "attempt".into(),
                envelope_id: "envelope".into(),
                actuator_id: "sim://arm".into(),
                ack_payload_digest: task_runtime_core::digest::Digest::sha256(b"ack"),
                run_epoch: 1,
                stop_seq: 2,
                stop_reason: task_runtime_core::motion::StopReason::Cancelled,
                grant_accepted: true,
                stop_accepted: true,
                sensor_observed_outcome:
                    task_runtime_core::coordinator::SensorOutcome::ConfirmedStationary,
                observed_stationary: true,
                observed_linear_mm_s: Some(0),
                observed_angular_mrad_s: Some(0),
                observed_offset_ms: 10,
                recorded_at_ms: 100,
            }],
        };
        sync.installation_id
            .push_str(&"x".repeat(4096 - strict_json::to_vec(&sync).len()));
        ack.acks[0].installation_id = "x".repeat(128);
        assert_eq!(
            client.reconnect_sync(&sync).await.unwrap_err(),
            ReasonCode::CoordinatorUnavailable
        );
        client.submit_safe_state_acks(&ack).await.unwrap();
        sync.installation_id.push('x');
        ack.acks[0].installation_id.push('x');
        assert_eq!(
            client.reconnect_sync(&sync).await.unwrap_err(),
            ReasonCode::InputAmbiguous
        );
        assert_eq!(
            client.submit_safe_state_acks(&ack).await.unwrap_err(),
            ReasonCode::InputAmbiguous
        );
        let sent = transport.requests();
        assert_eq!(sent.len(), 3);
        for (r, path) in [
            (&sent[1], "/v1/coordination/reconnect-sync"),
            (&sent[2], "/v1/coordination/safe-state-acks"),
        ] {
            assert_eq!(r.method, HttpMethod::Post);
            assert_eq!(r.path, path);
            let fields = SignedFields {
                content_digest: header(&r.headers, "Content-Digest").into(),
                signature_input: header(&r.headers, "Signature-Input").into(),
                signature: header(&r.headers, "Signature").into(),
            };
            let parts = RequestParts {
                method: "POST",
                authority: "coordinator.example",
                path,
                query: None,
                body: r.body.as_deref().unwrap(),
            };
            verify(&verifying(), &parts, &fields, 1_700_000_001).unwrap();
        }
    }
}
