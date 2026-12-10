//! The governed browser action adapter (`browser_navigate` and `browser_action`).
//!
//! Normalizes and dispatches browser automation requests to a local isolated browser
//! workspace controller. Enforces strict canonical non-local `https://` URL validation,
//! classifies every action as read-only vs. side-effecting using a single shared validator
//! across `resolve` and `dispatch`, requires a typed controller confirmation response, and
//! never injects raw host credentials into guest browser commands.
//!
//! Note: The local browser controller and host egress proxy must enforce the same
//! allowlist and read-only policy across redirects and subrequests.

use crate::capabilities::{Capabilities, Capability};
use crate::reference::target_merge_change::{bounded, text_member};
use crate::traits::{ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret};
use crate::transport::{
    dispatch_error, is_definite_refusal, HttpMethod, HttpRequest, HttpResponse, HttpTransport,
    Origin,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::strict_json::{self, StrictMode};

const ADAPTER_ID: &str = "browser";
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_RESPONSE_BYTES: u64 = 131_072;
const MAX_URL_BYTES: usize = 2048;
const MAX_SELECTOR_BYTES: usize = 512;

/// Side-effect classification for a governed browser operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserOperationKind {
    /// Read-only navigation to an allowlisted `https://` URL.
    Navigate,
    /// Read-only inspection or screenshot capture.
    Inspect,
    /// External state mutation (`submit`, `post`, `put`, `delete`, `upload`, `click_submit`).
    SideEffect,
}

impl BrowserOperationKind {
    /// Returns the wire label of this operation classification.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Navigate => "navigate",
            Self::Inspect => "inspect",
            Self::SideEffect => "side_effect",
        }
    }
}

/// Configuration for the governed browser action adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserActionConfig {
    /// Local controller origin serving the isolated browser workspace.
    pub controller_origin: Origin,
    /// Explicit canonical non-local `https://` target origins permitted for browser navigation.
    pub allowed_origins: Vec<String>,
    /// Per-call timeout in milliseconds (`1..=120_000`).
    pub timeout_ms: u64,
}

/// The governed browser action adapter.
///
/// Without a transport, the adapter resolves and validates browser actions and declares no
/// dispatch capability.
pub struct BrowserAction {
    config: BrowserActionConfig,
    transport: Option<Arc<dyn HttpTransport>>,
}

#[derive(Serialize)]
struct ControllerBody<'a> {
    operation_id: &'a str,
    attempt_id: &'a str,
    method: &'a str,
    url: &'a str,
    action: &'a str,
    selector: &'a str,
    side_effect: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControllerResponse {
    browser_action_id: String,
    status: String,
}

struct ValidatedBrowserCall<'a> {
    origin: String,
    method: &'a str,
    url: &'a str,
    action: &'a str,
    selector: &'a str,
    kind: BrowserOperationKind,
}

impl BrowserAction {
    /// Builds the adapter. Requires a timeout in `1..=120_000` ms and at least one
    /// canonical non-local `https://` allowed origin.
    pub fn new(
        config: BrowserActionConfig,
        transport: Option<Arc<dyn HttpTransport>>,
    ) -> Result<Self, ReasonCode> {
        if !(1..=MAX_TIMEOUT_MS).contains(&config.timeout_ms) || config.allowed_origins.is_empty() {
            return Err(ReasonCode::InputAmbiguous);
        }
        for origin in &config.allowed_origins {
            if !task_runtime_core::workspace_coord::is_valid_https_origin(origin) {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
        Ok(Self { config, transport })
    }

    fn origin_allowed(&self, url: &str) -> Result<String, ReasonCode> {
        if url.len() > MAX_URL_BYTES {
            return Err(ReasonCode::InputAmbiguous);
        }
        let origin = extract_https_origin(url)?;
        if self
            .config
            .allowed_origins
            .iter()
            .any(|allowed| allowed == &origin)
        {
            Ok(origin)
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }

    /// Single shared validator used by both `resolve` and `dispatch`.
    fn validate_call<'a>(
        &self,
        method: &'a str,
        url: &'a str,
        action: &'a str,
        selector: &'a str,
    ) -> Result<ValidatedBrowserCall<'a>, ReasonCode> {
        let origin = self.origin_allowed(url)?;
        if selector.len() > MAX_SELECTOR_BYTES {
            return Err(ReasonCode::InputAmbiguous);
        }
        let kind = match method {
            "browser_navigate" => {
                if action != "navigate" || !selector.is_empty() {
                    return Err(ReasonCode::InputAmbiguous);
                }
                BrowserOperationKind::Navigate
            }
            "browser_snapshot"
            | "browser_screenshot"
            | "browser_scroll"
            | "browser_wait"
            | "browser_click"
            | "browser_fill" => {
                if action != method {
                    return Err(ReasonCode::InputAmbiguous);
                }
                BrowserOperationKind::Inspect
            }
            "browser_submit" | "browser_upload" => {
                if action != method {
                    return Err(ReasonCode::InputAmbiguous);
                }
                BrowserOperationKind::SideEffect
            }
            "browser_action" => classify_browser_action(action)?,
            _ => return Err(ReasonCode::InputAmbiguous),
        };
        Ok(ValidatedBrowserCall {
            origin,
            method,
            url,
            action,
            selector,
            kind,
        })
    }
}

#[async_trait]
impl ActionAdapter for BrowserAction {
    fn id(&self) -> &str {
        ADAPTER_ID
    }

    fn version(&self) -> &str {
        "1"
    }

    fn capabilities(&self) -> Capabilities {
        if self.transport.is_some() {
            Capabilities::of(&[Capability::ActionDispatch])
        } else {
            Capabilities::none()
        }
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        let object = raw.as_object().ok_or(ReasonCode::InputAmbiguous)?;
        let method = text_member(object, "method")?;
        let url = text_member(object, "url")?;

        let (action_name, selector) = match method {
            "browser_navigate" => {
                if object.len() != 2 {
                    return Err(ReasonCode::InputAmbiguous);
                }
                ("navigate", "")
            }
            "browser_snapshot"
            | "browser_screenshot"
            | "browser_scroll"
            | "browser_wait"
            | "browser_click"
            | "browser_fill"
            | "browser_submit"
            | "browser_upload" => {
                let selector = match object.get("selector") {
                    Some(Value::String(s)) => s.as_str(),
                    None => "",
                    _ => return Err(ReasonCode::InputAmbiguous),
                };
                let allowed_keys = if object.contains_key("selector") {
                    3
                } else {
                    2
                };
                if object.len() != allowed_keys {
                    return Err(ReasonCode::InputAmbiguous);
                }
                (method, selector)
            }
            "browser_action" => {
                let action_name = text_member(object, "action")?;
                let selector = match object.get("selector") {
                    Some(Value::String(s)) => s.as_str(),
                    None => "",
                    _ => return Err(ReasonCode::InputAmbiguous),
                };
                let allowed_keys = if object.contains_key("selector") {
                    4
                } else {
                    3
                };
                if object.len() != allowed_keys {
                    return Err(ReasonCode::InputAmbiguous);
                }
                (action_name, selector)
            }
            _ => return Err(ReasonCode::InputAmbiguous),
        };

        let validated = self.validate_call(method, url, action_name, selector)?;
        let mut parameters = Map::new();
        parameters.insert("action".to_owned(), json!(validated.action));
        parameters.insert("classification".to_owned(), json!(validated.kind.as_str()));
        parameters.insert(
            "requires_approval".to_owned(),
            json!(validated.kind == BrowserOperationKind::SideEffect),
        );
        parameters.insert("selector".to_owned(), json!(validated.selector));
        parameters.insert("url".to_owned(), json!(validated.url));

        Ok(ResolvedAction {
            method: validated.method.to_owned(),
            normalized_target: format!(
                "{}/{}/{}",
                validated.origin, validated.method, validated.action
            ),
            parameters,
            display_safe: true,
            action_schema_version: SchemaVersion::parse("1.0")?,
        })
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        _credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        // Zero guest credentials: `_credential` is intentionally never forwarded into the
        // browser workspace. Outbound authentication is injected exclusively by the host-side
        // egress privacy router.
        let transport = self
            .transport
            .as_ref()
            .ok_or(DispatchError::NotSent(ReasonCode::DependencyUnavailable))?;
        let url = resolved
            .parameters
            .get("url")
            .and_then(Value::as_str)
            .ok_or(DispatchError::NotSent(ReasonCode::InputAmbiguous))?;
        let action = resolved
            .parameters
            .get("action")
            .and_then(Value::as_str)
            .ok_or(DispatchError::NotSent(ReasonCode::InputAmbiguous))?;
        let selector = resolved
            .parameters
            .get("selector")
            .and_then(Value::as_str)
            .ok_or(DispatchError::NotSent(ReasonCode::InputAmbiguous))?;
        let declared_approval = resolved
            .parameters
            .get("requires_approval")
            .and_then(Value::as_bool)
            .ok_or(DispatchError::NotSent(ReasonCode::InputAmbiguous))?;

        // Re-validate and re-derive side-effect classification from scratch before transport.
        let validated = self
            .validate_call(&resolved.method, url, action, selector)
            .map_err(DispatchError::NotSent)?;
        let derived_side_effect = validated.kind == BrowserOperationKind::SideEffect;
        if declared_approval != derived_side_effect {
            return Err(DispatchError::NotSent(ReasonCode::InputAmbiguous));
        }

        let body = ControllerBody {
            operation_id: operation_id.as_str(),
            attempt_id: attempt_id.as_str(),
            method: validated.method,
            url: validated.url,
            action: validated.action,
            selector: validated.selector,
            side_effect: derived_side_effect,
        };
        let request = HttpRequest::new(
            HttpMethod::Post,
            self.config.controller_origin.clone(),
            "/v1/browser/execute".to_owned(),
            Some(strict_json::to_vec(&body)),
            self.config.timeout_ms,
            MAX_RESPONSE_BYTES,
        )
        .with_header("Content-Type", "application/json")
        .map_err(DispatchError::NotSent)?;

        let response = transport.send(request).await.map_err(dispatch_error)?;
        map_browser_response(&response)
    }
}

fn classify_browser_action(action: &str) -> Result<BrowserOperationKind, ReasonCode> {
    match action {
        "inspect" | "screenshot" | "read_text" => Ok(BrowserOperationKind::Inspect),
        "submit" | "post" | "put" | "delete" | "upload" | "click_submit" => {
            Ok(BrowserOperationKind::SideEffect)
        }
        _ => Err(ReasonCode::InputAmbiguous),
    }
}

/// Extracts and validates the canonical non-local `https://host[:port]` origin of a target URL.
fn extract_https_origin(url: &str) -> Result<String, ReasonCode> {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or(ReasonCode::InputAmbiguous)?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return Err(ReasonCode::InputAmbiguous);
    }
    let origin = format!("https://{authority}");
    if !task_runtime_core::workspace_coord::is_valid_https_origin(&origin) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let path_only = path_and_query.split(['?', '#']).next().unwrap_or("/");
    let _ = task_runtime_core::browser_authority::normalize_canonical_path(path_only)?;
    Ok(origin)
}

fn map_browser_response(response: &HttpResponse) -> Result<DispatchResult, DispatchError> {
    let response_digest = Digest::sha256(&response.body);
    match response.status {
        200 => {
            let parsed: ControllerResponse =
                strict_json::from_slice(&response.body, StrictMode::NoFloats)
                    .map_err(|_| DispatchError::Transport)?;
            if parsed.browser_action_id.is_empty() || parsed.browser_action_id.len() > 128 {
                return Err(DispatchError::Transport);
            }
            match parsed.status.as_str() {
                "ok" => {
                    let bounded_result = bounded(json!({
                        "browser_action_id": parsed.browser_action_id,
                        "status": "ok"
                    }))
                    .map_err(|_| DispatchError::Transport)?;
                    Ok(DispatchResult {
                        acknowledgement: AckState::Accepted,
                        outcome: OutcomeState::Succeeded,
                        reason: None,
                        provider_action_id: Some(parsed.browser_action_id),
                        response_digest,
                        bounded_result,
                        usage: None,
                    })
                }
                "denied" => Err(DispatchError::Rejected {
                    reason: ReasonCode::TargetDenied,
                    response_digest,
                }),
                _ => Err(DispatchError::Transport),
            }
        }
        status if is_definite_refusal(status) => Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest,
        }),
        _ => Err(DispatchError::Transport),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes::transport::ScriptedTransport;

    fn adapter(transport: Option<Arc<dyn HttpTransport>>) -> BrowserAction {
        BrowserAction::new(
            BrowserActionConfig {
                controller_origin: Origin::parse("https://browser-controller.local").unwrap(),
                allowed_origins: vec!["https://portal.example.gov".to_owned()],
                timeout_ms: 5_000,
            },
            transport,
        )
        .unwrap()
    }

    #[test]
    fn resolves_navigate_and_classifies_side_effects() {
        let b = adapter(None);
        let nav = b
            .resolve(&json!({
                "method": "browser_navigate",
                "url": "https://portal.example.gov/tickets/42"
            }))
            .unwrap();
        assert_eq!(nav.parameters.get("requires_approval"), Some(&json!(false)));

        let submit = b
            .resolve(&json!({
                "method": "browser_action",
                "url": "https://portal.example.gov/tickets/42",
                "action": "submit",
                "selector": "#approve-btn"
            }))
            .unwrap();
        assert_eq!(
            submit.parameters.get("requires_approval"),
            Some(&json!(true))
        );
    }

    #[test]
    fn rejects_non_https_userinfo_and_disallowed_origins() {
        let b = adapter(None);
        for bad_url in [
            "http://portal.example.gov/tickets",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@portal.example.gov/tickets",
            "https://evil.example.com/phish",
            "https://127.0.0.0x1/admin",
        ] {
            assert_eq!(
                b.resolve(&json!({
                    "method": "browser_navigate",
                    "url": bad_url
                })),
                Err(ReasonCode::InputAmbiguous)
            );
        }
    }

    #[tokio::test]
    async fn dispatch_revalidates_side_effect_flag_and_sends_zero_host_credentials() {
        let transport = Arc::new(ScriptedTransport::new(vec![Ok(HttpResponse {
            status: 200,
            body: br#"{"browser_action_id":"ba-1","status":"ok"}"#.to_vec(),
        })]));
        let b = adapter(Some(transport.clone()));
        let mut resolved = b
            .resolve(&json!({
                "method": "browser_action",
                "url": "https://portal.example.gov/cve",
                "action": "submit",
                "selector": "#save"
            }))
            .unwrap();
        let op = Id::parse("op_0123456789abcdef0123456789abcdef").unwrap();
        let attempt = Id::parse("att_0123456789abcdef0123456789abcdef").unwrap();
        let secret = Secret::new(b"should-never-leave-host".to_vec());

        // Tampering requires_approval on a mutating action fails closed before transport.
        resolved
            .parameters
            .insert("requires_approval".to_owned(), json!(false));
        assert_eq!(
            b.dispatch(&resolved, &op, &attempt, &secret).await,
            Err(DispatchError::NotSent(ReasonCode::InputAmbiguous))
        );
        assert!(transport.requests().is_empty());

        // Restoring consistent flag succeeds with zero authorization header.
        resolved
            .parameters
            .insert("requires_approval".to_owned(), json!(true));
        let res = b.dispatch(&resolved, &op, &attempt, &secret).await.unwrap();
        assert_eq!(res.outcome, OutcomeState::Succeeded);
        let sent = transport.requests();
        assert!(!sent[0].authorization_present);
    }
}
