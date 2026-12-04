//! The open-pull-request action. It opens one change from a source branch into a target branch at
//! one head revision.

use crate::capabilities::{Capabilities, Capability};
use crate::config::OpenPrConfig;
use crate::reference::target_merge_change::{
    bounded, text_member, valid_repository, valid_revision,
};
use crate::reference::target_push_branch::valid_branch;
use crate::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret, StatusResult,
    TargetStatus,
};
use crate::transport::{
    bearer_token, dispatch_error, is_definite_refusal, read_json, HttpMethod, HttpRequest,
    HttpResponse, HttpTransport,
};
use async_trait::async_trait;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::{AckState, OutcomeState};
use task_runtime_core::schema::SchemaVersion;

const MEMBERS: [&str; 5] = [
    "repository",
    "source_branch",
    "target_branch",
    "head_revision",
    "title",
];
const MAX_INTEGER: u64 = (1 << 53) - 1;
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_RESPONSE_BYTES: u64 = 65_536;
const MAX_TITLE_BYTES: usize = 200;

/// The identifier of this adapter, which the policy and the receipts name.
const ADAPTER_ID: &str = "open_pr";

/// The open-pull-request action adapter.
///
/// Without a transport, the adapter resolves input and declares no dispatch and no status query.
pub struct OpenPr {
    config: OpenPrConfig,
    transport: Option<Arc<dyn HttpTransport>>,
}

/// The five members of one resolved open request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parts {
    pub(crate) repository: String,
    pub(crate) source_branch: String,
    pub(crate) target_branch: String,
    pub(crate) head_revision: String,
    pub(crate) title: String,
}

#[derive(Serialize)]
struct OpenBody<'a> {
    head_revision: &'a str,
    operation_id: &'a str,
    source_branch: &'a str,
    target_branch: &'a str,
    title: &'a str,
}

impl OpenPr {
    /// Builds the adapter. The timeout must be from 1 to 120000 milliseconds.
    ///
    /// Any other timeout is refused with `INPUT_AMBIGUOUS`.
    pub fn new(
        config: OpenPrConfig,
        transport: Option<Arc<dyn HttpTransport>>,
    ) -> Result<Self, ReasonCode> {
        if (1..=MAX_TIMEOUT_MS).contains(&config.timeout_ms) {
            Ok(Self { config, transport })
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }

    fn transport_handle(&self) -> Result<&Arc<dyn HttpTransport>, ReasonCode> {
        self.transport
            .as_ref()
            .ok_or(ReasonCode::DependencyUnavailable)
    }

    /// Reads the five members of a raw input. A member that the input does not name is refused,
    /// and an extra member is refused as an unknown security field.
    fn parse_parts(raw: &Value) -> Result<Parts, ReasonCode> {
        let object = raw.as_object().ok_or(ReasonCode::InputAmbiguous)?;
        if object.keys().any(|key| !MEMBERS.contains(&key.as_str())) {
            return Err(ReasonCode::UnknownSecurityField);
        }
        let repository = text_member(object, "repository")?;
        let source_branch = text_member(object, "source_branch")?;
        let target_branch = text_member(object, "target_branch")?;
        let head_revision = text_member(object, "head_revision")?;
        let title = text_member(object, "title")?;
        if !valid_repository(repository)
            || !valid_branch(source_branch)
            || !valid_branch(target_branch)
            || !valid_revision(head_revision)
            || !valid_title(title)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Parts {
            repository: repository.to_owned(),
            source_branch: source_branch.to_owned(),
            target_branch: target_branch.to_owned(),
            head_revision: head_revision.to_owned(),
            title: title.to_owned(),
        })
    }

    fn build(&self, parts: &Parts) -> ResolvedAction {
        let mut parameters = Map::new();
        parameters.insert("repository".to_owned(), json!(parts.repository));
        parameters.insert("source_branch".to_owned(), json!(parts.source_branch));
        parameters.insert("target_branch".to_owned(), json!(parts.target_branch));
        parameters.insert("head_revision".to_owned(), json!(parts.head_revision));
        parameters.insert("title".to_owned(), json!(parts.title));
        ResolvedAction {
            method: "open".to_owned(),
            normalized_target: format!(
                "{}/{}/open/{}/{}",
                self.config.origin.as_str(),
                parts.repository,
                parts.source_branch,
                parts.target_branch
            ),
            parameters,
            display_safe: true,
            action_schema_version: SchemaVersion { major: 1, minor: 0 },
        }
    }

    /// Checks that a resolved action is one this adapter builds, and returns its members.
    ///
    /// The members are resolved again, and any difference from the given action is refused with
    /// `INPUT_AMBIGUOUS`. A forged action sends nothing.
    pub(crate) fn check_own(&self, resolved: &ResolvedAction) -> Result<Parts, ReasonCode> {
        let parts = Self::parse_parts(&Value::Object(resolved.parameters.clone()))
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        if self.build(&parts) == *resolved {
            Ok(parts)
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }

    fn repository_path(parts: &Parts) -> String {
        format!("/repos/{}/changes", parts.repository)
    }
}

/// Returns whether the text is a title of one to 200 bytes of printable ASCII, with no control
/// byte. The title is shown to an operator, so it carries no markup or line break.
fn valid_title(text: &str) -> bool {
    (1..=MAX_TITLE_BYTES).contains(&text.len())
        && text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn valid_change_number(number: u64) -> bool {
    (1..=MAX_INTEGER).contains(&number)
}

#[async_trait]
impl ActionAdapter for OpenPr {
    fn id(&self) -> &str {
        ADAPTER_ID
    }

    fn version(&self) -> &str {
        "1"
    }

    fn capabilities(&self) -> Capabilities {
        let mut offered = vec![Capability::ActionResolve];
        if self.transport.is_some() {
            offered.push(Capability::ActionDispatch);
        }
        Capabilities::of(&offered)
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        let parts = Self::parse_parts(raw)?;
        Ok(self.build(&parts))
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        let transport = self.transport_handle().map_err(DispatchError::NotSent)?;
        let parts = self.check_own(resolved).map_err(DispatchError::NotSent)?;
        let token = bearer_token(credential).map_err(DispatchError::NotSent)?;
        let body = canonical::bytes(&OpenBody {
            head_revision: &parts.head_revision,
            operation_id: operation_id.as_str(),
            source_branch: &parts.source_branch,
            target_branch: &parts.target_branch,
            title: &parts.title,
        })
        .map_err(DispatchError::NotSent)?;
        let request = HttpRequest::new(
            HttpMethod::Post,
            self.config.origin.clone(),
            Self::repository_path(&parts),
            Some(body),
            self.config.timeout_ms,
            MAX_RESPONSE_BYTES,
        )
        .with_authorization(token)
        .with_header("Idempotency-Key", operation_id.as_str())
        .and_then(|request| request.with_header("Attempt-Id", attempt_id.as_str()))
        .and_then(|request| request.with_header("Content-Type", "application/json"))
        .map_err(DispatchError::NotSent)?;
        let response = transport.send(request).await.map_err(dispatch_error)?;
        map_open_response(&response, &parts.head_revision)
    }
}

#[async_trait]
impl TargetStatus for OpenPr {
    fn id(&self) -> &str {
        ADAPTER_ID
    }

    fn capabilities(&self) -> Capabilities {
        if self.transport.is_some() {
            Capabilities::of(&[Capability::TargetStatusQuery])
        } else {
            Capabilities::none()
        }
    }

    async fn query(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<StatusResult, ReasonCode> {
        let transport = self.transport_handle()?;
        let parts = self.check_own(resolved)?;
        let token = bearer_token(credential)?;
        let request = HttpRequest::new(
            HttpMethod::Get,
            self.config.origin.clone(),
            format!(
                "{}/open/{}/attempts/{}",
                Self::repository_path(&parts),
                operation_id.as_str(),
                attempt_id.as_str()
            ),
            None,
            self.config.timeout_ms,
            MAX_RESPONSE_BYTES,
        )
        .with_authorization(token);
        let response = transport
            .send(request)
            .await
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        map_status_response(&response, &parts.head_revision)
    }
}

/// Maps one open response to the dispatch outcome of the contract.
///
/// A response is read as a definite answer only when its status and body match a listed row.
/// Any other response leaves the outcome unknown.
fn map_open_response(
    response: &HttpResponse,
    head_revision: &str,
) -> Result<DispatchResult, DispatchError> {
    let body = read_json(&response.body);
    let member = |name: &str| body.as_ref().and_then(|value| value.get(name));
    match response.status {
        201 => {
            let opened = member("opened") == Some(&Value::Bool(true));
            let head = member("head_revision").and_then(Value::as_str);
            let number = member("change_number").and_then(Value::as_u64);
            match (opened, head, number) {
                (true, Some(opened_head), Some(number))
                    if opened_head == head_revision && valid_change_number(number) =>
                {
                    success_result(&response.body, number)
                }
                _ => Err(DispatchError::Transport),
            }
        }
        409 => {
            if member("reason").and_then(Value::as_str) == Some("change_exists") {
                conflict_result(&response.body)
            } else {
                Err(DispatchError::Transport)
            }
        }
        status if is_definite_refusal(status) => Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest: Digest::sha256(&response.body),
        }),
        _ => Err(DispatchError::Transport),
    }
}

/// Builds the result of an open request that the target reports as made.
fn success_result(body: &[u8], number: u64) -> Result<DispatchResult, DispatchError> {
    Ok(DispatchResult {
        acknowledgement: AckState::Accepted,
        outcome: OutcomeState::Succeeded,
        reason: None,
        provider_action_id: Some(number.to_string()),
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({"opened": true, "change_number": number}))?,
        usage: None,
    })
}

/// Builds the result of an open request that the target refused because a change exists.
fn conflict_result(body: &[u8]) -> Result<DispatchResult, DispatchError> {
    Ok(DispatchResult {
        acknowledgement: AckState::Rejected,
        outcome: OutcomeState::Failed,
        reason: Some(ReasonCode::TargetConflict),
        provider_action_id: None,
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({"opened": false, "reason": "change_exists"}))?,
        usage: None,
    })
}

/// Maps one status response to the answer of the contract for one attempt.
fn map_status_response(
    response: &HttpResponse,
    head_revision: &str,
) -> Result<StatusResult, ReasonCode> {
    match response.status {
        200 => {
            let body = read_json(&response.body).ok_or(ReasonCode::DependencyUnavailable)?;
            let text = |name: &str| body.get(name).and_then(Value::as_str);
            let answer = |outcome, reason, provider| StatusResult {
                outcome,
                reason,
                provider_action_id: provider,
                response_digest: Digest::sha256(&response.body),
            };
            match text("operation") {
                Some("opened") => {
                    let number = body.get("change_number").and_then(Value::as_u64);
                    match (text("head_revision"), number) {
                        (Some(head), Some(number))
                            if head == head_revision && valid_change_number(number) =>
                        {
                            Ok(answer(
                                OutcomeState::Succeeded,
                                None,
                                Some(number.to_string()),
                            ))
                        }
                        _ => Err(ReasonCode::DependencyUnavailable),
                    }
                }
                Some("rejected") => match text("reason") {
                    Some("change_exists") => Ok(answer(
                        OutcomeState::Failed,
                        Some(ReasonCode::TargetConflict),
                        None,
                    )),
                    Some(_) => Ok(answer(
                        OutcomeState::Failed,
                        Some(ReasonCode::TargetDenied),
                        None,
                    )),
                    None => Err(ReasonCode::DependencyUnavailable),
                },
                Some("unknown") if body.get("closed").and_then(Value::as_bool) == Some(true) => {
                    Ok(answer(OutcomeState::KnownNoEffect, None, None))
                }
                _ => Err(ReasonCode::DependencyUnavailable),
            }
        }
        401 | 403 | 404 => Err(ReasonCode::TargetDenied),
        _ => Err(ReasonCode::DependencyUnavailable),
    }
}
