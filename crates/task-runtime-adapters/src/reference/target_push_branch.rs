//! The push-branch action. It points one branch of one repository at one head revision.

use crate::capabilities::{Capabilities, Capability};
use crate::config::PushBranchConfig;
use crate::reference::target_merge_change::{
    bounded, text_member, valid_repository, valid_revision,
};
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

const MEMBERS: [&str; 3] = ["repository", "branch", "head_revision"];
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_RESPONSE_BYTES: u64 = 65_536;
const MAX_BRANCH_BYTES: usize = 100;

/// The identifier of this adapter, which the policy and the receipts name.
const ADAPTER_ID: &str = "push_branch";

/// The push-branch action adapter.
///
/// Without a transport, the adapter resolves input and declares no dispatch and no status query.
pub struct PushBranch {
    config: PushBranchConfig,
    transport: Option<Arc<dyn HttpTransport>>,
}

/// The three members of one resolved push.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parts {
    pub(crate) repository: String,
    pub(crate) branch: String,
    pub(crate) head_revision: String,
}

#[derive(Serialize)]
struct PushBody<'a> {
    branch: &'a str,
    head_revision: &'a str,
    operation_id: &'a str,
}

impl PushBranch {
    /// Builds the adapter. The timeout must be from 1 to 120000 milliseconds.
    ///
    /// Any other timeout is refused with `INPUT_AMBIGUOUS`.
    pub fn new(
        config: PushBranchConfig,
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

    /// Reads the three members of a raw input. A member that the input does not name is refused,
    /// and an extra member is refused as an unknown security field.
    fn parse_parts(raw: &Value) -> Result<Parts, ReasonCode> {
        let object = raw.as_object().ok_or(ReasonCode::InputAmbiguous)?;
        if object.keys().any(|key| !MEMBERS.contains(&key.as_str())) {
            return Err(ReasonCode::UnknownSecurityField);
        }
        let repository = text_member(object, "repository")?;
        let branch = text_member(object, "branch")?;
        let head_revision = text_member(object, "head_revision")?;
        if !valid_repository(repository) || !valid_branch(branch) || !valid_revision(head_revision)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Parts {
            repository: repository.to_owned(),
            branch: branch.to_owned(),
            head_revision: head_revision.to_owned(),
        })
    }

    fn build(&self, parts: &Parts) -> ResolvedAction {
        let mut parameters = Map::new();
        parameters.insert("repository".to_owned(), json!(parts.repository));
        parameters.insert("branch".to_owned(), json!(parts.branch));
        parameters.insert("head_revision".to_owned(), json!(parts.head_revision));
        ResolvedAction {
            method: "push".to_owned(),
            normalized_target: format!(
                "{}/{}/branches/{}",
                self.config.origin.as_str(),
                parts.repository,
                parts.branch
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

    fn branch_path(parts: &Parts) -> String {
        format!("/repos/{}/branches/{}", parts.repository, parts.branch)
    }
}

/// Returns whether the text is a branch name of one to 100 bytes.
///
/// The bytes are `a-z`, `0-9`, `.`, `_`, and `-`. The name does not start with `.` or `-`, does not
/// end with `.`, and does not hold `..`. The name is one path segment, so it needs no escaping.
pub(crate) fn valid_branch(text: &str) -> bool {
    (1..=MAX_BRANCH_BYTES).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
        && !text.starts_with(['.', '-'])
        && !text.ends_with('.')
        && !text.contains("..")
}

#[async_trait]
impl ActionAdapter for PushBranch {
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
        let body = canonical::bytes(&PushBody {
            branch: &parts.branch,
            head_revision: &parts.head_revision,
            operation_id: operation_id.as_str(),
        })
        .map_err(DispatchError::NotSent)?;
        let request = HttpRequest::new(
            HttpMethod::Post,
            self.config.origin.clone(),
            format!("{}/push", Self::branch_path(&parts)),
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
        map_push_response(&response, &parts.head_revision)
    }
}

#[async_trait]
impl TargetStatus for PushBranch {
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
                "{}/push/{}/attempts/{}",
                Self::branch_path(&parts),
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

/// Maps one push response to the dispatch outcome of the contract.
///
/// A response is read as a definite answer only when its status and body match a listed row.
/// Any other response leaves the outcome unknown.
fn map_push_response(
    response: &HttpResponse,
    head_revision: &str,
) -> Result<DispatchResult, DispatchError> {
    let body = read_json(&response.body);
    let member = |name: &str| body.as_ref().and_then(|value| value.get(name));
    match response.status {
        200 => {
            let pushed = member("pushed") == Some(&Value::Bool(true));
            match member("head_revision").and_then(Value::as_str) {
                Some(pushed_head) if pushed && pushed_head == head_revision => {
                    success_result(&response.body, head_revision)
                }
                _ => Err(DispatchError::Transport),
            }
        }
        409 => {
            if member("reason").and_then(Value::as_str) == Some("branch_moved") {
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

/// Builds the result of a push that the target reports as made at the requested head.
fn success_result(body: &[u8], head_revision: &str) -> Result<DispatchResult, DispatchError> {
    Ok(DispatchResult {
        acknowledgement: AckState::Accepted,
        outcome: OutcomeState::Succeeded,
        reason: None,
        provider_action_id: Some(head_revision.to_owned()),
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({"pushed": true, "head_revision": head_revision}))?,
        usage: None,
    })
}

/// Builds the result of a push that the target refused because the branch moved.
fn conflict_result(body: &[u8]) -> Result<DispatchResult, DispatchError> {
    Ok(DispatchResult {
        acknowledgement: AckState::Rejected,
        outcome: OutcomeState::Failed,
        reason: Some(ReasonCode::TargetConflict),
        provider_action_id: None,
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({"pushed": false, "reason": "branch_moved"}))?,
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
                Some("pushed") => match text("head_revision") {
                    Some(head) if head == head_revision => {
                        Ok(answer(OutcomeState::Succeeded, None, Some(head.to_owned())))
                    }
                    _ => Err(ReasonCode::DependencyUnavailable),
                },
                Some("rejected") => match text("reason") {
                    Some("branch_moved") => Ok(answer(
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
