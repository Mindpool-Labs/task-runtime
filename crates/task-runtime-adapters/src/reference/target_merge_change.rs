//! The merge-change action. It merges one change at one head revision on one forge.

use crate::capabilities::{Capabilities, Capability};
use crate::config::MergeChangeConfig;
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
use task_runtime_core::records::BoundedValue;
use task_runtime_core::schema::SchemaVersion;

const MEMBERS: [&str; 4] = [
    "repository",
    "change_number",
    "head_revision",
    "merge_method",
];
const MAX_INTEGER: u64 = (1 << 53) - 1;
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_RESPONSE_BYTES: u64 = 65_536;

/// The identifier of this adapter, which the policy and the receipts name.
const ADAPTER_ID: &str = "merge_change";

/// The merge-change action adapter.
///
/// Without a transport, the adapter resolves input and declares no dispatch and no status query.
pub struct MergeChange {
    config: MergeChangeConfig,
    transport: Option<Arc<dyn HttpTransport>>,
}

/// The four members of one resolved merge.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Parts {
    pub(crate) repository: String,
    pub(crate) change_number: u64,
    pub(crate) head_revision: String,
    pub(crate) merge_method: String,
}

#[derive(Serialize)]
struct MergeBody<'a> {
    head_revision: &'a str,
    merge_method: &'a str,
    operation_id: &'a str,
}

impl MergeChange {
    /// Builds the adapter from a configuration that passes the configuration rules.
    ///
    /// A merge method is 1 to 32 bytes of `a-z` and `-`, the list is not empty, and the timeout is
    /// from 1 to 120000 milliseconds. Any other value is refused with `INPUT_AMBIGUOUS`.
    pub fn new(
        config: MergeChangeConfig,
        transport: Option<Arc<dyn HttpTransport>>,
    ) -> Result<Self, ReasonCode> {
        validate_config(&config)?;
        Ok(Self { config, transport })
    }

    fn transport_handle(&self) -> Result<&Arc<dyn HttpTransport>, ReasonCode> {
        self.transport
            .as_ref()
            .ok_or(ReasonCode::DependencyUnavailable)
    }

    /// Reads the four members of a raw input.
    ///
    /// A member that the input does not name is refused. An extra member is refused as an
    /// unknown security field. A merge method outside the configured set is refused when
    /// `check_methods` is set. A status query does not set it, so it can read an operation whose
    /// method is no longer configured.
    fn parse_parts(&self, raw: &Value, check_methods: bool) -> Result<Parts, ReasonCode> {
        let object = raw.as_object().ok_or(ReasonCode::InputAmbiguous)?;
        if object.keys().any(|key| !MEMBERS.contains(&key.as_str())) {
            return Err(ReasonCode::UnknownSecurityField);
        }
        let repository = text_member(object, "repository")?;
        let change_number = object
            .get("change_number")
            .and_then(Value::as_u64)
            .filter(|number| (1..=MAX_INTEGER).contains(number))
            .ok_or(ReasonCode::InputAmbiguous)?;
        let head_revision = text_member(object, "head_revision")?;
        let merge_method = text_member(object, "merge_method")?;
        if !valid_repository(repository) || !valid_revision(head_revision) {
            return Err(ReasonCode::InputAmbiguous);
        }
        if check_methods
            && !self
                .config
                .merge_methods
                .iter()
                .any(|method| method == merge_method)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Parts {
            repository: repository.to_owned(),
            change_number,
            head_revision: head_revision.to_owned(),
            merge_method: merge_method.to_owned(),
        })
    }

    fn build(&self, parts: &Parts) -> ResolvedAction {
        let mut parameters = Map::new();
        parameters.insert("repository".to_owned(), json!(parts.repository));
        parameters.insert("change_number".to_owned(), json!(parts.change_number));
        parameters.insert("head_revision".to_owned(), json!(parts.head_revision));
        parameters.insert("merge_method".to_owned(), json!(parts.merge_method));
        ResolvedAction {
            method: "merge".to_owned(),
            normalized_target: format!(
                "{}/{}/{}",
                self.config.origin.as_str(),
                parts.repository,
                parts.change_number
            ),
            parameters,
            display_safe: true,
            action_schema_version: SchemaVersion { major: 1, minor: 0 },
        }
    }

    /// Checks that a resolved action is one this adapter builds, and returns its members.
    ///
    /// The members are resolved again. Any difference from the given action is refused with
    /// `INPUT_AMBIGUOUS`, so a forged action sends nothing.
    pub(crate) fn check_own(&self, resolved: &ResolvedAction) -> Result<Parts, ReasonCode> {
        let parts = self
            .parse_parts(&Value::Object(resolved.parameters.clone()), true)
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        if self.build(&parts) == *resolved {
            Ok(parts)
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }

    /// Checks the origin, repository, change number, and head of a resolved action for a status
    /// query. The merge method is not checked against the configured set.
    pub(crate) fn check_status_target(
        &self,
        resolved: &ResolvedAction,
    ) -> Result<Parts, ReasonCode> {
        let parts = self
            .parse_parts(&Value::Object(resolved.parameters.clone()), false)
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        if self.build(&parts) == *resolved {
            Ok(parts)
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }

    fn change_path(parts: &Parts) -> String {
        format!(
            "/repos/{}/changes/{}",
            parts.repository, parts.change_number
        )
    }
}

#[async_trait]
impl ActionAdapter for MergeChange {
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
        let parts = self.parse_parts(raw, true)?;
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
        let body = canonical::bytes(&MergeBody {
            head_revision: &parts.head_revision,
            merge_method: &parts.merge_method,
            operation_id: operation_id.as_str(),
        })
        .map_err(DispatchError::NotSent)?;
        let request = HttpRequest::new(
            HttpMethod::Post,
            self.config.origin.clone(),
            format!("{}/merge", Self::change_path(&parts)),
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
        map_merge_response(&response, &parts.head_revision)
    }
}

#[async_trait]
impl TargetStatus for MergeChange {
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
        let parts = self.check_status_target(resolved)?;
        let token = bearer_token(credential)?;
        let request = HttpRequest::new(
            HttpMethod::Get,
            self.config.origin.clone(),
            format!(
                "{}/merge/{}/attempts/{}",
                Self::change_path(&parts),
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

/// Maps one merge response to the dispatch outcome of the contract.
///
/// A response is read as a definite answer only when its status and body match a listed row.
/// Any other response leaves the outcome unknown.
fn map_merge_response(
    response: &HttpResponse,
    head_revision: &str,
) -> Result<DispatchResult, DispatchError> {
    let body = read_json(&response.body);
    let member = |name: &str| body.as_ref().and_then(|value| value.get(name));
    let revision = member("merge_revision").and_then(Value::as_str);
    match response.status {
        200 => {
            // The answer names the head that was merged. It counts as a success only for the head
            // that this request asked for.
            let merged = member("merged") == Some(&Value::Bool(true));
            let merged_head = member("head_revision").and_then(Value::as_str);
            match (revision, merged_head) {
                (Some(revision), Some(merged_head)) if merged && merged_head == head_revision => {
                    success_result(&response.body, revision)
                }
                _ => Err(DispatchError::Transport),
            }
        }
        405 => {
            let already_merged = member("reason").and_then(Value::as_str) == Some("already_merged");
            let merged_head = member("head_revision").and_then(Value::as_str);
            match (already_merged, revision, merged_head) {
                (true, Some(revision), Some(merged_head))
                    if valid_revision(revision) && valid_revision(merged_head) =>
                {
                    if merged_head == head_revision {
                        success_result(&response.body, revision)
                    } else {
                        merged_elsewhere_result(&response.body, merged_head)
                    }
                }
                _ => Err(DispatchError::Transport),
            }
        }
        409 => {
            if member("reason").and_then(Value::as_str) == Some("head_moved") {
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

/// Builds the result of a merge that the target reports as made at the requested head.
///
/// A revision that fails the revision rule makes the outcome unknown.
pub(crate) fn success_result(body: &[u8], revision: &str) -> Result<DispatchResult, DispatchError> {
    if !valid_revision(revision) {
        return Err(DispatchError::Transport);
    }
    Ok(DispatchResult {
        acknowledgement: AckState::Accepted,
        outcome: OutcomeState::Succeeded,
        reason: None,
        provider_action_id: Some(revision.to_owned()),
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({"merged": true, "merge_revision": revision}))?,
        usage: None,
    })
}

/// Builds the result of a merge that the target refused because the head moved.
pub(crate) fn conflict_result(body: &[u8]) -> Result<DispatchResult, DispatchError> {
    Ok(DispatchResult {
        acknowledgement: AckState::Rejected,
        outcome: OutcomeState::Failed,
        reason: Some(ReasonCode::TargetConflict),
        provider_action_id: None,
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({"merged": false, "reason": "head_moved"}))?,
        usage: None,
    })
}

/// Builds the result of a merge that the target reports as made at another head.
///
/// The change is merged, but not at the requested head, so the requested operation failed. The
/// bounded result records that the change is merged and names the head that was merged.
pub(crate) fn merged_elsewhere_result(
    body: &[u8],
    merged_head: &str,
) -> Result<DispatchResult, DispatchError> {
    Ok(DispatchResult {
        acknowledgement: AckState::Rejected,
        outcome: OutcomeState::Failed,
        reason: Some(ReasonCode::TargetConflict),
        provider_action_id: None,
        response_digest: Digest::sha256(body),
        bounded_result: bounded(json!({
            "merged": true,
            "reason": "already_merged",
            "head_revision": merged_head,
        }))?,
        usage: None,
    })
}

pub(crate) fn bounded(value: Value) -> Result<BoundedValue, DispatchError> {
    BoundedValue::new(value).map_err(|_| DispatchError::Transport)
}

/// Maps one status response to the answer of the contract for one operation.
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
                Some("merged") => match (text("head_revision"), text("merge_revision")) {
                    (Some(head), Some(revision))
                        if head == head_revision && valid_revision(revision) =>
                    {
                        Ok(answer(
                            OutcomeState::Succeeded,
                            None,
                            Some(revision.to_owned()),
                        ))
                    }
                    _ => Err(ReasonCode::DependencyUnavailable),
                },
                Some("rejected") => match text("reason") {
                    Some("head_moved") => Ok(answer(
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

pub(crate) fn validate_config(config: &MergeChangeConfig) -> Result<(), ReasonCode> {
    let methods_ok = !config.merge_methods.is_empty()
        && config.merge_methods.iter().all(|method| {
            (1..=32).contains(&method.len())
                && method
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        });
    let timeout_ok = (1..=MAX_TIMEOUT_MS).contains(&config.timeout_ms);
    if methods_ok && timeout_ok {
        Ok(())
    } else {
        Err(ReasonCode::InputAmbiguous)
    }
}

pub(crate) fn text_member<'a>(
    object: &'a Map<String, Value>,
    name: &str,
) -> Result<&'a str, ReasonCode> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or(ReasonCode::InputAmbiguous)
}

/// Returns whether the text is one to four `/`-separated segments in at most 200 bytes.
///
/// Each segment is 1 to 64 bytes of `a-z`, `0-9`, `.`, `_`, and `-`, and is not `.` or `..`.
pub(crate) fn valid_repository(text: &str) -> bool {
    if text.len() > 200 {
        return false;
    }
    let segments: Vec<&str> = text.split('/').collect();
    segments.len() <= 4 && segments.iter().all(|segment| valid_segment(segment))
}

fn valid_segment(segment: &str) -> bool {
    (1..=64).contains(&segment.len())
        && segment != "."
        && segment != ".."
        && segment.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// Returns whether the text is exactly 40 or 64 lowercase hexadecimal characters.
pub(crate) fn valid_revision(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64)
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
