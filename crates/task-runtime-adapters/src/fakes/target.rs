//! A merge target that answers from a script and keeps each operation in memory.

use super::lock;
use crate::capabilities::{Capabilities, Capability};
use crate::config::MergeChangeConfig;
use crate::reference::target_merge_change::{
    conflict_result, merged_elsewhere_result, success_result, MergeChange,
};
use crate::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret, StatusResult,
    TargetStatus,
};
use crate::transport::bearer_token;
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_receipt::OutcomeState;

/// A head that the fake target reports as merged when the change was merged elsewhere.
const OTHER_HEAD: &str = "abababababababababababababababababababab";

/// The answer that the next new operation of a fake target gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    /// The merge is recorded at the requested head, and the response reports it as made.
    Accept,
    /// The head moved, so nothing is merged and the response reports a conflict.
    HeadMoved,
    /// The change was merged at the requested head before, and the response reports it so.
    AlreadyMerged,
    /// The change was merged at another head, so the requested operation failed.
    AlreadyMergedAtAnotherHead,
    /// The merge is recorded, but the response is lost, so the caller sees a timeout.
    LostResponseAfterAccept,
    /// The request times out before the target records anything.
    Timeout,
    /// The target refuses the request, and nothing is recorded.
    Deny,
}

/// What the target recorded for one operation.
#[derive(Clone, Debug)]
enum Record {
    /// The operation merged the change at this head.
    Merged { head: String },
    /// The operation did not merge the change at the requested head.
    Rejected,
    /// The attempt was closed before its request arrived, so the target refuses the request.
    Closed,
}

#[derive(Clone, Debug)]
struct Recorded {
    answer: Result<DispatchResult, DispatchError>,
    record: Record,
}

/// An in-memory merge target that implements the action and the status query.
///
/// State is kept per change and per operation. A repeat of a recorded operation returns its first
/// answer. An operation that was never recorded reads as not run.
pub struct FakeTarget {
    resolver: MergeChange,
    script: Mutex<Script>,
    operations: Mutex<HashMap<(String, String, String), Recorded>>,
    /// The first answer of each operation that took effect, keyed by change and operation.
    effects: Mutex<HashMap<(String, String), Recorded>>,
    /// The first request of each operation, keyed by change and operation. A later attempt must
    /// carry the same request.
    requests: Mutex<HashMap<(String, String), ResolvedAction>>,
    effect_count: AtomicU64,
    sent: AtomicU64,
}

impl FakeTarget {
    /// Builds a target with the configuration of the merge-change adapter.
    pub fn new(config: MergeChangeConfig, script: Script) -> Result<Self, ReasonCode> {
        Ok(Self {
            resolver: MergeChange::new(config, None)?,
            script: Mutex::new(script),
            operations: Mutex::new(HashMap::new()),
            effects: Mutex::new(HashMap::new()),
            requests: Mutex::new(HashMap::new()),
            effect_count: AtomicU64::new(0),
            sent: AtomicU64::new(0),
        })
    }

    /// Changes the answer that the next new operation gives.
    pub fn set_script(&self, script: Script) {
        *lock(&self.script) = script;
    }

    /// Returns the number of effects that the target has recorded: one for each operation that
    /// merged a change, whatever the number of its attempts.
    pub fn effects(&self) -> u64 {
        self.effect_count.load(Ordering::SeqCst)
    }

    /// Returns the number of dispatch calls made so far, including refused ones.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::SeqCst)
    }

    fn current_script(&self) -> Script {
        *lock(&self.script)
    }
}

fn attempt_key(
    resolved: &ResolvedAction,
    operation_id: &Id,
    attempt_id: &Id,
) -> (String, String, String) {
    (
        resolved.normalized_target.clone(),
        operation_id.as_str().to_owned(),
        attempt_id.as_str().to_owned(),
    )
}

/// The refusal that a target gives a later attempt whose request differs from the first.
const REQUEST_MISMATCH: &[u8] = br#"{"reason": "request_mismatch"}"#;

/// The refusal that a target gives a request whose attempt is closed.
const CLOSED_REFUSAL: &[u8] = br#"{"reason": "attempt_closed"}"#;

/// The status of an attempt that is closed, which proves that its request did not run.
const CLOSED_STATUS: &[u8] = br#"{"operation": "unknown", "closed": true}"#;

#[async_trait]
impl ActionAdapter for FakeTarget {
    fn cloud_approval_display_safe(
        &self,
        action: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> bool {
        self.resolve(action.canonical_parameters.as_value())
            .is_ok_and(|resolved| {
                resolved.method == action.method
                    && resolved.normalized_target == action.normalized_target
                    && action.canonical_parameters.as_value().as_object()
                        == Some(&resolved.parameters)
            })
    }

    fn id(&self) -> &str {
        "merge_change"
    }

    fn version(&self) -> &str {
        "1"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::ActionResolve, Capability::ActionDispatch])
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        ActionAdapter::resolve(&self.resolver, raw)
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        let parts = self
            .resolver
            .check_own(resolved)
            .map_err(DispatchError::NotSent)?;
        // The same credential check as the real adapter: nothing is sent with an unusable token.
        bearer_token(credential).map_err(DispatchError::NotSent)?;
        let key = attempt_key(resolved, operation_id, attempt_id);
        let effect_key = (
            resolved.normalized_target.clone(),
            operation_id.as_str().to_owned(),
        );
        // Every attempt of an operation carries the request of its first attempt, a repeat of an
        // attempt included. Another repository, change, head, or method is refused, as the status
        // 422 refuses it.
        {
            let mut requests = lock(&self.requests);
            match requests.get(&effect_key) {
                Some(first) if first != resolved => {
                    return Err(DispatchError::Rejected {
                        reason: ReasonCode::TargetDenied,
                        response_digest: Digest::sha256(REQUEST_MISMATCH),
                    });
                }
                Some(_) => {}
                None => {
                    requests.insert(effect_key.clone(), resolved.clone());
                }
            }
        }
        // A repeat of an attempt with the same request gets its first answer.
        if let Some(recorded) = lock(&self.operations).get(&key).cloned() {
            return recorded.answer;
        }
        // An operation takes effect at most once. A new attempt of an operation that already took
        // effect gets the first answer, and it reads back the same record.
        if let Some(first) = lock(&self.effects).get(&effect_key).cloned() {
            lock(&self.operations).insert(key, first.clone());
            return first.answer;
        }

        let head = parts.head_revision;
        let merged_here = format!(
            r#"{{"reason": "already_merged", "head_revision": "{head}", "merge_revision": "{head}"}}"#
        );
        let merged_elsewhere = format!(
            r#"{{"reason": "already_merged", "head_revision": "{OTHER_HEAD}", "merge_revision": "{OTHER_HEAD}"}}"#
        );
        let (answer, record) = match self.current_script() {
            Script::Accept => {
                let body = format!(
                    r#"{{"merged": true, "head_revision": "{head}", "merge_revision": "{head}"}}"#
                );
                (
                    success_result(body.as_bytes(), &head),
                    Some(Record::Merged { head: head.clone() }),
                )
            }
            Script::AlreadyMerged => (
                success_result(merged_here.as_bytes(), &head),
                Some(Record::Merged { head: head.clone() }),
            ),
            Script::LostResponseAfterAccept => (
                Err(DispatchError::Timeout),
                Some(Record::Merged { head: head.clone() }),
            ),
            Script::HeadMoved => (
                conflict_result(br#"{"reason": "head_moved"}"#),
                Some(Record::Rejected),
            ),
            Script::AlreadyMergedAtAnotherHead => (
                merged_elsewhere_result(merged_elsewhere.as_bytes(), OTHER_HEAD),
                Some(Record::Rejected),
            ),
            Script::Timeout => (Err(DispatchError::Timeout), None),
            Script::Deny => (
                Err(DispatchError::Rejected {
                    reason: ReasonCode::TargetDenied,
                    response_digest: Digest::sha256(br#"{"reason": "denied"}"#),
                }),
                None,
            ),
        };
        if let Some(record) = record {
            let recorded = Recorded {
                answer: answer.clone(),
                record,
            };
            if matches!(recorded.record, Record::Merged { .. }) {
                lock(&self.effects).insert(effect_key, recorded.clone());
                self.effect_count.fetch_add(1, Ordering::SeqCst);
            }
            lock(&self.operations).insert(key, recorded);
        }
        answer
    }
}

#[async_trait]
impl TargetStatus for FakeTarget {
    fn id(&self) -> &str {
        "merge_change"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::TargetStatusQuery])
    }

    async fn query(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<StatusResult, ReasonCode> {
        let parts = self.resolver.check_status_target(resolved)?;
        bearer_token(credential)?;
        let key = attempt_key(resolved, operation_id, attempt_id);
        let closed = StatusResult {
            outcome: OutcomeState::KnownNoEffect,
            reason: None,
            provider_action_id: None,
            response_digest: Digest::sha256(CLOSED_STATUS),
        };
        let recorded = {
            let mut operations = lock(&self.operations);
            match operations.get(&key) {
                Some(recorded) => recorded.clone(),
                None => {
                    // An attempt that was never seen is closed now, so a request that arrives
                    // later is refused.
                    operations.insert(
                        key,
                        Recorded {
                            answer: Err(DispatchError::Rejected {
                                reason: ReasonCode::TargetDenied,
                                response_digest: Digest::sha256(CLOSED_REFUSAL),
                            }),
                            record: Record::Closed,
                        },
                    );
                    return Ok(closed);
                }
            }
        };
        match recorded.record {
            Record::Closed => Ok(closed),
            Record::Merged { head } if head == parts.head_revision => {
                let body = format!(
                    r#"{{"operation": "merged", "head_revision": "{head}", "merge_revision": "{head}"}}"#
                );
                Ok(StatusResult {
                    outcome: OutcomeState::Succeeded,
                    reason: None,
                    provider_action_id: Some(head),
                    response_digest: Digest::sha256(body.as_bytes()),
                })
            }
            Record::Merged { .. } => Err(ReasonCode::DependencyUnavailable),
            Record::Rejected => Ok(StatusResult {
                outcome: OutcomeState::Failed,
                reason: Some(ReasonCode::TargetConflict),
                provider_action_id: None,
                response_digest: Digest::sha256(
                    br#"{"operation": "rejected", "reason": "head_moved"}"#,
                ),
            }),
        }
    }
}
