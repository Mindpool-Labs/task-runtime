//! A loopback stand-in for the reference change target.
//!
//! The stand-in serves the merge route and the status route of the reference target contract,
//! and it keeps the four duties of the target:
//!
//! 1. It records each attempt before it acts on the request, including an identified request that
//!    it refuses, and a later request never replaces the recorded outcome of an attempt.
//! 2. It closes an attempt that a status query names before its request arrives, answers
//!    `{"operation":"unknown","closed":true}`, and refuses the request of a closed attempt.
//! 3. It performs at most one effect per operation, and gives the first answer to a later attempt.
//! 4. It binds every attempt of an operation to the request of the first attempt, and refuses any
//!    other request with status `422`.
//!
//! [`FakeTarget::handle`] is pure over its state, so the duties are checked without a socket.

use crate::http::{Request, Response};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use task_runtime_core::strict_json::{self, StrictMode};

/// The largest request body that the merge route accepts, in bytes.
pub const MAX_BODY_BYTES: usize = 65_536;

/// The longest identifier that the stand-in accepts in `Idempotency-Key` or `Attempt-Id`.
const MAX_ID_BYTES: usize = 128;

/// The largest change number, 2^53 - 1.
const MAX_CHANGE_NUMBER: u64 = 9_007_199_254_740_991;

/// A fault that the stand-in injects into the first attempt of each new operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The head moved: nothing is merged, and the answer is `409 {"reason":"head_moved"}`.
    HeadMoved,
    /// The change was merged before at the requested head: the answer is `405` with
    /// `"reason":"already_merged"`, and no new effect is performed.
    AlreadyMerged,
    /// The target fails: nothing is merged, and the answer is `500`.
    ServerError,
}

impl Fault {
    /// Parses the name of a fault: `head_moved`, `already_merged`, or `server_error`.
    pub fn parse(text: &str) -> Option<Fault> {
        match text {
            "head_moved" => Some(Fault::HeadMoved),
            "already_merged" => Some(Fault::AlreadyMerged),
            "server_error" => Some(Fault::ServerError),
            _ => None,
        }
    }
}

/// The request of an operation that every later attempt must repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    repository: String,
    change_number: u64,
    head_revision: String,
    merge_method: String,
}

/// The answer that an operation received.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Merged { head: String, revision: String },
    AlreadyMerged { head: String, revision: String },
    HeadMoved,
}

/// One operation: its binding, and its answer once it has one. An operation whose first attempt
/// met a server error has no answer, so a later attempt may still take effect.
#[derive(Clone, Debug)]
struct Operation {
    binding: Binding,
    answer: Option<Answer>,
}

/// The record of one attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Attempt {
    /// The request arrived and is bound to its operation.
    Bound,
    /// The request arrived and was refused with this status and reason. Nothing ran for it, and
    /// a later request of the attempt receives the same refusal.
    Refused { status: u16, reason: &'static str },
    /// A status query closed the attempt before its request arrived.
    Closed,
}

#[derive(Default)]
struct State {
    fault: Option<Fault>,
    attempts: BTreeMap<(String, String), Attempt>,
    operations: BTreeMap<String, Operation>,
    effects: u64,
    requests: u64,
}

/// The stand-in target and its state.
pub struct FakeTarget {
    token: String,
    state: Mutex<State>,
}

/// The parts of the merge route.
struct MergePath {
    repository: String,
    change_number: u64,
}

/// The parts of the status route.
struct StatusPath {
    repository: String,
    change_number: u64,
    operation_id: String,
    attempt_id: String,
}

fn refusal(status: u16, reason: &str) -> Response {
    Response::json(status, &json!({ "reason": reason }))
}

fn valid_id(text: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&text.len()) && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn valid_revision(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_method(text: &str) -> bool {
    (1..=32).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

fn valid_repository(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && text.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && segment != "."
                && segment != ".."
        })
}

fn change_number(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 16 || text.starts_with('0') {
        return None;
    }
    text.parse::<u64>()
        .ok()
        .filter(|number| (1..=MAX_CHANGE_NUMBER).contains(number))
}

/// Splits `/repos/{repository}/changes/{change_number}{rest}` and returns the three parts.
fn split_change_path(path: &str) -> Option<(String, u64, &str)> {
    let rest = path.strip_prefix("/repos/")?;
    let at = rest.rfind("/changes/")?;
    let repository = &rest[..at];
    let after = &rest[at + "/changes/".len()..];
    let number_end = after.find('/').unwrap_or(after.len());
    let number = change_number(&after[..number_end])?;
    if !valid_repository(repository) {
        return None;
    }
    Some((repository.to_owned(), number, &after[number_end..]))
}

fn merge_path(path: &str) -> Option<MergePath> {
    let (repository, change_number, rest) = split_change_path(path)?;
    (rest == "/merge").then_some(MergePath {
        repository,
        change_number,
    })
}

fn status_path(path: &str) -> Option<StatusPath> {
    let (repository, change_number, rest) = split_change_path(path)?;
    let rest = rest.strip_prefix("/merge/")?;
    let (operation_id, attempt_id) = rest.split_once("/attempts/")?;
    if !valid_id(operation_id)
        || !valid_id(attempt_id)
        || operation_id.contains('/')
        || attempt_id.contains('/')
    {
        return None;
    }
    Some(StatusPath {
        repository,
        change_number,
        operation_id: operation_id.to_owned(),
        attempt_id: attempt_id.to_owned(),
    })
}

/// The merge revision that the stand-in gives an operation: 40 hex characters derived from the
/// operation and the head, so a run gives the same answer each time.
fn merge_revision(operation_id: &str, head: &str) -> String {
    let digest = Sha256::digest(format!("merge\n{operation_id}\n{head}").as_bytes());
    hex::encode(digest)[..40].to_owned()
}

fn merge_answer(answer: &Answer) -> Response {
    match answer {
        Answer::Merged { head, revision } => Response::json(
            200,
            &json!({"merged": true, "head_revision": head, "merge_revision": revision}),
        ),
        Answer::AlreadyMerged { head, revision } => Response::json(
            405,
            &json!({"reason": "already_merged", "head_revision": head, "merge_revision": revision}),
        ),
        Answer::HeadMoved => refusal(409, "head_moved"),
    }
}

impl FakeTarget {
    /// Builds a stand-in that accepts the bearer `token` and injects no fault.
    pub fn new(token: &str) -> FakeTarget {
        FakeTarget {
            token: token.to_owned(),
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the fault for the first attempt of each later operation, or clears it.
    pub fn set_fault(&self, fault: Option<Fault>) {
        self.state().fault = fault;
    }

    /// The number of effects performed: one for each operation that merged a change.
    pub fn effects(&self) -> u64 {
        self.state().effects
    }

    /// The number of requests that reached a route, including refused ones.
    pub fn requests(&self) -> u64 {
        self.state().requests
    }

    /// The number of attempts recorded, including closed ones.
    pub fn attempts(&self) -> usize {
        self.state().attempts.len()
    }

    /// Answers one request.
    pub fn handle(&self, request: &Request) -> Response {
        let merge = (request.method == "POST")
            .then(|| merge_path(&request.path))
            .flatten();
        let status = (request.method == "GET")
            .then(|| status_path(&request.path))
            .flatten();
        if merge.is_none() && status.is_none() {
            return refusal(404, "not_found");
        }
        let mut state = self.state();
        state.requests += 1;
        let expected = format!("Bearer {}", self.token);
        if request.header("authorization") != Some(expected.as_str()) {
            return refusal(401, "unauthorized");
        }
        match (merge, status) {
            (Some(path), _) => Self::merge(&mut state, request, &path),
            (_, Some(path)) => Self::status(&mut state, request, &path),
            (None, None) => refusal(404, "not_found"),
        }
    }

    fn merge(state: &mut State, request: &Request, path: &MergePath) -> Response {
        let (Some(operation_id), Some(attempt_id)) = (
            request.header("idempotency-key"),
            request.header("attempt-id"),
        ) else {
            return refusal(400, "missing_identifier");
        };
        if !valid_id(operation_id) || !valid_id(attempt_id) {
            return refusal(400, "malformed_identifier");
        }
        let key = (operation_id.to_owned(), attempt_id.to_owned());
        // Duty 1: the attempt is recorded before the target acts. A closed attempt stays closed,
        // and a recorded outcome is never replaced by the outcome of a later request.
        let prior = state.attempts.get(&key).cloned();
        match prior {
            Some(Attempt::Closed) => return refusal(403, "attempt_closed"),
            Some(Attempt::Refused { status, reason }) => return refusal(status, reason),
            Some(Attempt::Bound) | None => {}
        }
        let refuse = |state: &mut State, status: u16, reason: &'static str| {
            if prior.is_none() {
                state
                    .attempts
                    .insert(key.clone(), Attempt::Refused { status, reason });
            }
            refusal(status, reason)
        };
        if request.header("content-type") != Some("application/json") {
            return refuse(state, 400, "content_type");
        }
        if request.body.len() > MAX_BODY_BYTES {
            return refuse(state, 413, "body_too_large");
        }
        let Some(binding) = Self::binding(&request.body, operation_id, path) else {
            return refuse(state, 400, "malformed_body");
        };
        // Duty 4: every attempt of an operation repeats the request of the first attempt.
        let existing = state.operations.get(operation_id).cloned();
        if existing
            .as_ref()
            .is_some_and(|operation| operation.binding != binding)
        {
            return refuse(state, 422, "operation_mismatch");
        }
        state.attempts.insert(key.clone(), Attempt::Bound);
        // Duty 3: an operation that took effect gives its first answer again.
        if let Some(answer) = existing
            .as_ref()
            .and_then(|operation| operation.answer.clone())
        {
            return merge_answer(&answer);
        }
        // The configured fault applies only to the attempt that creates the operation, so a
        // retry after a server error can still take effect.
        let fault = if existing.is_some() {
            None
        } else {
            state.fault
        };
        let answer = match fault {
            Some(Fault::ServerError) => {
                state.operations.insert(
                    operation_id.to_owned(),
                    Operation {
                        binding,
                        answer: None,
                    },
                );
                return refusal(500, "server_error");
            }
            Some(Fault::HeadMoved) => Answer::HeadMoved,
            Some(Fault::AlreadyMerged) => Answer::AlreadyMerged {
                revision: merge_revision("earlier", &binding.head_revision),
                head: binding.head_revision.clone(),
            },
            None => {
                state.effects += 1;
                Answer::Merged {
                    revision: merge_revision(operation_id, &binding.head_revision),
                    head: binding.head_revision.clone(),
                }
            }
        };
        let response = merge_answer(&answer);
        state.operations.insert(
            operation_id.to_owned(),
            Operation {
                binding,
                answer: Some(answer),
            },
        );
        response
    }

    /// Reads the body of a merge request. It must be an object with exactly the three members of
    /// the contract, and its operation identifier must equal the `Idempotency-Key`.
    fn binding(body: &[u8], operation_id: &str, path: &MergePath) -> Option<Binding> {
        let value: Value = strict_json::from_slice(body, StrictMode::NoFloats).ok()?;
        let object = value.as_object()?;
        if object.len() != 3 {
            return None;
        }
        let head = object.get("head_revision")?.as_str()?;
        let method = object.get("merge_method")?.as_str()?;
        let operation = object.get("operation_id")?.as_str()?;
        if operation != operation_id || !valid_revision(head) || !valid_method(method) {
            return None;
        }
        Some(Binding {
            repository: path.repository.clone(),
            change_number: path.change_number,
            head_revision: head.to_owned(),
            merge_method: method.to_owned(),
        })
    }

    fn status(state: &mut State, request: &Request, path: &StatusPath) -> Response {
        if !request.body.is_empty() {
            return refusal(400, "unexpected_body");
        }
        let key = (path.operation_id.clone(), path.attempt_id.clone());
        let operation = state.operations.get(&path.operation_id).cloned();
        if let Some(operation) = &operation {
            if operation.binding.repository != path.repository
                || operation.binding.change_number != path.change_number
            {
                return refusal(404, "not_found");
            }
        }
        match state.attempts.get(&key).cloned() {
            // Duty 2: an attempt with no record is closed, so its late request is refused.
            None | Some(Attempt::Closed) => {
                state.attempts.insert(key, Attempt::Closed);
                Response::json(200, &json!({"operation": "unknown", "closed": true}))
            }
            Some(Attempt::Refused { reason, .. }) => {
                Response::json(200, &json!({"operation": "rejected", "reason": reason}))
            }
            Some(Attempt::Bound) => match operation.and_then(|operation| operation.answer) {
                Some(Answer::Merged { head, revision })
                | Some(Answer::AlreadyMerged { head, revision }) => Response::json(
                    200,
                    &json!({"operation": "merged", "head_revision": head, "merge_revision": revision}),
                ),
                Some(Answer::HeadMoved) => Response::json(
                    200,
                    &json!({"operation": "rejected", "reason": "head_moved"}),
                ),
                None => Response::json(
                    200,
                    &json!({"operation": "rejected", "reason": "server_error"}),
                ),
            },
        }
    }
}
