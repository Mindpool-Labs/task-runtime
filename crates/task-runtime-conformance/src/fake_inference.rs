//! A loopback stand-in for the approved chat-completion endpoint.
//!
//! The stand-in serves `POST /v1/chat/completions`. It checks the bearer credential, the content
//! type, the body bound, and the request members, and it answers with a deterministic completion
//! whose units it counts: one prompt unit per message plus one per word of each message, and one
//! generated unit per word of the reply, up to `max_tokens`.

use crate::http::{Request, Response};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use task_runtime_core::strict_json::{self, StrictMode};

/// The largest request body that the stand-in accepts, in bytes.
pub const MAX_BODY_BYTES: usize = 1_048_576;

/// The route that the stand-in serves.
pub const PATH: &str = "/v1/chat/completions";

/// The words of every reply. A reply holds the first `max_tokens` of them.
pub const REPLY_WORDS: [&str; 2] = ["conformance", "completion"];

/// The largest integer that a request member may hold, 2^53 - 1.
const MAX_INTEGER: u64 = 9_007_199_254_740_991;

/// The stand-in endpoint.
pub struct FakeInference {
    token: String,
    completions: AtomicU64,
}

fn failure(status: u16, message: &str) -> Response {
    Response::json(status, &json!({ "error": { "message": message } }))
}

/// The members of a valid request.
struct Parsed {
    model: String,
    prompt_units: u64,
    max_tokens: u64,
}

fn parse(body: &[u8]) -> Option<Parsed> {
    let value: Value = strict_json::from_slice(body, StrictMode::NoFloats).ok()?;
    let object = value.as_object()?;
    if object.len() != 3 {
        return None;
    }
    let model = object.get("model")?.as_str()?;
    let max_tokens = object
        .get("max_tokens")?
        .as_u64()
        .filter(|tokens| (1..=MAX_INTEGER).contains(tokens))?;
    let messages = object.get("messages")?.as_array()?;
    if model.is_empty() || messages.is_empty() {
        return None;
    }
    let mut prompt_units: u64 = 0;
    for message in messages {
        let message = message.as_object()?;
        if message.len() != 2 {
            return None;
        }
        let role = message.get("role")?.as_str()?;
        let content = message.get("content")?.as_str()?;
        if !matches!(role, "system" | "user" | "assistant") {
            return None;
        }
        let words = u64::try_from(content.split_whitespace().count()).ok()?;
        prompt_units = prompt_units.checked_add(1)?.checked_add(words)?;
    }
    Some(Parsed {
        model: model.to_owned(),
        prompt_units,
        max_tokens,
    })
}

impl FakeInference {
    /// Builds a stand-in that accepts the bearer `token`.
    pub fn new(token: &str) -> FakeInference {
        FakeInference {
            token: token.to_owned(),
            completions: AtomicU64::new(0),
        }
    }

    /// The number of completions answered with status 200.
    pub fn completions(&self) -> u64 {
        self.completions.load(Ordering::SeqCst)
    }

    /// Answers one request.
    pub fn handle(&self, request: &Request) -> Response {
        if request.method != "POST" || request.path != PATH {
            return failure(404, "not found");
        }
        let expected = format!("Bearer {}", self.token);
        if request.header("authorization") != Some(expected.as_str()) {
            return failure(401, "unauthorized");
        }
        if request.header("content-type") != Some("application/json") {
            return failure(400, "content type must be application/json");
        }
        if request.body.len() > MAX_BODY_BYTES {
            return failure(413, "body too large");
        }
        let Some(parsed) = parse(&request.body) else {
            return failure(400, "malformed request");
        };
        let room = usize::try_from(parsed.max_tokens).unwrap_or(usize::MAX);
        let taken = REPLY_WORDS.len().min(room);
        let text = REPLY_WORDS[..taken].join(" ");
        let finish_reason = if taken < REPLY_WORDS.len() {
            "length"
        } else {
            "stop"
        };
        let completion_units = taken as u64;
        let id = hex::encode(Sha256::digest(&request.body));
        self.completions.fetch_add(1, Ordering::SeqCst);
        Response::json(
            200,
            &json!({
                "id": format!("chatcmpl-{}", &id[..24]),
                "object": "chat.completion",
                "model": parsed.model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": finish_reason,
                }],
                "usage": {
                    "prompt_tokens": parsed.prompt_units,
                    "completion_tokens": completion_units,
                    "total_tokens": parsed.prompt_units + completion_units,
                },
            }),
        )
    }
}
