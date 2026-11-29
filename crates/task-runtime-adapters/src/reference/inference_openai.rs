//! The chat-completion adapter for an OpenAI-compatible route.

use crate::capabilities::{Capabilities, Capability};
use crate::config::InferenceConfig;
use crate::traits::{DispatchError, InferenceAdapter, InferenceRequest, InferenceResult, Secret};
use crate::transport::{
    bearer_token, dispatch_error, is_definite_refusal, read_json, HttpMethod, HttpRequest,
    HttpResponse, HttpTransport,
};
use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::strict_json;

const MAX_INTEGER: u64 = (1 << 53) - 1;
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_RESPONSE_BYTES: u64 = 1_048_576;
const PATH: &str = "/v1/chat/completions";

/// The chat-completion adapter.
///
/// Without a transport, the adapter declares no completion and sends nothing.
pub struct OpenAiInference {
    config: InferenceConfig,
    transport: Option<Arc<dyn HttpTransport>>,
}

#[derive(Serialize)]
struct WireMessage<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct WireBody<'a> {
    model: &'a str,
    messages: Vec<WireMessage<'a>>,
    max_tokens: u64,
}

impl OpenAiInference {
    /// Builds the adapter. The timeout must be from 1 to 120000 milliseconds.
    pub fn new(
        config: InferenceConfig,
        transport: Option<Arc<dyn HttpTransport>>,
    ) -> Result<Self, ReasonCode> {
        if (1..=MAX_TIMEOUT_MS).contains(&config.timeout_ms) {
            Ok(Self { config, transport })
        } else {
            Err(ReasonCode::InputAmbiguous)
        }
    }
}

/// Builds the JSON body of one completion request.
///
/// The `max_tokens` member is the generated share, `max_units - max_prompt_units`. The total
/// bound must be from 2 to 2^53 - 1, the prompt bound must be from 1 to one less than the total,
/// and the message list must not be empty.
pub(crate) fn request_body(req: &InferenceRequest) -> Result<Vec<u8>, ReasonCode> {
    if !(2..=MAX_INTEGER).contains(&req.max_units)
        || !(1..req.max_units).contains(&req.max_prompt_units)
        || req.messages.is_empty()
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let body = WireBody {
        model: &req.model_ref,
        messages: req
            .messages
            .iter()
            .map(|message| WireMessage {
                role: message.role.as_str(),
                content: &message.content,
            })
            .collect(),
        max_tokens: req.max_units - req.max_prompt_units,
    };
    Ok(strict_json::to_vec(&body))
}

/// Maps one completion response to the outcome of the contract.
///
/// A 200 response must carry the first choice's text, its finish reason, and the prompt and
/// generated token counts. The listed client refusals are refusals. Any other response is
/// unknown.
fn map_completion(response: &HttpResponse) -> Result<InferenceResult, DispatchError> {
    match response.status {
        200 => {
            let body = read_json(&response.body).ok_or(DispatchError::Transport)?;
            let text = body
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .ok_or(DispatchError::Transport)?;
            let finish = body
                .pointer("/choices/0/finish_reason")
                .and_then(Value::as_str)
                .ok_or(DispatchError::Transport)?;
            // A count above 2^53 - 1 cannot be stored, so it is unknown rather than known.
            let count = |pointer: &str| {
                body.pointer(pointer)
                    .and_then(Value::as_u64)
                    .filter(|count| *count <= MAX_INTEGER)
                    .ok_or(DispatchError::Transport)
            };
            let prompt_units = count("/usage/prompt_tokens")?;
            let completion_units = count("/usage/completion_tokens")?;
            Ok(InferenceResult {
                text: text.to_owned(),
                prompt_units,
                completion_units,
                truncated: finish == "length",
                response_digest: Digest::sha256(&response.body),
            })
        }
        status if is_definite_refusal(status) => Err(DispatchError::Rejected {
            reason: ReasonCode::TargetDenied,
            response_digest: Digest::sha256(&response.body),
        }),
        _ => Err(DispatchError::Transport),
    }
}

#[async_trait]
impl InferenceAdapter for OpenAiInference {
    fn capabilities(&self) -> Capabilities {
        if self.transport.is_some() {
            Capabilities::of(&[Capability::InferenceComplete])
        } else {
            Capabilities::none()
        }
    }

    async fn complete(
        &self,
        req: &InferenceRequest,
        credential: &Secret,
    ) -> Result<InferenceResult, DispatchError> {
        let transport = self
            .transport
            .as_ref()
            .ok_or(DispatchError::NotSent(ReasonCode::DependencyUnavailable))?;
        if req.endpoint_ref != self.config.endpoint_ref {
            return Err(DispatchError::NotSent(ReasonCode::InputAmbiguous));
        }
        let body = request_body(req).map_err(DispatchError::NotSent)?;
        let token = bearer_token(credential).map_err(DispatchError::NotSent)?;
        let request = HttpRequest::new(
            HttpMethod::Post,
            self.config.origin.clone(),
            PATH.to_owned(),
            Some(body),
            self.config.timeout_ms,
            MAX_RESPONSE_BYTES,
        )
        .with_authorization(token)
        .with_header("Content-Type", "application/json")
        .map_err(DispatchError::NotSent)?;
        let response = transport.send(request).await.map_err(dispatch_error)?;
        map_completion(&response)
    }
}

#[cfg(test)]
mod tests {
    use super::request_body;
    use crate::traits::{InferenceRequest, Message, MessageRole};
    use serde_json::{json, Value};
    use task_runtime_core::digest::Digest;
    use task_runtime_core::reason::ReasonCode;

    fn request(max_units: u64, max_prompt_units: u64) -> InferenceRequest {
        InferenceRequest {
            endpoint_ref: "inference/local-1".to_owned(),
            model_ref: "model/local-1".to_owned(),
            messages: vec![
                Message {
                    role: MessageRole::System,
                    content: "answer concisely".to_owned(),
                },
                Message {
                    role: MessageRole::User,
                    content: "hello".to_owned(),
                },
                Message {
                    role: MessageRole::Assistant,
                    content: "hi".to_owned(),
                },
            ],
            max_units,
            max_prompt_units,
            context_digest: Digest::sha256(b"context"),
        }
    }

    #[test]
    fn the_completion_body_sets_max_tokens_to_the_generated_share() {
        let body = request_body(&request(256, 56)).expect("a valid request builds a body");
        let value: Value = serde_json::from_slice(&body).expect("the body is JSON");
        assert_eq!(value["max_tokens"], json!(200));
        assert_eq!(value["model"], json!("model/local-1"));
        assert_eq!(
            value["messages"],
            json!([
                {"role": "system", "content": "answer concisely"},
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": "hi"},
            ])
        );
        assert_eq!(
            request_body(&request(0, 1)),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            request_body(&request(256, 256)),
            Err(ReasonCode::InputAmbiguous),
            "the prompt bound must leave one generated unit"
        );
    }
}
