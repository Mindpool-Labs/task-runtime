//! A chat-completion adapter that returns a fixed text and a fixed unit count.

use crate::capabilities::{Capabilities, Capability};
use crate::reference::inference_openai::request_body;
use crate::traits::{DispatchError, InferenceAdapter, InferenceRequest, InferenceResult, Secret};
use async_trait::async_trait;
use task_runtime_core::digest::Digest;
use task_runtime_core::reason::ReasonCode;

/// A completion adapter that ignores its request and returns its script.
pub struct FakeInference {
    endpoint_ref: String,
    text: String,
    prompt_units: u64,
    completion_units: u64,
    truncated: bool,
}

impl FakeInference {
    /// Builds an adapter that returns the text, the unit counts, and the truncation flag on every
    /// call.
    pub fn new(
        endpoint_ref: impl Into<String>,
        text: impl Into<String>,
        prompt_units: u64,
        completion_units: u64,
        truncated: bool,
    ) -> Self {
        Self {
            endpoint_ref: endpoint_ref.into(),
            text: text.into(),
            prompt_units,
            completion_units,
            truncated,
        }
    }
}

#[async_trait]
impl InferenceAdapter for FakeInference {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::InferenceComplete])
    }

    async fn complete(
        &self,
        req: &InferenceRequest,
        _credential: &Secret,
    ) -> Result<InferenceResult, DispatchError> {
        // The same request checks as the real adapter, so the fake refuses what it refuses.
        if req.endpoint_ref != self.endpoint_ref {
            return Err(DispatchError::NotSent(ReasonCode::InputAmbiguous));
        }
        request_body(req).map_err(DispatchError::NotSent)?;
        Ok(InferenceResult {
            text: self.text.clone(),
            prompt_units: self.prompt_units,
            completion_units: self.completion_units,
            truncated: self.truncated,
            response_digest: Digest::sha256(self.text.as_bytes()),
        })
    }
}
