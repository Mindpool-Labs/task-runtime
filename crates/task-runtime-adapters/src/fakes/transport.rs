//! A transport that answers from a script and records each request.

use super::lock;
use crate::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin, TransportError,
};
use async_trait::async_trait;
use std::collections::VecDeque;
use std::sync::Mutex;
use task_runtime_core::digest::Digest;

/// A transport that returns the scripted results in order.
///
/// A request beyond the script fails with `TransportError::Transport`. Every request is recorded
/// before the result is chosen.
pub struct ScriptedTransport {
    script: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
    requests: Mutex<Vec<RecordedRequest>>,
}

/// One request as a transport received it, without the credential.
///
/// The credential is kept as the digest of the header value that a transport would write, so a
/// test can check it without the secret being stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedRequest {
    /// The method.
    pub method: HttpMethod,
    /// The origin.
    pub origin: Origin,
    /// The path.
    pub path: String,
    /// The headers, not counting the credential.
    pub headers: Vec<(String, String)>,
    /// The body, when the method carries one.
    pub body: Option<Vec<u8>>,
    /// The timeout in milliseconds.
    pub timeout_ms: u64,
    /// The response bound in bytes.
    pub max_response_bytes: u64,
    /// Whether the request carried a bearer credential.
    pub authorization_present: bool,
    /// The digest of the header value `Bearer <credential>`, when a credential is present.
    pub authorization_digest: Option<Digest>,
}

impl RecordedRequest {
    fn from_request(request: &HttpRequest) -> Self {
        let authorization_digest = request.authorization().map(|token| {
            let mut value = b"Bearer ".to_vec();
            value.extend_from_slice(token.expose());
            Digest::sha256(&value)
        });
        Self {
            method: request.method(),
            origin: request.origin().clone(),
            path: request.path().to_owned(),
            headers: request.headers().to_vec(),
            body: request.body().map(<[u8]>::to_vec),
            timeout_ms: request.timeout_ms(),
            max_response_bytes: request.max_response_bytes(),
            authorization_present: authorization_digest.is_some(),
            authorization_digest,
        }
    }
}

impl ScriptedTransport {
    /// Builds a transport that returns the results in the given order.
    pub fn new(script: Vec<Result<HttpResponse, TransportError>>) -> Self {
        Self {
            script: Mutex::new(VecDeque::from(script)),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Returns every request received so far, in order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        lock(&self.requests).clone()
    }
}

#[async_trait]
impl HttpTransport for ScriptedTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        lock(&self.requests).push(RecordedRequest::from_request(&request));
        lock(&self.script)
            .pop_front()
            .unwrap_or(Err(TransportError::Transport))
    }
}
