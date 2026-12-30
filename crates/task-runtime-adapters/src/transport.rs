//! The outbound HTTP contract. The adapters build requests and read responses through these
//! types. The caller supplies the transport that performs the exchange.

use crate::traits::{DispatchError, Secret};
use async_trait::async_trait;
use serde_json::Value;
use std::fmt;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::strict_json::{self, StrictMode};

const SCHEME: &str = "https://";

/// An HTTPS origin: one host name and nothing else.
///
/// The text is `https://` followed by a host name. The port `443` is accepted and dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin(String);

impl Origin {
    /// Parses an origin.
    ///
    /// Any other scheme, port, path, query, fragment, user information, IP literal, uppercase
    /// letter, or whitespace is refused with `INPUT_AMBIGUOUS`.
    pub fn parse(text: &str) -> Result<Origin, ReasonCode> {
        let rest = text
            .strip_prefix(SCHEME)
            .ok_or(ReasonCode::InputAmbiguous)?;
        let host = match rest.split_once(':') {
            None => rest,
            Some((host, "443")) => host,
            Some(_) => return Err(ReasonCode::InputAmbiguous),
        };
        if !is_host(host) {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Origin(format!("{SCHEME}{host}")))
    }

    /// Returns the origin as `https://` followed by the host name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the host name.
    pub fn host(&self) -> &str {
        &self.0[SCHEME.len()..]
    }
}

/// Returns whether the text is a host name of one to 253 bytes.
///
/// Every label is one to 63 bytes of `a-z`, `0-9`, and `-`, and no label starts or ends with `-`.
/// The last label starts with a letter, so a dotted address and a numeric form such as `0x7f` are
/// refused.
fn is_host(text: &str) -> bool {
    if text.is_empty() || text.len() > 253 {
        return false;
    }
    let characters_ok = text.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
    });
    if !characters_ok {
        return false;
    }
    let labels: Vec<&str> = text.split('.').collect();
    let labels_ok = labels.iter().all(|label| {
        (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
    });
    let last_starts_with_letter = labels
        .last()
        .is_some_and(|label| label.as_bytes().first().is_some_and(u8::is_ascii_lowercase));
    labels_ok && last_starts_with_letter
}

/// The HTTP methods that the adapters use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    /// A read that carries no body.
    Get,
    /// A write that carries a body.
    Post,
}

/// One outbound request. A transport must not follow a redirect.
///
/// The bearer credential is held apart from the header list. The transport writes it as
/// `Authorization: Bearer <value>`, and the header list cannot hold a header of that name. The
/// debug form prints the credential as `<redacted>`. A request holds a secret, so it is not
/// `Clone`.
pub struct HttpRequest {
    method: HttpMethod,
    origin: Origin,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    timeout_ms: u64,
    max_response_bytes: u64,
    authorization: Option<Secret>,
}

impl HttpRequest {
    /// Builds a request with no header and no credential.
    ///
    /// The path starts with `/`. The timeout is in milliseconds, and the response bound is in
    /// bytes.
    pub fn new(
        method: HttpMethod,
        origin: Origin,
        path: String,
        body: Option<Vec<u8>>,
        timeout_ms: u64,
        max_response_bytes: u64,
    ) -> Self {
        Self {
            method,
            origin,
            path,
            headers: Vec::new(),
            body,
            timeout_ms,
            max_response_bytes,
            authorization: None,
        }
    }

    /// Sets the bearer credential. The value is the credential alone, without the scheme name.
    pub fn with_authorization(mut self, token: Secret) -> Self {
        self.authorization = Some(token);
        self
    }

    /// Adds a header. A header named `Authorization` in any letter case is refused, because the
    /// credential has its own member.
    pub fn with_header(mut self, name: &str, value: &str) -> Result<Self, ReasonCode> {
        if name.eq_ignore_ascii_case("authorization") {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.headers.push((name.to_owned(), value.to_owned()));
        Ok(self)
    }

    /// Returns the method.
    pub fn method(&self) -> HttpMethod {
        self.method
    }

    /// Returns the origin.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Returns the path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the headers, in the order they are sent, not counting the credential.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Returns the body, when the method carries one.
    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }

    /// Returns the timeout in milliseconds.
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// Returns the largest response body that the caller accepts, in bytes.
    pub fn max_response_bytes(&self) -> u64 {
        self.max_response_bytes
    }

    /// Returns the bearer credential, when the request carries one.
    pub fn authorization(&self) -> Option<&Secret> {
        self.authorization.as_ref()
    }
}

/// The debug marker for a credential. It prints as `<redacted>` with no quotes.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("origin", &self.origin)
            .field("path", &self.path)
            .field("headers", &self.headers)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| Redacted),
            )
            .field("body", &self.body)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

/// One response from the target: its status code and its exact body bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// Exact reconnect token from bounded capability headers.
    pub reconnect_sync: bool,
    /// The status code.
    pub status: u16,
    /// The body bytes, as received.
    pub body: Vec<u8>,
}

/// A failure of the exchange itself, before any status code was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// The exchange did not finish within the timeout.
    Timeout,
    /// The exchange failed for another reason.
    Transport,
}

/// Performs one exchange for an adapter.
///
/// An implementation must refuse a destination that resolves to a loopback, private, link-local,
/// or metadata address, before it connects. An implementation must not follow a redirect. A
/// response that is a redirect is returned as it is, and the adapters treat it as unknown.
#[async_trait]
pub trait HttpTransport: Send + Sync {
    /// Sends the request and returns the response, or the failure of the exchange.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// Returns a copy of the credential that may be sent as a bearer value.
///
/// Only visible ASCII is accepted, so the value cannot add a space or a line break to the header.
pub(crate) fn bearer_token(credential: &Secret) -> Result<Secret, ReasonCode> {
    let bytes = credential.expose();
    if bytes.is_empty() || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte)) {
        return Err(ReasonCode::TargetAuthorizationUnavailable);
    }
    Ok(Secret::new(bytes.to_vec()))
}

/// Returns whether a status code is a client refusal that proves the target did not act.
///
/// Only these five codes prove that nothing ran. Every other status leaves the outcome unknown.
pub(crate) fn is_definite_refusal(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 422)
}

/// Maps a failure of the exchange to the dispatch outcome that the caller must reconcile.
pub(crate) fn dispatch_error(error: TransportError) -> DispatchError {
    match error {
        TransportError::Timeout => DispatchError::Timeout,
        TransportError::Transport => DispatchError::Transport,
    }
}

/// Reads a response body as JSON. A body that is not valid JSON reads as `None`.
///
/// Floating-point numbers are allowed, so a member that the adapter does not read can hold one.
pub(crate) fn read_json(body: &[u8]) -> Option<Value> {
    strict_json::from_slice(body, StrictMode::FloatsAllowed).ok()
}
