//! An in-memory transport that gives each request to a stand-in handler.
//!
//! The transport lets the reference adapters run against the stand-in target and the stand-in
//! inference endpoint without a socket. It writes the credential as `Authorization: Bearer
//! <value>`, as a network transport does, and it keeps the debug form of each request, so a case
//! can check that the credential stays out of every other place.

use crate::http::{Request, Response};
use async_trait::async_trait;
use std::sync::{Arc, Mutex, PoisonError};
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportError,
};

/// The handler that answers each request.
pub type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

/// One request as the transport saw it.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// The request as the handler received it, with the `Authorization` header when present. Its
    /// debug form redacts the value of that header.
    pub request: Request,
    /// The debug form of the adapter request.
    pub debug: String,
    /// The response bound that the adapter asked for, in bytes.
    pub max_response_bytes: u64,
    /// The timeout that the adapter asked for, in milliseconds.
    pub timeout_ms: u64,
}

/// A transport that answers through a handler and records each exchange.
pub struct MemoryTransport {
    handler: Handler,
    exchanges: Mutex<Vec<Exchange>>,
}

impl MemoryTransport {
    /// Builds a transport over `handler`.
    pub fn new(handler: Handler) -> Arc<MemoryTransport> {
        Arc::new(MemoryTransport {
            handler,
            exchanges: Mutex::new(Vec::new()),
        })
    }

    /// Returns the exchanges in the order they happened.
    pub fn exchanges(&self) -> Vec<Exchange> {
        self.exchanges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl HttpTransport for MemoryTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = match request.method() {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        };
        let mut headers: Vec<(String, String)> = request.headers().to_vec();
        if let Some(token) = request.authorization() {
            let value =
                std::str::from_utf8(token.expose()).map_err(|_| TransportError::Transport)?;
            headers.push(("Authorization".to_owned(), format!("Bearer {value}")));
        }
        let seen = Request {
            method: method.to_owned(),
            path: request.path().to_owned(),
            headers,
            body: request.body().map(<[u8]>::to_vec).unwrap_or_default(),
        };
        let response = (self.handler)(&seen);
        self.exchanges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Exchange {
                request: seen,
                debug: format!("{request:?}"),
                max_response_bytes: request.max_response_bytes(),
                timeout_ms: request.timeout_ms(),
            });
        let bound = usize::try_from(request.max_response_bytes()).unwrap_or(usize::MAX);
        if response.body.len() > bound {
            return Err(TransportError::Transport);
        }
        Ok(HttpResponse {
            reconnect_sync: false,
            status: response.status,
            body: response.body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_debug_form_of_an_exchange_holds_no_credential() {
        let exchange = Exchange {
            request: Request::new(
                "POST",
                "/repos/group/project/changes/1/merge",
                &[
                    ("Authorization", "Bearer credential-value"),
                    ("Attempt-Id", "att-1"),
                ],
                b"{}",
            ),
            debug: "HttpRequest { .. }".to_owned(),
            max_response_bytes: 1024,
            timeout_ms: 1000,
        };
        let text = format!("{exchange:?}");
        assert!(!text.contains("credential-value"), "{text}");
        assert!(text.contains("att-1"), "{text}");
        assert_eq!(
            exchange.request.header("authorization"),
            Some("Bearer credential-value"),
            "the captured request still holds the header for the checks of a case"
        );
    }
}
