//! Scripted anchor exchanges through the signed HTTP client.
use super::transport::ScriptedTransport;
use crate::reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient};
use crate::transport::{HttpResponse, Origin, TransportError};
use serde_json::{json, Value};
use std::sync::Arc;
use task_runtime_core::reason::ReasonCode;

/// A programmable HTTP response for a challenge or submission.
pub type Response = Result<HttpResponse, TransportError>;

/// Return a successful response with the supplied data.
pub fn success(data: Value) -> Response {
    Ok(HttpResponse {
        reconnect_sync: false,
        status: 200,
        body: task_runtime_core::strict_json::to_vec(&json!({"ok":true,"data":data})),
    })
}

/// Reject the next exchange with a coordinator code.
pub fn rejection(status: u16, code: &str) -> Response {
    Ok(HttpResponse {
        reconnect_sync: false,
        status,
        body: task_runtime_core::strict_json::to_vec(&json!({"ok":false,"error":{"code":code}})),
    })
}

/// Build a client and a record of its requests. No network connection is made.
pub fn scripted_client(
    script: Vec<Response>,
) -> Result<(HttpCoordinatorClient, Arc<ScriptedTransport>), ReasonCode> {
    let transport = Arc::new(ScriptedTransport::new(script));
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "coordinator-1".into(),
            origin: Origin::parse("https://coordinator.example")?,
            keyid: "test-key".into(),
            timeout_ms: 5000,
        },
        &[11; 32],
        Some(transport.clone()),
    )?;
    Ok((client, transport))
}
