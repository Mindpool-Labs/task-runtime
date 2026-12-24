//! One stateless tools/call exchange. No redirect, proxy or session state.
use super::*;
use crate::reference::http_transport::{read_framed, RustlsHttpTransport};
use serde_json::json;
use task_runtime_core::{base64, records::action_receipt::OutcomeState};
use tokio::{
    io::BufReader,
    net::{lookup_host, TcpStream},
};
use zeroize::Zeroizing;
const VERSION: &str = "2026-07-28";
/// Connect directly to a validated address and authenticate the configured hostname.
pub async fn connect(s: &McpServerConfig) -> Check<Box<dyn Stream>> {
    let fail = ReasonCode::DependencyUnavailable;
    let e = &s.endpoint;
    let addresses: Vec<_> = lookup_host((e.host.as_str(), e.port))
        .await
        .map_err(|_| fail)?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|a| !s.permits(a.ip())) {
        return Err(Bad);
    }
    let tcp = TcpStream::connect(&addresses[..]).await.map_err(|_| fail)?;
    let tls = RustlsHttpTransport::new()?
        .connector
        .connect(e.host.clone().try_into().map_err(|_| Bad)?, tcp)
        .await
        .map_err(|_| fail)?;
    Ok(Box::new(tls))
}
/// Request headers with no printable representation.
pub struct SensitiveHeader(Zeroizing<Vec<u8>>);
impl SensitiveHeader {
    /// Bytes for the authenticated TLS writer only.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}
/// Only fingerprints survive the handoff. The keyed prefix filter avoids hashing
/// a credential-length slice at every byte in the response.
pub struct Echo(Vec<Fingerprint>);
struct Fingerprint {
    filter: std::collections::hash_map::RandomState,
    prefix: u64,
    len: usize,
    digest: Digest,
}
impl Fingerprint {
    fn new(pattern: &str) -> Self {
        use std::hash::BuildHasher;
        let filter = std::collections::hash_map::RandomState::new();
        let bytes = pattern.as_bytes();
        let prefix = filter.hash_one(&bytes[..bytes.len().min(16)]);
        Self {
            filter,
            prefix,
            len: bytes.len(),
            digest: Digest::sha256(bytes),
        }
    }
    fn found(&self, data: &[u8]) -> bool {
        use std::hash::BuildHasher;
        data.windows(self.len).any(|w| {
            self.filter.hash_one(&w[..self.len.min(16)]) == self.prefix
                && Digest::sha256(w) == self.digest
        })
    }
}
impl Echo {
    fn new(patterns: Vec<Zeroizing<String>>) -> Self {
        Self(patterns.iter().map(|s| Fingerprint::new(s)).collect())
    }
}
/// Prepare the head and body without reparsing the already verified argument bytes.
pub fn request(
    s: &McpServerConfig,
    name: &str,
    id: &str,
    args: &[u8],
    secret: Option<&Secret>,
) -> Check<(SensitiveHeader, Vec<u8>, Echo)> {
    if !s.allowed_tools.contains_key(name) {
        return Err(Bad);
    }
    let meta = json!({"io.modelcontextprotocol/protocolVersion":VERSION,"io.modelcontextprotocol/clientInfo":{"name":"task-runtime","version":env!("CARGO_PKG_VERSION")},"io.modelcontextprotocol/clientCapabilities":{}});
    let mut body = format!(
        r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"_meta":{meta},"name":"{name}","arguments":"#,
        json!(id)
    ).into_bytes();
    body.extend_from_slice(args);
    body.extend_from_slice(b"}}");
    let mut head = Zeroizing::new(
        format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\n\
         MCP-Protocol-Version: {VERSION}\r\nMcp-Method: tools/call\r\nMcp-Name: {name}\r\n\
         Content-Type: application/json\r\nAccept: application/json\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\nContent-Length: {}\r\n",
            s.endpoint.endpoint_path,
            s.endpoint.authority(),
            body.len()
        )
        .into_bytes(),
    );
    let mut patterns = vec![];
    if let AuthMode::TrustedBearer {
        header_name,
        prefix,
        ..
    } = &s.auth_mode
    {
        let raw = secret.ok_or(Bad)?.expose();
        if raw.is_empty() || raw.len() > 8192 || !raw.iter().all(u8::is_ascii_graphic) {
            return Err(Bad);
        }
        let text = Zeroizing::new(std::str::from_utf8(raw).map_err(|_| Bad)?.to_owned());
        head.extend_from_slice(format!("{header_name}: {prefix}").as_bytes());
        head.reserve(raw.len() + 4);
        head.extend_from_slice(raw);
        head.extend_from_slice(b"\r\n");
        patterns.push(Zeroizing::new(base64::standard_encode(raw)));
        patterns.push(Zeroizing::new(base64::url_encode(raw)));
        patterns.push(text);
    }
    head.extend_from_slice(b"\r\n");
    Ok((SensitiveHeader(head), body, Echo::new(patterns)))
}
impl Echo {
    fn matches(&self, s: &str) -> bool {
        if self.0.is_empty() {
            return false;
        }
        if self.0.iter().any(|p| p.found(s.as_bytes())) {
            return true;
        }
        if !s.contains('%') {
            return false;
        }
        let mut bytes = s.as_bytes();
        let mut decoded = Zeroizing::new(Vec::with_capacity(s.len()));
        while let Some(&b) = bytes.first() {
            if b == b'%' && bytes.len() >= 3 {
                if let Ok(hex) = std::str::from_utf8(&bytes[1..3]) {
                    if let Ok(v) = u8::from_str_radix(hex, 16) {
                        decoded.push(v);
                        bytes = &bytes[3..];
                        continue;
                    }
                }
            }
            decoded.push(b);
            bytes = &bytes[1..];
        }
        self.0.iter().any(|p| p.found(&decoded))
    }
    fn found(&self, v: &Value) -> bool {
        match v {
            Value::String(s) => self.matches(s),
            Value::Array(a) => a.iter().any(|v| self.found(v)),
            Value::Object(o) => o.iter().any(|(k, v)| self.matches(k) || self.found(v)),
            _ => false,
        }
    }
}
/// A bounded broker answer. The result is transient and never stored in the receipt.
pub struct Response {
    /// Classified outcome.
    pub outcome: OutcomeState,
    /// Digest of the exact body.
    pub digest: Digest,
    /// Guest result, subject to final authorization.
    pub result: Value,
}
/// Read one bounded reply. Every parse, framing or protocol failure is uncertain.
pub async fn response(
    stream: &mut dyn Stream,
    id: &str,
    kind: McpOperationKind,
    echo: Echo,
    service: &str,
    attempt_id: &str,
) -> Check<Response> {
    let unknown = ReasonCode::OutcomeUnknown;
    let r = read_framed(&mut BufReader::new(stream), 1 << 20, true)
        .await
        .map_err(|_| unknown)?;
    let parsed = strict_json::from_slice::<Value>(&r.body, StrictMode::FloatsAllowed);
    let withheld = std::str::from_utf8(&r.body).is_ok_and(|s| echo.matches(s))
        || parsed.as_ref().is_ok_and(|v| echo.found(v));
    if withheld {
        tracing::warn!(
            event = "mcp.secret_echo_detected",
            service,
            attempt_id,
            "MCP response withheld"
        );
    }
    let v = parsed.map_err(|_| unknown)?;
    if v["jsonrpc"] != "2.0"
        || v["id"] != id
        || v.as_object().is_none_or(|o| o.len() != 3)
        || (300..400).contains(&r.status)
    {
        return Err(unknown);
    }
    let result = &v["result"];
    let failed = if let Some(e) = v.get("error") {
        if !e["code"].is_i64() || !e["message"].is_string() {
            return Err(unknown);
        }
        true
    } else {
        if !(200..300).contains(&r.status)
            || result["content"].as_array().is_none_or(|items| {
                items.iter().any(|item| {
                    !item["type"].is_string() || item["type"] == "text" && !item["text"].is_string()
                })
            })
            || result
                .get("structuredContent")
                .is_some_and(|v| !v.is_object())
            || result.get("task").is_some()
            || result.get("input_required").is_some()
            || result.get("resultType").is_some_and(|x| x != "complete")
            || result.get("isError").is_some_and(|x| !x.is_boolean())
        {
            return Err(unknown);
        }
        result["isError"] == true
    };
    let outcome = match (failed, kind) {
        (false, _) => OutcomeState::Succeeded,
        (true, McpOperationKind::ReadOnly) => OutcomeState::Failed,
        _ => return Err(unknown),
    };
    Ok(Response {
        outcome,
        digest: Digest::sha256(&r.body),
        result: if failed || withheld {
            Value::Null
        } else {
            result.clone()
        },
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    async fn read(
        status: u16,
        headers: &str,
        body: &str,
        kind: McpOperationKind,
    ) -> Check<Response> {
        let mut stream = std::io::Cursor::new(
            format!(
                "HTTP/1.1 {status} Test\r\n{headers}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        );
        response(
            &mut stream,
            "request",
            kind,
            Echo::new(vec![
                Zeroizing::new("secret".to_string()),
                Zeroizing::new(base64::standard_encode(b"secret")),
            ]),
            "service",
            "attempt",
        )
        .await
    }
    #[tokio::test]
    async fn closed_response_table() {
        use McpOperationKind::*;
        let json = "Content-Type: application/json";
        let ok = r#"{"jsonrpc":"2.0","id":"request","result":{"content":[]}}"#;
        for kind in [SideEffect, ReadOnly] {
            assert_eq!(
                read(200, json, ok, kind).await.unwrap().outcome,
                OutcomeState::Succeeded
            );
            for status in [301, 307, 400, 503] {
                assert!(read(status, json, ok, kind).await.is_err())
            }
            for h in [
                "Content-Type: text/event-stream",
                "Content-Type: application/json\r\nContent-Encoding: gzip",
                "Content-Type: application/json\r\nContent-Type: text/event-stream",
            ] {
                assert!(read(200, h, ok, kind).await.is_err())
            }
            for bad in [
                ok.replace("request", "wrong"),
                ok.replace("[]", "null"),
                ok.replace("[]", r#"[],"task":{}"#),
                ok.replace("[]", r#"[],"resultType":"input_required""#),
                format!("{ok}{ok}"),
                ok[..ok.len() - 1].into(),
                ok.replace("[]", &format!(r#"["{}"]"#, "x".repeat(1 << 20))),
            ] {
                assert!(read(200, json, &bad, kind).await.is_err())
            }
            let valid = ok.replace(
                "[]",
                r#"[{"type":"text","text":"safe"}],"structuredContent":{"score":0.5}"#,
            );
            assert_eq!(
                read(200, json, &valid, kind).await.unwrap().outcome,
                OutcomeState::Succeeded
            );
            for echo in ["secret", "c2VjcmV0", "%73ecr%65t", r#"se\u0063ret"#] {
                let answer = read(
                    200,
                    json,
                    &ok.replace("[]", &format!(r#"[{{"type":"text","text":"{echo}"}}]"#)),
                    kind,
                )
                .await
                .unwrap();
                assert_eq!(answer.outcome, OutcomeState::Succeeded);
                assert!(answer.result.is_null());
            }
            for error in [
                ok.replace("[]", r#"[],"isError":true"#),
                r#"{"jsonrpc":"2.0","id":"request","error":{"code":-32600,"message":"failed"}}"#
                    .into(),
            ] {
                let r = read(200, json, &error, kind).await;
                if kind == ReadOnly {
                    assert_eq!(r.unwrap().outcome, OutcomeState::Failed)
                } else {
                    assert!(r.is_err())
                }
            }
        }
    }
}
