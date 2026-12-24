//! Canonical MCP arguments and offline call evidence.
use crate::{
    canonical,
    digest::Digest,
    ids::Id,
    reason::ReasonCode,
    strict_json::{self, StrictMode},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Workflow name shared by admission and the broker.
pub const WORKFLOW: &str = "mcp-governed-work";
/// Adapter audience.
pub const ADAPTER: &str = "mcp_tool";
/// Bound on both the submitted and canonical argument object.
pub const MAX_ARGS: usize = 256 * 1024;
/// Decode exactly one object, counting its root as the first container.
pub fn arguments(raw: Option<&[u8]>) -> Result<Vec<u8>, ReasonCode> {
    fn bounded(v: &Value, n: u8) -> bool {
        match v {
            Value::Object(o) => n < 32 && o.values().all(|x| bounded(x, n + 1)),
            Value::Array(a) => n < 32 && a.iter().all(|x| bounded(x, n + 1)),
            _ => true,
        }
    }
    let raw = raw.unwrap_or(b"{}");
    if raw.len() > MAX_ARGS {
        return Err(ReasonCode::InputAmbiguous);
    }
    let v: Value = strict_json::from_slice(raw, StrictMode::NoFloats)?;
    if !v.is_object() || !bounded(&v, 0) {
        return Err(ReasonCode::InputAmbiguous);
    }
    let bytes = canonical::bytes(&v)?;
    if bytes.len() > MAX_ARGS {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(bytes)
}
/// The exact input to the call digest. No raw arguments or secret values.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallBinding {
    /// Domain separator.
    pub domain: String,
    /// Grant schema.
    pub grant_version: String,
    /// Acting grant.
    pub grant_id: Id,
    /// Immutable grant digest.
    pub grant_digest: Digest,
    /// Organization.
    pub org_id: Id,
    /// Task.
    pub task_id: Id,
    /// Run generation.
    pub run_epoch: u64,
    /// Authenticated grant subject.
    pub caller: String,
    /// Catalog service.
    pub destination_service: String,
    /// Protocol name.
    pub tool_name: String,
    /// Policy operation.
    pub operation: String,
    /// Exact authority target.
    pub normalized_target: String,
    /// Canonical destination.
    pub endpoint_url: String,
    /// Host credential identifier.
    pub credential_ref: Option<String>,
    /// Signed catalog digest.
    pub catalog_sha256: Digest,
    /// Pinned descriptor digest.
    pub tool_descriptor_sha256: Option<Digest>,
    /// Canonical argument digest.
    pub args_sha256: Digest,
    /// Fresh challenge for this proposal.
    pub approval_nonce: String,
}
impl CallBinding {
    /// Hash the complete binding.
    pub fn digest(&self) -> Result<Digest, ReasonCode> {
        if self.domain != "task-runtime.mcp-call.v1"
            || self.grant_version != "2.0"
            || self.approval_nonce.len() != 64
            || !self.approval_nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(Digest::sha256(&canonical::bytes(self)?))
    }
}
/// Versioned evidence carried separately from the receipt schema.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCallEvidence {
    /// Evidence format.
    pub version: String,
    /// Attempt fenced by the marker.
    pub attempt_id: Id,
    /// Bound proposal.
    pub binding: CallBinding,
}
