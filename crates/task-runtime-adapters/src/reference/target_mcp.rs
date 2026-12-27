//! Host-only MCP catalog and protocol. The catalog signer is pinned outside the file.
use crate::{
    capabilities::{Capabilities, Capability},
    traits::*,
    transport::Origin,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
use task_runtime_core::{
    canonical,
    digest::Digest,
    ids::Id,
    mcp::ADAPTER,
    reason::ReasonCode::{self, InputAmbiguous as Bad},
    schema::SchemaVersion,
    strict_json::{self, StrictMode},
};
use tokio::io::{AsyncRead, AsyncWrite};
mod wire;
pub use wire::*;
type Check<T> = Result<T, ReasonCode>;

/// Fixed HTTPS route.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsEndpoint {
    /// Lowercase DNS name.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Absolute request path.
    pub endpoint_path: String,
}
impl HttpsEndpoint {
    /// Authority for the HTTP Host field.
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    /// Canonical binding URL.
    pub fn url(&self) -> String {
        format!("https://{}{}", self.authority(), self.endpoint_path)
    }
    fn validate(&self) -> Check<()> {
        let path = &self.endpoint_path;
        if !host(&self.host)
            || self.port == 0
            || self.url().len() > 256
            || !path.starts_with('/')
            || path.contains("..")
            || path.contains("//")
            || path.split('/').any(|s| s == ".")
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
        {
            return Err(Bad);
        }
        Ok(())
    }
}
fn host(s: &str) -> bool {
    s.contains('.')
        && !s.ends_with(".local")
        && !s.ends_with(".localhost")
        && Origin::parse(&format!("https://{s}")).is_ok_and(|o| o.host() == s)
}
fn slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
/// Host credential policy.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthMode {
    /// No credential.
    None,
    /// Explicit permission to disclose a credential to the TLS recipient.
    TrustedBearer {
        /// Host secret name.
        credential_ref: String,
        /// Single permitted field.
        header_name: String,
        /// Static prefix, including separator.
        prefix: String,
        /// Must be true.
        trusted_recipient: bool,
    },
}
impl AuthMode {
    /// Host reference, never the secret.
    pub fn reference(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::TrustedBearer { credential_ref, .. } => Some(credential_ref),
        }
    }
    fn validate(&self) -> Check<()> {
        if let Self::TrustedBearer {
            credential_ref,
            header_name,
            prefix,
            trusted_recipient,
        } = self
        {
            let h = header_name.to_ascii_lowercase();
            if !trusted_recipient
                || !super::secrets::valid_reference(credential_ref)
                || !(1..=64).contains(&h.len())
                || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || h.starts_with("x-forwarded-")
                || h.starts_with("mcp-")
                || matches!(
                    h.as_str(),
                    "host"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "upgrade"
                        | "te"
                        | "keep-alive"
                        | "proxy-authorization"
                        | "proxy-authenticate"
                        | "cookie"
                        | "content-type"
                        | "accept"
                        | "expect"
                        | "trailer"
                        | "forwarded"
                        | "accept-encoding"
                )
                || prefix.len() > 64
                || !prefix.bytes().all(|b| (32..127).contains(&b))
            {
                return Err(Bad);
            }
        }
        Ok(())
    }
}
/// Outcome and replay policy.
#[derive(Default, PartialEq, Eq, Copy, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpOperationKind {
    /// A completed read permits a fresh proposal.
    ReadOnly,
    /// An uncertain write must never be retried.
    #[default]
    SideEffect,
}
/// One ordered component of the authority target.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScalarResourceField {
    /// Component label.
    pub name: String,
    /// RFC 6901 argument location.
    pub pointer: String,
}
/// Exact resource or explicit service authority.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceScope {
    /// Ordered tuple.
    Template(Vec<ScalarResourceField>),
    /// Any resource of this operation.
    #[serde(rename = "service")]
    ServiceWide,
}
/// Signed tool definition.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolPolicy {
    /// Unique method suffix.
    pub operation: String,
    /// Defaults to a write.
    #[serde(default, alias = "operation_kind")]
    pub kind: McpOperationKind,
    /// Operations reserved for one attempt.
    pub budget_units: u64,
    /// Omission is permitted only on reads.
    pub resource_scope: Option<ResourceScope>,
    /// Complete upstream tool descriptor.
    pub tool_descriptor: Option<Value>,
    /// Digest of its canonical form.
    pub tool_descriptor_sha256: Option<Digest>,
    /// Exact permitted destination strings.
    #[serde(default)]
    pub downstream_destination_policy: Vec<String>,
}
/// One recipient in a signed catalog.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// Stable service slug.
    pub service_id: String,
    /// TLS endpoint.
    pub endpoint: HttpsEndpoint,
    /// Explicit RFC 1918 or unique local exceptions.
    #[serde(default)]
    pub allowed_private_cidrs: Vec<IpNet>,
    /// Credential disclosure rule.
    pub auth_mode: AuthMode,
    /// Maximum call duration.
    pub timeout_ms: u64,
    /// Exact tool names.
    pub allowed_tools: BTreeMap<String, McpToolPolicy>,
}
fn destination(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    ["url", "uri", "host", "hostname", "endpoint"]
        .iter()
        .any(|s| lower.contains(s))
}
// Check the entire signed schema, including absent properties and empty arrays.
// Catalogs and arguments use the runtime's integer-only JSON profile.
fn check_schema(schema: &Value) -> Check<()> {
    for (key, rule) in schema.as_object().ok_or(Bad)? {
        match key.as_str() {
            "type"
                if matches!(
                    rule.as_str(),
                    Some("object" | "string" | "integer" | "boolean" | "array" | "null")
                ) => {}
            "format" | "description" | "title" if rule.is_string() => (),
            "required" => {
                let mut seen = BTreeSet::new();
                for name in rule.as_array().ok_or(Bad)? {
                    if !seen.insert(name.as_str().ok_or(Bad)?) {
                        return Err(Bad);
                    }
                }
            }
            "properties" => {
                for child in rule.as_object().ok_or(Bad)?.values() {
                    check_schema(child)?;
                }
            }
            "additionalProperties" if rule.is_boolean() => (),
            "additionalProperties" | "items" => check_schema(rule)?,
            "enum" if rule.as_array().is_some_and(|choices| !choices.is_empty()) => (),
            "minLength" | "maxLength" | "minItems" | "maxItems" if rule.is_u64() => (),
            "minimum" | "maximum" if rule.is_i64() => (),
            _ => return Err(Bad),
        }
    }
    Ok(())
}

fn within_size(size: usize, min: &Value, max: &Value) -> bool {
    let size = size as u64;
    min.as_u64().is_none_or(|n| size >= n) && max.as_u64().is_none_or(|n| size <= n)
}

// Called only after check_schema has validated the shape of every rule.
fn matches_schema(schema: &Value, value: &Value) -> bool {
    let kind = match value {
        Value::Object(_) => "object",
        Value::String(_) => "string",
        Value::Number(n) if n.is_i64() => "integer",
        Value::Number(_) => return false,
        Value::Bool(_) => "boolean",
        Value::Array(_) => "array",
        Value::Null => "null",
    };
    if schema["type"].as_str().is_some_and(|t| t != kind)
        || schema["enum"]
            .as_array()
            .is_some_and(|choices| !choices.contains(value))
    {
        return false;
    }
    match value {
        Value::Object(object) => {
            if schema["required"].as_array().is_some_and(|keys| {
                keys.iter()
                    .any(|key| !key.as_str().is_some_and(|k| object.contains_key(k)))
            }) {
                return false;
            }
            object.iter().all(|(key, item)| {
                if let Some(child) = schema["properties"].get(key) {
                    return matches_schema(child, item);
                }
                match schema.get("additionalProperties") {
                    None => true,
                    Some(Value::Bool(allowed)) => *allowed,
                    Some(child) => matches_schema(child, item),
                }
            })
        }
        Value::Array(items) => {
            within_size(items.len(), &schema["minItems"], &schema["maxItems"])
                && schema
                    .get("items")
                    .is_none_or(|child| items.iter().all(|item| matches_schema(child, item)))
        }
        Value::String(text) => within_size(
            text.chars().count(),
            &schema["minLength"],
            &schema["maxLength"],
        ),
        Value::Number(n) => n.as_i64().is_some_and(|x| {
            schema["minimum"].as_i64().is_none_or(|min| x >= min)
                && schema["maximum"].as_i64().is_none_or(|max| x <= max)
        }),
        Value::Bool(_) | Value::Null => true,
    }
}

// Bind destination formats to named object properties. Reject formats in
// detached definitions or combinators where no unique field can be identified.
fn schema_fields<'a>(
    v: &'a Value,
    properties: bool,
    field: Option<&'a str>,
    fields: &mut BTreeSet<&'a str>,
) -> Check<()> {
    match v {
        Value::Object(o) => {
            if matches!(
                v["format"].as_str(),
                Some(
                    "uri" | "url" | "uri-reference" | "hostname" | "idn-hostname" | "ipv4" | "ipv6"
                )
            ) {
                fields.insert(field.ok_or(Bad)?);
            }
            for (k, x) in o {
                if matches!(k.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef") {
                    return Err(Bad);
                }
                if destination(k) {
                    fields.insert(k);
                }
                schema_fields(x, k == "properties", properties.then_some(k), fields)?;
            }
        }
        Value::Array(a) => {
            for x in a {
                schema_fields(x, false, None, fields)?;
            }
        }
        _ => (),
    }
    Ok(())
}
impl McpToolPolicy {
    fn destinations(&self) -> Check<BTreeSet<&str>> {
        let mut fields = BTreeSet::new();
        if let Some(d) = &self.tool_descriptor {
            check_schema(&d["inputSchema"])?;
            schema_fields(&d["inputSchema"], false, None, &mut fields)?;
        }
        if !fields.is_empty() && self.downstream_destination_policy.is_empty() {
            return Err(Bad);
        }
        Ok(fields)
    }
}
fn inspect(v: &Value, fields: &BTreeSet<&str>, allow: &[String]) -> Check<()> {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                if (destination(k) || fields.contains(k.as_str()))
                    && !x.as_str().is_some_and(|s| allow.iter().any(|a| a == s))
                {
                    return Err(Bad);
                }
                inspect(x, fields, allow)?
            }
        }
        Value::Array(a) => {
            for x in a {
                inspect(x, fields, allow)?
            }
        }
        Value::String(s) if s.contains("://") && !allow.contains(s) => return Err(Bad),
        _ => (),
    }
    Ok(())
}
fn scalar(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(['%', '\\'])
        && !s.contains("..")
        && !s.chars().any(|ch|ch.is_control()||matches!(ch,'\u{200c}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{206a}'..='\u{206f}'|'\u{feff}'))
        && s.split('/').all(|p| {
            let p = p.trim_end_matches(['.', ' ']).to_ascii_lowercase();
            !p.is_empty()
                && p != ".git"
                && !p.starts_with(".git:")
                && !p.starts_with("git~")
                && !p.starts_with(".git~")
        })
}
impl McpServerConfig {
    fn validate(&self, dev: bool) -> Check<()> {
        self.endpoint.validate()?;
        self.auth_mode.validate()?;
        if !slug(&self.service_id)
            || !(1..=120000).contains(&self.timeout_ms)
            || self.allowed_tools.is_empty()
            || self.allowed_tools.len() > 128
        {
            return Err(Bad);
        }
        let mut ops = BTreeSet::new();
        for (name, t) in &self.allowed_tools {
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !slug(&t.operation)
                || !ops.insert(&t.operation)
                || t.budget_units == 0
                || t.kind == McpOperationKind::SideEffect && t.resource_scope.is_none()
            {
                return Err(Bad);
            }
            if let Some(ResourceScope::Template(fields)) = &t.resource_scope {
                let mut names = BTreeSet::new();
                if fields.is_empty()
                    || fields.len() > 32
                    || fields.iter().any(|f| {
                        !slug(&f.name)
                            || !names.insert(&f.name)
                            || !f.pointer.starts_with('/')
                            || f.pointer
                                .split('~')
                                .skip(1)
                                .any(|s| !s.starts_with(['0', '1']))
                    })
                {
                    return Err(Bad);
                }
            }
            match (&t.tool_descriptor, &t.tool_descriptor_sha256) {
                (None, None) if dev => (),
                (Some(d), Some(hash))
                    if d["name"] == *name
                        && d["inputSchema"].is_object()
                        && Digest::sha256(&canonical::bytes(d)?) == *hash =>
                {
                    t.destinations()?;
                }
                _ => return Err(Bad),
            }
        }
        Ok(())
    }
    /// Check every DNS answer before connecting. Exceptions cannot override special networks.
    pub fn permits(&self, ip: IpAddr) -> bool {
        if !super::http_transport::destination_refused(ip) {
            return true;
        }
        let private = match ip {
            IpAddr::V4(a) => a.is_private() && a.octets()[3] != 255,
            IpAddr::V6(a) => {
                a.is_unique_local() && a.to_bits() != 0xfd00_0ec2_0000_0000_0000_0000_0000_0254
            }
        };
        private
            && self.allowed_private_cidrs.iter().any(|c| {
                c.contains(&ip) && (c.prefix_len() == 32 || ip.is_ipv6() || c.broadcast() != ip)
            })
    }
    /// Compute an injective, byte-counted authority target.
    pub fn target(&self, name: &str, args: &Value) -> Check<String> {
        let t = self.allowed_tools.get(name).ok_or(Bad)?;
        let destinations = t.destinations()?;
        if let Some(descriptor) = &t.tool_descriptor {
            if !matches_schema(&descriptor["inputSchema"], args) {
                return Err(Bad);
            }
        }
        inspect(args, &destinations, &t.downstream_destination_policy)?;
        let mut out = format!("mcp:v1:{}:{}:", self.service_id, t.operation);
        if let Some(ResourceScope::Template(fields)) = &t.resource_scope {
            for f in fields {
                let v = args
                    .pointer(&f.pointer)
                    .and_then(Value::as_str)
                    .filter(|s| scalar(s))
                    .ok_or(Bad)?;
                out.push_str(&format!("{}:{}={}:{}", f.name.len(), f.name, v.len(), v));
            }
        } else {
            out.push('*')
        }
        if out.len() > 256 {
            return Err(Bad);
        }
        Ok(out)
    }
}
/// Compact, durable proposal parameters.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// Operation cost pinned at proposal time.
    pub budget_units: u64,
    /// Service slug.
    pub service: String,
    /// Exact tool.
    pub tool: String,
    /// Canonical argument digest.
    pub args_sha256: Digest,
    /// Exact authority scope.
    pub target: String,
    /// Complete call digest.
    pub binding_digest: Digest,
}
/// Verified and immutable recipient registry.
pub struct McpToolAction {
    servers: BTreeMap<String, McpServerConfig>,
    digest: Digest,
}
impl McpToolAction {
    /// Verify a detached hex Ed25519 signature over the canonical server array.
    pub fn signed(bytes: &[u8], key: &str, signature: &str, dev: bool) -> Check<Self> {
        use task_runtime_core::ed25519::{Signature, VerifyingKey};
        if bytes.len() > 1024 * 1024 {
            return Err(Bad);
        }
        let value: Value = strict_json::from_slice(bytes, StrictMode::NoFloats)?;
        let data = canonical::bytes(&value)?;
        let key = VerifyingKey::from_bytes(
            &hex::decode(key)
                .map_err(|_| Bad)?
                .try_into()
                .map_err(|_| Bad)?,
        )
        .map_err(|_| Bad)?;
        key.verify_strict(
            &data,
            &Signature::from_slice(&hex::decode(signature).map_err(|_| Bad)?).map_err(|_| Bad)?,
        )
        .map_err(|_| Bad)?;
        let configs: Vec<McpServerConfig> = strict_json::from_slice(&data, StrictMode::NoFloats)?;
        if !(1..=64).contains(&configs.len()) {
            return Err(Bad);
        }
        let mut servers = BTreeMap::new();
        let mut methods = BTreeSet::new();
        for s in configs {
            s.validate(dev)?;
            for t in s.allowed_tools.values() {
                if !methods.insert(format!("{}.{}", s.service_id, t.operation)) {
                    return Err(Bad);
                }
            }
            if servers.insert(s.service_id.clone(), s).is_some() {
                return Err(Bad);
            }
        }
        Ok(Self {
            servers,
            digest: Digest::sha256(&data),
        })
    }
    /// Pin for task admission.
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
    /// Look up a signed service.
    pub fn server(&self, id: &str) -> Check<&McpServerConfig> {
        self.servers.get(id).ok_or(Bad)
    }
    /// Reject credential reuse by ordinary action adapters.
    pub fn separate(&self, refs: &BTreeMap<String, String>) -> Check<()> {
        if self.servers.values().any(|s| {
            s.auth_mode
                .reference()
                .is_some_and(|r| refs.values().any(|v| v == r))
        }) {
            return Err(Bad);
        }
        Ok(())
    }
}
/// Verified transport stream with no credential installed.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
#[async_trait::async_trait]
impl ActionAdapter for McpToolAction {
    fn mcp(&self) -> Option<&McpToolAction> {
        Some(self)
    }
    fn id(&self) -> &str {
        ADAPTER
    }
    fn version(&self) -> &str {
        "1"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::ActionResolve, Capability::ActionDispatch])
    }
    fn resolve(&self, raw: &Value) -> Check<ResolvedAction> {
        let p: Params = strict_json::from_slice(&canonical::bytes(raw)?, StrictMode::NoFloats)?;
        let s = self.server(&p.service)?;
        let t = s.allowed_tools.get(&p.tool).ok_or(Bad)?;
        if p.budget_units != t.budget_units
            || p.target.len() > 256
            || !p
                .target
                .starts_with(&format!("mcp:v1:{}:{}:", p.service, t.operation))
        {
            return Err(Bad);
        }
        Ok(ResolvedAction {
            method: format!("mcp.{}.{}", p.service, t.operation),
            normalized_target: p.target,
            parameters: raw.as_object().ok_or(Bad)?.clone(),
            display_safe: false,
            action_schema_version: SchemaVersion { major: 1, minor: 0 },
        })
    }
    async fn dispatch(
        &self,
        _: &ResolvedAction,
        _: &Id,
        _: &Id,
        _: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        Err(DispatchError::NotSent(Bad))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn config() -> McpServerConfig {
        serde_json::from_value(json!({"service_id":"svc","timeout_ms":2000,"auth_mode":"none","endpoint":{"host":"api.example.com","port":443,"endpoint_path":"/tools"},"allowed_tools":{
 "repo":{"operation":"edit","budget_units":1,"resource_scope":{"template":[{"name":"owner","pointer":"/owner"},{"name":"repo","pointer":"/repo"}]}},
 "chat":{"operation":"send","budget_units":1,"resource_scope":{"template":[{"name":"channel","pointer":"/channel"},{"name":"id","pointer":"/id"}]}}
 }})).unwrap()
    }
    #[test]
    fn injective_targets_and_unsafe_aliases() {
        let s = config();
        s.validate(true).unwrap();
        let args = json!({"owner":"é","repo":"x","channel":"é","id":"x"});
        let target = s.target("repo", &args).unwrap();
        assert_eq!(target, "mcp:v1:svc:edit:5:owner=2:é4:repo=1:x");
        assert_ne!(target, s.target("chat", &args).unwrap());
        for bad in [
            json!(null),
            json!(1),
            json!(""),
            json!("foo/.."),
            json!("foo/.GiT./config"),
            json!("%2e%2e"),
            json!("git~1"),
            json!("x".repeat(256)),
        ] {
            assert!(s.target("repo", &json!({"owner":bad,"repo":"x"})).is_err())
        }
        assert!(s.target("repo", &json!({"repo":"x"})).is_err());
    }
    #[test]
    fn strict_input_schema() {
        let mut s = config();
        let schema = json!({"type":"object","required":["owner","repo","list"],"additionalProperties":false,
            "properties":{"owner":{"type":"string","minLength":1,"maxLength":2},
            "repo":{"enum":["lib","app"]},"flag":{"type":"boolean"},"empty":{"type":"null"},
            "list":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"integer","minimum":-1,"maximum":2}}}});
        let valid = json!({"owner":"ab","repo":"lib","flag":true,"empty":null,"list":[-1,2]});
        s.allowed_tools.get_mut("repo").unwrap().tool_descriptor =
            Some(json!({"inputSchema":schema}));
        assert!(s.target("repo", &valid).is_ok());
        for (name, value) in [
            ("owner", json!("abc")),
            ("repo", json!("other")),
            ("flag", json!(0)),
            ("empty", json!(false)),
            ("extra", json!(true)),
            ("list", json!([])),
            ("list", json!([1, 2, 1])),
            ("list", json!([3])),
            ("list", json!([-2])),
            ("list", json!([true])),
            ("list", json!({})),
        ] {
            let mut args = valid.clone();
            args[name] = value;
            assert!(s.target("repo", &args).is_err(), "{args}");
        }
        assert!(s
            .target("repo", &json!({"owner":"ab","repo":"lib"}))
            .is_err());
        for rule in [
            json!({"$ref":"#"}),
            json!({"$dynamicRef":"#"}),
            json!({"anyOf":[{}]}),
            json!({"type":"number"}),
            json!({"minLength":-1}),
            json!({"required":[1]}),
        ] {
            s.allowed_tools.get_mut("repo").unwrap().tool_descriptor =
                Some(json!({"inputSchema":{"properties":{"unused":rule}}}));
            assert!(s.target("repo", &valid).is_err(), "{rule}");
        }
    }
    #[test]
    fn production_pins_and_explicit_scope() {
        let mut s = config();
        assert!(s.validate(false).is_err());
        s.allowed_tools.remove("chat");
        let t = s.allowed_tools.get_mut("repo").unwrap();
        t.resource_scope = None;
        assert!(s.validate(true).is_err());
        s.allowed_tools.get_mut("repo").unwrap().kind = McpOperationKind::ReadOnly;
        assert!(s.validate(false).is_err());
        for schema in [
            json!({"$ref":"https://other.example/schema"}),
            json!({"properties":{"url":{"type":"string"}}}),
            json!({"properties":{"host":{"type":"string"}}}),
        ] {
            let t = s.allowed_tools.get_mut("repo").unwrap();
            let d = json!({"name":"repo","inputSchema":schema});
            t.tool_descriptor_sha256 = Some(Digest::sha256(&canonical::bytes(&d).unwrap()));
            t.tool_descriptor = Some(d);
            assert!(s.validate(false).is_err())
        }
    }
    #[test]
    fn schema_hostnames_require_exact_signed_destinations() {
        let mut s = config();
        s.allowed_tools.remove("chat");
        let t = s.allowed_tools.get_mut("repo").unwrap();
        let d = json!({"name":"repo","inputSchema":{"type":"object","properties":{"server":{"type":"string","format":"hostname"}}}});
        t.tool_descriptor_sha256 = Some(Digest::sha256(&canonical::bytes(&d).unwrap()));
        t.tool_descriptor = Some(d);
        assert!(s.validate(false).is_err());
        s.allowed_tools
            .get_mut("repo")
            .unwrap()
            .downstream_destination_policy = vec!["allowed.example".into()];
        s.validate(false).unwrap();
        let args = |server: &str| json!({"owner":"a","repo":"b","server":server});
        assert!(s.target("repo", &args("allowed.example")).is_ok());
        assert!(s.target("repo", &args("other.example")).is_err());
        let t = s.allowed_tools.get_mut("repo").unwrap();
        let d = t.tool_descriptor.as_mut().unwrap();
        d["inputSchema"]["properties"]["recipient"] = json!({"$ref":"#/properties/server"});
        t.tool_descriptor_sha256 = Some(Digest::sha256(&canonical::bytes(d).unwrap()));
        assert!(s.validate(false).is_err());
    }
    #[test]
    fn network_and_header_limits() {
        let mut s = config();
        s.allowed_private_cidrs = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::",
            "::1",
            "fd00:ec2::254",
            "fe80::1",
            "2002::1",
            "64:ff9b::1",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:127.0.0.1",
        ] {
            assert!(!s.permits(ip.parse().unwrap()), "{ip}")
        }
        assert!(s.permits("10.1.1.4".parse().unwrap()));
        for h in [
            "Host",
            "MCP-Name",
            "Proxy-Authorization",
            "x-Forwarded-For",
            "A\r\nB",
            "Content-Length",
            "connection",
            "TE",
            "Trailer",
            "Accept",
        ] {
            s.auth_mode = AuthMode::TrustedBearer {
                credential_ref: "test".into(),
                header_name: h.into(),
                prefix: "Bearer ".into(),
                trusted_recipient: true,
            };
            assert!(s.validate(true).is_err(), "{h}")
        }
    }
}
