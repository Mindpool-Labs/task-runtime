use crate::support::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use task_runtime_adapters::{capabilities::Capabilities, reference::target_mcp::*, traits::*};
use task_runtime_adapters::{
    reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
    transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
};
use task_runtime_core::ed25519::{Signer, SigningKey};
use task_runtime_core::{
    canonical,
    digest::Digest,
    ids::Id,
    mcp::{ADAPTER, WORKFLOW},
    reason::ReasonCode,
    records::grant::{BudgetValue, BudgetValues, Delegation},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const TARGET_MCP: &str = "mcp:v1:forge:edit:5:owner=3:org4:repo=3:lib";
const METHOD: &str = "mcp.forge.edit";
const ARGS: &[u8] = br#"{"repo":"lib","value":"private-input","owner":"org"}"#;
// The projection tests bind this task to a coordinator. Each dispatch needs
// a fresh allow even when the grant and approval were issued locally.
struct Online;
#[async_trait::async_trait]
impl HttpTransport for Online {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if request.path()=="/v1/coordination/reconnect-sync"{return Ok(signed_completion(request.body().unwrap()));}
        assert_eq!(request.path(), "/v1/coordination/current-authority");
        let q: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
        assert_eq!(q["unit_id"], task_id(42).as_str());
        let data =
            json!({"decision":"allow","retryable":false,"reason_code":"OK","valid_until":null});
        Ok(HttpResponse { reconnect_sync:false,
            status: 200,
            body: serde_json::to_vec(&json!({"ok":true,"data":data,"meta":{}})).unwrap(),
        })
    }
}
struct BlockSecret {
    inner: Arc<dyn SecretSource>,
    resolved: Arc<tokio::sync::Notify>,
}
#[async_trait::async_trait]
impl SecretSource for BlockSecret {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn available(&self, r: &str) -> Result<bool, ReasonCode> {
        self.inner.available(r).await
    }
    async fn resolve(&self, r: &str) -> Result<Secret, ReasonCode> {
        let _secret = self.inner.resolve(r).await?;
        self.resolved.notify_one();
        std::future::pending().await
    }
}
struct Mock {
    catalog: McpToolAction,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    reply: bool,
    received: Arc<tokio::sync::Notify>,
    resume_write: Option<Arc<tokio::sync::Notify>>,
    hold: bool,
}
#[async_trait::async_trait]
impl ActionAdapter for Mock {
    fn id(&self) -> &str {
        ADAPTER
    }
    fn version(&self) -> &str {
        "1"
    }
    fn capabilities(&self) -> Capabilities {
        self.catalog.capabilities()
    }
    fn mcp(&self) -> Option<&McpToolAction> {
        Some(&self.catalog)
    }
    fn resolve(&self, v: &Value) -> Result<ResolvedAction, ReasonCode> {
        self.catalog.resolve(v)
    }
    async fn dispatch(
        &self,
        _: &ResolvedAction,
        _: &Id,
        _: &Id,
        _: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        panic!("ordinary dispatch is forbidden")
    }
    async fn mcp_connect(&self, _: &McpServerConfig) -> Result<Box<dyn Stream>, ReasonCode> {
        let (mut client, mut server) = tokio::io::duplex(8192);
        let resume = self.resume_write.clone();
        if resume.is_some() {
            // Fill the duplex buffer so the first request write returns Pending.
            client.write_all(&[0; 8192]).await.unwrap();
        }
        let requests = self.requests.clone();
        let reply = self.reply;
        let received = self.received.clone();
        let hold = self.hold;
        tokio::spawn(async move {
            let mut data = vec![];
            let mut b = [0; 8192];
            if let Some(resume) = resume {
                received.notify_one();
                resume.notified().await;
                server.read_exact(&mut b).await.unwrap();
                assert_eq!(b, [0; 8192]);
            }
            loop {
                let n = server.read(&mut b).await.unwrap_or_default();
                if n == 0 {
                    if !data.is_empty() {
                        requests.lock().unwrap().push(data)
                    }
                    received.notify_one();
                    return;
                }
                data.extend_from_slice(&b[..n]);
                let Some(offset) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let Ok(v) = serde_json::from_slice::<Value>(&data[offset + 4..]) else {
                    continue;
                };
                requests.lock().unwrap().push(data);
                received.notify_one();
                if hold {
                    let _ = server.read(&mut b).await;
                    return;
                }
                if reply {
                    let body =
                        json!({"jsonrpc":"2.0","id":v["id"],"result":{"content":[]}}).to_string();
                    let _=server.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await;
                }
                return;
            }
        });
        Ok(Box::new(client))
    }
}
struct FixtureMcp {
    h: Harness,
    adapter: Arc<Mock>,
    handle: String,
    grant: Id,
}
impl FixtureMcp {
    async fn call(&self) -> Value {
        self.h
            .runtime
            .mcp_call(
                &principal(ISSUER),
                &self.handle,
                "forge",
                "edit",
                Some(ARGS),
            )
            .await
            .unwrap()
    }
}
async fn setup(kind: &str, approval: bool, reply: bool, hold: bool) -> FixtureMcp {
    setup_unit(kind, approval, reply, hold, None).await
}
async fn setup_unit(
    kind: &str,
    approval: bool,
    reply: bool,
    hold: bool,
    unit: Option<&str>,
) -> FixtureMcp {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let mut options = lane_setup(&lanes);
    options.profile_mutation = Some(|p| {
        let classes = &mut p["eligible_task_classes"];
        classes["task_classes"] = json!([WORKFLOW]);
        classes["tools"] = json!([ADAPTER]);
        classes["external_action_classes"] = json!(["mcp-call"]);
        p["runtime_capabilities"]["adapter"] = json!("mcp-tool-1");
    });
    let mut h = Harness::build(options);
    write_secret(
        &h.dir.path().join("secrets"),
        "forge-token",
        "unique-secret",
    );
    let desc = json!({"name":"edit","inputSchema":{"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"},"value":{"type":"string"}},"required":["value"],"additionalProperties":false}});
    let config = json!([{"service_id":"forge","endpoint":{"host":"api.example.com","port":443,"endpoint_path":"/mcp"},"timeout_ms":5000,
 "auth_mode":{"trusted_bearer":{"credential_ref":"forge-token","header_name":"Authorization","prefix":"Bearer ","trusted_recipient":true}},
 "allowed_tools":{"edit":{"kind":kind,"operation":"edit","budget_units":2,"resource_scope":{"template":[{"name":"owner","pointer":"/owner"},{"name":"repo","pointer":"/repo"}]},"tool_descriptor":desc,"tool_descriptor_sha256":Digest::sha256(&canonical::bytes(&desc).unwrap())}}}]);
    let bytes = canonical::bytes(&config).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let catalog = McpToolAction::signed(
        &bytes,
        &hex::encode(key.verifying_key().as_bytes()),
        &hex::encode(key.sign(&bytes).to_bytes()),
        false,
    )
    .unwrap();
    let digest = catalog.digest().clone();
    let adapter = Arc::new(Mock {
        catalog,
        reply,
        hold,
        requests: Default::default(),
        received: Default::default(),
        resume_write: unit.map(|_| Arc::default()),
    });
    h.parts.actions.insert(ADAPTER.into(), adapter.clone());
    let workflow = task_runtime_core::strict_json::from_slice(
        include_bytes!("../../../../fixtures/workflows/mcp-governed-work-1.json"),
        task_runtime_core::strict_json::StrictMode::NoFloats,
    )
    .unwrap();
    h.config.workflows.push(workflow);
    h.config.workflow_profiles.insert(
        WORKFLOW.into(),
        h.config.workflow_profiles["change-review"].clone(),
    );
    let scope = h.config.approval_scopes.get_mut(&APPROVER).unwrap();
    scope.methods.push(METHOD.into());
    scope.targets.push(TARGET_MCP.into());
    if !reply && hold {
        h.parts.secrets = Arc::new(BlockSecret {
            inner: h.parts.secrets.clone(),
            resolved: adapter.received.clone(),
        });
    }
    h.runtime = h.restart();
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "local".into(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request-key".into(),
            timeout_ms: 5000,
        },
        &[12; 32],
        Some(Arc::new(Online)),
    )
    .unwrap();
    h.runtime.attach_coordinator(Arc::new(client)).unwrap();
    fn policy(p: &mut Value) {
        p["allow_bounded_delegation"] = json!(true);
        let r = &mut p["rules"][0];
        r["adapter_id"] = json!(ADAPTER);
        r["methods"] = json!([METHOD]);
        r["targets"] = json!([TARGET_MCP]);
    }
    h.write_policy(if approval {
        policy
    } else {
        |p| {
            policy(p);
            p["rules"][0]["approval"] = json!("not_required")
        }
    });
    let mut request = create_request(42);
    request
        .external_refs
        .push(task_runtime_core::records::task_run::ExternalRef {
            kind: "coordinator".into(),
            coordinator_id: Some("local".into()),
            proposal_ref: None,
        });
    request.workflow_id = WORKFLOW.into();
    request.input=serde_json::to_vec(&json!({"catalog_sha256":digest,"allowed_services":["forge"],"workspace_lease_required":true})).unwrap();
    let peer = principal(ISSUER);
    h.runtime.create_task(&peer, request).await.unwrap();
    let r = mcp_grant(approval, unit);
    let grant = h
        .runtime
        .issue_grant(&peer, &task_id(42), r)
        .await
        .unwrap()
        .grant_id;
    h.runtime.start_task(&peer, &task_id(42)).await.unwrap();
    assert!(h
        .runtime
        .mcp_open(&principal(APPROVER), &grant)
        .await
        .is_err());
    let list = h.runtime.mcp_open(&peer, &grant).await.unwrap();
    assert_eq!(list["tools"].as_array().unwrap().len(), 1);
    let handle = list["mcp_channel_handle"].as_str().unwrap().to_owned();
    FixtureMcp {
        h,
        adapter,
        handle,
        grant,
    }
}
fn mcp_grant(approval: bool, unit: Option<&str>) -> task_runtime_runtime::tasks::GrantRequest {
    let mut r = grant_request(42, 1);
    r.org_unit_id = unit.map(str::to_owned);
    r.actions = vec![METHOD.into()];
    r.targets = vec![TARGET_MCP.into()];
    r.audience = ADAPTER.into();
    r.context_limits = vec!["source".into()];
    r.required_approval_class = if approval { "operator_confirm" } else { "none" }.into();
    r.budget_limits = BudgetValues::new(vec![BudgetValue {
        unit: "operations".into(),
        amount: 20,
    }])
    .unwrap();
    r.delegation = Delegation::Bounded {
        max_remaining_depth: 2,
        max_direct_children: 2,
        max_tree_grants: 8,
    };
    r
}
