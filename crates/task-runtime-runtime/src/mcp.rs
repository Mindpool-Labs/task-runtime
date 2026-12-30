//! Host-owned MCP channels and the broker handoff.
use crate::{
    delegation::GrantChannel,
    error::from_reason,
    ids::nonce,
    runtime::{Principal, Runtime},
};
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::poll_fn,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};
use task_runtime_adapters::reference::target_mcp::{
    self as wire, McpOperationKind, McpToolAction, Params,
};
use task_runtime_core::{
    digest::Digest,
    error::RuntimeError,
    ids::Id,
    mcp::{self, CallBinding, McpCallEvidence, ADAPTER, WORKFLOW},
    reason::ReasonCode::{self, *},
    records::{
        action_intent::{ActionIntent, ActionState},
        grant::AuthorityGrant,
        task_run::TaskRun,
    },
    state::TaskState,
    strict_json::{self, StrictMode},
};
use tokio::{io::AsyncWriteExt, sync::watch, time::Instant};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, RuntimeError>;
fn denied() -> RuntimeError {
    from_reason(GrantMissing)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    catalog_sha256: Digest,
    pub allowed_services: Vec<String>,
    workspace_lease_required: bool,
}
struct Channel {
    grant: GrantChannel,
    task: Id,
    epoch: u64,
    uid: u32,
    generation: String,
    path: Vec<Id>,
    cancel: watch::Sender<bool>,
    serial: Arc<tokio::sync::Mutex<()>>,
}
pub(crate) struct Gateway {
    key: LessSafeKey,
    channels: Mutex<BTreeMap<String, Arc<Channel>>>,
}
impl Gateway {
    pub fn new() -> Result<Self> {
        let key = Zeroizing::new(rand::random::<[u8; 32]>());
        Ok(Self {
            key: LessSafeKey::new(
                UnboundKey::new(&aead::AES_256_GCM, key.as_ref()).map_err(|_| denied())?,
            ),
            channels: Mutex::new(BTreeMap::new()),
        })
    }
    fn retire(&self, mut predicate: impl FnMut(&Channel) -> bool) {
        self.channels.lock().unwrap().retain(|_, c| {
            if predicate(c) {
                c.cancel.send_replace(true);
                false
            } else {
                true
            }
        })
    }
    pub fn end_run(&self, task: &Id, epoch: u64) {
        self.retire(|c| c.task == *task && c.epoch == epoch)
    }
    pub fn revoke_task(&self, task: &Id) {
        self.retire(|c| c.task == *task)
    }
    pub fn revoke(&self, id: &Id) {
        self.retire(|c| c.path.contains(id))
    }
    pub fn active(&self, generation: &str) -> bool {
        self.channels
            .lock()
            .unwrap()
            .values()
            .any(|c| c.generation == generation)
    }
    fn find(&self, p: &Principal, h: &str) -> Result<Arc<Channel>> {
        self.channels
            .lock()
            .unwrap()
            .get(h)
            .filter(|c| c.uid == p.uid)
            .cloned()
            .ok_or_else(denied)
    }
}
pub(crate) struct Proposal {
    pub binding: CallBinding,
    args: Vec<u8>,
    pub(crate) generation: String,
}
fn aad(id: &Id, generation: &str, binding: &Digest) -> Vec<u8> {
    format!("{id}:{generation}:{binding}").into_bytes()
}
impl Proposal {
    pub fn seal(self, g: &Gateway, id: &Id) -> Result<(McpCallEvidence, Vec<u8>)> {
        let iv = rand::random::<[u8; 12]>();
        let mut data = self.args;
        g.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(aad(
                    id,
                    &self.generation,
                    &self.binding.digest().map_err(from_reason)?,
                )),
                &mut data,
            )
            .map_err(|_| denied())?;
        data.extend_from_slice(&iv);
        Ok((
            McpCallEvidence {
                version: "v1".into(),
                attempt_id: id.clone(),
                binding: self.binding,
            },
            data,
        ))
    }
}
pub(crate) struct Call {
    channel: Arc<Channel>,
    admission: Option<tokio::sync::OwnedMutexGuard<()>>,
    deadline: Instant,
    pub sent: bool,
    result: Option<Value>,
}
impl Call {
    pub(crate) fn retired(&self) -> bool {
        *self.channel.cancel.borrow()
    }
}
impl Runtime {
    // Only the signed catalog can exempt a tool from side-effect approval.
    pub(crate) fn read_only_mcp(&self, adapter: &str, params: &Value) -> bool {
        if adapter != ADAPTER {
            return false;
        }
        let (Some(service), Some(tool)) = (params["service"].as_str(), params["tool"].as_str())
        else {
            return false;
        };
        self.catalog()
            .ok()
            .and_then(|c| c.server(service).ok())
            .and_then(|s| s.allowed_tools.get(tool))
            .is_some_and(|p| p.kind == McpOperationKind::ReadOnly)
    }

    pub(crate) fn record_mcp_output(
        &self,
        tx: &mut task_runtime_store::Tx<'_>,
        a: &ActionIntent,
        digest: &Digest,
    ) -> std::result::Result<crate::TaintMutationOutcome, task_runtime_store::StoreError> {
        tx.record_task_taint(
            &neuronedge_os_types::TenantId::parse(a.org_id.as_str())
                .map_err(|_| AuthorityDenied)?,
            &neuronedge_os_types::TaskId::parse(a.task_id.as_str()).map_err(|_| AuthorityDenied)?,
            neuronedge_os_types::TaintClass::UntrustedToolOutput,
            &digest.to_string(),
            self.defense_time()?,
        )
    }
    fn catalog(&self) -> Result<&McpToolAction> {
        self.inner
            .adapters
            .actions
            .get(ADAPTER)
            .and_then(|a| a.mcp())
            .ok_or_else(denied)
    }
    pub(crate) fn parse_mcp(&self, b: &[u8]) -> Result<Input> {
        if b.len() > 8192 {
            return Err(from_reason(InputAmbiguous));
        }
        let i: Input = strict_json::from_slice(b, StrictMode::NoFloats).map_err(from_reason)?;
        let catalog = self.catalog()?;
        let mut seen = BTreeSet::new();
        if i.catalog_sha256 != *catalog.digest()
            || !i.workspace_lease_required
            || !(1..=64).contains(&i.allowed_services.len())
            || i.allowed_services
                .iter()
                .any(|s| !seen.insert(s) || catalog.server(s).is_err())
        {
            return Err(denied());
        }
        Ok(i)
    }
    pub(crate) fn mcp_input(&self, t: &TaskRun) -> Result<Input> {
        if t.workflow_id != WORKFLOW {
            return Err(denied());
        }
        let i = self
            .parse_mcp(&crate::files::read(&self.input_path(&t.task_id)).map_err(from_reason)?)?;
        if crate::tasks::input_digest(&i).map_err(from_reason)? != t.input_digest {
            return Err(denied());
        }
        Ok(i)
    }
    pub(crate) fn operation_units(&self, adapter: &str, v: &Value) -> Result<u64> {
        if adapter != ADAPTER {
            return Ok(1);
        }
        let p: Params = serde_json::from_value(v.clone()).map_err(|_| denied())?;
        Ok(p.budget_units)
    }
    /// Bind an issuer to the selected root or child grant.
    pub async fn mcp_open(&self, p: &Principal, id: &Id) -> Result<Value> {
        self.mcp_open_for(p, id, None).await
    }
    /// An authorized issuer may select a separate channel holder.
    pub async fn mcp_open_for(
        &self,
        p: &Principal,
        id: &Id,
        holder_uid: Option<u32>,
    ) -> Result<Value> {
        self.refuse_while_restoring()?;
        let g = self.load_grant(id)?;
        self.authorize(p, task_runtime_core::roles::Role::Issuer, &g.org_id)
            .await?;
        if !g.bounded_tree() {
            return Err(denied());
        }
        self.open_mcp(holder_uid.unwrap_or(p.uid), &self.channel_for(&g))
            .await
    }
    /// Read the tools without a handoff, rotation or revocation synchronization.
    pub fn mcp_list(&self, p: &Principal, h: &str) -> Result<Value> {
        let c = self.inner.gateway.find(p, h)?;
        let g = self.pinned(&c.grant)?;
        let t = self.load_task(&c.task)?;
        let now = self.time()?;
        self.read(|tx| tx.check_lineage(&g))?;
        self.require_live_lease(&t, &now)?;
        if t.run_epoch != c.epoch
            || t.cancel_requested_at.is_some()
            || !t.grant_ids.contains(g.root_id())
            || now.instant < g.not_before
            || now.instant >= g.expires_at
            || *c.cancel.borrow()
        {
            return Err(denied());
        }
        Ok(json!({"tools":self.channel_tools(&g,&t)?}))
    }
    // Caller owns the task handoff lock. Never transfer pending authority to another generation.
    fn retire_unsent(&self, t: &TaskRun, g: &Id) -> Result<()> {
        if let Some(id) = &t.active_action_id {
            let a = self.read(|tx| tx.get_action(id))?.ok_or_else(denied)?;
            if a.grant_ref.id == *g
                && a.adapter_id == ADAPTER
                && matches!(a.state, ActionState::ApprovalPending | ActionState::Ready)
            {
                self.close_unsent_attempt(crate::runtime::RUNTIME_ACTOR, t, self.time()?.instant)?;
            }
        }
        Ok(())
    }
    fn channel_tools(&self, g: &AuthorityGrant, t: &TaskRun) -> Result<Vec<Value>> {
        let mut tools = vec![];
        for service in self.mcp_input(t)?.allowed_services {
            let s = self.catalog()?.server(&service).map_err(from_reason)?;
            for (name, tool) in &s.allowed_tools {
                if g.actions
                    .contains(&format!("mcp.{service}.{}", tool.operation))
                    && g.targets
                        .iter()
                        .any(|v| v.starts_with(&format!("mcp:v1:{service}:{}:", tool.operation)))
                {
                    tools.push(
                        json!({"service":service,"tool":name,"descriptor":tool.tool_descriptor}),
                    );
                }
            }
        }
        Ok(tools)
    }
    /// Bind a host-issued capability to a peer UID. Rotation cancels the previous generation.
    async fn open_mcp(&self, uid: u32, grant: &GrantChannel) -> Result<Value> {
        let g = self.pinned(grant)?;
        let _guard = self.handoff(&g.task_id).lock_owned().await;
        self.read(|tx| tx.require_task_execution(&g.task_id))?;
        self.admit_grant(&g).await?;
        let t = self.load_task(&g.task_id)?;
        if g.schema_version.major != 2
            || g.schema_version.minor != 0
            || g.audience != ADAPTER
            || !matches!(t.state, TaskState::Running | TaskState::PausedApproval)
        {
            return Err(denied());
        }
        self.require_live_lease(&t, &self.time()?)?;
        let tools = self.channel_tools(&g, &t)?;
        self.retire_unsent(&t, &g.grant_id)?;
        let h = nonce();
        let c = Arc::new(Channel {
            grant: grant.clone(),
            task: g.task_id.clone(),
            epoch: t.run_epoch,
            uid,
            generation: nonce(),
            path: g.effective_lineage_path(),
            cancel: watch::channel(false).0,
            serial: Arc::default(),
        });
        self.inner.gateway.retire(|old| {
            old.task == g.task_id && (old.epoch != t.run_epoch || old.grant.grant_id == g.grant_id)
        });
        self.inner
            .gateway
            .channels
            .lock()
            .unwrap()
            .insert(h.clone(), c.clone());
        Ok(json!({"mcp_channel_handle":h,"channel_generation":c.generation,"tools":tools}))
    }
    /// Retire a local handle and interrupt any outstanding call.
    pub async fn mcp_cancel(&self, p: &Principal, h: &str) -> Result<()> {
        let c = self.inner.gateway.find(p, h)?;
        let _guard = self.handoff(&c.task).lock_owned().await;
        if *c.cancel.borrow() {
            return Err(denied());
        }
        self.retire_unsent(&self.load_task(&c.task)?, &c.grant.grant_id)?;
        self.inner
            .gateway
            .retire(|old| old.generation == c.generation);
        Ok(())
    }
    async fn live(&self, c: &Channel) -> Result<AuthorityGrant> {
        self.read(|tx| tx.require_task_execution(&c.task))?;
        if *c.cancel.borrow() {
            return Err(from_reason(GrantRevoked));
        }
        let g = self.pinned(&c.grant)?;
        self.admit_grant(&g).await?;
        let t = self.load_task(&c.task)?;
        if !self.inner.gateway.active(&c.generation)
            || t.run_epoch != c.epoch
            || t.cancel_requested_at.is_some()
            || g.task_id != c.task
            || !t.grant_ids.contains(g.root_id())
        {
            return Err(denied());
        }
        self.require_live_lease(&t, &self.time()?)?;
        Ok(g)
    }
    /// Propose or resume the exact call bound to this channel.
    pub async fn mcp_call(
        &self,
        p: &Principal,
        h: &str,
        service: &str,
        tool: &str,
        raw: Option<&[u8]>,
    ) -> Result<Value> {
        let c = self.inner.gateway.find(p, h)?;
        let admission = c.serial.clone().lock_owned().await;
        let g = {
            let _lock = self.handoff(&c.task).lock_owned().await;
            self.live(&c).await?
        };
        let catalog = self.catalog()?;
        let s = catalog.server(service).map_err(from_reason)?;
        let policy = s.allowed_tools.get(tool).ok_or_else(denied)?;
        let args = mcp::arguments(raw).map_err(from_reason)?;
        let hash = Digest::sha256(&args);
        let target = s
            .target(tool, &serde_json::from_slice(&args).map_err(|_| denied())?)
            .map_err(from_reason)?;
        let existing = self
            .read(|tx| tx.list_actions(&c.task))?
            .into_iter()
            .find(|a| {
                let v = a.canonical_parameters.as_value();
                a.adapter_id == ADAPTER
                    && a.grant_ref.id == g.grant_id
                    && a.run_epoch == c.epoch
                    && v["service"] == service
                    && v["tool"] == tool
                    && v["args_sha256"] == hash.to_string()
                    && match a.state {
                        ActionState::Proposed
                        | ActionState::ApprovalPending
                        | ActionState::Ready
                        | ActionState::IntentRecorded
                        | ActionState::Dispatching
                        | ActionState::Acknowledged
                        | ActionState::ReconcileNeeded => true,
                        ActionState::Succeeded | ActionState::Failed => {
                            policy.kind == McpOperationKind::SideEffect
                        }
                        _ => false,
                    }
            });
        let a = if let Some(a) = existing {
            a
        } else {
            let binding = CallBinding {
                domain: "task-runtime.mcp-call.v1".into(),
                grant_version: "2.0".into(),
                grant_id: g.grant_id,
                grant_digest: g.grant_digest,
                org_id: g.org_id,
                task_id: c.task.clone(),
                run_epoch: c.epoch,
                caller: g.subject,
                destination_service: service.into(),
                tool_name: tool.into(),
                operation: policy.operation.clone(),
                normalized_target: target.clone(),
                endpoint_url: s.endpoint.url(),
                credential_ref: s.auth_mode.reference().map(str::to_owned),
                catalog_sha256: catalog.digest().clone(),
                tool_descriptor_sha256: policy.tool_descriptor_sha256.clone(),
                args_sha256: hash.clone(),
                approval_nonce: nonce(),
            };
            let params = Params {
                budget_units: policy.budget_units,
                service: service.into(),
                tool: tool.into(),
                target,
                args_sha256: hash,
                binding_digest: binding.digest().map_err(from_reason)?,
            };
            self.propose_bound(
                &c.task,
                c.epoch,
                json!(params),
                ADAPTER,
                &nonce(),
                Some(&c.grant),
                Some(Proposal {
                    binding,
                    args,
                    generation: c.generation.clone(),
                }),
            )
            .await?
        };
        if a.state != ActionState::Ready {
            return Ok(json!({"action_id":a.action_id,"attempt_id":a.attempt_id,"state":a.state}));
        }
        let mut call = Call {
            channel: c.clone(),
            admission: Some(admission),
            deadline: Instant::now(),
            sent: false,
            result: None,
        };
        let receipt = self
            .dispatch_bound(&c.task, &a.action_id, Some(&mut call))
            .await?;
        let _guard = self.handoff(&c.task).lock_owned().await;
        if receipt.outcome_state
            != task_runtime_core::records::action_receipt::OutcomeState::Succeeded
            || self.live(&c).await.is_err()
        {
            call.result = None
        }
        Ok(
            json!({"action_id":a.action_id,"attempt_id":a.attempt_id,"outcome":receipt.outcome_state,"result":call.result}),
        )
    }
    pub(crate) fn arm_mcp(&self, a: &ActionIntent, c: &mut Call) -> Result<()> {
        let g = self.pinned(&c.channel.grant)?;
        let timeout = self
            .catalog()?
            .server(
                a.canonical_parameters.as_value()["service"]
                    .as_str()
                    .ok_or_else(denied)?,
            )
            .map_err(from_reason)?
            .timeout_ms;
        let ms = timeout.min(
            g.expires_at
                .unix_ms()
                .saturating_sub(self.time()?.instant.unix_ms()),
        );
        if ms == 0 {
            return Err(from_reason(GrantExpired));
        }
        c.deadline = Instant::now() + Duration::from_millis(ms);
        Ok(())
    }
    pub(crate) async fn send_mcp(
        &self,
        a: &ActionIntent,
        c: &mut Call,
        permit: crate::ledger::SendPermit,
    ) -> std::result::Result<wire::Response, ReasonCode> {
        // Dispatching is durable now. A concurrent duplicate can observe it
        // without waiting for the remote response and starting a second read.
        drop(c.admission.take());
        let mut stop = c.channel.cancel.subscribe();
        let deadline = c.deadline;
        let outcome = tokio::select! {biased;
        _=stop.wait_for(|b|*b)=>Err(GrantRevoked),
        _=tokio::time::sleep_until(deadline)=>Err(GrantExpired),
        r=self.exchange_mcp(a,c,permit)=>r.map_err(|e|e.reason_code)
        }?;
        c.result = Some(outcome.result.clone());
        Ok(outcome)
    }
    fn decrypt_arguments(
        &self,
        a: &ActionIntent,
        p: &Params,
        generation: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut data = Zeroizing::new(self.read(|tx| tx.mcp_args(&a.attempt_id, &p.args_sha256))?);
        let n = data.len().checked_sub(12).ok_or_else(denied)?;
        let iv = Nonce::try_assume_unique_for_key(&data[n..]).map_err(|_| denied())?;
        let args = self
            .inner
            .gateway
            .key
            .open_in_place(
                iv,
                Aad::from(aad(&a.attempt_id, generation, &p.binding_digest)),
                &mut data[..n],
            )
            .map_err(|_| denied())?;
        if Digest::sha256(args) != p.args_sha256
            || mcp::arguments(Some(args)).map_err(from_reason)? != args
        {
            return Err(denied());
        }
        let len = args.len();
        data.truncate(len);
        Ok(data)
    }
    pub(crate) fn approval_mcp(
        &self,
        a: &ActionIntent,
    ) -> Result<Option<serde_json::Map<String, Value>>> {
        if a.adapter_id != ADAPTER {
            return Ok(None);
        }
        let p: Params = serde_json::from_value(a.canonical_parameters.as_value().clone())
            .map_err(|_| denied())?;
        let generation = self
            .inner
            .gateway
            .channels
            .lock()
            .unwrap()
            .values()
            .find(|c| {
                c.task == a.task_id && c.epoch == a.run_epoch && c.grant.grant_id == a.grant_ref.id
            })
            .map(|c| c.generation.clone())
            .ok_or_else(denied)?;
        let args = self.decrypt_arguments(a, &p, &generation)?;
        let mut details = json!(p).as_object().unwrap().clone();
        details.insert(
            "arguments".into(),
            serde_json::from_slice(&args).map_err(|_| denied())?,
        );
        Ok(Some(details))
    }
    async fn exchange_mcp(
        &self,
        a: &ActionIntent,
        c: &mut Call,
        permit: crate::ledger::SendPermit,
    ) -> Result<wire::Response> {
        let p: Params = serde_json::from_value(a.canonical_parameters.as_value().clone())
            .map_err(|_| denied())?;
        let s = self.catalog()?.server(&p.service).map_err(from_reason)?;
        let policy = s.allowed_tools.get(&p.tool).ok_or_else(denied)?;
        let decrypted = self.decrypt_arguments(a, &p, &c.channel.generation)?;
        let args = decrypted.as_slice();
        if s.target(
            &p.tool,
            &serde_json::from_slice(args).map_err(|_| denied())?,
        )
        .map_err(from_reason)?
            != a.normalized_target
        {
            return Err(denied());
        }
        let mut stream = self.inner.adapters.actions[ADAPTER]
            .mcp_connect(s)
            .await
            .map_err(from_reason)?;
        permit.check_now(a, self).map_err(from_reason)?;
        let secret = match s.auth_mode.reference() {
            Some(r) => Some(
                self.inner
                    .adapters
                    .secrets
                    .resolve(r)
                    .await
                    .map_err(from_reason)?,
            ),
            None => None,
        };
        let id = nonce();
        let (head, body, echo) =
            wire::request(s, &p.tool, &id, args, secret.as_ref()).map_err(from_reason)?;
        drop(secret);
        let guard = self.handoff(&a.task_id).lock_owned().await;
        let grant = self.live(&c.channel).await?;
        if grant.grant_id != a.grant_ref.id
            || grant.grant_digest != a.grant_ref.digest
            || grant.subject != a.subject
            || self.load_task(&a.task_id)?.state != TaskState::Running
        {
            return Err(denied());
        }
        if self.governed(&a.task_id, a.run_epoch)? {
            self.claim_effect(a)?
        }
        // Serialize each nonblocking first-write attempt with policy changes. A pending
        // write releases the database lock and must pass all checks again on wake.
        let mut permit = Some(permit);
        let written = poll_fn(|cx| {
            self.immediate(|tx| {
                let now = self.time().map_err(|e| e.reason_code)?.instant;
                if Instant::now() >= c.deadline || now >= grant.expires_at {
                    return Err(GrantExpired.into());
                }
                tx.require_task_execution(&a.task_id)?;
                if *c.channel.cancel.borrow() {
                    return Err(GrantRevoked.into());
                }
                crate::defense::Inspection::check(self, tx, a, None)?;
                tx.check_org_handoff(a, now)?;
                permit.as_ref().ok_or(AuthorityDenied)?.check(a, now)?;
                let _fence =
                    self.dispatch_fence(permit.as_ref().ok_or(AuthorityDenied)?.generation)?;
                match Pin::new(&mut *stream).poll_write(cx, head.bytes()) {
                    Poll::Pending => Ok(Poll::Pending),
                    Poll::Ready(Err(_) | Ok(0)) => Err(DependencyUnavailable.into()),
                    Poll::Ready(Ok(n)) => {
                        // A later transaction error cannot undo a successful write.
                        let _consumed = permit.take();
                        c.sent = true;
                        Ok(Poll::Ready(n))
                    }
                }
            })?
            .map(Ok)
        })
        .await?;
        drop(guard);
        stream
            .write_all(&head.bytes()[written..])
            .await
            .map_err(|_| from_reason(OutcomeUnknown))?;
        drop(head);
        stream
            .write_all(&body)
            .await
            .map_err(|_| from_reason(OutcomeUnknown))?;
        stream
            .flush()
            .await
            .map_err(|_| from_reason(OutcomeUnknown))?;
        let response = wire::response(
            stream.as_mut(),
            &id,
            policy.kind,
            echo,
            &p.service,
            a.attempt_id.as_str(),
        )
        .await
        .map_err(from_reason)?;
        let _guard = self.handoff(&a.task_id).lock_owned().await;
        self.live(&c.channel).await?;
        Ok(response)
    }
}
