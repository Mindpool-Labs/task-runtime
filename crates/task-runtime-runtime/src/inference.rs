//! Task-bound inference: one model request made for a running task, with its placement, its
//! budget reservation, and its settlement.

use crate::actions::not_running;
use crate::authority::{entries_of, zero_units};
use crate::error::{error, from_reason};
use crate::governance::{CallClass, Units};
use crate::ids::mint;
use crate::runtime::{chain, principal_actor, Principal, Runtime};
use serde_json::{json, Map, Value};
use task_runtime_adapters::traits::{
    DispatchError, InferenceRequest, Message, PlacementRequest, ResolvedAction,
};
use task_runtime_core::budget::{ReservationRequest, Settlement};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::grant::{BudgetValue, BudgetValues};
use task_runtime_core::records::policy::BudgetMode;
use task_runtime_core::roles::Role;
use task_runtime_core::schema::SchemaVersion;
use task_runtime_core::state::TaskState;
use task_runtime_store::{
    InferenceRequestRow, InferenceState, KeyPart, ObjectKind, ObjectRef, ReservationOwner,
    StoreError, Tx,
};

/// The budget unit of inference: one token, a prompt token or a generated token.
pub(crate) const TOKEN_UNIT: &str = "tokens";

/// The action and the audience that an inference grant names.
const INFERENCE: &str = "inference";

/// The largest integer that the canonical form carries: 2^53 - 1.
const MAX_UNITS: u64 = (1 << 53) - 1;

/// One chat request that the harness sends through the bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeInferenceRequest {
    /// The chat messages, in order. The list is not empty.
    pub messages: Vec<Message>,
    /// The bound on prompt plus generated tokens. It is from 2 to 2^53 - 1.
    pub max_units: u64,
    /// The bound on prompt tokens. It is from 1 to one less than `max_units`.
    pub max_prompt_units: u64,
}

/// The answer to one chat request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceAnswer {
    /// The identifier of the inference request that the answer settled.
    pub inference_id: Id,
    /// The generated text.
    pub text: String,
    /// The prompt tokens that the endpoint reports as used.
    pub prompt_units: u64,
    /// The generated tokens that the endpoint reports as used.
    pub completion_units: u64,
    /// Whether generation stopped at the generated bound.
    pub truncated: bool,
}

/// Returns the prompt digest of the messages: the canonical bytes of the roles and contents, with
/// the domain `task-runtime.inference-prompt`.
pub(crate) fn prompt_digest(messages: &[Message]) -> Result<Digest, RuntimeError> {
    let list: Vec<Value> = messages
        .iter()
        .map(|message| json!({"role": message.role.as_str(), "content": message.content}))
        .collect();
    let value = json!({"domain": "task-runtime.inference-prompt", "messages": list});
    canonical::bytes(&value)
        .map(|bytes| Digest::sha256(&bytes))
        .map_err(from_reason)
}

/// Refuses a request whose messages are empty or whose bounds are outside the contract.
fn check_bounds(request: &BridgeInferenceRequest) -> Result<(), RuntimeError> {
    let valid = !request.messages.is_empty()
        && (2..=MAX_UNITS).contains(&request.max_units)
        && (1..request.max_units).contains(&request.max_prompt_units);
    if valid {
        Ok(())
    } else {
        Err(error(
            ReasonCode::InputAmbiguous,
            "the inference bounds are not valid",
        ))
    }
}

/// Refuses a request whose prompt estimate is above its bound. The estimate is the UTF-8 byte
/// count of the messages, plus the overhead of each message and of the reply. One token covers at
/// least one byte of text, so the estimate bounds the prompt tokens that the endpoint reports.
fn check_prompt_bound(
    overhead_units: u64,
    request: &BridgeInferenceRequest,
) -> Result<(), RuntimeError> {
    let text = request.messages.iter().fold(0u64, |total, message| {
        total.saturating_add(message.content.len() as u64)
    });
    let frames = (request.messages.len() as u64).saturating_add(1);
    let estimate = text.saturating_add(overhead_units.saturating_mul(frames));
    if estimate <= request.max_prompt_units {
        Ok(())
    } else {
        Err(error(
            ReasonCode::BudgetUnavailable,
            "the prompt is longer than its bound",
        ))
    }
}

/// Returns the settlement that charges the tokens and names every other unit at zero.
fn settlement_of(zeros: &[BudgetValue], tokens: u64) -> Result<Settlement, RuntimeError> {
    let entries = zeros
        .iter()
        .map(|entry| BudgetValue {
            unit: entry.unit.clone(),
            amount: if entry.unit == TOKEN_UNIT { tokens } else { 0 },
        })
        .collect();
    Ok(Settlement::Known(
        BudgetValues::new(entries).map_err(from_reason)?,
    ))
}

/// The identifiers and the actor that one settlement writes.
struct Settling<'a> {
    /// The time of the request, for a record written while the clock refuses its reading.
    fallback: task_runtime_core::instant::Instant,
    actor: &'a str,
    org_id: &'a Id,
    grant_id: &'a Id,
    inference_id: &'a Id,
    reservation_id: &'a Id,
}

fn one_key(kind: ObjectKind, key: &Id) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(kind, vec![KeyPart::Text(key.as_str().to_owned())])
}

/// Returns the object of a budget ledger, keyed by its organization and grant.
fn ledger_object(org_id: &Id, grant_id: &Id) -> Result<ObjectRef, StoreError> {
    ObjectRef::new(
        ObjectKind::Ledgers,
        vec![
            KeyPart::Text(org_id.as_str().to_owned()),
            KeyPart::Text(grant_id.as_str().to_owned()),
        ],
    )
}

impl Runtime {
    /// Makes one chat request for a task that runs at the given epoch.
    ///
    /// The bounds are checked first, then the prompt estimate: the UTF-8 bytes of the messages, plus
    /// `inference_message_overhead_units` for each message and once for the reply. A prompt whose
    /// estimate is above `max_prompt_units` is refused with `BUDGET_UNAVAILABLE` before any
    /// reservation. The placement decides the endpoint and the model, and a grant
    /// of the task must cover the inference of that endpoint. One transaction then stores the
    /// placement and the inference request, and reserves its tokens. The credential is read after
    /// that transaction, and the request is sent. A completed request settles the units it
    /// reports. A request that the adapter did not send, or that the target refused, settles
    /// nothing. A transport failure or a timeout leaves the reservation held and the request
    /// unknown, and the caller gets `OUTCOME_UNKNOWN`.
    pub async fn request_inference(
        &self,
        task_id: &Id,
        run_epoch: u64,
        request: BridgeInferenceRequest,
    ) -> Result<InferenceAnswer, RuntimeError> {
        self.model_proxy(task_id, run_epoch, request, CallClass::Primary)
            .await
    }

    pub(crate) async fn model_proxy(
        &self,
        task_id: &Id,
        run_epoch: u64,
        request: BridgeInferenceRequest,
        class: CallClass<'_>,
    ) -> Result<InferenceAnswer, RuntimeError> {
        self.bound_model_proxy(task_id, run_epoch, request, class, None)
            .await
    }
    /// Reserve and charge inference to the channel's grant only.
    pub async fn delegated_inference(
        &self,
        channel: &crate::delegation::GrantChannel,
        run_epoch: u64,
        request: BridgeInferenceRequest,
    ) -> Result<InferenceAnswer, RuntimeError> {
        let g = self.pinned(channel)?;
        self.bound_model_proxy(
            &g.task_id,
            run_epoch,
            request,
            CallClass::Primary,
            Some(channel),
        )
        .await
    }
    pub(crate) async fn bound_model_proxy(
        &self,
        task_id: &Id,
        run_epoch: u64,
        request: BridgeInferenceRequest,
        class: CallClass<'_>,
        channel: Option<&crate::delegation::GrantChannel>,
    ) -> Result<InferenceAnswer, RuntimeError> {
        self.dispatch_open()?;
        let governed = self.governed(task_id, run_epoch)?;
        let _compaction = if matches!(class, CallClass::Compaction) {
            Some(
                self.run_lock(task_id, 2)
                    .try_lock_owned()
                    .map_err(|_| from_reason(ReasonCode::CompactionDenied))?,
            )
        } else {
            None
        };
        let prefix_guard = if governed && matches!(class, CallClass::Primary) {
            Some(self.run_lock(task_id, 1).lock_owned().await)
        } else {
            None
        };
        self.refuse_while_restoring()?;
        let task = self.load_task(task_id)?;
        self.read(|tx| tx.require_task_execution(&task.task_id))?;
        if task.state != TaskState::Running || task.run_epoch != run_epoch {
            return Err(not_running(&task));
        }
        check_bounds(&request)?;
        check_prompt_bound(self.inner.config.inference_message_overhead_units, &request)?;
        let inference_id = mint("inf").map_err(from_reason)?;
        let reading = self.time()?;
        let now = reading.instant;
        self.require_live_lease(&task, &reading)?;
        let placement = self
            .model_placement(
                PlacementRequest {
                    placement_ref_id: mint("plc").map_err(from_reason)?,
                    task_id: task_id.clone(),
                    action_or_inference_id: inference_id.clone(),
                    now,
                },
                &request,
                run_epoch,
                class,
            )
            .await?;
        let model_ref = placement
            .model_ref
            .clone()
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the placement names no model"))?;

        if matches!(class, CallClass::Compaction)
            && (placement.estimate.as_value()["tier"] != "owned"
                || self
                    .inner
                    .adapters
                    .placement
                    .supply_tier(&placement.endpoint_ref, &model_ref)
                    != Some(task_runtime_adapters::traits::SupplyTier::Owned))
        {
            return Err(from_reason(ReasonCode::CompactionDenied));
        }
        let policy = self
            .inner
            .adapters
            .policy
            .current(&task.org_id)
            .await
            .map_err(from_reason)?;
        let revocation_version = self
            .inner
            .adapters
            .revocation
            .version(&task.org_id)
            .await
            .map_err(from_reason)?;
        let resolved = ResolvedAction {
            method: INFERENCE.to_owned(),
            normalized_target: placement.endpoint_ref.clone(),
            parameters: Map::new(),
            display_safe: true,
            action_schema_version: SchemaVersion { major: 1, minor: 0 },
        };
        let grant = self
            .select_grant(
                channel,
                &task,
                INFERENCE,
                &resolved,
                &policy,
                revocation_version,
                now,
            )
            .await?;

        let generation = self.imported_generation(&task, Some(grant.root_id()), None)?;
        if grant.bounded_tree() {
            self.check_context_classes(&task, &grant)?;
            if grant.delegated_approval().map_err(from_reason)?
                != task_runtime_core::records::grant::DelegatedApproval::None
            {
                return Err(from_reason(ReasonCode::ApprovalRequired));
            }
        }
        let zeros = zero_units(&grant)?;
        let mut reserved = zeros.clone();
        reserved
            .iter_mut()
            .find(|entry| entry.unit == TOKEN_UNIT)
            .ok_or_else(|| from_reason(ReasonCode::BudgetUnavailable))?
            .amount = request.max_units;
        let reservation_request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: BudgetValues::new(reserved).map_err(from_reason)?,
            enforceable_bound: true,
            estimate_opted_in: false,
        };

        let digest = prompt_digest(&request.messages)?;
        let reservation_id = mint("rsv").map_err(from_reason)?;
        let row = InferenceRequestRow {
            inference_id: inference_id.clone(),
            org_id: task.org_id.clone(),
            task_id: task.task_id.clone(),
            run_epoch,
            subject: grant.subject.clone(),
            placement_ref_id: placement.placement_ref_id.clone(),
            model_ref: model_ref.clone(),
            endpoint_ref: placement.endpoint_ref.clone(),
            context_digest: digest.clone(),
            max_units: request.max_units,
            grant_id: grant.grant_id.clone(),
            grant_version: grant.grant_version,
            reservation_id: reservation_id.clone(),
            state: InferenceState::Reserved,
            created_at: now,
            settled_at: None,
        };
        let actor = format!("bridge:{}", task.task_id.as_str());
        let owner = ReservationOwner::Inference {
            inference_id: inference_id.clone(),
        };
        let requested = json!({
            "context_digest": digest.to_string(),
            "max_units": request.max_units,
            "max_prompt_units": request.max_prompt_units,
        });
        let admission = self.handoff(task_id).lock_owned().await;
        self.admit_grant(&grant).await?;
        self.immediate(|tx| {
            tx.require_task_execution(&task.task_id)?;
            tx.insert_placement(&placement)?;
            chain(
                tx,
                "placement.recorded",
                one_key(ObjectKind::Placements, &placement.placement_ref_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            tx.insert_inference(&row)?;
            tx.reserve_at(&owner, &reservation_id, &reservation_request, Some(now))?;
            chain(
                tx,
                "reservation.inserted",
                one_key(ObjectKind::Reservations, &reservation_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            chain(
                tx,
                "ledger.updated",
                ledger_object(&task.org_id, &grant.grant_id)?,
                &actor,
                None,
                now,
                None,
            )?;
            chain(
                tx,
                "inference.requested",
                one_key(ObjectKind::InferenceRequests, &inference_id)?,
                &actor,
                None,
                now,
                Some(requested),
            )
        })?;

        drop(admission);
        let settling = Settling {
            fallback: now,
            actor: &actor,
            org_id: &task.org_id,
            grant_id: &grant.grant_id,
            inference_id: &inference_id,
            reservation_id: &reservation_id,
        };
        let credential = match self
            .inner
            .adapters
            .secrets
            .resolve(&self.inner.config.inference_credential_ref)
            .await
        {
            Ok(credential) => credential,
            Err(refusal) => {
                self.settle_inference(&settling, &zeros, 0, None)?;
                return Err(from_reason(refusal));
            }
        };
        let guard = self.handoff(task_id).lock_owned().await;
        if let Err(e) = self.read(|tx| tx.require_task_execution(&task.task_id)) {
            self.settle_inference(&settling, &zeros, 0, None)?;
            return Err(e);
        }
        if let Err(e) = self.admit_grant(&grant).await {
            self.settle_inference(&settling, &zeros, 0, None)?;
            return Err(e);
        }
        let current = self.load_task(task_id)?;
        if current.run_epoch != run_epoch
            || !current.grant_ids.contains(grant.root_id())
            || self.governed(task_id, run_epoch)? != governed
        {
            self.settle_inference(&settling, &zeros, 0, None)?;
            return Err(from_reason(ReasonCode::GrantRevoked));
        }
        // The lease is checked again just before the send, so a bound that passed while the
        // request waited for its credential stops the send.
        let refusal = match self.time() {
            Ok(reading)
                if reading.instant >= grant.expires_at || reading.instant < grant.not_before =>
            {
                Some(from_reason(ReasonCode::GrantExpired))
            }
            Ok(reading) => self.require_live_lease(&task, &reading).err(),
            Err(failure) => Some(failure),
        };
        if let Some(refusal) = refusal {
            self.settle_inference(&settling, &zeros, 0, None)?;
            return Err(refusal);
        }
        if governed {
            if let Err(e) = self.claim_model(run_epoch, &placement, &request, class) {
                self.settle_inference(&settling, &zeros, 0, None)?;
                return Err(e);
            }
        }
        drop(prefix_guard);
        let chat = InferenceRequest {
            endpoint_ref: placement.endpoint_ref.clone(),
            model_ref,
            messages: request.messages,
            max_units: request.max_units,
            max_prompt_units: request.max_prompt_units,
            context_digest: digest,
        };
        let response = crate::governance::handoff_once(
            self,
            generation,
            guard,
            self.inner.adapters.inference.complete(&chat, &credential),
        )
        .await
        .unwrap_or_else(|reason| Err(DispatchError::NotSent(reason)));
        match response {
            Ok(result) if !grant.bounded_tree() || result.units_used() <= chat.max_units => {
                let units = result.units_used();
                let details = json!({
                    "response_digest": result.response_digest.to_string(),
                    "units_used": units,
                });
                self.settle_inference(&settling, &zeros, units, Some(details))?;
                Ok(InferenceAnswer {
                    inference_id,
                    text: result.text,
                    prompt_units: result.prompt_units,
                    completion_units: result.completion_units,
                    truncated: result.truncated,
                })
            }
            Err(DispatchError::NotSent(reason)) => {
                self.settle_inference(&settling, &zeros, 0, None)?;
                Err(from_reason(reason))
            }
            Err(DispatchError::Rejected {
                reason,
                response_digest,
            }) => {
                let details = json!({"response_digest": response_digest.to_string()});
                self.settle_inference(&settling, &zeros, 0, Some(details))?;
                Err(from_reason(reason))
            }
            Ok(_) | Err(DispatchError::Transport | DispatchError::Timeout) => {
                let now = self.time_or(now);
                self.immediate(|tx| {
                    tx.mark_inference_unknown(&inference_id, 0)?;
                    chain(
                        tx,
                        "inference.unknown",
                        one_key(ObjectKind::InferenceRequests, &inference_id)?,
                        &actor,
                        Some("OUTCOME_UNKNOWN"),
                        now,
                        None,
                    )
                })?;
                Err(from_reason(ReasonCode::OutcomeUnknown))
            }
        }
    }

    /// Settles a reservation with the tokens that a request used, and every other unit at zero, in
    /// one transaction. The evidence entries name the reservation, the ledger, and the request.
    fn settle_inference(
        &self,
        settling: &Settling<'_>,
        zeros: &[BudgetValue],
        tokens: u64,
        details: Option<Value>,
    ) -> Result<(), RuntimeError> {
        let settlement = settlement_of(zeros, tokens)?;
        let now = self.time_or(settling.fallback);
        self.immediate(|tx| {
            let (row, _) = tx
                .get_inference(settling.inference_id)?
                .ok_or(ReasonCode::InputAmbiguous)?;
            crate::governance::settle_bound(
                tx,
                &row.task_id,
                row.run_epoch,
                settling.inference_id.as_str(),
                Units {
                    operations: u64::from(details.is_some()),
                    tokens,
                },
                now,
                (details.is_none() && tokens==0).then(||("governance.model",json!({
                    "call_id":row.inference_id,"endpoint":row.endpoint_ref,"model":row.model_ref,"not_sent":true
                }))),
            )?;
            tx.settle(settling.reservation_id, &settlement, now)?;
            chain_settlement(tx, settling, now, details)
        })
    }

    /// Settles an inference request that is `unknown`, with the amount that a reconciler
    /// established.
    ///
    /// A known settlement must name every unit that the request reserved. It settles through the
    /// reservation, and the request becomes `settled`. An unknown settlement settles nothing, so
    /// it is refused, and so is a request that is missing or not `unknown`. The caller must be a
    /// reconciler of the organization of the request. The evidence entries name the caller as
    /// their actor.
    pub async fn settle_unknown_inference(
        &self,
        principal: &Principal,
        inference_id: &Id,
        settlement: Settlement,
    ) -> Result<(), RuntimeError> {
        self.refuse_while_restoring()?;
        self.map_peer(principal, Role::Reconciler).await?;
        let (row, _) = self
            .read(|tx| tx.get_inference(inference_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the request is not stored"))?;
        self.authorize(principal, Role::Reconciler, &row.org_id)
            .await?;
        if row.state != InferenceState::Unknown {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the request is not unknown",
            ));
        }
        let Settlement::Known(given) = &settlement else {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "an unknown settlement settles nothing",
            ));
        };
        let reserved = self
            .read(|tx| tx.get_reservation(&row.reservation_id))?
            .ok_or_else(|| error(ReasonCode::InputAmbiguous, "the reservation is not stored"))?;
        let named = entries_of(given)?;
        let missing = entries_of(&reserved.reservation.values)?
            .iter()
            .any(|unit| !named.iter().any(|entry| entry.unit == unit.unit));
        if missing {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the settlement does not name every reserved unit",
            ));
        }
        let actor = principal_actor(principal);
        let settling = Settling {
            fallback: row.created_at,
            actor: &actor,
            org_id: &row.org_id,
            grant_id: &row.grant_id,
            inference_id: &row.inference_id,
            reservation_id: &row.reservation_id,
        };
        let now = self.time_or(settling.fallback);
        self.immediate(|tx| {
            let (stored, _) = tx
                .get_inference(inference_id)?
                .ok_or(StoreError::Reason(ReasonCode::InputAmbiguous))?;
            if stored.state != InferenceState::Unknown {
                return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
            }
            let tokens = named
                .iter()
                .find(|e| e.unit == TOKEN_UNIT)
                .ok_or(ReasonCode::InputAmbiguous)?
                .amount;
            crate::governance::settle_bound(
                tx,
                &row.task_id,
                row.run_epoch,
                inference_id.as_str(),
                Units {
                    operations: 1,
                    tokens,
                },
                now,
                None,
            )?;
            tx.settle(&row.reservation_id, &settlement, now)?;
            chain_settlement(tx, &settling, now, None)
        })
    }
}

/// Writes the evidence entries of a settlement: the reservation, the ledger, and the request.
fn chain_settlement(
    tx: &mut Tx<'_>,
    settling: &Settling<'_>,
    now: Instant,
    details: Option<Value>,
) -> Result<(), StoreError> {
    chain(
        tx,
        "reservation.updated",
        one_key(ObjectKind::Reservations, settling.reservation_id)?,
        settling.actor,
        None,
        now,
        None,
    )?;
    chain(
        tx,
        "ledger.updated",
        ledger_object(settling.org_id, settling.grant_id)?,
        settling.actor,
        None,
        now,
        None,
    )?;
    chain(
        tx,
        "inference.settled",
        one_key(ObjectKind::InferenceRequests, settling.inference_id)?,
        settling.actor,
        None,
        now,
        details,
    )
}
