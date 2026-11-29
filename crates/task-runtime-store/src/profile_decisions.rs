//! Profile decisions: accept or withdraw one execution profile version.
//!
//! The caller decides with the core functions and passes the decision in. The store checks the
//! role of the peer, replays an earlier answer, checks the version, and writes the profile, the
//! acceptance, the evidence, and the idempotent reply in one transaction.
//!
//! The store runs these steps in this order:
//!
//! 0. The scope. The method of the idempotency scope and of the peer must be the method called,
//!    `AcceptExecutionProfile` for [`Store::accept_profile`] and `WithdrawExecutionProfile` for
//!    [`Store::withdraw_profile`], and the principal of the scope must be `uid:<uid>` of the peer.
//!    The `actor` and the idempotency key must each be 1 to 256 bytes. Otherwise the call fails
//!    with `INPUT_AMBIGUOUS` and writes nothing. These checks make a refusal entry always valid.
//! 1. The role. A peer without a role fails with `AUTH_PEER_UNMAPPED`, and any role other than
//!    [`Role::ProfileAdministrator`] fails with `AUTH_ROLE_DENIED`. A refusal commits one
//!    evidence entry of kind `profile.request-denied`, for the object kind `denied_request`, and
//!    writes no other row, not even an idempotency row.
//! 2. The idempotency key. The same key and request digest replay the stored acceptance and write
//!    nothing. The same key with another digest fails with `IDEMPOTENCY_CONFLICT`.
//! 3. The version. The `acceptance_version` of the current acceptance must equal
//!    `expected_version`, with `None` when no acceptance exists, or the call fails with
//!    `STALE_STATE_VERSION`.
//! 4. The fit. [`Store::accept_profile`] takes an `Accepted` or `Rejected` decision.
//!    [`Store::withdraw_profile`] takes a `Withdrawn` or `Rejected` decision and needs a current
//!    acceptance in the `Accepted` state. The decision must name the profile of the request.
//!    Anything else fails with `INPUT_AMBIGUOUS`.
//! 5. The profile row. For an `Accepted` or `Withdrawn` decision, the store inserts the profile
//!    when no row has its identifier and version, and a stored row must hold the same canonical
//!    bytes, or the call fails with `INPUT_AMBIGUOUS`. A `Rejected` decision writes no profile row,
//!    because the profile itself may be the reason for the refusal.
//! 6. The decision. An `Accepted` or `Withdrawn` decision is inserted as an acceptance. A
//!    `Rejected` decision is never stored: its evidence entry has the kind `acceptance.rejected`.
//! 7. The evidence entries, then the idempotent reply: the canonical bytes of the decision.
//!
//! A refusal from any step of the decision is chained. The decision rolls back, and then one
//! evidence entry of kind `profile.request-denied` is committed for the request, with the code as
//! its reason. The call returns the original error. A replay appends nothing.
//!
//! The refusal entry is written in its own transaction. If that transaction fails, the original
//! refusal is still returned and no entry exists. That happens after the bounds of step 0 only
//! when an I/O or SQLite failure occurs, when the call runs inside another transaction closure of
//! the same store on the same thread, or when the chain head cannot be read.
//!
//! # Evidence
//!
//! | row | `kind` |
//! |---|---|
//! | profile, when inserted for an accepted or withdrawn decision | `profile.inserted` |
//! | acceptance | `acceptance.accepted`, `acceptance.withdrawn`, or `acceptance.rejected` |
//! | refused request | `profile.request-denied` |
//!
//! The `actor` of each entry is the request's `actor`, and its `at` is the request's `now`. The
//! `reason` of an acceptance entry is the reason code of the decision. The `details` of an
//! acceptance entry hold `peer_uid`, `role`, `method`, `request_digest`, `prior_acceptance_ref`,
//! `new_acceptance_ref`, `decision`, `reason_code`, and `trust_source_version`. A reference has
//! the form `<id>@<version>#<hex>`, or is `null`. The `details` of a refusal hold `peer_uid`,
//! `role`, and `method`.

use crate::evidence::{EvidenceEntry, KeyPart, ObjectKind, ObjectRef};
use crate::idempotency::{idempotency_check, IdempotencyDecision, IdempotencyScope};
use crate::records::ambiguous;
use crate::writer::{Store, Tx};
use crate::StoreError;
use serde_json::{json, Value};
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::{record_reference_digest, VersionedDigestRef};
use task_runtime_core::records::BoundedValue;
pub use task_runtime_core::roles::Role;
use task_runtime_core::strict_json::{self, StrictMode};

const ACCEPT: &str = "AcceptExecutionProfile";
const WITHDRAW: &str = "WithdrawExecutionProfile";

/// An authenticated peer of the runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Peer {
    /// The operating system user of the peer.
    pub uid: u32,
    /// The role mapped to the peer, or `None` when no role maps to it.
    pub role: Option<Role>,
    /// The name of the method the peer called.
    pub method: String,
}

/// A request to accept or withdraw one execution profile version.
#[derive(Clone, Debug)]
pub struct DecisionRequest {
    /// The profile the decision is about.
    pub profile: ExecutionAssuranceProfile,
    /// The decision, made by the core functions that decide an acceptance or a withdrawal.
    pub decision: ExecutionProfileAcceptance,
    /// The `acceptance_version` of the current acceptance of this profile version, or `None` when
    /// none exists.
    pub expected_version: Option<u64>,
    /// The caller scope of the idempotency key. The principal is `uid:<uid>`.
    pub scope: IdempotencyScope,
    /// The idempotency key.
    pub key: String,
    /// The digest of the request.
    pub request_digest: Digest,
    /// The peer that made the request.
    pub peer: Peer,
    /// Who acts, 1 to 256 bytes.
    pub actor: String,
    /// The time of the entries.
    pub now: Instant,
}

/// The answer to a decision request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionResult {
    /// The decision: stored when it is `Accepted` or `Withdrawn`, and only chained when it is
    /// `Rejected`.
    pub acceptance: ExecutionProfileAcceptance,
    /// Whether the answer is the stored reply to an earlier request with the same key.
    pub replayed: bool,
}

fn role_refusal(peer: &Peer) -> Option<ReasonCode> {
    match peer.role {
        None => Some(ReasonCode::AuthPeerUnmapped),
        Some(Role::ProfileAdministrator) => None,
        Some(_) => Some(ReasonCode::AuthRoleDenied),
    }
}

fn text(value: &str) -> KeyPart {
    KeyPart::Text(value.to_owned())
}

fn bounded(value: Value) -> Result<BoundedValue, StoreError> {
    BoundedValue::new(value).map_err(|_| ambiguous())
}

fn reference_of(record: &ExecutionProfileAcceptance) -> Result<String, StoreError> {
    Ok(
        VersionedDigestRef::for_record(&record.acceptance_id, record.acceptance_version, record)
            .map_err(StoreError::Reason)?
            .to_ref_string(),
    )
}

/// Records the refusal of a request before it changes any row.
fn deny(tx: &mut Tx<'_>, req: &DecisionRequest, reason: ReasonCode) -> Result<(), StoreError> {
    let object = ObjectRef::new(
        ObjectKind::DeniedRequest,
        vec![
            text(&req.scope.method),
            text(&req.scope.principal),
            text(&req.key),
        ],
    )?;
    tx.evidence_append(&EvidenceEntry {
        kind: "profile.request-denied".to_owned(),
        object,
        object_version: 0,
        object_digest: req.request_digest.clone(),
        actor: req.actor.clone(),
        reason: Some(reason.to_string()),
        at: req.now,
        details: Some(bounded(json!({
            "peer_uid": req.peer.uid,
            "role": req.peer.role.map(Role::as_str),
            "method": req.peer.method,
        }))?),
    })?;
    Ok(())
}

fn append_row(
    tx: &mut Tx<'_>,
    req: &DecisionRequest,
    kind: &str,
    object: ObjectRef,
    reason: Option<ReasonCode>,
    details: Option<BoundedValue>,
) -> Result<(), StoreError> {
    let state = tx.object_state(&object)?.ok_or_else(ambiguous)?;
    tx.evidence_append(&EvidenceEntry {
        kind: kind.to_owned(),
        object,
        object_version: state.version,
        object_digest: state.digest,
        actor: req.actor.clone(),
        reason: reason.map(|reason| reason.to_string()),
        at: req.now,
        details,
    })?;
    Ok(())
}

fn decode_reply(bytes: &[u8]) -> Result<ExecutionProfileAcceptance, StoreError> {
    strict_json::from_slice(bytes, StrictMode::NoFloats).map_err(|_| ambiguous())
}

fn decide(
    tx: &mut Tx<'_>,
    req: &DecisionRequest,
    withdraw: bool,
) -> Result<DecisionResult, StoreError> {
    let stored = tx.idempotency_lookup(&req.scope, &req.key)?;
    match idempotency_check(stored.as_ref(), &req.request_digest) {
        IdempotencyDecision::Replay(bytes) => {
            return Ok(DecisionResult {
                acceptance: decode_reply(&bytes)?,
                replayed: true,
            });
        }
        IdempotencyDecision::Conflict => {
            return Err(StoreError::Reason(ReasonCode::IdempotencyConflict));
        }
        IdempotencyDecision::New => {}
    }

    let profile = &req.profile;
    let decision = &req.decision;
    let current = tx.current_acceptance(&profile.profile_id, &profile.profile_version)?;
    if current.as_ref().map(|current| current.acceptance_version) != req.expected_version {
        return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
    }

    let kind_fits = if withdraw {
        matches!(
            decision.decision,
            AcceptanceDecision::Withdrawn | AcceptanceDecision::Rejected
        ) && current
            .as_ref()
            .is_some_and(|current| current.decision == AcceptanceDecision::Accepted)
    } else {
        matches!(
            decision.decision,
            AcceptanceDecision::Accepted | AcceptanceDecision::Rejected
        )
    };
    let names_profile = decision.execution_profile_ref.id == profile.profile_id
        && decision.execution_profile_ref.version == profile.profile_version
        && decision.execution_profile_ref.digest == profile.profile_digest;
    if !kind_fits || !names_profile {
        return Err(ambiguous());
    }

    // A rejected decision writes no profile row: the profile may be the reason for the refusal,
    // such as one whose digest does not recompute, and the store keeps only true profiles.
    let stored_profile = if decision.decision == AcceptanceDecision::Rejected {
        None
    } else {
        Some(tx.get_profile(&profile.profile_id, &profile.profile_version)?)
    };
    match stored_profile {
        None => {}
        Some(Some(stored)) => {
            if canonical::bytes(&stored).map_err(StoreError::Reason)?
                != canonical::bytes(profile).map_err(StoreError::Reason)?
            {
                return Err(ambiguous());
            }
        }
        Some(None) => {
            tx.insert_profile(profile)?;
            append_row(
                tx,
                req,
                "profile.inserted",
                ObjectRef::new(
                    ObjectKind::Profiles,
                    vec![
                        text(profile.profile_id.as_str()),
                        text(&profile.profile_version),
                    ],
                )?,
                None,
                None,
            )?;
        }
    }

    let decision_name = serde_json::to_value(decision.decision).map_err(|_| ambiguous())?;
    let details = bounded(json!({
        "peer_uid": req.peer.uid,
        "role": req.peer.role.map(Role::as_str),
        "method": req.peer.method,
        "request_digest": req.request_digest.to_string(),
        "prior_acceptance_ref": current.as_ref().map(reference_of).transpose()?,
        "new_acceptance_ref": reference_of(decision)?,
        "decision": decision_name,
        "reason_code": decision.reason_code.to_string(),
        "trust_source_version": decision.trust_source_version,
    }))?;
    let acceptance_key = vec![text(decision.acceptance_id.as_str())];
    match decision.decision {
        AcceptanceDecision::Rejected => {
            let object = ObjectRef::new(ObjectKind::RejectedAcceptance, acceptance_key)?;
            tx.evidence_append(&EvidenceEntry {
                kind: "acceptance.rejected".to_owned(),
                object,
                object_version: decision.acceptance_version,
                object_digest: record_reference_digest(decision).map_err(StoreError::Reason)?,
                actor: req.actor.clone(),
                reason: Some(decision.reason_code.to_string()),
                at: req.now,
                details: Some(details),
            })?;
        }
        AcceptanceDecision::Accepted | AcceptanceDecision::Withdrawn => {
            tx.insert_acceptance(decision)?;
            let kind = if decision.decision == AcceptanceDecision::Accepted {
                "acceptance.accepted"
            } else {
                "acceptance.withdrawn"
            };
            append_row(
                tx,
                req,
                kind,
                ObjectRef::new(ObjectKind::Acceptances, acceptance_key)?,
                Some(decision.reason_code),
                Some(details),
            )?;
        }
    }

    tx.idempotency_record(
        &req.scope,
        &req.key,
        &req.request_digest,
        &canonical::bytes(decision).map_err(StoreError::Reason)?,
    )?;
    Ok(DecisionResult {
        acceptance: decision.clone(),
        replayed: false,
    })
}

impl Store {
    fn decision(
        &self,
        req: &DecisionRequest,
        withdraw: bool,
    ) -> Result<DecisionResult, StoreError> {
        let method = if withdraw { WITHDRAW } else { ACCEPT };
        let sized = |text: &str| !text.is_empty() && text.len() <= 256;
        if req.scope.method != method
            || req.peer.method != method
            || req.scope.principal != format!("uid:{}", req.peer.uid)
            || !sized(&req.actor)
            || !sized(&req.key)
        {
            return Err(ambiguous());
        }
        if let Some(reason) = role_refusal(&req.peer) {
            // The refusal commits in its own transaction, because a transaction that returns an
            // error rolls back. The role reason is returned even when its entry cannot be
            // appended.
            let _ = self.immediate(|tx| deny(tx, req, reason));
            return Err(StoreError::Reason(reason));
        }
        let result = self.immediate(|tx| decide(tx, req, withdraw));
        if let Err(StoreError::Reason(
            reason @ (ReasonCode::StaleStateVersion
            | ReasonCode::IdempotencyConflict
            | ReasonCode::InputAmbiguous),
        )) = &result
        {
            // The failed decision rolled back, so its refusal is chained in a transaction of its
            // own. The original error is returned either way.
            let _ = self.immediate(|tx| deny(tx, req, *reason));
        }
        result
    }

    /// Accepts, or rejects, one execution profile version for a peer with the profile
    /// administrator role.
    ///
    /// See the module documentation for the steps and the evidence.
    pub fn accept_profile(&self, req: &DecisionRequest) -> Result<DecisionResult, StoreError> {
        self.decision(req, false)
    }

    /// Withdraws, or rejects the withdrawal of, a current accepted execution profile version for
    /// a peer with the profile administrator role.
    ///
    /// See the module documentation for the steps and the evidence.
    pub fn withdraw_profile(&self, req: &DecisionRequest) -> Result<DecisionResult, StoreError> {
        self.decision(req, true)
    }
}
