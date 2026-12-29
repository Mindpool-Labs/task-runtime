//! The dispatch transactions: intent, marker, receipt, no-effect close, retry, and recovery.
//!
//! Each call is one [`Store::immediate`] transaction. It composes the row writes the store
//! already checks and appends one evidence entry for each row it wrote, after the last write to
//! that row. A call never repeats a rule a [`Tx`] method checks: it calls the method and lets the
//! error pass.
//!
//! The store mints no identifier. Every claim, receipt, attempt, and acceptance identifier comes
//! from the caller.
//!
//! # Intent
//!
//! [`Store::record_intent`] checks, in this order: the attempt exists; the approval it names, when
//! it names one; the stored versions of the attempt and its task. The approval comes before the
//! versions, so callers that race for one approval all see the same refusal.
//!
//! - The request must carry an approval exactly when the attempt names one. The approval must
//!   have the identifier the attempt names and the nonce of its stored request, or the call fails
//!   with `INPUT_AMBIGUOUS`.
//! - An `Approved` approval is consumed by the attempt's claim. An approval already consumed by
//!   that claim is reused while the attempt is `Ready`, which is the case of a retry. Any other
//!   consumed approval fails with `APPROVAL_CONSUMED`, an `Expired` one with `APPROVAL_EXPIRED`,
//!   and a `Pending` or `Denied` one with `APPROVAL_REQUIRED`.
//! - A stale attempt or task version fails with `STALE_STATE_VERSION`.
//! - The claim of the attempt's scope is inserted, or reused when the stored claim has the same
//!   claim and action identifiers. Another claim for the scope fails with `IDEMPOTENCY_CONFLICT`.
//! - Budget is reserved, and the attempt moves from `Ready` to `IntentRecorded`.
//!
//! # Marker
//!
//! [`Store::commit_marker`] records an authority denial instead of rolling it back. When the
//! dispatch gate refuses, or the current acceptance of the profile is not the attempt's, the
//! attempt moves from `IntentRecorded` to `KnownNoEffect` with a receipt, and the call returns
//! [`MarkerOutcome::Denied`]. The snapshot must also match the acceptance: another trust source
//! version is denied with `PROFILE_TRUST_SOURCE_CHANGED`, and a withdrawal status other than
//! `not_withdrawn`, or a withdrawal version below the acceptance's, is denied with
//! `PROFILE_WITHDRAWN`. A malformed snapshot, a stale attempt version, or an expected acceptance
//! version that is not the current one while the acceptance is the attempt's own is a plain error:
//! the transaction rolls back and the attempt stays `IntentRecorded`.
//!
//! A marker whose snapshot names another trusted time than the one its task's lease carries is a
//! malformed snapshot, and the call fails with `INPUT_AMBIGUOUS` and rolls back.
//!
//! # Receipt
//!
//! [`Store::record_receipt`] moves the attempt from its state to `next_state` along these steps,
//! one update for each step:
//!
//! | from | to | steps |
//! |---|---|---|
//! | `Dispatching` | `Acknowledged` | `Acknowledged` |
//! | `Dispatching` | `Succeeded`, `Failed` | `Acknowledged`, then the outcome |
//! | `Dispatching`, `Acknowledged` | `ReconcileNeeded` | `ReconcileNeeded` |
//! | `Dispatching` | `KnownNoEffect` | `KnownNoEffect` |
//! | `Acknowledged` | `Succeeded`, `Failed` | the outcome |
//! | `ReconcileNeeded` | `Succeeded`, `Failed`, `KnownNoEffect` | the outcome |
//!
//! Any other pair fails with `INPUT_AMBIGUOUS`. An attempt that is already `KnownNoEffect`,
//! `Succeeded`, or `Failed` accepts the same state again: the receipt update and the settlement
//! apply, and the attempt row does not change. The receipt must be the stored one, and it may
//! differ only in `usage_settlement`, `reservation_disposition`, `observed_at`, and
//! `durable_at`. The rules of [`Tx::update_receipt`] still apply to that update. A late-usage
//! update keeps both times as stored. A request equal to the stored receipt, with an unknown
//! settlement and no task or reply, is refused with `INPUT_AMBIGUOUS`.
//!
//! A receipt that moves the attempt to `Acknowledged` or `ReconcileNeeded` has an unknown outcome.
//!
//! An unknown settlement keeps the reservation held. The receipt of such a request keeps the usage
//! it has in the store. Its reservation disposition keeps the stored value, or moves between `held`
//! and `unknown`, because a lost outcome after an acknowledgement moves the hold to `unknown` and
//! releases nothing. A new receipt has no usage, and its disposition is `held` or `unknown`; the
//! caller chooses.
//!
//! A reservation with no units holds nothing. A known settlement that names no unit fails with
//! `INPUT_AMBIGUOUS`. A known settlement that names a unit the reservation never reserved is an
//! overage when its amount is above zero, and leaves the reservation held when its amount is zero.
//! The receipt of a no-unit reservation under an unknown settlement follows the same rules as any
//! unknown settlement.
//!
//! # Evidence
//!
//! | call | row | `kind` |
//! |---|---|---|
//! | intent | claim, when inserted | `claim.inserted` |
//! | intent | approval, when consumed | `approval.consumed` |
//! | intent | reservation | `reservation.reserved` |
//! | intent | ledger | `ledger.reserved` |
//! | intent | attempt | `action.intent-recorded` |
//! | marker | attempt | `action.dispatch-marked` |
//! | marker denied, no-effect close | receipt, attempt | `receipt.recorded`, `action.known-no-effect` |
//! | no-effect close, known settlement | reservation, ledger | `reservation.settled`, `ledger.settled` |
//! | no-effect close, task | task, when updated | `task.updated` |
//! | receipt | receipt | `receipt.recorded` or `receipt.updated` |
//! | receipt | attempt | `action.acknowledged`, `action.succeeded`, `action.failed`, `action.reconcile-needed`, or `action.known-no-effect` |
//! | receipt, known settlement | reservation, ledger | `reservation.settled`, `ledger.settled` |
//! | receipt | task, when updated | `task.updated` |
//! | retry | attempt | `action.retry-proposed` |
//!
//! The `at` of each entry is the request's `now`, and its `actor` is the request's `actor`. The
//! `reason` is the wire name of the denial or outcome reason code when there is one.

use crate::budget::{ReservationOwner, StoredReservation};
use crate::evidence::{EvidenceEntry, KeyPart, ObjectKind, ObjectRef};
use crate::fault::FaultPoint;
use crate::idempotency::IdempotencyScope;
use crate::records::{ambiguous, budget_entries, select_one, select_versioned, text};
use crate::rules;
use crate::writer::{Store, Tx};
use crate::StoreError;
use task_runtime_core::budget::{Reservation, ReservationRequest, Settlement};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::AcceptanceDecision;
use task_runtime_core::records::action_intent::{
    ActionIntent, ActionState, DispatchAuthoritySnapshot,
};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::approval::{Approval, ApprovalState};
use task_runtime_core::records::grant::BudgetValues;
use task_runtime_core::records::lease::ExecutionLease;
use task_runtime_core::records::task_run::{TaskRun, VersionedDigestRef};

/// The approval a caller presents with an intent request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalUse {
    /// The identifier of the approval the attempt names.
    pub approval_id: Id,
    /// The nonce of the stored approval request.
    pub nonce: String,
}

/// A request to record the intent of one attempt.
#[derive(Clone, Debug)]
pub struct IntentRequest {
    /// The action of the attempt.
    pub action_id: Id,
    /// The attempt that moves from `Ready` to `IntentRecorded`.
    pub attempt_id: Id,
    /// The `row_version` of the attempt as the caller read it.
    pub expected_attempt_version: u64,
    /// The `state_version` of the task as the caller read it.
    pub expected_task_version: u64,
    /// The approval the attempt names. It is required exactly when the attempt names one.
    pub approval: Option<ApprovalUse>,
    /// The budget to reserve for the attempt.
    pub reservation: ReservationRequest,
    /// Who acts, 1 to 256 bytes.
    pub actor: String,
    /// The time of the entries and of the intent.
    pub now: Instant,
}

/// What an intent transaction wrote.
#[derive(Clone, Debug)]
pub struct IntentOutcome {
    /// The attempt in `IntentRecorded`.
    pub attempt: ActionIntent,
    /// Whether this call inserted the claim. It is false when a retry reused the stored claim.
    pub claim_inserted: bool,
    /// The reservation the call stored.
    pub reservation: StoredReservation,
}

/// A request to commit the dispatch marker of one attempt.
#[derive(Clone, Debug)]
pub struct MarkerRequest {
    /// The action of the attempt.
    pub action_id: Id,
    /// The attempt in `IntentRecorded`.
    pub attempt_id: Id,
    /// The `row_version` of the attempt as the caller read it.
    pub expected_attempt_version: u64,
    /// The authority the caller checked just before the marker.
    pub snapshot: DispatchAuthoritySnapshot,
    /// The `acceptance_version` the caller read for the profile of the attempt.
    pub expected_acceptance_version: u64,
    /// The receipt identifier used only when the marker is denied.
    pub denial_receipt_id: Id,
    /// Who acts, 1 to 256 bytes.
    pub actor: String,
    /// The time of the entries and of the marker.
    pub now: Instant,
}

/// The result of a marker transaction.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum MarkerOutcome {
    /// The marker committed: the attempt is `Dispatching` and the caller may send.
    Dispatching(ActionIntent),
    /// An authority check refused the marker. The attempt is `KnownNoEffect` and nothing was sent.
    Denied {
        /// Why the check refused.
        reason: ReasonCode,
        /// The attempt, closed.
        attempt: ActionIntent,
        /// The receipt that records the denial.
        receipt: ActionReceipt,
    },
}

/// A task row to replace in the same transaction as a receipt.
#[derive(Clone, Debug)]
pub struct TaskUpdate {
    /// The task as it should be stored.
    pub next: TaskRun,
    /// The `state_version` the caller read.
    pub expected_version: u64,
}

/// An idempotent reply recorded in the same transaction as the change it answers.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The caller scope of the key.
    pub scope: IdempotencyScope,
    /// The idempotency key.
    pub key: String,
    /// The digest of the request.
    pub request_digest: Digest,
    /// The exact bytes of the response.
    pub response_json: Vec<u8>,
}

/// A request to record a receipt and the outcome it reports.
#[derive(Clone, Debug)]
pub struct ReceiptRequest {
    /// The receipt, inserted when the attempt has none and otherwise updated.
    pub receipt: ActionReceipt,
    /// The state the attempt moves to: `Acknowledged`, `Succeeded`, `Failed`, `ReconcileNeeded`,
    /// or `KnownNoEffect`.
    pub next_state: ActionState,
    /// The settlement of the reservation. An unknown settlement keeps the receipt's stored usage
    /// settlement and the reservation's hold: the reservation disposition keeps the stored value or
    /// moves between `held` and `unknown`.
    pub settlement: Settlement,
    /// The task row to replace, when the receipt changes it.
    pub task: Option<TaskUpdate>,
    /// The reply to record, when the receipt answers an idempotent request.
    pub reply: Option<Reply>,
    /// Who acts, 1 to 256 bytes.
    pub actor: String,
    /// The time of the entries.
    pub now: Instant,
}

/// A request to close an attempt that never reached the target.
#[derive(Clone, Debug)]
pub struct NoEffectRequest {
    /// The action of the attempt.
    pub action_id: Id,
    /// The attempt in `Ready` or `IntentRecorded`.
    pub attempt_id: Id,
    /// The `row_version` of the attempt as the caller read it.
    pub expected_attempt_version: u64,
    /// The reason the attempt closes.
    pub reason: ReasonCode,
    /// The identifier of the receipt to insert.
    pub receipt_id: Id,
    /// The settlement of the reservation. An unknown settlement keeps the reservation held.
    pub settlement: Settlement,
    /// The task row to replace in the same transaction, such as one that records a cancellation.
    pub task: Option<TaskUpdate>,
    /// Who acts, 1 to 256 bytes.
    pub actor: String,
    /// The time of the entries and of the receipt.
    pub now: Instant,
}

/// What recovery found about one open attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryDisposition {
    /// The intent committed and no marker followed, so nothing was sent.
    IntentWithoutMarker,
    /// The marker committed and no receipt followed, so the request may have been sent.
    MarkerWithoutReceipt,
    /// The target acknowledged and no outcome followed.
    AcknowledgedWithoutOutcome,
}

/// An open attempt and what recovery found about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryItem {
    /// The open attempt.
    pub attempt: ActionIntent,
    /// What recovery found.
    pub disposition: RecoveryDisposition,
}

/// Loads one attempt with its `row_version`.
fn load_attempt(
    tx: &Tx<'_>,
    action_id: &Id,
    attempt_id: &Id,
) -> Result<Option<(ActionIntent, u64)>, StoreError> {
    select_versioned(
        tx.connection,
        &[
            ("action_id", text(action_id)),
            ("attempt_id", text(attempt_id)),
        ],
        "seq DESC",
    )
}

fn key(parts: &[&str]) -> Vec<KeyPart> {
    parts
        .iter()
        .map(|part| KeyPart::Text((*part).to_owned()))
        .collect()
}

fn action_key(attempt: &ActionIntent) -> Vec<KeyPart> {
    key(&[attempt.action_id.as_str(), attempt.attempt_id.as_str()])
}

/// Appends one entry for the row `object` names, at its state now.
fn evidence(
    tx: &mut Tx<'_>,
    kind: &str,
    object: ObjectKind,
    parts: Vec<KeyPart>,
    reason: Option<ReasonCode>,
    actor: &str,
    at: Instant,
) -> Result<(), StoreError> {
    append_entry(
        tx,
        kind,
        ObjectRef::new(object, parts)?,
        reason,
        actor,
        at,
        None,
    )
}
pub(crate) fn append_entry(
    tx: &mut Tx<'_>,
    kind: &str,
    object: ObjectRef,
    reason: Option<ReasonCode>,
    actor: &str,
    at: Instant,
    details: Option<task_runtime_core::records::BoundedValue>,
) -> Result<(), StoreError> {
    let state = tx.object_state(&object)?.ok_or_else(ambiguous)?;
    tx.evidence_append(&EvidenceEntry {
        kind: kind.to_owned(),
        object,
        object_version: state.version,
        object_digest: state.digest,
        actor: actor.to_owned(),
        reason: reason.map(|reason| reason.to_string()),
        at,
        details,
    })?;
    Ok(())
}

/// Appends the entries of a reservation and its ledger.
fn reservation_evidence(
    tx: &mut Tx<'_>,
    reservation: &StoredReservation,
    kinds: (&str, &str),
    actor: &str,
    at: Instant,
) -> Result<(), StoreError> {
    let id = reservation
        .reservation
        .id
        .as_ref()
        .ok_or_else(ambiguous)?
        .as_str()
        .to_owned();
    evidence(
        tx,
        kinds.0,
        ObjectKind::Reservations,
        key(&[id.as_str()]),
        None,
        actor,
        at,
    )?;
    evidence(
        tx,
        kinds.1,
        ObjectKind::Ledgers,
        key(&[reservation.org_id.as_str(), reservation.grant_id.as_str()]),
        None,
        actor,
        at,
    )
}

/// What the intent does with the approval an attempt names.
enum ApprovalPlan {
    /// The attempt names no approval.
    Unbound,
    /// The approval is `Approved` and the claim consumes it.
    Consume(Box<Approval>, u64),
    /// A retry's claim consumed the approval earlier.
    Reuse,
}

fn plan_approval(
    tx: &Tx<'_>,
    attempt: &ActionIntent,
    presented: Option<&ApprovalUse>,
) -> Result<ApprovalPlan, StoreError> {
    let Some(reference) = &attempt.approval_ref else {
        return match presented {
            None => Ok(ApprovalPlan::Unbound),
            Some(_) => Err(ambiguous()),
        };
    };
    let presented = presented.ok_or_else(ambiguous)?;
    if presented.approval_id != reference.id {
        return Err(ambiguous());
    }
    let request = tx
        .get_approval_request(&reference.id)?
        .ok_or_else(ambiguous)?;
    if request.nonce != presented.nonce {
        return Err(ambiguous());
    }
    let (approval, version) = tx
        .get_approval_versioned(&reference.id)?
        .ok_or_else(ambiguous)?;
    match approval.state {
        ApprovalState::Approved => Ok(ApprovalPlan::Consume(Box::new(approval), version)),
        ApprovalState::Consumed
            if approval.consumed_by_claim.as_ref() == Some(&attempt.claim_id)
                && attempt.state == ActionState::Ready =>
        {
            Ok(ApprovalPlan::Reuse)
        }
        ApprovalState::Consumed => Err(ReasonCode::ApprovalConsumed.into()),
        ApprovalState::Expired => Err(ReasonCode::ApprovalExpired.into()),
        ApprovalState::Pending | ApprovalState::Denied => Err(ReasonCode::ApprovalRequired.into()),
    }
}

fn intent(tx: &mut Tx<'_>, req: &IntentRequest) -> Result<IntentOutcome, StoreError> {
    let (attempt, version) =
        load_attempt(tx, &req.action_id, &req.attempt_id)?.ok_or_else(ambiguous)?;
    tx.require_task_execution(&attempt.task_id)?;
    let task = tx.get_task(&attempt.task_id)?.ok_or_else(ambiguous)?;
    let plan = plan_approval(tx, &attempt, req.approval.as_ref())?;
    if version != req.expected_attempt_version || task.state_version != req.expected_task_version {
        return Err(ReasonCode::StaleStateVersion.into());
    }
    if attempt.state != ActionState::Ready {
        return Err(ambiguous());
    }

    let claim_inserted = match rules::claim_for_scope(tx.connection, &attempt)? {
        None => {
            tx.insert_claim_for(&attempt)?;
            true
        }
        Some((claim_id, action_id))
            if claim_id == attempt.claim_id.as_str() && action_id == attempt.action_id.as_str() =>
        {
            false
        }
        Some(_) => return Err(ReasonCode::IdempotencyConflict.into()),
    };

    let digest = task_runtime_core::digest::Digest::sha256(&task_runtime_core::canonical::bytes(
        &serde_json::json!([
            attempt.adapter_id,
            attempt.adapter_version,
            attempt.method,
            attempt.normalized_target,
            attempt.canonical_parameters
        ]),
    )?);
    let binding = rusqlite::params![
        attempt.operation_id.as_str(),
        digest.to_string(),
        attempt.normalized_target,
        attempt.claim_id.as_str()
    ];
    tx.writable()?.execute(
        "INSERT OR IGNORE INTO operation_bindings VALUES (?1,?2,?3,?4)",
        binding,
    )?;
    if !tx.connection.query_row("SELECT EXISTS(SELECT 1 FROM operation_bindings WHERE operation_id=?1 AND canonical_request_digest=?2 AND target_id=?3 AND claim_id=?4)",binding,|r|r.get::<_,bool>(0))?{
        return Err(ReasonCode::IdempotencyConflict.into());
    }
    let consumed = if attempt.adapter_id == task_runtime_core::mcp::ADAPTER {
        None
    } else if let ApprovalPlan::Consume(approval, approval_version) = &plan {
        let mut next = approval.as_ref().clone();
        next.state = ApprovalState::Consumed;
        next.consumed_by_claim = Some(attempt.claim_id.clone());
        tx.update_approval(&next, *approval_version)?;
        Some(next)
    } else {
        None
    };

    let (reservation, details) = tx.reserve_at(
        &ReservationOwner::Attempt {
            action_id: attempt.action_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
        },
        &attempt.budget_reservation_id,
        &req.reservation,
        Some(req.now),
    )?;

    let mut next = attempt.clone();
    next.state = ActionState::IntentRecorded;
    next.intent_recorded_at = req.now;
    tx.update_action(&next, version)?;

    let (actor, at) = (req.actor.as_str(), req.now);
    if claim_inserted {
        evidence(
            tx,
            "claim.inserted",
            ObjectKind::Claims,
            key(&[attempt.claim_id.as_str()]),
            None,
            actor,
            at,
        )?;
    }
    if let Some(approval) = &consumed {
        evidence(
            tx,
            "approval.consumed",
            ObjectKind::Approvals,
            key(&[approval.approval_id.as_str()]),
            None,
            actor,
            at,
        )?;
    }
    reservation_evidence(
        tx,
        &reservation,
        ("reservation.reserved", "ledger.reserved"),
        actor,
        at,
    )?;
    append_entry(
        tx,
        "action.intent-recorded",
        ObjectRef::new(ObjectKind::Actions, action_key(&next))?,
        None,
        actor,
        at,
        details,
    )?;
    tx.fault(FaultPoint::BeforeIntentCommit)?;
    Ok(IntentOutcome {
        attempt: next,
        claim_inserted,
        reservation,
    })
}

/// Decides whether the authority of the attempt still holds, and why not when it does not.
fn marker_denial(
    tx: &Tx<'_>,
    attempt: &ActionIntent,
    task: &TaskRun,
    snapshot: &DispatchAuthoritySnapshot,
    expected_acceptance_version: u64,
) -> Result<Option<ReasonCode>, StoreError> {
    let gate = match rules::gate(tx.connection, task) {
        Ok(()) => None,
        Err(StoreError::Reason(code)) => Some(code),
        Err(other) => return Err(other),
    };
    let current = tx.current_acceptance(
        &attempt.execution_profile_ref.id,
        &attempt.execution_profile_ref.version,
    )?;
    if current
        .as_ref()
        .is_some_and(|current| current.decision == AcceptanceDecision::Withdrawn)
    {
        return Ok(Some(ReasonCode::ProfileWithdrawn));
    }
    if let Some(code) = gate {
        return Ok(Some(match code {
            ReasonCode::QuarantinedRestore | ReasonCode::QuarantinedInflight => code,
            _ => ReasonCode::PreDispatchCheckDenied,
        }));
    }
    let Some(current) = current else {
        return Ok(Some(ReasonCode::PreDispatchCheckDenied));
    };
    let names_attempt_acceptance = VersionedDigestRef::for_record(
        &current.acceptance_id,
        current.acceptance_version,
        &current,
    )? == attempt.execution_profile_acceptance_ref;
    if !names_attempt_acceptance {
        return Ok(Some(ReasonCode::PreDispatchCheckDenied));
    }
    // The acceptance is the attempt's own. A version the caller did not read is a caller error:
    // it rolls back and leaves the intent in place.
    if current.acceptance_version != expected_acceptance_version {
        return Err(ReasonCode::StaleStateVersion.into());
    }
    if snapshot.trust_source_version != current.trust_source_version {
        return Ok(Some(ReasonCode::ProfileTrustSourceChanged));
    }
    if snapshot.withdrawal_status != "not_withdrawn"
        || snapshot.withdrawal_version < current.withdrawal_version
    {
        return Ok(Some(ReasonCode::ProfileWithdrawn));
    }
    Ok(None)
}

/// How the authority of an attempt stands once it will not be sent.
struct Closing {
    claim: AuthorityDisposition,
    approval: AuthorityDisposition,
    reservation: ReservationDisposition,
    usage: BudgetValues,
}

/// Builds the receipt of an attempt that never reached the target.
fn no_effect_receipt(
    attempt: &ActionIntent,
    receipt_id: &Id,
    reason: ReasonCode,
    closing: Closing,
    now: Instant,
) -> ActionReceipt {
    ActionReceipt {
        lineage: None,
        schema_version: attempt.schema_version,
        receipt_id: receipt_id.clone(),
        action_id: attempt.action_id.clone(),
        attempt_id: attempt.attempt_id.clone(),
        operation_id: attempt.operation_id.clone(),
        provider_id: None,
        provider_action_id: None,
        provider_idempotency_ref: None,
        acknowledgement_state: AckState::Unknown,
        outcome_state: OutcomeState::KnownNoEffect,
        status_query_ref: None,
        outcome_reason_code: Some(reason),
        claim_disposition: closing.claim,
        approval_disposition: closing.approval,
        response_digest: None,
        bounded_result: None,
        redaction_class: "default".to_owned(),
        usage_settlement: closing.usage,
        reservation_disposition: closing.reservation,
        observed_at: now,
        durable_at: now,
        evidence_refs: Vec::new(),
    }
}

/// The approval disposition of a receipt: consumed when the attempt's claim consumed its approval.
fn approval_disposition(
    tx: &Tx<'_>,
    attempt: &ActionIntent,
) -> Result<AuthorityDisposition, StoreError> {
    let Some(reference) = &attempt.approval_ref else {
        return Ok(AuthorityDisposition::Released);
    };
    let consumed = tx.get_approval(&reference.id)?.is_some_and(|approval| {
        approval.state == ApprovalState::Consumed
            && approval.consumed_by_claim.as_ref() == Some(&attempt.claim_id)
    });
    Ok(if consumed {
        AuthorityDisposition::Consumed
    } else {
        AuthorityDisposition::Released
    })
}

/// The snapshot names the trusted time that the task's lease carries, as core copies it from the
/// lease. Another trusted time is a malformed snapshot. A task whose lease row is not stored is
/// left to the dispatch gate, which denies the marker.
fn check_trusted_time(
    tx: &Tx<'_>,
    task: &TaskRun,
    snapshot: &DispatchAuthoritySnapshot,
) -> Result<(), StoreError> {
    let Some(lease_ref) = &task.execution_lease_ref else {
        return Ok(());
    };
    let lease: Option<ExecutionLease> = select_one(
        tx.connection,
        &[("lease_id", text(&lease_ref.id))],
        "seq DESC",
    )?;
    match lease {
        Some(lease) if lease.trusted_time_ref != snapshot.trusted_time_ref => Err(ambiguous()),
        _ => Ok(()),
    }
}

fn marker(tx: &mut Tx<'_>, req: &MarkerRequest) -> Result<MarkerOutcome, StoreError> {
    let (attempt, version) =
        load_attempt(tx, &req.action_id, &req.attempt_id)?.ok_or_else(ambiguous)?;
    if attempt.state != ActionState::IntentRecorded || version != req.expected_attempt_version {
        return Err(ReasonCode::StaleStateVersion.into());
    }
    tx.require_task_execution(&attempt.task_id)?;
    let task = tx.get_task(&attempt.task_id)?.ok_or_else(ambiguous)?;
    check_trusted_time(tx, &task, &req.snapshot)?;
    let (actor, at) = (req.actor.as_str(), req.now);

    let mut details = None;
    let mut denied = marker_denial(
        tx,
        &attempt,
        &task,
        &req.snapshot,
        req.expected_acceptance_version,
    )?;
    if denied.is_none() {
        match tx.org_marker(&attempt, at) {
            Ok(value) => details = value,
            Err(StoreError::Reason(r)) => denied = Some(r),
            Err(e) => return Err(e),
        }
    }
    if let Some(reason) = denied {
        let closing = Closing {
            claim: AuthorityDisposition::Retained,
            approval: approval_disposition(tx, &attempt)?,
            reservation: ReservationDisposition::Unknown,
            usage: BudgetValues::new(Vec::new())?,
        };
        let mut receipt = no_effect_receipt(
            &attempt,
            &req.denial_receipt_id,
            ReasonCode::PreDispatchCheckDenied,
            closing,
            at,
        );
        receipt.lineage = tx.receipt_lineage(&attempt)?;
        tx.attach_mcp(&mut receipt)?;
        tx.insert_receipt(&receipt)?;
        let mut next = attempt.clone();
        next.state = ActionState::KnownNoEffect;
        tx.update_action(&next, version)?;
        evidence(
            tx,
            "receipt.recorded",
            ObjectKind::Receipts,
            key(&[receipt.receipt_id.as_str()]),
            receipt.outcome_reason_code,
            actor,
            at,
        )?;
        evidence(
            tx,
            "action.known-no-effect",
            ObjectKind::Actions,
            action_key(&next),
            Some(reason),
            actor,
            at,
        )?;
        return Ok(MarkerOutcome::Denied {
            reason,
            attempt: next,
            receipt,
        });
    }

    let mut next = attempt.clone();
    tx.reserve_freeze(&task, &attempt)?;
    if attempt.adapter_id == task_runtime_core::mcp::ADAPTER {
        if let Some(reference) = &attempt.approval_ref {
            let request = tx
                .get_approval_request(&reference.id)?
                .ok_or_else(ambiguous)?;
            let presented = ApprovalUse {
                approval_id: reference.id.clone(),
                nonce: request.nonce,
            };
            let ApprovalPlan::Consume(mut approval, v) =
                plan_approval(tx, &attempt, Some(&presented))?
            else {
                return Err(ReasonCode::ApprovalConsumed.into());
            };
            if approval.nonce != presented.nonce
                || approval.binding.digest()? != attempt.approval_binding_digest
            {
                return Err(ambiguous());
            }
            approval.state = ApprovalState::Consumed;
            approval.consumed_by_claim = Some(attempt.claim_id.clone());
            tx.update_approval(&approval, v)?;
            evidence(
                tx,
                "approval.consumed",
                ObjectKind::Approvals,
                key(&[reference.id.as_str()]),
                None,
                actor,
                at,
            )?;
        }
    }
    next.state = ActionState::Dispatching;
    next.dispatch_authority_snapshot = Some(req.snapshot.clone());
    next.dispatch_started_at = Some(at);
    tx.update_action(&next, version)?;
    append_entry(
        tx,
        "action.dispatch-marked",
        ObjectRef::new(ObjectKind::Actions, action_key(&next))?,
        None,
        actor,
        at,
        details,
    )?;
    tx.fault(FaultPoint::BeforeMarkerCommit)?;
    Ok(MarkerOutcome::Dispatching(next))
}

/// The attempt states a receipt passes through to reach `to` from `from`, one update each.
fn receipt_path(from: ActionState, to: ActionState) -> Option<Vec<ActionState>> {
    use ActionState as S;
    match (from, to) {
        (S::Dispatching, S::Acknowledged) => Some(vec![S::Acknowledged]),
        (S::Dispatching, S::Succeeded | S::Failed) => Some(vec![S::Acknowledged, to]),
        (S::Dispatching | S::Acknowledged, S::ReconcileNeeded)
        | (S::Dispatching, S::KnownNoEffect)
        | (S::Acknowledged, S::Succeeded | S::Failed)
        | (S::ReconcileNeeded, S::Succeeded | S::Failed | S::KnownNoEffect) => Some(vec![to]),
        _ => None,
    }
}

fn action_kind(state: ActionState) -> Result<&'static str, StoreError> {
    match state {
        ActionState::Acknowledged => Ok("action.acknowledged"),
        ActionState::Succeeded => Ok("action.succeeded"),
        ActionState::Failed => Ok("action.failed"),
        ActionState::ReconcileNeeded => Ok("action.reconcile-needed"),
        ActionState::KnownNoEffect => Ok("action.known-no-effect"),
        _ => Err(ambiguous()),
    }
}

/// Checks the receipt of a request whose settlement is unknown, so the reservation keeps its hold.
/// A stored receipt keeps its usage settlement. Its reservation disposition keeps the stored value,
/// or moves between `held` and `unknown`: a lost outcome after an acknowledgement moves the hold to
/// `unknown` and releases nothing. A new receipt has no usage, and its disposition is `held` or
/// `unknown`. Any other value is `INPUT_AMBIGUOUS`.
fn unknown_settlement_keeps_hold(tx: &Tx<'_>, receipt: &ActionReceipt) -> Result<(), StoreError> {
    // A disposition that still holds the amount, or that says the amount is unknown.
    let holding = |disposition: ReservationDisposition| {
        matches!(
            disposition,
            ReservationDisposition::Held | ReservationDisposition::Unknown
        )
    };
    match tx.get_receipt_for(&receipt.action_id, &receipt.attempt_id)? {
        Some((current, _)) if current.receipt_id == receipt.receipt_id => {
            let same_usage = budget_entries(&receipt.usage_settlement)?
                == budget_entries(&current.usage_settlement)?;
            let same_or_moved = receipt.reservation_disposition == current.reservation_disposition
                || (holding(receipt.reservation_disposition)
                    && holding(current.reservation_disposition));
            if !same_usage || !same_or_moved {
                return Err(ambiguous());
            }
        }
        _ => {
            if !holding(receipt.reservation_disposition)
                || !budget_entries(&receipt.usage_settlement)?.is_empty()
            {
                return Err(ambiguous());
            }
        }
    }
    Ok(())
}

fn receipt(tx: &mut Tx<'_>, req: &ReceiptRequest) -> Result<ActionIntent, StoreError> {
    // An acknowledged attempt and a reconciling attempt both wait for the outcome.
    if matches!(
        req.next_state,
        ActionState::Acknowledged | ActionState::ReconcileNeeded
    ) && req.receipt.outcome_state != OutcomeState::Unknown
    {
        return Err(ambiguous());
    }
    let stored = &req.receipt;
    let (attempt, version) =
        load_attempt(tx, &stored.action_id, &stored.attempt_id)?.ok_or_else(ambiguous)?;
    // A closed attempt may take a later receipt update and settlement, with no state change.
    let steps = if attempt.state == req.next_state
        && matches!(
            attempt.state,
            ActionState::KnownNoEffect | ActionState::Succeeded | ActionState::Failed
        ) {
        Vec::new()
    } else {
        receipt_path(attempt.state, req.next_state).ok_or_else(ambiguous)?
    };
    let kind = action_kind(req.next_state)?;
    if matches!(req.settlement, Settlement::Unknown) {
        unknown_settlement_keeps_hold(tx, stored)?;
    }
    if steps.is_empty() {
        // The attempt is closed, so the checks of its closing step do not run again. The receipt
        // must be the stored one, and only the settlement and the times may change.
        let (current, _) = tx
            .get_receipt_for(&stored.action_id, &stored.attempt_id)?
            .ok_or_else(ambiguous)?;
        let mut allowed = stored.clone();
        allowed.usage_settlement = current.usage_settlement.clone();
        allowed.reservation_disposition = current.reservation_disposition;
        allowed.observed_at = current.observed_at;
        allowed.durable_at = current.durable_at;
        if allowed != current {
            return Err(ambiguous());
        }
        // A repeat of the stored receipt that settles nothing and records nothing else is refused.
        if matches!(req.settlement, Settlement::Unknown)
            && req.task.is_none()
            && req.reply.is_none()
            && *stored == current
        {
            return Err(ambiguous());
        }
    }

    let inserted = match tx.get_receipt_for(&stored.action_id, &stored.attempt_id)? {
        Some((current, receipt_version)) if current.receipt_id == stored.receipt_id => {
            tx.update_receipt(stored, receipt_version)?;
            false
        }
        _ => {
            tx.insert_receipt(stored)?;
            true
        }
    };

    if attempt.state == ActionState::Dispatching {
        tx.finish_projection(&attempt, stored)?;
    } else if attempt.state == ActionState::ReconcileNeeded
        && stored.outcome_state != OutcomeState::Unknown
    {
        tx.project_reconciliation(&attempt, stored)?;
    }
    let mut current = attempt.clone();
    for (step_version, state) in (version..).zip(steps) {
        let mut next = current.clone();
        next.state = state;
        tx.update_action(&next, step_version)?;
        current = next;
    }

    let settled = matches!(req.settlement, Settlement::Known(_));
    if settled {
        tx.settle(&attempt.budget_reservation_id, &req.settlement, req.now)?;
    }
    if let Some(update) = &req.task {
        tx.update_task(&update.next, update.expected_version)?;
    }
    if let Some(reply) = &req.reply {
        tx.idempotency_record(
            &reply.scope,
            &reply.key,
            &reply.request_digest,
            &reply.response_json,
        )?;
    }

    let (actor, at) = (req.actor.as_str(), req.now);
    evidence(
        tx,
        if inserted {
            "receipt.recorded"
        } else {
            "receipt.updated"
        },
        ObjectKind::Receipts,
        key(&[stored.receipt_id.as_str()]),
        stored.outcome_reason_code,
        actor,
        at,
    )?;
    if current.state != attempt.state {
        evidence(
            tx,
            kind,
            ObjectKind::Actions,
            action_key(&current),
            stored.outcome_reason_code,
            actor,
            at,
        )?;
    }
    if settled {
        let reservation = tx
            .get_reservation(&attempt.budget_reservation_id)?
            .ok_or_else(ambiguous)?;
        reservation_evidence(
            tx,
            &reservation,
            ("reservation.settled", "ledger.settled"),
            actor,
            at,
        )?;
    }
    if let Some(update) = &req.task {
        evidence(
            tx,
            "task.updated",
            ObjectKind::Tasks,
            key(&[update.next.task_id.as_str()]),
            None,
            actor,
            at,
        )?;
    }
    tx.fault(FaultPoint::BeforeReceiptCommit)?;
    Ok(current)
}

/// The disposition the core settlement gives a known settlement of the attempt's reservation.
fn settled_disposition(
    tx: &Tx<'_>,
    attempt: &ActionIntent,
    settlement: &Settlement,
) -> Result<ReservationDisposition, StoreError> {
    let stored = tx
        .get_reservation(&attempt.budget_reservation_id)?
        .ok_or_else(ambiguous)?;
    let ledger = tx
        .get_ledger_versioned(&stored.org_id, &stored.grant_id)?
        .ok_or_else(ambiguous)?;
    let held = Reservation {
        id: stored.reservation.id.clone(),
        mode: stored.reservation.mode,
        values: stored.held.clone(),
        label: stored.reservation.label,
    };
    let (_, disposition) = task_runtime_core::budget::settle(&ledger.ledger, &held, settlement)?;
    Ok(disposition)
}

fn no_effect(tx: &mut Tx<'_>, req: &NoEffectRequest) -> Result<ActionReceipt, StoreError> {
    let (attempt, version) =
        load_attempt(tx, &req.action_id, &req.attempt_id)?.ok_or_else(ambiguous)?;
    if version != req.expected_attempt_version {
        return Err(ReasonCode::StaleStateVersion.into());
    }
    let from_ready = match attempt.state {
        ActionState::Ready => true,
        ActionState::IntentRecorded => false,
        _ => return Err(ambiguous()),
    };
    let claim = if from_ready && rules::claim_for_scope(tx.connection, &attempt)?.is_none() {
        AuthorityDisposition::Released
    } else {
        AuthorityDisposition::Retained
    };
    let known = matches!(req.settlement, Settlement::Known(_));
    let (reservation, usage) = match (&req.settlement, from_ready) {
        // An attempt in `Ready` holds no reservation, so nothing can settle and nothing is held.
        (Settlement::Known(_), true) => return Err(ambiguous()),
        (Settlement::Unknown, true) => (
            ReservationDisposition::Released,
            BudgetValues::new(Vec::new())?,
        ),
        (Settlement::Unknown, false) => (
            ReservationDisposition::Unknown,
            BudgetValues::new(Vec::new())?,
        ),
        (Settlement::Known(values), false) => (
            settled_disposition(tx, &attempt, &req.settlement)?,
            values.clone(),
        ),
    };
    let closing = Closing {
        claim,
        approval: approval_disposition(tx, &attempt)?,
        reservation,
        usage,
    };
    let mut receipt = no_effect_receipt(&attempt, &req.receipt_id, req.reason, closing, req.now);
    receipt.lineage = tx.receipt_lineage(&attempt)?;
    tx.attach_mcp(&mut receipt)?;
    tx.insert_receipt(&receipt)?;
    let mut next = attempt.clone();
    next.state = ActionState::KnownNoEffect;
    tx.update_action(&next, version)?;
    if known {
        tx.settle(&attempt.budget_reservation_id, &req.settlement, req.now)?;
    }
    if let Some(update) = &req.task {
        tx.update_task(&update.next, update.expected_version)?;
    }

    let (actor, at) = (req.actor.as_str(), req.now);
    evidence(
        tx,
        "receipt.recorded",
        ObjectKind::Receipts,
        key(&[receipt.receipt_id.as_str()]),
        Some(req.reason),
        actor,
        at,
    )?;
    evidence(
        tx,
        "action.known-no-effect",
        ObjectKind::Actions,
        action_key(&next),
        Some(req.reason),
        actor,
        at,
    )?;
    if known {
        let stored = tx
            .get_reservation(&attempt.budget_reservation_id)?
            .ok_or_else(ambiguous)?;
        reservation_evidence(
            tx,
            &stored,
            ("reservation.settled", "ledger.settled"),
            actor,
            at,
        )?;
    }
    if let Some(update) = &req.task {
        evidence(
            tx,
            "task.updated",
            ObjectKind::Tasks,
            key(&[update.next.task_id.as_str()]),
            None,
            actor,
            at,
        )?;
    }
    Ok(receipt)
}

fn retry(
    tx: &mut Tx<'_>,
    next: &ActionIntent,
    actor: &str,
    now: Instant,
) -> Result<ActionIntent, StoreError> {
    let current = tx.get_action(&next.action_id)?.ok_or_else(ambiguous)?;
    match current.state {
        ActionState::KnownNoEffect => {}
        ActionState::ReconcileNeeded => return Err(ReasonCode::ReconciliationRequired.into()),
        _ => return Err(ambiguous()),
    }
    tx.insert_action(next)?;
    evidence(
        tx,
        "action.retry-proposed",
        ObjectKind::Actions,
        action_key(next),
        None,
        actor,
        now,
    )?;
    tx.get_action(&next.action_id)?.ok_or_else(ambiguous)
}

impl Store {
    /// Records the intent of one attempt: claim, approval consumption, reservation, and the move
    /// from `Ready` to `IntentRecorded`, in one transaction.
    ///
    /// The module documentation lists the order of the checks and the refusals.
    pub fn record_intent(&self, req: &IntentRequest) -> Result<IntentOutcome, StoreError> {
        self.immediate(|tx| intent(tx, req))
    }

    /// Commits the dispatch marker of an attempt in `IntentRecorded`.
    ///
    /// An authority check that fails commits the denial and returns [`MarkerOutcome::Denied`]; the
    /// module documentation separates it from the plain errors that roll back.
    pub fn commit_marker(&self, req: &MarkerRequest) -> Result<MarkerOutcome, StoreError> {
        self.immediate(|tx| marker(tx, req))
    }

    /// Records a receipt, moves the attempt to `req.next_state`, settles the reservation when the
    /// settlement is known, and writes the task row and the reply of the request.
    ///
    /// The module documentation lists the steps an attempt takes from each state.
    pub fn record_receipt(&self, req: &ReceiptRequest) -> Result<ActionIntent, StoreError> {
        self.immediate(|tx| receipt(tx, req))
    }

    /// Closes an attempt in `Ready` or `IntentRecorded` as `KnownNoEffect`, with its receipt.
    ///
    /// The claim stays retained once it exists, and an approval the claim consumed stays consumed.
    /// An unknown settlement keeps the reservation held, and the receipt says `unknown`. A
    /// known settlement is applied after the receipt. An attempt in `Ready` holds no reservation,
    /// so only an unknown settlement is valid for it, and its receipt says `released`. A version
    /// other than the stored one fails with `STALE_STATE_VERSION`, and any other state with
    /// `INPUT_AMBIGUOUS`. Recovery uses `PRE_DISPATCH_INTERRUPTED` for an intent without a marker.
    pub fn known_no_effect(&self, req: &NoEffectRequest) -> Result<ActionReceipt, StoreError> {
        self.immediate(|tx| no_effect(tx, req))
    }

    /// Inserts the next attempt of an action whose current attempt is `KnownNoEffect`.
    ///
    /// The insert reserves nothing and consumes nothing: the claim and the approval stay as the
    /// first attempt left them, and [`Store::record_intent`] reserves for the new attempt. A
    /// current attempt in `ReconcileNeeded` fails with `RECONCILIATION_REQUIRED`, and any other
    /// state with `INPUT_AMBIGUOUS`. The insert rules of [`Tx::insert_action`] apply.
    pub fn retry_attempt(
        &self,
        next: &ActionIntent,
        actor: &str,
        now: Instant,
    ) -> Result<ActionIntent, StoreError> {
        self.immediate(|tx| retry(tx, next, actor, now))
    }

    /// Lists the attempts that a restart must resolve, oldest first, with what recovery found.
    pub fn recover_open_work(&self) -> Result<Vec<RecoveryItem>, StoreError> {
        self.read(|tx| {
            tx.list_attempts_in_states(&[
                ActionState::IntentRecorded,
                ActionState::Dispatching,
                ActionState::Acknowledged,
            ])?
            .into_iter()
            .map(|attempt| {
                let disposition = match attempt.state {
                    ActionState::IntentRecorded => RecoveryDisposition::IntentWithoutMarker,
                    ActionState::Dispatching => RecoveryDisposition::MarkerWithoutReceipt,
                    ActionState::Acknowledged => RecoveryDisposition::AcknowledgedWithoutOutcome,
                    _ => return Err(ambiguous()),
                };
                Ok(RecoveryItem {
                    attempt,
                    disposition,
                })
            })
            .collect()
        })
    }
}

impl Tx<'_> {
    /// Settle a refused marker before its transaction commits. The caller signs
    /// the resulting receipt in this same transaction.
    pub fn settle_denial(
        &mut self,
        a: &ActionIntent,
        receipt: &mut ActionReceipt,
        settlement: Settlement,
        now: Instant,
        actor: &str,
    ) -> Result<(), StoreError> {
        let Settlement::Known(values) = &settlement else {
            return Err(ambiguous());
        };
        receipt.usage_settlement = values.clone();
        receipt.reservation_disposition = settled_disposition(self, a, &settlement)?;
        let mut next = self.get_task(&a.task_id)?.ok_or_else(ambiguous)?;
        let task = if next.active_action_id.as_ref() == Some(&a.action_id) {
            let expected_version = next.state_version;
            next.active_action_id = None;
            next.state_version += 1;
            next.updated_at = now;
            Some(TaskUpdate {
                next,
                expected_version,
            })
        } else {
            None
        };
        self.record_receipt(&ReceiptRequest {
            receipt: receipt.clone(),
            next_state: ActionState::KnownNoEffect,
            settlement,
            task,
            reply: None,
            actor: actor.into(),
            now,
        })?;
        Ok(())
    }
    /// Close an unsent attempt inside the authority transaction.
    pub fn close_unsent(&mut self, req: &NoEffectRequest) -> Result<ActionReceipt, StoreError> {
        no_effect(self, req)
    }
    /// Record intent after the caller has restricted eligible voters.
    pub fn record_verified_intent(
        &mut self,
        req: &IntentRequest,
    ) -> Result<IntentOutcome, StoreError> {
        intent(self, req)
    }
    /// Commit a marker with additional signed evidence in this transaction.
    pub fn commit_marker(&mut self, request: &MarkerRequest) -> Result<MarkerOutcome, StoreError> {
        marker(self, request)
    }
    /// Record a dispatch result with additional signed evidence in this transaction.
    pub fn record_receipt(&mut self, request: &ReceiptRequest) -> Result<ActionIntent, StoreError> {
        receipt(self, request)
    }
}
