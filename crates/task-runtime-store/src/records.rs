//! Record rows, optimistic version tokens, list queries, and claims.
//!
//! A record row holds the record's key columns, its token column, a `seq` that orders lists, and
//! `record`, the canonical bytes of the record. The key columns come from the record's own fields
//! in the statement that writes `record`, so they always describe the stored bytes.
//!
//! A read decodes `record` through the strict JSON reader, then checks that the bytes are
//! canonical and that the decoded record matches the row's key columns and token. A stored value
//! that fails any of these checks is refused with `INPUT_AMBIGUOUS`.
//!
//! A task is inserted in `Created` at version 0 and run epoch 0, with no execution reference.
//! An attempt is inserted in `Proposed` as the first attempt of its action, or as a retry: the
//! prior attempt is `KnownNoEffect`, and the retry keeps the action, operation, claim, adapter,
//! method, target and parameters, takes a new attempt and reservation identifier, and starts in
//! `Ready` or `ApprovalPending`. Every attempt runs on its task's current run epoch, profile,
//! acceptance, and one of its task's grants.
//!
//! An approval is inserted `approved` or `denied`, never consumed, for a stored request with the
//! same identifier and nonce whose attempt waits in `ApprovalPending` under the binding's scope.
//! It is consumed only by the claim of its own scope, in the transaction that records the
//! attempt's intent. An admission takes a run epoch above every stored admission of its task. A
//! lease is inserted live, bound to the admitted admission of its task and run epoch. Each of these
//! refusals is `INPUT_AMBIGUOUS`.
//!
//! An update may change only the members on its table's mutable list, and some of those only in
//! one direction:
//!
//! - A task's `state` and an attempt's `state` change only along one edge of the core task or
//!   action state machine per update. For a task event that carries data, the store derives the
//!   data from rows: a pending cancellation from the task's recorded request, and an ambiguous
//!   action from an attempt in `Dispatching`, `Acknowledged`, or `ReconcileNeeded`.
//! - A terminal task and a closed attempt never change.
//! - A cancellation request is recorded once, with its subject.
//! - A task's `run_epoch` never goes down, and it rises only while no attempt holds an open
//!   intent. Its execution references change only while unset or with a greater `run_epoch`, and
//!   whenever they change, and when the task starts, they name the stored profile, its accepted
//!   acceptance, the admitted admission, and a live lease of this task at this epoch, each at its
//!   exact version and digest. Its `context_refs` only grow at the end, with context references
//!   of this task.
//! - An attempt takes its `approval_ref` and `approval_binding_digest` once, while it waits in
//!   `ApprovalPending`, and its `dispatch_started_at` and `dispatch_authority_snapshot` once.
//! - A receipt's acknowledgement and outcome change only from `unknown`, and each reconciliation
//!   member is set once. On a closed attempt, the acknowledgement, the outcome, the outcome reason,
//!   the claim disposition, and the approval disposition of its receipt never change.
//! - A lease drain only moves forward, and an approval never leaves a terminal state.
//!
//! An attempt state change also needs the rows its step writes:
//!
//! - `ApprovalPending` needs the stored approval request; `Ready` from it needs a stored,
//!   approved approval of the attempt's binding and scope.
//! - `IntentRecorded` needs the claim of the attempt's scope, the attempt's reservation still
//!   fully held, its approval consumed by that claim, and the dispatch gate.
//! - `Dispatching` needs the reservation still fully held, the dispatch gate, and a snapshot that
//!   names the task's current lease, its admission, and the attempt's acceptance.
//! - Every outcome needs the attempt's receipt with that outcome. `KnownNoEffect` never follows an
//!   accepted acknowledgement.
//! - A close as `KnownNoEffect` from `IntentRecorded`, `Dispatching`, or `ReconcileNeeded` needs a
//!   retained claim disposition on its receipt while the claim row of the attempt's scope exists.
//! - A receipt that a transaction writes for an attempt that the transaction leaves in
//!   `ReconcileNeeded` has an unknown outcome.
//!
//! The dispatch gate holds when the task is `Running` with a live lease and an admitted
//! admission, the current acceptance of its profile version is its own and is accepted, and no
//! quarantine covers it. A withdrawn acceptance refuses with `PROFILE_WITHDRAWN`, and a
//! quarantine with its own reason.
//!
//! Identifiers are minted once. The caller that proposes an action mints its `attempt_id`,
//! `claim_id` and `budget_reservation_id` and stores them with the attempt; they are fixed
//! members, so the step that later records the intent must match the stored values and cannot
//! rewrite them. An attempt's `claim_scope` must name the attempt's own organization, task and
//! operation.
//!
//! Two rules stay with the caller, because they need the typed adapter or the core binding
//! builder: submitting an approval builds the binding from the attempt's fixed members, and a
//! lease drain records the lifecycle generation on the move from `none` to `requested`.

use crate::rules;
use crate::writer::{Touched, Tx};
use crate::StoreError;
use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection, ErrorCode, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::Serialize;
use task_runtime_core::canonical;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::profile::profile_digest;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState, ClaimScope};
use task_runtime_core::records::action_receipt::{
    AckState, ActionReceipt, AuthorityDisposition, OutcomeState, ReservationDisposition,
};
use task_runtime_core::records::admission::ExecutionAdmissionEvidence;
use task_runtime_core::records::approval::{Approval, ApprovalState};
use task_runtime_core::records::context_ref::TaskContextRef;
use task_runtime_core::records::grant::{AuthorityGrant, BudgetValues};
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::records::task_run::TaskRun;
use task_runtime_core::state::{action_transition, ActionEvent, ActionOutcome, TaskState};
use task_runtime_core::strict_json::{self, StrictMode};

/// The concurrency token of a record table.
pub(crate) enum Token {
    /// A store-owned `row_version` column: 0 on insert, one more on each update.
    Row,
    /// A version field inside the record, stored in the named column.
    Held(&'static str),
}

impl Token {
    fn column(&self) -> &'static str {
        match self {
            Token::Row => "row_version",
            Token::Held(column) => column,
        }
    }
}

/// How one record type maps to its table.
pub(crate) trait Stored: Serialize + DeserializeOwned {
    const TABLE: &'static str;
    /// The columns that identify one row; `update_*` matches on them.
    const KEY: &'static [&'static str];
    /// Every column `columns` returns: the key, the index and foreign key columns, the state
    /// columns, and `fixed_digest`.
    const COLUMNS: &'static [&'static str];
    /// The derived columns an update rewrites. Every other column is fixed after insert.
    const STATE_COLUMNS: &'static [&'static str] = &[];
    /// The members an update may change. Every other member is covered by `fixed_digest`.
    const MUTABLE: &'static [&'static str];
    const TOKEN: Token;
    /// The refusal for a uniqueness failure on a column other than the key.
    const OTHER_UNIQUE: ReasonCode = ReasonCode::StaleStateVersion;

    /// Every derived column with its value, taken from the record. The token is excluded.
    fn columns(&self) -> Result<Vec<(&'static str, Value)>, StoreError>;

    /// Refuses an update from `stored` to `next` that a one-way member forbids.
    ///
    /// The store calls it only when the caller's expected token matches the stored row, so a
    /// stale caller still receives `STALE_STATE_VERSION`.
    fn check_update(_stored: &Self, _next: &Self) -> Result<(), StoreError> {
        Ok(())
    }

    /// Refuses a write that the other rows of the database do not allow.
    ///
    /// `stored` is `None` for an insert. For an update the store calls it after
    /// [`Stored::check_update`], only when the expected token matches.
    fn check_rows(
        _connection: &Connection,
        _stored: Option<&Self>,
        _next: &Self,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    /// Records what the write touched, for the checks that run before commit.
    fn touch(_stored: Option<&Self>, _next: &Self, _touched: &mut Touched) {}

    /// The version field that is the token, for a `Token::Held` table.
    fn held_token(&self) -> Option<u64> {
        None
    }
}

/// The members of an execution lease that an update may change.
///
/// Every other member is fixed when the lease is issued. A reader that rebuilds the state of a
/// lease at an earlier time sets exactly these members back to their first values.
pub fn lease_mutable_members() -> &'static [&'static str] {
    <ExecutionLease as Stored>::MUTABLE
}

/// Computes `fixed_digest`: the digest of the canonical record without its mutable members.
///
/// Every listed member must be present in the record, so a misspelled name fails every write
/// instead of silently fixing the member it meant to free.
fn fixed_digest<T: Stored>(record: &T) -> Result<Value, StoreError> {
    let mut value = serde_json::to_value(record).map_err(|_| ambiguous())?;
    let object = value.as_object_mut().ok_or_else(ambiguous)?;
    for member in T::MUTABLE {
        object.remove(*member).ok_or_else(ambiguous)?;
    }
    Ok(digest(&Digest::sha256(&canonical::bytes(&value)?)))
}

/// Returns the profile digest recomputed from the record, refusing a record that carries another.
fn true_profile_digest(profile: &ExecutionAssuranceProfile) -> Result<Value, StoreError> {
    let recomputed = profile_digest(profile)?;
    if recomputed != profile.profile_digest {
        return Err(ambiguous());
    }
    Ok(digest(&recomputed))
}

pub(crate) fn text(id: &Id) -> Value {
    Value::Text(id.as_str().to_owned())
}

pub(crate) fn digest(value: &Digest) -> Value {
    Value::Text(value.to_string())
}

pub(crate) fn integer(value: u64) -> Result<Value, StoreError> {
    i64::try_from(value)
        .map(Value::Integer)
        .map_err(|_| StoreError::Reason(ReasonCode::InputAmbiguous))
}

pub(crate) fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

pub(crate) fn is_unique_failure(error: &rusqlite::Error) -> bool {
    error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation)
        && matches!(
            error.sqlite_extended_error_code(),
            Some(
                rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                    | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
            )
        )
}

/// Maps a uniqueness failure to `reason`, and passes every other error through.
pub(crate) fn unique_as(error: rusqlite::Error, reason: ReasonCode) -> StoreError {
    if is_unique_failure(&error) {
        StoreError::Reason(reason)
    } else {
        StoreError::Sqlite(error)
    }
}

fn token_value<T: Stored>(record: &T, row_value: u64) -> Result<Value, StoreError> {
    match T::TOKEN {
        Token::Row => integer(row_value),
        Token::Held(_) => integer(record.held_token().ok_or_else(ambiguous)?),
    }
}

/// Produces the bytes to store, after checking that the strict reader accepts them.
///
/// A record the reader refuses, such as one whose carried digest no longer matches its fields,
/// is refused here with `INPUT_AMBIGUOUS` rather than stored and then refused on every read.
fn encode<T: Stored>(record: &T) -> Result<Vec<u8>, StoreError> {
    let bytes = canonical::bytes(record)?;
    let decoded: T =
        strict_json::from_slice(&bytes, StrictMode::NoFloats).map_err(|_| ambiguous())?;
    if canonical::bytes(&decoded)? != bytes {
        return Err(ambiguous());
    }
    Ok(bytes)
}

/// Returns the key columns of the record with their values.
fn key_of<T: Stored>(record: &T) -> Result<Vec<(&'static str, Value)>, StoreError> {
    Ok(record
        .columns()?
        .into_iter()
        .filter(|(name, _)| T::KEY.contains(name))
        .collect())
}

/// Builds `a = ?n AND b = ?n+1 ...`, numbering from `first`.
fn equalities(names: &[&str], first: usize) -> String {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| format!("{name} = ?{}", first + index))
        .collect::<Vec<_>>()
        .join(" AND ")
}

pub(crate) fn insert<T: Stored>(tx: &mut Tx<'_>, record: &T) -> Result<(), StoreError> {
    let connection = tx.writable()?;
    let bytes = encode(record)?;
    // A repeated insert is reported before any other rule, so a retried call reads as a conflict.
    if !select_rows::<T>(connection, &key_of(record)?, None, "seq DESC", Some(1))?.is_empty() {
        return Err(StoreError::Reason(ReasonCode::IdempotencyConflict));
    }
    T::check_rows(connection, None, record)?;
    let (mut names, mut values): (Vec<&str>, Vec<Value>) = record.columns()?.into_iter().unzip();
    names.push(T::TOKEN.column());
    values.push(token_value(record, 0)?);
    names.push("record");
    values.push(Value::Blob(bytes));
    let placeholders: Vec<String> = (1..=names.len()).map(|n| format!("?{n}")).collect();
    let sql = format!(
        "INSERT INTO {} ({}) VALUES ({})",
        T::TABLE,
        names.join(", "),
        placeholders.join(", ")
    );
    connection
        .execute(&sql, params_from_iter(values))
        .map_err(|error| unique_as(error, T::OTHER_UNIQUE))?;
    T::touch(None, record, &mut tx.touched);
    Ok(())
}

/// Replaces the record's row when the key, every identity column, and the token all match.
///
/// A row with the key whose identity columns differ from the record refuses the update with
/// `INPUT_AMBIGUOUS`. A missing row, or a row whose only difference is the token, refuses it with
/// `STALE_STATE_VERSION`.
pub(crate) fn update<T: Stored>(
    tx: &mut Tx<'_>,
    record: &T,
    expected_version: u64,
) -> Result<(), StoreError> {
    let connection = tx.writable()?;
    let next = expected_version.checked_add(1).ok_or_else(ambiguous)?;
    if let Token::Held(_) = T::TOKEN {
        if record.held_token() != Some(next) {
            return Err(ambiguous());
        }
    }
    let bytes = encode(record)?;
    let current = select_rows::<T>(connection, &key_of(record)?, None, "seq DESC", Some(1))?;
    let mut stored_record = None;
    if let Some((stored, token)) = current.into_iter().next() {
        if token == expected_version {
            T::check_update(&stored, record)?;
            T::check_rows(connection, Some(&stored), record)?;
            stored_record = Some(stored);
        }
    }
    let (state, fixed): (Vec<_>, Vec<_>) = record
        .columns()?
        .into_iter()
        .partition(|(name, _)| T::STATE_COLUMNS.contains(name));
    let (mut names, mut values): (Vec<&str>, Vec<Value>) = fixed.into_iter().unzip();
    names.push(T::TOKEN.column());
    values.push(integer(expected_version)?);
    let (state_names, state_values): (Vec<&str>, Vec<Value>) = state.into_iter().unzip();
    let set: String = state_names
        .iter()
        .enumerate()
        .map(|(index, name)| format!(", {name} = ?{}", 3 + index))
        .collect();
    let sql = format!(
        "UPDATE {} SET {} = ?1, record = ?2{set} WHERE {}",
        T::TABLE,
        T::TOKEN.column(),
        equalities(&names, 3 + state_names.len())
    );
    let changed = connection
        .execute(
            &sql,
            params_from_iter(
                [integer(next)?, Value::Blob(bytes)]
                    .into_iter()
                    .chain(state_values)
                    .chain(values),
            ),
        )
        .map_err(|error| unique_as(error, ReasonCode::StaleStateVersion))?;
    if changed == 1 {
        T::touch(stored_record.as_ref(), record, &mut tx.touched);
        return Ok(());
    }
    let key = key_of(record)?;
    let (key_names, key_values): (Vec<&str>, Vec<Value>) = key.into_iter().unzip();
    let fixed_columns: Vec<&'static str> = T::COLUMNS
        .iter()
        .copied()
        .filter(|name| !T::STATE_COLUMNS.contains(name))
        .collect();
    let sql = format!(
        "SELECT {} FROM {} WHERE {}",
        fixed_columns.join(", "),
        T::TABLE,
        equalities(&key_names, 1)
    );
    let stored: Option<Vec<(&'static str, Value)>> = connection
        .query_row(&sql, params_from_iter(key_values), |row| {
            fixed_columns
                .iter()
                .enumerate()
                .map(|(index, name)| Ok((*name, row.get::<_, Value>(index)?)))
                .collect()
        })
        .optional()?;
    match stored {
        Some(stored) if check_columns(record, &stored).is_err() => Err(ambiguous()),
        _ => Err(StoreError::Reason(ReasonCode::StaleStateVersion)),
    }
}

/// The text of the statement that [`select_rows`] runs.
fn select_sql<T: Stored>(
    names: &[&str],
    extra: Option<&str>,
    order: &str,
    limit: Option<u32>,
) -> String {
    let mut conditions = Vec::new();
    if !names.is_empty() {
        conditions.push(equalities(names, 1));
    }
    if let Some(extra) = extra {
        conditions.push(extra.to_owned());
    }
    let mut sql = format!(
        "SELECT {}, record, {} FROM {} WHERE {} ORDER BY {order}",
        T::TOKEN.column(),
        T::COLUMNS.join(", "),
        T::TABLE,
        if conditions.is_empty() {
            "1".to_owned()
        } else {
            conditions.join(" AND ")
        }
    );
    if let Some(limit) = limit {
        sql.push_str(&format!(" LIMIT {limit}"));
    }
    sql
}

/// The statement behind [`Tx::count_task_records`]. The receipts of the task are counted through
/// its attempts, so the count never visits a receipt of another task.
const COUNT_TASK_RECORDS: &str = "SELECT \
       (SELECT COUNT(*) FROM tasks WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM actions WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM actions AS attempt JOIN receipts AS receipt \
          ON receipt.action_id = attempt.action_id AND receipt.attempt_id = attempt.attempt_id \
          WHERE attempt.task_id = ?1) \
     + (SELECT COUNT(*) FROM approvals WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM grants WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM context_refs WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM placements WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM admission_evidence WHERE task_id = ?1) \
     + (SELECT COUNT(*) FROM leases WHERE task_id = ?1)";

/// Selects rows whose `filter` columns equal the given values, with each row's token.
///
/// `extra` is an additional SQL condition with no parameters, and `order` is the `ORDER BY`
/// clause. Every returned record has been checked against its row.
pub(crate) fn select_rows<T: Stored>(
    connection: &Connection,
    filter: &[(&'static str, Value)],
    extra: Option<&str>,
    order: &str,
    limit: Option<u32>,
) -> Result<Vec<(T, u64)>, StoreError> {
    let names: Vec<&str> = filter.iter().map(|(name, _)| *name).collect();
    let sql = select_sql::<T>(&names, extra, order, limit);
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(
        params_from_iter(filter.iter().map(|(_, value)| value)),
        |row| {
            let mut columns = Vec::with_capacity(T::COLUMNS.len());
            for (index, name) in T::COLUMNS.iter().enumerate() {
                columns.push((*name, row.get::<_, Value>(index + 2)?));
            }
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?, columns))
        },
    )?;
    let mut records = Vec::new();
    for row in rows {
        let (token, bytes, columns) = row?;
        let record = decode::<T>(&bytes, token)?;
        check_columns(&record, &columns)?;
        check_columns(&record, filter)?;
        let token = u64::try_from(token).map_err(|_| ambiguous())?;
        records.push((record, token));
    }
    Ok(records)
}

pub(crate) fn select<T: Stored>(
    connection: &Connection,
    filter: &[(&'static str, Value)],
    extra: Option<&str>,
    order: &str,
) -> Result<Vec<T>, StoreError> {
    Ok(select_rows(connection, filter, extra, order, None)?
        .into_iter()
        .map(|(record, _)| record)
        .collect())
}

pub(crate) fn select_versioned<T: Stored>(
    connection: &Connection,
    filter: &[(&'static str, Value)],
    order: &str,
) -> Result<Option<(T, u64)>, StoreError> {
    Ok(select_rows(connection, filter, None, order, Some(1))?
        .into_iter()
        .next())
}

pub(crate) fn select_one<T: Stored>(
    connection: &Connection,
    filter: &[(&'static str, Value)],
    order: &str,
) -> Result<Option<T>, StoreError> {
    Ok(select_versioned(connection, filter, order)?.map(|(record, _)| record))
}

/// Checks that the record's own values equal the given column values.
pub(crate) fn check_columns<T: Stored>(
    record: &T,
    expected: &[(&'static str, Value)],
) -> Result<(), StoreError> {
    let columns = record.columns()?;
    for (name, value) in expected {
        if !columns
            .iter()
            .any(|(column, stored)| column == name && stored == value)
        {
            return Err(ambiguous());
        }
    }
    Ok(())
}

/// Decodes stored bytes and checks them against the row's token.
fn decode<T: Stored>(bytes: &[u8], token: i64) -> Result<T, StoreError> {
    let record: T =
        strict_json::from_slice(bytes, StrictMode::NoFloats).map_err(|_| ambiguous())?;
    if canonical::bytes(&record)? != bytes {
        return Err(ambiguous());
    }
    if let Token::Held(_) = T::TOKEN {
        if token_value(&record, 0)? != Value::Integer(token) {
            return Err(ambiguous());
        }
    }
    Ok(record)
}

/// Every action event an update may take. The two retry events are excluded: a retry inserts a
/// new attempt, so no update takes them. A `match` with no wildcard lists the events, so a new
/// event fails to compile here until it is placed.
fn action_events() -> Vec<ActionEvent> {
    let all = [
        ActionEvent::Deny,
        ActionEvent::Cancel,
        ActionEvent::NeedApproval,
        ActionEvent::ApprovalAccepted,
        ActionEvent::PolicyNoApproval,
        ActionEvent::IntentCommitted,
        ActionEvent::MarkerCommitted,
        ActionEvent::FinalCheckDenied,
        ActionEvent::Acknowledged,
        ActionEvent::Succeeded,
        ActionEvent::Failed,
        ActionEvent::OutcomeUnknown,
        ActionEvent::Reconciled(ActionOutcome::Succeeded),
        ActionEvent::Reconciled(ActionOutcome::Failed),
        ActionEvent::Reconciled(ActionOutcome::KnownNoEffect),
        ActionEvent::DeniedBeforeIntent,
        ActionEvent::RestoredUnverified,
        ActionEvent::Retry,
        ActionEvent::RetryNeedsApproval,
    ];
    all.into_iter()
        .filter(|event| match event {
            ActionEvent::Retry | ActionEvent::RetryNeedsApproval => false,
            ActionEvent::Deny
            | ActionEvent::Cancel
            | ActionEvent::NeedApproval
            | ActionEvent::ApprovalAccepted
            | ActionEvent::PolicyNoApproval
            | ActionEvent::IntentCommitted
            | ActionEvent::MarkerCommitted
            | ActionEvent::FinalCheckDenied
            | ActionEvent::Acknowledged
            | ActionEvent::Succeeded
            | ActionEvent::Failed
            | ActionEvent::OutcomeUnknown
            | ActionEvent::Reconciled(_)
            | ActionEvent::DeniedBeforeIntent
            | ActionEvent::RestoredUnverified => true,
        })
        .collect()
}

/// Refuses an attempt state change that no listed action event produces.
fn action_state_follows(stored: ActionState, next: ActionState) -> Result<(), StoreError> {
    if next == stored
        || action_events()
            .iter()
            .any(|event| action_transition(stored, event) == Ok(next))
    {
        return Ok(());
    }
    Err(ambiguous())
}

/// Refuses a change to an execution reference that is already set, unless the epoch grows.
fn epoch_bound<T: PartialEq>(
    stored: &Option<T>,
    next: &Option<T>,
    new_epoch: bool,
) -> Result<(), StoreError> {
    if stored.is_some() && stored != next && !new_epoch {
        return Err(ambiguous());
    }
    Ok(())
}

/// Keeps a task moving forward.
///
/// The state follows the core task machine and `run_epoch` never goes down. An execution
/// reference that is set changes only together with a greater `run_epoch`. `context_refs` only
/// grow: the stored list stays a prefix of the new one.
fn task_forward(stored: &TaskRun, next: &TaskRun) -> Result<(), StoreError> {
    // A terminal task is final.
    if stored.state.is_terminal() && stored != next {
        return Err(ambiguous());
    }
    if next.run_epoch < stored.run_epoch {
        return Err(ambiguous());
    }
    // A cancellation request is recorded once, with its subject, and never withdrawn.
    if next.cancel_requested_at.is_some() != next.cancel_requested_by.is_some() {
        return Err(ambiguous());
    }
    set_once(&stored.cancel_requested_at, &next.cancel_requested_at)?;
    set_once(&stored.cancel_requested_by, &next.cancel_requested_by)?;
    let new_epoch = next.run_epoch > stored.run_epoch;
    epoch_bound(
        &stored.execution_profile_ref,
        &next.execution_profile_ref,
        new_epoch,
    )?;
    epoch_bound(
        &stored.execution_profile_acceptance_ref,
        &next.execution_profile_acceptance_ref,
        new_epoch,
    )?;
    epoch_bound(
        &stored.execution_admission_ref,
        &next.execution_admission_ref,
        new_epoch,
    )?;
    epoch_bound(
        &stored.execution_lease_ref,
        &next.execution_lease_ref,
        new_epoch,
    )?;
    if !next.context_refs.starts_with(&stored.context_refs) {
        return Err(ambiguous());
    }
    Ok(())
}

/// Keeps an attempt moving forward.
///
/// The state follows the core action machine without a retry. The approval reference and
/// binding digest are taken once, from `ApprovalPending`. The dispatch marker and the dispatch
/// authority snapshot are each set once.
fn attempt_forward(stored: &ActionIntent, next: &ActionIntent) -> Result<(), StoreError> {
    // A closed attempt is final; a retry is a new attempt row.
    if is_closed(stored.state) && stored != next {
        return Err(ambiguous());
    }
    action_state_follows(stored.state, next.state)?;
    let changed = next.approval_ref != stored.approval_ref
        || next.approval_binding_digest != stored.approval_binding_digest;
    if changed && (stored.approval_ref.is_some() || stored.state != ActionState::ApprovalPending) {
        return Err(ambiguous());
    }
    // The marker members are written only by the marker itself, and the intent time only by
    // the intent.
    let marking =
        stored.state == ActionState::IntentRecorded && next.state == ActionState::Dispatching;
    if !marking
        && (next.dispatch_started_at != stored.dispatch_started_at
            || next.dispatch_authority_snapshot != stored.dispatch_authority_snapshot)
    {
        return Err(ambiguous());
    }
    set_once(&stored.dispatch_started_at, &next.dispatch_started_at)?;
    set_once(
        &stored.dispatch_authority_snapshot,
        &next.dispatch_authority_snapshot,
    )?;
    let intending = stored.state == ActionState::Ready && next.state == ActionState::IntentRecorded;
    if !intending && next.intent_recorded_at != stored.intent_recorded_at {
        return Err(ambiguous());
    }
    Ok(())
}

/// Returns whether an attempt state is final: nothing about the attempt changes after it.
pub(crate) fn is_closed(state: ActionState) -> bool {
    matches!(
        state,
        ActionState::KnownNoEffect
            | ActionState::Succeeded
            | ActionState::Failed
            | ActionState::Denied
            | ActionState::Cancelled
    )
}

/// Refuses a change to a member whose stored value is not the unset value `unset`.
pub(crate) fn changes_only_from<T: PartialEq>(
    stored: &T,
    next: &T,
    unset: &[T],
) -> Result<(), StoreError> {
    if stored != next && !unset.contains(stored) {
        return Err(ambiguous());
    }
    Ok(())
}

/// Resolves a receipt once, and lets a partly settled reservation finish settling.
///
/// The acknowledgement and the outcome change only from `unknown`. The provider action, the
/// response digest, the bounded result, the outcome reason, and the status query reference are
/// each set once. The claim disposition changes only from `retained`. `usage_settlement` only gains
/// units: a unit it holds keeps its amount. The reservation disposition changes from `held`,
/// `unknown`, or `partial`; the store also requires a unit to be still held when it leaves
/// `partial`. `observed_at` and `durable_at` never go back. A receipt with a known outcome and a
/// `released` or `overage` disposition changes only to record late usage: new units in
/// `usage_settlement`, with the disposition `overage`.
fn receipt_resolves_once(stored: &ActionReceipt, next: &ActionReceipt) -> Result<(), StoreError> {
    if late_usage(stored, next)? {
        return Ok(());
    }
    let settled = matches!(
        stored.reservation_disposition,
        ReservationDisposition::Released | ReservationDisposition::Overage
    );
    if stored.outcome_state != OutcomeState::Unknown && settled && stored != next {
        return Err(ambiguous());
    }
    changes_only_from(
        &stored.acknowledgement_state,
        &next.acknowledgement_state,
        &[AckState::Unknown],
    )?;
    changes_only_from(
        &stored.outcome_state,
        &next.outcome_state,
        &[OutcomeState::Unknown],
    )?;
    set_once(&stored.provider_action_id, &next.provider_action_id)?;
    set_once(&stored.response_digest, &next.response_digest)?;
    set_once(&stored.bounded_result, &next.bounded_result)?;
    set_once(&stored.outcome_reason_code, &next.outcome_reason_code)?;
    set_once(&stored.status_query_ref, &next.status_query_ref)?;
    changes_only_from(
        &stored.claim_disposition,
        &next.claim_disposition,
        &[AuthorityDisposition::Retained],
    )?;
    changes_only_from(
        &stored.reservation_disposition,
        &next.reservation_disposition,
        &[
            ReservationDisposition::Held,
            ReservationDisposition::Unknown,
            ReservationDisposition::Partial,
        ],
    )?;
    let next_usage = budget_entries(&next.usage_settlement)?;
    for entry in budget_entries(&stored.usage_settlement)? {
        if !next_usage.contains(&entry) {
            return Err(ambiguous());
        }
    }
    if next.observed_at < stored.observed_at || next.durable_at < stored.durable_at {
        return Err(ambiguous());
    }
    Ok(())
}

/// Returns whether the update only records late usage: after the outcome is known,
/// `usage_settlement` gains at least one unit, keeps every unit it holds, and the disposition
/// becomes `overage`. Nothing else changes. A cost that arrives after settlement is never dropped.
pub(crate) fn late_usage(stored: &ActionReceipt, next: &ActionReceipt) -> Result<bool, StoreError> {
    if stored.outcome_state == OutcomeState::Unknown
        || next.reservation_disposition != ReservationDisposition::Overage
    {
        return Ok(false);
    }
    let before = budget_entries(&stored.usage_settlement)?;
    let after = budget_entries(&next.usage_settlement)?;
    let gains = after.len() > before.len() && before.iter().all(|entry| after.contains(entry));
    let mut rest = next.clone();
    rest.usage_settlement = stored.usage_settlement.clone();
    rest.reservation_disposition = stored.reservation_disposition;
    Ok(gains && rest == *stored)
}

/// Returns each unit and amount of a budget value list.
pub(crate) fn budget_entries(values: &BudgetValues) -> Result<Vec<(String, u64)>, StoreError> {
    let value = serde_json::to_value(values).map_err(|_| ambiguous())?;
    value
        .as_array()
        .ok_or_else(ambiguous)?
        .iter()
        .map(|entry| {
            let unit = entry["unit"].as_str().ok_or_else(ambiguous)?;
            let amount = entry["amount"].as_u64().ok_or_else(ambiguous)?;
            Ok((unit.to_owned(), amount))
        })
        .collect()
}

/// Returns the attempt's operation after checking that its claim scope names the attempt's own
/// organization, task, and operation.
fn scoped_operation(record: &ActionIntent) -> Result<Value, StoreError> {
    let scope = &record.claim_scope;
    if scope.org_id != record.org_id
        || scope.task_id != record.task_id
        || scope.operation_id != record.operation_id
    {
        return Err(ambiguous());
    }
    Ok(text(&record.operation_id))
}

/// The lease drain order: none, requested, acknowledged, draining, stopped. A drain keeps its
/// step or moves to a later one.
const DRAIN_ORDER: [DrainState; 5] = [
    DrainState::None,
    DrainState::Requested,
    DrainState::Acknowledged,
    DrainState::Draining,
    DrainState::Stopped,
];

/// The approval state transitions. `Denied`, `Expired` and `Consumed` are
/// terminal: no pair starts from them.
const APPROVAL_STEPS: [(ApprovalState, ApprovalState); 5] = [
    (ApprovalState::Pending, ApprovalState::Approved),
    (ApprovalState::Pending, ApprovalState::Denied),
    (ApprovalState::Pending, ApprovalState::Expired),
    (ApprovalState::Approved, ApprovalState::Consumed),
    (ApprovalState::Approved, ApprovalState::Expired),
];

fn drain_step(state: DrainState) -> Result<usize, StoreError> {
    DRAIN_ORDER
        .iter()
        .position(|step| *step == state)
        .ok_or_else(ambiguous)
}

/// Refuses a change to a member that is already set.
pub(crate) fn set_once<T: PartialEq>(
    stored: &Option<T>,
    next: &Option<T>,
) -> Result<(), StoreError> {
    if stored.is_some() && stored != next {
        return Err(ambiguous());
    }
    Ok(())
}

/// Keeps a lease moving forward.
///
/// The drain never moves back and `lifecycle_generation` never decreases. `drain_requested_at`,
/// `stopped_at`, and a stop `reason_code` are each set once. Once the stored lease is not live,
/// nothing else changes, so a stopped lease cannot be revived.
fn lease_forward(stored: &ExecutionLease, next: &ExecutionLease) -> Result<(), StoreError> {
    if drain_step(next.drain_state)? < drain_step(stored.drain_state)?
        || next.lifecycle_generation < stored.lifecycle_generation
    {
        return Err(ambiguous());
    }
    set_once(&stored.drain_requested_at, &next.drain_requested_at)?;
    set_once(&stored.stopped_at, &next.stopped_at)?;
    if stored.reason_code != ReasonCode::LeaseActive && next.reason_code != stored.reason_code {
        return Err(ambiguous());
    }
    let live = stored.drain_state == DrainState::None
        && stored.stopped_at.is_none()
        && stored.reason_code == ReasonCode::LeaseActive;
    if !live
        && (next.lifecycle_generation != stored.lifecycle_generation
            || next.evidence_refs != stored.evidence_refs)
    {
        return Err(ambiguous());
    }
    Ok(())
}

/// Allows only the approval transitions in `APPROVAL_STEPS`, and sets `consumed_by_claim` only on
/// the move to `Consumed`.
fn approval_forward(stored: &Approval, next: &Approval) -> Result<(), StoreError> {
    if next.state == stored.state {
        if next.consumed_by_claim != stored.consumed_by_claim {
            return Err(ambiguous());
        }
        return Ok(());
    }
    if !APPROVAL_STEPS.contains(&(stored.state, next.state)) {
        return Err(ambiguous());
    }
    let claim_ok = if next.state == ApprovalState::Consumed {
        stored.consumed_by_claim.is_none() && next.consumed_by_claim.is_some()
    } else {
        next.consumed_by_claim == stored.consumed_by_claim
    };
    if !claim_ok {
        return Err(ambiguous());
    }
    Ok(())
}

/// Implements `Stored`, so the static column list and the record's values come from one list.
macro_rules! stored {
    (
        $record:ty, $table:literal, $token:expr, key [$($key:literal),+],
        mutable [$($mutable:literal),* $(,)?],
        $(state [$($state:literal),+],)?
        |$r:ident| { $($column:literal => $value:expr),+ $(,)? }
        $(, held |$h:ident| $held:expr)?
        $(, check $check:path)?
        $(, rows $rows:path)?
        $(, touch $touch:path)?
        $(, other_unique $other:expr)?
    ) => {
        impl Stored for $record {
            const TABLE: &'static str = $table;
            const KEY: &'static [&'static str] = &[$($key),+];
            const COLUMNS: &'static [&'static str] = &[$($column,)+ "fixed_digest"];
            $(const STATE_COLUMNS: &'static [&'static str] = &[$($state),+];)?
            const MUTABLE: &'static [&'static str] = &[$($mutable),*];
            const TOKEN: Token = $token;
            $(const OTHER_UNIQUE: ReasonCode = $other;)?

            fn columns(&self) -> Result<Vec<(&'static str, Value)>, StoreError> {
                let $r = self;
                Ok(vec![$(($column, $value),)+ ("fixed_digest", fixed_digest(self)?)])
            }

            $(
                fn held_token(&self) -> Option<u64> {
                    let $h = self;
                    Some($held)
                }
            )?

            $(
                fn check_update(stored: &Self, next: &Self) -> Result<(), StoreError> {
                    $check(stored, next)
                }
            )?

            $(
                fn check_rows(
                    connection: &Connection,
                    stored: Option<&Self>,
                    next: &Self,
                ) -> Result<(), StoreError> {
                    $rows(connection, stored, next)
                }
            )?

            $(
                fn touch(stored: Option<&Self>, next: &Self, touched: &mut Touched) {
                    $touch(stored, next, touched)
                }
            )?
        }
    };
}

/// The serde name of a state enum, which is the value of its `state` column.
pub(crate) fn state_name<T: Serialize>(state: &T) -> Result<Value, StoreError> {
    match serde_json::to_value(state).map_err(|_| ambiguous())? {
        serde_json::Value::String(name) => Ok(Value::Text(name)),
        _ => Err(ambiguous()),
    }
}

stored!(
    TaskRun, "tasks", Token::Held("state_version"), key ["task_id"],
    mutable [
        "state", "state_version", "run_epoch", "execution_profile_ref",
        "execution_profile_acceptance_ref", "execution_admission_ref", "execution_lease_ref",
        "grant_ids", "active_action_id", "updated_at", "terminal_at", "cancel_requested_at",
        "cancel_requested_by", "external_refs", "context_refs",
    ],
    state ["state"],
    |r| {
        "task_id" => text(&r.task_id),
        "org_id" => text(&r.org_id),
        "state" => state_name(&r.state)?,
    }, held |r| r.state_version, check task_forward, rows rules::task_rows,
    touch rules::touch_task);

stored!(
AuthorityGrant, "grants", Token::Row, key ["grant_id", "grant_version"], mutable [],
|r| {
    "grant_id" => text(&r.grant_id),
    "grant_version" => integer(r.grant_version)?,
    "org_id" => text(&r.org_id),
    "task_id" => text(&r.task_id),
}, rows rules::grant_rows);

stored!(
Approval, "approvals", Token::Row, key ["approval_id"],
mutable ["state", "consumed_by_claim"],
state ["state"],
|r| {
    "approval_id" => text(&r.approval_id),
    "org_id" => text(&r.binding.scope.org_id),
    "task_id" => text(&r.binding.scope.task_id),
    "action_id" => text(&r.binding.scope.action_id),
    "operation_id" => text(&r.binding.scope.operation_id),
    "state" => state_name(&r.state)?,
}, check approval_forward, rows rules::approval_rows, touch rules::touch_approval);

stored!(
ActionIntent, "actions", Token::Row, key ["action_id", "attempt_id"],
mutable [
    "state", "intent_recorded_at", "dispatch_authority_snapshot", "dispatch_started_at",
    "approval_ref", "approval_binding_digest",
],
state ["state"],
|r| {
    "action_id" => text(&r.action_id),
    "attempt_id" => text(&r.attempt_id),
    "operation_id" => scoped_operation(r)?,
    "org_id" => text(&r.org_id),
    "task_id" => text(&r.task_id),
    "grant_id" => text(&r.grant_ref.id),
    "claim_id" => text(&r.claim_id),
    "budget_reservation_id" => text(&r.budget_reservation_id),
    "state" => state_name(&r.state)?,
}, check attempt_forward, rows rules::attempt_rows, touch rules::touch_attempt,
other_unique ReasonCode::InputAmbiguous);

stored!(
ActionReceipt, "receipts", Token::Row, key ["receipt_id"],
mutable [
    "acknowledgement_state", "outcome_state", "outcome_reason_code", "status_query_ref",
    "usage_settlement", "reservation_disposition", "observed_at", "durable_at",
    "claim_disposition", "provider_action_id", "response_digest", "bounded_result",
],
|r| {
    "receipt_id" => text(&r.receipt_id),
    "action_id" => text(&r.action_id),
    "attempt_id" => text(&r.attempt_id),
    "operation_id" => text(&r.operation_id),
}, check receipt_resolves_once, rows rules::receipt_rows, touch rules::touch_receipt,
other_unique ReasonCode::IdempotencyConflict);

stored!(
TaskContextRef, "context_refs", Token::Row, key ["context_ref_id", "version"], mutable [],
|r| {
    "context_ref_id" => text(&r.context_ref_id),
    "version" => integer(r.version)?,
    "task_id" => text(&r.task_id),
}, rows rules::context_ref_rows);

stored!(
PlacementDecisionRef, "placements", Token::Row, key ["placement_ref_id"], mutable [],
|r| {
    "placement_ref_id" => text(&r.placement_ref_id),
    "task_id" => text(&r.task_id),
    "action_or_inference_id" => text(&r.action_or_inference_id),
});

stored!(
ExecutionAssuranceProfile, "profiles", Token::Row, key ["profile_id", "profile_version"],
mutable [],
|r| {
    "profile_id" => text(&r.profile_id),
    "profile_version" => Value::Text(r.profile_version.clone()),
    "profile_digest" => true_profile_digest(r)?,
});

stored!(
    ExecutionProfileAcceptance, "acceptances", Token::Held("acceptance_version"),
    key ["acceptance_id"],
    mutable [],
    |r| {
        "acceptance_id" => text(&r.acceptance_id),
        "profile_id" => text(&r.execution_profile_ref.id),
        "profile_version" => Value::Text(r.execution_profile_ref.version.clone()),
        "profile_digest" => digest(&r.execution_profile_ref.digest),
    }, held |r| r.acceptance_version, rows rules::acceptance_rows);

stored!(
ExecutionAdmissionEvidence, "admission_evidence", Token::Row, key ["admission_id"],
mutable [],
|r| {
    "admission_id" => text(&r.admission_id),
    "org_id" => text(&r.org_id),
    "task_id" => text(&r.task_id),
    "run_epoch" => integer(r.run_epoch)?,
    "admission_result" => state_name(&r.admission_result)?,
}, rows rules::admission_rows);

stored!(
ExecutionLease, "leases", Token::Row, key ["lease_id"],
mutable [
    "drain_state", "drain_requested_at", "stopped_at", "reason_code", "evidence_refs",
    "lifecycle_generation",
],
|r| {
    "lease_id" => text(&r.lease_id),
    "org_id" => text(&r.org_id),
    "task_id" => text(&r.task_id),
    "run_epoch" => integer(r.run_epoch)?,
}, check lease_forward, rows rules::lease_rows, other_unique ReasonCode::InputAmbiguous);

stored!(
PolicyRecord, "policies", Token::Row, key ["policy_id", "policy_version"], mutable [],
|r| {
    "policy_id" => text(&r.policy_id),
    "policy_version" => integer(r.policy_version)?,
});

/// Generates the insert, get, versioned get, and update methods of a `row_version` record keyed
/// by one identifier.
macro_rules! record_methods {
    (
        $record:ty, $name:literal, $key:literal,
        $insert:ident, $get:ident, $get_versioned:ident, $update:ident
    ) => {
        #[doc = concat!("Inserts a `", $name, "` with `row_version` 0.")]
        ///
        #[doc = concat!("A second record with the same `", $key, "` fails with `IDEMPOTENCY_CONFLICT`.")]
        pub fn $insert(&mut self, record: &$record) -> Result<(), StoreError> {
            insert(self, record)
        }

        #[doc = concat!("Returns the `", $name, "` with this `", $key, "`, if one is stored.")]
        pub fn $get(&self, id: &Id) -> Result<Option<$record>, StoreError> {
            select_one(self.connection, &[($key, text(id))], "seq DESC")
        }

        #[doc = concat!("Returns the `", $name, "` with this `", $key, "` and its `row_version`.")]
        pub fn $get_versioned(&self, id: &Id) -> Result<Option<($record, u64)>, StoreError> {
            select_versioned(self.connection, &[($key, text(id))], "seq DESC")
        }

        #[doc = concat!("Replaces the stored `", $name, "` that has the record's `", $key, "`.")]
        ///
        #[doc = row_version_rule!()]
        pub fn $update(
            &mut self,
            record: &$record,
            expected_version: u64,
        ) -> Result<(), StoreError> {
            update(self, record, expected_version)
        }
    };
}

/// The update rule for a table whose token is the store-owned `row_version`.
macro_rules! row_version_rule {
    () => {
        "The token is the store-owned `row_version`, which is 0 after insert. The update fails \
         with `INPUT_AMBIGUOUS` when the stored row has the key but the record changes a member \
         outside the table's mutable list, and with `STALE_STATE_VERSION` when no row has the \
         key or the stored `row_version` differs from `expected_version`. A refused update changes \
         nothing. On success the stored `row_version` becomes `expected_version + 1`."
    };
}

/// The update rule for a table whose token is a version field inside the record.
macro_rules! held_version_rule {
    ($field:literal) => {
        concat!(
            "The token is `",
            $field,
            "`. The update fails with `INPUT_AMBIGUOUS` unless `record.",
            $field,
            "` equals `expected_version + 1`, or when the stored row has the key but the \
             record changes a member outside the table's mutable list. It fails with \
             `STALE_STATE_VERSION` when no row has the key or the stored `",
            $field,
            "` differs from `expected_version`. A refused update changes nothing."
        )
    };
}

/// The note on state transitions shared by `update_task` and `update_action`.
macro_rules! transition_rule {
    ($machine:literal, $function:literal) => {
        concat!(
            "A change of `state` must be a transition of the core ", $machine, " state machine: \
             the update fails with `INPUT_AMBIGUOUS` unless some event takes the stored state to \
             the new one through [`", $function, "`](task_runtime_core::state::", $function, ")."
        )
    };
}

impl Tx<'_> {
    /// Inserts a `TaskRun`. The stored token is the record's `state_version`.
    ///
    /// The task must be in `Created` at `state_version` 0 and run epoch 0, with no execution
    /// reference, active action, terminal time, or cancellation request, and every listed context
    /// reference must be stored for this task; otherwise the insert fails with `INPUT_AMBIGUOUS`.
    /// A second record with the same `task_id` fails with `IDEMPOTENCY_CONFLICT`.
    pub fn insert_task(&mut self, record: &TaskRun) -> Result<(), StoreError> {
        let epoch = self.database_epoch()?;
        insert(self, record)?;
        self.writable()?.execute(
            "UPDATE tasks SET created_database_epoch=?, created_at_ms=? WHERE task_id=?",
            (
                &epoch,
                integer(record.created_at.unix_ms())?,
                record.task_id.as_str(),
            ),
        )?;
        Ok(())
    }

    /// Reads the current database epoch in this transaction.
    pub fn database_epoch(&self) -> Result<String, StoreError> {
        self.neuron_epoch()
    }

    /// Read an optional database metadata value.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .connection
            .query_row("SELECT value FROM meta WHERE key=?", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }

    /// Insert or replace one database metadata value.
    pub fn set_meta(&mut self, key: &str, value: &str) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [key, value],
        )?;
        Ok(())
    }

    /// Remove a metadata value in this transaction.
    pub fn delete_meta(&mut self, key: &str) -> Result<(), StoreError> {
        self.writable()?
            .execute("DELETE FROM meta WHERE key=?1", [key])?;
        Ok(())
    }

    /// The immutable epoch at creation. Missing stamps cannot authorize work.
    pub fn task_created_database_epoch(&self, task_id: &Id) -> Result<Option<String>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT created_database_epoch FROM tasks WHERE task_id=?",
                [task_id.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }

    /// Returns the `TaskRun` with this `task_id`, if one is stored.
    pub fn get_task(&self, task_id: &Id) -> Result<Option<TaskRun>, StoreError> {
        select_one(self.connection, &[("task_id", text(task_id))], "seq DESC")
    }

    /// Replaces the stored `TaskRun` that has the record's `task_id`.
    ///
    #[doc = held_version_rule!("state_version")]
    ///
    #[doc = transition_rule!("task", "task_transition")]
    ///
    /// A terminal task never changes, and a cancellation request is recorded once with its
    /// subject. The `run_epoch` never goes down and rises only while no attempt of the task holds
    /// an open intent. `execution_profile_ref`, `execution_profile_acceptance_ref`,
    /// `execution_admission_ref` and `execution_lease_ref` change only while unset or together
    /// with a greater `run_epoch`; when they change, and when the task starts, they must name the
    /// stored rows of this task at this epoch. `context_refs` only grow at the end. Each of these
    /// refusals is `INPUT_AMBIGUOUS`. The module documentation lists every rule.
    pub fn update_task(
        &mut self,
        record: &TaskRun,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)
    }

    /// Returns every `TaskRun` of the organization, in insertion order.
    pub fn list_tasks(&self, org_id: &Id) -> Result<Vec<TaskRun>, StoreError> {
        select(
            self.connection,
            &[("org_id", text(org_id))],
            None,
            "seq ASC",
        )
    }

    /// Inserts an `AuthorityGrant` with `row_version` 0.
    ///
    /// A grant is identified by `grant_id` and `grant_version` together, because the version is
    /// part of its immutable identity; a reissued grant is a new row with a greater version, in the
    /// same organization and task as every stored version, or the insert fails with
    /// `INPUT_AMBIGUOUS`. A second record with the same pair fails with `IDEMPOTENCY_CONFLICT`.
    /// The task must be stored by the time the transaction commits.
    pub fn insert_grant(&mut self, record: &AuthorityGrant) -> Result<(), StoreError> {
        if record.lineage.is_some() {
            return Err(StoreError::Reason(ReasonCode::GrantMissing));
        }
        self.insert_tree_member(record)
    }
    pub(crate) fn insert_tree_member(&mut self, record: &AuthorityGrant) -> Result<(), StoreError> {
        record.validate()?;
        if let Some(old) = self.current_grant(&record.grant_id)? {
            if old.org_unit_id.is_some() && old.org_unit_id != record.org_unit_id {
                return Err(ReasonCode::OrgUnitUnknown.into());
            }
            self.check_lineage(&old)?;
            if old.bounded_tree() || record.bounded_tree() {
                return Err(StoreError::Reason(ReasonCode::GrantRevoked));
            }
        }
        insert(self, record)?;
        self.writable()?.execute(
            "UPDATE grants SET root_grant_id=?1,parent_grant_id=?2 WHERE grant_id=?3 AND \
                 grant_version=?4",
            rusqlite::params![
                record.root_id().as_str(),
                record.lineage.as_ref().map(|l| l.parent_grant_id.as_str()),
                record.grant_id.as_str(),
                integer(record.grant_version)?
            ],
        )?;
        Ok(())
    }

    /// Returns the `AuthorityGrant` with this `(grant_id, grant_version)`, if one is stored.
    pub fn get_grant(
        &self,
        grant_id: &Id,
        grant_version: u64,
    ) -> Result<Option<AuthorityGrant>, StoreError> {
        Ok(self
            .get_grant_versioned(grant_id, grant_version)?
            .map(|(record, _)| record))
    }

    /// Returns the grant's current version: the stored `AuthorityGrant` with this `grant_id` and
    /// the greatest `grant_version`.
    pub fn current_grant(&self, grant_id: &Id) -> Result<Option<AuthorityGrant>, StoreError> {
        select_one(
            self.connection,
            &[("grant_id", text(grant_id))],
            "grant_version DESC",
        )
    }

    /// Returns the `AuthorityGrant` with this `(grant_id, grant_version)` and its `row_version`.
    pub fn get_grant_versioned(
        &self,
        grant_id: &Id,
        grant_version: u64,
    ) -> Result<Option<(AuthorityGrant, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[
                ("grant_id", text(grant_id)),
                ("grant_version", integer(grant_version)?),
            ],
            "seq DESC",
        )
    }

    /// Replaces the stored `AuthorityGrant` that has the record's `(grant_id, grant_version)`.
    ///
    #[doc = row_version_rule!()]
    ///
    /// A grant has no mutable member, so only an update with unchanged content succeeds.
    pub fn update_grant(
        &mut self,
        record: &AuthorityGrant,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)
    }

    record_methods!(
        Approval,
        "Approval",
        "approval_id",
        insert_approval,
        get_approval,
        get_approval_versioned,
        update_approval
    );

    /// Inserts one attempt of an action with `row_version` 0.
    ///
    /// The attempt must be the first attempt of its action, in `Proposed`, or a retry of a
    /// `KnownNoEffect` attempt, as the module documentation describes, on its task's current run
    /// epoch, profile, acceptance, and one of its task's grants; otherwise the insert fails with
    /// `INPUT_AMBIGUOUS`. A second record with the same `(action_id, attempt_id)` fails with
    /// `IDEMPOTENCY_CONFLICT`.
    pub fn insert_action(&mut self, record: &ActionIntent) -> Result<(), StoreError> {
        insert(self, record)
    }

    /// Returns the current attempt of the action, which is the attempt inserted last.
    pub fn get_action(&self, action_id: &Id) -> Result<Option<ActionIntent>, StoreError> {
        select_one(
            self.connection,
            &[("action_id", text(action_id))],
            "seq DESC",
        )
    }

    /// Returns the current attempt of the action and its `row_version`.
    pub fn get_action_versioned(
        &self,
        action_id: &Id,
    ) -> Result<Option<(ActionIntent, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[("action_id", text(action_id))],
            "seq DESC",
        )
    }

    /// Replaces the stored attempt that has the record's `(action_id, attempt_id)`.
    ///
    #[doc = row_version_rule!()]
    ///
    #[doc = transition_rule!("action", "action_transition")]
    /// A retry is refused: it is a new attempt, inserted with [`Tx::insert_action`].
    ///
    /// A closed attempt never changes. `approval_ref` and `approval_binding_digest` are taken
    /// once, while the stored attempt is in `ApprovalPending`. `dispatch_started_at` and
    /// `dispatch_authority_snapshot` are each set once. A state change needs the rows its step
    /// writes, as the module documentation lists; the dispatch gate refuses with
    /// `PROFILE_WITHDRAWN` or a quarantine's reason, and every other refusal is
    /// `INPUT_AMBIGUOUS`.
    ///
    /// A move to `Dispatching` needs the snapshot to name the attempt's acceptance, the task's
    /// lease, and the task's admission, as the stored rows do. `Store::commit_marker` also compares
    /// the trust source version, the withdrawal status and version, and the trusted time with the
    /// rows. A close as `KnownNoEffect` from `IntentRecorded`, `Dispatching`, or `ReconcileNeeded`
    /// needs a retained claim disposition on its receipt while the claim row of its scope exists.
    pub fn update_action(
        &mut self,
        record: &ActionIntent,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)?;
        if record.adapter_id == task_runtime_core::mcp::ADAPTER
            && matches!(
                record.state,
                task_runtime_core::records::action_intent::ActionState::KnownNoEffect
                    | task_runtime_core::records::action_intent::ActionState::Denied
                    | task_runtime_core::records::action_intent::ActionState::Cancelled
            )
        {
            self.writable()?.execute(
                "DELETE FROM mcp_ephemeral_args WHERE attempt_id=?1",
                [record.attempt_id.as_str()],
            )?;
        }
        Ok(())
    }

    /// Returns the current attempt of each action of the task, ordered by that attempt's
    /// insertion.
    pub fn list_actions(&self, task_id: &Id) -> Result<Vec<ActionIntent>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            Some(
                "seq = (SELECT max(attempt.seq) FROM actions AS attempt \
                 WHERE attempt.action_id = actions.action_id)",
            ),
            "seq ASC",
        )
    }

    /// Returns every approval of the task, in insertion order.
    pub fn list_task_approvals(&self, task_id: &Id) -> Result<Vec<Approval>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Returns every version of every grant of the task, in insertion order.
    pub fn list_task_grants(&self, task_id: &Id) -> Result<Vec<AuthorityGrant>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Returns every placement of the task, in insertion order.
    pub fn list_task_placements(
        &self,
        task_id: &Id,
    ) -> Result<Vec<PlacementDecisionRef>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Returns the admission evidence of every run epoch of the task, in insertion order.
    pub fn list_task_admission_evidence(
        &self,
        task_id: &Id,
    ) -> Result<Vec<ExecutionAdmissionEvidence>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Returns the lease of every run epoch of the task, in insertion order.
    pub fn list_task_leases(&self, task_id: &Id) -> Result<Vec<ExecutionLease>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Returns the number of stored rows that belong to the task: the task, its attempts, the
    /// receipts of those attempts, its approvals, every version of its grants and context
    /// references, its placements, its admission evidence, and its leases. It decodes no row.
    pub fn count_task_records(&self, task_id: &Id) -> Result<u64, StoreError> {
        let count: i64 =
            self.connection
                .query_row(COUNT_TASK_RECORDS, [task_id.as_str()], |row| row.get(0))?;
        u64::try_from(count).map_err(|_| ambiguous())
    }

    /// Returns every attempt of every action of the task, oldest first.
    pub fn list_task_attempts(&self, task_id: &Id) -> Result<Vec<ActionIntent>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Returns every attempt of the action, oldest first.
    pub fn list_attempts(&self, action_id: &Id) -> Result<Vec<ActionIntent>, StoreError> {
        select(
            self.connection,
            &[("action_id", text(action_id))],
            None,
            "seq ASC",
        )
    }

    /// Inserts an `ActionReceipt` with `row_version` 0.
    ///
    /// An attempt has at most one receipt: a second record with the same `receipt_id`, or a second
    /// receipt of the same attempt, fails with `IDEMPOTENCY_CONFLICT`. The attempt must be stored
    /// with the receipt's `operation_id` by the time the transaction commits.
    pub fn insert_receipt(&mut self, record: &ActionReceipt) -> Result<(), StoreError> {
        insert(self, record)
    }

    /// Returns the `ActionReceipt` with this `receipt_id`, if one is stored.
    pub fn get_receipt(&self, receipt_id: &Id) -> Result<Option<ActionReceipt>, StoreError> {
        select_one(
            self.connection,
            &[("receipt_id", text(receipt_id))],
            "seq DESC",
        )
    }

    /// Returns the `ActionReceipt` with this `receipt_id` and its `row_version`.
    pub fn get_receipt_versioned(
        &self,
        receipt_id: &Id,
    ) -> Result<Option<(ActionReceipt, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[("receipt_id", text(receipt_id))],
            "seq DESC",
        )
    }

    /// Replaces the stored `ActionReceipt` that has the record's `receipt_id`.
    ///
    #[doc = row_version_rule!()]
    ///
    /// `acknowledgement_state` and `outcome_state` change only from `unknown`.
    /// `provider_action_id`, `response_digest`, `bounded_result`, `outcome_reason_code` and
    /// `status_query_ref` are each set once. `claim_disposition` changes only from `retained`.
    /// `usage_settlement` only gains units, and a unit keeps its amount. `reservation_disposition`
    /// changes from `held` or `unknown`, or from `partial` while the attempt's reservation still
    /// holds a unit. `observed_at` and `durable_at` never go back. A receipt with a known outcome
    /// and a `released` or `overage` disposition never changes. On a closed attempt, the
    /// acknowledgement, the outcome, the outcome reason, the claim disposition, and the approval
    /// disposition never change. A receipt that a transaction writes for an attempt the same
    /// transaction leaves in `ReconcileNeeded` has an unknown outcome. Each of these refusals is
    /// `INPUT_AMBIGUOUS`.
    pub fn update_receipt(
        &mut self,
        record: &ActionReceipt,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)
    }

    /// Returns the receipt of the attempt, if one is stored. An attempt has at most one receipt.
    pub fn get_receipt_for(
        &self,
        action_id: &Id,
        attempt_id: &Id,
    ) -> Result<Option<(ActionReceipt, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[
                ("action_id", text(action_id)),
                ("attempt_id", text(attempt_id)),
            ],
            "seq DESC",
        )
    }

    /// Inserts a `TaskContextRef` with `row_version` 0.
    ///
    /// A second record with the same `(context_ref_id, version)` fails with
    /// `IDEMPOTENCY_CONFLICT`. A new content version is a new row, with a greater version than
    /// every stored one and the same task, or the insert fails with `INPUT_AMBIGUOUS`. The task
    /// must be stored by the time the transaction commits.
    pub fn insert_context_ref(&mut self, record: &TaskContextRef) -> Result<(), StoreError> {
        insert(self, record)
    }

    /// Returns the `TaskContextRef` with this `(context_ref_id, version)`, if one is stored.
    pub fn get_context_ref(
        &self,
        context_ref_id: &Id,
        version: u64,
    ) -> Result<Option<TaskContextRef>, StoreError> {
        Ok(self
            .get_context_ref_versioned(context_ref_id, version)?
            .map(|(record, _)| record))
    }

    /// Returns the `TaskContextRef` with this `(context_ref_id, version)` and its `row_version`.
    pub fn get_context_ref_versioned(
        &self,
        context_ref_id: &Id,
        version: u64,
    ) -> Result<Option<(TaskContextRef, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[
                ("context_ref_id", text(context_ref_id)),
                ("version", integer(version)?),
            ],
            "seq DESC",
        )
    }

    /// Returns the current version of the context reference: the stored `TaskContextRef` with
    /// this `context_ref_id` and the greatest `version`.
    pub fn current_context_ref(
        &self,
        context_ref_id: &Id,
    ) -> Result<Option<TaskContextRef>, StoreError> {
        select_one(
            self.connection,
            &[("context_ref_id", text(context_ref_id))],
            "version DESC",
        )
    }

    /// Returns every context reference version of the task, in insertion order.
    pub fn list_context_refs(&self, task_id: &Id) -> Result<Vec<TaskContextRef>, StoreError> {
        select(
            self.connection,
            &[("task_id", text(task_id))],
            None,
            "seq ASC",
        )
    }

    /// Replaces the stored `TaskContextRef` that has the record's `(context_ref_id, version)`.
    ///
    #[doc = row_version_rule!()]
    ///
    /// A context reference has no mutable member, so only an update with unchanged content
    /// succeeds.
    pub fn update_context_ref(
        &mut self,
        record: &TaskContextRef,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)
    }

    record_methods!(
        PlacementDecisionRef,
        "PlacementDecisionRef",
        "placement_ref_id",
        insert_placement,
        get_placement,
        get_placement_versioned,
        update_placement
    );

    /// Inserts an `ExecutionAssuranceProfile` with `row_version` 0.
    ///
    /// A profile is identified by `profile_id` and `profile_version` together, because its
    /// semantic version is part of its immutable identity. A second record with the same pair
    /// fails with `IDEMPOTENCY_CONFLICT`; another version of the same profile is a new row.
    pub fn insert_profile(&mut self, record: &ExecutionAssuranceProfile) -> Result<(), StoreError> {
        insert(self, record)
    }

    /// Returns the `ExecutionAssuranceProfile` with this `(profile_id, profile_version)`, if one
    /// is stored.
    pub fn get_profile(
        &self,
        profile_id: &Id,
        profile_version: &str,
    ) -> Result<Option<ExecutionAssuranceProfile>, StoreError> {
        Ok(self
            .get_profile_versioned(profile_id, profile_version)?
            .map(|(record, _)| record))
    }

    /// Returns the `ExecutionAssuranceProfile` with this `(profile_id, profile_version)` and its
    /// `row_version`.
    pub fn get_profile_versioned(
        &self,
        profile_id: &Id,
        profile_version: &str,
    ) -> Result<Option<(ExecutionAssuranceProfile, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[
                ("profile_id", text(profile_id)),
                ("profile_version", Value::Text(profile_version.to_owned())),
            ],
            "seq DESC",
        )
    }

    /// Replaces the stored `ExecutionAssuranceProfile` that has the record's
    /// `(profile_id, profile_version)`.
    ///
    #[doc = row_version_rule!()]
    pub fn update_profile(
        &mut self,
        record: &ExecutionAssuranceProfile,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)
    }

    /// Inserts an `ExecutionProfileAcceptance`. The stored token is its `acceptance_version`.
    ///
    /// Acceptances are insert-only: every accept or withdraw decision is a new record under a new
    /// `acceptance_id`, and earlier decisions stay readable. An `acceptance_id` that an evidence
    /// entry of kind `rejected_acceptance` already used is refused with `INPUT_AMBIGUOUS`. A
    /// decision takes the current `acceptance_version` of its profile version plus one, or 1 for
    /// the first; a rejected
    /// decision is never stored, and a withdrawal needs an earlier decision. Each of these
    /// refusals is `INPUT_AMBIGUOUS`. A second record with the same `acceptance_id` fails with
    /// `IDEMPOTENCY_CONFLICT`. A decision at an `acceptance_version` already stored, as when two
    /// decisions race for one version, fails with `STALE_STATE_VERSION`. By the
    /// time the transaction commits, the profile version must be stored with the digest that
    /// `execution_profile_ref` names; otherwise the commit fails with `INPUT_AMBIGUOUS`.
    pub fn insert_acceptance(
        &mut self,
        record: &ExecutionProfileAcceptance,
    ) -> Result<(), StoreError> {
        insert(self, record)
    }

    /// Returns the `ExecutionProfileAcceptance` with this `acceptance_id`, if one is stored.
    pub fn get_acceptance(
        &self,
        acceptance_id: &Id,
    ) -> Result<Option<ExecutionProfileAcceptance>, StoreError> {
        select_one(
            self.connection,
            &[("acceptance_id", text(acceptance_id))],
            "seq DESC",
        )
    }

    /// Returns every acceptance of the profile version, in insertion order.
    ///
    /// Acceptances are counted per profile version, so a decision about one version never stands
    /// for another.
    pub fn list_acceptances(
        &self,
        profile_id: &Id,
        profile_version: &str,
    ) -> Result<Vec<ExecutionProfileAcceptance>, StoreError> {
        select(
            self.connection,
            &[
                ("profile_id", text(profile_id)),
                ("profile_version", Value::Text(profile_version.to_owned())),
            ],
            None,
            "seq ASC",
        )
    }

    /// Returns the acceptance of the profile version with the greatest `acceptance_version`.
    ///
    /// The lookup takes the profile version as well as the identifier, because acceptances are
    /// counted per profile version.
    pub fn current_acceptance(
        &self,
        profile_id: &Id,
        profile_version: &str,
    ) -> Result<Option<ExecutionProfileAcceptance>, StoreError> {
        select_one(
            self.connection,
            &[
                ("profile_id", text(profile_id)),
                ("profile_version", Value::Text(profile_version.to_owned())),
            ],
            "acceptance_version DESC",
        )
    }

    record_methods!(
        ExecutionAdmissionEvidence,
        "ExecutionAdmissionEvidence",
        "admission_id",
        insert_admission_evidence,
        get_admission_evidence,
        get_admission_evidence_versioned,
        update_admission_evidence
    );

    record_methods!(
        ExecutionLease,
        "ExecutionLease",
        "lease_id",
        insert_lease,
        get_lease,
        get_lease_versioned,
        update_lease
    );

    /// Inserts a `PolicyRecord` with `row_version` 0.
    ///
    /// A second record with the same `(policy_id, policy_version)` fails with
    /// `IDEMPOTENCY_CONFLICT`.
    pub fn insert_policy(&mut self, record: &PolicyRecord) -> Result<(), StoreError> {
        insert(self, record)
    }

    /// Returns the `PolicyRecord` with this `(policy_id, policy_version)`, if one is stored.
    pub fn get_policy(
        &self,
        policy_id: &Id,
        policy_version: u64,
    ) -> Result<Option<PolicyRecord>, StoreError> {
        Ok(self
            .get_policy_versioned(policy_id, policy_version)?
            .map(|(record, _)| record))
    }

    /// Returns the `PolicyRecord` with this `(policy_id, policy_version)` and its `row_version`.
    pub fn get_policy_versioned(
        &self,
        policy_id: &Id,
        policy_version: u64,
    ) -> Result<Option<(PolicyRecord, u64)>, StoreError> {
        select_versioned(
            self.connection,
            &[
                ("policy_id", text(policy_id)),
                ("policy_version", integer(policy_version)?),
            ],
            "seq DESC",
        )
    }

    /// Replaces the stored `PolicyRecord` that has the record's `(policy_id, policy_version)`.
    ///
    #[doc = row_version_rule!()]
    pub fn update_policy(
        &mut self,
        record: &PolicyRecord,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        update(self, record, expected_version)
    }

    /// Records the claim of an attempt: its `claim_id`, its `claim_scope`, and its `action_id`.
    ///
    /// A claim is created only in the transaction that records its attempt's intent; a
    /// transaction that inserts a claim without moving that attempt from `Ready` to
    /// `IntentRecorded` fails at commit with `INPUT_AMBIGUOUS`. A claim scope that does not name
    /// the attempt's own organization, task, and operation fails with `INPUT_AMBIGUOUS`. A second
    /// claim for the same `(org_id, task_id, operation_id)`, or a second use of `claim_id`, fails
    /// with `IDEMPOTENCY_CONFLICT`. The task must be stored by the time the transaction commits.
    pub fn insert_claim_for(&mut self, attempt: &ActionIntent) -> Result<(), StoreError> {
        scoped_operation(attempt)?;
        let scope = &attempt.claim_scope;
        self.writable()?
            .execute(
                "INSERT INTO claims (claim_id, org_id, task_id, operation_id, action_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                [
                    attempt.claim_id.as_str(),
                    scope.org_id.as_str(),
                    scope.task_id.as_str(),
                    scope.operation_id.as_str(),
                    attempt.action_id.as_str(),
                ],
            )
            .map_err(|error| unique_as(error, ReasonCode::IdempotencyConflict))?;
        self.touched
            .claims
            .insert(attempt.claim_id.as_str().to_owned());
        Ok(())
    }

    /// Returns the claim identifier recorded for the scope, if any.
    pub fn get_claim(&self, scope: &ClaimScope) -> Result<Option<Id>, StoreError> {
        let stored: Option<String> = self
            .connection
            .query_row(
                "SELECT claim_id FROM claims \
                 WHERE org_id = ?1 AND task_id = ?2 AND operation_id = ?3",
                [
                    scope.org_id.as_str(),
                    scope.task_id.as_str(),
                    scope.operation_id.as_str(),
                ],
                |row| row.get(0),
            )
            .optional()?;
        stored
            .map(|text| Id::parse(&text).map_err(|_| ambiguous()))
            .transpose()
    }
    /// Returns every task in one of `states`, in insertion order.
    pub fn list_tasks_in_states(&self, states: &[TaskState]) -> Result<Vec<TaskRun>, StoreError> {
        let names = state_list(states)?;
        select(
            self.connection,
            &[],
            Some(&format!("state IN ({names})")),
            "seq ASC",
        )
    }

    /// Returns every attempt in one of `states`, in insertion order.
    pub fn list_attempts_in_states(
        &self,
        states: &[ActionState],
    ) -> Result<Vec<ActionIntent>, StoreError> {
        let names = state_list(states)?;
        select(
            self.connection,
            &[],
            Some(&format!("state IN ({names})")),
            "seq ASC",
        )
    }

    /// Returns every approval in `state`, in insertion order.
    pub fn list_approvals_in_state(
        &self,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, StoreError> {
        select(
            self.connection,
            &[("state", state_name(&state)?)],
            None,
            "seq ASC",
        )
    }
}

/// Builds a quoted SQL list of state names. The names come from the state enums, never from
/// input, and each is checked to hold only letters and underscores.
fn state_list<T: Serialize>(states: &[T]) -> Result<String, StoreError> {
    let mut names = Vec::with_capacity(states.len());
    for state in states {
        let Value::Text(name) = state_name(state)? else {
            return Err(ambiguous());
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphabetic() || c == '_') {
            return Err(ambiguous());
        }
        names.push(format!("'{name}'"));
    }
    if names.is_empty() {
        return Ok("NULL".to_owned());
    }
    Ok(names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::{select_sql, COUNT_TASK_RECORDS};
    use crate::{OpenOptions, Store};
    use task_runtime_core::ids::Id;
    use task_runtime_core::records::action_intent::ActionIntent;
    use task_runtime_core::records::admission::ExecutionAdmissionEvidence;
    use task_runtime_core::records::approval::Approval;
    use task_runtime_core::records::context_ref::TaskContextRef;
    use task_runtime_core::records::grant::AuthorityGrant;
    use task_runtime_core::records::lease::ExecutionLease;
    use task_runtime_core::records::placement_ref::PlacementDecisionRef;

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("store.db"),
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: Id::parse("db_00000000000000000000000000000001").unwrap(),
            },
        )
        .unwrap();
        (dir, store)
    }

    /// The lines of the query plan of a statement with one parameter.
    fn plan_of(store: &Store, sql: &str) -> Vec<String> {
        store
            .read(|tx| {
                let mut statement = tx
                    .connection
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let lines: Vec<String> = statement
                    .query_map(["task"], |row| row.get(3))?
                    .collect::<Result<_, _>>()?;
                Ok(lines)
            })
            .unwrap()
    }

    fn assert_no_scan(name: &str, plan: &[String]) {
        assert!(
            !plan
                .iter()
                .any(|line| line.starts_with("SCAN") && line != "SCAN CONSTANT ROW"),
            "{name} scans a table: {plan:?}"
        );
    }

    #[test]
    fn no_list_or_count_of_the_records_of_a_task_scans_a_table() {
        let (_dir, store) = open();
        let lists = [
            (
                "approvals",
                select_sql::<Approval>(&["task_id"], None, "seq ASC", None),
            ),
            (
                "grants",
                select_sql::<AuthorityGrant>(&["task_id"], None, "seq ASC", None),
            ),
            (
                "placements",
                select_sql::<PlacementDecisionRef>(&["task_id"], None, "seq ASC", None),
            ),
            (
                "attempts",
                select_sql::<ActionIntent>(&["task_id"], None, "seq ASC", None),
            ),
            (
                "context references",
                select_sql::<TaskContextRef>(&["task_id"], None, "seq ASC", None),
            ),
            (
                "admission evidence",
                select_sql::<ExecutionAdmissionEvidence>(&["task_id"], None, "seq ASC", None),
            ),
            (
                "leases",
                select_sql::<ExecutionLease>(&["task_id"], None, "seq ASC", None),
            ),
            ("quarantines", crate::quarantine::task_quarantines_sql()),
            ("count", COUNT_TASK_RECORDS.to_owned()),
        ];
        for (name, sql) in lists {
            assert_no_scan(name, &plan_of(&store, &sql));
        }
    }
}
