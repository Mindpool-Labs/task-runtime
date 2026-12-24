//! Inference requests: one model request made for a task, and the reservation that bounds it.
//!
//! A request is inserted in `reserved` in the transaction that reserves its budget, and only
//! while the task passes the dispatch gate. It becomes `settled` when [`Tx::settle`] releases
//! the last unit its reservation holds. Recovery marks a request still `reserved` after a crash
//! as `unknown`; its reservation stays held until an authoritative settlement.

use crate::records::{self, text};
use crate::rules;
use crate::writer::Tx;
use crate::StoreError;
use rusqlite::{params, Connection, OptionalExtension, Row};
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::grant::AuthorityGrant;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::task_run::TaskRun;

/// The settlement state of an inference request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InferenceState {
    /// Budget is reserved and no settlement is recorded.
    Reserved,
    /// The request was open when the runtime stopped; its cost is not known, so its reservation
    /// stays held.
    Unknown,
    /// Every reserved unit is settled.
    Settled,
}

impl InferenceState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Unknown => "unknown",
            Self::Settled => "settled",
        }
    }

    fn parse(text: &str) -> Result<Self, StoreError> {
        match text {
            "reserved" => Ok(Self::Reserved),
            "unknown" => Ok(Self::Unknown),
            "settled" => Ok(Self::Settled),
            _ => Err(ambiguous()),
        }
    }
}

/// One inference request of a task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InferenceRequestRow {
    /// The request identifier.
    pub inference_id: Id,
    /// The organization of the task.
    pub org_id: Id,
    /// The task that makes the request.
    pub task_id: Id,
    /// The task's run epoch when the request was made.
    pub run_epoch: u64,
    /// The subject the request acts for.
    pub subject: String,
    /// The placement decision that selected the endpoint and model.
    pub placement_ref_id: Id,
    /// The selected model.
    pub model_ref: String,
    /// The selected endpoint.
    pub endpoint_ref: String,
    /// The digest of the prompt or context sent.
    pub context_digest: Digest,
    /// The largest number of units the request may use.
    pub max_units: u64,
    /// The grant the request is charged to.
    pub grant_id: Id,
    /// The version of that grant.
    pub grant_version: u64,
    /// The reservation that bounds the request's cost.
    pub reservation_id: Id,
    /// The settlement state.
    pub state: InferenceState,
    /// When the request was made.
    pub created_at: Instant,
    /// When the last reserved unit settled.
    pub settled_at: Option<Instant>,
}

fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

fn parse_id(text: &str) -> Result<Id, StoreError> {
    Id::parse(text).map_err(|_| ambiguous())
}

fn integer(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| ambiguous())
}

/// The largest integer the canonical form carries: 2^53 - 1. A request above it could never be
/// named by an evidence entry.
const MAX_UNITS: u64 = 9_007_199_254_740_991;

fn bounded(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512
}

const COLUMNS: &str = "inference_id, org_id, task_id, run_epoch, subject, placement_ref_id, \
     model_ref, endpoint_ref, context_digest, max_units, grant_id, grant_version, reservation_id, \
     state, created_at, settled_at, row_version";

type Columns = (
    String,
    String,
    String,
    i64,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    String,
    String,
    String,
    Option<String>,
    i64,
);

fn read(row: &Row<'_>) -> rusqlite::Result<Columns> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
    ))
}

fn decode(columns: Columns) -> Result<(InferenceRequestRow, u64), StoreError> {
    let (
        inference_id,
        org_id,
        task_id,
        run_epoch,
        subject,
        placement_ref_id,
        model_ref,
        endpoint_ref,
        context_digest,
        max_units,
        grant_id,
        grant_version,
        reservation_id,
        state,
        created_at,
        settled_at,
        row_version,
    ) = columns;
    let instant = |text: &str| -> Result<Instant, StoreError> {
        let parsed = Instant::parse(text).map_err(|_| ambiguous())?;
        if parsed.to_string() != text {
            return Err(ambiguous());
        }
        Ok(parsed)
    };
    let digest = Digest::parse(&context_digest).map_err(|_| ambiguous())?;
    if digest.to_string() != context_digest {
        return Err(ambiguous());
    }
    let unsigned = |value: i64| u64::try_from(value).map_err(|_| ambiguous());
    Ok((
        InferenceRequestRow {
            inference_id: parse_id(&inference_id)?,
            org_id: parse_id(&org_id)?,
            task_id: parse_id(&task_id)?,
            run_epoch: unsigned(run_epoch)?,
            subject,
            placement_ref_id: parse_id(&placement_ref_id)?,
            model_ref,
            endpoint_ref,
            context_digest: digest,
            max_units: unsigned(max_units)?,
            grant_id: parse_id(&grant_id)?,
            grant_version: unsigned(grant_version)?,
            reservation_id: parse_id(&reservation_id)?,
            state: InferenceState::parse(&state)?,
            created_at: instant(&created_at)?,
            settled_at: settled_at.as_deref().map(instant).transpose()?,
        },
        unsigned(row_version)?,
    ))
}

/// Returns the request with its `row_version`, if one is stored.
pub(crate) fn load(
    connection: &Connection,
    inference_id: &Id,
) -> Result<Option<(InferenceRequestRow, u64)>, StoreError> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM inference_requests WHERE inference_id = ?1"),
            [inference_id.as_str()],
            read,
        )
        .optional()?
        .map(decode)
        .transpose()
}

/// Moves a request to `settled` at `now`, from `reserved` or `unknown`.
pub(crate) fn mark_settled(
    connection: &Connection,
    inference_id: &Id,
    now: Instant,
) -> Result<(), StoreError> {
    let changed = connection.execute(
        "UPDATE inference_requests SET state = 'settled', settled_at = ?1, \
         row_version = row_version + 1 \
         WHERE inference_id = ?2 AND state IN ('reserved', 'unknown')",
        params![now.to_string(), inference_id.as_str()],
    )?;
    if changed != 1 {
        return Err(ambiguous());
    }
    Ok(())
}

/// Checks the rows an inference request needs: its task passes the dispatch gate at the
/// request's run epoch, its placement names it, the task, its endpoint and its model, and its
/// grant belongs to the task.
fn check_rows(connection: &Connection, row: &InferenceRequestRow) -> Result<(), StoreError> {
    let task: TaskRun =
        records::select_one(connection, &[("task_id", text(&row.task_id))], "seq DESC")?
            .ok_or_else(ambiguous)?;
    if task.org_id != row.org_id || task.run_epoch != row.run_epoch {
        return Err(ambiguous());
    }
    rules::gate(connection, &task)?;
    let placement: PlacementDecisionRef = records::select_one(
        connection,
        &[("placement_ref_id", text(&row.placement_ref_id))],
        "seq DESC",
    )?
    .ok_or_else(ambiguous)?;
    if placement.action_or_inference_id != row.inference_id
        || placement.task_id != row.task_id
        || placement.endpoint_ref != row.endpoint_ref
        || placement.model_ref.as_deref() != Some(row.model_ref.as_str())
    {
        return Err(ambiguous());
    }
    let grant: AuthorityGrant = records::select_one(
        connection,
        &[
            ("grant_id", text(&row.grant_id)),
            ("grant_version", records::integer(row.grant_version)?),
        ],
        "seq DESC",
    )?
    .ok_or_else(ambiguous)?;
    if grant.org_id != row.org_id
        || grant.task_id != row.task_id
        || !task.grant_ids.contains(grant.root_id())
        || (grant.bounded_tree() && grant.subject != row.subject)
    {
        return Err(ambiguous());
    }
    Ok(())
}

impl Tx<'_> {
    /// Inserts an inference request in `reserved`, with `row_version` 0.
    ///
    /// The request needs its task to pass the dispatch gate at the request's `run_epoch`, which
    /// must be the task's current epoch; a quarantine refuses it with the quarantine's reason and
    /// a withdrawn acceptance with `PROFILE_WITHDRAWN`. Its placement must name this request, the
    /// task, the endpoint, and the model; its grant must belong to the task and be one of the
    /// task's grants. Every other mismatch, a state other than `reserved`, a settlement time, or
    /// `max_units` above 2^53 - 1, or an empty or overlong text value fails with `INPUT_AMBIGUOUS`. A second request with the
    /// same `inference_id` fails with `IDEMPOTENCY_CONFLICT`. The transaction must also reserve the
    /// request's budget under `reservation_id` with [`Tx::reserve`]; a commit without it fails with
    /// `INPUT_AMBIGUOUS`.
    pub fn insert_inference(&mut self, row: &InferenceRequestRow) -> Result<(), StoreError> {
        let connection = self.writable()?;
        if load(connection, &row.inference_id)?.is_some() {
            return Err(StoreError::Reason(ReasonCode::IdempotencyConflict));
        }
        if row.state != InferenceState::Reserved
            || row.settled_at.is_some()
            || row.max_units == 0
            || row.max_units > MAX_UNITS
            || !bounded(&row.subject)
            || !bounded(&row.model_ref)
            || !bounded(&row.endpoint_ref)
        {
            return Err(ambiguous());
        }
        check_rows(connection, row)?;
        connection
            .execute(
                &format!(
                    "INSERT INTO inference_requests ({COLUMNS}) VALUES \
                     (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL, 0)"
                ),
                params![
                    row.inference_id.as_str(),
                    row.org_id.as_str(),
                    row.task_id.as_str(),
                    integer(row.run_epoch)?,
                    row.subject,
                    row.placement_ref_id.as_str(),
                    row.model_ref,
                    row.endpoint_ref,
                    row.context_digest.to_string(),
                    integer(row.max_units)?,
                    row.grant_id.as_str(),
                    integer(row.grant_version)?,
                    row.reservation_id.as_str(),
                    row.state.as_str(),
                    row.created_at.to_string(),
                ],
            )
            .map_err(|error| records::unique_as(error, ReasonCode::IdempotencyConflict))?;
        self.touched.tasks.insert(row.task_id.as_str().to_owned());
        self.touched.inferences.insert((
            row.inference_id.as_str().to_owned(),
            row.reservation_id.as_str().to_owned(),
        ));
        Ok(())
    }

    /// Returns the inference request with its `row_version`, if one is stored.
    pub fn get_inference(
        &self,
        inference_id: &Id,
    ) -> Result<Option<(InferenceRequestRow, u64)>, StoreError> {
        load(self.connection, inference_id)
    }

    /// Returns every inference request in `state`, oldest first.
    pub fn list_inference_in_state(
        &self,
        state: InferenceState,
    ) -> Result<Vec<InferenceRequestRow>, StoreError> {
        let mut statement = self.connection.prepare(&format!(
            "SELECT {COLUMNS} FROM inference_requests WHERE state = ?1 \
             ORDER BY created_at, inference_id"
        ))?;
        let rows = statement.query_map([state.as_str()], read)?;
        let mut requests = Vec::new();
        for row in rows {
            requests.push(decode(row?)?.0);
        }
        Ok(requests)
    }

    /// Marks a `reserved` request `unknown`: its cost is not known, and its reservation stays
    /// held. A request in another state fails with `INPUT_AMBIGUOUS`; a `row_version` that
    /// differs from `expected_version` fails with `STALE_STATE_VERSION`.
    pub fn mark_inference_unknown(
        &mut self,
        inference_id: &Id,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        let connection = self.writable()?;
        let (row, version) = load(connection, inference_id)?.ok_or_else(ambiguous)?;
        if version != expected_version {
            return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
        }
        if row.state != InferenceState::Reserved {
            return Err(ambiguous());
        }
        connection.execute(
            "UPDATE inference_requests SET state = 'unknown', row_version = row_version + 1 \
             WHERE inference_id = ?1 AND row_version = ?2",
            params![inference_id.as_str(), integer(expected_version)?],
        )?;
        Ok(())
    }
}
