//! Task quarantines and restore epochs.
//!
//! A quarantine stops new intents, dispatch markers, and inference requests for one task until a
//! named principal clears it. `QUARANTINED_INFLIGHT` marks a task whose sent request has an
//! unknown outcome at startup. `QUARANTINED_RESTORE` marks a task restored from a backup; it
//! names the restore epoch and the task's run epoch, and it keeps refusing work at that run epoch
//! even after it is cleared, so only a resume, which raises the epoch, reopens dispatch.
//!
//! A restore epoch is one row per restore. The current restore epoch is the newest row.

use crate::records::{self, text};
use crate::writer::Tx;
use crate::StoreError;
use rusqlite::{params, Connection, OptionalExtension, Row};
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::task_run::TaskRun;

/// One quarantine of one task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantineRow {
    /// The quarantine identifier.
    pub quarantine_id: Id,
    /// The organization of the task.
    pub org_id: Id,
    /// The quarantined task.
    pub task_id: Id,
    /// `QUARANTINED_INFLIGHT` or `QUARANTINED_RESTORE`.
    pub reason: ReasonCode,
    /// The restore epoch that created a restore quarantine; `None` for an in-flight one.
    pub restore_epoch: Option<Id>,
    /// The task's run epoch when the quarantine was created.
    pub run_epoch: u64,
    /// When the quarantine was created.
    pub created_at: Instant,
    /// When the quarantine was cleared.
    pub cleared_at: Option<Instant>,
    /// The principal that cleared it.
    pub cleared_by: Option<String>,
}

fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

fn parse_id(text: &str) -> Result<Id, StoreError> {
    Id::parse(text).map_err(|_| ambiguous())
}

fn instant(text: &str) -> Result<Instant, StoreError> {
    let parsed = Instant::parse(text).map_err(|_| ambiguous())?;
    if parsed.to_string() != text {
        return Err(ambiguous());
    }
    Ok(parsed)
}

fn reason_text(reason: ReasonCode) -> Result<&'static str, StoreError> {
    match reason {
        ReasonCode::QuarantinedInflight => Ok("QUARANTINED_INFLIGHT"),
        ReasonCode::QuarantinedRestore => Ok("QUARANTINED_RESTORE"),
        _ => Err(ambiguous()),
    }
}

fn parse_reason(text: &str) -> Result<ReasonCode, StoreError> {
    match text {
        "QUARANTINED_INFLIGHT" => Ok(ReasonCode::QuarantinedInflight),
        "QUARANTINED_RESTORE" => Ok(ReasonCode::QuarantinedRestore),
        _ => Err(ambiguous()),
    }
}

fn bounded(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512
}

const COLUMNS: &str = "quarantine_id, org_id, task_id, reason, restore_epoch, run_epoch, \
     created_at, cleared_at, cleared_by, row_version";

type Columns = (
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    String,
    Option<String>,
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
    ))
}

fn decode(columns: Columns) -> Result<(QuarantineRow, u64), StoreError> {
    let (id, org, task, reason, restore, run_epoch, created, cleared_at, cleared_by, version) =
        columns;
    Ok((
        QuarantineRow {
            quarantine_id: parse_id(&id)?,
            org_id: parse_id(&org)?,
            task_id: parse_id(&task)?,
            reason: parse_reason(&reason)?,
            restore_epoch: restore.as_deref().map(parse_id).transpose()?,
            run_epoch: u64::try_from(run_epoch).map_err(|_| ambiguous())?,
            created_at: instant(&created)?,
            cleared_at: cleared_at.as_deref().map(instant).transpose()?,
            cleared_by,
        },
        u64::try_from(version).map_err(|_| ambiguous())?,
    ))
}

fn query(
    connection: &Connection,
    condition: &str,
    values: &[&str],
) -> Result<Vec<(QuarantineRow, u64)>, StoreError> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM quarantines WHERE {condition} ORDER BY created_at, quarantine_id"
    ))?;
    let rows = statement.query_map(rusqlite::params_from_iter(values), read)?;
    let mut found = Vec::new();
    for row in rows {
        found.push(decode(row?)?);
    }
    Ok(found)
}

/// Returns the current restore epoch, if a restore happened.
pub(crate) fn current_restore_epoch(connection: &Connection) -> Result<Option<Id>, StoreError> {
    connection
        .query_row(
            "SELECT restore_epoch FROM restore_epochs ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .as_deref()
        .map(parse_id)
        .transpose()
}

fn insert_row(connection: &Connection, row: &QuarantineRow) -> Result<(), StoreError> {
    connection
        .execute(
            &format!(
                "INSERT INTO quarantines ({COLUMNS}) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, 0)"
            ),
            params![
                row.quarantine_id.as_str(),
                row.org_id.as_str(),
                row.task_id.as_str(),
                reason_text(row.reason)?,
                row.restore_epoch.as_ref().map(Id::as_str),
                i64::try_from(row.run_epoch).map_err(|_| ambiguous())?,
                row.created_at.to_string(),
            ],
        )
        .map_err(|error| records::unique_as(error, ReasonCode::IdempotencyConflict))?;
    Ok(())
}

fn clear(
    connection: &Connection,
    quarantine_id: &Id,
    cleared_at: Instant,
    cleared_by: &str,
    expected_version: u64,
) -> Result<(), StoreError> {
    let changed = connection.execute(
        "UPDATE quarantines SET cleared_at = ?1, cleared_by = ?2, row_version = row_version + 1 \
         WHERE quarantine_id = ?3 AND row_version = ?4 AND cleared_at IS NULL",
        params![
            cleared_at.to_string(),
            cleared_by,
            quarantine_id.as_str(),
            i64::try_from(expected_version).map_err(|_| ambiguous())?,
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
    }
    Ok(())
}

/// The statement behind [`Tx::list_task_quarantines`].
pub(crate) fn task_quarantines_sql() -> String {
    format!("SELECT {COLUMNS} FROM quarantines WHERE task_id = ?1 ORDER BY rowid ASC")
}

impl Tx<'_> {
    /// Quarantines a task, or returns the open quarantine that already covers it.
    ///
    /// The row must name the task's organization and current run epoch, be uncleared, and carry
    /// `QUARANTINED_INFLIGHT` without a restore epoch or `QUARANTINED_RESTORE` with the current
    /// restore epoch; anything else fails with `INPUT_AMBIGUOUS`.
    ///
    /// The call can repeat, because recovery and restore can run again after a crash:
    ///
    /// - An open in-flight quarantine of the task is returned as it is, and nothing is written.
    /// - An open restore quarantine with the same restore epoch is returned as it is.
    /// - An open restore quarantine with another restore epoch is cleared with the principal
    ///   `superseded-by-restore:<epoch>`, and the new row is inserted.
    ///
    /// A new row with an identifier already stored fails with `IDEMPOTENCY_CONFLICT`.
    pub fn quarantine(&mut self, row: &QuarantineRow) -> Result<(QuarantineRow, u64), StoreError> {
        let connection = self.writable()?;
        let task: TaskRun =
            records::select_one(connection, &[("task_id", text(&row.task_id))], "seq DESC")?
                .ok_or_else(ambiguous)?;
        let restore = current_restore_epoch(connection)?;
        let reason = reason_text(row.reason)?;
        let restore_ok = match row.reason {
            ReasonCode::QuarantinedRestore => {
                restore.is_some() && row.restore_epoch.as_ref() == restore.as_ref()
            }
            _ => row.restore_epoch.is_none(),
        };
        if task.org_id != row.org_id
            || task.run_epoch != row.run_epoch
            || row.cleared_at.is_some()
            || row.cleared_by.is_some()
            || !restore_ok
        {
            return Err(ambiguous());
        }
        let open = query(
            connection,
            "task_id = ?1 AND reason = ?2 AND cleared_at IS NULL",
            &[row.task_id.as_str(), reason],
        )?;
        // A new row's identifier must be free before anything is cleared for it.
        let taken: Option<String> = connection
            .query_row(
                "SELECT quarantine_id FROM quarantines WHERE quarantine_id = ?1",
                [row.quarantine_id.as_str()],
                |found| found.get(0),
            )
            .optional()?;
        if let Some((existing, version)) = open.into_iter().next() {
            if row.reason == ReasonCode::QuarantinedInflight
                || existing.restore_epoch == row.restore_epoch
            {
                return Ok((existing, version));
            }
            if taken.is_some() {
                return Err(StoreError::Reason(ReasonCode::IdempotencyConflict));
            }
            let epoch = row.restore_epoch.as_ref().ok_or_else(ambiguous)?;
            clear(
                connection,
                &existing.quarantine_id,
                row.created_at,
                &format!("superseded-by-restore:{epoch}"),
                version,
            )?;
        }
        insert_row(connection, row)?;
        Ok((row.clone(), 0))
    }

    /// Clears an open quarantine once. A missing, already cleared, or stale row fails with
    /// `STALE_STATE_VERSION`; an empty or overlong principal fails with `INPUT_AMBIGUOUS`.
    pub fn clear_quarantine(
        &mut self,
        quarantine_id: &Id,
        cleared_at: Instant,
        cleared_by: &str,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        if !bounded(cleared_by) {
            return Err(ambiguous());
        }
        clear(
            self.writable()?,
            quarantine_id,
            cleared_at,
            cleared_by,
            expected_version,
        )
    }

    /// Returns the quarantine with its `row_version`, if one is stored.
    pub fn get_quarantine(
        &self,
        quarantine_id: &Id,
    ) -> Result<Option<(QuarantineRow, u64)>, StoreError> {
        Ok(query(
            self.connection,
            "quarantine_id = ?1",
            &[quarantine_id.as_str()],
        )?
        .into_iter()
        .next())
    }

    /// Returns every open quarantine of the task.
    pub fn open_quarantines(&self, task_id: &Id) -> Result<Vec<QuarantineRow>, StoreError> {
        Ok(query(
            self.connection,
            "task_id = ?1 AND cleared_at IS NULL",
            &[task_id.as_str()],
        )?
        .into_iter()
        .map(|(row, _)| row)
        .collect())
    }

    /// Returns every quarantine of the task, open and cleared, in insertion order.
    pub fn list_task_quarantines(&self, task_id: &Id) -> Result<Vec<QuarantineRow>, StoreError> {
        let mut statement = self.connection.prepare(&task_quarantines_sql())?;
        let rows = statement.query_map([task_id.as_str()], read)?;
        let mut found = Vec::new();
        for row in rows {
            found.push(decode(row?)?.0);
        }
        Ok(found)
    }

    /// Returns every open quarantine.
    pub fn list_open_quarantines(&self) -> Result<Vec<QuarantineRow>, StoreError> {
        Ok(query(self.connection, "cleared_at IS NULL", &[])?
            .into_iter()
            .map(|(row, _)| row)
            .collect())
    }

    /// Records a new restore epoch, which becomes the current one.
    ///
    /// An identifier equal to the database epoch fails with `INPUT_AMBIGUOUS`; one already
    /// recorded fails with `IDEMPOTENCY_CONFLICT`.
    pub fn begin_restore_epoch(
        &mut self,
        restore_epoch: &Id,
        now: Instant,
    ) -> Result<(), StoreError> {
        let connection = self.writable()?;
        let database_epoch: Option<String> = connection
            .query_row(
                "SELECT value FROM meta WHERE key = 'database_epoch'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if database_epoch.as_deref() == Some(restore_epoch.as_str()) {
            return Err(ambiguous());
        }
        connection
            .execute(
                "INSERT INTO restore_epochs (restore_epoch, created_at) VALUES (?1, ?2)",
                params![restore_epoch.as_str(), now.to_string()],
            )
            .map_err(|error| records::unique_as(error, ReasonCode::IdempotencyConflict))?;
        self.fence_orgs(restore_epoch)
    }

    /// Returns the current restore epoch, or `None` before any restore.
    pub fn restore_epoch(&self) -> Result<Option<Id>, StoreError> {
        current_restore_epoch(self.connection)
    }
}
