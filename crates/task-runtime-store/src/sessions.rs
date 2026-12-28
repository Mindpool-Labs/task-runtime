//! Durable session ownership and containment fences.
use crate::{StoreError, Tx};
use neuronedge_os_types::{
    BootSessionEpoch, ContainmentDisposition, DatabaseEpoch, SessionId, TaskId, TenantId,
};
use rusqlite::{params, OptionalExtension, Row};
use task_runtime_core::{ids::Id, reason::ReasonCode};

const DENY: ReasonCode = ReasonCode::AuthorityDenied;

/// A harness connection bound to a task and two epochs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    /// Random connection identity.
    pub session_id: SessionId,
    /// Task owner.
    pub tenant_id: TenantId,
    /// Task served by this connection.
    pub task_id: TaskId,
    /// Authenticated local peer.
    pub peer_uid: u32,
    /// Generation of the database at open.
    pub database_epoch: DatabaseEpoch,
    /// Boot that accepted the peer.
    pub boot_session_epoch: BootSessionEpoch,
    /// Opening time.
    pub opened_at_ms: i64,
    /// Orderly shutdown time.
    pub closed_cleanly_at_ms: Option<i64>,
    /// First containment time.
    pub contained_at_ms: Option<i64>,
}

/// A permanent fence, including while cancellation drains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionTombstoneRecord {
    /// Fenced connection.
    pub session_id: SessionId,
    /// Task owner.
    pub tenant_id: TenantId,
    /// Fenced task.
    pub task_id: TaskId,
    /// First cause.
    pub reason: String,
    /// Progress of containment.
    pub disposition: ContainmentDisposition,
    /// Actor that installed the fence.
    pub contained_by: String,
    /// Time the fence was installed.
    pub contained_at_ms: i64,
    /// Last disposition change.
    pub updated_at_ms: i64,
}

/// First quarantine for a task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskQuarantineRecord {
    /// Fenced task.
    pub task_id: TaskId,
    /// Task owner.
    pub tenant_id: TenantId,
    /// First cause.
    pub reason: String,
    /// First quarantine time.
    pub quarantined_at_ms: i64,
    /// Boot that installed the fence.
    pub boot_session_epoch: BootSessionEpoch,
}

fn field<T>(
    r: &Row<'_>,
    name: &str,
    parse: impl FnOnce(&str) -> Result<T, neuronedge_os_types::Error>,
) -> rusqlite::Result<T> {
    parse(r.get_ref(name)?.as_str()?).map_err(|_| rusqlite::Error::InvalidQuery)
}
fn session(r: &Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        session_id: field(r, "session_id", SessionId::parse)?,
        tenant_id: field(r, "tenant_id", TenantId::parse)?,
        task_id: field(r, "task_id", TaskId::parse)?,
        peer_uid: r.get("peer_uid")?,
        database_epoch: field(r, "database_epoch", DatabaseEpoch::parse)?,
        boot_session_epoch: field(r, "boot_session_epoch", BootSessionEpoch::parse)?,
        opened_at_ms: r.get("opened_at_ms")?,
        closed_cleanly_at_ms: r.get("closed_cleanly_at_ms")?,
        contained_at_ms: r.get("contained_at_ms")?,
    })
}
fn tombstone(r: &Row<'_>) -> rusqlite::Result<SessionTombstoneRecord> {
    Ok(SessionTombstoneRecord {
        session_id: field(r, "session_id", SessionId::parse)?,
        tenant_id: field(r, "tenant_id", TenantId::parse)?,
        task_id: field(r, "task_id", TaskId::parse)?,
        reason: r.get("reason")?,
        disposition: field(r, "disposition", ContainmentDisposition::parse)?,
        contained_by: r.get("contained_by")?,
        contained_at_ms: r.get("contained_at_ms")?,
        updated_at_ms: r.get("updated_at_ms")?,
    })
}
impl Tx<'_> {
    /// Reject new work for a restored or fenced task.
    pub fn require_task_execution(&self, id: &Id) -> Result<(), StoreError> {
        if self.task_created_database_epoch(id)?.as_deref() != Some(self.database_epoch()?.as_str())
        {
            return Err(ReasonCode::QuarantinedRestore.into());
        }
        if let Some(boot) = self.boot {
            let task = TaskId::parse(id.as_str()).map_err(|_| DENY)?;
            if self.has_unresolved_prior_boot_session(&task, boot)? {
                return Err(DENY.into());
            }
        }
        if self.is_task_contained_or_quarantined(id)? {
            return Err(DENY.into());
        }
        Ok(())
    }
    /// Check permanent fences independent of draining progress.
    pub fn is_task_contained_or_quarantined(&self, id: &Id) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM task_quarantines WHERE task_id=?1) OR \
                EXISTS(SELECT 1 FROM session_tombstones WHERE task_id=?1)",
            [id.as_str()],
            |r| r.get(0),
        )?)
    }
    /// Detect a crash even before recovery installs fences.
    pub fn has_unresolved_prior_boot_session(
        &self,
        id: &TaskId,
        boot: &BootSessionEpoch,
    ) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE task_id=? AND boot_session_epoch<>? \
                AND closed_cleanly_at_ms IS NULL)",
            [id.as_str(), boot.as_str()],
            |r| r.get(0),
        )?)
    }
    /// Insert an open session. The partial unique index arbitrates concurrent opens.
    pub fn insert_session(&mut self, s: &SessionRecord) -> Result<(), StoreError> {
        self.require_task_execution(&Id::parse(s.task_id.as_str())?)?;
        if s.database_epoch.as_str() != self.database_epoch()?
            || s.contained_at_ms.is_some()
            || s.closed_cleanly_at_ms.is_some()
            || self.has_unresolved_prior_boot_session(&s.task_id, &s.boot_session_epoch)?
        {
            return Err(DENY.into());
        }
        if self.writable()?.execute(
            "INSERT INTO sessions(session_id, tenant_id, task_id, peer_uid,
                database_epoch, boot_session_epoch, opened_at_ms) VALUES(?,?,?,?,?,?,?) ON CONFLICT(task_id) WHERE closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL DO NOTHING",
            params![
                s.session_id.as_str(),
                s.tenant_id.as_str(),
                s.task_id.as_str(),
                s.peer_uid,
                s.database_epoch.as_str(),
                s.boot_session_epoch.as_str(),
                s.opened_at_ms,
            ],
        )? != 1 {return Err(DENY.into());}
        Ok(())
    }
    /// Read one session including closed sessions.
    pub fn get_session(&self, id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT * FROM sessions WHERE session_id=?",
                [id.as_str()],
                session,
            )
            .optional()?)
    }
    /// Find the only open, uncontained session for this task.
    pub fn get_active_session_for_task(
        &self,
        id: &TaskId,
    ) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT * FROM sessions WHERE task_id=? AND closed_cleanly_at_ms IS NULL AND \
                contained_at_ms IS NULL",
                [id.as_str()],
                session,
            )
            .optional()?)
    }
    /// Close only a live session.
    pub fn close_session_cleanly(&mut self, id: &SessionId, now: i64) -> Result<(), StoreError> {
        if self.writable()?.execute(
            "UPDATE sessions SET closed_cleanly_at_ms=? WHERE session_id=? AND \
                closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL",
            params![now, id.as_str()],
        )? != 1
        {
            return Err(DENY.into());
        }
        Ok(())
    }
    /// Preserve the first cause and never reopen a completed fence.
    pub fn insert_or_get_session_tombstone(
        &mut self,
        s: &SessionRecord,
        reason: &str,
        actor: &str,
        boot: &BootSessionEpoch,
        now: i64,
    ) -> Result<SessionTombstoneRecord, StoreError> {
        let db = self.writable()?;
        if db.execute(
            "UPDATE sessions SET contained_at_ms=coalesce(contained_at_ms,?) WHERE
             session_id=? AND task_id=? AND tenant_id=? AND boot_session_epoch=? AND database_epoch=?",
            params![now,s.session_id.as_str(),s.task_id.as_str(),s.tenant_id.as_str(),s.boot_session_epoch.as_str(),s.database_epoch.as_str()],
        )? != 1 {
            return Err(DENY.into());
        }
        self.quarantine_task(&s.task_id, &s.tenant_id, reason, actor, boot, now)?;
        Ok(db.query_row(
            "SELECT * FROM session_tombstones WHERE session_id=?",
            [s.session_id.as_str()],
            tombstone,
        )?)
    }

    /// Fence a task even if it has no sessions. Include any replacement opened before commit.
    pub fn quarantine_task(
        &mut self,
        task: &TaskId,
        tenant: &TenantId,
        reason: &str,
        actor: &str,
        boot: &BootSessionEpoch,
        now: i64,
    ) -> Result<(), StoreError> {
        if [reason, actor]
            .iter()
            .any(|v| v.trim().is_empty() || v.len() > 256)
        {
            return Err(DENY.into());
        }
        let db = self.writable()?;
        db.execute("INSERT INTO task_quarantines(task_id,tenant_id,reason,quarantined_at_ms,boot_session_epoch)
            VALUES(?,?,?,?,?) ON CONFLICT(task_id) DO NOTHING",params![task.as_str(),tenant.as_str(),reason,now,boot.as_str()])?;
        db.execute("UPDATE sessions SET contained_at_ms=coalesce(contained_at_ms,?) WHERE task_id=? AND tenant_id=?
            AND closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL",params![now,task.as_str(),tenant.as_str()])?;
        db.execute("INSERT INTO session_tombstones(session_id,tenant_id,task_id,reason,disposition,contained_by,contained_at_ms,updated_at_ms)
            SELECT session_id,tenant_id,task_id,?,'draining',?,contained_at_ms,? FROM sessions
            WHERE task_id=? AND tenant_id=? AND contained_at_ms IS NOT NULL ON CONFLICT(session_id) DO NOTHING",
            params![reason,actor,now,task.as_str(),tenant.as_str()])?;
        Ok(())
    }
    /// Finish draining without removing the fence.
    pub fn mark_session_tombstone_contained(
        &mut self,
        tenant: &TenantId,
        id: &SessionId,
        now: i64,
    ) -> Result<(), StoreError> {
        if self.writable()?.execute(
            "UPDATE session_tombstones SET disposition='contained',updated_at_ms=CASE WHEN \
                disposition='draining' THEN ? ELSE updated_at_ms END WHERE tenant_id=? AND \
                session_id=?",
            params![now, tenant.as_str(), id.as_str()],
        )? != 1
        {
            return Err(DENY.into());
        }
        Ok(())
    }
    /// Load every fence for startup.
    pub fn list_session_tombstones(&self) -> Result<Vec<SessionTombstoneRecord>, StoreError> {
        let mut q = self
            .connection
            .prepare("SELECT * FROM session_tombstones ORDER BY session_id")?;
        let rows = q.query_map([], tombstone)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Fence every unresolved connection from earlier boots, including restored sessions.
    pub fn quarantine_unresolved_prior_boot_sessions(
        &mut self,
        boot: &BootSessionEpoch,
        now: i64,
    ) -> Result<Vec<SessionTombstoneRecord>, StoreError> {
        let sessions = self
            .connection
            .prepare(
                "SELECT * FROM sessions WHERE boot_session_epoch<>? AND closed_cleanly_at_ms IS \
                NULL ORDER BY opened_at_ms,session_id",
            )?
            .query_map([boot.as_str()], session)?
            .collect::<Result<Vec<_>, _>>()?;
        for s in sessions {
            self.insert_or_get_session_tombstone(
                &s,
                "unresolved_prior_boot_session",
                "runtime",
                boot,
                now,
            )?;
        }
        self.list_session_tombstones()
    }
}
