//! Durable session ownership and containment fences.
use crate::{StoreError, Tx};
use neuronedge_os_types::{
    BootSessionEpoch, ContainmentDisposition, DatabaseEpoch, SessionId, Sha256Digest,
    SinkholeBoundsV1, SinkholeCloseReason, TaskId, TenantId,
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
    /// Check for any other owner, including closed sessions and retained fences.
    pub fn has_other_tenant_records(&self, tenant_id: &str) -> Result<bool, StoreError> {
        static QUERY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            let predicates = OWNER_COLUMNS
                .iter()
                .map(|(table, column)| {
                    format!("EXISTS(SELECT 1 FROM {table} WHERE {column} IS NOT ?1)")
                })
                .collect::<Vec<_>>();
            format!("SELECT {}", predicates.join(" OR "))
        });
        Ok(self
            .connection
            .prepare_cached(&QUERY)?
            .query_row([tenant_id], |row| row.get(0))?)
    }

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
            "SELECT EXISTS(SELECT 1 FROM task_quarantines WHERE task_id=?1)",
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
                AND closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL)",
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
            "UPDATE sessions SET closed_cleanly_at_ms=?1 WHERE session_id=?2
                AND closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL
                AND NOT EXISTS (SELECT 1 FROM session_sinkholes WHERE session_id=?2)",
            params![now, id.as_str()],
        )? != 1
        {
            return Err(DENY.into());
        }
        Ok(())
    }
    /// Fence only the named connection. A replacement can still use the task.
    pub fn record_session_only_tombstone(
        &mut self,
        tenant: &TenantId,
        task: &TaskId,
        session: &SessionId,
        reason: &str,
        actor: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        if [reason, actor]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256)
        {
            return Err(DENY.into());
        }
        let Some(s) = self.get_session(session)? else {
            return Ok(());
        };
        if &s.tenant_id != tenant || &s.task_id != task {
            return Err(StoreError::OwnershipMismatch);
        }
        let db = self.writable()?;
        db.execute(
            "UPDATE sessions SET contained_at_ms=coalesce(contained_at_ms,?) WHERE session_id=?",
            params![now, session.as_str()],
        )?;
        db.execute(
            "INSERT INTO session_tombstones(
                session_id,tenant_id,task_id,reason,disposition,contained_by,contained_at_ms,updated_at_ms
             ) VALUES(?,?,?,?,'draining',?,?,?) ON CONFLICT(session_id) DO NOTHING",
            params![session.as_str(), tenant.as_str(), task.as_str(), reason, actor,
                s.contained_at_ms.unwrap_or(now), now],
        )?;
        db.execute(
            "UPDATE session_sinkholes SET escalated_at_ms=?, close_reason=coalesce(close_reason,?)
             WHERE session_id=? AND tenant_id=? AND task_id=? AND escalated_at_ms IS NULL",
            params![
                now,
                SinkholeCloseReason::OperatorEscalated.wire(),
                session.as_str(),
                tenant.as_str(),
                task.as_str()
            ],
        )?;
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
        self.insert_or_get_session_tombstone_with_close_reason(
            s,
            reason,
            actor,
            boot,
            now,
            SinkholeCloseReason::OperatorEscalated,
        )
    }

    /// Fence a session with a trusted observation close reason.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_or_get_session_tombstone_with_close_reason(
        &mut self,
        s: &SessionRecord,
        reason: &str,
        actor: &str,
        boot: &BootSessionEpoch,
        now: i64,
        close: SinkholeCloseReason,
    ) -> Result<SessionTombstoneRecord, StoreError> {
        let db = self.writable()?;
        if db.execute(
            "UPDATE sessions SET contained_at_ms=coalesce(contained_at_ms,?) WHERE
             session_id=? AND task_id=? AND tenant_id=? AND boot_session_epoch=? AND database_epoch=?",
            params![now,s.session_id.as_str(),s.task_id.as_str(),s.tenant_id.as_str(),s.boot_session_epoch.as_str(),s.database_epoch.as_str()],
        )? != 1 {
            return Err(DENY.into());
        }
        self.quarantine_task_with_close_reason(
            &s.task_id,
            &s.tenant_id,
            reason,
            actor,
            boot,
            now,
            close,
        )?;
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
        self.quarantine_task_with_close_reason(
            task,
            tenant,
            reason,
            actor,
            boot,
            now,
            SinkholeCloseReason::OperatorEscalated,
        )
    }

    /// Close observation and install permanent fences in the same transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn quarantine_task_with_close_reason(
        &mut self,
        task: &TaskId,
        tenant: &TenantId,
        reason: &str,
        actor: &str,
        boot: &BootSessionEpoch,
        now: i64,
        sinkhole_close_reason: SinkholeCloseReason,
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
        db.execute("UPDATE session_sinkholes SET escalated_at_ms=?1, close_reason=COALESCE(close_reason,?2)
            WHERE task_id=?3 AND tenant_id=?4 AND escalated_at_ms IS NULL",
            params![now,sinkhole_close_reason.wire(),task.as_str(),tenant.as_str()])?;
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
        for task in self.unresolved_session_tasks(boot)? {
            self.recover_task_sessions(&task, boot, now)?;
        }
        self.list_session_tombstones()
    }

    /// Snapshot tasks with unfinished sessions or open observations.
    pub fn unresolved_session_tasks(&self, boot: &BootSessionEpoch) -> Result<Vec<Id>, StoreError> {
        let mut stmt=self.connection.prepare("SELECT task_id FROM sessions WHERE boot_session_epoch<>? AND closed_cleanly_at_ms IS NULL AND contained_at_ms IS NULL
        UNION SELECT task_id FROM session_sinkholes WHERE escalated_at_ms IS NULL")?;
        let rows = stmt.query_map([boot.as_str()], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(Id::parse(&row?)?)).collect()
    }

    /// Return true only if this transaction recovered work for the task.
    pub fn recover_task_sessions(
        &mut self,
        task: &Id,
        boot: &BootSessionEpoch,
        now: i64,
    ) -> Result<bool, StoreError> {
        // Observation can survive an orderly close or even a missing session row.
        let active = self
            .connection
            .prepare("SELECT * FROM session_sinkholes WHERE escalated_at_ms IS NULL AND task_id=?")?
            .query_map([task.as_str()], sinkhole)?
            .collect::<Result<Vec<_>, _>>()?;
        let observed = !active.is_empty();
        for row in active {
            let db = self.writable()?;
            db.execute(
                "UPDATE sessions SET contained_at_ms=coalesce(contained_at_ms,?)
                WHERE session_id=? AND task_id=? AND tenant_id=?",
                params![
                    now,
                    row.session_id.as_str(),
                    row.task_id.as_str(),
                    row.tenant_id.as_str()
                ],
            )?;
            self.quarantine_task_with_close_reason(
                &row.task_id,
                &row.tenant_id,
                "unresolved_prior_boot_session",
                "runtime",
                boot,
                now,
                SinkholeCloseReason::DaemonRecovery,
            )?;
            db.execute("INSERT INTO session_tombstones(session_id,tenant_id,task_id,reason,disposition,contained_by,contained_at_ms,updated_at_ms)
                VALUES(?,?,?,'unresolved_prior_boot_session','draining','runtime',?,?) ON CONFLICT(session_id) DO NOTHING",
                params![row.session_id.as_str(),row.tenant_id.as_str(),row.task_id.as_str(),now,now])?;
        }
        let sessions = self
            .connection
            .prepare(
                "SELECT * FROM sessions WHERE boot_session_epoch<>? AND closed_cleanly_at_ms IS \
                NULL AND contained_at_ms IS NULL AND task_id=? ORDER BY opened_at_ms,session_id",
            )?
            .query_map([boot.as_str(), task.as_str()], session)?
            .collect::<Result<Vec<_>, _>>()?;
        let recovered = observed || !sessions.is_empty();
        for s in sessions {
            self.insert_or_get_session_tombstone_with_close_reason(
                &s,
                "unresolved_prior_boot_session",
                "runtime",
                boot,
                now,
                SinkholeCloseReason::DaemonRecovery,
            )?;
        }
        Ok(recovered)
    }
}

/// Durable observation limits and outcome for one fenced session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSinkholeRecord {
    /// Observed connection.
    pub session_id: SessionId,
    /// Task owner.
    pub tenant_id: TenantId,
    /// Fenced task.
    pub task_id: TaskId,
    /// Cause of observation.
    pub reason: String,
    /// Trusted actor.
    pub engaged_by: String,
    /// Start of observation.
    pub engaged_at_ms: i64,
    /// Absolute observation deadline.
    pub expires_at_ms: i64,
    /// Request limit.
    pub max_requests: u32,
    /// Capture size limit.
    pub max_capture_bytes: u32,
    /// Boot that accepted the session.
    pub boot_session_epoch: BootSessionEpoch,
    /// Time the permanent tombstone was installed.
    pub escalated_at_ms: Option<i64>,
    /// First cause of closure.
    pub close_reason: Option<SinkholeCloseReason>,
    /// Immutable capture evidence.
    pub capture_manifest_digest: Option<Sha256Digest>,
}

/// Concurrent observation ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkholeQuotaLimits {
    /// One or two observations per tenant.
    pub max_per_tenant_sinkholes: u16,
    /// One to four observations across all tenants.
    pub max_concurrent_sinkholes: u16,
}
impl SinkholeQuotaLimits {
    /// Reject limits outside the host safety bounds.
    pub fn validate(&self) -> Result<(), StoreError> {
        if !(1..=2).contains(&self.max_per_tenant_sinkholes)
            || !(1..=4).contains(&self.max_concurrent_sinkholes)
        {
            return Err(DENY.into());
        }
        Ok(())
    }
}
fn sinkhole(r: &Row<'_>) -> rusqlite::Result<SessionSinkholeRecord> {
    Ok(SessionSinkholeRecord {
        session_id: field(r, "session_id", SessionId::parse)?,
        tenant_id: field(r, "tenant_id", TenantId::parse)?,
        task_id: field(r, "task_id", TaskId::parse)?,
        reason: r.get("reason")?,
        engaged_by: r.get("engaged_by")?,
        engaged_at_ms: r.get("engaged_at_ms")?,
        expires_at_ms: r.get("expires_at_ms")?,
        max_requests: r.get("max_requests")?,
        max_capture_bytes: r.get("max_capture_bytes")?,
        boot_session_epoch: field(r, "boot_session_epoch", BootSessionEpoch::parse)?,
        escalated_at_ms: r.get("escalated_at_ms")?,
        close_reason: r
            .get::<_, Option<String>>("close_reason")?
            .as_deref()
            .map(SinkholeCloseReason::parse)
            .transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        capture_manifest_digest: r
            .get::<_, Option<String>>("capture_manifest_digest")?
            .as_deref()
            .map(Sha256Digest::parse_oags)
            .transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}
impl Tx<'_> {
    /// Check slot availability against the current snapshot.
    pub fn check_sinkhole_quota(
        &self,
        tenant: &TenantId,
        task: &TaskId,
        session: &SessionId,
        limits: SinkholeQuotaLimits,
    ) -> Result<(), StoreError> {
        let allowed: bool = self.connection.query_row(
            "SELECT count(*) < ?1 AND count(*) FILTER (WHERE tenant_id=?2) < ?3
            AND count(*) FILTER (WHERE task_id=?4)=0
            AND NOT EXISTS(SELECT 1 FROM session_sinkholes WHERE session_id=?5)
            FROM session_sinkholes WHERE escalated_at_ms IS NULL",
            params![
                limits.max_concurrent_sinkholes,
                tenant.as_str(),
                limits.max_per_tenant_sinkholes,
                task.as_str(),
                session.as_str()
            ],
            |r| r.get(0),
        )?;
        if !allowed {
            return Err(DENY.into());
        }
        Ok(())
    }
    /// Reserve a slot and fence execution without ending observation.
    #[allow(clippy::too_many_arguments)]
    pub fn engage_session_sinkhole(
        &mut self,
        tenant: &TenantId,
        task: &TaskId,
        session: &SessionId,
        reason: &str,
        engaged_by: &str,
        boot: &BootSessionEpoch,
        bounds: &SinkholeBoundsV1,
        limits: SinkholeQuotaLimits,
        now: i64,
    ) -> Result<SessionSinkholeRecord, StoreError> {
        if [reason, engaged_by]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256)
        {
            return Err(DENY.into());
        }
        bounds.validate().map_err(|_| DENY)?;
        limits.validate()?;
        let expires = now
            .checked_add(i64::try_from(bounds.max_ttl_ms).map_err(|_| DENY)?)
            .ok_or(DENY)?;
        let id = Id::parse(task.as_str())?;
        self.require_task_execution(&id)?;
        let t = self.get_task(&id)?.ok_or(DENY)?;
        let s = self.get_session(session)?.ok_or(DENY)?;
        if &s.tenant_id != tenant
            || &s.task_id != task
            || &s.boot_session_epoch != boot
            || self.boot.is_some_and(|b| b != boot)
            || s.database_epoch.as_str() != self.database_epoch()?
            || s.closed_cleanly_at_ms.is_some()
            || s.contained_at_ms.is_some()
            || t.org_id.as_str() != tenant.as_str()
            || t.state.is_terminal()
            || t.cancel_requested_at.is_some()
            || self.has_session_tombstone(session)?
        {
            return Err(DENY.into());
        }
        let db = self.writable()?;
        self.check_sinkhole_quota(tenant, task, session, limits)?;
        db.execute(
            "INSERT INTO session_sinkholes(
                session_id,tenant_id,task_id,reason,engaged_by,engaged_at_ms,
                expires_at_ms,max_requests,max_capture_bytes,boot_session_epoch)
             VALUES(?,?,?,?,?,?,?,?,?,?)",
            params![
                session.as_str(),
                tenant.as_str(),
                task.as_str(),
                reason,
                engaged_by,
                now,
                expires,
                bounds.max_requests,
                bounds.max_capture_bytes,
                boot.as_str(),
            ],
        )?;
        db.execute(
            "INSERT INTO task_quarantines(task_id,tenant_id,reason,quarantined_at_ms,boot_session_epoch)
             VALUES(?,?,'sinkhole_observe',?,?)",
            params![task.as_str(), tenant.as_str(), now, boot.as_str()],
        )?;
        self.get_session_sinkhole(session)?.ok_or(DENY.into())
    }
    /// Attach evidence once, after closure only.
    pub fn record_sinkhole_capture_digest(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        digest: Option<&Sha256Digest>,
    ) -> Result<(), StoreError> {
        let changed = self.writable()?.execute(
            "UPDATE session_sinkholes SET capture_manifest_digest=?1
             WHERE tenant_id=?2 AND session_id=?3 AND escalated_at_ms IS NOT NULL
             AND (?1 IS NULL OR close_reason<>?4)
             AND (capture_manifest_digest IS NULL OR capture_manifest_digest=?1)",
            params![
                digest.map(Sha256Digest::to_oags_string),
                tenant_id.as_str(),
                session_id.as_str(),
                SinkholeCloseReason::StorageUnavailable.wire(),
            ],
        )?;
        if changed != 1 {
            return Err(DENY.into());
        }
        Ok(())
    }
    /// Read observation state, including closed sessions.
    pub fn get_session_sinkhole(
        &self,
        id: &SessionId,
    ) -> Result<Option<SessionSinkholeRecord>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT * FROM session_sinkholes WHERE session_id=?",
                [id.as_str()],
                sinkhole,
            )
            .optional()?)
    }
    /// Read observation history in stable order.
    pub fn list_session_sinkholes(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> Result<Vec<SessionSinkholeRecord>, StoreError> {
        let mut q=self.connection.prepare("SELECT * FROM session_sinkholes WHERE ?1 IS NULL OR tenant_id=?1 ORDER BY engaged_at_ms,session_id")?;
        let rows = q.query_map([tenant_id.map(TenantId::as_str)], sinkhole)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Return true for both draining and completed fences.
    pub fn has_session_tombstone(&self, id: &SessionId) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_tombstones WHERE session_id=?)",
            [id.as_str()],
            |r| r.get(0),
        )?)
    }
}

// Check each owner directly, even when a foreign key also enforces ownership.
const OWNER_COLUMNS: &[(&str, &str)] = &[
    ("tasks", "org_id"),
    ("applied_revocation_directives", "tenant_id"),
    ("grants", "org_id"),
    ("approval_requests", "org_id"),
    ("approvals", "org_id"),
    ("actions", "org_id"),
    ("admission_evidence", "org_id"),
    ("leases", "org_id"),
    ("claims", "org_id"),
    ("ledgers", "org_id"),
    ("inference_requests", "org_id"),
    ("reservations", "org_id"),
    ("quarantines", "org_id"),
    ("idempotency", "org_id"),
    ("lineage_counters", "org_id"),
    ("revoked_grant_ancestors", "org_id"),
    ("child_issuance", "org_id"),
    ("org_policy_revisions", "org_id"),
    ("org_units", "org_id"),
    ("org_role_bindings", "org_id"),
    ("org_budget_ledgers", "org_id"),
    ("org_threshold_rules", "org_id"),
    ("org_action_approvals", "org_id"),
    ("org_restore_fence", "org_id"),
    ("sessions", "tenant_id"),
    ("session_tombstones", "tenant_id"),
    ("task_quarantines", "tenant_id"),
    ("task_taint_marks", "tenant_id"),
    ("workspace_provenance", "tenant_id"),
    ("workspace_taint_marks", "tenant_id"),
    ("workspace_attachments", "tenant_id"),
    ("defense_policy_state", "tenant_id"),
    ("pending_defense_policy_changes", "tenant_id"),
    ("defense_relaxation_challenges", "tenant_id"),
    ("task_friction_counters", "tenant_id"),
    ("session_sinkholes", "tenant_id"),
];

#[test]
fn ownership_checks_cover_migrated_schema() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    crate::migrations::apply(&db).unwrap();
    let mut query = db
        .prepare(
            "SELECT m.name, c.name FROM sqlite_master m
        JOIN pragma_table_info(m.name) c WHERE m.type='table'
        AND c.name IN ('org_id','tenant_id') ORDER BY m.name, c.name",
        )
        .unwrap();
    let actual = query
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut expected = OWNER_COLUMNS
        .iter()
        .map(|(t, c)| (t.to_string(), c.to_string()))
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(actual, expected);
}
