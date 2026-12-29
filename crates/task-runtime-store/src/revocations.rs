//! Durable revocation claims and recovery.
use crate::{Store, StoreError, Tx};
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{
    BootSessionEpoch, DefenseEventKind, RevocationDirectiveV1, RevocationScopeV1, Sha256Digest,
    TenantId,
};
use rusqlite::{params, OptionalExtension, Row};
use task_runtime_core::{ids::Id, reason::ReasonCode};

/// A directive authenticated by the host before entering the writer.
pub struct BeginRevocationDirective<'a> {
    /// Verified authority payload.
    pub directive: &'a RevocationDirectiveV1,
    /// Digest of the signing payload.
    pub directive_digest: Sha256Digest,
    /// Delivery channel.
    pub source: &'a str,
    /// Local cutoff captured before containment.
    pub cutoff_at_ms: i64,
    /// Claim time.
    pub applied_at_ms: i64,
    /// Boot installing the fence.
    pub boot_session_epoch: &'a BootSessionEpoch,
}

/// Durable claim, including the original scope for restart recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedRevocationDirectiveRecord {
    /// Tenant owning the target.
    pub tenant_id: TenantId,
    /// Signing payload digest.
    pub directive_digest: Sha256Digest,
    /// Authority identifier for this command.
    pub directive_id: String,
    /// Authority epoch, independent of delivery order.
    pub revocation_epoch: u64,
    /// Pinned authority key identifier.
    pub authority_key_id: String,
    /// Original target, including both identifiers for a session.
    pub scope: RevocationScopeV1,
    /// Inclusive creation cutoff.
    pub cutoff_at_ms: i64,
    /// Signed reason.
    pub reason_code: String,
    /// Delivery channel.
    pub source: String,
    /// Applying or applied.
    pub status: String,
    /// A different digest shared the epoch or identifier.
    pub equivocation_detected: bool,
    /// Application receipt.
    pub receipt_seq: Option<u64>,
    /// Collision receipt.
    pub equivocation_receipt_seq: Option<u64>,
    /// First claim time.
    pub applied_at_ms: i64,
    /// Successful drain time.
    pub completed_at_ms: Option<i64>,
}

/// Result of claiming a directive.
#[derive(Debug, PartialEq, Eq)]
pub enum RevocationBeginOutcome {
    /// A new claim and its fences committed together.
    Started {
        /// Local targets in identifier order.
        affected_task_ids: Vec<Id>,
        /// Another digest shared an epoch or identifier.
        equivocation_detected: bool,
    },
    /// Retry incomplete containment using the original claim.
    ResumeApplying {
        /// Persisted recovery information.
        record: Box<AppliedRevocationDirectiveRecord>,
        /// Local targets in identifier order.
        affected_task_ids: Vec<Id>,
    },
    /// All work already completed.
    AlreadyApplied {
        /// Application receipt.
        receipt_seq: Option<u64>,
        /// Whether a collision was observed.
        equivocation_detected: bool,
    },
}

fn record(r: &Row<'_>) -> rusqlite::Result<AppliedRevocationDirectiveRecord> {
    use neuronedge_os_types::{SessionId, TaskId};
    let unsigned = |n: i64| u64::try_from(n).map_err(|_| rusqlite::Error::InvalidQuery);
    let seq = |name: &str| r.get::<_, Option<i64>>(name)?.map(unsigned).transpose();
    let bad = |_| rusqlite::Error::InvalidQuery;
    let task = || TaskId::parse(&r.get::<_, String>("target_task_id")?).map_err(bad);
    let scope = match r.get::<_, String>("scope_kind")?.as_str() {
        "session" => RevocationScopeV1::Session {
            task_id: task()?,
            session_id: SessionId::parse(&r.get::<_, String>("target_session_id")?).map_err(bad)?,
        },
        "task" => RevocationScopeV1::Task { task_id: task()? },
        "tenant_all_active_sessions" => RevocationScopeV1::TenantAllActiveSessions {},
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(AppliedRevocationDirectiveRecord {
        tenant_id: TenantId::parse(&r.get::<_, String>("tenant_id")?).map_err(bad)?,
        directive_digest: Sha256Digest::parse_oags(&r.get::<_, String>("directive_digest")?)
            .map_err(bad)?,
        scope,
        directive_id: r.get("directive_id")?,
        revocation_epoch: unsigned(r.get("revocation_epoch")?)?,
        authority_key_id: r.get("authority_key_id")?,
        cutoff_at_ms: r.get("cutoff_at_ms")?,
        reason_code: r.get("reason_code")?,
        source: r.get("source")?,
        status: r.get("status")?,
        equivocation_detected: r.get("equivocation_detected")?,
        receipt_seq: seq("receipt_seq")?,
        equivocation_receipt_seq: seq("equivocation_receipt_seq")?,
        applied_at_ms: r.get("applied_at_ms")?,
        completed_at_ms: r.get("completed_at_ms")?,
    })
}

impl Store {
    /// Read the indexed creation time. Missing or undecodable times are unknown.
    pub fn task_created_at_ms(&self, id: &Id) -> Result<Option<i64>, StoreError> {
        self.read(|tx| tx.task_created_at_ms(id))
    }
    /// Look up a claim before acquiring containment resources.
    pub fn get_applied_revocation_directive(
        &self,
        tenant: &TenantId,
        digest: &Sha256Digest,
    ) -> Result<Option<AppliedRevocationDirectiveRecord>, StoreError> {
        self.read(|tx| tx.get_applied_revocation_directive(tenant, digest))
    }
    /// Claim and fence all matching tasks in one writer transaction.
    pub fn begin_revocation_directive_and_quarantine(
        &self,
        req: BeginRevocationDirective<'_>,
    ) -> Result<RevocationBeginOutcome, StoreError> {
        self.immediate(|tx| tx.begin_revocation_directive_and_quarantine(req))
    }
    /// Mark a drained directive complete once.
    pub fn complete_revocation_directive(
        &self,
        tenant: &TenantId,
        digest: &Sha256Digest,
        completed_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.immediate(|tx| {
            let changed = tx.writable()?.execute(
                "UPDATE applied_revocation_directives SET status='applied', completed_at_ms=?
                 WHERE tenant_id=? AND directive_digest=? AND status='applying'
                 AND receipt_seq IS NOT NULL
                 AND (equivocation_detected=0 OR equivocation_receipt_seq IS NOT NULL)",
                params![completed_at_ms, tenant.as_str(), digest.to_oags_string()],
            )?;
            if changed == 0 {
                return Err(ReasonCode::InputAmbiguous.into());
            }
            Ok(())
        })
    }
    /// Recover pending claims in stable order.
    pub fn list_incomplete_revocation_directives(
        &self,
    ) -> Result<Vec<AppliedRevocationDirectiveRecord>, StoreError> {
        self.read(|tx| {
            let mut q = tx.connection.prepare(
                "SELECT * FROM applied_revocation_directives WHERE status='applying'
                 ORDER BY tenant_id, applied_at_ms, directive_digest",
            )?;
            let rows = q.query_map([], record)?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }
}

impl Tx<'_> {
    /// Read the creation time inside an admission barrier.
    pub fn task_created_at_ms(&self, id: &Id) -> Result<Option<i64>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT created_at_ms FROM tasks WHERE task_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }
    /// Read a claim under the current transaction.
    pub fn get_applied_revocation_directive(
        &self,
        tenant: &TenantId,
        digest: &Sha256Digest,
    ) -> Result<Option<AppliedRevocationDirectiveRecord>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT * FROM applied_revocation_directives
             WHERE tenant_id=? AND directive_digest=?",
                params![tenant.as_str(), digest.to_oags_string()],
                record,
            )
            .optional()?)
    }
    /// Resolve local targets from the persisted scope, even after a restart.
    pub fn revocation_targets(
        &self,
        tenant: &TenantId,
        scope: &RevocationScopeV1,
        cutoff: i64,
    ) -> Result<Vec<Id>, StoreError> {
        self.resolve_revocation_targets(tenant, scope, cutoff, false)
    }

    fn resolve_revocation_targets(
        &self,
        tenant: &TenantId,
        scope: &RevocationScopeV1,
        cutoff: i64,
        resuming: bool,
    ) -> Result<Vec<Id>, StoreError> {
        let task = match scope {
            RevocationScopeV1::TenantAllActiveSessions {} => {
                let mut q = self.connection.prepare(
                    "SELECT task_id FROM tasks WHERE org_id=?
                     AND (created_at_ms IS NULL OR created_at_ms<=?)
                     AND (state NOT IN ('Succeeded','Failed','Cancelled') OR
                          (? AND EXISTS(SELECT 1 FROM task_quarantines q
                           WHERE q.task_id=tasks.task_id AND q.tenant_id=tasks.org_id)))
                     ORDER BY task_id",
                )?;
                let rows = q.query_map((tenant.as_str(), cutoff, resuming), |r| {
                    r.get::<_, String>(0)
                })?;
                return rows.map(|v| Ok(Id::parse(&v?)?)).collect();
            }
            RevocationScopeV1::Session { task_id, .. } | RevocationScopeV1::Task { task_id } => {
                task_id
            }
        };
        let row = self
            .connection
            .query_row(
                "SELECT org_id,state FROM tasks WHERE task_id=?",
                [task.as_str()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        if row.as_ref().is_some_and(|(org, _)| org != tenant.as_str()) {
            return Err(StoreError::OwnershipMismatch);
        }
        if let RevocationScopeV1::Session { session_id, .. } = scope {
            let Some(s) = self.get_session(session_id)? else {
                return Ok(vec![]);
            };
            if &s.tenant_id != tenant || &s.task_id != task {
                return Err(StoreError::OwnershipMismatch);
            }
        } else if row.as_ref().is_some_and(|(_, state)| {
            matches!(state.as_str(), "Succeeded" | "Failed" | "Cancelled")
        }) && !(resuming
            && self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM task_quarantines WHERE task_id=? AND tenant_id=?)",
                (task.as_str(), tenant.as_str()),
                |r| r.get::<_, bool>(0),
            )?)
        {
            return Ok(vec![]);
        }
        if row.is_none() {
            return Ok(vec![]);
        }
        Ok(vec![Id::parse(task.as_str())?])
    }
    /// Install the claim and task fences before returning to the host.
    pub fn begin_revocation_directive_and_quarantine(
        &mut self,
        req: BeginRevocationDirective<'_>,
    ) -> Result<RevocationBeginOutcome, StoreError> {
        let d = req.directive;
        let tenant = &d.tenant_id;
        let payload = d
            .signing_payload()
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        if Sha256Digest::from_bytes(FipsHasher.sha256(&payload)) != req.directive_digest {
            return Err(ReasonCode::InputAmbiguous.into());
        }
        let old = self.get_applied_revocation_directive(tenant, &req.directive_digest)?;
        if let Some(record) = &old {
            if record.status == "applied" {
                return Ok(RevocationBeginOutcome::AlreadyApplied {
                    receipt_seq: record.receipt_seq,
                    equivocation_detected: record.equivocation_detected,
                });
            }
        }
        let (scope, cutoff) = old.as_ref().map_or((&d.scope, req.cutoff_at_ms), |record| {
            (&record.scope, record.cutoff_at_ms)
        });
        let affected_task_ids =
            self.resolve_revocation_targets(tenant, scope, cutoff, old.is_some())?;
        let (kind, task, session) = match &d.scope {
            RevocationScopeV1::Session {
                task_id,
                session_id,
            } => ("session", Some(task_id.as_str()), Some(session_id.as_str())),
            RevocationScopeV1::Task { task_id } => ("task", Some(task_id.as_str()), None),
            RevocationScopeV1::TenantAllActiveSessions {} => {
                ("tenant_all_active_sessions", None, None)
            }
        };
        if session.is_none() {
            let db = self.writable()?;
            let mut fence = db.prepare(
                "INSERT INTO task_quarantines(
                    task_id, tenant_id, reason, quarantined_at_ms, boot_session_epoch
                 ) VALUES(?,?,?,?,?) ON CONFLICT(task_id) DO NOTHING",
            )?;
            for id in &affected_task_ids {
                fence.execute(params![
                    id.as_str(),
                    tenant.as_str(),
                    d.reason_code.wire(),
                    req.applied_at_ms,
                    req.boot_session_epoch.as_str(),
                ])?;
            }
        }
        if let Some(record) = old {
            return Ok(RevocationBeginOutcome::ResumeApplying {
                record: Box::new(record),
                affected_task_ids,
            });
        }
        let digest = req.directive_digest.to_oags_string();
        let epoch = crate::records::integer(d.revocation_epoch)?;
        let collision = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM applied_revocation_directives
             WHERE tenant_id=?1 AND directive_digest!=?2
               AND (revocation_epoch=?3 OR directive_id=?4) LIMIT 1)",
            params![tenant.as_str(), digest, epoch, d.directive_id],
            |r| r.get(0),
        )?;
        let db = self.writable()?;
        db.execute(
            "INSERT INTO applied_revocation_directives(
                tenant_id, directive_digest, directive_id, revocation_epoch, authority_key_id,
                scope_kind, target_task_id, target_session_id, cutoff_at_ms, reason_code,
                source, status, equivocation_detected, applied_at_ms
             ) VALUES(?,?,?,?,?,?,?,?,?,?,?,'applying',?,?)",
            params![
                tenant.as_str(),
                digest,
                d.directive_id,
                epoch,
                d.authority_key_id,
                kind,
                task,
                session,
                req.cutoff_at_ms,
                d.reason_code.wire(),
                req.source,
                collision,
                req.applied_at_ms,
            ],
        )?;
        Ok(RevocationBeginOutcome::Started {
            affected_task_ids,
            equivocation_detected: collision,
        })
    }
    /// Link one freshly appended receipt without overwriting an earlier link.
    pub fn link_revocation_receipt(
        &mut self,
        tenant: &TenantId,
        digest: &Sha256Digest,
        kind: DefenseEventKind,
        seq: u64,
    ) -> Result<(), StoreError> {
        let column = match kind {
            DefenseEventKind::FleetRevocationApplied => "receipt_seq",
            DefenseEventKind::RevocationEquivocation => "equivocation_receipt_seq",
            _ => return Err(ReasonCode::InputAmbiguous.into()),
        };
        let sql = format!(
            "UPDATE applied_revocation_directives SET {column}=?
             WHERE tenant_id=? AND directive_digest=? AND {column} IS NULL
               AND status='applying' AND (NOT ? OR equivocation_detected=1)"
        );
        let changed = self.writable()?.execute(
            &sql,
            params![
                crate::records::integer(seq)?,
                tenant.as_str(),
                digest.to_oags_string(),
                kind == DefenseEventKind::RevocationEquivocation
            ],
        )?;
        if changed != 1 {
            return Err(ReasonCode::InputAmbiguous.into());
        }
        Ok(())
    }
}
