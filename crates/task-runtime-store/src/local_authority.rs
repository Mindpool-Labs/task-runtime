//! Durable replay records for one local authority instance.
use rusqlite::{params, Connection, OpenFlags, Result, TransactionBehavior};
use std::path::Path;
use task_runtime_core::workspace_coord::{MAX_JTI_CACHE_ENTRIES, MAX_SAFE_JSON_INT};

/// Separate ledger in the authority's private state directory.
pub struct AuthorityLedger(Connection);
impl AuthorityLedger {
    /// Open the ledger. Outstanding leases must be stopped on recovery.
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::ZERO)?;
        db.execute_batch("PRAGMA synchronous=FULL;
 CREATE TABLE IF NOT EXISTS authority_clock(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,seen INTEGER NOT NULL);
 INSERT OR IGNORE INTO authority_clock VALUES(1,0,0);
 CREATE TABLE IF NOT EXISTS redeemed(jti TEXT PRIMARY KEY,expires INTEGER NOT NULL,stop_key TEXT);
 CREATE TABLE IF NOT EXISTS committed(tenant TEXT,task TEXT,PRIMARY KEY(tenant,task));")?;
        Ok(Self(db))
    }
    /// Return the last generation and the latest accepted redemption time.
    pub fn clock(&self) -> Result<(u64, u64)> {
        self.0.query_row(
            "SELECT generation,seen FROM authority_clock WHERE id=1",
            [],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )
    }
    /// Record an already verified descriptor and its recovery action in one transaction.
    pub fn redeem(
        &mut self,
        jti: &str,
        expires: u64,
        now: u64,
        generation: u64,
        stop_key: &str,
    ) -> Result<bool> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if generation > MAX_SAFE_JSON_INT
            || expires > MAX_SAFE_JSON_INT
            || expires <= now
            || expires - now > 60
        {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE authority_clock SET generation=?1,seen=?2
            WHERE id=1 AND generation=?1-1 AND seen<=?2",
            params![generation as i64, now as i64],
        )?;
        if changed != 1 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM redeemed WHERE expires<=?1 AND stop_key IS NULL",
            [now as i64],
        )?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO redeemed SELECT ?1,?2,?3
            WHERE (SELECT count(*) FROM redeemed) < ?4",
            params![jti, expires as i64, stop_key, MAX_JTI_CACHE_ENTRIES as i64],
        )?;
        if inserted != 1 {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }
    /// Return unacknowledged teardown keys, including leases interrupted by a crash.
    pub fn outstanding(&self) -> Result<Vec<String>> {
        let mut q = self
            .0
            .prepare("SELECT stop_key FROM redeemed WHERE stop_key IS NOT NULL")?;
        let rows = q.query_map([], |r| r.get(0))?;
        rows.collect()
    }
    /// Clear a recovery action only after the host confirms termination.
    pub fn stopped(&self, jti: &str, key: &str) -> Result<()> {
        self.0.execute(
            "UPDATE redeemed SET stop_key=NULL WHERE jti=?1 AND stop_key=?2",
            params![jti, key],
        )?;
        Ok(())
    }
    /// Check a tenant-scoped task before accepting an upload.
    pub fn committed(&self, tenant: &str, task: &str) -> Result<bool> {
        self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM committed WHERE tenant=?1 AND task=?2)",
            params![tenant, task],
            |r| r.get(0),
        )
    }
    /// Claim a task once. Keep permanent replay records on disk.
    pub fn commit(&self, tenant: &str, task: &str) -> Result<bool> {
        Ok(self.0.execute(
            "INSERT OR IGNORE INTO committed VALUES(?1,?2)",
            params![tenant, task],
        )? == 1)
    }
}
