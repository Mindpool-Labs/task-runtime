//! Installation ownership and local sensor records.
use crate::{StoreError, Tx};
use rusqlite::params;
use task_runtime_core::{digest::Digest, ids::Id, instant::Instant, reason::ReasonCode};
type Result<T> = std::result::Result<T, StoreError>;
/// Durable identity needed to query a receiver after a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActuatorLock {
    /// Installation-wide actuator name.
    pub actuator_id: String,
    /// Task that owns the lock.
    pub task_id: Id,
    /// Action that requested the lock.
    pub action_id: Id,
    /// Exact owner attempt.
    pub attempt_id: Id,
    /// Authenticated receiver session.
    pub receiver_session_id: Option<String>,
    /// Challenge nonce for that session.
    pub receiver_nonce_hex: Option<String>,
    /// Host envelope identifier.
    pub envelope_id: Option<String>,
    /// Last durable handshake state.
    pub state: String,
    /// Last change to this lock.
    pub updated_at: Instant,
}
fn exclusive(n: usize) -> Result<()> {
    if n == 1 {
        Ok(())
    } else {
        Err(ReasonCode::TargetConflict.into())
    }
}
impl Tx<'_> {
    /// Return the database location for filesystem capacity checks.
    pub fn audit_store_path(&self) -> Result<std::path::PathBuf> {
        self.connection
            .path()
            .filter(|s| !s.is_empty())
            .map(Into::into)
            .ok_or(ReasonCode::DependencyUnavailable.into())
    }
    /// Claim an unowned actuator. A replay cannot replace a handshake.
    pub fn claim_actuator_lock(
        &mut self,
        actuator: &str,
        task: &Id,
        action: &Id,
        attempt: &Id,
        now: Instant,
    ) -> Result<()> {
        exclusive(self.writable()?.execute(
"INSERT INTO actuator_locks(actuator_id, task_id, action_id, attempt_id, state, updated_at)
 VALUES(?, ?, ?, ?, 'Pending', ?) ON CONFLICT DO NOTHING",
params![actuator, task.as_str(), action.as_str(), attempt.as_str(), now.to_string()],
)?)
    }
    /// Persist the handshake before any open message can be sent.
    #[allow(clippy::too_many_arguments)]
    pub fn update_actuator_lock_handshake(
        &mut self,
        actuator: &str,
        task: &Id,
        attempt: &Id,
        session: &str,
        nonce: &str,
        envelope: &str,
        now: Instant,
    ) -> Result<()> {
        exclusive(self.writable()?.execute(
"UPDATE actuator_locks SET receiver_session_id=?, receiver_nonce_hex=?, envelope_id=?,
 state='Opening', updated_at=? WHERE actuator_id=? AND task_id=? AND attempt_id=? AND state='Pending'",
params![session, nonce, envelope, now.to_string(), actuator, task.as_str(), attempt.as_str()],
)?)
    }
    /// Return the current installation owner.
    pub fn get_actuator_lock(&self, actuator: &str) -> Result<Option<ActuatorLock>> {
        let mut s = self.connection.prepare(
            "SELECT task_id, action_id, attempt_id, receiver_session_id, receiver_nonce_hex,
 envelope_id, state, updated_at FROM actuator_locks WHERE actuator_id=?",
        )?;
        let mut rows = s.query([actuator])?;
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(ActuatorLock {
            actuator_id: actuator.into(),
            task_id: Id::parse(&r.get::<_, String>(0)?)?,
            action_id: Id::parse(&r.get::<_, String>(1)?)?,
            attempt_id: Id::parse(&r.get::<_, String>(2)?)?,
            receiver_session_id: r.get(3)?,
            receiver_nonce_hex: r.get(4)?,
            envelope_id: r.get(5)?,
            state: r.get(6)?,
            updated_at: Instant::parse(&r.get::<_, String>(7)?)?,
        }))
    }
    /// Enumerate unresolved actuators in stable order.
    pub fn list_actuator_locks(&self) -> Result<Vec<ActuatorLock>> {
        let mut s = self
            .connection
            .prepare("SELECT actuator_id FROM actuator_locks ORDER BY actuator_id")?;
        let rows = s.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|id| {
            self.get_actuator_lock(&id?)?
                .ok_or(ReasonCode::TargetConflict.into())
        })
        .collect()
    }
    /// Release only the named owner's lock.
    pub fn release_actuator_lock(&mut self, actuator: &str, task: &Id, attempt: &Id) -> Result<()> {
        exclusive(self.writable()?.execute(
            "DELETE FROM actuator_locks WHERE actuator_id=? AND task_id=? AND attempt_id=?",
            params![actuator, task.as_str(), attempt.as_str()],
        )?)
    }
    /// Count each attempt that can still need a closing receipt.
    pub fn count_unsettled_attempts(&self) -> Result<u64> {
        let count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM actions
 WHERE state IN ('IntentRecorded', 'Dispatching', 'Acknowledged', 'ReconcileNeeded')",
            [],
            |r| r.get(0),
        )?;
        u64::try_from(count).map_err(|_| ReasonCode::InputAmbiguous.into())
    }
    /// Check the epoch limit and insert the unique observation in one statement.
    #[allow(clippy::too_many_arguments)]
    pub fn record_edge_observation(
        &mut self,
        task: &Id,
        epoch: u64,
        seq: u64,
        node: &str,
        channel: &str,
        digest: &Digest,
        max: u64,
        now: Instant,
    ) -> Result<()> {
        if seq == 0 || !(1..=100000).contains(&max) {
            return Err(ReasonCode::InputAmbiguous.into());
        }
        let epoch = i64::try_from(epoch).map_err(|_| ReasonCode::InputAmbiguous)?;
        let seq = i64::try_from(seq).map_err(|_| ReasonCode::InputAmbiguous)?;
        let max = max as i64;
        exclusive(self.writable()?.execute(
            "INSERT INTO edge_observations SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
 WHERE (SELECT COUNT(*) FROM edge_observations WHERE task_id=?1 AND run_epoch=?2) < ?8
 ON CONFLICT DO NOTHING",
            params![
                task.as_str(),
                epoch,
                seq,
                node,
                channel,
                digest.to_string(),
                now.to_string(),
                max
            ],
        )?)
    }
}
