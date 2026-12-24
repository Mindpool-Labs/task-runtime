//! Attempt-scoped ciphertext and coordinator capacity.
use crate::{StoreError, Tx};
use rusqlite::{params, OptionalExtension};
use task_runtime_core::{
    canonical,
    coordinator::ProjectionEvent,
    digest::Digest,
    ids::Id,
    mcp::McpCallEvidence,
    reason::ReasonCode,
    records::{
        action_intent::ActionIntent,
        action_receipt::{ActionReceipt, OutcomeState},
        task_run::TaskRun,
        BoundedValue,
    },
};
type Result<T> = std::result::Result<T, StoreError>;
#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionEvent {
    Uncertain,
    Dispatched,
    Reconciled,
}
impl ActionEvent {
    fn wire(self) -> &'static str {
        match self {
            Self::Uncertain => "action_uncertain",
            Self::Dispatched => "action_dispatched",
            Self::Reconciled => "action_reconciled",
        }
    }
}
impl Tx<'_> {
    /// Persist only authenticated ciphertext and public evidence alongside a proposal.
    pub fn insert_mcp(&mut self, e: &McpCallEvidence, encrypted: &[u8]) -> Result<()> {
        self.writable()?.execute(
            "INSERT INTO mcp_ephemeral_args VALUES (?1,?2,?3,?4)",
            params![
                e.attempt_id.as_str(),
                e.binding.args_sha256.to_string(),
                encrypted,
                canonical::bytes(e)?
            ],
        )?;
        Ok(())
    }
    /// Read the exact ciphertext for a proposal.
    pub fn mcp_args(&self, id: &Id, hash: &Digest) -> Result<Vec<u8>> {
        Ok(self.connection.query_row(
            "SELECT ciphertext FROM mcp_ephemeral_args WHERE attempt_id=?1 AND args_sha256=?2",
            params![id.as_str(), hash.to_string()],
            |r| r.get(0),
        )?)
    }
    /// Commit the digest of the versioned evidence without changing the receipt format.
    pub fn attach_mcp(&self, r: &mut ActionReceipt) -> Result<()> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT evidence FROM mcp_ephemeral_args WHERE attempt_id=?1",
                [r.attempt_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bytes) = bytes {
            r.evidence_refs.push(Digest::sha256(&bytes).to_string());
            r.bounded_result = Some(BoundedValue::new(
                serde_json::from_slice(&bytes).map_err(|_| ReasonCode::InputAmbiguous)?,
            )?);
        }
        Ok(())
    }
    pub(crate) fn reserve_freeze(&mut self, t: &TaskRun, a: &ActionIntent) -> Result<()> {
        for id in t
            .external_refs
            .iter()
            .filter_map(|x| x.coordinator_id.as_ref())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if self.freeze_slots(id)? >= 256 {
                return Err(ReasonCode::CoordinatorUnavailable.into());
            }
            self.writable()?.execute(
                "INSERT INTO freeze_reservations VALUES (?1,?2)",
                params![a.attempt_id.as_str(), id],
            )?;
        }
        Ok(())
    }
    pub(crate) fn freeze_slots(&self, id: &str) -> Result<i64> {
        Ok(self.connection.query_row("SELECT (SELECT count(*) FROM freeze_reservations WHERE coordinator_id=?1)+(SELECT count(*) FROM coordinator_projection_outbox WHERE coordinator_id=?1 AND freeze=1)",[id],|r|r.get(0))?)
    }
    /// Consume any dispatch reservations and project the receipt in this transaction.
    pub fn finish_projection(&mut self, a: &ActionIntent, r: &ActionReceipt) -> Result<()> {
        let mut ids = self
            .connection
            .prepare("SELECT coordinator_id FROM freeze_reservations WHERE attempt_id=?1")?
            .query_map([a.attempt_id.as_str()], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        self.writable()?.execute(
            "DELETE FROM freeze_reservations WHERE attempt_id=?1",
            [a.attempt_id.as_str()],
        )?;
        self.writable()?.execute(
            "DELETE FROM mcp_ephemeral_args WHERE attempt_id=?1",
            [a.attempt_id.as_str()],
        )?;
        let kind = if r.outcome_state == OutcomeState::Unknown {
            ActionEvent::Uncertain
        } else {
            ActionEvent::Dispatched
        };
        // A backup may predate the dispatch marker and its capacity reservation.
        if ids.is_empty()
            && kind == ActionEvent::Uncertain
            && a.adapter_id == task_runtime_core::mcp::ADAPTER
        {
            ids = self
                .get_task(&a.task_id)?
                .ok_or(ReasonCode::InputAmbiguous)?
                .external_refs
                .into_iter()
                .filter_map(|x| x.coordinator_id)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        for id in ids {
            self.project_action(&id, a, r, kind)?;
        }
        Ok(())
    }
    pub(crate) fn project_reconciliation(
        &mut self,
        a: &ActionIntent,
        r: &ActionReceipt,
    ) -> Result<()> {
        let task = self
            .get_task(&a.task_id)?
            .ok_or(ReasonCode::InputAmbiguous)?;
        for id in task
            .external_refs
            .iter()
            .filter_map(|x| x.coordinator_id.as_deref())
            .collect::<std::collections::BTreeSet<_>>()
        {
            self.project_action(id, a, r, ActionEvent::Reconciled)?;
        }
        Ok(())
    }
    fn project_action(
        &mut self,
        id: &str,
        a: &ActionIntent,
        r: &ActionReceipt,
        kind: ActionEvent,
    ) -> Result<()> {
        let freeze = kind == ActionEvent::Uncertain;
        let event = ProjectionEvent {
            event_id: if kind == ActionEvent::Reconciled {
                format!("{}-reconciled", r.receipt_id)
            } else {
                r.receipt_id.to_string()
            },
            unit_id: a.task_id.to_string(),
            event_type: kind.wire().into(),
            summary: format!("{:?}", r.outcome_state),
            action_id: Some(a.action_id.to_string()),
            reconciliation_state: match kind {
                ActionEvent::Uncertain => Some("ReconcileNeeded".into()),
                ActionEvent::Dispatched => None,
                ActionEvent::Reconciled => Some(
                    match r.outcome_state {
                        OutcomeState::KnownNoEffect => "KnownNoEffect",
                        OutcomeState::Succeeded => "SettledPositive",
                        OutcomeState::Failed => "ManualNotLanded",
                        OutcomeState::Unknown => return Err(ReasonCode::InputAmbiguous.into()),
                    }
                    .into(),
                ),
            },
            recorded_at: r.durable_at.unix_ms() / 1000,
            content_digest: None,
            metadata: None,
        };
        let bytes = canonical::bytes(&event)?;
        match self.enqueue_projection_event(
            id,
            &event.event_id,
            &event.unit_id,
            &bytes,
            r.durable_at,
        ) {
            Err(StoreError::Reason(ReasonCode::CoordinatorUnavailable)) if !freeze => {
                self.dead_letter(id, &event.event_id, &bytes)?
            }
            other => other?,
        }
        Ok(())
    }
    pub(crate) fn dead_letter(&mut self, id: &str, event: &str, bytes: &[u8]) -> Result<()> {
        self.writable()?.execute("INSERT INTO projection_dead_letters(coordinator_id,event_id,event_json) VALUES (?1,?2,?3)",params![id,event,bytes])?;
        self.writable()?.execute("DELETE FROM projection_dead_letters WHERE coordinator_id=?1 AND seq NOT IN (SELECT seq FROM projection_dead_letters WHERE coordinator_id=?1 ORDER BY seq DESC LIMIT 64)",[id])?;
        let count = self.connection.query_row(
            "SELECT count(*) FROM projection_dead_letters WHERE coordinator_id=?1",
            [id],
            |row| row.get(0),
        )?;
        self.touched.dead_letters.insert(id.to_owned(), count);
        Ok(())
    }
    /// Move one permanently rejected display event to the bounded local ring.
    pub fn reject_display(&mut self, id: &str, seq: u64) -> Result<()> {
        let (event,bytes):(String,Vec<u8>)=self.connection.query_row("SELECT event_id,event_json FROM coordinator_projection_outbox WHERE coordinator_id=?1 AND outbox_seq=?2 AND freeze=0",params![id,i64::try_from(seq).map_err(|_|ReasonCode::InputAmbiguous)?],|r|Ok((r.get(0)?,r.get(1)?)))?;
        self.dead_letter(id, &event, &bytes)?;
        self.remove_sent_projection_events(id, &[seq])
    }
}
impl Tx<'_> {
    /// Count retained display failures across all coordinators.
    pub fn display_dead_letter_count(&self) -> Result<i64> {
        Ok(self.connection.query_row(
            "SELECT count(*) FROM projection_dead_letters",
            [],
            |row| row.get(0),
        )?)
    }
}
