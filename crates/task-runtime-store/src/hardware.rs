//! Hardware assertions and signed receipts share the authority writer transaction.
use crate::{StoreError, Tx};
use rusqlite::{params, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use task_runtime_core::{digest::Digest, ids::Id, reason::ReasonCode};
/// Verified assertion and its database counter binding.
#[derive(Clone)]
pub struct StoredProof {
    /// Enrollment identifier.
    pub credential: String,
    /// Authenticator counter.
    pub count: u32,
    /// Exact serialized assertion and challenge.
    pub bytes: Vec<u8>,
    /// Single-use grant nonce.
    pub nonce: Option<String>,
}
impl Tx<'_> {
    /// Last accepted counter, or zero before the first assertion.
    pub fn get_hw_sign_count(&self, id: &str) -> Result<u32, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT sign_count FROM hardware_key_counters WHERE credential_id=?",
                [id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }
    /// Refuse a zero or stale counter even if a caller checked it before taking the lock.
    pub fn advance_hw_sign_count(&mut self, id: &str, count: u32) -> Result<(), StoreError> {
        let sql = "INSERT INTO hardware_key_counters VALUES (?,?)
                   ON CONFLICT(credential_id) DO UPDATE SET sign_count=excluded.sign_count
                   WHERE excluded.sign_count>hardware_key_counters.sign_count";
        if count == 0 || self.writable()?.execute(sql, params![id, count])? != 1 {
            return Err(ReasonCode::AuthorityDenied.into());
        }
        Ok(())
    }
    /// Store the assertion in the same transaction as the authority.
    pub fn bind_hardware_authority(
        &mut self,
        digest: &Digest,
        p: &StoredProof,
    ) -> Result<(), StoreError> {
        if self.writable()?.execute(
            "INSERT OR IGNORE INTO hardware_authorizations VALUES(?,?,?,?,?)",
            params![digest.to_string(), p.credential, p.count, p.bytes, p.nonce],
        )? != 1
        {
            return Err(ReasonCode::AuthorityDenied.into());
        }
        Ok(())
    }
    /// Load proof only if its counter is covered by the local high water mark.
    pub fn hardware_proof(&self, digest: &Digest) -> Result<StoredProof, StoreError> {
        let sql = "SELECT a.credential_id, a.sign_count, a.proof, a.request_nonce
                   FROM hardware_authorizations a JOIN hardware_key_counters c USING(credential_id)
                   WHERE digest=? AND proof IS NOT NULL AND a.sign_count<=c.sign_count";
        self.connection
            .query_row(sql, [digest.to_string()], |r| {
                Ok(StoredProof {
                    credential: r.get(0)?,
                    count: r.get(1)?,
                    bytes: r.get(2)?,
                    nonce: r.get(3)?,
                })
            })
            .optional()?
            .ok_or(ReasonCode::AuthorityDenied.into())
    }
    /// Bind a verified vote to this exact attempt and voter.
    pub fn bind_vote(
        &mut self,
        a: &task_runtime_core::records::action_intent::ActionIntent,
        person: &str,
        p: &StoredProof,
    ) -> Result<(), StoreError> {
        let sql = "UPDATE org_action_approvals SET credential_id=?,sign_count=?,proof=?
                   WHERE org_id=? AND attempt_id=? AND approver_person_subject=?";
        let changed = self.writable()?.execute(
            sql,
            params![
                p.credential,
                p.count,
                p.bytes,
                a.org_id.as_str(),
                a.attempt_id.as_str(),
                person
            ],
        )?;
        if changed != 1 {
            return Err(ReasonCode::AuthorityDenied.into());
        }
        Ok(())
    }
    /// Load only votes with stored hardware evidence for the current binding.
    pub fn vote_proofs(
        &self,
        a: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> Result<Vec<(String, StoredProof)>, StoreError> {
        let sql = "SELECT approver_person_subject,v.credential_id,v.sign_count,proof
                   FROM org_action_approvals v JOIN hardware_key_counters c USING(credential_id)
                   WHERE org_id=? AND attempt_id=? AND binding_core_digest=?
                   AND proof IS NOT NULL AND v.sign_count<=c.sign_count";
        let mut q = self.connection.prepare(sql)?;
        let rows = q.query_map(
            params![
                a.org_id.as_str(),
                a.attempt_id.as_str(),
                self.binding(a)?.to_string()
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    StoredProof {
                        credential: r.get(1)?,
                        count: r.get(2)?,
                        bytes: r.get(3)?,
                        nonce: None,
                    },
                ))
            },
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Restrict threshold checks within this transaction.
    pub fn restrict_voters(&mut self, v: BTreeSet<String>) {
        self.verified_voters = Some(v)
    }
    /// Persist the attempt-specific provenance references.
    pub fn bind_attempt(
        &mut self,
        a: &task_runtime_core::records::action_intent::ActionIntent,
    ) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO action_hardware_provenance VALUES (?,?,?)",
            params![
                a.attempt_id.as_str(),
                a.grant_ref.digest.to_string(),
                a.approval_ref.as_ref().map(|r| r.digest.to_string())
            ],
        )?;
        Ok(())
    }
    /// Record a detached signature for an attempt that never reached the ledger.
    pub fn bind_no_send(&mut self, id: &Id, signature: &[u8; 64]) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO hardware_no_send_closures VALUES (?,?)",
            params![id.as_str(), signature],
        )?;
        Ok(())
    }
    /// Read the signature of a pre-marker closure.
    pub fn no_send_signature(&self, id: &Id) -> Result<Option<[u8; 64]>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT signature FROM hardware_no_send_closures WHERE attempt_id=?",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Current hardware counter watermarks.
    pub fn hardware_counts(&self) -> Result<BTreeMap<String, u32>, StoreError> {
        let mut q = self
            .connection
            .prepare("SELECT credential_id,sign_count FROM hardware_key_counters")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Original database identity used to derive the stable ledger name.
    pub fn ledger_origin(&self) -> Result<String, StoreError> {
        let sql = "SELECT coalesce((SELECT value FROM meta WHERE key='ledger_origin'),
                                 (SELECT value FROM meta WHERE key='database_epoch'))";
        Ok(self.connection.query_row(sql, [], |r| r.get(0))?)
    }
    /// Check the source epoch of a restore that may have stopped before marker removal.
    pub fn restore_source(&self) -> Result<Option<String>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT value FROM meta WHERE key='restore_source_epoch'",
                [],
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Current SQLite database epoch.
    pub fn neuron_epoch(&self) -> Result<String, StoreError> {
        Ok(self.connection.query_row(
            "SELECT value FROM meta WHERE key='database_epoch'",
            [],
            |r| r.get(0),
        )?)
    }
    /// Signed anchor and closing indexes at the last supported restore.
    pub fn epoch_base(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT snapshot FROM neuron_epoch_base WHERE epoch=?",
                [self.neuron_epoch()?],
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Archive the previous log and quarantine all external holds in the new live index.
    pub fn rotate_neuron_epoch(
        &mut self,
        epoch: &str,
        source: &str,
        snapshot: &[u8],
        live: &[LiveAuthorization],
        counts: &BTreeMap<String, u32>,
    ) -> Result<(), StoreError> {
        let db = self.writable()?;
        db.execute(
            "INSERT INTO neuron_receipt_archive SELECT ?,seq,entry FROM neuronedge_os_receipts",
            [self.neuron_epoch()?],
        )?;
        db.execute("DELETE FROM neuronedge_os_receipts", [])?;
        db.execute("DELETE FROM neuron_live_state", [])?;
        self.rotate_database_epoch(epoch, source)?;
        db.execute(
            "INSERT INTO neuron_epoch_base VALUES(?,?)",
            params![epoch, snapshot],
        )?;
        for a in live {
            self.insert_live_authorization(a)?;
        }
        for (id, count) in counts {
            if self.get_hw_sign_count(id)? < *count {
                self.advance_hw_sign_count(id, *count)?;
            }
        }
        Ok(())
    }
    /// Read a single signed receipt without loading the whole ledger.
    pub fn neuron_receipt(&self, seq: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let seq = i64::try_from(seq).map_err(|_| ReasonCode::AuthorityDenied)?;
        Ok(self
            .connection
            .query_row(
                "SELECT entry FROM neuronedge_os_receipts WHERE seq=?",
                [seq],
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Read only the last event when extending the ledger.
    pub fn last_neuron_receipt(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT entry FROM neuronedge_os_receipts ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Read the signed ledger in sequence order.
    pub fn neuron_receipts(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut stmt = self
            .connection
            .prepare("SELECT entry FROM neuronedge_os_receipts ORDER BY seq")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Append a signed event without replacing any existing event.
    pub fn append_neuron_receipt(&mut self, seq: u64, entry: &[u8]) -> Result<(), StoreError> {
        self.writable()?.execute(
            "INSERT INTO neuronedge_os_receipts VALUES (?,?)",
            params![
                i64::try_from(seq).map_err(|_| ReasonCode::InputAmbiguous)?,
                entry
            ],
        )?;
        Ok(())
    }
    /// Coordinator and request that authorized a root grant.
    pub fn grant_origin(&self, root: &Id) -> Result<Option<(String, String)>, StoreError> {
        let sql = "SELECT coordinator_id,grant_request_id FROM coordinator_grant_origins
                 WHERE root_grant_id=?";
        Ok(self
            .connection
            .query_row(sql, [root.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?)
    }
}

/// Active nonce and reservation evidence for an independent checkpoint root.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct LiveAuthorization {
    /// Action or issuance identifier.
    pub action_id: String,
    /// True for issuance.
    pub grant: bool,
    /// Exact authorization digest.
    pub digest: [u8; 32],
    /// Consumed assertion nonce.
    pub nonce: String,
    /// Unsettled hold.
    pub reservation: Option<[u8; 32]>,
}
impl Tx<'_> {
    /// Retain the single-use nonce and any outstanding reservation.
    pub fn insert_live_authorization(&mut self, a: &LiveAuthorization) -> Result<(), StoreError> {
        if self.writable()?.execute(
            "INSERT OR IGNORE INTO neuron_live_state VALUES (?,?,?,?,?)",
            params![a.action_id, a.grant, a.digest, a.nonce, a.reservation],
        )? != 1
        {
            return Err(ReasonCode::AuthorityDenied.into());
        }
        Ok(())
    }
    /// Remove a settled hold while keeping its consumed nonce.
    pub fn settle_live_authorization(&mut self, id: &Id) -> Result<(), StoreError> {
        self.writable()?.execute(
            "UPDATE neuron_live_state SET reservation=NULL WHERE action_id=?",
            [id.as_str()],
        )?;
        Ok(())
    }
    /// Read the current nonce and hold indexes independently of signed receipt bytes.
    pub fn live_authorizations(&self) -> Result<Vec<LiveAuthorization>, StoreError> {
        let mut q = self.connection.prepare(
            "SELECT action_id,grant_issuance,digest,nonce,reservation FROM neuron_live_state",
        )?;
        let rows = q.query_map([], |r| {
            Ok(LiveAuthorization {
                action_id: r.get(0)?,
                grant: r.get(1)?,
                digest: r.get(2)?,
                nonce: r.get(3)?,
                reservation: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

impl Tx<'_> {
    /// Rotate the database generation without changing the creation epoch of any task.
    pub fn rotate_database_epoch(&mut self, epoch: &str, source: &str) -> Result<(), StoreError> {
        let db = self.writable()?;
        db.execute("INSERT OR IGNORE INTO meta(key,value) SELECT 'ledger_origin',value FROM meta WHERE key='database_epoch'",[])?;
        db.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES ('restore_source_epoch',?)",
            [source],
        )?;
        db.execute(
            "UPDATE meta SET value=? WHERE key='database_epoch'",
            [epoch],
        )?;
        Ok(())
    }
}
