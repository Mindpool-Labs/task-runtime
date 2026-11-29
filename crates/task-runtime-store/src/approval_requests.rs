//! Pending approval requests.
//!
//! A request records the nonce an approver must echo for one attempt. It is written once when the
//! action is proposed and read when the approval is submitted; the complete `Approval` is then
//! inserted as its own record.

use crate::writer::Tx;
use crate::StoreError;
use rusqlite::{params, Connection, ErrorCode, OptionalExtension};
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;

/// A pending approval request for one attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalRequest {
    /// The identifier the complete approval will carry.
    pub approval_id: Id,
    /// The organization of the attempt.
    pub org_id: Id,
    /// The task of the attempt.
    pub task_id: Id,
    /// The action of the attempt.
    pub action_id: Id,
    /// The attempt that waits for approval.
    pub attempt_id: Id,
    /// The single-use nonce the approver must echo, 1 to 256 bytes.
    pub nonce: String,
    /// When the request was created.
    pub created_at: Instant,
}

fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

fn parse_id(text: &str) -> Result<Id, StoreError> {
    Id::parse(text).map_err(|_| ambiguous())
}

impl Tx<'_> {
    /// Inserts a pending approval request. Requests are never updated.
    ///
    /// An empty nonce or one longer than 256 bytes fails with `INPUT_AMBIGUOUS`. A second request
    /// with the same `approval_id` fails with `IDEMPOTENCY_CONFLICT`. By the time the transaction
    /// commits, the attempt must be stored and the task must be stored under `org_id`; otherwise
    /// the commit fails with `INPUT_AMBIGUOUS`.
    pub fn insert_approval_request(&mut self, request: &ApprovalRequest) -> Result<(), StoreError> {
        if request.nonce.is_empty() || request.nonce.len() > 256 {
            return Err(ambiguous());
        }
        self.writable()?
            .execute(
                "INSERT INTO approval_requests (approval_id, org_id, task_id, action_id, \
                 attempt_id, nonce, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    request.approval_id.as_str(),
                    request.org_id.as_str(),
                    request.task_id.as_str(),
                    request.action_id.as_str(),
                    request.attempt_id.as_str(),
                    request.nonce,
                    request.created_at.to_string(),
                ],
            )
            .map_err(|error| {
                if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation)
                    && error.sqlite_extended_error_code()
                        == Some(rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY)
                {
                    StoreError::Reason(ReasonCode::IdempotencyConflict)
                } else {
                    StoreError::Sqlite(error)
                }
            })?;
        Ok(())
    }

    /// Returns the pending approval request with this `approval_id`, if one is stored.
    pub fn get_approval_request(
        &self,
        approval_id: &Id,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        get(self.connection, approval_id)
    }
}

/// Returns the pending approval request with this `approval_id`, if one is stored.
pub(crate) fn get(
    connection: &Connection,
    approval_id: &Id,
) -> Result<Option<ApprovalRequest>, StoreError> {
    {
        type Row = (String, String, String, String, String, String, String);
        let row: Option<Row> = connection
            .query_row(
                "SELECT approval_id, org_id, task_id, action_id, attempt_id, nonce, created_at \
                 FROM approval_requests WHERE approval_id = ?1",
                [approval_id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, org_id, task_id, action_id, attempt_id, nonce, created_text)) = row else {
            return Ok(None);
        };
        let created_at = Instant::parse(&created_text).map_err(|_| ambiguous())?;
        // A stored value outside the written forms is refused, as for every other row.
        if id != approval_id.as_str()
            || nonce.is_empty()
            || nonce.len() > 256
            || created_at.to_string() != created_text
        {
            return Err(ambiguous());
        }
        Ok(Some(ApprovalRequest {
            approval_id: parse_id(&id)?,
            org_id: parse_id(&org_id)?,
            task_id: parse_id(&task_id)?,
            action_id: parse_id(&action_id)?,
            attempt_id: parse_id(&attempt_id)?,
            nonce,
            created_at,
        }))
    }
}
