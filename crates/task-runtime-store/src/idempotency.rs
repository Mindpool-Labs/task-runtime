//! Caller-scoped idempotency.
//!
//! A row holds the digest of one request and the response the runtime returned for it, under the
//! key `(org_id, method, principal, idempotency_key)`. Rows are kept for the life of the database:
//! the schema refuses every update and delete.
//!
//! A caller looks the key up, decides with [`idempotency_check`], and records the response in the
//! same [`Store::immediate`](crate::Store::immediate) transaction as the mutation it answers.
//! [`Tx::idempotency_record`] fails on a key that already exists, so a duplicate record rolls back
//! the whole transaction, mutation included. The store does not require a lookup first.

use crate::records::{ambiguous, unique_as};
use crate::writer::Tx;
use crate::StoreError;
use rusqlite::OptionalExtension;
use task_runtime_core::digest::Digest;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::strict_json::{self, StrictMode};

/// The longest method, principal, or key, in bytes.
const MAX_BYTES: usize = 256;

/// The caller scope of an idempotency key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyScope {
    /// The organization of the caller.
    pub org_id: Id,
    /// The name of the method the caller invoked, 1 to 256 bytes.
    pub method: String,
    /// The authenticated principal of the caller, 1 to 256 bytes.
    pub principal: String,
}

/// A stored request digest and the response that answered it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyRow {
    /// The digest of the request the key was first used with.
    pub request_digest: Digest,
    /// The exact bytes of the stored response.
    pub response_json: Vec<u8>,
}

/// What a caller does with a request after it looks its key up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdempotencyDecision {
    /// The key is unused: run the request and record its response.
    New,
    /// The same request ran before: return these stored response bytes.
    Replay(Vec<u8>),
    /// The key was used with another request: refuse with `IDEMPOTENCY_CONFLICT`.
    Conflict,
}

/// Decides what to do with a request, given the row stored under its key.
pub fn idempotency_check(
    row: Option<&IdempotencyRow>,
    request_digest: &Digest,
) -> IdempotencyDecision {
    match row {
        None => IdempotencyDecision::New,
        Some(row) if row.request_digest == *request_digest => {
            IdempotencyDecision::Replay(row.response_json.clone())
        }
        Some(_) => IdempotencyDecision::Conflict,
    }
}

fn check_bounds(scope: &IdempotencyScope, key: &str) -> Result<(), StoreError> {
    for text in [scope.method.as_str(), scope.principal.as_str(), key] {
        if text.is_empty() || text.len() > MAX_BYTES {
            return Err(ambiguous());
        }
    }
    Ok(())
}

impl Tx<'_> {
    /// Returns the row stored under `key` in `scope`, if any.
    ///
    /// The method, the principal, and the key must each be 1 to 256 bytes, or the call fails with
    /// `INPUT_AMBIGUOUS`.
    pub fn idempotency_lookup(
        &self,
        scope: &IdempotencyScope,
        key: &str,
    ) -> Result<Option<IdempotencyRow>, StoreError> {
        check_bounds(scope, key)?;
        let stored: Option<(String, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT request_digest, response_json FROM idempotency \
                 WHERE org_id = ?1 AND method = ?2 AND principal = ?3 AND idempotency_key = ?4",
                rusqlite::params![scope.org_id.as_str(), scope.method, scope.principal, key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        stored
            .map(|(digest, response_json)| {
                Ok(IdempotencyRow {
                    request_digest: Digest::parse(&digest).map_err(StoreError::Reason)?,
                    response_json,
                })
            })
            .transpose()
    }

    /// Stores the response to a request under `key` in `scope`, exactly as given.
    ///
    /// The method, the principal, and the key must each be 1 to 256 bytes. The response must be
    /// one JSON value that the strict reader accepts, with floating-point numbers allowed; it
    /// is stored and replayed as the same bytes, with no change to spacing or member order. Any
    /// other input fails with `INPUT_AMBIGUOUS`.
    ///
    /// A key that already exists fails with `IDEMPOTENCY_CONFLICT`, whatever the request digest.
    /// Call this in the transaction that makes the change the response describes: the failure then
    /// rolls the change back with it.
    pub fn idempotency_record(
        &mut self,
        scope: &IdempotencyScope,
        key: &str,
        request_digest: &Digest,
        response_json: &[u8],
    ) -> Result<(), StoreError> {
        let connection = self.writable()?;
        check_bounds(scope, key)?;
        strict_json::from_slice::<serde_json::Value>(response_json, StrictMode::FloatsAllowed)
            .map_err(|_| ambiguous())?;
        connection
            .execute(
                "INSERT INTO idempotency \
                 (org_id, method, principal, idempotency_key, request_digest, response_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    scope.org_id.as_str(),
                    scope.method,
                    scope.principal,
                    key,
                    request_digest.to_string(),
                    response_json
                ],
            )
            .map_err(|error| unique_as(error, ReasonCode::IdempotencyConflict))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(request: &str, response: &[u8]) -> IdempotencyRow {
        IdempotencyRow {
            request_digest: Digest::sha256(request.as_bytes()),
            response_json: response.to_vec(),
        }
    }

    #[test]
    fn an_unused_key_is_new() {
        assert_eq!(
            idempotency_check(None, &Digest::sha256(b"a")),
            IdempotencyDecision::New
        );
    }

    #[test]
    fn the_same_digest_replays_the_stored_response() {
        let stored = row("a", b"{\"ok\":true}");
        assert_eq!(
            idempotency_check(Some(&stored), &Digest::sha256(b"a")),
            IdempotencyDecision::Replay(b"{\"ok\":true}".to_vec())
        );
    }

    #[test]
    fn another_digest_is_a_conflict() {
        let stored = row("a", b"{}");
        assert_eq!(
            idempotency_check(Some(&stored), &Digest::sha256(b"b")),
            IdempotencyDecision::Conflict
        );
    }
}
