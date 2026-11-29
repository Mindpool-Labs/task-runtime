//! A consistent copy of the database, its schema number, and the head of the evidence chain.
//!
//! None of these calls changes a stored row.

use crate::evidence::EntryHash;
use crate::writer::Store;
use crate::{migrations, StoreError};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;

fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

/// Returns the schema number that this build of the store writes.
pub fn latest_schema() -> u32 {
    u32::try_from(migrations::latest()).unwrap_or(0)
}

/// Returns the path as text when it is absolute, valid UTF-8, and free of NUL bytes. An absolute
/// path starts with `/`, so SQLite cannot read it as a `file:` URI.
fn checked_absolute(path: &Path) -> Result<&str, StoreError> {
    let text = path.to_str().ok_or_else(ambiguous)?;
    if !path.is_absolute() || text.contains('\0') {
        return Err(ambiguous());
    }
    Ok(text)
}

fn read_schema(connection: &Connection) -> Result<u32, StoreError> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    u32::try_from(version).map_err(|_| StoreError::Reason(ReasonCode::SchemaUnsupported))
}

/// Returns the schema number of the database file at `path`, or `None` when the file is missing.
///
/// The file opens read-only. No migration runs, and nothing is written or created.
pub fn stored_schema(path: &Path) -> Result<Option<u32>, StoreError> {
    checked_absolute(path)?;
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    read_schema(&connection).map(Some)
}

/// What a database file says about itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DatabaseIdentity {
    /// The epoch recorded when the database was created.
    pub database_epoch: Id,
    /// The schema number of the file, as stored. No migration has run on it.
    pub schema: u32,
    /// The `seq` and the hash of the last evidence row, or `None` for an empty log.
    pub evidence_head: Option<(u64, EntryHash)>,
}

fn head_of(connection: &Connection) -> Result<Option<(u64, EntryHash)>, StoreError> {
    let head: Option<(i64, String)> = connection
        .query_row(
            "SELECT seq, hash FROM evidence ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    head.map(|(seq, hash)| {
        let broken = || {
            StoreError::Chain(crate::evidence::ChainBreak {
                seq: u64::try_from(seq).unwrap_or(0),
            })
        };
        Ok((
            u64::try_from(seq).map_err(|_| broken())?,
            EntryHash::parse(&hash).map_err(|_| broken())?,
        ))
    })
    .transpose()
}

/// Reads the epoch, the schema number, and the evidence head of the database file at `path`.
///
/// The path must be absolute and the file must exist. The file opens read-only, no migration runs,
/// and nothing is written or created. A file that holds no epoch is `INPUT_AMBIGUOUS`.
pub fn database_identity(path: &Path) -> Result<DatabaseIdentity, StoreError> {
    checked_absolute(path)?;
    if std::fs::symlink_metadata(path).is_err() {
        return Err(ambiguous());
    }
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let schema = read_schema(&connection)?;
    let epoch: String = connection
        .query_row(
            "SELECT value FROM meta WHERE key = 'database_epoch'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(ambiguous)?;
    Ok(DatabaseIdentity {
        database_epoch: Id::parse(&epoch).map_err(StoreError::Reason)?,
        schema,
        evidence_head: head_of(&connection)?,
    })
}

impl Store {
    /// Writes a consistent copy of the whole database to `dest` with `VACUUM INTO`.
    ///
    /// The file must not exist, or the call fails with `INPUT_AMBIGUOUS` and touches nothing. The
    /// copy holds every row as of one instant, and the source keeps no trace of the call.
    pub fn backup_into(&self, dest: &Path) -> Result<(), StoreError> {
        let target = checked_absolute(dest)?;
        if std::fs::symlink_metadata(dest).is_ok() {
            return Err(ambiguous());
        }
        // VACUUM INTO makes its target with the default mode, so the file is made here first,
        // private to its owner. SQLite accepts an empty existing file.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)
            .map_err(|failure| match failure.kind() {
                std::io::ErrorKind::AlreadyExists => ambiguous(),
                _ => StoreError::Io(failure),
            })?;
        drop(file);
        let finished = self
            .with_connection(|connection| connection.execute("VACUUM INTO ?1", [target]))
            .map(|_| ())
            .and_then(|()| {
                let file = std::fs::OpenOptions::new().write(true).open(dest)?;
                if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                }
                file.sync_all()?;
                Ok(())
            });
        if finished.is_err() {
            let _ = std::fs::remove_file(dest);
        }
        finished
    }

    /// Returns the schema number of the open database.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        self.with_connection(|connection| Ok(read_schema(connection)))?
    }

    /// Returns the `seq` and the hash of the last evidence row, or `None` for an empty log.
    pub fn evidence_head(&self) -> Result<Option<(u64, EntryHash)>, StoreError> {
        self.read(|tx| head_of(tx.connection))
    }
}
