//! Opening a database with the required connection settings.

use crate::writer::Store;
use crate::{migrations, StoreError};
use rusqlite::{Connection, TransactionBehavior};
use std::path::Path;
use std::time::Duration;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;

/// Settings the caller supplies when it opens a store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenOptions {
    /// How long a statement waits for a lock held by another connection, in milliseconds.
    pub busy_timeout_ms: u64,
    /// The epoch recorded when the database holds none. An existing epoch is kept.
    pub new_epoch: Id,
}

impl Store {
    /// Opens or creates the database at `path` and applies the schema.
    ///
    /// The connection uses `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, and the busy
    /// timeout from `options`. The migrations and the epoch are written in one `BEGIN IMMEDIATE`
    /// transaction. `options.new_epoch` is recorded only when the database holds no epoch.
    ///
    /// One `Store` is the single writer for its database file in a process. Two `Store` values
    /// open on one file are outside this contract; the busy timeout is the only protection then.
    pub fn open(path: &Path, options: OpenOptions) -> Result<Store, StoreError> {
        // SQLite holds the busy timeout as a C `int` of milliseconds.
        if i32::try_from(options.busy_timeout_ms).is_err() {
            return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
        }
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_millis(options.busy_timeout_ms))?;
        let journal_mode: String =
            connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Reason(ReasonCode::DependencyUnavailable));
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        migrations::apply(&transaction)?;
        transaction.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('database_epoch', ?1)",
            [options.new_epoch.as_str()],
        )?;
        let stored: String = transaction.query_row(
            "SELECT value FROM meta WHERE key = 'database_epoch'",
            [],
            |row| row.get(0),
        )?;
        let database_epoch = Id::parse(&stored).map_err(StoreError::Reason)?;
        transaction.commit()?;
        Ok(Store::new(connection, database_epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_with(busy_timeout_ms: u64) -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("store.db"),
            OpenOptions {
                busy_timeout_ms,
                new_epoch: Id::parse("db_00000000000000000000000000000001").unwrap(),
            },
        )
        .unwrap();
        (dir, store)
    }

    fn pragma(store: &Store, name: &str) -> String {
        store
            .with_connection(|connection| {
                connection.pragma_query_value(None, name, |row| {
                    Ok(match row.get_ref(0)? {
                        rusqlite::types::ValueRef::Integer(value) => value.to_string(),
                        rusqlite::types::ValueRef::Text(text) => {
                            String::from_utf8_lossy(text).into_owned()
                        }
                        other => format!("{other:?}"),
                    })
                })
            })
            .unwrap()
    }

    #[test]
    fn the_connection_uses_the_required_settings() {
        let (_dir, store) = open_with(1_234);
        assert_eq!(pragma(&store, "journal_mode"), "wal");
        // SQLite reports FULL as 2.
        assert_eq!(pragma(&store, "synchronous"), "2");
        assert_eq!(pragma(&store, "foreign_keys"), "1");
        assert_eq!(pragma(&store, "busy_timeout"), "1234");
    }

    #[test]
    fn the_busy_timeout_follows_the_options() {
        let (_dir, store) = open_with(0);
        assert_eq!(pragma(&store, "busy_timeout"), "0");
        let (_dir, store) = open_with(i32::MAX as u64);
        assert_eq!(pragma(&store, "busy_timeout"), i32::MAX.to_string());
    }
}
