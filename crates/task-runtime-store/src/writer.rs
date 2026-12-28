//! The single writer connection and its transactions.

use crate::StoreError;
use neuronedge_os_types::BootSessionEpoch;
use rusqlite::{Connection, ErrorCode, TransactionBehavior};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;

thread_local! {
    /// The stores that have a transaction open on this thread, by address.
    static OPEN_ON_THREAD: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// Marks a store as holding an open transaction on this thread until it is dropped.
struct OpenMark(usize);

impl OpenMark {
    /// Marks the store, or refuses when this thread already has a transaction open on it.
    ///
    /// The writer mutex is not reentrant, so a second transaction on the same thread would wait
    /// for itself forever. The refusal is `INPUT_AMBIGUOUS`, which is not retryable, because the
    /// same call fails the same way every time.
    fn enter(store: &Store) -> Result<Self, StoreError> {
        let address = std::ptr::from_ref(store) as usize;
        OPEN_ON_THREAD.with(|open| {
            let mut open = open.borrow_mut();
            if open.contains(&address) {
                return Err(StoreError::Reason(ReasonCode::InputAmbiguous));
            }
            open.push(address);
            Ok(Self(address))
        })
    }
}

impl Drop for OpenMark {
    fn drop(&mut self) {
        OPEN_ON_THREAD.with(|open| open.borrow_mut().retain(|address| *address != self.0));
    }
}

/// The locked connection and the mark that names this thread as its holder.
///
/// The fields drop in declaration order, so the lock is released before the mark is cleared.
struct Locked<'a> {
    connection: MutexGuard<'a, Connection>,
    _mark: OpenMark,
}

/// Maps a foreign key failure at commit to `INPUT_AMBIGUOUS`: a row names a parent that the
/// transaction did not store.
fn commit_error(error: rusqlite::Error) -> StoreError {
    if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation)
        && error.sqlite_extended_error_code() == Some(rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY)
    {
        StoreError::Reason(ReasonCode::InputAmbiguous)
    } else {
        StoreError::Sqlite(error)
    }
}

/// An open store. Every read and write goes through one connection behind a mutex.
#[derive(Debug)]
pub struct Store {
    connection: Mutex<Connection>,
    boot: Option<BootSessionEpoch>,
    pub(crate) org_config: Vec<task_runtime_core::org_policy::OrgConfig>,
    #[cfg(feature = "fault-injection")]
    pub(crate) fault: Mutex<Option<crate::FaultPoint>>,
}

/// What a transaction wrote, for the checks that run once before it commits.
#[derive(Debug, Default)]
pub(crate) struct Touched {
    /// Retained display failures per coordinator, reported only after commit.
    pub(crate) dead_letters: std::collections::BTreeMap<String, i64>,
    /// Every task whose row, attempts, or inference requests the transaction wrote.
    pub(crate) tasks: BTreeSet<String>,
    /// Every ledger, by `(org_id, grant_id)`, whose row or reservations the transaction wrote.
    pub(crate) ledgers: BTreeSet<(String, String)>,
    /// Every claim the transaction inserted, by `claim_id`.
    pub(crate) claims: BTreeSet<String>,
    /// Every approval the transaction moved to `Consumed`, with the claim that consumed it.
    pub(crate) consumed: BTreeSet<(String, String)>,
    /// Every attempt the transaction moved from `Ready` to `IntentRecorded`, by its `claim_id`
    /// and the approval it names, if any.
    pub(crate) intents: BTreeSet<(String, Option<String>)>,
    /// Every attempt, by `(action_id, attempt_id)`, that the transaction moved from `Ready` to
    /// `IntentRecorded`.
    pub(crate) intended: BTreeSet<(String, String)>,
    /// Every attempt, by `(action_id, attempt_id)`, that the transaction reserved budget for.
    pub(crate) reserved: BTreeSet<(String, String)>,
    /// Every attempt, by `(action_id, attempt_id)`, whose receipt the transaction wrote.
    pub(crate) receipts: BTreeSet<(String, String)>,
    /// Every inference request, by `(inference_id, reservation_id)`, the transaction inserted.
    pub(crate) inferences: BTreeSet<(String, String)>,
}

/// One open transaction. Write methods need `&mut Tx`, which only [`Store::immediate`] provides.
#[derive(Debug)]
pub struct Tx<'a> {
    pub(crate) boot: Option<&'a BootSessionEpoch>,
    pub(crate) connection: &'a Connection,
    pub(crate) org_config: &'a [task_runtime_core::org_policy::OrgConfig],
    pub(crate) verified_voters: Option<std::collections::BTreeSet<String>>,
    pub(crate) touched: Touched,
    #[cfg(feature = "fault-injection")]
    pub(crate) fault: Option<crate::FaultPoint>,
}

impl<'a> Tx<'a> {
    /// Returns the connection for a write, or refuses when SQLite has already ended the
    /// transaction.
    ///
    /// After some errors SQLite rolls the transaction back by itself and returns the connection to
    /// autocommit. A later write would then commit on its own, outside the caller's transaction,
    /// so every write is refused with `DEPENDENCY_UNAVAILABLE` instead.
    pub(crate) fn writable(&mut self) -> Result<&'a Connection, StoreError> {
        if self.connection.is_autocommit() {
            return Err(StoreError::Reason(ReasonCode::DependencyUnavailable));
        }
        Ok(self.connection)
    }
}

impl Store {
    pub(crate) fn new(connection: Connection) -> Self {
        Self {
            connection: Mutex::new(connection),
            boot: None,
            org_config: Vec::new(),
            #[cfg(feature = "fault-injection")]
            fault: Mutex::new(None),
        }
    }

    /// Bind runtime transactions to this process boot.
    pub fn with_boot_session_epoch(mut self, boot: BootSessionEpoch) -> Self {
        self.boot = Some(boot);
        self
    }

    /// Read the current epoch, including rotations committed by another connection.
    pub fn database_epoch(&self) -> Result<Id, StoreError> {
        self.read(|tx| Ok(Id::parse(&tx.database_epoch()?)?))
    }

    /// Runs `f` inside one `BEGIN IMMEDIATE` transaction on the writer connection.
    ///
    /// The transaction commits when `f` returns `Ok` and rolls back when it returns `Err`, so a
    /// failed closure leaves no partial write. Calls from other threads wait on the mutex.
    ///
    /// Foreign keys are checked at commit. A commit that leaves a row without its parent fails
    /// with `INPUT_AMBIGUOUS` and writes nothing.
    ///
    /// Before it commits, the store checks the tasks and ledgers the closure wrote as a whole, so
    /// a rule that holds only after several writes is checked on the final rows:
    ///
    /// - A task is `ReconcileNeeded` exactly when one of its attempts is.
    /// - A terminal task holds no open attempt.
    /// - At most one action of a task holds an open attempt, and `active_action_id` names it.
    /// - An attempt in `Dispatching` or `Acknowledged` belongs to a task that is `Running`,
    ///   `PausedDependency`, or `ReconcileNeeded`.
    /// - A receipt the transaction wrote for an attempt that ends in `ReconcileNeeded` has an
    ///   unknown outcome.
    /// - A ledger's reserved amount of each unit is the sum of what its reservations still hold.
    /// - A claim is inserted, an approval consumed, and an attempt's budget reserved only with
    ///   the attempt's intent.
    /// - An inference request is inserted only with its reservation.
    ///
    /// A failed check rolls the transaction back and returns `INPUT_AMBIGUOUS`.
    ///
    /// A call from inside `f`, or from inside a [`Store::read`] closure, on the same thread fails
    /// with `INPUT_AMBIGUOUS` instead of waiting for a lock its own thread holds.
    pub fn immediate<T>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.transaction(TransactionBehavior::Immediate, |tx| {
            let value = f(tx)?;
            crate::rules::audit(tx)?;
            Ok((value, std::mem::take(&mut tx.touched.dead_letters)))
        }).map(|(value, alerts)| {
            for (coordinator_id, display_dead_letter_count) in alerts {
                tracing::warn!(%coordinator_id, display_dead_letter_count, "display projections moved to the dead-letter ring");
            }
            value
        })
    }

    /// Runs `f` inside one read transaction, which sees a single consistent snapshot.
    ///
    /// A call from inside another transaction closure of this store on the same thread fails with
    /// `INPUT_AMBIGUOUS`.
    pub fn read<T>(
        &self,
        f: impl FnOnce(&Tx<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.transaction(TransactionBehavior::Deferred, |tx| f(tx))
    }

    fn transaction<T>(
        &self,
        behavior: TransactionBehavior,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut locked = self.lock()?;
        let transaction = locked.connection.transaction_with_behavior(behavior)?;
        let result = f(&mut Tx {
            boot: self.boot.as_ref(),
            connection: &transaction,
            org_config: &self.org_config,
            verified_voters: None,
            touched: Touched::default(),
            #[cfg(feature = "fault-injection")]
            fault: *self.fault.lock().unwrap_or_else(PoisonError::into_inner),
        });
        match result {
            Ok(value) => {
                transaction.commit().map_err(commit_error)?;
                Ok(value)
            }
            Err(error) => {
                // SQLite ends a transaction by itself after some errors. Only an open transaction
                // is rolled back, and the closure's error is returned either way: a rollback that
                // fails leaves the transaction open, and the next `BEGIN` reports that.
                if !transaction.is_autocommit() {
                    let _ = transaction.rollback();
                }
                Err(error)
            }
        }
    }

    /// Locks the connection, after marking this thread as its holder.
    ///
    /// A thread that already holds the lock is refused with `INPUT_AMBIGUOUS` instead of waiting
    /// for itself. A poisoned mutex means a closure panicked while it held the lock. The panic
    /// dropped the open transaction, which rolls it back, so the connection is safe to use again.
    fn lock(&self) -> Result<Locked<'_>, StoreError> {
        let mark = OpenMark::enter(self)?;
        let connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(Locked {
            connection,
            _mark: mark,
        })
    }

    /// Runs `f` on the writer connection outside a transaction, for a statement that SQLite
    /// refuses inside one. The same lock rules as [`Store::immediate`] apply.
    pub(crate) fn with_connection<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let locked = self.lock()?;
        Ok(f(&locked.connection)?)
    }
}

impl Tx<'_> {
    /// Reads the durable host policy and reservations of one run.
    pub fn governed_run(&self, id: &Id, epoch: u64) -> Result<Option<Vec<u8>>, StoreError> {
        use rusqlite::OptionalExtension;
        Ok(self
            .connection
            .query_row(
                "SELECT state FROM governed_runs WHERE task_id=? AND epoch=?",
                (
                    id.as_str(),
                    i64::try_from(epoch).map_err(|_| ReasonCode::InputAmbiguous)?,
                ),
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Lists runs for recovery before dispatch opens.
    pub fn governed_keys(&self) -> Result<Vec<(String, u64)>, StoreError> {
        let mut stmt = self
            .connection
            .prepare("SELECT task_id,epoch FROM governed_runs")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    /// Persists a run inside the transaction that records its evidence.
    pub fn put_governed_run(
        &mut self,
        id: &Id,
        epoch: u64,
        state: &[u8],
    ) -> Result<(), StoreError> {
        self.writable()?.execute("INSERT INTO governed_runs VALUES(?,?,?) ON CONFLICT(task_id,epoch) DO UPDATE SET state=excluded.state",(id.as_str(),i64::try_from(epoch).map_err(|_|ReasonCode::InputAmbiguous)?,state))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OpenOptions;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::Arc;
    use std::time::Duration;

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("store.db"),
            OpenOptions {
                busy_timeout_ms: 2_000,
                new_epoch: Id::parse("db_00000000000000000000000000000001").unwrap(),
            },
        )
        .unwrap();
        (dir, store)
    }

    #[test]
    fn a_failed_closure_returns_its_own_error_after_sqlite_ended_the_transaction() {
        let (_dir, store) = open();
        let result: Result<(), StoreError> = store.immediate(|tx| {
            // SQLite ends a transaction by itself after some errors; this ends it the same way.
            tx.connection.execute_batch("ROLLBACK")?;
            Err(StoreError::Reason(ReasonCode::PolicyChanged))
        });
        assert!(
            matches!(result, Err(StoreError::Reason(ReasonCode::PolicyChanged))),
            "{result:?}"
        );
        store.immediate(|_| Ok(())).unwrap();
    }

    #[test]
    fn a_write_after_sqlite_ended_the_transaction_is_refused() {
        let (_dir, store) = open();
        let policy = Id::parse("pol_00000000000000000000000000000001").unwrap();
        let result = store.immediate(|tx| {
            tx.connection.execute_batch("ROLLBACK")?;
            tx.begin_restore_epoch(
                &policy,
                task_runtime_core::instant::Instant::parse("2026-09-16T12:00:00.000+00:00")
                    .unwrap(),
            )
        });
        assert!(
            matches!(
                result,
                Err(StoreError::Reason(ReasonCode::DependencyUnavailable))
            ),
            "{result:?}"
        );
        let stored = store.read(|tx| tx.restore_epoch()).unwrap();
        assert_eq!(stored, None);
    }

    #[test]
    fn every_lock_holder_refuses_a_nested_lock() {
        let (dir, store) = open();
        let store = Arc::new(store);
        let (sender, receiver) = mpsc::channel();
        let worker = Arc::clone(&store);
        std::thread::spawn(move || {
            let _dir = dir;
            let inside_transaction = worker
                .immediate(|_| Ok(worker.with_connection(|_| Ok(())).is_err()))
                .unwrap();
            let inside_connection = worker
                .with_connection(|_| Ok(worker.read(|_| Ok(())).is_err()))
                .unwrap();
            let _ = sender.send((inside_transaction, inside_connection));
        });
        match receiver.recv_timeout(Duration::from_secs(30)) {
            Ok(refused) => assert_eq!(refused, (true, true)),
            Err(RecvTimeoutError::Timeout) => panic!("a lock holder waited on its own lock"),
            Err(RecvTimeoutError::Disconnected) => {
                panic!("the body panicked; its message is above")
            }
        }
    }
}
