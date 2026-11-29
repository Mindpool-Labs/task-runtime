//! The lock of the state directory: one runtime process owns a directory at a time.

use crate::error::error;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::reason::ReasonCode;

/// The name of the lock file inside the state directory.
const LOCK_FILE: &str = "lock";

/// An exclusive lock on a state directory.
///
/// The lock sits on the file `lock` in the directory, which it resolves once: a relative path, a
/// symlink, and the resolved path name the same lock. A holder in another process, or another
/// lock value in this process, makes [`StateDirLock::acquire`] fail. A clone shares the one lock,
/// so a process can build more than one runtime over it. The last clone to drop releases it.
#[derive(Clone, Debug)]
pub struct StateDirLock {
    held: Arc<Held>,
}

/// The open lock file. The operating system releases its lock when the file closes.
#[derive(Debug)]
struct Held {
    _file: File,
    state_dir: PathBuf,
}

impl StateDirLock {
    /// Creates the directory and its lock file when they are missing, and takes an exclusive,
    /// non-blocking lock on the file.
    ///
    /// A new directory has mode 0700. A lock that another holder has is `DEPENDENCY_UNAVAILABLE`,
    /// and the message names the directory as the caller wrote it.
    pub fn acquire(state_dir: &Path) -> Result<Self, RuntimeError> {
        let unavailable = |what: &str| {
            error(
                ReasonCode::DependencyUnavailable,
                format!("{what}: {}", state_dir.display()),
            )
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .map_err(|_| unavailable("the state directory cannot be created"))?;
        let resolved = fs::canonicalize(state_dir)
            .map_err(|_| unavailable("the state directory cannot be resolved"))?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(resolved.join(LOCK_FILE))
            .map_err(|_| unavailable("the lock file cannot be opened"))?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                held: Arc::new(Held {
                    _file: file,
                    state_dir: resolved,
                }),
            }),
            Err(TryLockError::WouldBlock) => Err(unavailable(
                "another holder has the lock of the state directory",
            )),
            Err(TryLockError::Error(_)) => Err(unavailable(
                "the lock of the state directory cannot be taken",
            )),
        }
    }

    /// The directory that this lock guards, resolved.
    pub fn state_dir(&self) -> &Path {
        &self.held.state_dir
    }
}
