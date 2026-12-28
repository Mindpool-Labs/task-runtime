//! Reference adapters. Each module implements the traits of the crate root for one concrete
//! choice of backend.

use serde::de::DeserializeOwned;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::strict_json::{self, StrictMode};

#[cfg(unix)]
pub mod browser_operator;
pub mod coordinator;
pub mod http_transport;
pub mod identity;
pub mod inference_openai;
pub mod lifecycle;
pub mod observations;
pub mod placement_static;
pub mod policy;
pub mod profile_source;
pub mod revocation;
pub mod secrets;
pub mod target_browser;
pub mod target_merge_change;
pub mod target_open_pr;
pub mod target_push_branch;
pub mod trusted_time;
pub mod workspace_enclave;
pub mod workspace_kvm_stub;
#[cfg(unix)]
pub mod workspace_process;

/// Reads a JSON file through the strict reader. A key that the record does not declare is
/// refused as an ambiguous input, which is the rule for every file the adapters read.
pub(crate) fn read_json_file<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ReasonCode> {
    strict_json::from_slice(bytes, StrictMode::NoFloats).map_err(|reason| match reason {
        ReasonCode::UnknownSecurityField => ReasonCode::InputAmbiguous,
        other => other,
    })
}

/// Counts the temporary files that this process has created, so that each name is unique.
static TEMPORARY_COUNT: AtomicU64 = AtomicU64::new(0);

/// Writes a new file with the given mode, through a temporary file that has a unique name, and
/// renames it into place. The write and the sync run on a blocking thread.
///
/// The temporary file is created with `create_new`, so an existing file at its name is never
/// opened or overwritten. The parent directory is created when it does not exist. A failure
/// removes the temporary file.
pub(crate) async fn write_file_atomically(
    target: PathBuf,
    bytes: Vec<u8>,
    mode: u32,
) -> Result<(), ReasonCode> {
    tokio::task::spawn_blocking(move || write_file_atomically_blocking(&target, &bytes, mode))
        .await
        .map_err(|_| ReasonCode::DependencyUnavailable)?
}

fn write_file_atomically_blocking(
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ReasonCode> {
    let parent = target.parent().ok_or(ReasonCode::DependencyUnavailable)?;
    std::fs::create_dir_all(parent).map_err(|_| ReasonCode::DependencyUnavailable)?;
    let temporary = temporary_path(target)?;
    let written = create_new_file(&temporary, mode)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, target));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.map_err(|_| ReasonCode::DependencyUnavailable)
}

#[cfg(unix)]
fn create_new_file(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

#[cfg(not(unix))]
fn create_new_file(path: &Path, _mode: u32) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Creates a file that must not already exist, with the given mode.
///
/// The bytes go to a temporary file with a unique name, and the temporary file is hard-linked to
/// the target. The link fails when the target exists, and then the call is refused with
/// `INPUT_AMBIGUOUS`, so a second caller never replaces the first. The temporary file is removed
/// in every case. The call is synchronous and small, so a caller that owns the result can take
/// ownership without an await point between the creation and the ownership.
pub(crate) fn create_exclusive_file(
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ReasonCode> {
    let parent = target.parent().ok_or(ReasonCode::DependencyUnavailable)?;
    std::fs::create_dir_all(parent).map_err(|_| ReasonCode::DependencyUnavailable)?;
    let temporary = temporary_path(target)?;
    let linked = write_then_link(&temporary, target, bytes, mode);
    let _ = std::fs::remove_file(&temporary);
    match linked {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(ReasonCode::InputAmbiguous)
        }
        Err(_) => Err(ReasonCode::DependencyUnavailable),
    }
}

fn write_then_link(
    temporary: &Path,
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> std::io::Result<()> {
    let mut file = create_new_file(temporary, mode)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::hard_link(temporary, target)
}

/// Returns a temporary path beside the target that no other call of this process has used.
fn temporary_path(target: &Path) -> Result<PathBuf, ReasonCode> {
    let parent = target.parent().ok_or(ReasonCode::DependencyUnavailable)?;
    let name = target
        .file_name()
        .ok_or(ReasonCode::DependencyUnavailable)?
        .to_string_lossy()
        .into_owned();
    let count = TEMPORARY_COUNT.fetch_add(1, Ordering::SeqCst);
    Ok(parent.join(format!("{name}.{}.{count}.tmp", std::process::id())))
}
pub mod edge;
pub mod target_mcp;
pub use edge::{EdgeObserveAdapter, MotionEnvelopeAdapter};
