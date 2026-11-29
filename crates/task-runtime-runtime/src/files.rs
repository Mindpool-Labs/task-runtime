//! Files that the runtime writes: the task input and, later, the task output.

use crate::ids;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use task_runtime_core::reason::ReasonCode;

/// Writes the bytes to a file that no stored record claims yet, with mode 0600.
///
/// A file that already holds the same bytes is kept, and the result is false. Any other file at the
/// target is left by a run that stopped before its record was stored, so it is replaced, and the
/// result is true. The bytes go to a temporary file beside the target, which is then renamed over
/// it, so the target is never partly written. The temporary file is removed on failure.
pub fn write_unclaimed(target: &Path, bytes: &[u8]) -> Result<bool, ReasonCode> {
    if std::fs::read(target).is_ok_and(|existing| existing == bytes) {
        return Ok(false);
    }
    let parent = target.parent().ok_or(ReasonCode::DependencyUnavailable)?;
    std::fs::create_dir_all(parent).map_err(|_| ReasonCode::DependencyUnavailable)?;
    let name = target
        .file_name()
        .ok_or(ReasonCode::DependencyUnavailable)?
        .to_string_lossy()
        .into_owned();
    let temporary = parent.join(format!("{name}.{}.tmp", ids::nonce()));
    let written =
        write_temporary(&temporary, bytes).and_then(|()| std::fs::rename(&temporary, target));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
        .map(|()| true)
        .map_err(|_| ReasonCode::DependencyUnavailable)
}

fn write_temporary(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Reads a whole file.
pub fn read(path: &Path) -> Result<Vec<u8>, ReasonCode> {
    std::fs::read(path).map_err(|_| ReasonCode::DependencyUnavailable)
}

#[cfg(test)]
mod tests {
    use super::write_unclaimed;

    #[test]
    fn an_unclaimed_file_with_the_same_bytes_is_kept_and_another_is_replaced() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let target = dir.path().join("task_0.json");
        write_unclaimed(&target, b"first").expect("the file is written");
        write_unclaimed(&target, b"first").expect("the same bytes are kept");
        assert_eq!(std::fs::read(&target).expect("reads"), b"first");
        write_unclaimed(&target, b"second").expect("other bytes replace the file");
        assert_eq!(std::fs::read(&target).expect("reads"), b"second");
        let leftovers = std::fs::read_dir(dir.path())
            .expect("the directory reads")
            .count();
        assert_eq!(leftovers, 1, "no temporary file remains");
    }

    #[test]
    fn the_result_says_whether_the_file_was_written() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let target = dir.path().join("task_1.json");
        assert_eq!(write_unclaimed(&target, b"first"), Ok(true));
        assert_eq!(write_unclaimed(&target, b"first"), Ok(false));
        assert_eq!(write_unclaimed(&target, b"second"), Ok(true));
    }
}
