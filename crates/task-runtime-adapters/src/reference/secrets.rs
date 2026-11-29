//! Credentials, read from one file per reference. The file must be a regular file with mode 0600.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::{Secret, SecretSource};
use async_trait::async_trait;
use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use task_runtime_core::reason::ReasonCode;
use zeroize::Zeroizing;

/// Credentials in `<dir>/<credential_ref>`.
pub struct FileSecretSource {
    /// The directory that holds one file for each credential.
    pub dir: PathBuf,
}

/// Returns whether a credential reference is 1 to 64 bytes of `a-z`, `0-9`, `.`, `_`, and `-`,
/// and does not start with `.`. Such a reference names one file in the credential directory.
pub(crate) fn valid_reference(reference: &str) -> bool {
    (1..=64).contains(&reference.len())
        && !reference.starts_with('.')
        && reference.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

#[cfg(unix)]
fn permission_bits(metadata: &Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn permission_bits(_metadata: &Metadata) -> Option<u32> {
    None
}

/// Returns whether two metadata records name the same file on the same device.
#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(_left: &Metadata, _right: &Metadata) -> bool {
    false
}

/// A regular file with mode 0600 that the checks accept.
fn is_secret_file(metadata: &Metadata) -> bool {
    metadata.file_type().is_file() && permission_bits(metadata) == Some(0o600)
}

impl FileSecretSource {
    /// Returns the path and its link-free metadata when the credential is present and passes the
    /// checks, and `None` when the file is absent. The file is never opened here.
    fn checked(&self, reference: &str) -> Result<Option<(PathBuf, Metadata)>, ReasonCode> {
        if !valid_reference(reference) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let path = self.dir.join(reference);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(ReasonCode::DependencyUnavailable),
        };
        if !is_secret_file(&metadata) {
            return Err(ReasonCode::DependencyUnavailable);
        }
        Ok(Some((path, metadata)))
    }
}

/// Removes one trailing line break from the value.
fn strip_one_newline(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    bytes
}

#[async_trait]
impl SecretSource for FileSecretSource {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::SecretResolve])
    }

    async fn available(&self, credential_ref: &str) -> Result<bool, ReasonCode> {
        match self.checked(credential_ref)? {
            None => Ok(false),
            Some((_, metadata)) => Ok(metadata.len() > 0),
        }
    }

    async fn resolve(&self, credential_ref: &str) -> Result<Secret, ReasonCode> {
        let (path, linked) = self
            .checked(credential_ref)?
            .ok_or(ReasonCode::DependencyUnavailable)?;
        // The file is opened after the link check. The handle must name the same file as the
        // check did, and a path that was replaced in between is refused.
        let mut file = File::open(&path).map_err(|_| ReasonCode::DependencyUnavailable)?;
        let opened = file
            .metadata()
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        if !is_secret_file(&opened) || !same_file(&opened, &linked) {
            return Err(ReasonCode::DependencyUnavailable);
        }
        // The buffer is sized from the checked length, plus one byte that detects growth. It is
        // never reallocated, and it is zeroed when it is dropped on every path.
        let length =
            usize::try_from(opened.len()).map_err(|_| ReasonCode::DependencyUnavailable)?;
        let mut buffer = Zeroizing::new(vec![0_u8; length + 1]);
        let mut filled = 0;
        while filled < buffer.len() {
            match file.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(ReasonCode::DependencyUnavailable),
            }
        }
        if filled > length {
            // The file grew after the check, so its content is not the checked file.
            return Err(ReasonCode::DependencyUnavailable);
        }
        let value = strip_one_newline(buffer[..filled].to_vec());
        if value.is_empty() {
            return Err(ReasonCode::DependencyUnavailable);
        }
        Ok(Secret::new(value))
    }
}
