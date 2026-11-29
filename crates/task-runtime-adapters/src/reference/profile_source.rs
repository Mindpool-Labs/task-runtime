//! Execution profiles and the publisher trust source, read from files.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::ExecutionProfileSource;
use async_trait::async_trait;
use std::path::PathBuf;
use task_runtime_core::ids::Id;
use task_runtime_core::profile::{load_trust_source, TrustSource};
use task_runtime_core::reason::ReasonCode;

/// Profiles under `<profiles_dir>/<profile_id>/<version>.json`, and one trust file.
pub struct FileProfileSource {
    /// The directory that holds one subdirectory for each profile.
    pub profiles_dir: PathBuf,
    /// The path of the publisher trust file.
    pub trust_path: PathBuf,
}

/// Returns whether a profile version is 1 to 64 bytes of `a-z`, `0-9`, `.`, and `-`.
///
/// The version holds no path separator, so it names a file inside the profile directory.
fn valid_version(version: &str) -> bool {
    (1..=64).contains(&version.len())
        && version.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

#[async_trait]
impl ExecutionProfileSource for FileProfileSource {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::ProfileLoad])
    }

    async fn load(&self, profile_id: &Id, version: &str) -> Result<Vec<u8>, ReasonCode> {
        if !valid_version(version) {
            return Err(ReasonCode::InputAmbiguous);
        }
        let path = self
            .profiles_dir
            .join(profile_id.as_str())
            .join(format!("{version}.json"));
        std::fs::read(path).map_err(|_| ReasonCode::DependencyUnavailable)
    }

    async fn trust_source(&self) -> Result<TrustSource, ReasonCode> {
        let bytes =
            std::fs::read(&self.trust_path).map_err(|_| ReasonCode::DependencyUnavailable)?;
        load_trust_source(&bytes)
    }
}
