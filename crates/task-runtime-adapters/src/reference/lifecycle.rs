//! The external lifecycle status, read from one JSON file. Its acknowledgement is a second file.

use crate::capabilities::{Capabilities, Capability};
use crate::reference::write_file_atomically;
use crate::traits::{LifecycleReading, LifecycleStatus};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use task_runtime_core::profile::{LifecycleInput, LifecycleStatusRead};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::lease::DrainState;

/// The status reference that a missing or unreadable status file reports.
const UNREADABLE_REF: &str = "lifecycle/unreadable";

/// The lifecycle status of a JSON file, with its drain acknowledgement written beside it.
pub struct FileLifecycleStatus {
    /// The path of the status file.
    pub path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusFile {
    status_ref: String,
    generation: u64,
    compatible: bool,
    drain_requested: bool,
}

/// Returns the path with the given suffix added to its file name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[async_trait]
impl LifecycleStatus for FileLifecycleStatus {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::LifecycleStatus])
    }

    async fn current(&self) -> Result<LifecycleReading, ReasonCode> {
        let Ok(bytes) = std::fs::read(&self.path) else {
            return Ok(LifecycleReading {
                input: LifecycleInput {
                    status_ref: UNREADABLE_REF.to_owned(),
                    generation: 0,
                    status: LifecycleStatusRead::Unreadable,
                },
                drain_requested: false,
            });
        };
        // A file that does not parse is reported as unreadable, the same as a missing file.
        let Ok(file) = super::read_json_file::<StatusFile>(&bytes) else {
            return Ok(LifecycleReading {
                input: LifecycleInput {
                    status_ref: UNREADABLE_REF.to_owned(),
                    generation: 0,
                    status: LifecycleStatusRead::Unreadable,
                },
                drain_requested: false,
            });
        };
        let status = if file.compatible {
            LifecycleStatusRead::Compatible
        } else {
            LifecycleStatusRead::Incompatible
        };
        Ok(LifecycleReading {
            input: LifecycleInput {
                status_ref: file.status_ref,
                generation: file.generation,
                status,
            },
            drain_requested: file.drain_requested,
        })
    }

    async fn acknowledge_drain(
        &self,
        generation: u64,
        state: DrainState,
    ) -> Result<(), ReasonCode> {
        let state = serde_json::to_value(state).map_err(|_| ReasonCode::InputAmbiguous)?;
        let body = task_runtime_core::strict_json::to_vec(&json!({
            "generation": generation,
            "state": state,
        }));
        write_file_atomically(with_suffix(&self.path, ".ack.json"), body, 0o600).await
    }
}
