//! Policy records, read from one JSON file per organization on each call.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::PolicySource;
use async_trait::async_trait;
use std::path::PathBuf;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::policy::PolicyRecord;
use task_runtime_core::strict_json::{self, StrictMode};

/// The policy records of a directory. The record of an organization is `<org_id>.json`.
pub struct FilePolicySource {
    /// The directory that holds one record for each organization.
    pub dir: PathBuf,
}

#[async_trait]
impl PolicySource for FilePolicySource {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::PolicyCurrent])
    }

    async fn current(&self, org_id: &Id) -> Result<PolicyRecord, ReasonCode> {
        let path = self.dir.join(format!("{}.json", org_id.as_str()));
        let bytes = std::fs::read(path).map_err(|_| ReasonCode::DependencyUnavailable)?;
        // Core's own reason code passes through unchanged, so a refused key is reported as the
        // record reports it.
        strict_json::from_slice(&bytes, StrictMode::NoFloats)
    }
}
