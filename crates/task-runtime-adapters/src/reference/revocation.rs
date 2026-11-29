//! Revocation state, read from one JSON file on each call. An unlisted organization fails closed.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::RevocationSource;
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;

/// The revocation state of a JSON file.
pub struct FileRevocationSource {
    /// The path of the revocation file.
    pub path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationFile {
    orgs: BTreeMap<String, OrgFile>,
    revoked_grants: Vec<Id>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgFile {
    version: u64,
}

impl FileRevocationSource {
    fn read(&self) -> Result<RevocationFile, ReasonCode> {
        let bytes = std::fs::read(&self.path).map_err(|_| ReasonCode::DependencyUnavailable)?;
        super::read_json_file(&bytes)
    }
}

#[async_trait]
impl RevocationSource for FileRevocationSource {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::RevocationStatus])
    }

    async fn version(&self, org_id: &Id) -> Result<u64, ReasonCode> {
        self.read()?
            .orgs
            .get(org_id.as_str())
            .map(|org| org.version)
            .ok_or(ReasonCode::DependencyUnavailable)
    }

    async fn is_revoked(&self, grant_id: &Id) -> Result<bool, ReasonCode> {
        Ok(self.read()?.revoked_grants.contains(grant_id))
    }
}
