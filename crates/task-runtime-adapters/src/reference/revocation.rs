//! Revocation state, read from operator and runtime files on each call. An unlisted organization fails closed.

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

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RevocationFile {
    orgs: BTreeMap<String, OrgFile>,
    revoked_grants: Vec<Id>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct OrgFile {
    version: u64,
}

impl FileRevocationSource {
    fn sidecar(&self) -> PathBuf {
        self.path.with_file_name("runtime-revocations.json")
    }

    fn runtime_ids(&self) -> Result<Vec<Id>, ReasonCode> {
        let path = self.sidecar();
        if path == self.path {
            return Err(ReasonCode::DependencyUnavailable);
        }
        match std::fs::read(path) {
            Ok(bytes) => super::read_json_file(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(ReasonCode::DependencyUnavailable),
        }
    }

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
        Ok(
            self.read()?.revoked_grants.contains(grant_id)
                || self.runtime_ids()?.contains(grant_id),
        )
    }

    async fn revoke(&self, id: &Id) -> Result<(), ReasonCode> {
        use std::io::Write;
        static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = WRITER
            .lock()
            .map_err(|_| ReasonCode::DependencyUnavailable)?;
        let mut state = self.runtime_ids()?;
        if state.contains(id) {
            return Ok(());
        }
        state.push(id.clone());
        let path = self.sidecar();
        let temp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
        let save = || -> std::io::Result<()> {
            let mut file = std::fs::File::create_new(&temp)?;

            file.write_all(&serde_json::to_vec(&state)?)?;
            file.sync_all()?;
            std::fs::rename(&temp, &path)?;
            std::fs::File::open(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(std::path::Path::new(".")),
            )?
            .sync_all()
        };
        save().map_err(|_| ReasonCode::DependencyUnavailable)
    }
}
