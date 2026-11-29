//! Admission observations, read from one JSON file on each call.

use crate::capabilities::{Capabilities, Capability};
use crate::reference::read_json_file;
use crate::traits::AdmissionEvidenceSource;
use async_trait::async_trait;
use std::path::PathBuf;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::Observation;

/// The observations of a JSON file that holds one array. Each call reads the file again.
///
/// The file holds the observations that the operator reports for the host. The source does not
/// filter them by instance. The admission rule compares each observation with the instance.
pub struct FileObservationSource {
    /// The path of the observation file.
    pub path: PathBuf,
}

#[async_trait]
impl AdmissionEvidenceSource for FileObservationSource {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::AdmissionEvidence])
    }

    async fn observations(
        &self,
        _instance: &InstanceIdentity,
    ) -> Result<Vec<Observation>, ReasonCode> {
        let bytes = std::fs::read(&self.path).map_err(|_| ReasonCode::DependencyUnavailable)?;
        read_json_file::<Vec<Observation>>(&bytes)
    }
}
