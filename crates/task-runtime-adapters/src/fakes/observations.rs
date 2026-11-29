//! An admission observation source that returns a fixed list.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::AdmissionEvidenceSource;
use async_trait::async_trait;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::admission::Observation;

/// An observation source that returns the same list on every call.
pub struct FakeObservations {
    observations: Vec<Observation>,
}

impl FakeObservations {
    /// Builds a source that returns the given observations.
    pub fn new(observations: Vec<Observation>) -> Self {
        Self { observations }
    }
}

#[async_trait]
impl AdmissionEvidenceSource for FakeObservations {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::AdmissionEvidence])
    }

    async fn observations(
        &self,
        _instance: &InstanceIdentity,
    ) -> Result<Vec<Observation>, ReasonCode> {
        Ok(self.observations.clone())
    }
}
