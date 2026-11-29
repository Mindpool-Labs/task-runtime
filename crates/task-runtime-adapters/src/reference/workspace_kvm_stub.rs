//! The KVM workspace placeholder. It declares no capability and never starts.

use crate::capabilities::Capabilities;
use crate::traits::{WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec};
use async_trait::async_trait;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;

/// A workspace adapter for a KVM guest. The guest runtime is not part of this crate.
pub struct KvmWorkspace;

#[async_trait]
impl WorkspaceAdapter for KvmWorkspace {
    fn capabilities(&self) -> Capabilities {
        Capabilities::none()
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }

    async fn start(&self, _spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        Err(ReasonCode::DependencyUnavailable)
    }
}
