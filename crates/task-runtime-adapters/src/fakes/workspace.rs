//! A workspace that plays a fixed list of lines and records the lines it receives.

use super::lock;
use crate::capabilities::{Capabilities, Capability};
use crate::traits::{Channel, StopOutcome, WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec};
use async_trait::async_trait;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;

/// A workspace adapter that replays its lines to every handle it starts.
pub struct ScriptedWorkspace {
    instance: InstanceIdentity,
    lines: Vec<Vec<u8>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ScriptedWorkspace {
    /// Builds a workspace on the given instance that plays the lines in order.
    pub fn new(instance: InstanceIdentity, lines: Vec<Vec<u8>>) -> Self {
        Self {
            instance,
            lines,
            sent: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns every line that a handle of this workspace accepted, in order.
    pub fn sent_lines(&self) -> Vec<Vec<u8>> {
        lock(&self.sent).clone()
    }
}

#[async_trait]
impl WorkspaceAdapter for ScriptedWorkspace {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Ok(self.instance.clone())
    }

    async fn start(&self, _spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        Ok(Box::new(ScriptedHandle {
            instance: self.instance.clone(),
            channel: ScriptedChannel {
                lines: VecDeque::from(self.lines.clone()),
                sent: Arc::clone(&self.sent),
            },
        }))
    }
}

struct ScriptedHandle {
    instance: InstanceIdentity,
    channel: ScriptedChannel,
}

#[async_trait]
impl WorkspaceHandle for ScriptedHandle {
    fn instance(&self) -> &InstanceIdentity {
        &self.instance
    }

    fn channel(&mut self) -> &mut dyn Channel {
        &mut self.channel
    }

    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        Ok(StopOutcome::Exited(Some(0)))
    }
}

struct ScriptedChannel {
    lines: VecDeque<Vec<u8>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[async_trait]
impl Channel for ScriptedChannel {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        Ok(self.lines.pop_front())
    }

    async fn send(&mut self, line: &[u8]) -> Result<(), ReasonCode> {
        if line.contains(&b'\n') {
            return Err(ReasonCode::InputAmbiguous);
        }
        lock(&self.sent).push(line.to_vec());
        Ok(())
    }
}
