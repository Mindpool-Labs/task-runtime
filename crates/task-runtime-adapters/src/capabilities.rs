//! The capabilities an adapter declares, and the refusal of a missing one.

use std::collections::BTreeSet;
use task_runtime_core::reason::ReasonCode;

/// One operation that an adapter may provide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// Reads the role map of the local peers.
    RoleMap,
    /// Reads the current policy of an organization.
    PolicyCurrent,
    /// Reads the revocation state of an organization and its grants.
    RevocationStatus,
    /// Resolves a credential reference to its value.
    SecretResolve,
    /// Loads an execution profile and the publisher trust source.
    ProfileLoad,
    /// Reads and acknowledges the external lifecycle status.
    LifecycleStatus,
    /// Reads trusted time.
    TrustedTime,
    /// Starts a workspace and returns its channel.
    WorkspaceStart,
    /// Reads the admission observations of a workspace instance.
    AdmissionEvidence,
    /// Chooses a placement for a unit of work.
    PlacementDecide,
    /// Completes a chat request on a model endpoint.
    InferenceComplete,
    /// Resolves a raw action to its normalized form.
    ActionResolve,
    /// Sends an action to its target.
    ActionDispatch,
    /// Queries the outcome of an earlier action at its target.
    TargetStatusQuery,
    /// Exchanges signed requests with the optional external coordinator.
    CoordinatorExchange,
}

/// The set of capabilities one adapter declares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities(BTreeSet<Capability>);

impl Capabilities {
    /// Builds the set from a list of capabilities.
    pub fn of(list: &[Capability]) -> Self {
        Self(list.iter().copied().collect())
    }

    /// Returns the empty set.
    pub fn none() -> Self {
        Self::default()
    }

    /// Returns whether the set holds the capability.
    pub fn has(&self, capability: Capability) -> bool {
        self.0.contains(&capability)
    }

    /// Returns `Ok` when the set holds the capability.
    ///
    /// A caller that needs a missing capability receives `DEPENDENCY_UNAVAILABLE`, and the
    /// caller sends nothing.
    pub fn require(&self, capability: Capability) -> Result<(), ReasonCode> {
        if self.has(capability) {
            Ok(())
        } else {
            Err(ReasonCode::DependencyUnavailable)
        }
    }
}
