//! The roles a configured role map gives to an authenticated local peer.

use serde::{Deserialize, Serialize};

/// The role of an authenticated peer.
///
/// A role comes only from the configured role map, never from the peer's own request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Runs and configures the runtime.
    RuntimeAdministrator,
    /// Accepts and withdraws execution profiles.
    ProfileAdministrator,
    /// Issues authority grants.
    Issuer,
    /// Answers approval requests.
    Approver,
    /// Connects a harness to the runtime.
    HarnessBridge,
    /// Reconciles attempts of unknown outcome.
    Reconciler,
    /// Reads the audit evidence.
    AuditConsumer,
    /// Accepts and withdraws credentials of an external coordinator.
    CredentialAdministrator,
    /// Imports items from an external coordinator.
    CoordinatorAdapter,
}

impl Role {
    /// Returns the wire name of the role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeAdministrator => "runtime_administrator",
            Self::ProfileAdministrator => "profile_administrator",
            Self::Issuer => "issuer",
            Self::Approver => "approver",
            Self::HarnessBridge => "harness_bridge",
            Self::Reconciler => "reconciler",
            Self::AuditConsumer => "audit_consumer",
            Self::CredentialAdministrator => "credential_administrator",
            Self::CoordinatorAdapter => "coordinator_adapter",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Role; 9] = [
        Role::RuntimeAdministrator,
        Role::ProfileAdministrator,
        Role::Issuer,
        Role::Approver,
        Role::HarnessBridge,
        Role::Reconciler,
        Role::AuditConsumer,
        Role::CredentialAdministrator,
        Role::CoordinatorAdapter,
    ];

    #[test]
    fn the_serialized_name_of_each_role_is_its_wire_name() {
        for role in ALL {
            let text = serde_json::to_string(&role).unwrap();
            assert_eq!(text, format!("\"{}\"", role.as_str()));
            assert_eq!(serde_json::from_str::<Role>(&text).unwrap(), role);
        }
    }

    #[test]
    fn an_unknown_role_name_is_refused() {
        assert!(serde_json::from_str::<Role>("\"owner\"").is_err());
        assert!(serde_json::from_str::<Role>("\"Issuer\"").is_err());
    }
}
