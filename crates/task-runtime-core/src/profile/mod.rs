//! Execution assurance profile parsing, acceptance, and admission.

mod acceptance;
mod admission;
mod lease;
mod parse;
mod recheck;
mod trust;

pub use acceptance::{decide_acceptance, withdraw, ProvenanceDecision, WithdrawalCheck};
pub use admission::{
    check_observation, evaluate_admission, InstanceIdentity, LifecycleInput, LifecycleStatusRead,
    ObservationFault,
};
pub use lease::{issue_lease, lease_check, lease_check_ms};
pub use recheck::dispatch_recheck;

pub use parse::{
    check_compatibility, parse_profile, profile_digest, task_requirements_digest,
    AdmissionEvidenceRequirement, AdmissionEvidenceRequirements, EligibleTaskClasses,
    ExpectedEvidence, LifecycleIntegration, LifecycleStatusSource, OfflineAuthority,
    OfflineBehavior, RuntimeCapabilities, TaskRequirements,
};
pub use trust::{load_trust_source, validate_public_key, PublisherKey, TrustSource};
