//! Profile calls for a local peer: accept or withdraw one execution profile version, and read
//! the configured profiles and their decisions.
//!
//! An acceptance reads the profile bytes and the publisher trust source from the profile source,
//! decides with the core functions, and lets the store write the profile, the decision, and the
//! evidence in one transaction. The deciding principal is the person subject of the peer.

use crate::actions::request_digest;
use crate::error::{error, from_reason, from_store};
use crate::ids::mint;
use crate::runtime::{Principal, Runtime};
use serde_json::json;
use task_runtime_adapters::traits::RoleMapEntry;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::ids::Id;
use task_runtime_core::profile::{decide_acceptance, parse_profile, withdraw, ProvenanceDecision};
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::acceptance::ExecutionProfileAcceptance;
use task_runtime_core::records::profile::ExecutionAssuranceProfile;
use task_runtime_core::roles::Role;
use task_runtime_store::{DecisionRequest, IdempotencyScope, Peer};

const ACCEPT: &str = "AcceptExecutionProfile";
const WITHDRAW: &str = "WithdrawExecutionProfile";

/// How the administrator establishes the publisher of a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvenanceChoice {
    /// The administrator accepts the publisher claim without a signature check.
    Administrator,
    /// The publisher signature is verified against the trust source.
    Publisher,
}

/// One execution profile that a configured workflow names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileSummary {
    /// The workflow that names the profile.
    pub workflow_id: String,
    /// The profile identifier.
    pub profile_id: Id,
    /// The profile version.
    pub profile_version: String,
    /// Whether the store holds the profile.
    pub stored: bool,
    /// The current decision about the profile, when one exists.
    pub current: Option<ExecutionProfileAcceptance>,
}

/// One stored execution profile version and every decision about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileDetail {
    /// The profile, when the store holds it.
    pub profile: Option<ExecutionAssuranceProfile>,
    /// Every stored decision about the profile, oldest first.
    pub acceptances: Vec<ExecutionProfileAcceptance>,
    /// The current decision, when one exists.
    pub current: Option<ExecutionProfileAcceptance>,
}

impl Runtime {
    /// Reads the entry of a profile administrator. One read of the role map gives the role, the
    /// deciding subject, and the organization, so a change of the map between two reads cannot
    /// combine an old role with a new identity. The entry must hold the profile administrator
    /// role, a person subject, and at least one organization: the subject decides, and the first
    /// organization scopes the idempotency key.
    async fn profile_administrator(
        &self,
        principal: &Principal,
    ) -> Result<(RoleMapEntry, String, Id), RuntimeError> {
        let entry = self.peer_entry(principal).await?;
        if !entry.roles.contains(&Role::ProfileAdministrator) {
            return Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role"));
        }
        let subject = entry.person_subject.clone();
        let org = entry.org_ids.first().cloned();
        match (subject, org) {
            (Some(subject), Some(org)) => Ok((entry, subject, org)),
            _ => Err(error(ReasonCode::AuthRoleDenied, "the peer lacks the role")),
        }
    }

    /// Accepts one execution profile version for a profile administrator.
    ///
    /// The profile source gives the profile bytes and the trust source. A trust source that
    /// cannot be read refuses the call. The core decision may reject the profile: the store then
    /// chains the rejection and stores no acceptance, and the call returns the rejected decision.
    /// A repeated call with the same key and parameters returns the stored decision.
    pub async fn accept_profile_as(
        &self,
        principal: &Principal,
        profile_id: &Id,
        profile_version: &str,
        provenance: ProvenanceChoice,
        idempotency_key: &str,
    ) -> Result<ExecutionProfileAcceptance, RuntimeError> {
        // The role check comes first, so a caller without the role gets the same refusal
        // whether or not a restore is pending.
        let (_, subject, org_id) = self.profile_administrator(principal).await?;
        self.refuse_while_restoring()?;
        let source = &self.inner.adapters.profile_source;
        let bytes = source
            .load(profile_id, profile_version)
            .await
            .map_err(from_reason)?;
        let trust = source.trust_source().await.map_err(from_reason)?;
        let now = self.time()?.instant;
        let profile = parse_profile(&bytes, now).map_err(from_reason)?;
        if profile.profile_id != *profile_id || profile.profile_version != profile_version {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the profile file names another profile",
            ));
        }
        let prior = self.read(|tx| tx.current_acceptance(profile_id, profile_version))?;
        let path = match provenance {
            ProvenanceChoice::Administrator => ProvenanceDecision::AdministratorAccepted {
                principal: subject.clone(),
            },
            ProvenanceChoice::Publisher => ProvenanceDecision::PublisherVerified {
                principal: subject.clone(),
            },
        };
        let decision = decide_acceptance(
            &profile,
            Some(&trust),
            path,
            prior.as_ref(),
            None,
            now,
            mint("acc").map_err(from_reason)?,
        )
        .map_err(from_reason)?;
        let provenance_name = match provenance {
            ProvenanceChoice::Administrator => "administrator",
            ProvenanceChoice::Publisher => "publisher",
        };
        let digest = request_digest(
            ACCEPT,
            json!({
                "profile_id": profile_id.as_str(),
                "profile_version": profile_version,
                "provenance": provenance_name,
            }),
        )?;
        let request = DecisionRequest {
            profile,
            decision,
            expected_version: prior.as_ref().map(|current| current.acceptance_version),
            scope: IdempotencyScope {
                org_id,
                method: ACCEPT.to_owned(),
                principal: format!("uid:{}", principal.uid),
            },
            key: idempotency_key.to_owned(),
            request_digest: digest,
            peer: Peer {
                uid: principal.uid,
                role: Some(Role::ProfileAdministrator),
                method: ACCEPT.to_owned(),
            },
            actor: subject,
            now,
        };
        self.inner
            .store
            .accept_profile(&request)
            .map(|result| result.acceptance)
            .map_err(from_store)
    }

    /// Withdraws the current acceptance of one execution profile version for a profile
    /// administrator, with the reason `PROFILE_WITHDRAWN`. A version with no current accepted
    /// decision is refused.
    pub async fn withdraw_profile_as(
        &self,
        principal: &Principal,
        profile_id: &Id,
        profile_version: &str,
        idempotency_key: &str,
    ) -> Result<ExecutionProfileAcceptance, RuntimeError> {
        // The role check comes first, so a caller without the role gets the same refusal
        // whether or not a restore is pending.
        let (_, subject, org_id) = self.profile_administrator(principal).await?;
        self.refuse_while_restoring()?;
        let (profile, prior) = self.read(|tx| {
            Ok((
                tx.get_profile(profile_id, profile_version)?,
                tx.current_acceptance(profile_id, profile_version)?,
            ))
        })?;
        let (Some(profile), Some(prior)) = (profile, prior) else {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the profile has no current decision",
            ));
        };
        let now = self.time()?.instant;
        let decision = withdraw(
            &prior,
            ReasonCode::ProfileWithdrawn,
            &subject,
            now,
            mint("acc").map_err(from_reason)?,
        )
        .map_err(from_reason)?;
        let digest = request_digest(
            WITHDRAW,
            json!({
                "profile_id": profile_id.as_str(),
                "profile_version": profile_version,
            }),
        )?;
        let request = DecisionRequest {
            profile,
            decision,
            expected_version: Some(prior.acceptance_version),
            scope: IdempotencyScope {
                org_id,
                method: WITHDRAW.to_owned(),
                principal: format!("uid:{}", principal.uid),
            },
            key: idempotency_key.to_owned(),
            request_digest: digest,
            peer: Peer {
                uid: principal.uid,
                role: Some(Role::ProfileAdministrator),
                method: WITHDRAW.to_owned(),
            },
            actor: subject,
            now,
        };
        let result = self
            .inner
            .store
            .withdraw_profile(&request)
            .map_err(from_store)?;
        self.stop_profile(profile_id, profile_version);
        Ok(result.acceptance)
    }

    /// Lists the execution profile of each configured workflow, with its current decision. Any
    /// mapped peer may call.
    pub async fn list_profiles(
        &self,
        principal: &Principal,
    ) -> Result<Vec<ProfileSummary>, RuntimeError> {
        self.peer_entry(principal).await?;
        let configured = self.inner.config.workflow_profiles.clone();
        self.read(|tx| {
            let mut out = Vec::with_capacity(configured.len());
            for (workflow_id, (profile_id, profile_version)) in configured {
                let stored = tx.get_profile(&profile_id, &profile_version)?.is_some();
                let current = tx.current_acceptance(&profile_id, &profile_version)?;
                out.push(ProfileSummary {
                    workflow_id,
                    profile_id,
                    profile_version,
                    stored,
                    current,
                });
            }
            Ok(out)
        })
    }

    /// Returns one execution profile version and its decisions. Any mapped peer may call. A
    /// version that the store does not know is `INPUT_AMBIGUOUS`.
    pub async fn show_profile(
        &self,
        principal: &Principal,
        profile_id: &Id,
        profile_version: &str,
    ) -> Result<ProfileDetail, RuntimeError> {
        self.peer_entry(principal).await?;
        let detail = self.read(|tx| {
            Ok(ProfileDetail {
                profile: tx.get_profile(profile_id, profile_version)?,
                acceptances: tx.list_acceptances(profile_id, profile_version)?,
                current: tx.current_acceptance(profile_id, profile_version)?,
            })
        })?;
        if detail.profile.is_none() && detail.acceptances.is_empty() {
            return Err(error(
                ReasonCode::InputAmbiguous,
                "the profile is not stored",
            ));
        }
        Ok(detail)
    }
}
