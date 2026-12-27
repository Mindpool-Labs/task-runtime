//! Publisher provenance, local acceptance, and withdrawal decisions.

use crate::ed25519::{Signature, VerifyingKey};
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::records::acceptance::{AcceptanceDecision, ExecutionProfileAcceptance};
use crate::records::profile::ExecutionAssuranceProfile;
use crate::records::task_run::ExecutionProfileRef;
use crate::schema::SchemaVersion;

use super::parse::{
    profile_digest, validate_publisher_provenance, withdrawal_behavior, PublisherProvenance,
    WithdrawalBehavior,
};
use super::TrustSource;

const PROVENANCE_DOMAIN: &str = "task-runtime/execution-profile-provenance/v1";

/// The explicit provenance path selected by an administrator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProvenanceDecision {
    /// Verify the publisher signature and record the deciding principal.
    PublisherVerified {
        /// The authenticated local administrator principal.
        principal: String,
    },
    /// Accept the publisher claim without authenticating it.
    AdministratorAccepted {
        /// The authenticated local administrator principal.
        principal: String,
    },
}

/// One checked snapshot of the profile withdrawal source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WithdrawalCheck {
    /// The withdrawal-source identity.
    pub withdrawal_ref: String,
    /// The checked withdrawal-source version.
    pub version: u64,
    /// The withdrawal effective time, when present.
    pub effective_at: Option<Instant>,
    /// The time of the source check.
    pub checked_at: Instant,
    /// Whether the profile is withdrawn.
    pub withdrawn: bool,
}

/// Decides whether one profile can become the current local acceptance.
#[allow(clippy::too_many_arguments)]
pub fn decide_acceptance(
    profile: &ExecutionAssuranceProfile,
    trust: Option<&TrustSource>,
    path: ProvenanceDecision,
    prior: Option<&ExecutionProfileAcceptance>,
    withdrawal: Option<&WithdrawalCheck>,
    now: Instant,
    acceptance_id: Id,
) -> Result<ExecutionProfileAcceptance, ReasonCode> {
    let carrier = validate_publisher_provenance(profile.publisher_provenance.as_value())?;
    let principal = match &path {
        ProvenanceDecision::PublisherVerified { principal }
        | ProvenanceDecision::AdministratorAccepted { principal } => principal,
    };
    validate_bounded_string(principal)?;
    let decision_method = match &path {
        ProvenanceDecision::PublisherVerified { .. } => "publisher-verification",
        ProvenanceDecision::AdministratorAccepted { .. } => "explicit-administrator",
    };
    let trust_fields = TrustFields::from_source(trust);
    let withdrawal_fields = validate_withdrawal(profile, withdrawal, now)?;
    let base = DecisionBase {
        profile,
        prior,
        acceptance_id,
        now,
        principal,
        decision_method,
        trust: trust_fields,
        withdrawal: withdrawal_fields,
        carrier_method: carrier.method(),
    };

    let recomputed = profile_digest(profile)?;
    if recomputed != profile.profile_digest {
        return base.rejected(ReasonCode::ProfileUntrusted);
    }
    if now < profile.valid_from || now >= profile.expires_at {
        return base.rejected(ReasonCode::ProfileExpired);
    }
    if let Some(check) = withdrawal {
        let behavior = withdrawal_behavior(profile)?.ok_or(ReasonCode::InputAmbiguous)?;
        if let Err(reason) = check_withdrawal_read(&behavior, check, now) {
            return base.rejected(reason);
        }
    }

    match (&carrier, &path) {
        (
            PublisherProvenance::AdministratorAcceptance,
            ProvenanceDecision::AdministratorAccepted { .. },
        ) => base.accepted("administrator-acceptance".to_owned()),
        (
            PublisherProvenance::PublisherSignature {
                signature_profile,
                signature,
            },
            ProvenanceDecision::PublisherVerified { .. },
        ) => {
            let Some(trust) = trust else {
                return base.rejected(ReasonCode::ProfileUntrusted);
            };
            let Some(matched_key) =
                verify_publisher_signature(profile, trust, &recomputed, signature)?
            else {
                return base.rejected(ReasonCode::ProfileUntrusted);
            };
            base.accepted(format!("{signature_profile} {matched_key} {signature}"))
        }
        _ => base.rejected(ReasonCode::ProfileUntrusted),
    }
}

/// Withdraws one current accepted profile decision.
pub fn withdraw(
    prior: &ExecutionProfileAcceptance,
    reason: ReasonCode,
    principal: &str,
    now: Instant,
    acceptance_id: Id,
) -> Result<ExecutionProfileAcceptance, ReasonCode> {
    match prior.decision {
        AcceptanceDecision::Accepted => {}
        AcceptanceDecision::Withdrawn => return Err(ReasonCode::ProfileWithdrawn),
        AcceptanceDecision::Rejected => return Err(ReasonCode::InputAmbiguous),
    }
    // A withdrawal states why authority ended, so it never carries an outcome code that reads as
    // success. A record saying `decision: withdrawn` beside `reason_code: ACCEPTED` would tell an
    // auditor two opposite things.
    if matches!(
        reason,
        ReasonCode::Accepted
            | ReasonCode::Admitted
            | ReasonCode::LeaseActive
            | ReasonCode::NormalStop
    ) {
        return Err(ReasonCode::InputAmbiguous);
    }
    validate_bounded_string(principal)?;
    let acceptance_version = next_version(prior.acceptance_version)?;
    Ok(ExecutionProfileAcceptance {
        acceptance_id,
        acceptance_version,
        decision: AcceptanceDecision::Withdrawn,
        reason_code: reason,
        decided_at: now,
        decided_by: principal.to_owned(),
        ..prior.clone()
    })
}

struct TrustFields {
    reference: String,
    version: u64,
    digest: crate::digest::Digest,
}

impl TrustFields {
    fn from_source(source: Option<&TrustSource>) -> Self {
        match source {
            Some(source) => Self {
                reference: source.id.clone(),
                version: source.version,
                digest: source.digest.clone(),
            },
            None => Self {
                reference: "none".to_owned(),
                version: 0,
                digest: crate::digest::Digest::sha256(b""),
            },
        }
    }
}

struct WithdrawalFields {
    reference: Option<String>,
    version: u64,
    effective_at: Option<Instant>,
    checked_at: Instant,
}

fn validate_withdrawal(
    profile: &ExecutionAssuranceProfile,
    check: Option<&WithdrawalCheck>,
    now: Instant,
) -> Result<WithdrawalFields, ReasonCode> {
    match (&profile.withdrawal_ref, check) {
        (None, None) => Ok(WithdrawalFields {
            reference: None,
            version: 0,
            effective_at: None,
            checked_at: now,
        }),
        (Some(reference), Some(check)) if reference == &check.withdrawal_ref => {
            validate_bounded_string(&check.withdrawal_ref)?;
            if check.version > crate::canonical::MAX_INTEGER {
                return Err(ReasonCode::InputAmbiguous);
            }
            Ok(WithdrawalFields {
                reference: Some(reference.clone()),
                version: check.version,
                effective_at: check.effective_at,
                checked_at: check.checked_at,
            })
        }
        _ => Err(ReasonCode::InputAmbiguous),
    }
}

/// Applies one withdrawal read at time `at`, for acceptance and for dispatch alike.
///
/// A read taken after `at` is ambiguous. A withdrawn read, or an effective time at or before `at`,
/// is a withdrawal. A read older than the declared maximum age is stale.
pub(super) fn check_withdrawal_read(
    behavior: &WithdrawalBehavior,
    check: &WithdrawalCheck,
    at: Instant,
) -> Result<(), ReasonCode> {
    if check.checked_at > at {
        return Err(ReasonCode::InputAmbiguous);
    }
    if check.withdrawn || check.effective_at.is_some_and(|effective| at >= effective) {
        return Err(ReasonCode::ProfileWithdrawn);
    }
    let max_age_seconds = behavior.max_age_seconds.ok_or(ReasonCode::InputAmbiguous)?;
    let age = check
        .checked_at
        .seconds_until(at)
        .ok_or(ReasonCode::InputAmbiguous)?;
    if age > max_age_seconds {
        return Err(ReasonCode::ProfileEvidenceStale);
    }
    Ok(())
}

struct DecisionBase<'a> {
    profile: &'a ExecutionAssuranceProfile,
    prior: Option<&'a ExecutionProfileAcceptance>,
    acceptance_id: Id,
    now: Instant,
    principal: &'a str,
    decision_method: &'static str,
    trust: TrustFields,
    withdrawal: WithdrawalFields,
    carrier_method: &'static str,
}

impl DecisionBase<'_> {
    fn accepted(
        &self,
        publisher_provenance_result: String,
    ) -> Result<ExecutionProfileAcceptance, ReasonCode> {
        let version = match self.prior {
            Some(prior) => next_version(prior.acceptance_version)?,
            None => 1,
        };
        self.record(
            AcceptanceDecision::Accepted,
            ReasonCode::Accepted,
            version,
            publisher_provenance_result,
        )
    }

    fn rejected(&self, reason: ReasonCode) -> Result<ExecutionProfileAcceptance, ReasonCode> {
        let version = self.prior.map_or(0, |prior| prior.acceptance_version);
        self.record(
            AcceptanceDecision::Rejected,
            reason,
            version,
            self.carrier_method.to_owned(),
        )
    }

    fn record(
        &self,
        decision: AcceptanceDecision,
        reason_code: ReasonCode,
        acceptance_version: u64,
        publisher_provenance_result: String,
    ) -> Result<ExecutionProfileAcceptance, ReasonCode> {
        validate_bounded_string(&publisher_provenance_result)?;
        Ok(ExecutionProfileAcceptance {
            // The acceptance record's own schema version, not the profile's. They are independent
            // schemas, so a profile at a later minor version must not restamp this record.
            schema_version: SchemaVersion { major: 1, minor: 0 },
            acceptance_id: self.acceptance_id.clone(),
            acceptance_version,
            execution_profile_ref: ExecutionProfileRef {
                id: self.profile.profile_id.clone(),
                version: self.profile.profile_version.clone(),
                schema_version: self.profile.schema_version,
                digest: self.profile.profile_digest.clone(),
            },
            decision,
            reason_code,
            decided_at: self.now,
            expires_at: self.profile.expires_at,
            decided_by: self.principal.to_owned(),
            decision_method: self.decision_method.to_owned(),
            trust_source_ref: self.trust.reference.clone(),
            trust_source_version: self.trust.version,
            trust_source_digest: self.trust.digest.clone(),
            publisher_provenance_result,
            withdrawal_ref: self.withdrawal.reference.clone(),
            withdrawal_version: self.withdrawal.version,
            withdrawal_effective_at: self.withdrawal.effective_at,
            withdrawal_checked_at: self.withdrawal.checked_at,
            evidence_refs: Vec::new(),
        })
    }
}

fn verify_publisher_signature(
    profile: &ExecutionAssuranceProfile,
    trust: &TrustSource,
    digest: &crate::digest::Digest,
    signature_hex: &str,
) -> Result<Option<String>, ReasonCode> {
    let signature_bytes = hex::decode(signature_hex).map_err(|_| ReasonCode::InputAmbiguous)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| ReasonCode::InputAmbiguous)?;
    let preimage = format!("{PROVENANCE_DOMAIN}\n{digest}");
    for publisher_key in trust
        .publishers
        .iter()
        .filter(|entry| entry.publisher == profile.publisher)
    {
        let key_bytes = hex::decode(&publisher_key.ed25519_public_key_hex)
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        let key_bytes: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| ReasonCode::InputAmbiguous)?;
        if key.verify_strict(preimage.as_bytes(), &signature).is_ok() {
            return Ok(Some(publisher_key.ed25519_public_key_hex.clone()));
        }
    }
    Ok(None)
}

fn next_version(current: u64) -> Result<u64, ReasonCode> {
    let next = current.checked_add(1).ok_or(ReasonCode::InputAmbiguous)?;
    if next > crate::canonical::MAX_INTEGER {
        return Err(ReasonCode::InputAmbiguous);
    }
    Ok(next)
}

fn validate_bounded_string(value: &str) -> Result<(), ReasonCode> {
    if value.is_empty() || value.len() > 256 {
        Err(ReasonCode::InputAmbiguous)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::{Signer, SigningKey};
    use crate::profile::{load_trust_source, parse_profile, profile_digest};
    use crate::records::acceptance::AcceptanceDecision;
    use crate::records::BoundedValue;

    const NOW: &str = "2026-09-17T12:00:00.000+00:00";
    const LATER: &str = "2026-09-18T12:00:00.000+00:00";
    const PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/conformance-process-1.json");
    const SIGNED_PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/publisher-signed-1.json");
    const FORGED_PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/rejects/forged-provenance.json");
    const ROTATED_PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/rejects/trust-source-rotated.json");
    const PATH_MISMATCH_PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/rejects/provenance-path-mismatch.json");
    const WITHDRAWN_PROFILE: &[u8] =
        include_bytes!("../../../../fixtures/profiles/rejects/withdrawn.json");
    const TRUST: &[u8] = include_bytes!("../../../../fixtures/trust/reference-1.json");
    const ROTATED_TRUST: &[u8] = include_bytes!("../../../../fixtures/trust/rotated-2.json");

    // This fixed seed signs publisher-signed-1.json in these tests.
    const PUBLISHER_SIGNED_1_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    // This fixed seed signs forged-provenance.json in these tests.
    const FORGED_PROVENANCE_SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];

    fn now() -> Instant {
        Instant::parse(NOW).unwrap()
    }

    fn acceptance_id(value: u8) -> Id {
        Id::parse(&format!("acc_{value:032x}")).unwrap()
    }

    fn signed_profile() -> ExecutionAssuranceProfile {
        let mut profile = parse_profile(SIGNED_PROFILE, now()).unwrap();
        sign_profile(&mut profile);
        profile
    }

    fn sign_profile(profile: &mut ExecutionAssuranceProfile) {
        sign_profile_with_seed(profile, &PUBLISHER_SIGNED_1_SEED);
    }

    fn sign_profile_with_seed(profile: &mut ExecutionAssuranceProfile, seed: &[u8; 32]) {
        let digest = profile_digest(profile).unwrap();
        profile.profile_digest = digest.clone();
        let preimage = format!("task-runtime/execution-profile-provenance/v1\n{digest}");
        let signature = SigningKey::from_bytes(seed).sign(preimage.as_bytes());
        profile.publisher_provenance = BoundedValue::new(serde_json::json!({
            "method": "publisher-signature",
            "signature_profile": "ed25519-execution-profile-provenance-v1",
            "signature": hex::encode(signature.to_bytes())
        }))
        .unwrap();
    }

    fn decide(
        profile: &ExecutionAssuranceProfile,
        trust: Option<&TrustSource>,
        path: ProvenanceDecision,
        prior: Option<&ExecutionProfileAcceptance>,
        withdrawal: Option<&WithdrawalCheck>,
        id: u8,
    ) -> Result<ExecutionProfileAcceptance, ReasonCode> {
        decide_acceptance(
            profile,
            trust,
            path,
            prior,
            withdrawal,
            now(),
            acceptance_id(id),
        )
    }

    #[test]
    fn all_carrier_and_path_combinations_are_explicit() {
        let trust = load_trust_source(TRUST).unwrap();
        let signed = signed_profile();
        let verified = decide(
            &signed,
            Some(&trust),
            ProvenanceDecision::PublisherVerified {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            1,
        )
        .unwrap();
        assert_eq!(verified.decision, AcceptanceDecision::Accepted);
        assert_eq!(verified.reason_code, ReasonCode::Accepted);
        let retained: Vec<_> = verified.publisher_provenance_result.split(' ').collect();
        assert_eq!(retained.len(), 3);
        assert_eq!(retained[0], "ed25519-execution-profile-provenance-v1");
        assert_eq!(retained[1], trust.publishers[0].ed25519_public_key_hex);
        assert_eq!(retained[2].len(), 128);

        let administrator = parse_profile(PROFILE, now()).unwrap();
        let accepted = decide(
            &administrator,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            2,
        )
        .unwrap();
        assert_eq!(accepted.decision, AcceptanceDecision::Accepted);
        assert_eq!(
            accepted.publisher_provenance_result,
            "administrator-acceptance"
        );
        assert_eq!(accepted.trust_source_ref, "none");
        assert_eq!(accepted.trust_source_version, 0);
        assert_eq!(
            accepted.trust_source_digest,
            crate::digest::Digest::sha256(b"")
        );

        for (profile, path) in [
            (
                &administrator,
                ProvenanceDecision::PublisherVerified {
                    principal: "administrator".to_owned(),
                },
            ),
            (
                &signed,
                ProvenanceDecision::AdministratorAccepted {
                    principal: "administrator".to_owned(),
                },
            ),
        ] {
            let rejected = decide(profile, Some(&trust), path, None, None, 3).unwrap();
            assert_eq!(rejected.decision, AcceptanceDecision::Rejected);
            assert_eq!(rejected.reason_code, ReasonCode::ProfileUntrusted);
            assert_eq!(rejected.acceptance_version, 0);
        }

        let mut path_mismatch = parse_profile(PATH_MISMATCH_PROFILE, now()).unwrap();
        sign_profile(&mut path_mismatch);
        let rejected = decide(
            &path_mismatch,
            Some(&trust),
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            4,
        )
        .unwrap();
        assert_eq!(rejected.reason_code, ReasonCode::ProfileUntrusted);

        let no_trust = decide(
            &signed,
            None,
            ProvenanceDecision::PublisherVerified {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            5,
        )
        .unwrap();
        assert_eq!(no_trust.decision, AcceptanceDecision::Rejected);
        assert_eq!(no_trust.reason_code, ReasonCode::ProfileUntrusted);
        assert_eq!(no_trust.publisher_provenance_result, "publisher-signature");
    }

    #[test]
    fn forged_rotated_mismatched_and_expired_profiles_are_evidence_only() {
        let trust = load_trust_source(TRUST).unwrap();
        let rotated = load_trust_source(ROTATED_TRUST).unwrap();
        let signed = signed_profile();
        let prior = decide(
            &signed,
            Some(&trust),
            ProvenanceDecision::PublisherVerified {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            1,
        )
        .unwrap();

        let mut forged = parse_profile(FORGED_PROFILE, now()).unwrap();
        sign_profile_with_seed(&mut forged, &FORGED_PROVENANCE_SEED);
        let mut rotated_profile = parse_profile(ROTATED_PROFILE, now()).unwrap();
        sign_profile(&mut rotated_profile);
        let mut mismatch = signed.clone();
        mismatch.profile_digest = crate::digest::Digest::sha256(b"mismatch");
        let mut expired = signed.clone();
        expired.expires_at = now();
        sign_profile(&mut expired);

        for (profile, source, reason) in [
            (&forged, &trust, ReasonCode::ProfileUntrusted),
            (&rotated_profile, &rotated, ReasonCode::ProfileUntrusted),
            (&mismatch, &trust, ReasonCode::ProfileUntrusted),
            (&expired, &trust, ReasonCode::ProfileExpired),
        ] {
            let rejected = decide(
                profile,
                Some(source),
                ProvenanceDecision::PublisherVerified {
                    principal: "administrator".to_owned(),
                },
                Some(&prior),
                None,
                4,
            )
            .unwrap();
            assert_eq!(rejected.decision, AcceptanceDecision::Rejected);
            assert_eq!(rejected.reason_code, reason);
            assert_eq!(rejected.acceptance_version, prior.acceptance_version);
        }
    }

    #[test]
    fn withdrawal_source_is_required_matched_and_retained() {
        // Read through the parser, so the fixture's own digest has to be right. Building the
        // record directly and overwriting the digest would hide a fixture the parser rejects.
        let profile = parse_profile(WITHDRAWN_PROFILE, now()).unwrap();
        assert_eq!(
            decide(
                &profile,
                None,
                ProvenanceDecision::AdministratorAccepted {
                    principal: "administrator".to_owned(),
                },
                None,
                None,
                1,
            ),
            Err(ReasonCode::InputAmbiguous)
        );

        let wrong = WithdrawalCheck {
            withdrawal_ref: "withdrawals/other".to_owned(),
            version: 1,
            effective_at: None,
            checked_at: now(),
            withdrawn: false,
        };
        assert_eq!(
            decide(
                &profile,
                None,
                ProvenanceDecision::AdministratorAccepted {
                    principal: "administrator".to_owned(),
                },
                None,
                Some(&wrong),
                1,
            ),
            Err(ReasonCode::InputAmbiguous)
        );

        let withdrawn = WithdrawalCheck {
            withdrawal_ref: "withdrawals/reference".to_owned(),
            version: 2,
            effective_at: Some(now()),
            checked_at: now(),
            withdrawn: true,
        };
        let rejected = decide(
            &profile,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            Some(&withdrawn),
            1,
        )
        .unwrap();
        assert_eq!(rejected.reason_code, ReasonCode::ProfileWithdrawn);
        assert_eq!(rejected.withdrawal_version, 2);
    }

    fn decide_withdrawal(check: &WithdrawalCheck) -> ExecutionProfileAcceptance {
        let profile = parse_profile(WITHDRAWN_PROFILE, now()).unwrap();
        decide(
            &profile,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            Some(check),
            1,
        )
        .unwrap()
    }

    fn current_read() -> WithdrawalCheck {
        WithdrawalCheck {
            withdrawal_ref: "withdrawals/reference".to_owned(),
            version: 2,
            effective_at: None,
            checked_at: now(),
            withdrawn: false,
        }
    }

    #[test]
    fn a_passed_withdrawal_effective_time_rejects_acceptance() {
        let mut check = current_read();
        check.effective_at = Some(now().plus_seconds(1));
        assert_eq!(
            decide_withdrawal(&check).decision,
            AcceptanceDecision::Accepted
        );

        check.effective_at = Some(now());
        let rejected = decide_withdrawal(&check);
        assert_eq!(rejected.decision, AcceptanceDecision::Rejected);
        assert_eq!(rejected.reason_code, ReasonCode::ProfileWithdrawn);
    }

    #[test]
    fn a_withdrawal_read_older_than_the_maximum_age_rejects_acceptance() {
        // The fixture declares a maximum read age of 300 seconds.
        let mut check = current_read();
        check.checked_at = Instant::parse("2026-09-17T11:55:00.000+00:00").unwrap();
        assert_eq!(
            decide_withdrawal(&check).decision,
            AcceptanceDecision::Accepted
        );

        check.checked_at = Instant::parse("2026-09-17T11:54:59.000+00:00").unwrap();
        let rejected = decide_withdrawal(&check);
        assert_eq!(rejected.decision, AcceptanceDecision::Rejected);
        assert_eq!(rejected.reason_code, ReasonCode::ProfileEvidenceStale);
    }

    #[test]
    fn a_withdrawal_read_from_the_future_rejects_acceptance() {
        let mut check = current_read();
        check.checked_at = now().plus_seconds(1);
        let rejected = decide_withdrawal(&check);
        assert_eq!(rejected.decision, AcceptanceDecision::Rejected);
        assert_eq!(rejected.reason_code, ReasonCode::InputAmbiguous);

        // A future read is ambiguous even when it reports a withdrawal.
        check.withdrawn = true;
        assert_eq!(
            decide_withdrawal(&check).reason_code,
            ReasonCode::InputAmbiguous
        );
    }

    #[test]
    fn any_listed_key_verifies_and_the_matched_one_is_recorded() {
        // The verifier accepts a signature that verifies under any key currently listed for the
        // named publisher, and the acceptance records the key that matched. A one-key trust source cannot show either half.
        let second = SigningKey::from_bytes(&FORGED_PROVENANCE_SEED);
        let second_hex = hex::encode(second.verifying_key().to_bytes());
        let two_keys = format!(
            concat!(
                r#"{{"id":"reference-trust","version":1,"publishers":["#,
                r#"{{"publisher":"reference-publisher","ed25519_public_key_hex":"{first}"}},"#,
                r#"{{"publisher":"reference-publisher","ed25519_public_key_hex":"{second}"}}]}}"#
            ),
            first = hex::encode(
                SigningKey::from_bytes(&PUBLISHER_SIGNED_1_SEED)
                    .verifying_key()
                    .to_bytes()
            ),
            second = second_hex,
        );
        let trust = load_trust_source(two_keys.as_bytes()).unwrap();

        // Sign with the SECOND listed key, which a first-match implementation would miss.
        let mut profile = parse_profile(SIGNED_PROFILE, now()).unwrap();
        sign_profile_with_seed(&mut profile, &FORGED_PROVENANCE_SEED);
        let accepted = decide(
            &profile,
            Some(&trust),
            ProvenanceDecision::PublisherVerified {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            9,
        )
        .unwrap();
        assert_eq!(accepted.decision, AcceptanceDecision::Accepted);
        let recorded = accepted
            .publisher_provenance_result
            .split(' ')
            .nth(1)
            .expect("an accepted publisher record carries three values");
        assert_eq!(
            recorded, second_hex,
            "the record names the key that matched"
        );
    }

    #[test]
    fn a_withdrawal_never_carries_a_success_reason() {
        let profile = parse_profile(PROFILE, now()).unwrap();
        let accepted = decide(
            &profile,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            1,
        )
        .unwrap();
        assert_eq!(
            withdraw(
                &accepted,
                ReasonCode::Accepted,
                "administrator",
                Instant::parse(LATER).unwrap(),
                acceptance_id(8),
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn the_acceptance_carries_its_own_schema_version() {
        // A later profile minor version must not restamp the acceptance record's schema.
        let mut profile = parse_profile(PROFILE, now()).unwrap();
        profile.schema_version = SchemaVersion { major: 1, minor: 1 };
        let accepted = decide(
            &profile,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            1,
        )
        .unwrap();
        assert_eq!(
            accepted.schema_version,
            SchemaVersion { major: 1, minor: 0 }
        );
        assert_eq!(
            accepted.execution_profile_ref.schema_version,
            SchemaVersion { major: 1, minor: 1 },
            "the profile reference still reports the profile's own version"
        );
    }

    #[test]
    fn withdrawal_copies_the_acceptance_and_advances_its_identity() {
        let profile = parse_profile(PROFILE, now()).unwrap();
        let accepted = decide(
            &profile,
            None,
            ProvenanceDecision::AdministratorAccepted {
                principal: "administrator".to_owned(),
            },
            None,
            None,
            1,
        )
        .unwrap();
        let later = Instant::parse(LATER).unwrap();
        let withdrawn = withdraw(
            &accepted,
            ReasonCode::ProfileWithdrawn,
            "second-administrator",
            later,
            acceptance_id(2),
        )
        .unwrap();
        assert_eq!(withdrawn.decision, AcceptanceDecision::Withdrawn);
        assert_eq!(
            withdrawn.acceptance_version,
            accepted.acceptance_version + 1
        );
        assert_eq!(withdrawn.decided_by, "second-administrator");
        assert_eq!(withdrawn.decided_at, later);
        assert_eq!(
            withdrawn.execution_profile_ref,
            accepted.execution_profile_ref
        );
        assert_eq!(
            withdraw(
                &withdrawn,
                ReasonCode::ProfileWithdrawn,
                "administrator",
                later,
                acceptance_id(3),
            ),
            Err(ReasonCode::ProfileWithdrawn)
        );
    }
}
