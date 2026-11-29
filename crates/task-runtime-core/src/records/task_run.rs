//! Task run records bind workflow, authority, execution, and lifecycle state.

use super::{
    bounded_context_vec, bounded_string, bounded_vec, optional_bounded_string, required_option,
    schema_v1,
};
use crate::canonical;
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
pub use crate::state::task::TaskState;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A pinned execution profile reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionProfileRef {
    /// The profile identifier.
    pub id: Id,
    /// The profile release version.
    #[serde(deserialize_with = "bounded_string")]
    pub version: String,
    /// The profile record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The profile content digest.
    pub digest: Digest,
}

/// A reference to a versioned record and its exact content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionedDigestRef {
    /// The record identifier.
    pub id: Id,
    /// The record version.
    pub version: u64,
    /// The record content digest.
    pub digest: Digest,
}

impl VersionedDigestRef {
    /// Returns the stable string form used inside approval bindings and grants.
    pub fn to_ref_string(&self) -> String {
        let digest = self.digest.to_string();
        let hex = digest
            .strip_prefix("sha-256:")
            .expect("a validated digest always uses the supported suite");
        format!("{}@{}#{hex}", self.id, self.version)
    }

    /// Parses the stable string form used inside approval bindings and grants.
    pub fn from_ref_string(value: &str) -> Result<Self, ReasonCode> {
        let (id, remainder) = value.split_once('@').ok_or(ReasonCode::InputAmbiguous)?;
        let (version, digest_hex) = remainder
            .split_once('#')
            .ok_or(ReasonCode::InputAmbiguous)?;
        let reference = Self {
            id: Id::parse(id)?,
            version: version
                .parse::<u64>()
                .map_err(|_| ReasonCode::InputAmbiguous)?,
            digest: Digest::parse(&format!("sha-256:{digest_hex}"))?,
        };
        if reference.to_ref_string() != value {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(reference)
    }

    /// Builds the reference to one record version from its [`record_reference_digest`].
    pub fn for_record<T: ReferencedRecord>(
        id: &Id,
        version: u64,
        record: &T,
    ) -> Result<Self, ReasonCode> {
        Ok(Self {
            id: id.clone(),
            version,
            digest: record_reference_digest(record)?,
        })
    }
}

/// A record type that a [`VersionedDigestRef`] names by its content digest.
pub trait ReferencedRecord: Serialize {
    /// The schema domain member of the record reference digest preimage.
    const DOMAIN: &'static str;
}

/// Computes the domain-separated content digest that a versioned reference carries.
///
/// The preimage is the complete record object carrying the member `"domain"` set to
/// [`ReferencedRecord::DOMAIN`].
pub fn record_reference_digest<T: ReferencedRecord>(record: &T) -> Result<Digest, ReasonCode> {
    let mut value = serde_json::to_value(record).map_err(|_| ReasonCode::InputAmbiguous)?;
    let object = value.as_object_mut().ok_or(ReasonCode::InputAmbiguous)?;
    object.insert("domain".to_owned(), Value::String(T::DOMAIN.to_owned()));
    Ok(Digest::sha256(&canonical::bytes(&value)?))
}

pub(crate) fn versioned_digest_ref_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = bounded_string(deserializer)?;
    VersionedDigestRef::from_ref_string(&value).map_err(serde::de::Error::custom)?;
    Ok(value)
}

/// An authenticated external correlation that has no authority by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRef {
    /// The external reference kind.
    #[serde(deserialize_with = "bounded_string")]
    pub kind: String,
    /// The optional coordinator identifier.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub coordinator_id: Option<String>,
    /// The optional external proposal reference.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub proposal_ref: Option<String>,
}

/// The authenticated task origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    /// A person started the task.
    Person,
    /// An authenticated event started the task.
    Event,
    /// An authenticated schedule started the task.
    Schedule,
}

/// One authoritative task run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRun {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The task identifier.
    pub task_id: Id,
    /// The organization identifier.
    pub org_id: Id,
    /// The pinned workflow identifier.
    #[serde(deserialize_with = "bounded_string")]
    pub workflow_id: String,
    /// The pinned workflow version.
    pub workflow_version: u64,
    /// The pinned workflow digest.
    pub workflow_digest: Digest,
    /// The authenticated initiating subject.
    #[serde(deserialize_with = "bounded_string")]
    pub initiator_subject: String,
    /// The authenticated trigger kind.
    pub trigger_kind: TriggerKind,
    /// The authenticated trigger reference.
    #[serde(deserialize_with = "bounded_string")]
    pub trigger_ref: String,
    /// The validated input digest.
    pub input_digest: Digest,
    /// Customer-owned context reference identifiers.
    #[serde(deserialize_with = "bounded_context_vec")]
    pub context_refs: Vec<Id>,
    /// The task lifecycle state.
    pub state: TaskState,
    /// The optimistic state version.
    pub state_version: u64,
    /// The monotonic local run epoch.
    pub run_epoch: u64,
    /// The accepted profile for this epoch.
    #[serde(deserialize_with = "required_option")]
    pub execution_profile_ref: Option<ExecutionProfileRef>,
    /// The exact local profile acceptance.
    #[serde(deserialize_with = "required_option")]
    pub execution_profile_acceptance_ref: Option<VersionedDigestRef>,
    /// The exact admission decision.
    #[serde(deserialize_with = "required_option")]
    pub execution_admission_ref: Option<VersionedDigestRef>,
    /// The exact enforcement lease.
    #[serde(deserialize_with = "required_option")]
    pub execution_lease_ref: Option<VersionedDigestRef>,
    /// The authority grants attached to the task.
    #[serde(deserialize_with = "bounded_vec")]
    pub grant_ids: Vec<Id>,
    /// The only active logical action, when one exists.
    #[serde(deserialize_with = "required_option")]
    pub active_action_id: Option<Id>,
    /// The customer retention class.
    #[serde(deserialize_with = "bounded_string")]
    pub retention_class: String,
    /// The creation time.
    pub created_at: Instant,
    /// The last update time.
    pub updated_at: Instant,
    /// The terminal time, when terminal.
    #[serde(deserialize_with = "required_option")]
    pub terminal_at: Option<Instant>,
    /// The time cancellation was requested.
    #[serde(deserialize_with = "required_option")]
    pub cancel_requested_at: Option<Instant>,
    /// The subject that requested cancellation.
    #[serde(deserialize_with = "optional_bounded_string")]
    pub cancel_requested_by: Option<String>,
    /// Authenticated external correlations.
    #[serde(deserialize_with = "bounded_vec")]
    pub external_refs: Vec<ExternalRef>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::ReasonCode;
    use crate::strict_json::{from_slice, StrictMode};

    fn task_json(trigger: &str) -> Vec<u8> {
        format!(
            r#"{{"schema_version":"1.0","task_id":"task_00000000000000000000000000000000","org_id":"org_00000000000000000000000000000000","workflow_id":"change-review","workflow_version":1,"workflow_digest":"sha-256:{digest}","initiator_subject":"operator","trigger_kind":"{trigger}","trigger_ref":"local","input_digest":"sha-256:{digest}","context_refs":[],"state":"Created","state_version":0,"run_epoch":0,"execution_profile_ref":null,"execution_profile_acceptance_ref":null,"execution_admission_ref":null,"execution_lease_ref":null,"grant_ids":[],"active_action_id":null,"retention_class":"default","created_at":"2026-09-16T12:00:00.000+00:00","updated_at":"2026-09-16T12:00:00.000+00:00","terminal_at":null,"cancel_requested_at":null,"cancel_requested_by":null,"external_refs":[]}}"#,
            digest = "0".repeat(64)
        )
        .into_bytes()
    }

    #[test]
    fn all_trigger_kinds_parse_into_task_run() {
        for trigger in ["person", "event", "schedule"] {
            let task = from_slice::<TaskRun>(&task_json(trigger), StrictMode::NoFloats).unwrap();
            assert_eq!(task.workflow_id, "change-review");
        }
    }

    #[test]
    fn missing_workflow_digest_and_unknown_trigger_fail() {
        let missing = String::from_utf8(task_json("person")).unwrap().replace(
            &format!(r#","workflow_digest":"sha-256:{}"#, "0".repeat(64)),
            "",
        );
        assert_eq!(
            from_slice::<TaskRun>(missing.as_bytes(), StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
        assert_eq!(
            from_slice::<TaskRun>(&task_json("cron"), StrictMode::NoFloats),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn nullable_task_fields_require_explicit_keys() {
        let value: serde_json::Value = serde_json::from_slice(&task_json("person")).unwrap();
        for field in [
            "execution_profile_ref",
            "execution_profile_acceptance_ref",
            "execution_admission_ref",
            "execution_lease_ref",
            "active_action_id",
            "terminal_at",
            "cancel_requested_at",
        ] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert_eq!(
                from_slice::<TaskRun>(&serde_json::to_vec(&missing).unwrap(), StrictMode::NoFloats),
                Err(ReasonCode::InputAmbiguous),
                "missing {field}"
            );
        }
    }
}
