//! Context references bind customer-owned content without copying it.

use super::approval::ApprovalContext;
use super::{bounded_string, schema_v1};
use crate::digest::Digest;
use crate::ids::Id;
use crate::instant::Instant;
use crate::reason::ReasonCode;
use crate::schema::SchemaVersion;
use serde::{Deserialize, Serialize};

/// The role of referenced content in a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextKind {
    /// Validated task input.
    Input,
    /// A durable task checkpoint.
    Checkpoint,
    /// A task result.
    Output,
    /// Another task artifact.
    Artifact,
}

/// How a content change affects authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRelevance {
    /// The content does not affect authority.
    None,
    /// A content change invalidates resume.
    InvalidatesResume,
    /// A content change invalidates approval.
    InvalidatesApproval,
}

/// A bounded reference to customer-controlled task content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskContextRef {
    /// The record schema version.
    #[serde(deserialize_with = "schema_v1")]
    pub schema_version: SchemaVersion,
    /// The context reference identifier.
    pub context_ref_id: Id,
    /// The owning task identifier.
    pub task_id: Id,
    /// The content role.
    pub kind: ContextKind,
    /// The customer content version.
    pub version: u64,
    /// The customer-controlled location.
    #[serde(deserialize_with = "bounded_string")]
    pub customer_uri: String,
    /// The exact content digest.
    pub content_digest: Digest,
    /// The content media type.
    #[serde(deserialize_with = "bounded_string")]
    pub media_type: String,
    /// The maximum content size in bytes.
    pub size_bound: u64,
    /// The customer retention class.
    #[serde(deserialize_with = "bounded_string")]
    pub retention_class: String,
    /// The customer redaction class.
    #[serde(deserialize_with = "bounded_string")]
    pub redaction_class: String,
    /// The reference creation time.
    pub created_at: Instant,
    /// How content changes affect authority.
    pub authority_relevance: AuthorityRelevance,
}

#[derive(Serialize)]
struct ApprovalContextEntry<'a> {
    context_ref_id: &'a Id,
    kind: ContextKind,
    version: u64,
    content_digest: &'a Digest,
}

/// Reduces task context references to the version-one approval context.
///
/// References must have unique identifiers and one task identifier.
/// Run the canonical golden tests to verify filtering, ordering, and the empty input digest.
pub fn approval_context(context_refs: &[TaskContextRef]) -> Result<ApprovalContext, ReasonCode> {
    if let Some(first) = context_refs.first() {
        if context_refs
            .iter()
            .any(|reference| reference.task_id != first.task_id)
        {
            return Err(ReasonCode::InputAmbiguous);
        }
    }
    let mut identifiers: Vec<_> = context_refs
        .iter()
        .map(|reference| &reference.context_ref_id)
        .collect();
    identifiers.sort();
    if identifiers.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ReasonCode::InputAmbiguous);
    }

    let mut entries: Vec<_> = context_refs
        .iter()
        .filter(|reference| {
            reference.authority_relevance == AuthorityRelevance::InvalidatesApproval
        })
        .map(|reference| ApprovalContextEntry {
            context_ref_id: &reference.context_ref_id,
            kind: reference.kind,
            version: reference.version,
            content_digest: &reference.content_digest,
        })
        .collect();
    entries.sort_by(|left, right| left.context_ref_id.cmp(right.context_ref_id));
    let digest = Digest::sha256(&crate::canonical::bytes(&entries)?);
    Ok(ApprovalContext { version: 1, digest })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_enums_use_required_wire_spellings() {
        assert_eq!(
            serde_json::to_string(&ContextKind::Input).unwrap(),
            "\"input\""
        );
        assert_eq!(
            serde_json::to_string(&AuthorityRelevance::InvalidatesApproval).unwrap(),
            "\"invalidates_approval\""
        );
    }
}
