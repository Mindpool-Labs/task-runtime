//! Strict local persistence format for the provider types.
use neuronedge_os_receipts::*;
use neuronedge_os_types::*;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
mod digest {
    use super::*;
    pub fn serialize<S: Serializer>(d: &Sha256Digest, s: S) -> Result<S::Ok, S::Error> {
        hex::encode(d.as_bytes()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Sha256Digest, D::Error> {
        let text = String::deserialize(d)?;
        let mut b = [0; 32];
        hex::decode_to_slice(text, &mut b).map_err(serde::de::Error::custom)?;
        Ok(Sha256Digest::from_bytes(b))
    }
}
pub(super) mod signature {
    use super::*;
    pub fn serialize<S: Serializer>(d: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        hex::encode(d).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let text = String::deserialize(d)?;
        let mut b = [0; 64];
        hex::decode_to_slice(text, &mut b).map_err(serde::de::Error::custom)?;
        Ok(b)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "ReceiptKind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ReceiptKindDef {
    GrantIssued,
    IntentRecorded,
    BudgetReserved,
    ApprovalConsumed,
    DispatchStarted,
    DispatchOutcomeKnown,
    DispatchOutcomeUnknown,
    Reconciled,
    Revoked,
}
#[derive(Serialize, Deserialize)]
#[serde(
    remote = "ReceiptEntry",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) struct ReceiptEntryDef {
    seq: u64,
    ledger_id: LedgerId,
    database_epoch: DatabaseEpoch,
    action_id: ActionId,
    #[serde(with = "ReceiptKindDef")]
    kind: ReceiptKind,
    timestamp_ms: TimestampMs,
    #[serde(with = "digest")]
    payload_digest: Sha256Digest,
    consumed_nonce: Option<String>,
    #[serde(with = "digest")]
    prev_hash: Sha256Digest,
    #[serde(with = "digest")]
    entry_hash: Sha256Digest,
    signer_key_id: String,
    #[serde(with = "signature")]
    signature: [u8; 64],
}
#[derive(Serialize, Deserialize)]
#[serde(
    remote = "CheckpointAnchor",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) struct CheckpointAnchorDef {
    seq: u64,
    #[serde(with = "digest")]
    head_hash: Sha256Digest,
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "EpochLink", rename_all = "snake_case", deny_unknown_fields)]
pub(super) struct EpochLinkDef {
    previous_epoch: DatabaseEpoch,
    previous_confirmed_seq: u64,
    #[serde(with = "digest")]
    previous_head_hash: Sha256Digest,
}
#[derive(Serialize, Deserialize)]
#[serde(
    remote = "ExternalCheckpoint",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) struct ExternalCheckpointDef {
    ledger_id: LedgerId,
    database_epoch: DatabaseEpoch,
    confirmed_seq: u64,
    #[serde(with = "digest")]
    head_hash: Sha256Digest,
    #[serde(with = "anchor")]
    previous_confirmed: Option<CheckpointAnchor>,
    #[serde(with = "digest")]
    consumed_approvals_digest: Sha256Digest,
    #[serde(with = "digest")]
    active_reservations_digest: Sha256Digest,
    checkpointed_at: TimestampMs,
    checkpoint_key_id: String,
    sink_challenge: [u8; 32],
    #[serde(with = "link")]
    epoch_link: Option<EpochLink>,
    #[serde(with = "signature")]
    signature: [u8; 64],
}
mod anchor {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Wrapper(#[serde(with = "CheckpointAnchorDef")] CheckpointAnchor);
    pub fn serialize<S: Serializer>(a: &Option<CheckpointAnchor>, s: S) -> Result<S::Ok, S::Error> {
        (*a).map(Wrapper).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<CheckpointAnchor>, D::Error> {
        Ok(Option::<Wrapper>::deserialize(d)?.map(|w| w.0))
    }
}
mod link {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Wrapper(#[serde(with = "EpochLinkDef")] EpochLink);
    pub fn serialize<S: Serializer>(a: &Option<EpochLink>, s: S) -> Result<S::Ok, S::Error> {
        a.clone().map(Wrapper).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<EpochLink>, D::Error> {
        Ok(Option::<Wrapper>::deserialize(d)?.map(|w| w.0))
    }
}

// Preserve the original action and session encoding in existing ledgers.
mod subject {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "snake_case", deny_unknown_fields)]
    enum Legacy {
        Action {
            action_id: ActionId,
        },
        Session {
            session_id: SessionId,
            task_id: TaskId,
        },
    }
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
    enum Scoped {
        Tenant { tenant_id: TenantId },
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Wire {
        Legacy(Legacy),
        Scoped(Scoped),
    }
    pub fn serialize<S: Serializer>(v: &ReceiptSubject, s: S) -> Result<S::Ok, S::Error> {
        match v {
            ReceiptSubject::Action { action_id } => Legacy::Action {
                action_id: action_id.clone(),
            }
            .serialize(s),
            ReceiptSubject::Session {
                session_id,
                task_id,
            } => Legacy::Session {
                session_id: session_id.clone(),
                task_id: task_id.clone(),
            }
            .serialize(s),
            ReceiptSubject::Tenant { tenant_id } => Scoped::Tenant {
                tenant_id: tenant_id.clone(),
            }
            .serialize(s),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ReceiptSubject, D::Error> {
        Ok(match Wire::deserialize(d)? {
            Wire::Legacy(Legacy::Action { action_id }) => ReceiptSubject::Action { action_id },
            Wire::Legacy(Legacy::Session {
                session_id,
                task_id,
            }) => ReceiptSubject::Session {
                session_id,
                task_id,
            },
            Wire::Scoped(Scoped::Tenant { tenant_id }) => ReceiptSubject::Tenant { tenant_id },
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(
    remote = "ReceiptKindV2",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ReceiptKindV2Def {
    GrantIssued,
    IntentRecorded,
    BudgetReserved,
    ApprovalConsumed,
    DispatchStarted,
    DispatchOutcomeKnown,
    DispatchOutcomeUnknown,
    Reconciled,
    Revoked,
    DefenseEvent {
        kind: DefenseEventKind,
        severity: DefenseSeverity,
        ttp_id: Option<String>,
        #[serde(with = "digest")]
        metadata_digest: Sha256Digest,
    },
}
fn version_two<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    match u32::deserialize(d)? {
        2 => Ok(2),
        _ => Err(serde::de::Error::custom("unsupported receipt version")),
    }
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "ReceiptEntryV2", deny_unknown_fields)]
struct ReceiptEntryV2Def {
    #[serde(deserialize_with = "version_two")]
    schema_version: u32,
    seq: u64,
    ledger_id: LedgerId,
    database_epoch: DatabaseEpoch,
    #[serde(with = "subject")]
    subject: ReceiptSubject,
    #[serde(with = "ReceiptKindV2Def")]
    kind: ReceiptKindV2,
    timestamp_ms: TimestampMs,
    #[serde(with = "digest")]
    payload_digest: Sha256Digest,
    consumed_nonce: Option<String>,
    #[serde(with = "digest")]
    prev_hash: Sha256Digest,
    #[serde(with = "digest")]
    entry_hash: Sha256Digest,
    signer_key_id: String,
    #[serde(with = "signature")]
    signature: [u8; 64],
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "LedgerReceiptEntry", untagged)]
enum LedgerEntryDef {
    V2(#[serde(with = "ReceiptEntryV2Def")] ReceiptEntryV2),
    V1(#[serde(with = "ReceiptEntryDef")] ReceiptEntry),
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct LedgerEntry(#[serde(with = "LedgerEntryDef")] pub(crate) LedgerReceiptEntry);

mod optional_digest {
    use super::*;
    #[derive(Serialize, Deserialize)]
    struct Wrapper(#[serde(with = "digest")] Sha256Digest);
    pub fn serialize<S: Serializer>(d: &Option<Sha256Digest>, s: S) -> Result<S::Ok, S::Error> {
        d.map(Wrapper).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Sha256Digest>, D::Error> {
        Ok(Option::<Wrapper>::deserialize(d)?.map(|v| v.0))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "ExportHeadV1", deny_unknown_fields)]
pub(crate) struct ExportHeadDef {
    signer_key_id: String,
    ledger_id: LedgerId,
    database_epoch: DatabaseEpoch,
    #[serde(with = "link")]
    epoch_link: Option<EpochLink>,
    first_seq: u64,
    last_seq: u64,
    #[serde(with = "digest")]
    head_hash: Sha256Digest,
    total_entries: u64,
    confirmed_seq: u64,
    #[serde(with = "optional_digest")]
    confirmed_head_hash: Option<Sha256Digest>,
    #[serde(with = "optional_digest")]
    checkpoint_digest: Option<Sha256Digest>,
    exported_at_ms: TimestampMs,
    auditor_nonce_hex: String,
    #[serde(with = "signature")]
    signature: [u8; 64],
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ledger_versions_are_closed_and_legacy_bytes_do_not_change() {
        let mut row = json!({
            "seq":1,
            "ledger_id":"ldg_00000000000000000000000000000001",
            "database_epoch":"db_00000000000000000000000000000001",
            "action_id":"act_00000000000000000000000000000001",
            "kind":"dispatch_started",
            "timestamp_ms":1,
            "payload_digest":"12".repeat(32),
            "consumed_nonce":null,
            "prev_hash":"00".repeat(32),
            "entry_hash":"34".repeat(32),
            "signer_key_id":"writer",
            "signature":"56".repeat(64)
        });
        let bytes = serde_json::to_vec(&row).unwrap();
        let entry: LedgerEntry = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(entry.0, LedgerReceiptEntry::V1(_)));
        assert_eq!(serde_json::to_vec(&entry).unwrap(), bytes);
        row["schema_version"] = json!(2);
        assert!(serde_json::from_value::<LedgerEntry>(row.clone()).is_err());
        let action = row.as_object_mut().unwrap().remove("action_id").unwrap();
        row["subject"] = json!({"action":{"action_id":action}});
        assert!(matches!(
            serde_json::from_value::<LedgerEntry>(row.clone())
                .unwrap()
                .0,
            LedgerReceiptEntry::V2(_)
        ));
        row["schema_version"] = json!(3);
        assert!(serde_json::from_value::<LedgerEntry>(row.clone()).is_err());
        row["schema_version"] = json!(2);
        row["extra"] = json!(true);
        assert!(serde_json::from_value::<LedgerEntry>(row).is_err());
    }
}
