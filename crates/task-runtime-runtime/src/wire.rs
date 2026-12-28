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

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct Entry(#[serde(with = "ReceiptEntryDef")] pub(crate) ReceiptEntry);
