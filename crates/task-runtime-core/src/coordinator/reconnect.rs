//! Coordinator reconnect protocol and host-installed trust.
use super::*;
use std::collections::BTreeSet;

/// Capability advertised on feed and authority responses.
pub const RECONNECT_SYNC_CAPABILITY: &str = "p21_reconnect_sync_v1";

/// A public key provisioned by the operator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedSyncAttestationKey {
    /// Unique key identifier.
    pub kid: String,
    /// Raw Ed25519 public key.
    pub public_key: [u8; 32],
}

/// Presence of this section requires signed completion, even without advertisement.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconnectSyncConfig {
    /// Expected tenant.
    pub tenant_id: String,
    /// Expected installation.
    pub installation_id: String,
    /// Independent completion signing keys.
    pub coordinator_sync_attestation_keys: Vec<PinnedSyncAttestationKey>,
    /// Disabled completion keys.
    #[serde(default)]
    pub revoked_sync_attestation_kids: BTreeSet<String>,
    /// Separate relay directive verification keys.
    #[serde(default)]
    pub revocation_keys: Vec<PinnedSyncAttestationKey>,
    /// Additional host-managed roles including pack and compiler keys.
    pub other_role_keys: Vec<PinnedSyncAttestationKey>,
}

/// One fresh challenge bound to the local feed head.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconnectSyncRequest {
    /// Protocol version.
    pub schema_version: u8,
    /// Local installation.
    pub installation_id: String,
    /// Random 128-bit challenge in lowercase hexadecimal.
    pub reconnect_nonce: String,
    /// Last committed position.
    pub last_feed_cursor: u64,
    /// Digest at that position.
    pub last_feed_head_digest: String,
}

/// Signed completion payload. No fields may be dropped during decoding.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncAttestation {
    /// Signature algorithm.
    pub alg: String,
    /// Pinned key identifier.
    pub kid: String,
    /// Tenant binding.
    pub tenant_id: String,
    /// Installation binding.
    pub installation_id: String,
    /// Echo of the challenge.
    pub reconnect_nonce: String,
    /// Required position.
    pub feed_cursor: u64,
    /// Required head.
    pub feed_head_digest: String,
    /// Locally required revocation claims.
    pub active_directive_digests: Vec<String>,
    /// Signing time.
    pub completed_at_ms: u64,
    /// End of the signed lifetime.
    pub valid_until_ms: u64,
}
impl SyncAttestation {
    /// Domain-separated canonical signed bytes.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ReasonCode> {
        let mut bytes = b"neuronedge.p01.reconnect-sync-completion.v1\0".to_vec();
        bytes.extend(canonical::bytes(self)?);
        Ok(bytes)
    }
}

/// A drain instruction cannot authorize execution.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReconnectSyncReply {
    /// Resume polling at the local position or reset a divergent history.
    SyncRequired {
        /// Protocol version.
        schema_version: u8,
        /// Installation bound to this challenge.
        installation_id: String,
        /// Echoed challenge.
        reconnect_nonce: String,
        /// Delay until the next poll.
        poll_after_seconds: u64,
        /// Server position.
        required_feed_cursor: u64,
        /// Server head.
        required_feed_head_digest: String,
    },
    /// A completion candidate, pending local verification.
    Completed {
        /// Protocol version.
        schema_version: u8,
        /// Signed payload.
        attestation: SyncAttestation,
        /// Unpadded URL-safe signature.
        sig_b64url: String,
    },
}

/// Check the identifier grammar for reconnect, safe-state and projection records.
pub fn valid_reconnect_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":._-".contains(&b))
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl<'de> Deserialize<'de> for PinnedSyncAttestationKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pin {
            kid: String,
            public_key: Option<[u8; 32]>,
            pubkey_hex: Option<String>,
        }
        let pin = Pin::deserialize(d)?;
        let public_key = match (pin.public_key, pin.pubkey_hex) {
            (Some(key), None) => key,
            (None, Some(value)) if lower_hex(&value, 64) => {
                let mut key = [0; 32];
                hex::decode_to_slice(value, &mut key).map_err(serde::de::Error::custom)?;
                key
            }
            _ => return Err(serde::de::Error::custom("expected one Ed25519 public key")),
        };
        Ok(Self {
            kid: pin.kid,
            public_key,
        })
    }
}

use crate::motion::{actuator, StopReason};
const MAX_SAFE: u64 = (1 << 53) - 1;
const MAX_TIME: u64 = 253402300799999;
macro_rules! record {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[doc = concat!("Closed wire record for ", stringify!($name), ".")]
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $(
                #[doc = concat!("Protocol field `", stringify!($field), "`.")]
                pub $field: $ty,
            )*
        }
    };
}
macro_rules! values {
    ($name:ident { $($(#[$attr:meta])* $variant:ident),+ }) => {
        #[doc=concat!("Wire values for ", stringify!($name), ".")]
        #[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
        #[serde(rename_all="snake_case")]
        pub enum $name {$(#[doc=stringify!($variant)] $(#[$attr])* $variant),+}
    }
}
values!(SensorOutcome {
    ConfirmedStationary,
    Decelerating,
    UnconfirmedTimeout,
    FaultUnobserved
});
record!(SafeStateAck {
    ack_id: String,
    installation_id: String,
    task_id: String,
    attempt_id: String,
    envelope_id: String,
    actuator_id: String,
    ack_payload_digest: Digest,
    run_epoch: u64,
    stop_seq: u64,
    stop_reason: StopReason,
    grant_accepted: bool,
    stop_accepted: bool,
    sensor_observed_outcome: SensorOutcome,
    observed_stationary: bool,
    observed_linear_mm_s: Option<i64>,
    observed_angular_mrad_s: Option<i64>,
    observed_offset_ms: u64,
    recorded_at_ms: u64
});
record!(SafeStateAcks {
    schema_version: u8,
    acks: Vec<SafeStateAck>
});
impl SafeStateAck {
    fn valid(&self) -> bool {
        let speeds = (self.observed_linear_mm_s, self.observed_angular_mrad_s);
        self.ack_id
            .strip_prefix("sack_")
            .is_some_and(|id| lower_hex(id, 32))
            && [
                &self.installation_id,
                &self.task_id,
                &self.attempt_id,
                &self.envelope_id,
            ]
            .iter()
            .all(|s| valid_reconnect_id(s))
            && actuator(&self.actuator_id)
            && self.run_epoch <= MAX_SAFE
            && self.stop_seq <= MAX_SAFE
            && self.observed_offset_ms <= 600000
            && self.recorded_at_ms <= MAX_TIME
            && match self.sensor_observed_outcome {
                SensorOutcome::ConfirmedStationary => {
                    self.stop_accepted && self.observed_stationary && speeds == (Some(0), Some(0))
                }
                SensorOutcome::Decelerating => {
                    !self.observed_stationary
                        && matches!(speeds, (Some(-1000000..=1000000), Some(-1000000..=1000000)))
                }
                SensorOutcome::UnconfirmedTimeout | SensorOutcome::FaultUnobserved => {
                    !self.observed_stationary && speeds == (None, None)
                }
            }
    }
}
impl SafeStateAcks {
    /// Validate all observations and the exact encoded request before signing.
    pub fn body(&self) -> Result<Vec<u8>, ReasonCode> {
        let mut ids = BTreeSet::new();
        if self.schema_version != 1
            || !(1..=16).contains(&self.acks.len())
            || !self.acks.iter().all(|a| a.valid() && ids.insert(&a.ack_id))
        {
            return Err(ReasonCode::InputAmbiguous);
        }
        self.bounded_body()
    }

    fn bounded_body(&self) -> Result<Vec<u8>, ReasonCode> {
        let body = strict_json::to_vec(self);
        if body.len() > 32768 {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(body)
    }
}
values!(EventPhase {
    EnvelopeOpened,
    EnvelopeClosed,
    BoundsViolation,
    SafeStopEmitted,
    AckTimeout
});
values!(Modality {
    VisionFrame,
    AudioChunk,
    LidarScan,
    ThermalFrame,
    TelemetrySample
});
values!(AlertClass {
    Nominal,
    ZoneIntrusion,
    ThermalThreshold,
    AcousticAnomaly,
    SensorFault,
    IngestHalted
});
values!(Severity {
    Info,
    Warning,
    Critical
});
values!(HaltReason {
    AuditStorageExhausted,
    RecoveredAfterRemediation
});
values!(StoreScope {
    PrimaryLedger,
    ExternalCheckpoint
});
values!(AvailableBytesBucket {
    Zero,
    #[serde(rename = "lt_1m")]
    Lt1m,
    #[serde(rename = "1m_to_16m")]
    OneTo16m,
    #[serde(rename = "16m_to_256m")]
    SixteenTo256m,
    #[serde(rename = "gte_256m")]
    Gte256m
});
record!(MotionEnvelopeEvent {
    event_phase: EventPhase,
    envelope_id: String,
    actuator_id: String,
    stop_reason: Option<StopReason>,
    observed_stationary: Option<bool>,
    setpoint_count: u64,
    observed_offset_ms: Option<u64>
});
record!(SensorIngestEvent {
    schema_version: u8,
    frame_seq: u64,
    recorded_at_ms: u64,
    modality: Modality,
    zone_id: u16,
    alert_class: AlertClass,
    severity: Severity,
    confidence_bps: u16
});
record!(AuditStorageHaltEvent {
    halt_reason: HaltReason,
    store_scope: StoreScope,
    available_bytes_bucket: AvailableBytesBucket,
    affected_dispatches_denied: u64
});
/// Only typed payloads can be projected to the coordinator.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", deny_unknown_fields)]
pub enum EdgeEvent {
    /// Motion transition.
    #[serde(rename = "edge_motion_envelope_event")]
    MotionEnvelope(MotionEnvelopeEvent),
    /// Sensor observation.
    #[serde(rename = "edge_sensor_ingest_event")]
    SensorIngest(SensorIngestEvent),
    /// Storage health change.
    #[serde(rename = "edge_audit_storage_halt_event")]
    AuditStorageHalt(AuditStorageHaltEvent),
}
/// Validated event for the projections endpoint.
#[derive(Clone, Debug, Serialize)]
pub struct EdgeProjection {
    event_id: String,
    schema_version: u8,
    recorded_at_ms: u64,
    #[serde(flatten)]
    event: EdgeEvent,
}
impl EdgeEvent {
    /// Validate the payload before creating an immutable projection.
    pub fn projection(
        self,
        event_id: &str,
        recorded_at_ms: u64,
    ) -> Result<EdgeProjection, ReasonCode> {
        let valid = match &self {
            Self::MotionEnvelope(m) => {
                valid_reconnect_id(&m.envelope_id)
                    && actuator(&m.actuator_id)
                    && m.setpoint_count <= 1000000
                    && m.observed_offset_ms.is_none_or(|n| n <= 600000)
            }
            Self::SensorIngest(s) => {
                s.schema_version == 1
                    && s.frame_seq <= MAX_SAFE
                    && s.recorded_at_ms <= MAX_TIME
                    && (s.alert_class == AlertClass::Nominal) == (s.severity == Severity::Info)
                    && matches!(s.confidence_bps, 0 | 2500 | 5000 | 7500 | 10000)
            }
            Self::AuditStorageHalt(a) => a.affected_dispatches_denied <= 1000000,
        };
        if !valid || !valid_reconnect_id(event_id) || recorded_at_ms > MAX_TIME {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(EdgeProjection {
            event_id: event_id.into(),
            schema_version: 1,
            recorded_at_ms,
            event: self,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pin_hex_is_exact() {
        for (s, ok) in [
            ("ab".repeat(32), true),
            ("AB".repeat(32), false),
            ("ab".repeat(31), false),
        ] {
            assert_eq!(
                serde_json::from_value::<PinnedSyncAttestationKey>(
                    json!({"kid":"k","pubkey_hex":s})
                )
                .is_ok(),
                ok
            );
        }
    }
    #[test]
    fn stop_ack_requires_consistent_evidence() {
        let ack = json!({"ack_id":format!("sack_{}","a".repeat(32)),"installation_id":"node","task_id":"task","attempt_id":"attempt","envelope_id":"env","actuator_id":"sim://arm","ack_payload_digest":EMPTY_FEED_HEAD,"run_epoch":1,"stop_seq":1,"stop_reason":"grant_revoked","grant_accepted":true,"stop_accepted":true,"sensor_observed_outcome":"confirmed_stationary","observed_stationary":true,"observed_linear_mm_s":0,"observed_angular_mrad_s":0,"observed_offset_ms":600000,"recorded_at_ms":MAX_TIME});
        let wire = json!({"schema_version":1,"acks":[ack]});
        let mut batch: SafeStateAcks = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&batch.body().unwrap()).unwrap(),
            wire
        );
        assert_eq!(ack.as_object().unwrap().len(), 18);
        // Check the byte limit separately because valid IDs cannot fill a 32 KiB batch.
        let mut padded = batch.clone();
        let padding = 32768 - strict_json::to_vec(&padded).len();
        padded.acks[0]
            .installation_id
            .push_str(&"x".repeat(padding));
        assert_eq!(padded.bounded_body().unwrap().len(), 32768);
        assert!(padded.body().is_err());
        padded.acks[0].installation_id.push('x');
        assert_eq!(
            padded.bounded_body().unwrap_err(),
            ReasonCode::InputAmbiguous
        );

        batch.acks.push(batch.acks[0].clone());
        assert!(batch.body().is_err());
        batch.acks.pop();
        for (key, bad) in [
            ("ack_id", json!("sack_abc")),
            ("installation_id", json!("node/1")),
            ("task_id", json!("a".repeat(129))),
            ("attempt_id", json!("a b")),
            ("envelope_id", json!("é")),
            ("stop_accepted", json!(false)),
            ("observed_stationary", json!(false)),
            ("observed_linear_mm_s", json!(1)),
            ("actuator_id", json!("sim://A")),
            ("run_epoch", json!(1u64 << 53)),
            ("stop_seq", json!(1u64 << 53)),
            ("recorded_at_ms", json!(MAX_TIME + 1)),
            ("observed_offset_ms", json!(600001)),
        ] {
            let mut malformed = wire.clone();
            malformed["acks"][0][key] = bad;
            assert!(
                serde_json::from_value::<SafeStateAcks>(malformed)
                    .unwrap()
                    .body()
                    .is_err(),
                "{key}"
            );
        }
        let a = &mut batch.acks[0];
        a.observed_stationary = false;
        a.sensor_observed_outcome = SensorOutcome::Decelerating;
        a.observed_linear_mm_s = Some(-1000000);
        assert!(a.valid());
        a.observed_linear_mm_s = Some(1000001);
        assert!(!a.valid());
        for outcome in [
            SensorOutcome::UnconfirmedTimeout,
            SensorOutcome::FaultUnobserved,
        ] {
            a.sensor_observed_outcome = outcome;
            a.observed_angular_mrad_s = Some(0);
            assert!(!a.valid());
            a.observed_angular_mrad_s = None;
            a.observed_linear_mm_s = None;
            assert!(a.valid());
        }
    }
    #[test]
    fn projections_are_closed_and_bounded() {
        for (kind, payload, field, bad) in [
            (
                "edge_motion_envelope_event",
                json!({"event_phase":"safe_stop_emitted","envelope_id":"env","actuator_id":"sim://arm","stop_reason":"grant_revoked","observed_stationary":true,"setpoint_count":1000000,"observed_offset_ms":600000}),
                "setpoint_count",
                1000001,
            ),
            (
                "edge_sensor_ingest_event",
                json!({"schema_version":1,"frame_seq":MAX_SAFE,"recorded_at_ms":20,"modality":"lidar_scan","zone_id":65535,"alert_class":"nominal","severity":"info","confidence_bps":7500}),
                "frame_seq",
                1u64 << 53,
            ),
            (
                "edge_audit_storage_halt_event",
                json!({"halt_reason":"audit_storage_exhausted","store_scope":"primary_ledger","available_bytes_bucket":"1m_to_16m","affected_dispatches_denied":1000000}),
                "affected_dispatches_denied",
                1000001,
            ),
        ] {
            let mut event = json!({"kind":kind,"payload":payload});
            let project = |v: Value| {
                serde_json::from_value::<EdgeEvent>(v)
                    .unwrap()
                    .projection("event", 20)
            };
            assert_eq!(
                serde_json::to_value(project(event.clone()).unwrap()).unwrap(),
                json!({"event_id":"event","schema_version":1,"recorded_at_ms":20,"kind":kind,"payload":payload})
            );
            let parsed: EdgeEvent = serde_json::from_value(event.clone()).unwrap();
            assert!(parsed.clone().projection("A:0._-", 20).is_ok());
            assert!(parsed.projection("bad/id", 20).is_err());
            if field == "setpoint_count" {
                let mut other = event.clone();
                other["payload"]["envelope_id"] = json!("bad id");
                assert!(project(other).is_err());
            }
            if field == "frame_seq" {
                for (k, v) in [
                    ("severity", json!("critical")),
                    ("confidence_bps", json!(1)),
                ] {
                    let mut other = event.clone();
                    other["payload"][k] = v;
                    assert!(project(other).is_err());
                }
            }
            event["payload"][field] = json!(bad);
            assert!(project(event).is_err());
        }
    }
}
