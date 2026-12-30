//! Stationary observations and bounded motion in an isolated simulator.
use crate::{
    canonical,
    digest::Digest,
    ed25519::{Signature, Signer, VerifyingKey},
    reason::ReasonCode,
    strict_json::{from_slice, StrictMode},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
/// Stationary sensor workflow.
pub const EDGE_OBSERVE_WORKFLOW: &str = "edge-observe";
/// Local observation adapter.
pub const EDGE_OBSERVE_ADAPTER: &str = "edge_observe";
/// Simulation workflow.
pub const EDGE_MOTION_WORKFLOW: &str = "edge-motion-envelope";
/// Simulation adapter.
pub const EDGE_MOTION_ADAPTER: &str = "motion_envelope";
/// Maximum number of velocity commands before the final stop.
pub const MAX_MOTION_SEQ: u64 = 100_000;
/// Largest exactly interoperable JSON integer.
pub const JSON_SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
/// Maximum time since a successful request started.
pub const COORDINATOR_HEALTH_MAX_AGE_MS: u64 = 4000;
/// Round trip limit for a health sample.
pub const COORDINATOR_HTTP_TIMEOUT_MS: u64 = 500;
/// Shortest supported poll interval.
pub const IMPORTED_MIN_POLL_MS: u64 = 2000;
type Result<T> = std::result::Result<T, ReasonCode>;
const BOUNDS: ReasonCode = ReasonCode::EnvelopeBoundsExceeded;
fn check(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(BOUNDS)
}
fn slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}
// Keep every protocol object closed, including nested records.
macro_rules! record {
    ($name:ident { $($(#[$attr:meta])* $field:ident: $ty:ty),* $(,)? }) => {
        #[doc = concat!("Closed wire record for ", stringify!($name), ".")]
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $(
                #[doc = concat!("Protocol field `", stringify!($field), "`.")]
                $(#[$attr])*
                pub $field: $ty,
            )*
        }
    };
}

record!(EdgeObserveInputV1 {
    schema_version: String,
    node_id: String,
    sensor_channels: Vec<String>,
    max_records_per_epoch: u64,
});
record!(EdgeObserveActionV1 {
    node_id: String,
    channel: String,
    reading_digest: Digest,
    seq: u64
});
impl EdgeObserveInputV1 {
    /// Check the local record limit and unique sensor list.
    pub fn validate(&self) -> Result<()> {
        check(
            self.schema_version == "1.0"
                && slug(&self.node_id)
                && (1..=16).contains(&self.sensor_channels.len())
                && self.sensor_channels.iter().all(|s| slug(s))
                && self.sensor_channels.iter().collect::<BTreeSet<_>>().len()
                    == self.sensor_channels.len()
                && (1..=100000).contains(&self.max_records_per_epoch),
        )
    }
}
impl EdgeObserveActionV1 {
    /// Check the observation identifier and sequence.
    pub fn validate(&self) -> Result<()> {
        check(
            slug(&self.node_id)
                && slug(&self.channel)
                && (1..=JSON_SAFE_INT_MAX as u64).contains(&self.seq),
        )
    }
    /// Return the canonical local sensor target.
    pub fn normalized_target(&self) -> String {
        format!("observe://{}/{}", self.node_id, self.channel)
    }
}
record!(GeofenceMm {
    min_x_mm: i64,
    max_x_mm: i64,
    min_y_mm: i64,
    max_y_mm: i64
});
record!(PinnedSimActuatorConfig {
    robot_id: String,
    isolated_sim_domain_id: String,
    direct_control_socket: String,
    receiver_pubkey_ed25519: [u8; 32],
    authorized_publisher_id: String,
    coordinate_frame_id: String,
    sim_hard_linear_mm_s: u64,
    sim_hard_angular_mrad_s: u64,
    sim_t_stop_max_ms: u64,
    sim_footprint_radius_mm: u64,
    sim_min_pose_uncertainty_mm: u64,
    link_margin_ms: u64
});
impl PinnedSimActuatorConfig {
    /// Derive the installation lock key.
    pub fn actuator_id(&self) -> String {
        format!("sim://{}", self.robot_id)
    }
    /// Derive the only permitted velocity topic.
    pub fn derived_topic(&self) -> String {
        format!("/robots/{}/cmd_vel", self.robot_id)
    }
    /// Check the simulator identity and hard limits.
    pub fn validate(&self) -> Result<()> {
        check(
            slug(&self.robot_id)
                && [&self.isolated_sim_domain_id, &self.direct_control_socket]
                    .iter()
                    .all(|s| {
                        (1..=256).contains(&s.len())
                            && !s.chars().any(|c| c.is_whitespace() || c.is_control())
                    })
                && self
                    .isolated_sim_domain_id
                    .split_once(':')
                    .is_some_and(|(scheme, rest)| {
                        !rest.is_empty()
                            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                            && scheme.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
                            })
                    })
                && slug(&self.authorized_publisher_id)
                && slug(&self.coordinate_frame_id)
                && VerifyingKey::from_bytes(&self.receiver_pubkey_ed25519).is_ok()
                && (1..=5000).contains(&self.sim_hard_linear_mm_s)
                && (1..=6283).contains(&self.sim_hard_angular_mrad_s)
                && (1..=10000).contains(&self.sim_t_stop_max_ms)
                && self.sim_footprint_radius_mm <= 10000
                && self.sim_min_pose_uncertainty_mm <= 5000
                && (1..=2000).contains(&self.link_margin_ms),
        )
    }
}
record!(EdgeMotionEnvelopeInputV1 {
    schema_version: String,
    robot_id: String,
    geofence_mm: GeofenceMm,
    pose_uncertainty_mm: u64,
    pose_max_age_ms: u64,
    max_hold_ms: u64,
    max_linear_mm_s: u64,
    max_angular_mrad_s: u64,
    t_stop_max_ms: u64,
    max_envelope_ttl_ms: u64
});
record!(MotionEnvelopeActionV1 {
    robot_id: String,
    operation: String,
    max_linear_mm_s: u64,
    max_angular_mrad_s: u64,
    geofence_mm: GeofenceMm,
    t_stop_max_ms: u64,
    max_hold_ms: u64,
    envelope_ttl_ms: u64,
    max_setpoints: u64
});
impl MotionEnvelopeActionV1 {
    /// Check absolute limits before binding the proposal to a task.
    pub fn validate(&self) -> Result<()> {
        validate_geofence_clearance(&self.geofence_mm, 0)?;
        check(
            slug(&self.robot_id)
                && self.operation == "patrol_velocity_envelope"
                && (1..=MAX_MOTION_SEQ).contains(&self.max_setpoints)
                && (1..=5000).contains(&self.max_linear_mm_s)
                && (1..=6283).contains(&self.max_angular_mrad_s)
                && (1..=1000).contains(&self.max_hold_ms)
                && (1..=10000).contains(&self.t_stop_max_ms)
                && self.envelope_ttl_ms > self.t_stop_max_ms
                && (1000..=60000).contains(&self.envelope_ttl_ms),
        )
    }
    /// Return the canonical simulation target.
    pub fn normalized_target(&self) -> String {
        format!("motion://{0}/robots/{0}/cmd_vel", self.robot_id)
    }
    /// Return the clearance for this particular proposal.
    pub fn margin(
        &self,
        i: &EdgeMotionEnvelopeInputV1,
        c: &PinnedSimActuatorConfig,
    ) -> Result<i128> {
        safe_margin_mm(
            self.max_linear_mm_s,
            self.t_stop_max_ms,
            i.pose_max_age_ms,
            self.max_hold_ms,
            c.link_margin_ms,
            c.sim_footprint_radius_mm,
            i.pose_uncertainty_mm,
        )
    }
}
/// Round travel up before adding the footprint and pose uncertainty.
pub fn safe_margin_mm(
    v: u64,
    stop: u64,
    age: u64,
    hold: u64,
    link: u64,
    radius: u64,
    uncertainty: u64,
) -> Result<i128> {
    let duration = [stop, age, hold, link]
        .into_iter()
        .map(i128::from)
        .sum::<i128>();
    let travel = i128::from(v).checked_mul(duration).ok_or(BOUNDS)?;
    Ok(travel / 1000
        + i128::from(travel % 1000 != 0)
        + i128::from(radius)
        + i128::from(uncertainty))
}
/// Require a nonempty open rectangle after erosion.
pub fn validate_geofence_clearance(g: &GeofenceMm, d: i128) -> Result<()> {
    let width = d.checked_mul(2).ok_or(BOUNDS)?;
    check(
        d >= 0
            && [(g.min_x_mm, g.max_x_mm), (g.min_y_mm, g.max_y_mm)]
                .iter()
                .all(|&(lo, hi)| {
                    lo >= -1_000_000_000
                        && hi <= 1_000_000_000
                        && i128::from(hi) - i128::from(lo) > width
                }),
    )
}
/// Refuse the boundary itself.
pub fn point_strictly_inside(x: i64, y: i64, g: &GeofenceMm, d: i128) -> bool {
    validate_geofence_clearance(g, d).is_ok()
        && [(x, g.min_x_mm, g.max_x_mm), (y, g.min_y_mm, g.max_y_mm)]
            .iter()
            .all(|&(p, l, h)| {
                i128::from(p) > i128::from(l) + d && i128::from(p) < i128::from(h) - d
            })
}
/// Bind task limits to installation configuration.
pub fn validate_motion_input(
    i: &EdgeMotionEnvelopeInputV1,
    c: &PinnedSimActuatorConfig,
) -> Result<()> {
    c.validate()?;
    check(
        i.schema_version == "1.0"
            && i.robot_id == c.robot_id
            && (1..=5000).contains(&i.pose_max_age_ms)
            && i.max_hold_ms > c.link_margin_ms
            && i.max_hold_ms <= 1000
            && (c.sim_t_stop_max_ms..=10000).contains(&i.t_stop_max_ms)
            && (1000..=60000).contains(&i.max_envelope_ttl_ms)
            && i.max_envelope_ttl_ms > i.t_stop_max_ms + 2 * c.link_margin_ms
            && (c.sim_min_pose_uncertainty_mm..=5000).contains(&i.pose_uncertainty_mm)
            && (1..=c.sim_hard_linear_mm_s).contains(&i.max_linear_mm_s)
            && (1..=c.sim_hard_angular_mrad_s).contains(&i.max_angular_mrad_s),
    )?;
    validate_geofence_clearance(
        &i.geofence_mm,
        safe_margin_mm(
            i.max_linear_mm_s,
            i.t_stop_max_ms,
            i.pose_max_age_ms,
            i.max_hold_ms,
            c.link_margin_ms,
            c.sim_footprint_radius_mm,
            i.pose_uncertainty_mm,
        )?,
    )
}
/// Proposals can only narrow the task limits.
pub fn validate_motion_action(
    a: &MotionEnvelopeActionV1,
    i: &EdgeMotionEnvelopeInputV1,
    c: &PinnedSimActuatorConfig,
    imported_authority: bool,
) -> Result<()> {
    validate_motion_input(i, c)?;
    a.validate()?;
    let (g, b) = (&a.geofence_mm, &i.geofence_mm);
    check(
        a.robot_id == i.robot_id
            && g.min_x_mm >= b.min_x_mm
            && g.max_x_mm <= b.max_x_mm
            && g.min_y_mm >= b.min_y_mm
            && g.max_y_mm <= b.max_y_mm
            && (c.sim_t_stop_max_ms..=i.t_stop_max_ms).contains(&a.t_stop_max_ms)
            && a.max_hold_ms > c.link_margin_ms
            && a.max_hold_ms <= i.max_hold_ms
            && a.max_linear_mm_s <= i.max_linear_mm_s
            && a.max_angular_mrad_s <= i.max_angular_mrad_s
            && a.envelope_ttl_ms <= i.max_envelope_ttl_ms
            && a.envelope_ttl_ms > a.t_stop_max_ms + 2 * c.link_margin_ms
            && (!imported_authority
                || IMPORTED_MIN_POLL_MS
                    + COORDINATOR_HTTP_TIMEOUT_MS
                    + a.t_stop_max_ms
                    + 2 * c.link_margin_ms
                    <= COORDINATOR_HEALTH_MAX_AGE_MS),
    )?;
    validate_geofence_clearance(g, a.margin(i, c)?)
}
/// A domain-separated signed simulator message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnvelope<T> {
    /// The complete typed message.
    pub payload: T,
    /// Lowercase hexadecimal Ed25519 signature.
    pub signature_hex: String,
}
/// A validated simulator payload.
pub trait MotionPayload: Serialize {
    /// Signature context without its trailing newline.
    const DOMAIN: &'static str;
    /// Check all independent wire constraints.
    fn validate(&self) -> Result<()>;
}
fn message<T: MotionPayload>(p: &T) -> Result<Vec<u8>> {
    p.validate()?;
    let mut bytes = T::DOMAIN.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend(canonical::bytes(p)?);
    Ok(bytes)
}
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
impl<T: MotionPayload> SignedEnvelope<T> {
    /// Sign validated canonical bytes.
    pub fn sign(payload: T, signer: &impl Signer) -> Result<Self> {
        let signature_hex = hex::encode(signer.sign(&message(&payload)?).to_bytes());
        Ok(Self {
            payload,
            signature_hex,
        })
    }
    /// Authenticate the full payload under a pinned key.
    pub fn verify(&self, key: &[u8; 32]) -> Result<&T> {
        check(lower_hex(&self.signature_hex, 128))?;
        let sig = Signature::from_slice(&hex::decode(&self.signature_hex).map_err(|_| BOUNDS)?)
            .map_err(|_| BOUNDS)?;
        VerifyingKey::from_bytes(key)
            .map_err(|_| BOUNDS)?
            .verify_strict(&message(&self.payload)?, &sig)
            .map_err(|_| BOUNDS)?;
        Ok(&self.payload)
    }
    /// Reject duplicate members, floating point numbers and malformed payloads.
    pub fn decode(bytes: &[u8]) -> Result<Self>
    where
        T: serde::de::DeserializeOwned,
    {
        let s: Self =
            from_slice(bytes, StrictMode::NoFloats).map_err(|_| ReasonCode::InputAmbiguous)?;
        s.payload.validate()?;
        check(lower_hex(&s.signature_hex, 128))?;
        Ok(s)
    }
}
fn identity(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}
pub(crate) fn actuator(s: &str) -> bool {
    s.strip_prefix("sim://").is_some_and(slug)
}
fn topic(id: &str, t: &str) -> bool {
    id.strip_prefix("sim://")
        .is_some_and(|r| t == format!("/robots/{r}/cmd_vel"))
}
/// Closed simulator protocol values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// Normal Completion.
    NormalCompletion,
    /// Max Setpoints.
    MaxSetpoints,
    /// Envelope Ttl.
    EnvelopeTtl,
    /// Cancelled.
    Cancelled,
    /// Lease Expired.
    LeaseExpired,
    /// Grant Revoked.
    GrantRevoked,
    /// Grant Expired.
    GrantExpired,
    /// Preflight Expired.
    PreflightExpired,
    /// Lifecycle Drain.
    LifecycleDrain,
    /// Profile Withdrawn.
    ProfileWithdrawn,
    /// Pack Disabled.
    PackDisabled,
    /// Coordinator Unavailable.
    CoordinatorUnavailable,
    /// Coordinator Auth Rejected.
    CoordinatorAuthRejected,
    /// Coordinator Refused.
    CoordinatorRefused,
    /// Audit Storage Exhausted.
    AuditStorageExhausted,
    /// Bounds Violation.
    BoundsViolation,
    /// Pose Fault.
    PoseFault,
    /// Clock Fault.
    ClockFault,
    /// Hold Expired.
    HoldExpired,
    /// Ack Timeout.
    AckTimeout,
}
/// Closed simulator protocol values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiverSessionStatus {
    /// Open.
    Open,
    /// Closed Stationary.
    ClosedStationary,
    /// Closed Decelerating.
    ClosedDecelerating,
    /// Never Opened Stationary.
    NeverOpenedStationary,
    /// Reset Stationary No Session.
    ResetStationaryNoSession,
}
record!(ReceiverChallengeV1 {
    host_request_nonce_hex: String,
    receiver_session_id: String,
    receiver_nonce_hex: String,
    actuator_id: String,
    boot_generation: String,
    challenge_ttl_ms: u64
});
impl MotionPayload for ReceiverChallengeV1 {
    const DOMAIN: &'static str = "neuronedge-os/receiver-challenge/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            lower_hex(&self.host_request_nonce_hex, 64)
                && identity(&self.receiver_session_id)
                && lower_hex(&self.receiver_nonce_hex, 64)
                && actuator(&self.actuator_id)
                && identity(&self.boot_generation)
                && self.challenge_ttl_ms > 0,
        )
    }
}
record!(EnvelopeOpenV1 {
    receiver_session_id: String,
    receiver_nonce_hex: String,
    envelope_id: String,
    attempt_id: String,
    task_id: String,
    run_epoch: u64,
    actuator_id: String,
    boot_generation: String,
    topic: String,
    publisher_id: String,
    max_linear_mm_s: u64,
    max_angular_mrad_s: u64,
    max_hold_ms: u64,
    envelope_deadline_offset_ms: u64,
    stop_trigger_offset_ms: u64,
    t_stop_max_ms: u64,
    link_margin_ms: u64
});
impl MotionPayload for EnvelopeOpenV1 {
    const DOMAIN: &'static str = "neuronedge-os/envelope-open/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            identity(&self.receiver_session_id)
                && lower_hex(&self.receiver_nonce_hex, 64)
                && identity(&self.envelope_id)
                && identity(&self.attempt_id)
                && identity(&self.task_id)
                && self.run_epoch > 0
                && actuator(&self.actuator_id)
                && identity(&self.boot_generation)
                && topic(&self.actuator_id, &self.topic)
                && identity(&self.publisher_id)
                && (1..=5000).contains(&self.max_linear_mm_s)
                && (1..=6283).contains(&self.max_angular_mrad_s)
                && (1..=1000).contains(&self.max_hold_ms)
                && self.link_margin_ms > 0
                && self.link_margin_ms < self.max_hold_ms
                && (1..=10000).contains(&self.t_stop_max_ms)
                && self.stop_trigger_offset_ms > 0
                && self.stop_trigger_offset_ms + self.t_stop_max_ms + self.link_margin_ms
                    <= self.envelope_deadline_offset_ms,
        )
    }
}
record!(EnvelopeOpenAckV1 {
    receiver_session_id: String,
    receiver_nonce_hex: String,
    envelope_id: String,
    attempt_id: String,
    actuator_id: String,
    accepted: bool,
    opened_offset_ms: u64
});
impl MotionPayload for EnvelopeOpenAckV1 {
    const DOMAIN: &'static str = "neuronedge-os/envelope-open-ack/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            identity(&self.receiver_session_id)
                && lower_hex(&self.receiver_nonce_hex, 64)
                && identity(&self.envelope_id)
                && identity(&self.attempt_id)
                && actuator(&self.actuator_id),
        )
    }
}
record!(TrustedPoseV1 {
    receiver_session_id: String,
    receiver_nonce_hex: String,
    actuator_id: String,
    coordinate_frame_id: String,
    pose_seq: u64,
    x_mm: i64,
    y_mm: i64,
    pose_offset_ms: u64,
    uncertainty_mm: u64
});
impl MotionPayload for TrustedPoseV1 {
    const DOMAIN: &'static str = "neuronedge-os/trusted-pose/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            identity(&self.receiver_session_id)
                && lower_hex(&self.receiver_nonce_hex, 64)
                && actuator(&self.actuator_id)
                && identity(&self.coordinate_frame_id)
                && self.pose_seq > 0,
        )
    }
}
record!(SignedMotionCommandV1 {
    receiver_session_id: String,
    receiver_nonce_hex: String,
    envelope_id: String,
    attempt_id: String,
    task_id: String,
    run_epoch: u64,
    actuator_id: String,
    topic: String,
    publisher_id: String,
    seq: u64,
    apply_by_offset_ms: u64,
    hold_until_offset_ms: u64,
    linear_mm_s: i64,
    angular_mrad_s: i64,
    safe_stop: bool,
    #[serde(deserialize_with = "crate::records::required_option")]
    stop_reason: Option<StopReason>,
});
impl MotionPayload for SignedMotionCommandV1 {
    const DOMAIN: &'static str = "neuronedge-os/motion-command/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            identity(&self.receiver_session_id)
                && lower_hex(&self.receiver_nonce_hex, 64)
                && identity(&self.envelope_id)
                && identity(&self.attempt_id)
                && identity(&self.task_id)
                && self.run_epoch > 0
                && actuator(&self.actuator_id)
                && topic(&self.actuator_id, &self.topic)
                && identity(&self.publisher_id)
                && self.seq > 0
                && if self.safe_stop {
                    self.seq <= MAX_MOTION_SEQ + 1
                        && self.linear_mm_s == 0
                        && self.angular_mrad_s == 0
                        && self.stop_reason.is_some()
                } else {
                    self.stop_reason.is_none()
                        && self.seq <= MAX_MOTION_SEQ
                        && self.apply_by_offset_ms <= self.hold_until_offset_ms
                        && self.linear_mm_s.unsigned_abs() <= 5000
                        && self.angular_mrad_s.unsigned_abs() <= 6283
                },
        )
    }
}
record!(SafeStopAckV1 {
    receiver_session_id: String,
    receiver_nonce_hex: String,
    envelope_id: String,
    attempt_id: String,
    task_id: String,
    run_epoch: u64,
    actuator_id: String,
    stop_seq: u64,
    stop_reason: StopReason,
    stop_accepted: bool,
    observed_stationary: bool,
    observed_linear_mm_s: i64,
    observed_angular_mrad_s: i64,
    observed_offset_ms: u64
});
impl MotionPayload for SafeStopAckV1 {
    const DOMAIN: &'static str = "neuronedge-os/safe-stop-ack/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            identity(&self.receiver_session_id)
                && lower_hex(&self.receiver_nonce_hex, 64)
                && identity(&self.envelope_id)
                && identity(&self.attempt_id)
                && identity(&self.task_id)
                && self.run_epoch > 0
                && actuator(&self.actuator_id)
                && (1..=MAX_MOTION_SEQ + 1).contains(&self.stop_seq),
        )
    }
}
record!(ReceiverStatusQueryV1 {
    query_nonce_hex: String,
    actuator_id: String,
    envelope_id: String,
    attempt_id: String,
    expected_receiver_session_id: String,
    expected_receiver_nonce_hex: String
});
impl MotionPayload for ReceiverStatusQueryV1 {
    const DOMAIN: &'static str = "neuronedge-os/receiver-status-query/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            lower_hex(&self.query_nonce_hex, 64)
                && actuator(&self.actuator_id)
                && identity(&self.envelope_id)
                && identity(&self.attempt_id)
                && identity(&self.expected_receiver_session_id)
                && lower_hex(&self.expected_receiver_nonce_hex, 64),
        )
    }
}
record!(ReceiverStatusReplyV1 {
    query_nonce_hex: String,
    actuator_id: String,
    envelope_id: String,
    attempt_id: String,
    current_receiver_session_id: String,
    boot_generation: String,
    status: ReceiverSessionStatus,
    observed_stationary: bool,
    observed_linear_mm_s: i64,
    observed_angular_mrad_s: i64,
    accepted_setpoints: u64
});
impl MotionPayload for ReceiverStatusReplyV1 {
    const DOMAIN: &'static str = "neuronedge-os/receiver-status-reply/v1";
    fn validate(&self) -> Result<()> {
        canonical::bytes(self)?;
        check(
            lower_hex(&self.query_nonce_hex, 64)
                && actuator(&self.actuator_id)
                && identity(&self.envelope_id)
                && identity(&self.attempt_id)
                && identity(&self.current_receiver_session_id)
                && identity(&self.boot_generation)
                && self.accepted_setpoints <= MAX_MOTION_SEQ,
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::SigningKey;
    fn vector<T: MotionPayload + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(
        domain: &str,
        golden: &[u8],
    ) {
        let p: T = from_slice(golden, StrictMode::NoFloats).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let signed = SignedEnvelope::sign(p, &key).unwrap();
        assert_eq!(canonical::bytes(&signed.payload).unwrap(), golden);
        assert_eq!(
            signed.signature_hex,
            hex::encode(
                key.sign(&[domain.as_bytes(), b"\n", golden].concat())
                    .to_bytes()
            )
        );
        let mut decoded = SignedEnvelope::<T>::decode(&canonical::bytes(&signed).unwrap()).unwrap();
        assert_eq!(
            decoded.verify(key.verifying_key().as_bytes()),
            Ok(&signed.payload)
        );
        decoded.signature_hex.replace_range(
            ..2,
            if decoded.signature_hex.starts_with("00") {
                "01"
            } else {
                "00"
            },
        );
        assert!(decoded.verify(key.verifying_key().as_bytes()).is_err());
    }
    #[test]
    fn canonical_messages() {
        vector::<ReceiverChallengeV1>("neuronedge-os/receiver-challenge/v1",br#"{"actuator_id":"sim://a","boot_generation":"a","challenge_ttl_ms":1,"host_request_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"a"}"#);
        vector::<EnvelopeOpenV1>("neuronedge-os/envelope-open/v1",br#"{"actuator_id":"sim://a","attempt_id":"a","boot_generation":"a","envelope_deadline_offset_ms":1000,"envelope_id":"a","link_margin_ms":1,"max_angular_mrad_s":1,"max_hold_ms":50,"max_linear_mm_s":1,"publisher_id":"a","receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"a","run_epoch":1,"stop_trigger_offset_ms":1,"t_stop_max_ms":1,"task_id":"a","topic":"/robots/a/cmd_vel"}"#);
        vector::<EnvelopeOpenAckV1>("neuronedge-os/envelope-open-ack/v1",br#"{"accepted":true,"actuator_id":"sim://a","attempt_id":"a","envelope_id":"a","opened_offset_ms":1,"receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"a"}"#);
        vector::<TrustedPoseV1>("neuronedge-os/trusted-pose/v1",br#"{"actuator_id":"sim://a","coordinate_frame_id":"a","pose_offset_ms":1,"pose_seq":1,"receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"a","uncertainty_mm":1,"x_mm":0,"y_mm":0}"#);
        vector::<SignedMotionCommandV1>("neuronedge-os/motion-command/v1",br#"{"actuator_id":"sim://a","angular_mrad_s":0,"apply_by_offset_ms":1,"attempt_id":"a","envelope_id":"a","hold_until_offset_ms":1,"linear_mm_s":0,"publisher_id":"a","receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"a","run_epoch":1,"safe_stop":false,"seq":1,"stop_reason":null,"task_id":"a","topic":"/robots/a/cmd_vel"}"#);
        vector::<SafeStopAckV1>("neuronedge-os/safe-stop-ack/v1",br#"{"actuator_id":"sim://a","attempt_id":"a","envelope_id":"a","observed_angular_mrad_s":0,"observed_linear_mm_s":0,"observed_offset_ms":1,"observed_stationary":true,"receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"a","run_epoch":1,"stop_accepted":true,"stop_reason":"cancelled","stop_seq":1,"task_id":"a"}"#);
        vector::<ReceiverStatusQueryV1>("neuronedge-os/receiver-status-query/v1",br#"{"actuator_id":"sim://a","attempt_id":"a","envelope_id":"a","expected_receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expected_receiver_session_id":"a","query_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#);
        vector::<ReceiverStatusReplyV1>("neuronedge-os/receiver-status-reply/v1",br#"{"accepted_setpoints":1,"actuator_id":"sim://a","attempt_id":"a","boot_generation":"a","current_receiver_session_id":"a","envelope_id":"a","observed_angular_mrad_s":0,"observed_linear_mm_s":0,"observed_stationary":true,"query_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"closed_stationary"}"#);
    }
    #[test]
    fn invalid_numbers_and_unknown_members_never_verify() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let mut p = TrustedPoseV1 {
            receiver_session_id: "session".into(),
            receiver_nonce_hex: "a".repeat(64),
            actuator_id: "sim://bot".into(),
            coordinate_frame_id: "map".into(),
            pose_seq: 1,
            x_mm: 0,
            y_mm: 0,
            pose_offset_ms: 5,
            uncertainty_mm: 0,
        };
        let msg = SignedEnvelope::sign(p.clone(), &key).unwrap();
        let json = serde_json::to_string(&msg).unwrap();
        for replacement in [
            r#""x_mm":1.0"#,
            r#""x_mm":0,"x_mm":0"#,
            r#""x_mm":0,"extra":0"#,
            r#""x_mm":9007199254740992"#,
        ] {
            let invalid = json.replace(r#""x_mm":0"#, replacement);
            assert!(SignedEnvelope::<TrustedPoseV1>::decode(invalid.as_bytes()).is_err());
        }
        for v in [
            i64::MIN,
            i64::MAX,
            JSON_SAFE_INT_MAX + 1,
            -JSON_SAFE_INT_MAX - 1,
        ] {
            p.x_mm = v;
            assert!(SignedEnvelope::sign(p.clone(), &key).is_err())
        }
    }
    #[test]
    fn clearance_is_strict() {
        let g = GeofenceMm {
            min_x_mm: -10,
            max_x_mm: 10,
            min_y_mm: -10,
            max_y_mm: 10,
        };
        assert_eq!(safe_margin_mm(1, 1, 1, 1, 1, 2, 3), Ok(6));
        assert!(safe_margin_mm(u64::MAX, u64::MAX, u64::MAX, 1, 1, 1, 1).is_err());
        assert!(validate_geofence_clearance(&g, 10).is_err());
        assert!(!point_strictly_inside(0, 0, &g, i128::MAX));
        for (x, y) in [(5, 0), (-5, 0), (0, 5), (0, -5)] {
            assert!(!point_strictly_inside(x, y, &g, 5));
        }
        assert!(point_strictly_inside(4, 4, &g, 5));
    }
    #[test]
    fn edge_profiles_match_only_the_declared_architecture() {
        use crate::{
            instant::Instant,
            profile::{check_compatibility, parse_profile},
            records::workflow::WorkflowContract,
        };
        for (p, w) in [
            (
                include_bytes!("../../../fixtures/profiles/linux-aarch64-edge-motion-1.json")
                    .as_slice(),
                include_bytes!("../../../fixtures/workflows/edge-motion-envelope-1.json")
                    .as_slice(),
            ),
            (
                include_bytes!("../../../fixtures/profiles/linux-aarch64-edge-observe-1.json")
                    .as_slice(),
                include_bytes!("../../../fixtures/workflows/edge-observe-1.json").as_slice(),
            ),
        ] {
            let profile =
                parse_profile(p, Instant::parse("2026-12-01T00:00:00.000+00:00").unwrap()).unwrap();
            let mut req = from_slice::<WorkflowContract>(w, StrictMode::NoFloats)
                .unwrap()
                .task_requirements;
            check_compatibility(&profile, &req).unwrap();
            req.runtime.insert("architecture".into(), "x86_64".into());
            assert!(check_compatibility(&profile, &req).is_err());
        }
    }
}
