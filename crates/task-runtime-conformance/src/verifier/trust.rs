//! The three inputs that come from outside the bundle: the trust store, the status history, and
//! the policy. Each is a file that the reader supplies and the verifier trusts as supplied.

use super::bundle::{parse_strict, read_bounded, INPUT_LIMIT};
use super::Hard;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use task_runtime_core::digest::Digest;
use task_runtime_core::instant::Instant;

/// What the policy file asks for.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    schema_version: Option<String>,
    /// A signature that verifies is required.
    #[serde(default)]
    pub require_signature: bool,
    /// A fresh bundle is required.
    #[serde(default)]
    pub require_freshness: bool,
    /// The most seconds between the export and the evaluation for a bundle to count as fresh.
    #[serde(default)]
    pub max_age_seconds: Option<u64>,
}

/// The state that an interval of the history gives.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum IntervalStatus {
    /// The profile is supported.
    Supported,
    /// The profile is withdrawn.
    Withdrawn,
}

/// One interval of the history of a profile.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    /// The state in the interval.
    pub status: IntervalStatus,
    /// The first instant of the interval.
    pub from: Instant,
    /// The first instant after the interval, or `None` for an interval with no end.
    pub until: Option<Instant>,
}

impl Interval {
    /// Returns whether the interval holds `time`: `from <= time` and `time < until`.
    pub fn holds(&self, time: Instant) -> bool {
        self.from <= time && self.until.is_none_or(|until| time < until)
    }

    fn overlaps(&self, other: &Interval) -> bool {
        let start = self.from.max(other.from);
        let end = match (self.until, other.until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        end.is_none_or(|end| start < end)
    }
}

/// The history of one profile version with one digest.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileHistory {
    profile_id: String,
    profile_version: String,
    profile_digest: Digest,
    intervals: Vec<Interval>,
}

/// The window in which one trust source was in force.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustWindow {
    id: String,
    version: u64,
    digest: Digest,
    from: Instant,
    until: Option<Instant>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryFile {
    schema_version: String,
    profiles: Vec<ProfileHistory>,
    trust_sources: Vec<TrustWindow>,
}

/// What the status history says.
#[derive(Debug)]
pub struct History {
    profiles: Vec<ProfileHistory>,
    trust_sources: Vec<TrustWindow>,
}

/// What the history says about one trust source at one time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustSourceState {
    /// The history does not list the identifier and version.
    NotListed,
    /// The history lists them with another digest.
    OtherDigest,
    /// The history lists them with this digest, and no window holds the time.
    OutsideWindow,
    /// A window of the source holds the time.
    InForce,
}

impl History {
    /// What the history says about a trust source at `time`.
    pub fn trust_source(
        &self,
        id: &str,
        version: u64,
        digest: &Digest,
        time: Instant,
    ) -> TrustSourceState {
        let named: Vec<&TrustWindow> = self
            .trust_sources
            .iter()
            .filter(|window| window.id == id && window.version == version)
            .collect();
        if named.is_empty() {
            return TrustSourceState::NotListed;
        }
        let same: Vec<&&TrustWindow> = named
            .iter()
            .filter(|window| &window.digest == digest)
            .collect();
        if same.is_empty() {
            return TrustSourceState::OtherDigest;
        }
        if same
            .iter()
            .any(|window| window.from <= time && window.until.is_none_or(|until| time < until))
        {
            TrustSourceState::InForce
        } else {
            TrustSourceState::OutsideWindow
        }
    }

    /// Returns whether the history lists the profile.
    pub fn lists_profile(&self, id: &str, version: &str, digest: &Digest) -> bool {
        self.profiles.iter().any(|profile| {
            profile.profile_id == id
                && profile.profile_version == version
                && &profile.profile_digest == digest
        })
    }

    /// The state of a profile at `time`, or `None` when the profile is not listed or no interval
    /// holds the time.
    pub fn profile_status(
        &self,
        id: &str,
        version: &str,
        digest: &Digest,
        time: Instant,
    ) -> Option<IntervalStatus> {
        self.profiles
            .iter()
            .filter(|profile| {
                profile.profile_id == id
                    && profile.profile_version == version
                    && &profile.profile_digest == digest
            })
            .flat_map(|profile| profile.intervals.iter())
            .find(|interval| interval.holds(time))
            .map(|interval| interval.status)
    }
}

/// An input file as the verifier read it.
pub struct Input<T> {
    /// The parsed value.
    pub value: T,
    /// The digest of the exact bytes of the file.
    pub digest: String,
}

fn check_major(version: &str, what: &str) -> Result<(), Hard> {
    if version == "1" {
        Ok(())
    } else if !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()) {
        Err(Hard::Schema(format!(
            "{what} has the unsupported schema version {version}"
        )))
    } else {
        Err(Hard::Input(format!(
            "{what} has a schema version that is not a version"
        )))
    }
}

/// Reads the digest of a file even when it does not parse, so the report names what was read.
fn read_input(path: &Path, what: &str) -> Result<(Vec<u8>, String), Hard> {
    let bytes = read_bounded(path, INPUT_LIMIT).map_err(|hard| match hard {
        Hard::Input(text) => Hard::Input(format!("{what}: {text}")),
        other => other,
    })?;
    let digest = Digest::sha256(&bytes).to_string();
    Ok((bytes, digest))
}

/// The members of a JSON input and its schema version, read before any typed parse.
fn read_json_input(path: &Path, what: &str) -> Result<(serde_json::Value, String), Hard> {
    let (bytes, digest) = read_input(path, what)?;
    parse_json_input(&bytes, digest, what)
}
fn parse_json_input(
    bytes: &[u8],
    digest: String,
    what: &str,
) -> Result<(serde_json::Value, String), Hard> {
    let value = parse_strict(bytes, what)?;
    let version = value
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Hard::Input(format!("{what} has no schema version")))?;
    check_major(version, what)?;
    Ok((value, digest))
}

/// Reads the policy file.
pub fn load_policy(path: &Path) -> Result<Input<Policy>, Hard> {
    let (value, digest) = read_json_input(path, "the policy")?;
    let policy: Policy = serde_json::from_value(value)
        .map_err(|failure| Hard::Input(format!("the policy does not parse: {failure}")))?;
    let _ = policy.schema_version;
    Ok(Input {
        value: policy,
        digest,
    })
}

/// Reads the status history file.
pub fn load_history(path: &Path) -> Result<Input<History>, Hard> {
    load_history_limited(path, false)
}
pub fn load_history_limited(path: &Path, export: bool) -> Result<Input<History>, Hard> {
    let (value, digest) = if export {
        let bytes = read_bounded(path, super::bundle::RECORD_LIMIT)?;
        super::bundle::check_depth(&bytes)?;
        parse_json_input(
            &bytes,
            Digest::sha256(&bytes).to_string(),
            "the status history",
        )?
    } else {
        read_json_input(path, "the status history")?
    };
    let file: HistoryFile = serde_json::from_value(value)
        .map_err(|failure| Hard::Input(format!("the status history does not parse: {failure}")))?;
    let _ = file.schema_version;
    let mut profiles = std::collections::BTreeSet::new();
    for profile in &file.profiles {
        if !profiles.insert((
            profile.profile_id.as_str(),
            profile.profile_version.as_str(),
        )) {
            return Err(Hard::Input(format!(
                "the status history lists the profile {} {} in more than one entry",
                profile.profile_id, profile.profile_version
            )));
        }
    }
    let mut sources = std::collections::BTreeSet::new();
    for source in &file.trust_sources {
        if !sources.insert((source.id.as_str(), source.version)) {
            return Err(Hard::Input(format!(
                "the status history lists the trust source {} {} in more than one entry",
                source.id, source.version
            )));
        }
    }
    for profile in &file.profiles {
        for (index, first) in profile.intervals.iter().enumerate() {
            for second in &profile.intervals[index + 1..] {
                if first.overlaps(second) {
                    return Err(Hard::Input(format!(
                        "the status history holds two intervals of {} {} that overlap",
                        profile.profile_id, profile.profile_version
                    )));
                }
            }
        }
    }
    Ok(Input {
        value: History {
            profiles: file.profiles,
            trust_sources: file.trust_sources,
        },
        digest,
    })
}

/// The public keys that the verifier trusts, by identifier.
#[derive(Debug)]
pub struct KeyStore(pub(super) BTreeMap<String, String>);

impl KeyStore {
    /// The text of the public key for an identifier.
    pub fn key(&self, key_id: &str) -> Option<&str> {
        self.0.get(key_id).map(String::as_str)
    }
}

/// Reads the trust store file: a flat table of identifiers and public keys.
pub fn load_keys(path: &Path) -> Result<Input<KeyStore>, Hard> {
    let (bytes, digest) = read_input(path, "the trust store")?;
    let text = String::from_utf8(bytes)
        .map_err(|_| Hard::Input("the trust store is not text".to_owned()))?;
    let table: BTreeMap<String, String> = toml::from_str(&text)
        .map_err(|failure| Hard::Input(format!("the trust store does not parse: {failure}")))?;
    Ok(Input {
        value: KeyStore(table),
        digest,
    })
}
