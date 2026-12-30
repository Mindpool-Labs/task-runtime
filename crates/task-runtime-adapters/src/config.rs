//! The settings of the reference adapters, and the loader of the adapters file.

use crate::reference::coordinator::{valid_coordinator_id, CoordinatorConfig};
use crate::reference::secrets::valid_reference;
use crate::reference::target_merge_change::validate_config;
use crate::transport::Origin;
use serde::Deserialize;
use std::path::Path;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::rfc9421::SignatureParams;

/// The settings of the merge-change adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeChangeConfig {
    /// The origin that serves the change route.
    pub origin: Origin,
    /// The merge methods that the adapter accepts. Each one is 1 to 32 bytes of `a-z` and `-`.
    pub merge_methods: Vec<String>,
    /// The time allowed for one request, in milliseconds, from 1 to 120000.
    pub timeout_ms: u64,
    /// The name of the credential that authorizes the requests.
    pub credential_ref: String,
}

/// The settings of the push-branch adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushBranchConfig {
    /// The origin that serves the branch route.
    pub origin: Origin,
    /// The time allowed for one request, in milliseconds, from 1 to 120000.
    pub timeout_ms: u64,
    /// The name of the credential that authorizes the requests.
    pub credential_ref: String,
}

/// The settings of the open-pull-request adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPrConfig {
    /// The origin that serves the change collection.
    pub origin: Origin,
    /// The time allowed for one request, in milliseconds, from 1 to 120000.
    pub timeout_ms: u64,
    /// The name of the credential that authorizes the requests.
    pub credential_ref: String,
}

/// The settings of the chat-completion adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceConfig {
    /// The endpoint that the adapter serves. A request for another endpoint is refused.
    pub endpoint_ref: String,
    /// The origin that serves the chat route.
    pub origin: Origin,
    /// The name of the credential that authorizes the requests.
    pub credential_ref: String,
    /// The time allowed for one request, in milliseconds, from 1 to 120000.
    pub timeout_ms: u64,
}

/// The settings of the static placement adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementConfig {
    /// The endpoint that every placement names.
    pub endpoint_ref: String,
    /// The model that every placement names.
    pub model_ref: String,
    /// The revision of the placement source, which every decision records.
    pub placement_source_revision: String,
}

/// The settings of every reference adapter, read from one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterConfigs {
    /// The settings of the merge-change adapter.
    pub merge_change: MergeChangeConfig,
    /// The settings of the chat-completion adapter.
    pub inference_openai: InferenceConfig,
    /// The settings of the static placement adapter.
    pub placement_static: PlacementConfig,
    /// The settings of the optional external coordinator. Without them, the runtime has none.
    pub coordinator: Option<CoordinatorSettings>,
}

/// The settings of the coordinator client, and the name of the secret that holds its request key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorSettings {
    /// Optional pinned reconnect policy.
    pub reconnect_sync: Option<task_runtime_core::coordinator::ReconnectSyncConfig>,
    /// The client settings.
    pub config: CoordinatorConfig,
    /// The name of the secret whose value is the 32-byte Ed25519 request key seed.
    pub credential_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdaptersFile {
    merge_change: MergeChangeFile,
    inference_openai: InferenceFile,
    placement_static: PlacementFile,
    #[serde(default)]
    coordinator: Option<CoordinatorFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoordinatorFile {
    reconnect_sync: Option<task_runtime_core::coordinator::ReconnectSyncConfig>,
    coordinator_id: String,
    origin: String,
    keyid: String,
    timeout_ms: u64,
    credential_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MergeChangeFile {
    origin: String,
    merge_methods: Vec<String>,
    timeout_ms: u64,
    credential_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferenceFile {
    endpoint_ref: String,
    origin: String,
    timeout_ms: u64,
    credential_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlacementFile {
    endpoint_ref: String,
    model_ref: String,
    placement_source_revision: String,
}

/// Reads the adapters file. Every table is required, and an unknown key or table is refused.
///
/// A file that cannot be read is `DEPENDENCY_UNAVAILABLE`. A file that does not parse, or that
/// holds a value that an adapter would refuse, is `INPUT_AMBIGUOUS`.
pub fn load(path: &Path) -> Result<AdapterConfigs, ReasonCode> {
    let text = std::fs::read_to_string(path).map_err(|_| ReasonCode::DependencyUnavailable)?;
    let file: AdaptersFile = toml::from_str(&text).map_err(|_| ReasonCode::InputAmbiguous)?;

    let merge_change = MergeChangeConfig {
        origin: Origin::parse(&file.merge_change.origin)?,
        merge_methods: file.merge_change.merge_methods,
        timeout_ms: file.merge_change.timeout_ms,
        credential_ref: file.merge_change.credential_ref,
    };
    validate_config(&merge_change)?;
    require_credential(&merge_change.credential_ref)?;

    let inference = InferenceConfig {
        endpoint_ref: file.inference_openai.endpoint_ref,
        origin: Origin::parse(&file.inference_openai.origin)?,
        credential_ref: file.inference_openai.credential_ref,
        timeout_ms: file.inference_openai.timeout_ms,
    };
    if !(1..=120_000).contains(&inference.timeout_ms) {
        return Err(ReasonCode::InputAmbiguous);
    }
    require_credential(&inference.credential_ref)?;

    let placement = PlacementConfig {
        endpoint_ref: file.placement_static.endpoint_ref,
        model_ref: file.placement_static.model_ref,
        placement_source_revision: file.placement_static.placement_source_revision,
    };
    // The placement names the endpoint that the completion adapter serves, and every placement
    // field must be a value.
    if placement.endpoint_ref != inference.endpoint_ref
        || placement.endpoint_ref.is_empty()
        || placement.model_ref.is_empty()
        || placement.placement_source_revision.is_empty()
    {
        return Err(ReasonCode::InputAmbiguous);
    }
    let coordinator = match file.coordinator {
        None => None,
        Some(section) => {
            if !valid_coordinator_id(&section.coordinator_id)
                || !(1..=120_000).contains(&section.timeout_ms)
            {
                return Err(ReasonCode::InputAmbiguous);
            }
            let config = CoordinatorConfig {
                coordinator_id: section.coordinator_id,
                origin: Origin::parse(&section.origin)?,
                keyid: section.keyid,
                timeout_ms: section.timeout_ms,
            };
            // The signature parameters check the key identifier and the window, and an unusable
            // key identifier is refused here, not on the first exchange.
            SignatureParams::new(&config.keyid, 0, 1, "0123456789abcdef")?;
            require_credential(&section.credential_ref)?;
            Some(CoordinatorSettings {
                reconnect_sync: section.reconnect_sync,
                config,
                credential_ref: section.credential_ref,
            })
        }
    };
    Ok(AdapterConfigs {
        merge_change,
        inference_openai: inference,
        placement_static: placement,
        coordinator,
    })
}

fn require_credential(reference: &str) -> Result<(), ReasonCode> {
    if valid_reference(reference) {
        Ok(())
    } else {
        Err(ReasonCode::InputAmbiguous)
    }
}
