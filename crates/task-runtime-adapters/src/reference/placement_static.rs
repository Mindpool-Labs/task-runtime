//! The static placement: every decision names the one endpoint and model in the configuration.

use crate::capabilities::{Capabilities, Capability};
use crate::config::PlacementConfig;
use crate::traits::{PlacementAdapter, PlacementRequest};
use async_trait::async_trait;
use serde_json::json;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::BoundedValue;
use task_runtime_core::schema::SchemaVersion;

/// A placement adapter that returns one fixed decision for every request.
pub struct StaticPlacement {
    config: PlacementConfig,
}

impl StaticPlacement {
    /// Builds the adapter from its configuration.
    pub fn new(config: PlacementConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl PlacementAdapter for StaticPlacement {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::PlacementDecide])
    }

    async fn place(&self, req: PlacementRequest) -> Result<PlacementDecisionRef, ReasonCode> {
        let revision = &self.config.placement_source_revision;
        Ok(PlacementDecisionRef {
            schema_version: SchemaVersion { major: 1, minor: 0 },
            placement_ref_id: req.placement_ref_id,
            task_id: req.task_id,
            action_or_inference_id: req.action_or_inference_id,
            placement_source: "static".to_owned(),
            placement_source_revision: revision.clone(),
            policy_ref: "static".to_owned(),
            decision_ref: format!("static/{revision}"),
            endpoint_ref: self.config.endpoint_ref.clone(),
            model_ref: Some(self.config.model_ref.clone()),
            quality_ref: None,
            economics_ref: None,
            estimate: BoundedValue::new(json!({}))?,
            actual_usage_ref: None,
            created_at: req.now,
        })
    }
}
