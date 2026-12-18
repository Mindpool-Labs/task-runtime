//! The static placement: every decision names the one endpoint and model in the configuration.

use crate::capabilities::{Capabilities, Capability};
use crate::config::PlacementConfig;
use crate::traits::{PlacementAdapter, PlacementRequest, SupplyTier};
use async_trait::async_trait;
use serde_json::json;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::records::BoundedValue;
use task_runtime_core::schema::SchemaVersion;

/// A placement adapter that returns one fixed decision for every request.
pub struct StaticPlacement {
    config: PlacementConfig,
    tier: SupplyTier,
}

impl StaticPlacement {
    /// Builds the adapter from its configuration.
    pub fn new(config: PlacementConfig) -> Self {
        Self {
            config,
            tier: SupplyTier::External,
        }
    }
    /// Registers a configured pair whose local ownership the host has verified.
    pub fn verified_owned(config: PlacementConfig) -> Self {
        Self {
            config,
            tier: SupplyTier::Owned,
        }
    }
}

#[async_trait]
impl PlacementAdapter for StaticPlacement {
    fn supply_tier(&self, endpoint: &str, model: &str) -> Option<SupplyTier> {
        (endpoint == self.config.endpoint_ref && model == self.config.model_ref)
            .then_some(self.tier)
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::PlacementDecide])
    }

    async fn feasible(
        &self,
        req: PlacementRequest,
    ) -> Result<Vec<PlacementDecisionRef>, ReasonCode> {
        Ok(vec![self.place(req).await?])
    }
    async fn place_v2(
        &self,
        req: PlacementRequest,
        bounds: crate::traits::PlacementV2,
    ) -> Result<PlacementDecisionRef, ReasonCode> {
        if bounds.schema_version != 2 || !bounds.endpoints.contains(&self.config.endpoint_ref) {
            return Err(ReasonCode::AuthRoleDenied);
        }
        let mut result = self.place(req).await?;
        result.decision_ref = format!(
            "static/{}/{}",
            self.config.placement_source_revision, bounds.prefix_epoch
        );
        Ok(result)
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
            estimate: BoundedValue::new(match self.tier {
                SupplyTier::Owned => json!({"tier":"owned"}),
                SupplyTier::External => json!({}),
            })?,
            actual_usage_ref: None,
            created_at: req.now,
        })
    }
}
