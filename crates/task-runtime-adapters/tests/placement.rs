//! The static placement: the decision it returns and the core reader that accepts it.

mod support;

use serde_json::json;
use support::{at, id};
use task_runtime_adapters::config::PlacementConfig;
use task_runtime_adapters::reference::placement_static::StaticPlacement;
use task_runtime_adapters::traits::{PlacementAdapter, PlacementRequest};
use task_runtime_core::records::placement_ref::PlacementDecisionRef;
use task_runtime_core::strict_json::{self, StrictMode};

#[tokio::test]
async fn a_static_placement_names_the_configured_endpoint_and_passes_the_core_reader() {
    let placement = StaticPlacement::new(PlacementConfig {
        endpoint_ref: "inference/local-1".to_owned(),
        model_ref: "model/local-1".to_owned(),
        placement_source_revision: "1".to_owned(),
    });
    let now = at("2026-10-12T12:00:00.000+00:00");
    let decision = placement
        .place(PlacementRequest {
            placement_ref_id: id("plc_0123456789abcdef0123456789abcdef"),
            task_id: id("task_0123456789abcdef0123456789abcdef"),
            action_or_inference_id: id("act_0123456789abcdef0123456789abcdef"),
            now,
        })
        .await
        .expect("the static placement decides");

    assert_eq!(
        decision.placement_ref_id.as_str(),
        "plc_0123456789abcdef0123456789abcdef"
    );
    assert_eq!(decision.placement_source, "static");
    assert_eq!(decision.placement_source_revision, "1");
    assert_eq!(decision.policy_ref, "static");
    assert_eq!(decision.decision_ref, "static/1");
    assert_eq!(decision.endpoint_ref, "inference/local-1");
    assert_eq!(decision.model_ref.as_deref(), Some("model/local-1"));
    assert_eq!(decision.quality_ref, None);
    assert_eq!(decision.economics_ref, None);
    assert_eq!(decision.actual_usage_ref, None);
    assert_eq!(decision.estimate.as_value(), &json!({}));
    assert_eq!(decision.created_at, now);

    let encoded = strict_json::to_vec(&decision);
    let decoded: PlacementDecisionRef = strict_json::from_slice(&encoded, StrictMode::NoFloats)
        .expect("the core reader accepts the record");
    assert_eq!(decoded, decision);
}
