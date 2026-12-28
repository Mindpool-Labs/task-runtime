//! Credential-free resolution for actions dispatched by the local broker.
use crate::{
    capabilities::{Capabilities, Capability},
    traits::{ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret},
};
use async_trait::async_trait;
use serde_json::Value;
use task_runtime_core::{
    canonical,
    ids::Id,
    motion::*,
    reason::ReasonCode,
    schema::SchemaVersion,
    strict_json::{from_slice, StrictMode},
};
macro_rules! adapter {
    ($adapter:ident,$id:expr,$action:ty,$method:literal) => {
        #[doc=concat!("Local resolver for ",$method,".")]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $adapter;
        #[async_trait]
        impl ActionAdapter for $adapter {
            fn id(&self) -> &str {
                $id
            }
            fn version(&self) -> &str {
                "1"
            }
            fn capabilities(&self) -> Capabilities {
                Capabilities::of(&[Capability::ActionResolve, Capability::ActionDispatch])
            }
            fn broker_managed_credentials(&self) -> bool {
                true
            }
            fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
                let action: $action = from_slice(&canonical::bytes(raw)?, StrictMode::NoFloats)?;
                action.validate()?;
                Ok(ResolvedAction {
                    method: $method.into(),
                    normalized_target: action.normalized_target(),
                    parameters: raw.as_object().ok_or(ReasonCode::InputAmbiguous)?.clone(),
                    display_safe: true,
                    action_schema_version: SchemaVersion { major: 1, minor: 0 },
                })
            }
            async fn dispatch(
                &self,
                _: &ResolvedAction,
                _: &Id,
                _: &Id,
                _: &Secret,
            ) -> Result<DispatchResult, DispatchError> {
                Err(DispatchError::NotSent(ReasonCode::PreDispatchCheckDenied))
            }
        }
    };
}
adapter!(
    EdgeObserveAdapter,
    EDGE_OBSERVE_ADAPTER,
    EdgeObserveActionV1,
    "edge_observe.record_observation"
);
adapter!(
    MotionEnvelopeAdapter,
    EDGE_MOTION_ADAPTER,
    MotionEnvelopeActionV1,
    "motion_envelope.patrol_velocity_envelope"
);
