//! Object safety, capability refusal, the origin rule, and credential redaction.

mod support;

use support::{OPERATION, ORIGIN, TOKEN};
use task_runtime_adapters::capabilities::{Capabilities, Capability};
use task_runtime_adapters::traits::{
    ActionAdapter, Channel, ExecutionProfileSource, IdentitySource, InferenceAdapter,
    LifecycleStatus, PlacementAdapter, PolicySource, RevocationSource, Secret, SecretSource,
    TargetStatus, TrustedTime, WorkspaceAdapter, WorkspaceHandle,
};
use task_runtime_adapters::transport::{HttpMethod, HttpRequest, HttpTransport, Origin};
use task_runtime_core::reason::ReasonCode;

fn assert_send_sync<T: ?Sized + Send + Sync>() {}

fn assert_send<T: ?Sized + Send>() {}

#[test]
fn every_adapter_trait_is_object_safe() {
    let _: Option<Box<dyn IdentitySource>> = None;
    let _: Option<Box<dyn PolicySource>> = None;
    let _: Option<Box<dyn RevocationSource>> = None;
    let _: Option<Box<dyn SecretSource>> = None;
    let _: Option<Box<dyn ExecutionProfileSource>> = None;
    let _: Option<Box<dyn LifecycleStatus>> = None;
    let _: Option<Box<dyn TrustedTime>> = None;
    let _: Option<Box<dyn Channel>> = None;
    let _: Option<Box<dyn WorkspaceHandle>> = None;
    let _: Option<Box<dyn WorkspaceAdapter>> = None;
    let _: Option<Box<dyn PlacementAdapter>> = None;
    let _: Option<Box<dyn InferenceAdapter>> = None;
    let _: Option<Box<dyn ActionAdapter>> = None;
    let _: Option<Box<dyn TargetStatus>> = None;
    let _: Option<Box<dyn HttpTransport>> = None;

    assert_send_sync::<dyn IdentitySource>();
    assert_send_sync::<dyn PolicySource>();
    assert_send_sync::<dyn RevocationSource>();
    assert_send_sync::<dyn SecretSource>();
    assert_send_sync::<dyn ExecutionProfileSource>();
    assert_send_sync::<dyn LifecycleStatus>();
    assert_send_sync::<dyn TrustedTime>();
    assert_send_sync::<dyn WorkspaceAdapter>();
    assert_send_sync::<dyn PlacementAdapter>();
    assert_send_sync::<dyn InferenceAdapter>();
    assert_send_sync::<dyn ActionAdapter>();
    assert_send_sync::<dyn TargetStatus>();
    assert_send_sync::<dyn HttpTransport>();
    assert_send::<dyn Channel>();
    assert_send::<dyn WorkspaceHandle>();
}

#[test]
fn a_missing_capability_is_dependency_unavailable() {
    let caps = Capabilities::of(&[Capability::RoleMap]);
    assert!(caps.has(Capability::RoleMap));
    assert!(!caps.has(Capability::PolicyCurrent));
    assert_eq!(caps.require(Capability::RoleMap), Ok(()));
    assert_eq!(
        caps.require(Capability::PolicyCurrent),
        Err(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(
        Capabilities::none().require(Capability::ActionDispatch),
        Err(ReasonCode::DependencyUnavailable)
    );
}

#[test]
fn an_origin_is_one_https_host_and_nothing_else() {
    for accepted in [
        "https://changes.example.com",
        "https://changes.example.com:443",
    ] {
        let origin = Origin::parse(accepted).unwrap_or_else(|error| {
            panic!("{accepted} should parse, got {error:?}");
        });
        assert_eq!(origin.as_str(), ORIGIN);
        assert_eq!(origin.host(), "changes.example.com");
    }
    let refused = [
        "http://changes.example.com",
        "https://192.0.2.10",
        "https://[::1]",
        "https://changes.example.com:8443",
        "https://changes.example.com/",
        "https://changes.example.com/path",
        "https://changes.example.com?query=1",
        "https://changes.example.com#fragment",
        "https://user@changes.example.com",
        "https://Changes.example.com",
        "https://changes.example.com ",
        "https://changes.example.com:",
        "https://changes.example.com:443/",
        "https://changes.example.com.",
        "https://changes..example.com",
        "https://-changes.example.com",
        "https://changes.example.1",
        "https://example.0x7f",
        "https://a.123",
        "https://0x7f000001",
        "https://",
        "changes.example.com",
    ];
    for text in refused {
        assert_eq!(
            Origin::parse(text).err(),
            Some(ReasonCode::InputAmbiguous),
            "{text} must be refused"
        );
    }
}

#[test]
fn the_credential_never_appears_in_debug_output() {
    let secret = Secret::new(TOKEN.as_bytes().to_vec());
    assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
    assert_eq!(secret.expose(), TOKEN.as_bytes());

    let other = "other-credential-value";
    let request = HttpRequest::new(
        HttpMethod::Post,
        Origin::parse(ORIGIN).expect("fixture origin is valid"),
        "/repos/group/project/changes/42/merge".to_owned(),
        None,
        10_000,
        65_536,
    )
    .with_authorization(Secret::new(TOKEN.as_bytes().to_vec()))
    .with_header("Idempotency-Key", OPERATION)
    .expect("a header that is not authorization is accepted");
    let text = format!("{request:?}");
    assert!(!text.contains(TOKEN), "credential leaked: {text}");
    assert!(!text.contains(other), "credential leaked: {text}");
    assert!(text.contains("authorization: Some(<redacted>)"), "{text}");
    assert!(text.contains(OPERATION), "other headers stay visible");

    for name in ["Authorization", "authorization", "AUTHORIZATION"] {
        let refused = HttpRequest::new(
            HttpMethod::Get,
            Origin::parse(ORIGIN).expect("fixture origin is valid"),
            "/x".to_owned(),
            None,
            1,
            1,
        )
        .with_header(name, other);
        assert_eq!(
            refused.err(),
            Some(ReasonCode::InputAmbiguous),
            "{name} must not enter the header list"
        );
    }
}
