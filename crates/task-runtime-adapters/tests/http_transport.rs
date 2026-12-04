//! The public surface of the reference HTTP transport: the address policy, the origin rule, the
//! refusals that happen before any connection, and the credential redaction.

use std::net::IpAddr;
use task_runtime_adapters::reference::http_transport::{destination_refused, RustlsHttpTransport};
use task_runtime_adapters::traits::Secret;
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpTransport, Origin, TransportError,
};
use task_runtime_core::reason::ReasonCode;

fn address(text: &str) -> IpAddr {
    text.parse().expect("the fixture address parses")
}

#[test]
fn the_policy_refuses_every_loopback_private_link_local_and_metadata_address() {
    let refused_v4 = [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "169.254.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "239.255.255.255",
        "255.255.255.255",
        "100.64.0.1",
        "100.127.255.255",
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.9",
        "192.0.0.8",
        "198.18.0.1",
        "240.0.0.1",
    ];
    for text in refused_v4 {
        assert!(destination_refused(address(text)), "{text} must be refused");
    }

    let refused_v6 = [
        "::1",
        "::",
        "fe80::1",
        "febf::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "2001:db8::1",
        "2001::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::127.0.0.1",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
    ];
    for text in refused_v6 {
        assert!(destination_refused(address(text)), "{text} must be refused");
    }
}

#[test]
fn the_policy_refuses_both_ends_of_each_special_purpose_range() {
    let refused = [
        "192.0.0.0",
        "192.0.0.255",
        "192.0.2.0",
        "192.0.2.255",
        "192.88.99.0",
        "192.88.99.255",
        "198.19.255.255",
        "2001::",
        "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:2::",
        "2001:2:0:ffff:ffff:ffff:ffff:ffff",
        "2001:db8::",
        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
        "2002::",
        "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2002:0808:0808::1",
        "3fff::",
        "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
        "::ffff:0.0.0.0",
        "::ffff:255.255.255.255",
        "::ffff:192.0.2.1",
    ];
    for text in refused {
        assert!(destination_refused(address(text)), "{text} must be refused");
    }
}

#[test]
fn the_policy_admits_the_addresses_next_to_each_refused_range() {
    let accepted = [
        "192.0.1.0",
        "192.88.98.255",
        "192.88.100.0",
        "198.20.0.0",
        "198.17.255.255",
        "2001:200::1",
        "2001:db7:ffff::1",
        "2001:ffff:ffff::1",
        "2003::1",
        "3fff:1000::1",
        "::ffff:8.8.8.8",
    ];
    for text in accepted {
        assert!(
            !destination_refused(address(text)),
            "{text} must be accepted"
        );
    }
}

#[test]
fn the_policy_accepts_public_addresses() {
    let accepted = [
        "8.8.8.8",
        "1.1.1.1",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "203.0.114.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2a00:1450::1",
    ];
    for text in accepted {
        assert!(
            !destination_refused(address(text)),
            "{text} must be accepted"
        );
    }
}

#[test]
fn the_origin_rule_accepts_only_https_with_a_plain_host() {
    for text in [
        "https://changes.example.com",
        "https://changes.example.com:443",
        "https://a.b-c.io",
    ] {
        assert!(Origin::parse(text).is_ok(), "{text} must be accepted");
    }
    let refused = [
        "http://changes.example.com",
        "https://changes.example.com:8443",
        "https://changes.example.com/path",
        "https://changes.example.com?query=1",
        "https://user@changes.example.com",
        "https://127.0.0.1",
        "https://0x7f000001",
        "https://Changes.example.com",
        "https://changes example.com",
        "https://",
        "ftp://changes.example.com",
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
fn the_transport_builds_from_the_operating_system_roots() {
    assert!(RustlsHttpTransport::new().is_ok());
}

#[test]
fn the_transport_debug_form_names_no_host_and_no_credential() {
    let rendered = format!("{:?}", RustlsHttpTransport::new().expect("roots load"));

    assert!(!rendered.contains("secret"));
    assert!(!rendered.contains("https://"));
}

#[test]
fn a_request_debug_form_redacts_the_credential() {
    let request = HttpRequest::new(
        HttpMethod::Post,
        Origin::parse("https://changes.example.com").expect("origin"),
        "/x".to_owned(),
        Some(b"{}".to_vec()),
        5_000,
        64,
    )
    .with_authorization(Secret::new(b"very-secret-value".to_vec()));

    let rendered = format!("{request:?}");

    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("very-secret-value"));
}

#[test]
fn a_header_named_authorization_is_refused_in_any_case() {
    for name in ["Authorization", "authorization", "AUTHORIZATION"] {
        let request = HttpRequest::new(
            HttpMethod::Get,
            Origin::parse("https://changes.example.com").expect("origin"),
            "/x".to_owned(),
            None,
            5_000,
            64,
        );
        assert_eq!(
            request.with_header(name, "Bearer x").err(),
            Some(ReasonCode::InputAmbiguous),
            "{name} must be refused"
        );
    }
}

#[tokio::test]
async fn a_loopback_origin_is_refused_before_any_connection() {
    let transport = RustlsHttpTransport::new().expect("roots load");
    let request = HttpRequest::new(
        HttpMethod::Get,
        Origin::parse("https://localhost").expect("origin"),
        "/x".to_owned(),
        None,
        5_000,
        64,
    );

    assert_eq!(
        transport.send(request).await,
        Err(TransportError::Transport)
    );
}

#[tokio::test]
async fn a_request_that_cannot_be_framed_is_refused_before_any_name_lookup() {
    let transport = RustlsHttpTransport::new().expect("roots load");
    let get_with_body = HttpRequest::new(
        HttpMethod::Get,
        Origin::parse("https://changes.example.com").expect("origin"),
        "/x".to_owned(),
        Some(b"no".to_vec()),
        5_000,
        64,
    );
    let injected = HttpRequest::new(
        HttpMethod::Get,
        Origin::parse("https://changes.example.com").expect("origin"),
        "/x".to_owned(),
        None,
        5_000,
        64,
    )
    .with_header("X-Ok", "a\r\nInjected: yes")
    .expect("the name is allowed");

    assert_eq!(
        transport.send(get_with_body).await,
        Err(TransportError::Transport)
    );
    assert_eq!(
        transport.send(injected).await,
        Err(TransportError::Transport)
    );
}

#[tokio::test]
async fn a_zero_timeout_is_refused_before_any_connection() {
    let transport = RustlsHttpTransport::new().expect("roots load");
    let request = HttpRequest::new(
        HttpMethod::Get,
        Origin::parse("https://changes.example.com").expect("origin"),
        "/x".to_owned(),
        None,
        0,
        64,
    );

    assert_eq!(
        transport.send(request).await,
        Err(TransportError::Transport)
    );
}
