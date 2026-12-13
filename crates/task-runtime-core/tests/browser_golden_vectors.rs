// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Cross-repository golden vector parity tests pinning `task-runtime-core`
//! verbatim to `ne-protocol`'s canonical browser tool classification, RFC 3986
//! path normalization, and versioned V1 held-request mutation commitment.

use task_runtime_core::browser_authority::{
    classify_canonical_browser_tool, compute_mutation_commitment_v1_hex, normalize_canonical_path,
    CanonicalBrowserToolClass, MutationCommitmentInputV1,
};

#[test]
fn golden_v1_mutation_commitment_matches_ne_protocol_verbatim() {
    let input = MutationCommitmentInputV1 {
        workspace_id: "ws-01".to_owned(),
        enclave_id: "enc-01".to_owned(),
        capture_id: "cap_0123456789abcdef0123456789abcdef".to_owned(),
        expires_at_unix: 1_800_000_060,
        method: "POST".to_owned(),
        canonical_origin: "https://tickets.example.gov".to_owned(),
        exact_canonical_path: "/api/v1/tickets/close".to_owned(),
        canonical_query_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_owned(),
        content_type: "application/json".to_owned(),
        allowlisted_headers_sha256: "11".repeat(32),
        selected_credential_id: Some("portal-oidc".to_owned()),
        body_sha256: "22".repeat(32),
        verified_upload_part_sha256: None,
    };

    let digest = compute_mutation_commitment_v1_hex(&input).expect("golden commitment computes");
    assert_eq!(
        digest, "269afa179fb699e5a04e6d008d93cbc74cde33882bdd64769711b3df184b82b5",
        "must match ne-protocol::browser_tool::compute_mutation_commitment_v1_hex byte-for-byte"
    );
}

#[test]
fn golden_all_nine_canonical_browser_tools_match_static_classes() {
    let expected = [
        ("browser_navigate", CanonicalBrowserToolClass::Read),
        ("browser_snapshot", CanonicalBrowserToolClass::Read),
        ("browser_screenshot", CanonicalBrowserToolClass::Read),
        ("browser_scroll", CanonicalBrowserToolClass::Read),
        ("browser_wait", CanonicalBrowserToolClass::Read),
        ("browser_click", CanonicalBrowserToolClass::Read),
        ("browser_fill", CanonicalBrowserToolClass::Read),
        (
            "browser_submit",
            CanonicalBrowserToolClass::MutatingSideEffect,
        ),
        (
            "browser_upload",
            CanonicalBrowserToolClass::MutatingSideEffect,
        ),
    ];
    for (tool, class) in expected {
        assert_eq!(classify_canonical_browser_tool(tool), Some(class));
    }
    assert_eq!(classify_canonical_browser_tool("browser_download"), None);
}

#[test]
fn golden_canonical_path_normalizer_matches_ne_protocol() {
    assert_eq!(
        normalize_canonical_path("/api/v1/tickets/close").expect("canonical"),
        "/api/v1/tickets/close"
    );
    for bad in [
        "/api/../secret",
        "/api/./secret",
        "/api/v1;jsessionid=1",
        "/api/%2fsecret",
        "/api/%252fsecret",
        "/api//double",
        "/api/%00null",
    ] {
        assert!(
            normalize_canonical_path(bad).is_err(),
            "ambiguous path {bad} must fail closed"
        );
    }
}
