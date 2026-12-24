use task_runtime_core::mcp::arguments;
#[test]
fn canonical_arguments() {
    assert_eq!(arguments(None).unwrap(), b"{}");
    assert_eq!(
        arguments(Some(br#"{"z":9007199254740991,"a":"\u00e9"}"#)).unwrap(),
        "{\"a\":\"é\",\"z\":9007199254740991}".as_bytes()
    );
    for value in [
        "null",
        "[]",
        r#"{"a":1,"a":2}"#,
        r#"{"a":-0}"#,
        r#"{"a":1e0}"#,
        r#"{"a":1.0}"#,
        r#"{"a":-9007199254740992}"#,
    ] {
        assert!(arguments(Some(value.as_bytes())).is_err(), "{value}");
    }
    for n in [31, 32] {
        let s = format!("{{\"a\":{}0{}}}", "[".repeat(n), "]".repeat(n));
        assert_eq!(arguments(Some(s.as_bytes())).is_ok(), n == 31);
    }
}

#[test]
fn binding_golden_vector() {
    let b:task_runtime_core::mcp::CallBinding=serde_json::from_str(r#"{
  "domain": "task-runtime.mcp-call.v1",
  "grant_version": "2.0",
  "grant_id": "grt_11111111111111111111111111111111",
  "grant_digest": "sha-256:2222222222222222222222222222222222222222222222222222222222222222",
  "org_id": "org_33333333333333333333333333333333",
  "task_id": "task_44444444444444444444444444444444",
  "run_epoch": 1,
  "caller": "local:issuer",
  "destination_service": "forge",
  "tool_name": "edit",
  "operation": "edit",
  "normalized_target": "mcp:v1:forge:edit:*",
  "endpoint_url": "https://api.example.com/mcp",
  "credential_ref": null,
  "catalog_sha256": "sha-256:5555555555555555555555555555555555555555555555555555555555555555",
  "tool_descriptor_sha256": "sha-256:6666666666666666666666666666666666666666666666666666666666666666",
  "args_sha256": "sha-256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
  "approval_nonce": "7777777777777777777777777777777777777777777777777777777777777777"
}"#).unwrap();
    assert_eq!(
        b.digest().unwrap().to_string(),
        "sha-256:3bf8ffed90a3ded4d12d7b330017e1b2fcf2f95b215e7ece030bd84c0d5d56bf"
    );
}
#[test]
fn local_frames_check_the_original_argument_span() {
    use task_runtime_core::local_api::{decode_request, Call};
    let make = |args: &str| {
        format!(
            r#"{{"v":1,"id":"1","method":"mcp.call","params":{{"service":"s","tool":"t","mcp_channel_handle":"h"{args}}}}}"#
        )
    };
    let frame = decode_request(make("").as_bytes()).unwrap();
    let Call::McpCall(p) = Call::from_frame(&frame).unwrap() else {
        panic!()
    };
    assert_eq!(p.arguments, serde_json::json!({}));
    decode_request(make(r#","argum\u0065nts":{"nested":[",}",{}]}"#).as_bytes()).unwrap();
    for args in [
        r#","arguments":null"#.to_owned(),
        r#","arguments":{"x":-0}"#.into(),
        r#","arguments":{"x":1,"x":2}"#.into(),
        format!(r#","arguments":{{{}}}"#, " ".repeat(256 * 1024)),
    ] {
        assert!(decode_request(make(&args).as_bytes()).is_err())
    }
}

#[test]
fn fractional_results_round_trip_only_on_the_response_path() {
    use task_runtime_core::local_api::{
        decode_request, decode_response, encode_line, ResponseFrame,
    };
    let frame = ResponseFrame::success(
        "1".into(),
        serde_json::json!({"content":[],"structuredContent":{"score":0.5}}),
    );
    let bytes = encode_line(&frame).unwrap();
    assert_eq!(
        encode_line(&decode_response(&bytes).unwrap()).unwrap(),
        bytes
    );
    assert!(decode_request(
        br#"{"v":1,"id":"1","method":"mcp.call","params":{"arguments":{"score":0.5}}}"#
    )
    .is_err());
}
