//! The local stand-ins for the change target and the chat-completion endpoint.
//!
//! The handler tests run without a socket. The tests named `socket_*` start the binaries on
//! `127.0.0.1` and are ignored by default, as in the rest of the workspace; run them with
//! `cargo test -p task-runtime-conformance --test fake_servers -- --ignored socket_`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use task_runtime_conformance::fake_inference::{self, FakeInference};
use task_runtime_conformance::fake_target::{self, FakeTarget, Fault};
use task_runtime_conformance::http::{loopback_address, parse_request, ReadError, Request};

const TOKEN: &str = "stand-in-token";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";
const MERGE: &str = "/repos/group/project/changes/42/merge";

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

fn merge_body(operation: &str, head: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "head_revision": head,
        "merge_method": "merge",
        "operation_id": operation,
    }))
    .expect("the body serializes")
}

fn merge(target: &FakeTarget, operation: &str, attempt: &str, head: &str) -> (u16, Value) {
    let auth = bearer();
    let body = merge_body(operation, head);
    let response = target.handle(&Request::new(
        "POST",
        MERGE,
        &[
            ("Authorization", auth.as_str()),
            ("Idempotency-Key", operation),
            ("Attempt-Id", attempt),
            ("Content-Type", "application/json"),
        ],
        &body,
    ));
    (response.status, response.body_json())
}

fn status(target: &FakeTarget, operation: &str, attempt: &str) -> (u16, Value) {
    let auth = bearer();
    let response = target.handle(&Request::new(
        "GET",
        &format!("{MERGE}/{operation}/attempts/{attempt}"),
        &[("Authorization", auth.as_str())],
        b"",
    ));
    (response.status, response.body_json())
}

#[test]
fn a_merge_takes_effect_once_and_later_attempts_get_the_first_answer() {
    let target = FakeTarget::new(TOKEN);
    let (code, first) = merge(&target, "op-1", "att-1", HEAD);
    assert_eq!(code, 200);
    assert_eq!(first["merged"], json!(true));
    assert_eq!(first["head_revision"], json!(HEAD));
    let revision = first["merge_revision"].as_str().expect("a merge revision");
    assert!(revision.len() == 40 && revision.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(target.effects(), 1);

    let (code, again) = merge(&target, "op-1", "att-2", HEAD);
    assert_eq!(
        (code, &again),
        (200, &first),
        "duty 3: the first answer again"
    );
    assert_eq!(target.effects(), 1);
    assert_eq!(target.attempts(), 2, "duty 1: every attempt is recorded");
    assert_eq!(
        status(&target, "op-1", "att-2"),
        (
            200,
            json!({"operation": "merged", "head_revision": HEAD, "merge_revision": revision})
        )
    );
}

#[test]
fn a_status_query_closes_an_attempt_whose_request_has_not_arrived() {
    let target = FakeTarget::new(TOKEN);
    assert_eq!(
        status(&target, "op-2", "att-1"),
        (200, json!({"operation": "unknown", "closed": true})),
        "duty 2"
    );
    let (code, body) = merge(&target, "op-2", "att-1", HEAD);
    assert_eq!(
        (code, body["reason"].clone()),
        (403, json!("attempt_closed"))
    );
    assert_eq!(target.effects(), 0);
    let (code, _) = merge(&target, "op-2", "att-2", HEAD);
    assert_eq!(code, 200, "another attempt of the operation may still run");
    assert_eq!(target.effects(), 1);
}

#[test]
fn an_attempt_with_another_request_for_the_operation_is_refused() {
    let target = FakeTarget::new(TOKEN);
    assert_eq!(merge(&target, "op-3", "att-1", HEAD).0, 200);
    let (code, body) = merge(&target, "op-3", "att-2", OTHER_HEAD);
    assert_eq!(
        (code, body["reason"].clone()),
        (422, json!("operation_mismatch")),
        "duty 4"
    );
    assert_eq!(
        status(&target, "op-3", "att-2"),
        (
            200,
            json!({"operation": "rejected", "reason": "operation_mismatch"})
        )
    );
    let (code, _) = merge(&target, "op-3", "att-2", HEAD);
    assert_eq!(code, 422, "a refused attempt stays refused");
    assert_eq!(target.effects(), 1);
}

#[test]
fn each_fault_gives_its_status_and_no_effect() {
    let target = FakeTarget::new(TOKEN);
    target.set_fault(Some(Fault::HeadMoved));
    let (code, body) = merge(&target, "op-4", "att-1", HEAD);
    assert_eq!((code, body["reason"].clone()), (409, json!("head_moved")));
    assert_eq!(
        status(&target, "op-4", "att-1"),
        (
            200,
            json!({"operation": "rejected", "reason": "head_moved"})
        )
    );

    target.set_fault(Some(Fault::AlreadyMerged));
    let (code, body) = merge(&target, "op-5", "att-1", HEAD);
    assert_eq!(
        (code, body["reason"].clone()),
        (405, json!("already_merged"))
    );
    assert_eq!(body["head_revision"], json!(HEAD));

    target.set_fault(Some(Fault::ServerError));
    assert_eq!(merge(&target, "op-6", "att-1", HEAD).0, 500);
    assert_eq!(target.effects(), 0);
    target.set_fault(None);
    assert_eq!(
        merge(&target, "op-6", "att-2", HEAD).0,
        200,
        "a server error leaves no answer"
    );
    assert_eq!(target.effects(), 1);

    assert_eq!(Fault::parse("head_moved"), Some(Fault::HeadMoved));
    assert_eq!(Fault::parse("already_merged"), Some(Fault::AlreadyMerged));
    assert_eq!(Fault::parse("server_error"), Some(Fault::ServerError));
    assert_eq!(Fault::parse("timeout"), None);
}

#[test]
fn the_bearer_the_headers_and_the_body_cap_are_enforced_before_any_effect() {
    let target = FakeTarget::new(TOKEN);
    let body = merge_body("op-7", HEAD);
    let auth = bearer();
    let headers = |attempt: &'static str| -> Vec<(&'static str, String)> {
        vec![
            ("Authorization", auth.clone()),
            ("Idempotency-Key", "op-7".to_owned()),
            ("Attempt-Id", attempt.to_owned()),
            ("Content-Type", "application/json".to_owned()),
        ]
    };
    let without = |attempt: &'static str, name: &str| -> Vec<(&'static str, String)> {
        headers(attempt)
            .into_iter()
            .filter(|(header, _)| *header != name)
            .collect()
    };
    let send = |sent: &[(&'static str, String)], body: &[u8]| {
        let borrowed: Vec<(&str, &str)> = sent
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        target
            .handle(&Request::new("POST", MERGE, &borrowed, body))
            .status
    };
    assert_eq!(send(&without("att-1", "Authorization"), &body), 401);
    let mut wrong = without("att-1", "Authorization");
    wrong.push(("Authorization", "Bearer another-token".to_owned()));
    assert_eq!(send(&wrong, &body), 401);
    let mut basic = without("att-1", "Authorization");
    basic.push(("Authorization", "Basic c3RhbmQtaW4tdG9rZW4=".to_owned()));
    assert_eq!(send(&basic, &body), 401);
    let mut twice = headers("att-1");
    twice.push(("authorization", auth.clone()));
    assert_eq!(send(&twice, &body), 401, "a repeated header is refused");
    assert_eq!(send(&without("att-1", "Idempotency-Key"), &body), 400);
    assert_eq!(send(&without("att-1", "Attempt-Id"), &body), 400);
    let mut text = without("att-2", "Content-Type");
    text.push(("Content-Type", "text/plain".to_owned()));
    assert_eq!(send(&text, &body), 400);
    assert_eq!(send(&headers("att-3"), b"{\"head_revision\":1}"), 400);
    assert_eq!(
        send(&headers("att-4"), &merge_body("op-other", HEAD)),
        400,
        "the body names the key"
    );
    assert_eq!(
        send(
            &headers("att-5"),
            &vec![b' '; fake_target::MAX_BODY_BYTES + 1]
        ),
        413
    );
    assert_eq!(target.effects(), 0);
    assert_eq!(
        target
            .handle(&Request::new(
                "GET",
                "/elsewhere",
                &[("Authorization", auth.as_str())],
                b""
            ))
            .status,
        404
    );
    assert_eq!(
        send(&headers("att-2"), &body),
        400,
        "a refused attempt keeps its first refusal"
    );
    assert_eq!(send(&headers("att-1"), &body), 200);
    assert_eq!(target.effects(), 1);
}

#[test]
fn a_later_request_cannot_replace_the_outcome_of_an_attempt_that_merged() {
    let target = FakeTarget::new(TOKEN);
    let (code, first) = merge(&target, "op-10", "att-1", HEAD);
    assert_eq!(code, 200);
    let revision = first["merge_revision"].clone();
    let (code, body) = merge(&target, "op-10", "att-1", OTHER_HEAD);
    assert_eq!(
        (code, body["reason"].clone()),
        (422, json!("operation_mismatch"))
    );
    assert_eq!(
        status(&target, "op-10", "att-1"),
        (
            200,
            json!({"operation": "merged", "head_revision": HEAD, "merge_revision": revision})
        ),
        "the status of the attempt that merged still says merged"
    );
    assert_eq!(target.effects(), 1);
    let (code, again) = merge(&target, "op-10", "att-1", HEAD);
    assert_eq!((code, again), (200, first));
    assert_eq!(target.effects(), 1);
}

#[test]
fn an_identified_request_refused_before_binding_is_recorded() {
    let target = FakeTarget::new(TOKEN);
    let auth = bearer();
    let send = |attempt: &str, content_type: &str, body: &[u8]| {
        let response = target.handle(&Request::new(
            "POST",
            MERGE,
            &[
                ("Authorization", auth.as_str()),
                ("Idempotency-Key", "op-11"),
                ("Attempt-Id", attempt),
                ("Content-Type", content_type),
            ],
            body,
        ));
        (response.status, response.body_json()["reason"].clone())
    };
    let body = merge_body("op-11", HEAD);
    let oversized = vec![b' '; fake_target::MAX_BODY_BYTES + 1];
    for (attempt, content_type, sent, code, reason) in [
        ("att-1", "text/plain", body.as_slice(), 400, "content_type"),
        (
            "att-2",
            "application/json",
            oversized.as_slice(),
            413,
            "body_too_large",
        ),
        (
            "att-3",
            "application/json",
            b"{}".as_slice(),
            400,
            "malformed_body",
        ),
    ] {
        assert_eq!(send(attempt, content_type, sent), (code, json!(reason)));
        assert_eq!(
            status(&target, "op-11", attempt),
            (200, json!({"operation": "rejected", "reason": reason})),
            "{attempt} is recorded as refused, not as unknown"
        );
    }
    assert_eq!(target.effects(), 0);

    // A prior outcome and a fence are kept.
    assert_eq!(send("att-4", "application/json", &body).0, 200);
    assert_eq!(
        send("att-4", "text/plain", &body),
        (400, json!("content_type"))
    );
    assert_eq!(
        status(&target, "op-11", "att-4").1["operation"],
        json!("merged")
    );
    assert_eq!(
        status(&target, "op-11", "att-5"),
        (200, json!({"operation": "unknown", "closed": true}))
    );
    assert_eq!(
        send("att-5", "text/plain", &body),
        (403, json!("attempt_closed"))
    );
    assert_eq!(
        status(&target, "op-11", "att-5"),
        (200, json!({"operation": "unknown", "closed": true}))
    );
    assert_eq!(target.effects(), 1);
}

#[test]
fn a_server_error_fault_applies_only_to_the_attempt_that_creates_the_operation() {
    let target = FakeTarget::new(TOKEN);
    target.set_fault(Some(Fault::ServerError));
    assert_eq!(merge(&target, "op-12", "att-1", HEAD).0, 500);
    assert_eq!(target.effects(), 0);
    let (code, body) = merge(&target, "op-12", "att-2", OTHER_HEAD);
    assert_eq!(
        (code, body["reason"].clone()),
        (422, json!("operation_mismatch")),
        "a changed binding is still refused"
    );
    let (code, first) = merge(&target, "op-12", "att-3", HEAD);
    assert_eq!(
        code, 200,
        "a matching retry recovers while the fault is set"
    );
    assert_eq!(first["merged"], json!(true));
    assert_eq!(merge(&target, "op-12", "att-4", HEAD), (200, first));
    assert_eq!(target.effects(), 1);
    assert_eq!(
        merge(&target, "op-13", "att-1", HEAD).0,
        500,
        "a new operation still meets the fault"
    );
}

#[test]
fn the_request_reader_refuses_a_body_above_its_cap_and_ambiguous_framing() {
    let head = |extra: &str| {
        format!("POST {MERGE} HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}\r\n").into_bytes()
    };
    let over = head(&format!(
        "Content-Length: {}\r\n",
        fake_target::MAX_BODY_BYTES + 1
    ));
    assert!(matches!(
        parse_request(&over, fake_target::MAX_BODY_BYTES),
        Err(ReadError::BodyTooLarge)
    ));
    assert_eq!(
        ReadError::BodyTooLarge
            .response()
            .map(|response| response.status),
        Some(413)
    );
    let chunked = head("Transfer-Encoding: chunked\r\n");
    assert!(parse_request(&chunked, fake_target::MAX_BODY_BYTES).is_err());
    let doubled = head("Content-Length: 2\r\nContent-Length: 2\r\n");
    assert!(parse_request(&[doubled, b"{}".to_vec()].concat(), 1024).is_err());
    let mut sound = head("Content-Length: 2\r\n");
    sound.extend_from_slice(b"{}");
    let request = parse_request(&sound, 1024).expect("a sound request parses");
    assert_eq!(
        (request.method.as_str(), request.body.as_slice()),
        ("POST", &b"{}"[..])
    );
}

#[test]
fn the_stand_ins_bind_only_to_the_ipv4_loopback_address() {
    assert!(loopback_address("127.0.0.1:0").is_ok());
    for refused in [
        "0.0.0.0:0",
        "10.0.0.1:80",
        "[::1]:80",
        "[::]:80",
        "localhost:80",
        "127.0.0.1",
    ] {
        assert!(loopback_address(refused).is_err(), "{refused}");
    }
}

fn completion(endpoint: &FakeInference, auth: Option<&str>, body: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).expect("the body serializes");
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(value) = auth {
        headers.push(("Authorization", value));
    }
    let response = endpoint.handle(&Request::new(
        "POST",
        fake_inference::PATH,
        &headers,
        &bytes,
    ));
    (response.status, response.body_json())
}

#[test]
fn the_inference_stand_in_checks_its_bearer_and_answers_a_completion() {
    let endpoint = FakeInference::new(TOKEN);
    let auth = bearer();
    let body = json!({
        "model": "model/local-1",
        "messages": [{"role": "user", "content": "hello there"}],
        "max_tokens": 16,
    });
    assert_eq!(completion(&endpoint, None, &body).0, 401);
    assert_eq!(
        completion(&endpoint, Some("Bearer another-token"), &body).0,
        401
    );
    assert_eq!(endpoint.completions(), 0);

    let (code, answer) = completion(&endpoint, Some(&auth), &body);
    assert_eq!(code, 200);
    assert_eq!(
        answer["choices"][0]["message"]["content"],
        json!("conformance completion")
    );
    assert_eq!(answer["choices"][0]["finish_reason"], json!("stop"));
    assert_eq!(answer["usage"]["prompt_tokens"], json!(3));
    assert_eq!(answer["usage"]["completion_tokens"], json!(2));
    assert_eq!(answer["usage"]["total_tokens"], json!(5));
    assert_eq!(answer["model"], json!("model/local-1"));
    assert!(answer["id"]
        .as_str()
        .is_some_and(|id| id.starts_with("chatcmpl-")));

    let mut short = body.clone();
    short["max_tokens"] = json!(1);
    let (_, truncated) = completion(&endpoint, Some(&auth), &short);
    assert_eq!(
        truncated["choices"][0]["message"]["content"],
        json!("conformance")
    );
    assert_eq!(truncated["choices"][0]["finish_reason"], json!("length"));
    assert_eq!(endpoint.completions(), 2);

    let mut extra = body.clone();
    extra["temperature"] = json!(0);
    assert_eq!(completion(&endpoint, Some(&auth), &extra).0, 400);
    let mut empty = body.clone();
    empty["messages"] = json!([]);
    assert_eq!(completion(&endpoint, Some(&auth), &empty).0, 400);
    assert_eq!(
        endpoint
            .handle(&Request::new(
                "POST",
                "/v1/other",
                &[("Authorization", auth.as_str())],
                b"{}"
            ))
            .status,
        404
    );
    assert_eq!(endpoint.completions(), 2);
}

// ---------------------------------------------------------------------------------------------
// The binaries.

fn token_file(dir: &std::path::Path) -> String {
    let path = dir.join("token");
    std::fs::write(&path, format!("{TOKEN}\n")).expect("the token file");
    path.display().to_string()
}

#[test]
fn the_binaries_refuse_a_bind_that_is_not_loopback_and_an_unknown_fault() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token = token_file(dir.path());
    for (binary, extra) in [
        (
            env!("CARGO_BIN_EXE_task-runtime-fake-target"),
            vec!["--bind", "0.0.0.0:0"],
        ),
        (
            env!("CARGO_BIN_EXE_task-runtime-fake-target"),
            vec!["--fault", "timeout"],
        ),
        (
            env!("CARGO_BIN_EXE_task-runtime-fake-inference"),
            vec!["--bind", "10.0.0.1:80"],
        ),
    ] {
        let output = Command::new(binary)
            .args(["--token-file", &token])
            .args(&extra)
            .output()
            .expect("the binary starts");
        assert_eq!(output.status.code(), Some(2), "{binary} {extra:?}");
        assert!(output.stdout.is_empty());
    }
    let missing = dir.path().join("absent").display().to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_task-runtime-fake-target"))
        .args(["--token-file", &missing])
        .output()
        .expect("the binary starts");
    assert_eq!(output.status.code(), Some(2));
}

/// A stand-in process that stops when the test ends.
struct Server {
    child: Child,
    address: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(binary: &str, args: &[&str]) -> Server {
    let mut child = Command::new(binary)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the stand-in starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("the output"))
        .read_line(&mut line)
        .expect("the stand-in prints its address");
    let address = line
        .trim()
        .strip_prefix("listening on http://")
        .expect("the address line")
        .to_owned();
    Server { child, address }
}

fn exchange(address: &str, request: &[u8]) -> (u16, Value) {
    let mut stream = TcpStream::connect(address).expect("the stand-in accepts");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a timeout");
    stream.write_all(request).expect("the request is written");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("the answer is read");
    let text = String::from_utf8(answer).expect("the answer is text");
    let (head, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    let code = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status code");
    (code, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn post(path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut text = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
#[ignore = "binds a loopback socket"]
fn socket_the_target_stand_in_serves_its_duties_over_loopback() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token = token_file(dir.path());
    let server = start(
        env!("CARGO_BIN_EXE_task-runtime-fake-target"),
        &["--token-file", &token],
    );
    let auth = bearer();
    let headers = [
        ("Authorization", auth.as_str()),
        ("Idempotency-Key", "op-1"),
        ("Attempt-Id", "att-1"),
        ("Content-Type", "application/json"),
    ];
    let (code, body) = exchange(
        &server.address,
        &post(MERGE, &headers, &merge_body("op-1", HEAD)),
    );
    assert_eq!((code, body["merged"].clone()), (200, json!(true)));
    let (code, _) = exchange(
        &server.address,
        &post(MERGE, &headers[1..], &merge_body("op-1", HEAD)),
    );
    assert_eq!(code, 401);
    let oversized = format!(
        "POST {MERGE} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
        fake_target::MAX_BODY_BYTES + 1
    );
    assert_eq!(exchange(&server.address, oversized.as_bytes()).0, 413);
    let query = format!(
        "GET {MERGE}/op-1/attempts/att-1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\n\r\n"
    );
    let (code, body) = exchange(&server.address, query.as_bytes());
    assert_eq!((code, body["operation"].clone()), (200, json!("merged")));
}

#[test]
#[ignore = "binds a loopback socket"]
fn socket_the_target_stand_in_injects_its_fault_over_loopback() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token = token_file(dir.path());
    let server = start(
        env!("CARGO_BIN_EXE_task-runtime-fake-target"),
        &["--token-file", &token, "--fault", "head_moved"],
    );
    let auth = bearer();
    let headers = [
        ("Authorization", auth.as_str()),
        ("Idempotency-Key", "op-1"),
        ("Attempt-Id", "att-1"),
        ("Content-Type", "application/json"),
    ];
    let (code, body) = exchange(
        &server.address,
        &post(MERGE, &headers, &merge_body("op-1", HEAD)),
    );
    assert_eq!((code, body["reason"].clone()), (409, json!("head_moved")));
}

#[test]
#[ignore = "binds a loopback socket"]
fn socket_the_inference_stand_in_answers_over_loopback() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token = token_file(dir.path());
    let server = start(
        env!("CARGO_BIN_EXE_task-runtime-fake-inference"),
        &["--token-file", &token],
    );
    let body = serde_json::to_vec(&json!({
        "model": "model/local-1",
        "messages": [{"role": "user", "content": "hello"}],
        "max_tokens": 8,
    }))
    .expect("the body serializes");
    let auth = bearer();
    let headers = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let (code, answer) = exchange(
        &server.address,
        &post(fake_inference::PATH, &headers, &body),
    );
    assert_eq!(code, 200);
    assert_eq!(answer["usage"]["prompt_tokens"], json!(2));
    let (code, _) = exchange(
        &server.address,
        &post(fake_inference::PATH, &headers[1..], &body),
    );
    assert_eq!(code, 401);
}
