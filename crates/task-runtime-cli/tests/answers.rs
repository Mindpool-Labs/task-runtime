//! The command line against a fake daemon on one end of a kernel socket pair: the answer checks,
//! the peer user check, the local input checks, and the escaping of untrusted text.

use clap::Parser;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::thread::JoinHandle;
use task_runtime_cli::args::Cli;
use task_runtime_cli::client::kernel_users;
use task_runtime_cli::commands::{run, EXIT_REFUSED, EXIT_UNREACHABLE, EXIT_USAGE};
use task_runtime_core::local_api::MAX_FRAME_BYTES;

struct Ran {
    status: u8,
    out: String,
    err: String,
    /// The request line that the fake daemon read, if any.
    request: Option<String>,
}

/// Serves one answer on a socket pair. `answer` builds the answer line from the request id.
fn fake_daemon(server: UnixStream, answer: fn(&str) -> String) -> JoinHandle<Option<String>> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(server.try_clone().ok()?);
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let request: serde_json::Value = serde_json::from_str(&line).ok()?;
        let id = request["id"].as_str().unwrap_or_default().to_owned();
        let mut server = server;
        let _ = server.write_all(answer(&id).as_bytes());
        Some(line)
    })
}

fn cli_with(list: &[&str], answer: fn(&str) -> String) -> Ran {
    let (client, server) = UnixStream::pair().expect("a socket pair");
    let daemon = fake_daemon(server, answer);
    let mut full = vec!["task-runtime".to_owned()];
    full.extend(list.iter().map(|item| (*item).to_owned()));
    let cli = Cli::try_parse_from(full).expect("the command line parses");
    let slot = Mutex::new(Some(client));
    let connect = |_: &std::path::Path| -> std::io::Result<UnixStream> {
        slot.lock()
            .expect("the slot")
            .take()
            .ok_or_else(|| std::io::Error::other("one connection per run"))
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = run(cli, &connect, &mut out, &mut err);
    drop(slot);
    Ran {
        status,
        out: String::from_utf8(out).expect("text"),
        err: String::from_utf8(err).expect("text"),
        request: daemon.join().expect("the fake daemon ends"),
    }
}

#[test]
fn a_malformed_answer_exits_with_three() {
    let answers: [fn(&str) -> String; 6] = [
        |id| format!("{{\"v\":1,\"id\":\"{id}\",\"ok\":true}}\n"),
        |id| format!("{{\"v\":2,\"id\":\"{id}\",\"ok\":true,\"result\":{{}}}}\n"),
        |_| "{\"v\":1,\"id\":\"other\",\"ok\":true,\"result\":{}}\n".to_owned(),
        |_| "{\"v\":1,\"id\":null,\"ok\":true,\"result\":{}}\n".to_owned(),
        |id| format!("{{\"v\":1,\"id\":\"{id}\",\"ok\":false}}\n"),
        |id| {
            format!(
                "{{\"v\":1,\"id\":\"{id}\",\"ok\":true,\"result\":{{}},\"error\":{{\"reason_code\":\"X\",\"message\":\"m\",\"correlation_id\":\"c\",\"state\":null,\"state_version\":null,\"retryable\":false,\"retry_condition\":\"none\"}}}}\n"
            )
        },
    ];
    for answer in answers {
        let ran = cli_with(&["health"], answer);
        assert_eq!(ran.status, EXIT_UNREACHABLE, "{} {}", ran.out, ran.err);
        assert!(ran.out.is_empty(), "nothing is printed as a result");
    }
}

#[test]
fn a_connection_refusal_without_an_id_exits_with_one() {
    let ran = cli_with(&["health"], |_| {
        "{\"v\":1,\"id\":null,\"ok\":false,\"error\":{\"reason_code\":\"AUTH_PEER_UNMAPPED\",\"message\":\"the peer maps to no role\",\"correlation_id\":\"cor_1\",\"state\":null,\"state_version\":null,\"retryable\":false,\"retry_condition\":\"none\"}}\n".to_owned()
    });
    assert_eq!(ran.status, EXIT_REFUSED, "{}", ran.err);
    assert!(ran.err.contains("AUTH_PEER_UNMAPPED"));
}

#[test]
fn untrusted_refusal_text_cannot_add_a_line() {
    let ran = cli_with(&["health"], |id| {
        format!(
            "{{\"v\":1,\"id\":\"{id}\",\"ok\":false,\"error\":{{\"reason_code\":\"X\",\"message\":\"one\\ntask-runtime: forged\\r\",\"correlation_id\":\"c\\n2\",\"state\":null,\"state_version\":null,\"retryable\":false,\"retry_condition\":\"none\"}}}}\n"
        )
    });
    assert_eq!(ran.status, EXIT_REFUSED);
    assert_eq!(ran.err.lines().count(), 1, "{:?}", ran.err);
    assert!(ran.err.contains("\\u{a}task-runtime: forged\\u{d}"));
}

#[test]
fn a_daemon_of_another_user_gets_no_request() {
    let (probe, _other) = UnixStream::pair().expect("a socket pair");
    let own = kernel_users(&probe).expect("the kernel users").own;
    let other = own.wrapping_add(1).to_string();
    let ran = cli_with(&["--daemon-uid", &other, "health"], |id| {
        format!("{{\"v\":1,\"id\":\"{id}\",\"ok\":true,\"result\":{{}}}}\n")
    });
    assert_eq!(ran.status, EXIT_UNREACHABLE, "{}", ran.err);
    assert!(ran.request.is_none(), "no byte reached the peer");
    let ran = cli_with(&["--daemon-uid", &own.to_string(), "health"], |id| {
        format!("{{\"v\":1,\"id\":\"{id}\",\"ok\":true,\"result\":{{\"serving\":true}}}}\n")
    });
    assert_eq!(ran.status, 0, "{}", ran.err);
}

fn input_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("the input is written");
    path.to_string_lossy().into_owned()
}

fn grant_text(subject_members: &str) -> String {
    format!(
        "{{\"grant_id\":\"grt_00000000000000000000000000000001\",\"grant_version\":1,\
         \"org_id\":\"org_00000000000000000000000000000001\",\
         \"task_id\":\"task_00000000000000000000000000000001\",{subject_members},\
         \"audience\":\"a\",\"actions\":[\"merge\"],\"targets\":[\"t\"],\"budget_limits\":{{}},\
         \"required_approval_class\":\"none\",\"not_before\":\"2026-01-01T00:00:00.000+00:00\",\
         \"expires_at\":\"2026-01-02T00:00:00.000+00:00\",\"delegation\":\"none\"}}"
    )
}

#[test]
fn a_duplicate_member_in_an_input_file_is_refused_before_the_socket() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = input_file(
        dir.path(),
        "grant.json",
        grant_text("\"subject\":\"local:a\",\"subject\":\"local:b\"").as_bytes(),
    );
    let ran = cli_with(&["task", "grant", "--file", &file], |_| String::new());
    assert_eq!(ran.status, EXIT_USAGE, "{}", ran.err);
    assert!(ran.err.contains("not strict JSON"), "{}", ran.err);
    assert!(ran.request.is_none(), "no request is sent");
}

#[test]
fn an_input_file_past_the_frame_bound_is_refused() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let big = vec![b' '; MAX_FRAME_BYTES + 1];
    let file = input_file(dir.path(), "grant.json", &big);
    let ran = cli_with(&["task", "grant", "--file", &file], |_| String::new());
    assert_eq!(ran.status, EXIT_USAGE, "{}", ran.err);
    assert!(ran.err.contains("larger than"), "{}", ran.err);
    assert!(ran.request.is_none(), "no request is sent");
}

#[test]
fn the_coordinator_subcommands_send_their_methods() {
    let answer = |id: &str| format!("{{\"v\":1,\"id\":\"{id}\",\"ok\":true,\"result\":{{}}}}\n");
    for (list, method) in [
        (&["coordinator", "status"][..], "coordinator.status"),
        (&["coordinator", "poll"][..], "coordinator.poll"),
        (
            &["coordinator", "list-credentials"][..],
            "coordinator.credentials.list",
        ),
        (
            &[
                "coordinator",
                "withdraw-credential",
                "--credential-id",
                "cred-1",
            ][..],
            "coordinator.credentials.withdraw",
        ),
    ] {
        let ran = cli_with(list, answer);
        assert_eq!(ran.status, 0, "{}", ran.err);
        let request: serde_json::Value =
            serde_json::from_str(ran.request.as_deref().expect("a request").trim())
                .expect("a JSON request");
        assert_eq!(request["method"], method);
    }
    let ran = cli_with(
        &[
            "coordinator",
            "accept-credential",
            "--credential-id",
            "cred-1",
            "--identity-source",
            "source-1",
            "--person-subject",
            "local:operator-1",
            "--key-algorithm",
            "es256",
            "--public-key",
            "AAAA",
            "--rp-id",
            "relying-party.example",
            "--origin",
            "https://relying-party.example",
        ],
        answer,
    );
    assert_eq!(ran.status, 0, "{}", ran.err);
    let request: serde_json::Value =
        serde_json::from_str(ran.request.as_deref().expect("a request").trim())
            .expect("a JSON request");
    assert_eq!(request["method"], "coordinator.credentials.accept");
    assert_eq!(request["params"]["key_algorithm"], "es256");
}
