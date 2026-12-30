//! Behavior of the transport over a real TLS session, and the framing parser.
//!
//! The exchange runs over an in-memory stream, so these tests need no socket. The server side is
//! a real rustls acceptor, so the handshake, the certificate check, and the server name check are
//! the production code.

use super::*;
use crate::traits::Secret;
use crate::transport::{HttpMethod, HttpRequest, Origin};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::sync::Mutex;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio_rustls::TlsAcceptor;

const HOST: &str = "transport.test";
const TOKEN: &str = "test-token";
const BUFFER_BYTES: usize = 1 << 16;

/// One scripted server answer. A stall writes its prefix, then holds the stream open.
#[derive(Clone)]
enum Script {
    Reply(Vec<u8>),
    Stall(Vec<u8>),
}

type Log = Arc<Mutex<Vec<Vec<u8>>>>;

struct Fixture {
    authority: CertificateDer<'static>,
    client: DuplexStream,
    log: Log,
}

/// Builds a certificate authority and a leaf for the test host. Keys are generated per run, so
/// no private key is stored in the repository.
fn test_pki() -> (CertificateDer<'static>, ServerConfig) {
    let ca_key = KeyPair::generate().expect("a key is generated");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("parameters are valid");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params
        .self_signed(&ca_key)
        .expect("the authority is signed");

    let leaf_key = KeyPair::generate().expect("a key is generated");
    let leaf_params = CertificateParams::new(vec![HOST.to_owned()]).expect("parameters are valid");
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca, &ca_key)
        .expect("the leaf is signed");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("protocol versions are valid")
    .with_no_client_auth()
    .with_single_cert(vec![leaf.der().clone()], key)
    .expect("the certificate is accepted");
    (ca.der().clone(), server)
}

fn trusting(authority: &CertificateDer<'static>) -> RustlsHttpTransport {
    let mut roots = RootCertStore::empty();
    roots
        .add(authority.clone())
        .expect("the authority is a root");
    RustlsHttpTransport::with_config(client_config(roots).expect("the client configuration builds"))
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.expect("the request head is read"));
    }
    let head = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |value| value.trim().parse::<usize>().unwrap_or(0));
    let mut body = vec![0_u8; length];
    stream
        .read_exact(&mut body)
        .await
        .expect("the request body is read");
    bytes.extend_from_slice(&body);
    bytes
}

/// Starts a TLS server on one end of an in-memory stream. The other end is returned as the
/// client stream. The server answers one exchange, as the script says.
fn fixture(script: Script) -> Fixture {
    let (authority, server_config) = test_pki();
    let (client, server) = tokio::io::duplex(BUFFER_BYTES);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let served = Arc::clone(&log);
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    tokio::spawn(async move {
        let Ok(mut tls) = acceptor.accept(server).await else {
            return;
        };
        let request = read_request(&mut tls).await;
        served.lock().expect("the log is free").push(request);
        match script {
            Script::Reply(bytes) => {
                let _ = tls.write_all(&bytes).await;
                let _ = tls.shutdown().await;
            }
            Script::Stall(prefix) => {
                let _ = tls.write_all(&prefix).await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    });
    Fixture {
        authority,
        client,
        log,
    }
}

fn reply(text: &str) -> Script {
    Script::Reply(text.as_bytes().to_vec())
}

fn origin() -> Origin {
    Origin::parse(&format!("https://{HOST}")).expect("the origin is valid")
}

fn get(path: &str, timeout_ms: u64, max_bytes: u64) -> HttpRequest {
    HttpRequest::new(
        HttpMethod::Get,
        origin(),
        path.to_owned(),
        None,
        timeout_ms,
        max_bytes,
    )
}

/// Runs one exchange over a client stream, with the head that the request builds.
async fn exchange(
    transport: &RustlsHttpTransport,
    request: &HttpRequest,
    client: DuplexStream,
) -> Result<HttpResponse, TransportError> {
    let head = request_head(request)?;
    transport
        .exchange_over(
            HOST,
            head,
            request.body(),
            request.max_response_bytes(),
            client,
        )
        .await
}

#[tokio::test]
async fn exchange_writes_the_exact_head_and_body() {
    let fixture = fixture(reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    let transport = trusting(&fixture.authority);
    let request = HttpRequest::new(
        HttpMethod::Post,
        origin(),
        "/repos/group/project/changes/1/merge".to_owned(),
        Some(b"body".to_vec()),
        5_000,
        64,
    )
    .with_authorization(Secret::new(TOKEN.as_bytes().to_vec()))
    .with_header("Idempotency-Key", "op_1")
    .and_then(|request| request.with_header("Attempt-Id", "att_1"))
    .and_then(|request| request.with_header("Content-Type", "application/json"))
    .expect("the headers are accepted");

    let answer = exchange(&transport, &request, fixture.client)
        .await
        .expect("the exchange succeeds");

    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, b"ok".to_vec());
    let sent = fixture.log.lock().expect("the log is free")[0].clone();
    assert_eq!(
        String::from_utf8(sent).expect("the head is ASCII"),
        "POST /repos/group/project/changes/1/merge HTTP/1.1\r\n\
         Host: transport.test\r\n\
         Authorization: Bearer test-token\r\n\
         Idempotency-Key: op_1\r\n\
         Attempt-Id: att_1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 4\r\n\
         Connection: close\r\n\r\nbody"
    );
}

#[tokio::test]
async fn chunked_body_is_decoded_with_extensions_and_trailers() {
    let fixture = fixture(reply(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
         5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n",
    ));
    let transport = trusting(&fixture.authority);

    let answer = exchange(&transport, &get("/status", 5_000, 64), fixture.client)
        .await
        .expect("the exchange succeeds");

    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, b"hello world".to_vec());
}

#[tokio::test]
async fn redirect_is_returned_as_it_is_and_never_followed() {
    let fixture = fixture(reply(
        "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.test/x\r\nContent-Length: 0\r\n\r\n",
    ));
    let transport = trusting(&fixture.authority);

    let answer = exchange(&transport, &get("/moved", 5_000, 64), fixture.client)
        .await
        .expect("the exchange succeeds");

    assert_eq!(answer.status, 302);
    assert!(answer.body.is_empty());
    assert_eq!(fixture.log.lock().expect("the log is free").len(), 1);
}

#[tokio::test]
async fn content_length_over_the_cap_is_refused_before_the_body_is_read() {
    let fixture = fixture(Script::Stall(
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec(),
    ));
    let transport = trusting(&fixture.authority);

    let result = within(
        5_000,
        exchange(&transport, &get("/big", 5_000, 10), fixture.client),
    )
    .await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn chunk_size_over_the_cap_is_refused_before_its_data_is_read() {
    let fixture = fixture(Script::Stall(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n".to_vec(),
    ));
    let transport = trusting(&fixture.authority);

    let result = within(
        5_000,
        exchange(&transport, &get("/chunked", 5_000, 10), fixture.client),
    )
    .await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn chunked_total_over_the_cap_is_refused() {
    let fixture = fixture(reply(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
         6\r\nabcdef\r\n6\r\nghijkl\r\n0\r\n\r\n",
    ));
    let transport = trusting(&fixture.authority);

    let result = exchange(&transport, &get("/chunked", 5_000, 10), fixture.client).await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn read_to_close_over_the_cap_is_refused() {
    let fixture = fixture(reply(
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789ABCDEF",
    ));
    let transport = trusting(&fixture.authority);

    let result = exchange(&transport, &get("/close", 5_000, 8), fixture.client).await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn an_exchange_past_the_timeout_is_reported_as_a_timeout() {
    let fixture = fixture(Script::Stall(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab".to_vec(),
    ));
    let transport = trusting(&fixture.authority);

    let result = within(
        200,
        exchange(&transport, &get("/slow", 200, 64), fixture.client),
    )
    .await;

    assert_eq!(result, Err(TransportError::Timeout));
}

#[tokio::test]
async fn a_zero_timeout_sends_nothing() {
    let transport = RustlsHttpTransport::new().expect("the operating system roots load");

    let result = transport.send(get("/zero", 0, 64)).await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn a_certificate_from_an_untrusted_authority_is_refused() {
    let fixture = fixture(reply("HTTP/1.1 200 OK\r\n\r\n"));
    let (other_authority, _) = test_pki();
    let transport = trusting(&other_authority);

    let result = exchange(&transport, &get("/tls", 5_000, 64), fixture.client).await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn a_name_that_the_certificate_does_not_cover_is_refused() {
    let fixture = fixture(reply("HTTP/1.1 200 OK\r\n\r\n"));
    let transport = trusting(&fixture.authority);
    let head = request_head(&get("/name", 5_000, 64)).expect("the head is built");

    let result = transport
        .exchange_over("other.test", head, None, 64, fixture.client)
        .await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn a_name_that_resolves_to_loopback_is_refused_before_any_connection() {
    let transport = RustlsHttpTransport::new().expect("the operating system roots load");

    let result = transport.resolve("localhost").await;

    assert_eq!(result, Err(TransportError::Transport));
}

#[tokio::test]
async fn the_operating_system_transport_refuses_a_loopback_origin() {
    let transport = RustlsHttpTransport::new().expect("the operating system roots load");
    let request = HttpRequest::new(
        HttpMethod::Get,
        Origin::parse("https://localhost").expect("the origin is valid"),
        "/".to_owned(),
        None,
        5_000,
        64,
    );

    assert_eq!(
        transport.send(request).await,
        Err(TransportError::Transport)
    );
}

fn parse(bytes: &[u8], max_bytes: u64) -> Result<HttpResponse, TransportError> {
    block_on_memory(read_response(&mut &bytes[..], max_bytes))
}

/// Runs a future that reads only from memory.
fn block_on_memory<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime is built")
        .block_on(future)
}

#[test]
fn the_parser_accepts_a_length_framed_answer_and_a_no_content_answer() {
    assert_eq!(
        parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", 64),
        Ok(HttpResponse {
            reconnect_sync: false,
            status: 200,
            body: b"abc".to_vec()
        })
    );
    assert_eq!(
        parse(b"HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", 64),
        Ok(HttpResponse {
            reconnect_sync: false,
            status: 204,
            body: Vec::new()
        })
    );
}

#[test]
fn the_parser_refuses_ambiguous_framing() {
    let refused = [
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\na",
        "HTTP/1.1 200 OK\r\nContent-Length: 0x1\r\n\r\na",
    ];
    for text in refused {
        assert_eq!(
            parse(text.as_bytes(), 64),
            Err(TransportError::Transport),
            "{text:?} must be refused"
        );
    }
}

#[test]
fn the_parser_refuses_a_malformed_status_line() {
    let refused = [
        "HTTP/1.0 200 OK\r\n\r\n",
        "HTTP/1.1 99 Low\r\n\r\n",
        "HTTP/1.1 600 High\r\n\r\n",
        "HTTP/1.1 2000 Long\r\n\r\n",
        "HTTP/1.1 20a OK\r\n\r\n",
        "HTTP/1.1 200\r\n\r\n",
        "HTTP/1.1 200OK\r\n\r\n",
        "HTTP/1.1 200 OK\n\n",
    ];
    for text in refused {
        assert_eq!(
            parse(text.as_bytes(), 64),
            Err(TransportError::Transport),
            "{text:?} must be refused"
        );
    }
}

#[test]
fn the_parser_refuses_a_header_that_folds_or_has_no_name() {
    let refused = [
        "HTTP/1.1 200 OK\r\nX-A: one\r\n folded\r\n\r\n",
        "HTTP/1.1 200 OK\r\n: no-name\r\n\r\n",
        "HTTP/1.1 200 OK\r\nno colon here\r\n\r\n",
        "HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-Bare: a\rb\r\n\r\n",
    ];
    for text in refused {
        assert_eq!(
            parse(text.as_bytes(), 64),
            Err(TransportError::Transport),
            "{text:?} must be refused"
        );
    }
}

#[test]
fn the_parser_refuses_a_head_past_its_budget() {
    let mut text = String::from("HTTP/1.1 200 OK\r\n");
    text.push_str(&format!("X-Long: {}\r\n", "a".repeat(MAX_HEAD_BYTES)));
    text.push_str("Content-Length: 0\r\n\r\n");

    assert_eq!(parse(text.as_bytes(), 64), Err(TransportError::Transport));
}

#[test]
fn the_parser_refuses_a_bad_chunk_size_or_a_missing_chunk_terminator() {
    let refused = [
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabXY0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na",
    ];
    for text in refused {
        assert_eq!(
            parse(text.as_bytes(), 64),
            Err(TransportError::Transport),
            "{text:?} must be refused"
        );
    }
}

#[test]
fn the_parser_refuses_a_body_cut_short_by_the_peer() {
    assert_eq!(
        parse(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 64),
        Err(TransportError::Transport)
    );
}

#[test]
fn the_parser_reads_chunk_sizes_only_as_hexadecimal() {
    assert_eq!(parse_chunk_size(b"1f"), Ok(31));
    assert_eq!(parse_chunk_size(b"1F;name=value"), Ok(31));
    assert_eq!(parse_chunk_size(b"0000000000000010"), Ok(16));
    assert_eq!(parse_chunk_size(b""), Err(TransportError::Transport));
    assert_eq!(parse_chunk_size(b"g"), Err(TransportError::Transport));
    assert_eq!(
        parse_chunk_size(b"00000000000000010"),
        Err(TransportError::Transport)
    );
}

#[test]
fn the_head_refuses_a_header_the_transport_owns_and_a_bad_path() {
    let owned = [
        "Host",
        "Connection",
        "Content-Length",
        "transfer-encoding",
        "Upgrade",
        "Expect",
    ];
    for name in owned {
        let request = get("/x", 5_000, 64)
            .with_header(name, "value")
            .expect("the name is not Authorization");
        assert_eq!(
            request_head(&request).err(),
            Some(TransportError::Transport),
            "{name} must be refused"
        );
    }
    let injected = get("/x", 5_000, 64)
        .with_header("X-Ok", "a\r\nInjected: 1")
        .expect("the name is not Authorization");
    assert_eq!(
        request_head(&injected).err(),
        Some(TransportError::Transport)
    );
    assert_eq!(
        request_head(&get("/has space", 5_000, 64)).err(),
        Some(TransportError::Transport)
    );
    assert_eq!(
        request_head(&get("no-slash", 5_000, 64)).err(),
        Some(TransportError::Transport)
    );
}

#[test]
fn the_head_refuses_a_body_on_a_get() {
    let request = HttpRequest::new(
        HttpMethod::Get,
        origin(),
        "/x".to_owned(),
        Some(b"not allowed".to_vec()),
        5_000,
        64,
    );

    assert_eq!(
        request_head(&request).err(),
        Some(TransportError::Transport)
    );
}

#[test]
fn the_head_refuses_a_credential_with_a_space_or_a_line_break() {
    let request = get("/x", 5_000, 64).with_authorization(Secret::new(b"a b".to_vec()));

    assert_eq!(
        request_head(&request).err(),
        Some(TransportError::Transport)
    );
}

#[test]
fn the_transport_debug_form_holds_no_route_or_secret() {
    let rendered = format!("{:?}", RustlsHttpTransport::new().expect("the roots load"));

    assert_eq!(rendered, "RustlsHttpTransport { .. }");
}

fn chunked(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}")
}

fn socket(text: &str) -> SocketAddr {
    text.parse().expect("the fixture address parses")
}

#[test]
fn a_name_with_one_refused_answer_is_refused_whole() {
    let public = socket("8.8.8.8:443");
    let public6 = socket("[2606:4700:4700::1111]:443");
    let private = socket("10.0.0.5:443");
    let loopback6 = socket("[::1]:443");
    let mapped_private = socket("[::ffff:10.0.0.1]:443");
    let six_to_four = socket("[2002:0808:0808::1]:443");
    let mixed = [
        vec![public, private],
        vec![private, public],
        vec![public, loopback6],
        vec![public6, mapped_private],
        vec![six_to_four, public6],
    ];
    for answers in mixed {
        assert_eq!(
            admit(answers.clone()),
            Err(TransportError::Transport),
            "{answers:?} must be refused"
        );
    }
    assert_eq!(admit(Vec::new()), Err(TransportError::Transport));
}

#[test]
fn a_name_with_only_public_answers_is_admitted_in_resolver_order() {
    let answers = vec![
        socket("8.8.8.8:443"),
        socket("[2606:4700:4700::1111]:443"),
        socket("1.1.1.1:443"),
    ];

    assert_eq!(admit(answers.clone()), Ok(answers));
}

#[test]
fn the_head_carries_no_generic_authorization_header_in_any_case() {
    for name in [
        "Authorization",
        "authorization",
        "AUTHORIZATION",
        "aUtHoRiZaTiOn",
    ] {
        assert!(!valid_header(name, "Bearer x"), "{name} must be refused");
    }
    assert!(valid_header("X-Authorization-Hint", "value"));
}

#[test]
fn the_head_length_refuses_a_sum_that_overflows() {
    let request = get("/x", 5_000, 64);

    assert_eq!(head_length("GET", &request, Some(usize::MAX), None), None);
    assert!(head_length("GET", &request, Some(3), None).is_some());
}

#[test]
fn a_declared_length_or_chunk_size_is_not_allocated_ahead_of_the_bytes() {
    let length = "HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\nabc";
    let size = chunked("FFFFFFFFF\r\nabc");

    assert_eq!(
        parse(length.as_bytes(), u64::MAX),
        Err(TransportError::Transport)
    );
    assert_eq!(
        parse(size.as_bytes(), u64::MAX),
        Err(TransportError::Transport)
    );
}

#[test]
fn a_body_longer_than_one_read_step_is_assembled_in_order() {
    let body = "q".repeat(40_000);
    let text = format!("HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n{body}");

    let answer = parse(text.as_bytes(), 65_536).expect("the body is read");

    assert_eq!(answer.body, body.as_bytes());
}

#[test]
fn the_parser_accepts_many_small_chunks_inside_the_framing_budget() {
    let text = chunked(&format!("{}0\r\n\r\n", "1\r\na\r\n".repeat(1_000)));

    let answer = parse(text.as_bytes(), 1 << 20).expect("the body is decoded");

    assert_eq!(answer.body, vec![b'a'; 1_000]);
}

#[test]
fn the_parser_refuses_a_flood_of_one_byte_chunks_past_the_framing_budget() {
    let text = chunked(&format!("{}0\r\n\r\n", "1\r\na\r\n".repeat(20_000)));

    assert_eq!(
        parse(text.as_bytes(), 1 << 20),
        Err(TransportError::Transport)
    );
}

#[test]
fn the_framing_budget_is_shared_by_the_extensions_of_every_chunk() {
    let padding = "a".repeat(10 * 1024);
    let ten = chunked(&format!(
        "{}0\r\n\r\n",
        format!("1;{padding}\r\nz\r\n").repeat(10)
    ));
    let three = chunked(&format!(
        "{}0\r\n\r\n",
        format!("1;{padding}\r\nz\r\n").repeat(3)
    ));

    assert_eq!(
        parse(ten.as_bytes(), 1 << 20),
        Err(TransportError::Transport)
    );
    let answer = parse(three.as_bytes(), 1 << 20).expect("three padded chunks are decoded");
    assert_eq!(answer.body, b"zzz".to_vec());
}

#[test]
fn the_parser_refuses_a_flood_of_trailers_past_the_framing_budget() {
    let trailers = "X-Pad: 1\r\n".repeat(10_000);
    let text = chunked(&format!("0\r\n{trailers}\r\n"));

    assert_eq!(parse(text.as_bytes(), 64), Err(TransportError::Transport));
}

#[test]
fn the_parser_refuses_a_malformed_or_forbidden_trailer() {
    let refused = [
        "0\r\nContent-Length: 1\r\n\r\n",
        "0\r\nTransfer-Encoding: chunked\r\n\r\n",
        "0\r\nhost: example.com\r\n\r\n",
        "0\r\nAuthorization: Bearer x\r\n\r\n",
        "0\r\nX-A: 1\r\n folded\r\n\r\n",
        "0\r\nno colon\r\n\r\n",
        "0\r\n: value\r\n\r\n",
    ];
    for text in refused {
        assert_eq!(
            parse(chunked(text).as_bytes(), 64),
            Err(TransportError::Transport),
            "{text:?} must be refused"
        );
    }
    assert!(parse(chunked("0\r\nX-Ok: 1\r\n\r\n").as_bytes(), 64).is_ok());
}

#[test]
fn the_parser_validates_the_chunk_extension_list() {
    let accepted: [&[u8]; 6] = [
        b"1;a",
        b"1 ;a=b",
        b"1;a=\"x;y\"",
        b"1;a=\"q\\\"\"",
        b"1;a=b;c",
        b"1;a = \"v\" ; c",
    ];
    for text in accepted {
        assert!(parse_chunk_size(text).is_ok(), "{text:?} must be accepted");
    }
    let refused: [&[u8]; 9] = [
        b"1;",
        b"1;;",
        b"1;a=",
        b"1;a b",
        b"1;a=b c",
        b"1;a=\"open",
        b"1;a=\"x\"y",
        b"1;=v",
        b"1;a=\"bad\x01\"",
    ];
    for text in refused {
        assert_eq!(
            parse_chunk_size(text),
            Err(TransportError::Transport),
            "{text:?} must be refused"
        );
    }
}

#[test]
fn the_address_policy_refuses_the_6to4_block_at_both_ends() {
    for text in [
        "2002::",
        "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2002:0808:0808::1",
    ] {
        let address: IpAddr = text.parse().expect("the fixture parses");
        assert!(destination_refused(address), "{text} must be refused");
    }
    for text in ["2001:ffff:ffff::1", "2003::1"] {
        let address: IpAddr = text.parse().expect("the fixture parses");
        assert!(!destination_refused(address), "{text} must be accepted");
    }
}

#[tokio::test]
async fn capability_token_is_exact_and_the_header_name_is_case_insensitive() {
    for (value, expected) in [
        ("other, p21_reconnect_sync_v1 , more", true),
        ("p21_reconnect_sync_v10", false),
    ] {
        let wire = format!(
            "HTTP/1.1 200 OK\r\nX-NeuronEdge-Capabilities: {value}\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(
            read_response(&mut wire.as_bytes(), 32)
                .await
                .unwrap()
                .reconnect_sync,
            expected
        );
    }
}
