//! The reference HTTP transport. It performs one HTTPS exchange over rustls, with the address
//! policy, the strict HTTP/1.1 framing, and the response bound of the reference target contract.
//!
//! The order of one exchange is fixed. The host name is resolved, and every resolved address is
//! checked against the address policy. The transport then connects to the first address that
//! accepts a connection, and it does not resolve the host again. The TLS session verifies the
//! certificate of the origin host, which is also the server name. The request is written once,
//! and the response is read under the caller's bound. The whole exchange runs under one timeout.

use crate::transport::{
    bearer_token, HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportError,
};
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use task_runtime_core::reason::ReasonCode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

const HTTPS_PORT: u16 = 443;
const MAX_HEAD_BYTES: usize = 16 * 1024;
const READ_STEP_BYTES: usize = 16 * 1024;
/// The cumulative budget for chunk-size lines, chunk terminators, and trailers in one body.
const FRAMING_BUDGET_BYTES: usize = 64 * 1024;

/// Returns whether a destination address is refused before a connection is made.
///
/// Returns whether a destination address is refused before a connection is made.
///
/// The refused ranges follow the IANA special-purpose registries. For IPv4 they are `0/8`,
/// `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`,
/// `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, and `224/3`
/// through `255/8`. For IPv6 an address is accepted only inside the global unicast block `2000::/3`.
/// Inside that block the IETF block `2001::/23`, the documentation prefix `2001:db8::/32`, the
/// 6to4 block `2002::/16`, and the documentation block `3fff::/20` are refused. An IPv4-mapped
/// IPv6 address takes the verdict of its IPv4 address.
pub fn destination_refused(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => refused_v4(address),
        IpAddr::V6(address) => refused_v6(address),
    }
}

fn refused_v4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_documentation()
        || octets[0] == 0
        || (octets[0] == 100 && octets[1] & 0xc0 == 0x40)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && octets[1] & 0xfe == 18)
        || octets[0] >= 240
}

fn refused_v6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return refused_v4(mapped);
    }
    let octets = address.octets();
    let segments = address.segments();
    if octets[0] & 0xe0 != 0x20 {
        return true;
    }
    match segments[0] {
        // 2001::/23 is the IETF protocol block, which holds Teredo, ORCHID, and benchmarking.
        0x2001 => segments[1] & 0xfe00 == 0 || segments[1] == 0x0db8,
        // The whole 6to4 block is refused, so no embedded IPv4 address can reach the transport.
        0x2002 => true,
        // 3fff::/20 is the documentation block of RFC 9637.
        0x3fff => segments[1] & 0xf000 == 0,
        _ => false,
    }
}

/// The HTTPS transport that the reference adapters use in production.
///
/// The certificate roots are the roots of the operating system store. The transport holds no
/// credential, so its debug form shows nothing secret.
pub struct RustlsHttpTransport {
    pub(super) connector: TlsConnector,
}

impl fmt::Debug for RustlsHttpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RustlsHttpTransport")
            .finish_non_exhaustive()
    }
}

impl RustlsHttpTransport {
    /// Builds the transport with the roots of the operating system store.
    ///
    /// A store that yields no usable root is `DEPENDENCY_UNAVAILABLE`, because no exchange could
    /// verify a certificate.
    pub fn new() -> Result<Self, ReasonCode> {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            return Err(ReasonCode::DependencyUnavailable);
        }
        Ok(Self::with_config(client_config(roots)?))
    }

    fn with_config(config: ClientConfig) -> Self {
        Self {
            connector: TlsConnector::from(Arc::new(config)),
        }
    }

    /// Resolves the origin host and returns the addresses that may be connected to.
    ///
    /// Every resolved address is checked. One refused address refuses the whole name, so a name
    /// that mixes a public and a private address is refused.
    async fn resolve(&self, host: &str) -> Result<Vec<SocketAddr>, TransportError> {
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, HTTPS_PORT))
            .await
            .map_err(|_| TransportError::Transport)?
            .collect();
        admit(found)
    }
}

/// Admits a resolved address set only when it is non-empty and holds no refused address.
fn admit(found: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, TransportError> {
    if found.is_empty()
        || found
            .iter()
            .any(|address| destination_refused(address.ip()))
    {
        return Err(TransportError::Transport);
    }
    Ok(found)
}

/// Build a TLS 1.3 client with a fresh handshake on every connection.
fn client_config(roots: RootCertStore) -> Result<ClientConfig, ReasonCode> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ReasonCode::DependencyUnavailable)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

#[async_trait]
impl HttpTransport for RustlsHttpTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let timeout_ms = request.timeout_ms();
        if timeout_ms == 0 {
            return Err(TransportError::Transport);
        }
        within(timeout_ms, self.exchange(&request)).await
    }
}

/// Runs one exchange under the timeout. The timeout covers the lookup, the connection, the
/// handshake, the write, and the read together.
async fn within<T, F>(timeout_ms: u64, exchange: F) -> Result<T, TransportError>
where
    F: Future<Output = Result<T, TransportError>>,
{
    tokio::time::timeout(Duration::from_millis(timeout_ms), exchange)
        .await
        .unwrap_or(Err(TransportError::Timeout))
}

impl RustlsHttpTransport {
    async fn exchange(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let host = request.origin().host();
        let head = request_head(request)?;
        let addresses = self.resolve(host).await?;
        let tcp = connect_first(&addresses).await?;
        self.exchange_over(
            host,
            head,
            request.body(),
            request.max_response_bytes(),
            tcp,
        )
        .await
    }

    /// Runs the TLS handshake and the HTTP exchange over a stream that is already connected.
    ///
    /// The server name is the origin host, so the certificate must cover it. The head is written
    /// first and then dropped, which zeroes the credential. The body is written next, and the
    /// response is read under the bound.
    async fn exchange_over<IO>(
        &self,
        host: &str,
        head: Zeroizing<Vec<u8>>,
        body: Option<&[u8]>,
        max_bytes: u64,
        io: IO,
    ) -> Result<HttpResponse, TransportError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let server_name = ServerName::try_from(host)
            .map_err(|_| TransportError::Transport)?
            .to_owned();
        let tls = self
            .connector
            .connect(server_name, io)
            .await
            .map_err(|_| TransportError::Transport)?;
        let mut stream = BufReader::new(tls);
        stream
            .write_all(&head)
            .await
            .map_err(|_| TransportError::Transport)?;
        drop(head);
        if let Some(body) = body {
            stream
                .write_all(body)
                .await
                .map_err(|_| TransportError::Transport)?;
        }
        stream
            .flush()
            .await
            .map_err(|_| TransportError::Transport)?;
        read_response(&mut stream, max_bytes).await
    }
}

async fn connect_first(addresses: &[SocketAddr]) -> Result<TcpStream, TransportError> {
    for address in addresses {
        if let Ok(stream) = TcpStream::connect(address).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    Err(TransportError::Transport)
}

/// Builds the bytes of the request head, and the body is written after them.
///
/// The head holds the credential, so the buffer is zeroed when it is dropped. The order is the
/// request line, `Host`, the `Authorization` header, the adapter headers in their given order,
/// `Content-Length` for a `POST`, and `Connection: close`. A header that the transport owns cannot
/// be given by the adapter.
fn request_head(request: &HttpRequest) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    let method = match request.method() {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
    };
    let body_length = match (request.method(), request.body()) {
        (HttpMethod::Get, None) => None,
        (HttpMethod::Get, Some(_)) => return Err(TransportError::Transport),
        (HttpMethod::Post, body) => Some(body.map_or(0, <[u8]>::len).to_string()),
    };
    if !valid_path(request.path()) {
        return Err(TransportError::Transport);
    }
    for (name, value) in request.headers() {
        if !valid_header(name, value) {
            return Err(TransportError::Transport);
        }
    }
    let token_length = match request.authorization() {
        Some(credential) => Some(
            bearer_token(credential)
                .map_err(|_| TransportError::Transport)?
                .expose()
                .len(),
        ),
        None => None,
    };
    let exact = head_length(method, request, token_length, body_length.as_deref())
        .ok_or(TransportError::Transport)?;
    let mut head = Zeroizing::new(Vec::with_capacity(exact));
    head.extend_from_slice(method.as_bytes());
    head.push(b' ');
    head.extend_from_slice(request.path().as_bytes());
    head.extend_from_slice(REQUEST_LINE_TAIL);
    head.extend_from_slice(HOST_PREFIX);
    head.extend_from_slice(request.origin().host().as_bytes());
    head.extend_from_slice(CRLF);
    if let Some(credential) = request.authorization() {
        head.extend_from_slice(AUTHORIZATION_PREFIX);
        head.extend_from_slice(credential.expose());
        head.extend_from_slice(CRLF);
    }
    for (name, value) in request.headers() {
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(CRLF);
    }
    if let Some(length) = body_length.as_deref() {
        head.extend_from_slice(CONTENT_LENGTH_PREFIX);
        head.extend_from_slice(length.as_bytes());
        head.extend_from_slice(CRLF);
    }
    head.extend_from_slice(CLOSE_LINE);
    if head.len() != exact {
        return Err(TransportError::Transport);
    }
    Ok(head)
}

const REQUEST_LINE_TAIL: &[u8] = b" HTTP/1.1\r\n";
const HOST_PREFIX: &[u8] = b"Host: ";
const AUTHORIZATION_PREFIX: &[u8] = b"Authorization: Bearer ";
const CONTENT_LENGTH_PREFIX: &[u8] = b"Content-Length: ";
const CLOSE_LINE: &[u8] = b"Connection: close\r\n\r\n";
const CRLF: &[u8] = b"\r\n";

/// Returns the exact byte length of the head, or `None` when the sum would overflow.
///
/// The length is computed before the buffer is allocated, so the buffer never grows after the
/// credential is written into it.
fn head_length(
    method: &str,
    request: &HttpRequest,
    token_length: Option<usize>,
    body_length: Option<&str>,
) -> Option<usize> {
    let mut total = method
        .len()
        .checked_add(1)?
        .checked_add(request.path().len())?
        .checked_add(REQUEST_LINE_TAIL.len())?;
    total = total
        .checked_add(HOST_PREFIX.len())?
        .checked_add(request.origin().host().len())?
        .checked_add(CRLF.len())?;
    if let Some(length) = token_length {
        total = total
            .checked_add(AUTHORIZATION_PREFIX.len())?
            .checked_add(length)?
            .checked_add(CRLF.len())?;
    }
    for (name, value) in request.headers() {
        total = total
            .checked_add(name.len())?
            .checked_add(b": ".len())?
            .checked_add(value.len())?
            .checked_add(CRLF.len())?;
    }
    if let Some(length) = body_length {
        total = total
            .checked_add(CONTENT_LENGTH_PREFIX.len())?
            .checked_add(length.len())?
            .checked_add(CRLF.len())?;
    }
    total.checked_add(CLOSE_LINE.len())
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/') && path.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Returns whether a header can be written as given. The name is a token that the transport does
/// not own, and the value is visible ASCII with spaces and tabs. The credential has its own
/// member, so a generic `Authorization` header is refused in any letter case.
fn valid_header(name: &str, value: &str) -> bool {
    let owned = [
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "upgrade",
        "expect",
        "authorization",
    ];
    let name_ok = !name.is_empty()
        && name.bytes().all(is_token_byte)
        && !owned.contains(&name.to_ascii_lowercase().as_str());
    let value_ok = value
        .bytes()
        .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte));
    name_ok && value_ok
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// How the body of a response is delimited.
#[derive(Debug, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked,
    UntilClose,
}

/// Reads one response and enforces the bound on its body.
///
/// A body above the bound is refused before any of its bytes are buffered. A `Content-Length` is
/// checked against the bound before the body is read. A chunk is checked against the bound before
/// its data is read. A response without a length or a chunked coding is read until the peer closes
/// the connection, and the bound applies to that read as well.
async fn read_response<R>(reader: &mut R, max_bytes: u64) -> Result<HttpResponse, TransportError>
where
    R: AsyncRead + Unpin,
{
    read_framed(reader, max_bytes, false).await
}
pub(super) async fn read_framed<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
    mcp: bool,
) -> Result<HttpResponse, TransportError> {
    let mut json = false;
    let mut reconnect_sync = false;
    let mut budget = MAX_HEAD_BYTES;
    let status_line = read_line(reader, &mut budget).await?;
    let status = parse_status_line(&status_line)?;
    let mut lengths: Vec<Vec<u8>> = Vec::new();
    let mut codings: Vec<Vec<u8>> = Vec::new();
    loop {
        let line = read_line(reader, &mut budget).await?;
        if line.is_empty() {
            break;
        }
        let (name, value) = parse_header(&line)?;
        match name.as_slice() {
            b"x-neuronedge-capabilities" if !mcp => {
                reconnect_sync |= value.split(|b| *b == b',').any(|token| {
                    trim_ows(token)
                        == task_runtime_core::coordinator::RECONNECT_SYNC_CAPABILITY.as_bytes()
                });
            }
            b"content-encoding" if mcp => return Err(TransportError::Transport),
            b"content-type" if mcp => {
                if json
                    || !trim_ows(value.split(|b| *b == b';').next().unwrap_or_default())
                        .eq_ignore_ascii_case(b"application/json")
                {
                    return Err(TransportError::Transport);
                }
                json = true;
            }
            b"content-length" => lengths.push(value),
            b"transfer-encoding" => codings.push(value),
            _ => {}
        }
    }
    if mcp && !json {
        return Err(TransportError::Transport);
    }
    let framing = framing_of(&lengths, &codings)?;
    if status == 204 || status == 304 {
        return Ok(HttpResponse {
            reconnect_sync,
            status,
            body: Vec::new(),
        });
    }
    let body = match framing {
        Framing::Length(length) => read_length(reader, length, max_bytes).await?,
        Framing::Chunked => read_chunked(reader, max_bytes).await?,
        Framing::UntilClose => read_until_close(reader, max_bytes).await?,
    };
    Ok(HttpResponse {
        reconnect_sync,
        status,
        body,
    })
}

fn parse_status_line(line: &[u8]) -> Result<u16, TransportError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .ok_or(TransportError::Transport)?;
    if rest.len() < 4 || rest[3] != b' ' || !rest[..3].iter().all(u8::is_ascii_digit) {
        return Err(TransportError::Transport);
    }
    let status = u16::from(rest[0] - b'0') * 100
        + u16::from(rest[1] - b'0') * 10
        + u16::from(rest[2] - b'0');
    if (200..=599).contains(&status) {
        Ok(status)
    } else {
        Err(TransportError::Transport)
    }
}

/// Splits one header line into its lower-case name and its trimmed value.
fn parse_header(line: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TransportError> {
    if line
        .first()
        .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
    {
        return Err(TransportError::Transport);
    }
    let colon = line
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(TransportError::Transport)?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|byte| is_token_byte(*byte)) {
        return Err(TransportError::Transport);
    }
    let value = trim_ows(&line[colon + 1..]);
    Ok((name.to_ascii_lowercase(), value.to_vec()))
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| *byte != b' ' && *byte != b'\t')
        .map_or(start, |last| last + 1);
    &bytes[start..end]
}

/// Decides how the body is delimited, and refuses every header set that is ambiguous.
fn framing_of(lengths: &[Vec<u8>], codings: &[Vec<u8>]) -> Result<Framing, TransportError> {
    match (lengths, codings) {
        ([], []) => Ok(Framing::UntilClose),
        ([], [coding]) if coding.eq_ignore_ascii_case(b"chunked") => Ok(Framing::Chunked),
        ([length], []) => parse_decimal(length).map(Framing::Length),
        _ => Err(TransportError::Transport),
    }
}

fn parse_decimal(text: &[u8]) -> Result<u64, TransportError> {
    if text.is_empty() || text.len() > 19 || !text.iter().all(u8::is_ascii_digit) {
        return Err(TransportError::Transport);
    }
    std::str::from_utf8(text)
        .ok()
        .and_then(|digits| digits.parse::<u64>().ok())
        .ok_or(TransportError::Transport)
}

/// Reads one line without its CRLF, and charges its bytes to the budget.
///
/// A line must end in CRLF, and it must not hold a bare carriage return or a control byte other
/// than tab. A line that exhausts the budget is refused.
async fn read_line<R>(reader: &mut R, budget: &mut usize) -> Result<Vec<u8>, TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        if *budget == 0 {
            return Err(TransportError::Transport);
        }
        *budget -= 1;
        let byte = reader
            .read_u8()
            .await
            .map_err(|_| TransportError::Transport)?;
        if byte == b'\n' {
            break;
        }
        line.push(byte);
    }
    if line.pop() != Some(b'\r') {
        return Err(TransportError::Transport);
    }
    let controls_ok = line
        .iter()
        .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte) || *byte >= 0x80);
    if controls_ok {
        Ok(line)
    } else {
        Err(TransportError::Transport)
    }
}

/// Reads a fixed number of body bytes into the body, one bounded step at a time.
///
/// The body grows only as bytes arrive. The count comes from the peer, so no buffer is sized
/// from it in advance.
async fn read_bounded<R>(
    reader: &mut R,
    body: &mut Vec<u8>,
    count: usize,
) -> Result<(), TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut remaining = count;
    while remaining > 0 {
        let take = remaining.min(READ_STEP_BYTES);
        let start = body.len();
        body.resize(start + take, 0);
        reader
            .read_exact(&mut body[start..])
            .await
            .map_err(|_| TransportError::Transport)?;
        remaining -= take;
    }
    Ok(())
}

async fn read_length<R>(
    reader: &mut R,
    length: u64,
    max_bytes: u64,
) -> Result<Vec<u8>, TransportError>
where
    R: AsyncRead + Unpin,
{
    if length > max_bytes {
        return Err(TransportError::Transport);
    }
    let count = usize::try_from(length).map_err(|_| TransportError::Transport)?;
    let mut body = Vec::new();
    read_bounded(reader, &mut body, count).await?;
    Ok(body)
}

/// Decodes a chunked body. The chunk-size lines, the chunk terminators, and the trailers share one
/// framing budget, so a peer cannot spend unbounded CPU on many small chunks.
async fn read_chunked<R>(reader: &mut R, max_bytes: u64) -> Result<Vec<u8>, TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    let mut total: u64 = 0;
    let mut framing = FRAMING_BUDGET_BYTES;
    loop {
        let line = read_line(reader, &mut framing).await?;
        let size = parse_chunk_size(&line)?;
        if size == 0 {
            loop {
                let line = read_line(reader, &mut framing).await?;
                if line.is_empty() {
                    return Ok(body);
                }
                check_trailer(&line)?;
            }
        }
        total = total
            .checked_add(size)
            .filter(|next| *next <= max_bytes)
            .ok_or(TransportError::Transport)?;
        let count = usize::try_from(size).map_err(|_| TransportError::Transport)?;
        read_bounded(reader, &mut body, count).await?;
        if !read_line(reader, &mut framing).await?.is_empty() {
            return Err(TransportError::Transport);
        }
    }
}

/// Refuses a trailer that is malformed or that may not appear in a trailer section. A trailer is
/// a `name: value` line with a token name, and it may not fold. The framing headers and the
/// credential are refused as trailers.
fn check_trailer(line: &[u8]) -> Result<(), TransportError> {
    let (name, _) = parse_header(line)?;
    match name.as_slice() {
        b"content-length" | b"transfer-encoding" | b"host" | b"authorization" => {
            Err(TransportError::Transport)
        }
        _ => Ok(()),
    }
}

/// Parses one chunk-size line: hexadecimal digits of one to sixteen, optional blanks, and an
/// optional chunk-extension list that is validated and then ignored.
fn parse_chunk_size(line: &[u8]) -> Result<u64, TransportError> {
    let (digits, extensions) = match line.iter().position(|byte| *byte == b';') {
        Some(end) => (&line[..end], Some(&line[end + 1..])),
        None => (line, None),
    };
    let digits = trim_trailing_blanks(digits);
    if digits.is_empty() || digits.len() > 16 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(TransportError::Transport);
    }
    if let Some(extensions) = extensions {
        validate_extensions(extensions)?;
    }
    let text = std::str::from_utf8(digits).map_err(|_| TransportError::Transport)?;
    u64::from_str_radix(text, 16).map_err(|_| TransportError::Transport)
}

/// Validates the chunk-extension list that follows the first semicolon. Each extension is a token
/// name with an optional `=` and a token or quoted-string value. Extensions are separated by
/// semicolons, and an empty extension is refused.
fn validate_extensions(mut rest: &[u8]) -> Result<(), TransportError> {
    loop {
        rest = skip_blanks(rest);
        let name_length = rest.iter().take_while(|byte| is_token_byte(**byte)).count();
        if name_length == 0 {
            return Err(TransportError::Transport);
        }
        rest = skip_blanks(&rest[name_length..]);
        if let Some(after_equals) = rest.strip_prefix(b"=") {
            rest = skip_blanks(after_equals);
            rest = if rest.first() == Some(&b'"') {
                quoted_string_tail(rest)?
            } else {
                let value_length = rest.iter().take_while(|byte| is_token_byte(**byte)).count();
                if value_length == 0 {
                    return Err(TransportError::Transport);
                }
                &rest[value_length..]
            };
            rest = skip_blanks(rest);
        }
        match rest.split_first() {
            None => return Ok(()),
            Some((b';', tail)) => rest = tail,
            Some(_) => return Err(TransportError::Transport),
        }
    }
}

/// Returns the bytes that follow a quoted-string that starts at the first byte. A quoted pair
/// escapes one blank, one visible character, or one obs-text byte.
fn quoted_string_tail(text: &[u8]) -> Result<&[u8], TransportError> {
    let mut index = 1;
    loop {
        match text.get(index) {
            None => return Err(TransportError::Transport),
            Some(b'"') => return Ok(&text[index + 1..]),
            Some(b'\\') => match text.get(index + 1) {
                Some(byte) if *byte == b'\t' || (0x20..=0x7e).contains(byte) || *byte >= 0x80 => {
                    index += 2;
                }
                _ => return Err(TransportError::Transport),
            },
            Some(byte) if is_qdtext(*byte) => index += 1,
            Some(_) => return Err(TransportError::Transport),
        }
    }
}

fn is_qdtext(byte: u8) -> bool {
    byte == b'\t'
        || byte == b' '
        || byte == 0x21
        || (0x23..=0x5b).contains(&byte)
        || (0x5d..=0x7e).contains(&byte)
        || byte >= 0x80
}

fn skip_blanks(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn trim_trailing_blanks(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|byte| *byte != b' ' && *byte != b'\t')
        .map_or(0, |last| last + 1);
    &bytes[..end]
}

async fn read_until_close<R>(reader: &mut R, max_bytes: u64) -> Result<Vec<u8>, TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    let mut chunk = vec![0_u8; READ_STEP_BYTES];
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|_| TransportError::Transport)?;
        if read == 0 {
            return Ok(body);
        }
        let next = (body.len() as u64).saturating_add(read as u64);
        if next > max_bytes {
            return Err(TransportError::Transport);
        }
        body.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
mod tests;
