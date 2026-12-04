//! A small HTTP/1.1 reader and writer for the loopback stand-ins.
//!
//! Each connection carries one request and one response. The reader refuses chunked bodies, a
//! missing or repeated `Content-Length` on a request with a body, a head above
//! [`MAX_HEAD_BYTES`], and a body above the bound of the route. The parser is pure, so the tests
//! check it without a socket. The server keeps the bounds of [`Limits`]: a cap on open
//! connections, a deadline for reading each request, and a deadline for writing each response.

use serde_json::Value;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// The largest request head that the reader accepts, in bytes: the request line, the headers,
/// and the blank line that ends them.
pub const MAX_HEAD_BYTES: usize = 16_384;

/// One request as the stand-in received it. Its debug form writes the value of each
/// `Authorization` header as `<redacted>`.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// The method, such as `GET` or `POST`.
    pub method: String,
    /// The request target, which starts with `/`.
    pub path: String,
    /// The headers in the order received, with their names as sent.
    pub headers: Vec<(String, String)>,
    /// The body bytes.
    pub body: Vec<u8>,
}

impl Request {
    /// Builds a request. The tests use it to call a handler without a socket.
    pub fn new(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
        Request {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: body.to_vec(),
        }
    }

    /// Returns the value of the header with this name in any letter case. A header that occurs
    /// more than once reads as absent, so a repeated header cannot pass a check.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self
            .headers
            .iter()
            .filter(|(header, _)| header.eq_ignore_ascii_case(name));
        let first = found.next()?;
        if found.next().is_some() {
            return None;
        }
        Some(first.1.as_str())
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(name, value)| {
                if name.eq_ignore_ascii_case("authorization") {
                    (name.as_str(), "<redacted>")
                } else {
                    (name.as_str(), value.as_str())
                }
            })
            .collect();
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &headers)
            .field("body", &self.body)
            .finish()
    }
}

/// One response: a status code and a JSON body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The body bytes.
    pub body: Vec<u8>,
}

impl Response {
    /// A response whose body is the compact JSON text of `value`.
    pub fn json(status: u16, value: &Value) -> Response {
        Response {
            status,
            body: value.to_string().into_bytes(),
        }
    }

    /// Returns the body as JSON, or `Value::Null` when it is not JSON.
    pub fn body_json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// Returns the bytes of the whole response, with `Connection: close`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            reason_phrase(self.status),
            self.body.len()
        )
        .into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Why a request could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The bytes are not a request of the accepted form.
    Malformed,
    /// The request line and headers exceed [`MAX_HEAD_BYTES`].
    HeadTooLarge,
    /// The declared body exceeds the bound of the stand-in.
    BodyTooLarge,
    /// The connection closed before the request was whole.
    Closed,
}

impl ReadError {
    /// The response that the stand-in sends for this failure, when it can still send one.
    pub fn response(self) -> Option<Response> {
        let (status, reason) = match self {
            ReadError::Malformed => (400, "malformed_request"),
            ReadError::HeadTooLarge => (400, "head_too_large"),
            ReadError::BodyTooLarge => (413, "body_too_large"),
            ReadError::Closed => return None,
        };
        Some(Response::json(
            status,
            &serde_json::json!({ "reason": reason }),
        ))
    }
}

/// The parsed head of a request and the size of the body that follows it.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    /// The method.
    pub method: String,
    /// The request target.
    pub path: String,
    /// The headers in the order received.
    pub headers: Vec<(String, String)>,
    /// The declared body size.
    pub content_length: usize,
}

/// Parses the head of a request from the start of `bytes`.
///
/// Returns `Ok(None)` while the head is incomplete, and otherwise the head and the number of
/// bytes that it took, including the blank line.
///
/// The cap of [`MAX_HEAD_BYTES`] counts the blank line, so the verdict does not depend on how the
/// bytes arrive: a prefix with no blank line is refused once it holds `MAX_HEAD_BYTES` bytes,
/// because its head can then only end beyond the cap.
pub fn parse_head(bytes: &[u8], max_body: usize) -> Result<Option<(Head, usize)>, ReadError> {
    let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return if bytes.len() >= MAX_HEAD_BYTES {
            Err(ReadError::HeadTooLarge)
        } else {
            Ok(None)
        };
    };
    if end + 4 > MAX_HEAD_BYTES {
        return Err(ReadError::HeadTooLarge);
    }
    let text = std::str::from_utf8(&bytes[..end]).map_err(|_| ReadError::Malformed)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(ReadError::Malformed)?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReadError::Malformed);
    };
    if version != "HTTP/1.1"
        || method.is_empty()
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || !path.starts_with('/')
        || !path.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(ReadError::Malformed);
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(ReadError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err(ReadError::Malformed);
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(ReadError::Malformed);
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    {
        return Err(ReadError::Malformed);
    }
    let lengths: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.as_str())
        .collect();
    let content_length = match lengths.as_slice() {
        [] => 0,
        [one] if !one.is_empty() && one.len() <= 10 && one.bytes().all(|b| b.is_ascii_digit()) => {
            one.parse::<usize>().map_err(|_| ReadError::Malformed)?
        }
        _ => return Err(ReadError::Malformed),
    };
    if content_length > max_body {
        return Err(ReadError::BodyTooLarge);
    }
    Ok(Some((
        Head {
            method: method.to_owned(),
            path: path.to_owned(),
            headers,
            content_length,
        },
        end + 4,
    )))
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Parses one whole request from `bytes`. The bytes must hold the head and exactly the body.
pub fn parse_request(bytes: &[u8], max_body: usize) -> Result<Request, ReadError> {
    let (head, used) = parse_head(bytes, max_body)?.ok_or(ReadError::Closed)?;
    let body = &bytes[used..];
    if body.len() != head.content_length {
        return Err(if body.len() < head.content_length {
            ReadError::Closed
        } else {
            ReadError::Malformed
        });
    }
    Ok(Request {
        method: head.method,
        path: head.path,
        headers: head.headers,
        body: body.to_vec(),
    })
}

/// Reads one request from a stream.
pub async fn read_request<S>(stream: &mut S, max_body: usize) -> Result<Request, ReadError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 4096];
    let (head, used) = loop {
        if let Some(found) = parse_head(&buffer, max_body)? {
            break found;
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| ReadError::Closed)?;
        if read == 0 {
            return Err(ReadError::Closed);
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let mut body = buffer.split_off(used);
    if body.len() > head.content_length {
        return Err(ReadError::Malformed);
    }
    while body.len() < head.content_length {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| ReadError::Closed)?;
        if read == 0 {
            return Err(ReadError::Closed);
        }
        body.extend_from_slice(&chunk[..read]);
        if body.len() > head.content_length {
            return Err(ReadError::Malformed);
        }
    }
    Ok(Request {
        method: head.method,
        path: head.path,
        headers: head.headers,
        body,
    })
}

/// Why a bind address was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BindRefused {
    /// The text is not an address with a port.
    #[error("the bind address is not of the form 127.0.0.1:<port>")]
    NotAnAddress,
    /// The address is not the IPv4 loopback address.
    #[error("the stand-in binds only to 127.0.0.1")]
    NotLoopback,
}

/// Parses a bind address and refuses every address other than `127.0.0.1`.
pub fn loopback_address(text: &str) -> Result<SocketAddr, BindRefused> {
    let address: SocketAddr = text.parse().map_err(|_| BindRefused::NotAnAddress)?;
    if address.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(BindRefused::NotLoopback);
    }
    Ok(address)
}

/// Binds a listener on a loopback address that [`loopback_address`] accepts.
pub async fn bind_loopback(text: &str) -> std::io::Result<TcpListener> {
    let address = loopback_address(text)
        .map_err(|refused| std::io::Error::new(std::io::ErrorKind::InvalidInput, refused))?;
    TcpListener::bind(address).await
}

/// The bounds that the server keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most connections that are open at one time. A later connection waits in the listen
    /// queue until an open one ends.
    pub max_connections: usize,
    /// The time from the start of a connection until its request is whole. A request that is not
    /// whole by then receives `408` and the connection closes.
    pub request_deadline: Duration,
    /// The time allowed to write the response and close the connection.
    pub write_deadline: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_connections: 64,
            request_deadline: Duration::from_secs(10),
            write_deadline: Duration::from_secs(10),
        }
    }
}

/// The handler that answers each request.
type SharedHandler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// A source of connections for the server.
trait Accept {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Waits for the next connection. `None` means that the source has ended.
    fn next(&mut self) -> impl Future<Output = Option<Self::Stream>>;
}

impl Accept for TcpListener {
    type Stream = TcpStream;

    async fn next(&mut self) -> Option<TcpStream> {
        loop {
            if let Ok((stream, peer)) = self.accept().await {
                if peer.ip().is_loopback() {
                    return Some(stream);
                }
            }
        }
    }
}

/// Reads one request from `stream`, answers it, and closes the connection, inside the deadlines
/// of `limits`.
async fn answer<S>(mut stream: S, max_body: usize, handler: &SharedHandler, limits: Limits)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let read = tokio::time::timeout(limits.request_deadline, read_request(&mut stream, max_body));
    let response = match read.await {
        Ok(Ok(request)) => Some(handler(request)),
        Ok(Err(failure)) => failure.response(),
        Err(_) => Some(Response::json(
            408,
            &serde_json::json!({ "reason": "request_timeout" }),
        )),
    };
    if let Some(response) = response {
        let write = async {
            stream.write_all(&response.to_bytes()).await?;
            stream.shutdown().await
        };
        let _ = tokio::time::timeout(limits.write_deadline, write).await;
    }
}

/// Serves the connections of `source` until `shutdown` completes or the source ends, then stops
/// every connection that is still open.
async fn serve_from<A>(
    mut source: A,
    max_body: usize,
    handler: SharedHandler,
    shutdown: impl Future<Output = ()>,
    limits: Limits,
) where
    A: Accept,
{
    tokio::pin!(shutdown);
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        let permit = tokio::select! {
            () = &mut shutdown => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let stream = tokio::select! {
            () = &mut shutdown => break,
            next = source.next() => match next {
                Some(stream) => stream,
                None => break,
            },
        };
        let handler = Arc::clone(&handler);
        tasks.spawn(async move {
            answer(stream, max_body, &handler, limits).await;
            drop(permit);
        });
    }
    tasks.shutdown().await;
}

/// Serves one request per connection with `handler` until `shutdown` completes, within the
/// default [`Limits`].
pub async fn serve<H>(
    listener: TcpListener,
    max_body: usize,
    handler: Arc<H>,
    shutdown: impl Future<Output = ()>,
) where
    H: Fn(Request) -> Response + Send + Sync + 'static,
{
    serve_with_limits(listener, max_body, handler, shutdown, Limits::default()).await;
}

/// Serves one request per connection with `handler` until `shutdown` completes, within `limits`.
/// When `shutdown` completes, every connection that is still open is stopped.
pub async fn serve_with_limits<H>(
    listener: TcpListener,
    max_body: usize,
    handler: Arc<H>,
    shutdown: impl Future<Output = ()>,
    limits: Limits,
) where
    H: Fn(Request) -> Response + Send + Sync + 'static,
{
    let handler: SharedHandler = handler;
    serve_from(listener, max_body, handler, shutdown, limits).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::DuplexStream;
    use tokio::sync::{mpsc, oneshot};

    /// A source of in-memory connections that a test feeds.
    struct Feed(mpsc::UnboundedReceiver<DuplexStream>);

    impl Accept for Feed {
        type Stream = DuplexStream;

        async fn next(&mut self) -> Option<DuplexStream> {
            self.0.recv().await
        }
    }

    fn ok_handler() -> SharedHandler {
        Arc::new(|_| Response::json(200, &serde_json::json!({ "ok": true })))
    }

    fn limits(max_connections: usize, request_ms: u64, write_ms: u64) -> Limits {
        Limits {
            max_connections,
            request_deadline: Duration::from_millis(request_ms),
            write_deadline: Duration::from_millis(write_ms),
        }
    }

    const GET: &[u8] = b"GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    async fn status_of(client: &mut DuplexStream) -> u16 {
        let mut answer = Vec::new();
        client
            .read_to_end(&mut answer)
            .await
            .expect("the answer reads");
        let text = String::from_utf8(answer).expect("the answer is text");
        text.split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status code")
    }

    fn head_of_length(length: usize) -> Vec<u8> {
        let end = b"\r\n\r\n";
        let mut head = b"GET / HTTP/1.1\r\nX: ".to_vec();
        head.resize(length - end.len(), b'a');
        head.extend_from_slice(end);
        assert_eq!(head.len(), length);
        head
    }

    #[test]
    fn the_head_cap_counts_the_blank_line_and_does_not_depend_on_how_bytes_arrive() {
        let at_cap = head_of_length(MAX_HEAD_BYTES);
        let over = head_of_length(MAX_HEAD_BYTES + 1);
        assert!(matches!(parse_head(&at_cap, 0), Ok(Some((_, used))) if used == MAX_HEAD_BYTES));
        assert_eq!(parse_head(&over, 0).err(), Some(ReadError::HeadTooLarge));
        // Each cut inside or just before the blank line gives the verdict of the whole head.
        for cut in MAX_HEAD_BYTES - 5..MAX_HEAD_BYTES {
            assert!(
                matches!(parse_head(&at_cap[..cut], 0), Ok(None)),
                "a prefix of {cut} bytes of a head at the cap waits for more"
            );
        }
        for cut in MAX_HEAD_BYTES - 4..=MAX_HEAD_BYTES + 1 {
            let verdict = parse_head(&over[..cut], 0);
            assert!(
                matches!(verdict, Ok(None) | Err(ReadError::HeadTooLarge)),
                "a prefix of {cut} bytes of a head over the cap is never accepted"
            );
            if cut >= MAX_HEAD_BYTES {
                assert_eq!(verdict.err(), Some(ReadError::HeadTooLarge), "{cut}");
            }
        }
    }

    #[tokio::test]
    async fn a_byte_at_a_time_read_gives_the_verdict_of_a_whole_read() {
        for (head, accepted) in [
            (head_of_length(MAX_HEAD_BYTES), true),
            (head_of_length(MAX_HEAD_BYTES + 1), false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(1);
            let writer = tokio::spawn(async move {
                let _ = client.write_all(&head).await;
                client
            });
            let read = read_request(&mut server, 0).await;
            assert_eq!(read.is_ok(), accepted, "{:?}", read.err());
            drop(server);
            let _ = writer.await;
        }
    }

    #[test]
    fn the_debug_form_of_a_request_redacts_the_authorization_value() {
        let request = Request::new(
            "POST",
            "/x",
            &[
                ("authorization", "Bearer secret-value"),
                ("X-Other", "kept"),
            ],
            b"",
        );
        let text = format!("{request:?}");
        assert!(!text.contains("secret-value"), "{text}");
        assert!(
            text.contains("<redacted>") && text.contains("kept"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_silent_client_receives_408_at_the_request_deadline() {
        let (mut client, server) = tokio::io::duplex(4096);
        let started = Instant::now();
        let task = tokio::spawn(async move {
            answer(server, 1024, &ok_handler(), limits(1, 100, 1000)).await;
        });
        assert_eq!(status_of(&mut client).await, 408);
        assert!(started.elapsed() >= Duration::from_millis(100));
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the connection ends")
            .expect("the task ends");
    }

    #[tokio::test]
    async fn a_client_that_does_not_read_is_cut_at_the_write_deadline() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(GET).await.expect("the request is written");
        let large: SharedHandler =
            Arc::new(|_| Response::json(200, &serde_json::json!({ "pad": "x".repeat(65_536) })));
        let finished = tokio::time::timeout(
            Duration::from_secs(5),
            answer(server, 1024, &large, limits(1, 1000, 100)),
        )
        .await;
        assert!(finished.is_ok(), "the write stops at its deadline");
        drop(client);
    }

    #[tokio::test]
    async fn the_connection_cap_holds_a_later_connection_until_an_open_one_ends() {
        let (feed, source) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_from(
            Feed(source),
            1024,
            ok_handler(),
            async {
                let _ = stopped.await;
            },
            limits(1, 300, 1000),
        ));
        let (mut silent, silent_server) = tokio::io::duplex(4096);
        let (mut prompt, prompt_server) = tokio::io::duplex(4096);
        feed.send(silent_server)
            .expect("the server takes the connection");
        feed.send(prompt_server)
            .expect("the server takes the connection");
        let started = Instant::now();
        prompt.write_all(GET).await.expect("the request is written");
        assert_eq!(status_of(&mut prompt).await, 200);
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "the second connection waited for the first: {:?}",
            started.elapsed()
        );
        assert_eq!(status_of(&mut silent).await, 408);
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server stops")
            .expect("the server task ends");
    }

    #[tokio::test]
    async fn shutdown_stops_every_open_connection() {
        let (feed, source) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_from(
            Feed(source),
            1024,
            ok_handler(),
            async {
                let _ = stopped.await;
            },
            limits(4, 60_000, 60_000),
        ));
        let (mut silent, silent_server) = tokio::io::duplex(4096);
        feed.send(silent_server)
            .expect("the server takes the connection");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server stops before the request deadline")
            .expect("the server task ends");
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), silent.read_to_end(&mut rest))
            .await
            .expect("the connection is closed");
        assert!(matches!(read, Ok(0)), "{read:?}");
    }
}
