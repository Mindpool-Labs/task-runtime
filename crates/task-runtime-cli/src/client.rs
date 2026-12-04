//! A blocking client of the local API: one request line out, one answer line in.
//!
//! Before the client writes a byte, it asks the kernel for the user of the socket peer and
//! refuses a peer that is not the expected daemon user. Each answer must name the protocol
//! version, repeat the request identifier, and be exactly one success or one refusal. One
//! deadline covers the request and the complete answer.

use serde_json::Value;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};
use task_runtime_core::local_api::{
    decode_response, encode_line, Call, RequestFrame, ResponseFrame, MAX_FRAME_BYTES,
    PROTOCOL_VERSION,
};

/// The longest wait for an answer. An export or a backup of a large task can take a while.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

/// Why a call did not produce an answer.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The request does not name a call of this protocol version.
    #[error("the request is not a valid call: {0}")]
    Request(String),
    /// The socket failed.
    #[error("the daemon cannot be reached: {0}")]
    Io(#[from] io::Error),
    /// The socket peer is not the expected daemon user.
    #[error("the socket peer is refused: {0}")]
    Peer(String),
    /// The daemon closed the connection or sent something that is not an answer to the request.
    #[error("the daemon sent no valid answer: {0}")]
    Protocol(String),
}

fn protocol(text: &str) -> ClientError {
    ClientError::Protocol(text.to_owned())
}

/// Builds the request frame of a call, and checks it against the local API. A request that the
/// daemon would refuse as malformed never leaves the process.
pub fn request(id: String, method: &str, params: Value) -> Result<RequestFrame, ClientError> {
    let frame = RequestFrame {
        v: PROTOCOL_VERSION,
        id,
        method: method.to_owned(),
        params,
    };
    Call::from_frame(&frame).map_err(|reason| ClientError::Request(reason.to_string()))?;
    Ok(frame)
}

/// The kernel users of a connection: the user of the peer and the user of this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelUsers {
    /// The user of the socket peer.
    pub peer: u32,
    /// The effective user of this process.
    pub own: u32,
}

/// Asks the kernel for the user of the peer of `stream` and for the user of this process. The
/// user of this process is the peer user of one end of a new socket pair.
///
/// The stream keeps its blocking mode.
pub fn kernel_users(stream: &UnixStream) -> io::Result<KernelUsers> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let _entered = runtime.enter();
    let probe = stream.try_clone()?;
    // The copy shares the open file with `stream`, so the blocking mode returns afterward.
    let users = probe.set_nonblocking(true).and_then(|()| {
        let probe = tokio::net::UnixStream::from_std(probe)?;
        let peer = probe.peer_cred()?.uid();
        let (one, _other) = tokio::net::UnixStream::pair()?;
        let own = one.peer_cred()?.uid();
        Ok(KernelUsers { peer, own })
    });
    stream.set_nonblocking(false)?;
    users
}

/// Checks that an answer is exactly one answer to the request `id`.
///
/// The answer must name [`PROTOCOL_VERSION`]. A success holds a result and no error; a refusal
/// holds an error and no result. The answer must repeat `id`. Only a refusal may name no
/// request: the daemon sends one when it refuses the connection before it reads a frame.
pub fn check_response(response: &ResponseFrame, id: &str) -> Result<(), ClientError> {
    if response.v != PROTOCOL_VERSION {
        return Err(protocol("the answer names another protocol version"));
    }
    let one_shape = matches!(
        (response.ok, &response.result, &response.error),
        (true, Some(_), None) | (false, None, Some(_))
    );
    if !one_shape {
        return Err(protocol(
            "the answer is not exactly one success or one refusal",
        ));
    }
    match response.id.as_deref() {
        Some(named) if named == id => Ok(()),
        Some(_) => Err(protocol("the answer names another request")),
        None if !response.ok => Ok(()),
        None => Err(protocol("a success names no request")),
    }
}

/// One connection to the daemon.
pub struct Client {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next: u64,
    timeout: Duration,
}

impl Client {
    /// Wraps a connected stream after the kernel names the expected daemon user as the user of
    /// the peer. `None` expects the user of this process. Nothing is written before this check.
    pub fn new(stream: UnixStream, expected_uid: Option<u32>) -> Result<Self, ClientError> {
        let users = kernel_users(&stream).map_err(|failure| {
            ClientError::Peer(format!("the kernel does not name the peer user: {failure}"))
        })?;
        let expected = expected_uid.unwrap_or(users.own);
        if users.peer != expected {
            return Err(ClientError::Peer(format!(
                "the peer is user {}, not the daemon user {expected}",
                users.peer
            )));
        }
        let writer = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
            next: 0,
            timeout: ANSWER_TIMEOUT,
        })
    }

    /// Sets the one deadline that covers each later request and its complete answer.
    pub fn set_answer_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Sends one call, given by its method and parameters, and returns the answer. The request
    /// is checked with [`request`] first, and the answer with [`check_response`].
    pub fn call(&mut self, method: &str, params: Value) -> Result<ResponseFrame, ClientError> {
        self.next += 1;
        let frame = request(format!("cli-{}", self.next), method, params)?;
        let line =
            encode_line(&frame).map_err(|reason| ClientError::Request(reason.to_string()))?;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| ClientError::Request("the answer timeout is too long".to_owned()))?;
        if let Err(failure) = self.send(&line, deadline) {
            // The daemon refuses an unmapped peer and closes before it reads a frame, so the
            // write can fail while that refusal still waits to be read.
            let refusal = self
                .receive(deadline)
                .ok()
                .and_then(|answer| decode_response(&answer).ok())
                .filter(|response| response.id.is_none())
                .filter(|response| check_response(response, &frame.id).is_ok());
            return refusal.ok_or(failure);
        }
        let answer = self.receive(deadline)?;
        let response = decode_response(&answer).map_err(|reason| {
            ClientError::Protocol(format!("the answer is malformed: {reason}"))
        })?;
        check_response(&response, &frame.id)?;
        Ok(response)
    }

    fn send(&mut self, line: &[u8], deadline: Instant) -> Result<(), ClientError> {
        let mut sent = 0;
        while sent < line.len() {
            self.writer.set_write_timeout(Some(remaining(deadline)?))?;
            match self.writer.write(&line[sent..]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(count) => sent += count,
                Err(failure) if failure.kind() == io::ErrorKind::Interrupted => {}
                Err(failure) => return Err(failure.into()),
            }
        }
        Ok(())
    }

    /// Reads one line of at most [`MAX_FRAME_BYTES`], with its line break, before `deadline`.
    fn receive(&mut self, deadline: Instant) -> Result<Vec<u8>, ClientError> {
        let mut answer = Vec::new();
        loop {
            self.reader
                .get_ref()
                .set_read_timeout(Some(remaining(deadline)?))?;
            let available = match self.reader.fill_buf() {
                Ok(available) => available,
                Err(failure) if failure.kind() == io::ErrorKind::Interrupted => continue,
                Err(failure) => return Err(failure.into()),
            };
            if available.is_empty() {
                return Err(protocol(if answer.is_empty() {
                    "the connection closed"
                } else {
                    "the answer has no line break"
                }));
            }
            let (taken, ended) = match available.iter().position(|byte| *byte == b'\n') {
                Some(at) => (at + 1, true),
                None => (available.len(), false),
            };
            // A line without its break yet still needs one more byte for it.
            let needed = answer.len() + taken + usize::from(!ended);
            if needed > MAX_FRAME_BYTES {
                return Err(protocol(
                    "the answer has no line break within the frame bound",
                ));
            }
            answer.extend_from_slice(&available[..taken]);
            self.reader.consume(taken);
            if ended {
                return Ok(answer);
            }
        }
    }
}

/// Returns the time left before `deadline`, or a timeout when none is left.
fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no complete answer arrived in time",
        )
        .into());
    }
    Ok(left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use task_runtime_core::local_api::WireError;

    fn refusal() -> WireError {
        WireError {
            reason_code: "AUTH_PEER_UNMAPPED".to_owned(),
            message: "the peer maps to no role".to_owned(),
            correlation_id: "cor_00000000000000000000000000000001".to_owned(),
            state: None,
            state_version: None,
            retryable: false,
            retry_condition: "none".to_owned(),
        }
    }

    fn frame(
        id: Option<&str>,
        ok: bool,
        result: Option<Value>,
        error: Option<WireError>,
    ) -> ResponseFrame {
        ResponseFrame {
            v: PROTOCOL_VERSION,
            id: id.map(str::to_owned),
            ok,
            result,
            error,
        }
    }

    #[test]
    fn a_well_formed_answer_passes() {
        let success = frame(Some("cli-1"), true, Some(json!({})), None);
        assert!(check_response(&success, "cli-1").is_ok());
        let refused = frame(Some("cli-1"), false, None, Some(refusal()));
        assert!(check_response(&refused, "cli-1").is_ok());
        let connection = frame(None, false, None, Some(refusal()));
        assert!(check_response(&connection, "cli-1").is_ok());
    }

    #[test]
    fn a_malformed_answer_is_refused() {
        let cases = [
            frame(Some("cli-1"), true, None, None),
            frame(Some("cli-1"), true, Some(json!({})), Some(refusal())),
            frame(Some("cli-1"), false, None, None),
            frame(Some("cli-1"), false, Some(json!({})), Some(refusal())),
            frame(Some("cli-2"), true, Some(json!({})), None),
            frame(Some("cli-2"), false, None, Some(refusal())),
            frame(None, true, Some(json!({})), None),
            frame(None, false, None, None),
        ];
        for case in cases {
            assert!(
                matches!(
                    check_response(&case, "cli-1"),
                    Err(ClientError::Protocol(_))
                ),
                "{case:?}"
            );
        }
        let mut other_version = frame(Some("cli-1"), true, Some(json!({})), None);
        other_version.v = PROTOCOL_VERSION + 1;
        assert!(matches!(
            check_response(&other_version, "cli-1"),
            Err(ClientError::Protocol(_))
        ));
    }

    #[test]
    fn the_kernel_names_this_user_as_the_peer_of_a_pair() {
        let (one, _other) = UnixStream::pair().unwrap();
        let users = kernel_users(&one).unwrap();
        assert_eq!(users.peer, users.own);
        // The stream is blocking again after the check.
        one.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut byte = [0_u8; 1];
        let failure = std::io::Read::read(&mut &one, &mut byte).unwrap_err();
        assert!(matches!(
            failure.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn a_peer_of_another_user_is_refused_before_a_write() {
        let (one, other) = UnixStream::pair().unwrap();
        let own = kernel_users(&one).unwrap().own;
        let refused = Client::new(one, Some(own.wrapping_add(1)));
        assert!(matches!(refused, Err(ClientError::Peer(_))));
        other.set_nonblocking(true).unwrap();
        let mut byte = [0_u8; 1];
        // The client closed without a write: the read finds the end, not a request.
        assert_eq!(std::io::Read::read(&mut &other, &mut byte).unwrap(), 0);
    }

    #[test]
    fn one_deadline_covers_an_answer_that_trickles_in() {
        let (one, other) = UnixStream::pair().unwrap();
        let mut client = Client::new(one, None).unwrap();
        client.set_answer_timeout(Duration::from_millis(300));
        let writer = std::thread::spawn(move || {
            let mut other = other;
            let mut request = Vec::new();
            let mut reader = BufReader::new(other.try_clone().unwrap());
            reader.read_until(b'\n', &mut request).unwrap();
            // Each byte comes well within any one read timeout, but the answer never ends.
            for _ in 0..100 {
                if other.write_all(b" ").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let failure = client.call("health", json!({})).unwrap_err();
        assert!(matches!(failure, ClientError::Io(_)), "{failure:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn an_answer_to_another_request_is_refused() {
        let (one, other) = UnixStream::pair().unwrap();
        let mut client = Client::new(one, None).unwrap();
        let server = std::thread::spawn(move || {
            let mut reader = BufReader::new(other.try_clone().unwrap());
            let mut request = Vec::new();
            reader.read_until(b'\n', &mut request).unwrap();
            let mut other = other;
            other
                .write_all(b"{\"v\":1,\"id\":\"cli-9\",\"ok\":true,\"result\":{}}\n")
                .unwrap();
        });
        let failure = client.call("health", json!({})).unwrap_err();
        assert!(matches!(failure, ClientError::Protocol(_)), "{failure:?}");
        server.join().unwrap();
    }
}
