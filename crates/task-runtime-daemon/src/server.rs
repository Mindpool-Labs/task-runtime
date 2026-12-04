//! The Unix-socket server of the local API.
//!
//! The server binds one socket path with a restrictive mode. The parent of the socket must be a
//! directory that the daemon user owns with mode `0700` or stricter, on a canonical path whose
//! ancestors other users cannot change. The server refuses a socket path that is a symbolic link,
//! that names something other than a socket, that another user owns, or whose socket another
//! process may still serve. It removes the socket file at the end only while that file is still
//! the one that its own bind created.
//!
//! For each connection the server asks the kernel for the credentials of the peer, checks that
//! the role map names the peer user, and passes only that user to the runtime. A peer that the
//! role map does not name gets one refusal and is closed before the server reads a frame. A
//! connection beyond the limit is closed at once, after one write attempt that never waits.
//!
//! A connection carries newline-ended JSON frames, as `task_runtime_core::local_api` defines them.
//! A line longer than the frame bound, a line that is not one strict request frame, or a line that
//! does not arrive within the read timeout ends the connection after one refusal. An answer that
//! the peer does not take within the write timeout ends the connection. A well-formed frame whose
//! method or parameters are refused gets a refusal, and the connection stays open.
//!
//! The server stops when its shutdown future completes. It accepts no new connection, lets each
//! connection finish the call that it is running, waits up to the grace period, and removes the
//! socket file.

use crate::dispatch;
use std::future::Future;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use task_runtime_core::error::RuntimeError;
use task_runtime_core::local_api::{
    decode_request, encode_line, Call, ResponseFrame, MAX_FRAME_BYTES,
};
use task_runtime_core::reason::ReasonCode;
use task_runtime_runtime::error::error;
use task_runtime_runtime::runtime::{Principal, Runtime};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;

/// The socket modes that the server accepts: owner only, or owner and group.
pub const ALLOWED_SOCKET_MODES: [u32; 2] = [0o600, 0o660];

/// The mode bits of the socket parent that must be clear: every group and other permission.
const PARENT_OPEN_BITS: u32 = 0o077;

/// The mode bits that let the group or other users change the entries of an ancestor.
const ANCESTOR_WRITE_BITS: u32 = 0o022;

/// The sticky bit: only the owner of an entry may rename or remove it.
const STICKY_BIT: u32 = 0o1000;

/// The longest wait for a refused peer to close its end.
const REFUSAL_LINGER: Duration = Duration::from_secs(1);

/// Why the server could not bind or serve.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The socket path or mode is not usable.
    #[error("the socket path is refused: {0}")]
    Refused(String),
    /// An operating system call failed.
    #[error("an I/O call failed: {0}")]
    Io(#[from] io::Error),
}

/// The limits of the server.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    /// The path of the socket, as the configuration names it. [`serve`] removes only the socket
    /// file that its [`BoundSocket`] records.
    pub socket_path: PathBuf,
    /// The most connections served at once. A connection beyond it is closed at once.
    pub max_connections: usize,
    /// The longest wait for the next frame of a connection.
    pub read_timeout: Duration,
    /// The longest wait for the peer to take one complete answer.
    pub write_timeout: Duration,
    /// The longest wait for the open connections after the shutdown begins.
    pub shutdown_grace: Duration,
}

impl ServeOptions {
    /// Returns the default limits for a socket path.
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            max_connections: 64,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(10),
        }
    }
}

/// A socket that [`bind`] created: the listener, the path, and the device and inode of the
/// socket file.
#[derive(Debug)]
pub struct BoundSocket {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl BoundSocket {
    /// Returns the path of the socket.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the device and inode of the socket file that the bind created.
    pub fn identity(&self) -> (u64, u64) {
        self.identity
    }
}

fn refused(text: &str) -> ServeError {
    ServeError::Refused(text.to_owned())
}

/// Returns the effective user of this process, as the kernel gives it for one end of a new
/// socket pair. Must be called inside a Tokio runtime.
pub fn effective_uid() -> io::Result<u32> {
    let (one, _other) = UnixStream::pair()?;
    Ok(one.peer_cred()?.uid())
}

/// Checks that `parent` is a directory that `uid` owns with no group or other permission, on a
/// canonical path, and that the group or other users cannot change any ancestor.
///
/// An ancestor must be owned by `uid` or by the superuser. An ancestor that the group or other
/// users may write must have the sticky bit, so that only `uid` can rename the next component.
pub fn check_parent(parent: &Path, uid: u32) -> Result<(), ServeError> {
    let meta = std::fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(refused("the socket parent is not a plain directory"));
    }
    if meta.uid() != uid {
        return Err(refused("the socket parent is not owned by the daemon user"));
    }
    if meta.mode() & PARENT_OPEN_BITS != 0 {
        return Err(refused(
            "the socket parent gives a permission to the group or to other users",
        ));
    }
    if std::fs::canonicalize(parent)? != parent {
        return Err(refused("the socket parent path is not canonical"));
    }
    for ancestor in parent.ancestors().skip(1) {
        let meta = std::fs::symlink_metadata(ancestor)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(refused(
                "an ancestor of the socket parent is not a directory",
            ));
        }
        if meta.uid() != uid && meta.uid() != 0 {
            return Err(refused(
                "an ancestor of the socket parent is owned by another user",
            ));
        }
        if meta.mode() & ANCESTOR_WRITE_BITS != 0 && meta.mode() & STICKY_BIT == 0 {
            return Err(refused(
                "other users may change an ancestor of the socket parent",
            ));
        }
    }
    Ok(())
}

/// Returns the device and inode of the socket file at `path` when `uid` owns it, without
/// following a symbolic link.
fn owned_socket(path: &Path, uid: u32) -> io::Result<Option<(u64, u64)>> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok((meta.file_type().is_socket() && meta.uid() == uid).then(|| (meta.dev(), meta.ino())))
}

/// Removes the file at `path` only while it is still the socket with `identity`. Returns
/// whether it removed the file.
fn remove_socket_if(path: &Path, identity: (u64, u64)) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(failure) if failure.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(failure) => return Err(failure),
    };
    if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != identity {
        return Ok(false);
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

/// Removes an existing socket file at `path` only when the daemon user owns it and a connection
/// attempt proves that no process serves it.
fn remove_stale_socket(path: &Path, uid: u32) -> Result<(), ServeError> {
    let Some(identity) = owned_socket(path, uid)? else {
        return Err(refused("the existing socket is owned by another user"));
    };
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => return Err(refused("another process serves the socket")),
        Err(failure)
            if matches!(
                failure.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) => {}
        Err(_) => return Err(refused("the existing socket cannot be proved stale")),
    }
    remove_socket_if(path, identity)?;
    Ok(())
}

/// Binds the socket at an absolute path and sets its mode.
///
/// The mode must be one of [`ALLOWED_SOCKET_MODES`]. The parent must pass [`check_parent`] for
/// the effective user. A path that is a symbolic link, or that names a file other than a socket,
/// is refused. An existing socket is removed only when the effective user owns it and a
/// connection attempt is refused or finds no socket. Any other result of that attempt refuses the
/// bind. Must be called inside a Tokio runtime.
pub fn bind(path: &Path, mode: u32) -> Result<BoundSocket, ServeError> {
    if !ALLOWED_SOCKET_MODES.contains(&mode) {
        return Err(refused("the socket mode is not 0600 or 0660"));
    }
    if !path.is_absolute() {
        return Err(refused("the socket path is not absolute"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| refused("the socket path has no parent"))?;
    let uid = effective_uid()?;
    check_parent(parent, uid)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(refused("the socket path is a symbolic link"));
        }
        Ok(meta) if meta.file_type().is_socket() => remove_stale_socket(path, uid)?,
        Ok(_) => return Err(refused("the socket path names another kind of file")),
        Err(failure) if failure.kind() == io::ErrorKind::NotFound => {}
        Err(failure) => return Err(failure.into()),
    }
    let listener = UnixListener::bind(path)?;
    let Some(identity) = owned_socket(path, uid)? else {
        return Err(refused("the socket changed while it was bound"));
    };
    let finished = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(ServeError::from)
        .and_then(|()| {
            let meta = std::fs::symlink_metadata(path)?;
            let same = meta.file_type().is_socket()
                && (meta.dev(), meta.ino()) == identity
                && meta.uid() == uid
                && meta.mode() & 0o777 == mode;
            if same {
                Ok(())
            } else {
                Err(refused("the socket changed while it was bound"))
            }
        });
    if let Err(failure) = finished {
        drop(listener);
        let _ = remove_socket_if(path, identity);
        return Err(failure);
    }
    Ok(BoundSocket {
        listener,
        path: path.to_path_buf(),
        identity,
    })
}

/// A source of accepted connections.
pub trait Incoming: Send {
    /// Waits for the next connection. `None` means that the source has ended.
    fn next(&mut self) -> impl Future<Output = io::Result<Option<UnixStream>>> + Send;
}

impl Incoming for UnixListener {
    async fn next(&mut self) -> io::Result<Option<UnixStream>> {
        self.accept().await.map(|(stream, _)| Some(stream))
    }
}

/// Connections that another part of the process accepted, such as one end of a socket pair.
impl Incoming for mpsc::Receiver<UnixStream> {
    async fn next(&mut self) -> io::Result<Option<UnixStream>> {
        Ok(self.recv().await)
    }
}

/// Serves the bound socket until `shutdown` completes. Then it removes the socket file, but only
/// while the file at the path is still the socket that the bind created.
pub async fn serve(
    bound: BoundSocket,
    runtime: Runtime,
    options: ServeOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ServeError> {
    let BoundSocket {
        listener,
        path,
        identity,
    } = bound;
    let served = serve_incoming(listener, runtime, options, shutdown).await;
    match remove_socket_if(&path, identity) {
        Ok(true) => {}
        Ok(false) => tracing::warn!("the socket file was replaced and is left in place"),
        Err(failure) => tracing::warn!(error = %failure, "the socket file cannot be removed"),
    }
    served
}

/// The per-connection limits.
#[derive(Clone, Copy, Debug)]
struct Limits {
    read_timeout: Duration,
    write_timeout: Duration,
}

/// Serves the connections of `incoming` until `shutdown` completes or the source ends.
///
/// The source is dropped before the open connections drain, so no connection is accepted after
/// the shutdown begins.
pub async fn serve_incoming(
    mut incoming: impl Incoming,
    runtime: Runtime,
    options: ServeOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ServeError> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut connections = JoinSet::new();
    let permits = Arc::new(Semaphore::new(
        options.max_connections.min(Semaphore::MAX_PERMITS),
    ));
    let limits = Limits {
        read_timeout: options.read_timeout,
        write_timeout: options.write_timeout,
    };
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = incoming.next() => match accepted {
                Ok(None) => break,
                Ok(Some(stream)) => {
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        refuse_busy(stream);
                        continue;
                    };
                    let runtime = runtime.clone();
                    let stop = stop_rx.clone();
                    connections.spawn(async move {
                        connection(stream, runtime, limits, stop).await;
                        drop(permit);
                    });
                }
                Err(failure) => {
                    tracing::warn!(error = %failure, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    drop(incoming);
    let _ = stop_tx.send(true);
    let drained = tokio::time::timeout(options.shutdown_grace, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tracing::warn!("connections outlived the shutdown grace and were aborted");
        connections.shutdown().await;
    }
    Ok(())
}

/// Closes a connection beyond the limit in the accept loop. The stream gets one nonblocking
/// write of a refusal, which never waits for the peer, and closes when it drops.
fn refuse_busy(stream: UnixStream) {
    let busy = error(
        ReasonCode::DependencyUnavailable,
        "the daemon serves too many connections",
    );
    let Ok(line) = encode_line(&ResponseFrame::failure(None, &busy)) else {
        return;
    };
    // The standard stream keeps the nonblocking mode of the Tokio stream.
    if let Ok(stream) = stream.into_std() {
        let _ = (&stream).write(&line);
    }
}

/// One frame as the reader found it.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// One line with its line break.
    Line(Vec<u8>),
    /// The peer closed the connection between two frames.
    End,
    /// The peer closed the connection inside a frame.
    Truncated,
    /// The line is longer than the bound.
    Oversized,
}

/// Reads one frame of at most `max` bytes, with its line break. It never buffers more than
/// `max` bytes of one line.
pub async fn read_frame<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> io::Result<Frame> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if line.is_empty() {
                Frame::End
            } else {
                Frame::Truncated
            });
        }
        if let Some(at) = available.iter().position(|byte| *byte == b'\n') {
            if line.len() + at + 1 > max {
                return Ok(Frame::Oversized);
            }
            line.extend_from_slice(&available[..=at]);
            reader.consume(at + 1);
            return Ok(Frame::Line(line));
        }
        // A line without its break yet still needs one more byte for it.
        if line.len() + available.len() + 1 > max {
            return Ok(Frame::Oversized);
        }
        let taken = available.len();
        line.extend_from_slice(available);
        reader.consume(taken);
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &ResponseFrame,
    timeout: Duration,
) -> bool {
    let line = match encode_line(frame) {
        Ok(line) => line,
        Err(reason) => {
            let too_long = error(reason, "the answer exceeds the frame bound");
            match encode_line(&ResponseFrame::failure(frame.id.clone(), &too_long)) {
                Ok(line) => line,
                Err(_) => return false,
            }
        }
    };
    // One deadline covers the complete answer, so a peer that stops reading cannot hold the
    // connection slot.
    let written = tokio::time::timeout(timeout, async {
        writer.write_all(&line).await?;
        writer.flush().await
    })
    .await;
    matches!(written, Ok(Ok(())))
}

/// Sends one refusal, ends the write side, and waits up to [`REFUSAL_LINGER`] for the peer to
/// close. Bytes from the peer are discarded unread. Some kernels stop naming the user of a peer
/// that has closed, so the wait lets the client check the daemon user before it reads the
/// refusal.
async fn refuse_and_close(stream: UnixStream, refusal: RuntimeError, timeout: Duration) {
    let (mut reader, mut writer) = stream.into_split();
    if !write_frame(
        &mut writer,
        &ResponseFrame::failure(None, &refusal),
        timeout,
    )
    .await
    {
        return;
    }
    let _ = tokio::time::timeout(timeout, writer.shutdown()).await;
    let _ = tokio::time::timeout(REFUSAL_LINGER, async {
        let mut discard = [0_u8; 1024];
        while matches!(reader.read(&mut discard).await, Ok(count) if count > 0) {}
    })
    .await;
}

/// Serves one connection. The principal is the peer user that the kernel names. The role map
/// must name that user before the first frame is read. Each frame checks the role map again
/// before the call runs, so a peer removed from the map is refused at its next frame.
async fn connection(
    stream: UnixStream,
    runtime: Runtime,
    limits: Limits,
    mut stop: watch::Receiver<bool>,
) {
    let write_timeout = limits.write_timeout;
    let principal = match stream.peer_cred() {
        Ok(credentials) => Principal {
            uid: credentials.uid(),
        },
        Err(_) => {
            let refusal = error(
                ReasonCode::AuthPeerUnmapped,
                "the peer credentials are not available",
            );
            refuse_and_close(stream, refusal, write_timeout).await;
            return;
        }
    };
    if let Err(refusal) = runtime.peer(&principal).await {
        refuse_and_close(stream, refusal, write_timeout).await;
        return;
    }
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    loop {
        let frame = tokio::select! {
            _ = stop.changed() => break,
            read = tokio::time::timeout(limits.read_timeout, read_frame(&mut reader, MAX_FRAME_BYTES)) => read,
        };
        let line = match frame {
            Ok(Ok(Frame::Line(line))) => line,
            Ok(Ok(Frame::End)) => break,
            Ok(Ok(Frame::Oversized)) => {
                let refusal = error(ReasonCode::InputAmbiguous, "the frame exceeds the bound");
                write_frame(
                    &mut writer,
                    &ResponseFrame::failure(None, &refusal),
                    write_timeout,
                )
                .await;
                break;
            }
            Ok(Ok(Frame::Truncated)) => {
                let refusal = error(ReasonCode::InputAmbiguous, "the frame has no line break");
                write_frame(
                    &mut writer,
                    &ResponseFrame::failure(None, &refusal),
                    write_timeout,
                )
                .await;
                break;
            }
            Ok(Err(_)) => break,
            Err(_) => {
                let refusal = error(ReasonCode::InputAmbiguous, "no frame arrived in time");
                write_frame(
                    &mut writer,
                    &ResponseFrame::failure(None, &refusal),
                    write_timeout,
                )
                .await;
                break;
            }
        };
        let (answer, close) = answer(&runtime, &principal, &line).await;
        if !write_frame(&mut writer, &answer, write_timeout).await || close {
            break;
        }
    }
    let _ = tokio::time::timeout(write_timeout, writer.shutdown()).await;
}

/// Answers one line. The flag is true when the connection must close after the answer.
async fn answer(runtime: &Runtime, principal: &Principal, line: &[u8]) -> (ResponseFrame, bool) {
    let request = match decode_request(line) {
        Ok(request) => request,
        Err(reason) => {
            let refusal = error(reason, "the frame is not one strict request");
            return (ResponseFrame::failure(None, &refusal), true);
        }
    };
    // The peer must be mapped before anything about the request is acted on.
    if let Err(refusal) = runtime.peer(principal).await {
        return (ResponseFrame::failure(Some(request.id), &refusal), true);
    }
    let call = match Call::from_frame(&request) {
        Ok(call) => call,
        Err(reason) => {
            let refusal = error(reason, "the request is not a call of this version");
            return (ResponseFrame::failure(Some(request.id), &refusal), false);
        }
    };
    let method = request.method.clone();
    match dispatch::handle(runtime, principal, call).await {
        Ok(result) => (ResponseFrame::success(request.id, result), false),
        Err(refusal) => {
            tracing::info!(
                uid = principal.uid,
                method = %method,
                reason = %refusal.reason_code,
                correlation_id = refusal.correlation_id.as_str(),
                "call refused"
            );
            (ResponseFrame::failure(Some(request.id), &refusal), false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn frames(input: &[u8], max: usize) -> Vec<Frame> {
        let mut reader = BufReader::with_capacity(4, input);
        let mut out = Vec::new();
        loop {
            let frame = read_frame(&mut reader, max).await.unwrap();
            let last = !matches!(frame, Frame::Line(_));
            out.push(frame);
            if last {
                return out;
            }
        }
    }

    #[tokio::test]
    async fn a_reader_splits_lines_across_buffer_fills() {
        assert_eq!(
            frames(b"abcdefgh\nij\n", 16).await,
            vec![
                Frame::Line(b"abcdefgh\n".to_vec()),
                Frame::Line(b"ij\n".to_vec()),
                Frame::End,
            ]
        );
    }

    #[tokio::test]
    async fn a_line_at_the_bound_passes_and_one_past_it_is_oversized() {
        assert_eq!(
            frames(b"abcdefg\n", 8).await,
            vec![Frame::Line(b"abcdefg\n".to_vec()), Frame::End]
        );
        assert_eq!(frames(b"abcdefgh\n", 8).await, vec![Frame::Oversized]);
        assert_eq!(frames(b"abcdefghijklmnop", 8).await, vec![Frame::Oversized]);
    }

    #[tokio::test]
    async fn a_line_without_its_break_is_truncated() {
        assert_eq!(frames(b"abc", 8).await, vec![Frame::Truncated]);
    }

    fn mode(path: &Path, bits: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    }

    fn uid_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().uid()
    }

    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        (dir, root)
    }

    #[test]
    fn a_private_owned_canonical_parent_passes() {
        let (_dir, root) = canonical_tempdir();
        let parent = root.join("run");
        std::fs::create_dir(&parent).unwrap();
        mode(&parent, 0o700);
        let uid = uid_of(&parent);
        check_parent(&parent, uid).expect("a private parent passes");
    }

    #[test]
    fn a_parent_open_to_the_group_or_other_users_is_refused() {
        let (_dir, root) = canonical_tempdir();
        let parent = root.join("run");
        std::fs::create_dir(&parent).unwrap();
        let uid = uid_of(&parent);
        for bits in [0o750, 0o710, 0o701, 0o755, 0o770, 0o777] {
            mode(&parent, bits);
            assert!(
                matches!(check_parent(&parent, uid), Err(ServeError::Refused(_))),
                "mode {bits:o}"
            );
        }
    }

    #[test]
    fn a_parent_of_another_user_is_refused() {
        let (_dir, root) = canonical_tempdir();
        let parent = root.join("run");
        std::fs::create_dir(&parent).unwrap();
        mode(&parent, 0o700);
        let other = uid_of(&parent).wrapping_add(1);
        assert!(matches!(
            check_parent(&parent, other),
            Err(ServeError::Refused(_))
        ));
    }

    #[test]
    fn a_linked_or_non_canonical_parent_is_refused() {
        let (_dir, root) = canonical_tempdir();
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        mode(&real, 0o700);
        let uid = uid_of(&real);
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            check_parent(&link, uid),
            Err(ServeError::Refused(_))
        ));
        let dotted = root.join("real").join("..").join("real");
        assert!(matches!(
            check_parent(&dotted, uid),
            Err(ServeError::Refused(_))
        ));
    }

    #[test]
    fn an_ancestor_that_others_may_change_is_refused() {
        let (_dir, root) = canonical_tempdir();
        let middle = root.join("shared");
        let parent = middle.join("run");
        std::fs::create_dir_all(&parent).unwrap();
        mode(&parent, 0o700);
        let uid = uid_of(&parent);
        mode(&middle, 0o777);
        assert!(
            matches!(check_parent(&parent, uid), Err(ServeError::Refused(_))),
            "a world-writable ancestor without the sticky bit"
        );
        mode(&middle, 0o775);
        assert!(
            matches!(check_parent(&parent, uid), Err(ServeError::Refused(_))),
            "a group-writable ancestor without the sticky bit"
        );
        mode(&middle, 0o1777);
        check_parent(&parent, uid).expect("a sticky ancestor passes");
        mode(&middle, 0o755);
        check_parent(&parent, uid).expect("a closed ancestor passes");
    }

    #[test]
    fn removal_needs_the_same_socket_identity() {
        let (_dir, root) = canonical_tempdir();
        let plain = root.join("plain");
        std::fs::write(&plain, b"").unwrap();
        let meta = std::fs::symlink_metadata(&plain).unwrap();
        let identity = (meta.dev(), meta.ino());
        assert!(!remove_socket_if(&plain, identity).unwrap(), "not a socket");
        assert!(plain.exists());
        assert!(!remove_socket_if(&root.join("absent"), identity).unwrap());
    }

    #[tokio::test]
    async fn an_answer_that_the_peer_does_not_take_times_out() {
        let (mut writer, _reader) = tokio::io::duplex(8);
        let frame =
            ResponseFrame::success("1".to_owned(), serde_json::json!({"a": "b".repeat(64)}));
        let started = std::time::Instant::now();
        assert!(!write_frame(&mut writer, &frame, Duration::from_millis(100)).await);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn only_restrictive_modes_bind() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        runtime.block_on(async {
            assert!(matches!(bind(&path, 0o666), Err(ServeError::Refused(_))));
            assert!(matches!(
                bind(Path::new("relative.sock"), 0o600),
                Err(ServeError::Refused(_))
            ));
        });
    }
}
