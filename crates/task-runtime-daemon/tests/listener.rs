//! The socket path rules of the listener, and a client that reaches the daemon through the path.
//!
//! Each test binds a socket file. A host that forbids a process to bind a Unix socket, such as a
//! confined build sandbox, cannot run them: each test then says so on standard error and returns.

mod support;

use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use support::*;
use task_runtime_daemon::server::{bind, serve, BoundSocket, ServeError, ServeOptions};

/// Returns whether this host lets the test bind a Unix socket in `dir`.
fn can_bind(dir: &Path) -> bool {
    let probe = dir.join("probe.sock");
    match std::os::unix::net::UnixListener::bind(&probe) {
        Ok(listener) => {
            drop(listener);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(failure) if failure.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("skipped: this host forbids binding a Unix socket");
            false
        }
        Err(failure) => panic!("the probe socket fails: {failure}"),
    }
}

fn refused(result: Result<BoundSocket, ServeError>) -> bool {
    matches!(result, Err(ServeError::Refused(_)))
}

#[tokio::test]
async fn a_client_reaches_the_daemon_through_the_socket_path_and_shutdown_removes_it() {
    let mut daemon = Daemon::start().await;
    if !can_bind(&daemon.root) {
        return;
    }
    let path = daemon.root.join("api.sock");
    let listener = bind(&path, 0o600).expect("the socket binds");
    let mode = std::fs::metadata(&path)
        .expect("the socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(serve(
        listener,
        daemon.runtime.clone(),
        ServeOptions::new(path.clone()),
        async move {
            let _ = stopped.await;
        },
    ));

    let mut client = Client::connect(&path).await;
    let status = client.call("status", json!({})).await;
    assert!(status.ok, "{:?}", status.error);
    assert_eq!(
        status.result.expect("a result")["peer"]["uid"],
        json!(daemon.uid)
    );
    assert!(refused(bind(&path, 0o600)), "a live socket is refused");

    let _ = stop.send(());
    served
        .await
        .expect("the server task ends")
        .expect("the server stops cleanly");
    assert!(
        client.read().await.is_none(),
        "the open connection is closed"
    );
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the socket file is removed"
    );
    assert!(tokio::net::UnixStream::connect(&path).await.is_err());
    daemon.shutdown().await;
}

#[tokio::test]
async fn bind_refuses_unsafe_socket_paths_and_replaces_a_stale_socket() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let root = std::fs::canonicalize(dir.path()).expect("the root is canonical");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("private root");
    if !can_bind(&root) {
        return;
    }

    let link = root.join("link.sock");
    std::os::unix::fs::symlink(root.join("elsewhere.sock"), &link).expect("a symbolic link");
    assert!(refused(bind(&link, 0o600)), "a symbolic link");

    let plain = root.join("plain.sock");
    std::fs::write(&plain, b"").expect("a plain file");
    assert!(refused(bind(&plain, 0o600)), "a plain file");

    let real = root.join("real");
    std::fs::create_dir(&real).expect("a directory");
    std::os::unix::fs::symlink(&real, root.join("linked")).expect("a directory link");
    assert!(
        refused(bind(&root.join("linked").join("s.sock"), 0o600)),
        "a parent that is a symbolic link"
    );

    assert!(
        refused(bind(&root.join("loose.sock"), 0o666)),
        "a loose mode"
    );

    let stale = root.join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&stale).expect("a stale socket"));
    let listener = bind(&stale, 0o660).expect("a stale socket is replaced");
    let mode = std::fs::metadata(&stale)
        .expect("the socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o660);
    drop(listener);
}

#[tokio::test]
async fn bind_refuses_a_parent_that_is_not_private() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let root = std::fs::canonicalize(dir.path()).expect("the root is canonical");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("private root");
    if !can_bind(&root) {
        return;
    }
    let open = root.join("open");
    std::fs::create_dir(&open).expect("a directory");
    for bits in [0o755, 0o750, 0o711, 0o777] {
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(bits))
            .expect("the mode is set");
        assert!(
            refused(bind(&open.join("s.sock"), 0o600)),
            "a parent with mode {bits:o}"
        );
        assert!(
            std::fs::symlink_metadata(open.join("s.sock")).is_err(),
            "no socket is created"
        );
    }
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700))
        .expect("the mode is set");
    drop(bind(&open.join("s.sock"), 0o600).expect("a private parent binds"));
}

#[tokio::test]
async fn shutdown_leaves_a_socket_that_replaced_its_own() {
    let mut daemon = Daemon::start().await;
    if !can_bind(&daemon.root) {
        return;
    }
    let path = daemon.root.join("api.sock");
    let bound = bind(&path, 0o600).expect("the socket binds");
    let identity = bound.identity();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(serve(
        bound,
        daemon.runtime.clone(),
        ServeOptions::new(path.clone()),
        async move {
            let _ = stopped.await;
        },
    ));
    // Another listener takes the path while the server runs.
    // The old file stays linked elsewhere, so the replacement cannot reuse its inode.
    std::fs::rename(&path, daemon.root.join("moved.sock")).expect("the socket file moves");
    let replacement = std::os::unix::net::UnixListener::bind(&path).expect("a replacement");
    let _ = stop.send(());
    served
        .await
        .expect("the server task ends")
        .expect("the server stops cleanly");
    let meta = std::fs::symlink_metadata(&path).expect("the replacement remains");
    assert_ne!(
        (
            std::os::unix::fs::MetadataExt::dev(&meta),
            std::os::unix::fs::MetadataExt::ino(&meta)
        ),
        identity
    );
    drop(replacement);
    daemon.shutdown().await;
}
