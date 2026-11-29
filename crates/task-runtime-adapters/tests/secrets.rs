//! The file-backed credential source: modes, links, reference names, and the value it reads.

#![cfg(unix)]

mod support;

use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use support::write_file;
use task_runtime_adapters::reference::secrets::FileSecretSource;
use task_runtime_adapters::traits::SecretSource;
use task_runtime_core::reason::ReasonCode;
use tempfile::TempDir;

fn secret_file(dir: &Path, name: &str, mode: u32, content: &str) {
    let path = dir.join(name);
    let _ = fs::remove_file(&path);
    write_file(&path, content);
    fs::set_permissions(&path, Permissions::from_mode(mode)).expect("the mode is set");
}

fn source(dir: &TempDir) -> FileSecretSource {
    FileSecretSource {
        dir: dir.path().to_owned(),
    }
}

#[tokio::test]
async fn a_secret_file_with_another_mode_is_refused() {
    let dir = TempDir::new().expect("a temporary directory");
    let source = source(&dir);
    for mode in [0o644, 0o400, 0o640] {
        secret_file(dir.path(), "token", mode, "value\n");
        assert_eq!(
            source.resolve("token").await.err(),
            Some(ReasonCode::DependencyUnavailable),
            "mode {mode:o} must be refused"
        );
        assert_eq!(
            source.available("token").await.err(),
            Some(ReasonCode::DependencyUnavailable),
            "mode {mode:o} must be refused by available"
        );
    }

    secret_file(dir.path(), "token", 0o600, "value\n");
    let secret = source.resolve("token").await.expect("a 0600 file resolves");
    assert_eq!(
        secret.expose(),
        b"value",
        "one trailing newline is stripped"
    );
}

#[tokio::test]
async fn a_symbolic_link_is_refused() {
    let dir = TempDir::new().expect("a temporary directory");
    secret_file(dir.path(), "real", 0o600, "value");
    symlink(dir.path().join("real"), dir.path().join("token")).expect("the link is created");
    let source = source(&dir);
    assert_eq!(
        source.available("token").await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
    assert_eq!(
        source.resolve("token").await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn available_does_not_read_the_value() {
    let dir = TempDir::new().expect("a temporary directory");
    secret_file(dir.path(), "empty", 0o600, "");
    secret_file(dir.path(), "full", 0o600, "value");
    let source = source(&dir);

    assert_eq!(
        source.available("empty").await,
        Ok(false),
        "an empty value is not an available credential"
    );
    assert_eq!(source.available("full").await, Ok(true));
    assert_eq!(source.available("missing").await, Ok(false));
    assert_eq!(
        source.resolve("empty").await.err(),
        Some(ReasonCode::DependencyUnavailable),
        "an empty value is refused by resolve"
    );
}

#[tokio::test]
async fn a_credential_reference_cannot_name_another_directory() {
    let dir = TempDir::new().expect("a temporary directory");
    let source = source(&dir);
    let long = "a".repeat(65);
    for reference in ["../x", "a/b", ".hidden", "", long.as_str()] {
        assert_eq!(
            source.available(reference).await.err(),
            Some(ReasonCode::InputAmbiguous),
            "available: {reference:?}"
        );
        assert_eq!(
            source.resolve(reference).await.err(),
            Some(ReasonCode::InputAmbiguous),
            "resolve: {reference:?}"
        );
    }
}

#[tokio::test]
async fn a_directory_with_mode_0600_is_refused() {
    let dir = TempDir::new().expect("a temporary directory");
    let path = dir.path().join("token");
    fs::create_dir(&path).expect("the directory is created");
    fs::set_permissions(&path, Permissions::from_mode(0o600)).expect("the mode is set");
    let source = source(&dir);
    assert_eq!(
        source.available("token").await.err(),
        Some(ReasonCode::DependencyUnavailable),
        "a directory is not a regular file"
    );
    assert_eq!(
        source.resolve("token").await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
}

#[tokio::test]
async fn an_empty_0600_file_is_not_available() {
    let dir = TempDir::new().expect("a temporary directory");
    secret_file(dir.path(), "empty", 0o600, "");
    let source = source(&dir);
    assert_eq!(source.available("empty").await, Ok(false));
    assert_eq!(
        source.resolve("empty").await.err(),
        Some(ReasonCode::DependencyUnavailable)
    );
}
