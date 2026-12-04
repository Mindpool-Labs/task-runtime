//! Helpers for the verifier tests: the committed bundles, the named edits that tamper with a copy
//! of one, and the inputs of one case. The edits live in the library, where the conformance runner
//! uses them too.

#![allow(dead_code)]

pub mod schema;

use serde_json::Value;
use std::path::{Path, PathBuf};
use task_runtime_conformance::runner;
use task_runtime_conformance::verifier::{Anchor, VerifierInputs};

/// Copies a directory tree.
pub fn copy_tree(from: &Path, to: &Path) {
    runner::copy_tree(from, to);
}

/// Recomputes the manifest of a bundle after an edit.
pub fn reseal(bundle: &Path) {
    runner::reseal(bundle);
}

/// The rows of the chain file of a bundle, as `(seq, line)`.
pub fn rows_of(bundle: &Path) -> Vec<(u64, String)> {
    runner::rows_of(bundle)
}

/// Applies one named edit of the bundle matrix to a bundle.
pub fn tamper(bundle: &Path, edit: &Value) {
    runner::tamper(bundle, edit);
}

/// The directory of the fixtures of the workspace.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// Copies a committed bundle into a new directory below `dir` and returns its path.
pub fn copy_bundle(name: &str, dir: &Path) -> PathBuf {
    runner::copy_bundle(&fixtures(), name, dir)
}

pub fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("the file reads")).expect("the file is JSON")
}

/// Resolves the anchor of a case against the committed bundles.
pub fn anchor_of(spec: &Value) -> Option<Anchor> {
    runner::anchor_of(&fixtures(), spec)
}

/// The files that one case names, as the inputs of a verification.
pub fn inputs_of(case: &Value, defaults: &Value, dir: &Path) -> VerifierInputs {
    runner::inputs_of(&fixtures(), case, defaults, dir)
}

pub fn instant(text: &str) -> task_runtime_core::instant::Instant {
    task_runtime_core::instant::Instant::parse(text).expect("an instant")
}
