//! Locate the macOS AWS-LC module even when the guard clears its environment.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::{env, path::PathBuf};

fn main() {
    println!("cargo::rerun-if-changed=../../scripts/link-provider.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    // AWS-LC exports the selected library through versioned Cargo links metadata.
    let Some((name, _)) = env::vars_os().find(|(name, value)| {
        let name = name.to_string_lossy();
        name.starts_with("DEP_AWS_LC_RS_") && name.ends_with("_LINK_KIND") && value == "dylib"
    }) else {
        return;
    };
    let prefix = name.to_str().unwrap().trim_end_matches("LINK_KIND");
    let lib =
        PathBuf::from(env::var_os(format!("{prefix}LIBDIR")).expect("AWS-LC library directory"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let profile = out.ancestors().nth(3).expect("Cargo profile directory");
    // A packaged binary and its matching signed module share a protected directory.
    println!("cargo::rustc-link-arg-bins=-Wl,-rpath,@executable_path");
    if env::var("PROFILE").as_deref() == Ok("release") {
        return;
    }
    if let Ok(relative) = lib.strip_prefix(profile) {
        println!(
            "cargo::rustc-link-arg-bins=-Wl,-rpath,@executable_path/{}",
            relative.display()
        );
    }
}
