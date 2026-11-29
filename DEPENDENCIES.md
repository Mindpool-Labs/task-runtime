# Dependency policy

Task Runtime is a Rust project under the Apache License, Version 2.0. Every dependency must be
usable under that license with no obligation that the license itself does not carry.

## Allowed licenses

A dependency is accepted only when every crate it brings into the build carries one of the licenses
in the `[licenses] allow` list of [deny.toml](./deny.toml):

`Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`,
`Unicode-3.0`, `Zlib`.

A license that is not on the list is denied by `cargo deny check`. Adding a license to the list is a
maintainer decision recorded in the commit that changes `deny.toml`.

## Excluded licenses

These licenses are never accepted, in any part of the dependency graph, including build and test
dependencies:

- Strong copyleft: `AGPL-3.0`, `GPL-2.0`, `GPL-3.0`, and any license with a network-use clause.
- Weak copyleft: `LGPL-2.1`, `LGPL-3.0`, `MPL-2.0`, `EPL-2.0`, `CDDL-1.0`. A weak-copyleft crate can
  be reconsidered only for a self-contained, unmodified use, by a maintainer decision that names the
  crate and the version, and only by adding it to the allow list.
- Source-available and non-commercial terms: `BUSL-1.1`, `SSPL-1.0`, `CC-BY-NC-*`, and any license
  that restricts a field of use.
- Unlicensed or license-unknown crates.

## Sources

- Dependencies come from crates.io only. Git dependencies and alternative registries are denied by
  `deny.toml`.
- Every version is pinned by `Cargo.lock`, which is committed.
- A dependency is never vendored into this tree.

## Review before a new dependency

The commit that adds a dependency states, in its body:

1. The crate, version, and license.
2. Why an existing dependency or the standard library does not serve.
3. The feature flags enabled, kept to the smallest set the use needs.
4. The result of `cargo deny check` and `cargo audit` at the time of the change.
5. Whether the crate runs at build time, at runtime, or only in tests.

A crate that opens a network connection, reads the environment, or spawns a process is accepted only
in the crate that owns that kind of I/O. The core crate has no network or database I/O.

## Advisories

`cargo deny check advisories` runs on every change. An advisory is resolved by an upgrade, a
replacement, or a recorded, dated exception in `deny.toml` that names the advisory and the reason
the code path is unaffected. An exception is removed as soon as a fix is available.

## Toolchain

The Rust toolchain is pinned by `rust-toolchain.toml` to a stable channel with `rustfmt` and
`clippy`. A minimum supported Rust version is declared in the workspace manifest and raised only by a
recorded decision.
