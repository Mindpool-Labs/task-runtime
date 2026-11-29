#!/usr/bin/env bash
# The release gate, in the order a failure is cheapest to read. Every command must exit 0.
#
# Socket-bound tests are not here: they need a host that permits a Unix socket, and they run
# under `cargo test -- --ignored socket_` on such a host.
set -euo pipefail
cd "$(dirname "$0")/.."

run() { printf '\n=== %s\n' "$*"; "$@"; }

run cargo fmt --all -- --check
run cargo clippy --workspace --all-targets --all-features -- -D warnings
run cargo test --workspace --no-fail-fast
run cargo doc --workspace --no-deps
run cargo deny check

printf '\ngate: clean\n'
