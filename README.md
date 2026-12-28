# Task Runtime

**Task Runtime** is an open-source (Apache-2.0), local-first runtime written in Rust for **governed agent task execution** on hardware the operator controls. It makes the task the durable unit of authority and accountability—binding input, policy, scoped grants, exact human approvals, action attempts, receipts, integer budgets, recovery state, and verifiable evidence into one tamper-evident execution boundary.

- **Local authority is final.** Every effect-bearing action passes a single local check at a durable send boundary: an active scoped grant, accepted policy, integer budget reservation, a compatible execution profile, fresh admission evidence, a valid execution lease, and any required exact human approval.
- **Credentials stay outside the guest.** A typed broker holds reusable action credentials on the host. The workspace running the agent has no direct privileged route.
- **Unknown means stop.** An ambiguous external outcome halts retry, compensation, and dependent actions until an authoritative target query or a named human reconciler settles the state.
- **Evidence states its limits.** Exported evidence bundles prove contained integrity and observed state transitions under an externally supplied trust snapshot. They do not over-claim exactly-once external effects, completeness, business correctness, or legal compliance.

Task Runtime runs completely locally through its CLI and Unix-socket API with **no hosted service, no call-home, and no mandatory network control plane**. An optional external coordinator may propose work or relay human decisions, but it can never widen local authority.

---

## Status: `v0.1.0`

`v0.1.0` is the initial public Apache-2.0 release. All seven workspace crates, binaries, JSON schemas, golden fixtures, and conformance gates build and pass CI (`rustfmt`, `clippy -D warnings`, `cargo test`, `cargo doc -D warnings`, and `cargo-deny` with zero ignored advisories).

### Capabilities Available Today

- **Single-Writer Local Daemon & Lease Guard (`task-runtimed`, `task-runtime-guard`)**
  - Serves a strict newline-delimited JSON API over a local Unix domain socket.
  - Authenticates every caller using kernel peer credentials (`SO_PEERCRED`) mapped to explicit local roles—peers never self-assert identity or privilege.
  - Persists all task, grant, approval, budget, dispatch-marker, and hash-chained evidence state in SQLite (`rusqlite`, bundled).
  - Ships a standalone `task-runtime-guard` binary that enforces execution-lease stop bounds from persisted state even if the daemon exits.
- **Operator & Governance CLI (`task-runtime`)**
  - End-to-end command line for operators, grant issuers, human approvers, reconcilers, and auditors: task lifecycle, grant issuance, exact approval decisions, brokered action dispatch, reconciliation, execution-profile management, evidence export, status inspection, and offline backup/restore verification.
- **Pure-Rust HTTP Transport, Typed Action Brokers & Enclave Workspace Adapter (`task-runtime-adapters`)**
  - Outbound HTTP uses TLS 1.3 with `rustls`, AWS-LC and the operating system certificate store. Session resumption is disabled.
  - Typed `push_branch` and `open_pr` action adapters with display-safe approval bindings and authoritative target-status queries for single-send reconciliation.
  - `EnclaveWorkspaceAdapter` consuming public microVM isolation and attestation contracts over the bounded host↔guest harness bridge protocol.
- **Offline Evidence Verifier & Conformance Kit (`task-runtime-verify`, `task-runtime-conformance`)**
  - Standalone offline verifier (`task-runtime-verify`) that validates Ed25519-signed evidence bundles against an external trust snapshot (`keys.toml`) with zero daemon or network dependency.
  - Conformance runner (`task-runtime-conformance`) plus deterministic fake target and inference servers (`task-runtime-fake-target`, `task-runtime-fake-inference`) exercising golden fixtures and versioned JSON Schemas.
- **Security & Supply-Chain Hygiene**
  - `#![forbid(unsafe_code)]` in core crates, strict JSON decoding (rejecting unknown fields and non-canonical payloads), RFC 8785 JCS canonicalization, DCO (`Signed-off-by`) enforcement, and `cargo-deny` license/advisory verification.

---

## Workspace Architecture

Seven crates with one strict dependency direction—nothing below depends on anything above it:

| Crate | Binaries | Responsibility |
| --- | --- | --- |
| `task-runtime-core` | — | Pure typed records, state machines, RFC 8785 JCS canonicalization, integer budget arithmetic, execution-profile logic, strict JSON validation, and stable reason codes. Zero I/O. |
| `task-runtime-store` | — | SQLite schema, single-writer transactions, claims, durable dispatch markers, migrations, hash-chained evidence log, and backup metadata. |
| `task-runtime-adapters` | — | Bounded identity, policy, secrets, execution-profile, lifecycle, workspace, placement, inference, and typed action traits, with reference `rustls` HTTP, `push_branch`/`open_pr`, and enclave workspace adapters. |
| `task-runtime-runtime` | — | Authority evaluation, profile admission, integer budget reservation/settlement, broker orchestration, crash recovery, backup/restore, and evidence bundle export. |
| `task-runtime-daemon` | `task-runtimed`, `task-runtime-guard` | Unix-socket JSON-lines server, `SO_PEERCRED` peer authentication, role mapping, single-writer daemon, and out-of-process lease-stop guard. |
| `task-runtime-cli` | `task-runtime` | Operator, issuer, approver, reconciler, backup/restore, export, and status CLI. |
| `task-runtime-conformance` | `task-runtime-verify`, `task-runtime-conformance`, `task-runtime-fake-target`, `task-runtime-fake-inference` | Offline evidence-bundle verifier, conformance fixture runner, and deterministic test servers. |

---

## Documentation & Contracts

- **Evidence Bundles:** [docs/evidence-bundle.md](./docs/evidence-bundle.md) — bundle layout, manifest format, canonical hashing, and stated limits.
- **Offline Verifier:** [docs/evidence-verifier.md](./docs/evidence-verifier.md) — verifying exported bundles with `task-runtime-verify` and external trust snapshots.
- **Backup & Restore:** [docs/backup-and-restore.md](./docs/backup-and-restore.md) — offline backup verification and restore preparation.
- **Lease Guard Program:** [docs/guard-program.md](./docs/guard-program.md) — how `task-runtime-guard` enforces lease stop bounds independently of the daemon.
- **Harness Bridge Protocol:** [docs/harness-bridge-protocol.md](./docs/harness-bridge-protocol.md) — bounded host↔guest protocol for isolated agent workspaces.
- **Reference Target Contract:** [docs/reference-target-contract.md](./docs/reference-target-contract.md) — contract for typed external targets and reconciliation queries.
- **Versioned JSON Schemas (`schemas/`):**
  - [schemas/evidence-bundle-manifest-v1.schema.json](./schemas/evidence-bundle-manifest-v1.schema.json)
  - [schemas/verifier-report-v1.schema.json](./schemas/verifier-report-v1.schema.json)
  - [schemas/conformance-report-v1.schema.json](./schemas/conformance-report-v1.schema.json)
- **Golden Fixtures (`fixtures/`):** Reproducible positive and negative fixtures for canonicalization, trust snapshots, admission evidence, execution profiles, bundles, and workflows.

---

## Quick Start & Verification

Requires Rust `1.98` or later (see [rust-toolchain.toml](./rust-toolchain.toml)) and the NeuronEdge OS workspace at `../neuronedge-os`. Use `--features fips` to build with the FIPS provider. This build option does not enable strict authority. On macOS, install the matching AWS-LC FIPS dynamic library beside the binaries in a protected directory. Only development builds add a search path into the build tree.

The runtime uses `AuthorityHardening::Standard` by default. To require independent approvals, use `NeuronEdgeOsStrictConfig::new` and set `RuntimeConfig::authority_hardening` to `AuthorityHardening::NeuronEdgeOsStrict(config)`. Provision separate Ed25519 keys for receipts and checkpoints. Keep the checkpoint file in a protected directory outside the runtime state directory. Never restore it with the SQLite backup. Use `FileExternalCheckpointSink::provision_new` once and `open_existing` on restart. A missing file stops dispatch. The signed file compacts receipt history and retains replay indexes. It refuses new work when these indexes approach 4 MiB.

Read the ledger and epoch from `Runtime::hardware_identity`. Bind grants to the policy digest and a fresh request nonce with `grant_hardware_challenge`. Bind approvals to the pending core digest, ID, nonce and expiry with `approval_hardware_challenge`. For independent votes use `org_vote_hardware_challenge` with the attempt ID and core digest. Pass the ledger and epoch to all three helpers. Submit the original browser and authenticator bytes through the corresponding `*_with_hardware_key` method. Each credential must report a strictly increasing counter. Use `Runtime::export_neuronedge_os_receipts` to read the full chain and its latest external confirmation. Outcomes after the confirmed marker remain unconfirmed until the next checkpoint.

```bash
# Build all workspace crates and binaries
cargo build --workspace

# Run the full quality gate (public boundary, rustfmt, clippy, tests, rustdoc, cargo-deny)
./scripts/gate.sh
```

Run the offline evidence-bundle verifier against a golden fixture:

```bash
cargo run --bin task-runtime-verify -- \
  --bundle fixtures/bundles/valid-minimal \
  --trust fixtures/trust/keys.toml
```

Run the Unix-socket integration tests on a host that permits local sockets:

```bash
TASK_RUNTIME_SOCKET_TESTS=1 cargo test --workspace -- --ignored socket_
```

---

## Roadmap

- **Optional External Coordinator Adapter (`v0.2`):** RFC 9421 Ed25519-signed outbound polling, current-authority preflight, pause/revocation cancellation, and offline hardware-backed FIDO2 decision verification for teams that want to connect local runtimes to an external governance console while keeping local authority final.

---

## Security, License & Contributing

- **License:** Apache License, Version 2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
- **Security:** See [SECURITY.md](./SECURITY.md) for responsible disclosure.
- **Contributing:** See [CONTRIBUTING.md](./CONTRIBUTING.md), [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md), and [DEPENDENCIES.md](./DEPENDENCIES.md). All commits require a Developer Certificate of Origin (`git commit -s`).
