# Task Runtime

Task Runtime is a standalone runtime for governed agent task execution on hardware the operator
controls. It makes the task the durable unit of authority and accountability: input, policy, grants,
approvals, action attempts, receipts, cost, recovery state, and bounded evidence.

- **Local authority is final.** Every effect-bearing action passes one local check at a durable send
  boundary: a current scoped grant, accepted policy, budget reservation, a compatible execution
  profile, fresh admission evidence, a valid execution lease, and any required exact human approval.
- **Credentials stay outside the guest.** A typed broker holds reusable action credentials. The
  workspace that runs the agent has no direct privileged route.
- **Unknown means stop.** An ambiguous external outcome blocks retry, compensation, and dependent
  actions until an authoritative query or a named person records the outcome.
- **Evidence states its limits.** An exported bundle proves contained integrity and observed
  transitions under a trust snapshot supplied outside the bundle. It does not claim exactly-once
  effects, completeness, business correctness, or compliance.

The runtime is useful through its local CLI and API with no hosted service, no call-home, and no
network dependency. An optional external coordinator can propose work or relay decisions; it cannot
widen local authority.

## Status: incubation

This is a scaffold. There is no working runtime, no API, and no release. The crates below build and
pass the quality gates, and each one gains its behavior with the task that owns it. Interfaces will
change without notice.

| Crate | Responsibility |
| --- | --- |
| `task-runtime-core` | Typed records, state machines, canonical bytes, budget arithmetic, profile logic, validation, and reason codes. No input or output. |
| `task-runtime-store` | SQLite schema, transactions, claims, the dispatch marker, migrations, the evidence chain, and backup metadata. |
| `task-runtime-adapters` | Bounded identity, policy, secrets, execution-profile, lifecycle, workspace, placement, inference, and typed action traits, with reference adapters. |
| `task-runtime-runtime` | Authority evaluation, profile admission, budget control, broker orchestration, recovery, and evidence correlation. |
| `task-runtime-daemon` | The Unix-socket API, operating-system peer authentication, configuration, and the single writer process. It also builds the local profile guard. |
| `task-runtime-cli` | Operator, issuer, approver, reconciler, recovery, export, and status commands. |
| `task-runtime-conformance` | The offline verifier, the fixture runner, the fake target and model endpoints, and the expected result codes. |

The offline verifier of an exported bundle is described in
[docs/evidence-verifier.md](./docs/evidence-verifier.md).

Versioned schemas and reproducible positive and negative inputs live under `schemas/` and
`fixtures/`. The design documents that define these contracts are the authority for the
implementation.

## Building

```bash
cargo build --workspace
./scripts/gate.sh       # format, lints, tests, docs, and the dependency and license check
```

Tests that bind a Unix socket are marked ignored and need a host that permits one:

```bash
TASK_RUNTIME_SOCKET_TESTS=1 cargo test --workspace -- --ignored socket_
```

## License

Apache License, Version 2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE). These terms govern
every file under this directory. The terms of the enclosing repository do not apply here.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [DEPENDENCIES.md](./DEPENDENCIES.md).
