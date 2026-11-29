# Contributing to Task Runtime

## Ownership

Mindpool Labs maintains Task Runtime and holds the copyright in the original work. The project is
licensed under the Apache License, Version 2.0 ([LICENSE](./LICENSE)). The maintainers accept or
decline every change. Contact: <oss@mindpool.io>.

## License of contributions

Every contribution is made under the Apache License, Version 2.0, as section 5 of the license
states. No separate contributor agreement is required. Each commit carries a Developer Certificate
of Origin sign-off:

```
Signed-off-by: Your Name <you@example.com>
```

By signing off you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/):
you wrote the change, or you have the right to submit it under the project license, and you
understand that the contribution is public and recorded.

A contribution must not include source copied from another project, whatever its license. Task
Runtime integrates with other software through versioned contracts and adapters, not by copying
source, documentation, or API names. A contribution that needs a new dependency follows
[DEPENDENCIES.md](./DEPENDENCIES.md).

## What a change must satisfy

Every change passes these gates before it is merged:

| Gate | Command |
| --- | --- |
| Tests | `cargo test --workspace` |
| Formatting | `cargo fmt --check` |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` |
| Dependencies and licenses | `cargo deny check` |
| Conformance fixtures | The conformance crate's fixture run, when it exists |

A change to a record schema, canonical bytes, a digest preimage, a state transition, an error code,
or a public API shape also updates the matching schema file, golden vector, and design document in
the same change. A change that would send an effect-bearing request before the durable send marker
is never accepted.

## Writing rules for public files

Every file in this directory is a public surface: code, comments, documentation, fixtures, commit
messages, and release notes.

- State what the software does and how to verify it. Keep the reasons a rule exists when they help
  a reader use, test, audit, or secure the software.
- Do not narrate how a change was reviewed, who asked for it, or what earlier drafts said.
- Do not name products, customers, deployments, or private locations that the software does not
  need to run.
- Use plain sentences. Name the actor. One meaning per word.

## Commit messages

Use the Conventional Commits format: `type(scope): summary`, with `feat`, `fix`, `docs`, `test`,
`refactor`, `build`, or `chore` as the type and the crate or area as the scope. The body says what
the change does and how it was verified.

## Reporting a security issue

Send a report to <oss@mindpool.io>. Do not open a public issue for a vulnerability. A published
security policy with supported versions and an advisory process is required before the first
public release.
