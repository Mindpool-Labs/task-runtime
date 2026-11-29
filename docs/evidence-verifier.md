# Evidence verifier

`task-runtime-verify` checks an [evidence bundle](./evidence-bundle.md) from files alone. It opens
no database and no socket, and it reads no clock. The time at which it reads the current status is
an argument.

```
task-runtime-verify <bundle> --at <instant> [--trust <path>] [--history <path>] [--policy <path>]
                    [--expected-head <seq>:sha-256:<64 hex>] [--json]
```

`--at` has the form `YYYY-MM-DDTHH:MM:SS.mmm+00:00`. With `--json` the command writes one RFC 8785
object, a line feed, and nothing else on standard output. Otherwise it writes one line for each
axis. The process exit status is the `exit_status` of the report. A fault in the command line is
status 5, because status 2 means that a bundle was tampered with.

## Inputs from outside the bundle

The verifier trusts these three files as supplied. It does not check a signature on any of them.

**Trust store** (`--trust`). A flat TOML table. Each key is a key identifier, and each value is the
public key as 64 lowercase hexadecimal characters.

```toml
audit-key-1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
```

A key in the file is trusted at every time. The file has no intervals. The bundle never holds a
public key, so a signature is checked only against this file.

**Status history** (`--history`). Strict JSON. An unknown member is an error.

```json
{"schema_version": "1",
 "profiles": [{"profile_id": "..", "profile_version": "..", "profile_digest": "sha-256:..",
   "intervals": [{"status": "supported", "from": "<instant>", "until": "<instant> or null"},
                 {"status": "withdrawn", "from": "<instant>", "until": null}]}],
 "trust_sources": [{"id": "..", "version": 1, "digest": "sha-256:..",
   "from": "<instant>", "until": "<instant> or null"}]}
```

An interval holds an instant when `from <= instant` and the instant is before `until`, or `until` is
null. Two intervals of one profile version that both hold one instant make the file malformed. So does
a profile version that two entries list, whatever their digests, and so does a trust source
version that two entries list. Put all the intervals of one profile version in one entry.

**Policy** (`--policy`). Strict JSON. Without the file, every member has its default.

```json
{"schema_version": "1", "require_signature": false, "require_freshness": false, "max_age_seconds": null}
```

## What the verifier reads, and the limits

The bundle path must be a directory and not a link. The verifier takes a path from the manifest only
when it is `chain.jsonl` or `records/<kind>/<nnnnnn>.json` with a kind that a bundle holds. Each
file must be a regular file and not a link. The manifest is at most 64 MiB, a record file at most
1 MiB, the chain file at most 1 GiB, and each input file at most 16 MiB. The verifier reads at most
that many bytes, whatever the file says about its own size. A bundle holds at most 100000 record
files and 250000 chain rows. The verifier counts every directory entry that it sees against a bound
of the same order. A duplicate key, a number with a fraction, or an unknown member is malformed. So
is a signature that is not 128 lowercase hexadecimal characters, and so is a directory entry that
the verifier cannot read. The verifier reads
the suite of a digest only in a member that holds a digest: the members `sha256`, `hash`,
`prev_hash`, `digest`, and the members whose name ends with `_digest`. A text of the form of a digest
in a parameter, a result, a subject, a URI, or any other free value is text and nothing else. A
file or directory that the manifest does not list, and a listed file that is missing, are a
mismatch of the bundle and not a fault of the input.

## Axes

Each axis has a result: `valid`, `invalid`, `unknown`, or `not_applicable`. It also has a reason
code, or null, and a sentence of detail.

| axis | what it says |
|---|---|
| `schema` | Every file parses. The manifest lists exactly the files that the bundle holds. Each size and digest matches. The records are sorted by path and numbered from `000001` for each kind. Each listing names the record that its file holds. The manifest digest recomputes. |
| `chain` | Each row hash recomputes. The `seq` of the rows rises, and two rows with neighbouring `seq` link. The rows, head, and digest in the manifest match the file. For each record with an `entry_seq`, the row at that `seq` is the last row about the record, with the version of the manifest and the digest of the record. Each row about a record of a kind that a bundle holds as files has a listed record. Rows about quarantines and restores have no record. The file holds no row about a policy. Each policy is named by an attempt, a lease, or a grant. Each profile digest recomputes and equals the references to it. A redacted approval is listed with its two nonce members, and both hold `redacted:` and a digest. A redacted approval is not checked against its chain digest. |
| `signature` | `not_applicable` when the manifest is unsigned. Otherwise `valid` or `invalid` under strict verification of the key from the trust store, or `unknown` with `KEY_TRUST_MISSING` when no trusted key decides it. The signature covers the digest that the manifest has now. |
| `key_trust` | `valid` when the key identifier names a key in the trust store and the key passes the strict key check. A signature is never `valid` beside a key that is not. |
| `freshness` | With an anchor, as the next table says. Without an anchor, `valid` only for a bundle with a valid signature when the policy sets `max_age_seconds` and the export is no later than `--at` and no older than that age. Otherwise `unknown`, never `invalid`. |
| `completeness` | Never `valid`. A gap between two rows is not marked, so the verifier cannot detect a removed row in the middle of the file. With an anchor, as the next table says. Without an anchor, `unknown`. The detail always says that the file holds only the rows of the task and that a gap between two rows is not marked. |

An anchor is a row that the reader kept outside the bundle. The verifier compares it with the chain
file:

| anchor against the chain file | freshness | completeness | exit status |
|---|---|---|---|
| row at `seq`, same hash, last row | valid | unknown (`GAPS_NOT_MARKED`: the end of the file is anchored, rows between two rows of the file are not) | by the other axes |
| row at `seq`, same hash, later rows exist | valid | unknown | by the other axes |
| row at `seq`, another hash | invalid | invalid | 2 |
| `seq` past the last row of the file | invalid | invalid | 2 |
| `seq` in a gap or before the first row | unknown | unknown | by the other axes |

## Dispatches

The report has one entry for each row of the kind `action.dispatch-marked`, in `seq` order. The time
`T` of a dispatch is the time of its row. It must equal the dispatch time that the attempt records,
and the attempt must hold a snapshot, or the `chain` axis is `invalid`. An attempt that holds a
dispatch time or a snapshot must have exactly one marker row in the file. None, or more than one,
makes the `chain` axis `invalid`. A snapshot must name exactly
one admission, or the verifier stops with status 5.

`at_dispatch` has six values and `overall`. Each has a result of `valid`, `invalid`, or `unknown`.
Each is judged at `T`, from the bundle and the status history, and never from `--at`.

| value | valid when | invalid when | unknown when |
|---|---|---|---|
| `local_acceptance` | the acceptance that the attempt names is in the bundle with that digest, names the profile of the attempt, is an acceptance, and `decided_at <= T < expires_at` | it names another profile, is a rejection or a withdrawal, or `T` is outside the window | the acceptance is not in the bundle |
| `publisher_provenance` | an administrator accepted the profile (reason `ADMINISTRATOR_ACCEPTED`), or the acceptance carries the three values of a publisher check and the history lists its trust source with a window that holds `T` | the acceptance names another profile, lacks the three values, or the history lists the trust source with another digest or without a window that holds `T` | there is no history, the trust source is not listed, or the acceptance is not in the bundle |
| `withdrawal_status` | the snapshot says `not_withdrawn` and the history interval that holds `T` is `supported` | the snapshot says `withdrawn`, or the interval that holds `T` is `withdrawn` | there is no history, the profile is not listed, or no interval holds `T` |
| `admission_evidence_validity` | the admission names the profile of the attempt, admitted inside its window, and each requirement of the profile has exactly one observation that answers it, passes, has an allowed origin, holds `T`, and is no older than the freshness of the requirement | one of these fails, or an observation answers no requirement | the admission or the profile is not in the bundle |
| `lease_validity` | the state of the lease at the marker is proven, `issued_at <= T < not_after`, the lease names the admission of the snapshot, and its drain state allowed a dispatch | the proven state fails one of these | the state at the marker is not proven (`LEASE_STATE_NOT_HELD`) |
| `lifecycle_status` | the lifecycle generation is equal in the snapshot, the admission, and the lease, and the history interval that holds `T` is `supported` | the generations differ, or that interval is `withdrawn` | there is no history, or no interval holds `T` |
| `overall` | all six are valid | any is invalid | otherwise |

The bundle holds the last state of a lease. The snapshot names the version and digest of the lease at
the marker. When they equal the record, the state is proven. When the record is later, the verifier
sets each member that an update may change back to its value at issue and compares the digest of the
result with the snapshot. The members are `drain_state`, `drain_requested_at`, `stopped_at`,
`reason_code`, `evidence_refs`, and `lifecycle_generation`. The generation at issue is the
generation that the admission read. When the digest differs, the state is not proven.

An observation window holds `T` when `valid_from <= T <= valid_until`, and an observation is fresh
when its age at `T` does not pass the freshness of its requirement. These are the rules that the
runtime applies at admission, and the verifier calls the same function.

`current_status` reads the same authority at `--at` and never changes a value of `at_dispatch`. Its
members `support`, `acceptance`, `withdrawal`, and `evidence` each have the value `valid`,
`withdrawn`, `expired`, `invalid`, or `unknown`. `support` and `withdrawal` come from the history
interval that holds `--at`. `acceptance` comes from the newest acceptance of the profile in the
bundle. `evidence` comes from the admission.

## Exit status

The first row that applies gives the status.

| status | condition |
|---|---|
| 5 | an unreadable, oversized, malformed, or unsafe bundle or input file, or a bad command line value |
| 4 | a manifest, record, or input with an unsupported schema major, a digest that is not `sha-256:`, or a signature object of an unknown form |
| 2 | `chain` invalid, `schema` invalid, `signature` invalid, or an anchor that is `invalid` |
| 6 | some `at_dispatch.overall` is `invalid` |
| 3 | the bundle is signed and `key_trust` is not `valid`; or `require_signature` and no valid signature; or `require_freshness` and `freshness` is not `valid`; or some `at_dispatch.overall` is `unknown` |
| 0 | otherwise |

## What the verifier does not prove

- It cannot repeat the check of a publisher signature. The bundle holds no trust source file. It
  reports the result that the acceptance recorded and what the status history says about the trust
  source.
- It takes the status history as supplied. A history that someone else wrote decides every
  withdrawal and support value.
- Completeness is never `valid`. The chain file does not mark a gap, so a row that someone removed
  from the middle of the file is not detected. Without an anchor, completeness is `unknown`. A
  bundle cut short, or an older state of the task, verifies. An anchor proves only the row at its `seq` and the rows before it that link to it
  without a gap.
- A key in the trust store is trusted at every time. The verifier does not know when a key was
  valid.
- An unsigned bundle proves no origin. A party that can rewrite the bundle can rewrite every digest
  in it.
- A redacted approval is not checked against its chain digest, because the chain digest covers the
  nonce, which the bundle does not hold.
