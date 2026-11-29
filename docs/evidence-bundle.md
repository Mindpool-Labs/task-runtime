# Evidence bundle

An evidence bundle is a directory that holds the stored records of one task, the evidence rows
about those records, and a manifest that lists every file with its digest. The runtime
writes it with `Runtime::export_evidence`. The caller needs the audit consumer role for the
organization of the task. The export writes no row and no chain entry.

## Where a bundle goes

The operator sets the export directory in `RuntimeConfig::evidence_export_dir`. It is an absolute
path. It must exist, it must not be a symbolic link, and it must not lie inside the state
directory. The runtime does not create it. When it is not set, every export is refused with
`DEPENDENCY_UNAVAILABLE`.

The caller gives a name, not a path. The name is one path component of 1 to 64 bytes. The first
byte is `a-z` or `0-9`, and the others are those and `.`, `_`, `-`. The bundle is the directory
`<export directory>/<org_id>/<name>`, where `<org_id>` is the organization of the task, and it must
not exist. A name that is not valid, or a bundle that exists, is `INPUT_AMBIGUOUS`. Each
organization has its own names: one organization cannot take, probe, or read the names of
another.

The runtime creates `<org_id>` with mode 0700 when it is missing. When that path exists and is not
a directory, or is a symbolic link, every export is refused with `DEPENDENCY_UNAVAILABLE`.

The export directory and an existing `<org_id>` directory must belong to the owner of the state
directory, and neither may have a group or other write bit. Otherwise every export is refused with
`DEPENDENCY_UNAVAILABLE`. A directory that others can write lets them replace a path between two
steps of the export.

An organization directory holds at most 1000 entries. At that number every export of the
organization is refused with `DEPENDENCY_UNAVAILABLE`, and the operator removes old bundles.

The work happens in a sibling directory inside `<org_id>`, which is renamed to the bundle as the
last step. A failure removes that directory. The runtime reserves the bundle path with an empty
directory before the work starts. A failure removes the reserved path with a plain remove, which
fails and leaves the path when it is not empty. The export never removes a directory tree at the
bundle path, so a path that another party filled stays as it is.

## Layout

```
manifest.json
chain.jsonl
records/<kind>/<nnnnnn>.json
```

- `<kind>` is the wire name of the stored table: `tasks`, `actions`, `receipts`, `approvals`,
  `grants`, `context_refs`, `placements`, `admission_evidence`, `leases`, `profiles`,
  `acceptances`, `policies`.
- `<nnnnnn>` is a six-digit index that starts at `000001` for each kind. Records of a kind are
  numbered in the order of their key parts: text bytewise, integers numerically. No part of a path
  comes from stored text.
- Each record file holds the RFC 8785 bytes of the stored record, with no trailing line feed.
- A bundle holds these records of the task. Each attempt of each action, and the receipt of each
  attempt that has one. Each approval. Each version of each grant. Each version of each context
  reference. Each placement. The admission evidence and the lease of every run epoch. Each
  profile that the task, an attempt, or an admission names, with every acceptance version of
  that profile. Each policy that an attempt, a lease, or a grant names.
- The records of a bundle are of two classes. A record is _own_ when its `task_id` is the task of
  the bundle: the kinds `tasks`, `actions`, `receipts`, `approvals`, `grants`, `context_refs`,
  `placements`, `admission_evidence`, and `leases`. A record is _shared_ when tasks of other
  organizations can use it too: the kinds `profiles`, `acceptances`, and `policies`. A shared
  record can be older than the task. A profile and an acceptance have their rows in the chain
  file wherever those rows lie. The first task that used a policy wrote its row, and that row is
  not in the bundle.
- A bundle holds no approval request, claim, ledger, reservation, inference request, quarantine
  row, restore epoch row, or meta row. The chain file holds the rows about some of them.
- A lease names the policy that is current when its run starts, and that step does not store the
  policy. A policy version that the database never stored has no record, so the bundle leaves it
  out, and the lease still names it by id, version, and digest. The export does not refuse for it.

The export reads the records and the evidence rows in one read transaction, so they come from one
snapshot. The database holds an index over the object kind and the first key part of each row, and
the export finds its rows through it. For each group of records that the bundle holds with one kind
and one first key part, and for each quarantine of the task, one seek lists the `seq` of every row
with that kind and first key part. A policy needs one seek for its last row. The export lists the
`seq` of all groups, and of the restore rows, before it reads any row, and it refuses when the lists
together pass the row bound. Then it reads each row by its `seq` and compares the whole key on the
decoded row. A group can hold a row about another object, for example another version of a
profile that the bundle holds. The export decodes that row and drops it. The export does not scan
a table, and does not count rows of other tasks. The records of the task come from indexes on the
task, so the time that the export holds the store, and the size of the bundle, depend on the task
and not on the size of the database.

Before it writes any file, the export refuses, and writes nothing, when:

- a stored evidence entry anywhere in the database is damaged: it is not valid JSON, or it is valid
  JSON with no object kind. The index cannot place such an entry, and a row about the task could
  hide in it. One such entry stops every export of every organization, until the operator
  repairs the database or restores it from a backup;
- a row of the chain file does not produce its `hash` from its own `prev_hash` and entry;
- the `seq` of the rows does not rise, or two rows with neighbouring `seq` are not linked, which
  means that the `prev_hash` of the later row is not the `hash` of the earlier row;
- an own record, a profile, or an acceptance has no row in the chain file, or the last row about
  it does not carry the version and the digest that the record has now;
- a policy has no row in the database chain, or the last row about it, anywhere in the chain, does
  not carry the version and the digest that the policy has now. That row stays out of the bundle.

After the files are written, the export reads every file back, the record files, `chain.jsonl`,
and `manifest.json`, and compares its digest and size with the manifest. A mismatch removes the
bundle.

## Limits

- A bundle holds at most 100000 record files and 250000 chain rows. Both bounds count only what
  belongs to the task. The export counts the records of the task before it reads them, and checks
  the bound again as it gathers them. It lists the rows of every group before it reads any row,
  and each list stops at the bound. A larger bundle fails with `DEPENDENCY_UNAVAILABLE`, and a
  refusal for the row bound reads no row. A task that holds more records or rows than a bound
  cannot be exported at all. A harness that writes more checkpoints than the bound puts its own
  task past it.
- An organization directory holds at most 1000 entries, as above.
- The export does not check free disk space. The operator watches the disk space of the export
  directory, and removes old bundles.

## Manifest

`manifest.json` holds RFC 8785 bytes, with no trailing line feed. An unknown member is an error.

| member | value |
|---|---|
| `schema_version` | `"1.0"` |
| `bundle_id` | a new identifier with the prefix `bundle` |
| `task_id` | the task of the bundle |
| `database_epoch` | the epoch of the database that the export read |
| `exported_at` | the trusted time of the export |
| `software_version` | the version of the runtime |
| `redaction` | `{"class":"default","records":[{"path","members"}]}`, sorted by path |
| `records` | one `{"path","object","object_version","sha256","bytes","entry_seq"}` for each record file, sorted by path |
| `chain` | `{"path","sha256","bytes","rows","head"}` |
| `manifest_digest` | the digest of the other members, as below |
| `signature` | `null`, or `{"key_id","ed25519_hex"}` |

- `object` is `{"kind","key"}`: the table and the key parts of the stored row.
- `object_version` is the version of the row when the export read it.
- `entry_seq` is the `seq` of the last row of `chain.jsonl` about the record, or `null` when the
  file holds no such row. Only a policy has `null`. The member is always present. The row at that
  `seq` holds the entry whose `object_version` and `object_digest` equal the version of the
  record and its digest as the next section computes it.
- `sha256` is the digest of the exact bytes of the file, as `sha-256:` and 64 lowercase hex
  characters. `bytes` is the size of the file.
- `rows` is the number of rows of the chain file.
- `head` is `{"seq","hash"}` of the last row of the chain file. It is not the head of the
  database: the database can hold later rows, and the bundle holds none of them.

## Chain file

`chain.jsonl` holds one RFC 8785 object and one line feed for each row. Every row has exactly the
members `seq`, `prev_hash`, `hash`, and `entry`, and `entry` holds the entry exactly as the store
keeps it. The file holds no row without an entry and no placeholder. The rows come in `seq` order.

The file holds these rows of the database chain and no other:

- every row about an own record of the bundle;
- every row about a quarantine of the task, open or cleared;
- every row about a profile or an acceptance of the bundle, wherever it lies in the chain, so a
  profile that the database stored long before the task has its rows in the file;
- every row about a restore of the database whose `seq` lies between the first and the last row of
  the first two groups.

It never holds a row about a policy. The actor of that row can belong to another organization,
because the first task that uses a policy writes it. It holds no row of another task.

A gap between two rows is not marked. When two rows have neighbouring `seq`, the `prev_hash` of the
later row is the `hash` of the earlier row. When the `seq` differ by more than one, the database
wrote rows between them, for other records, tasks, or organizations, and the file does not say
what they were or how many. The `prev_hash` of the later row is the `hash` of the row just before
it in the database, which is not in the file, so a reader cannot check that link.

## Binding

A record is bound to the bundle in one of two ways.

1. By the chain, when `entry_seq` is a number. The entry at that row carries the version and the
   digest of the record. This holds for the kinds `tasks`, `actions`, `receipts`, `approvals`,
   `grants`, `context_refs`, `placements`, `admission_evidence`, `leases`, `profiles`, and
   `acceptances`.
2. By reference, when `entry_seq` is `null`. This holds for `policies` only. An own record carries
   the digest of the policy, and the own record is bound by the chain. A policy is named by each
   attempt (`policy_ref`), each lease (`policy_ref`), and each grant (`policy_id`,
   `policy_version`, `policy_digest`). The bundle holds a policy that one of them names, and no
   other.

The reference digest of a profile or a policy is not the digest that a chain entry carries, and a
reader uses the right one for each purpose:

- `profile_digest` is the SHA-256 of the RFC 8785 bytes of the profile record, with the members
  `profile_digest`, `publisher_provenance`, `trust_source_ref`, and `trust_source_version` removed
  and the member `domain` set to `task-runtime.execution-profile`. A task, an attempt, an
  admission, and an acceptance name a profile with `execution_profile_ref`, and its `digest` is
  this digest. A lease does not name a profile. The four removed members are not covered by the
  reference. The row digest of the profile covers them, and the profile has a row in the chain
  file, so the chain binds them.
- `policy_digest` is the SHA-256 of the RFC 8785 bytes of the policy record, with the member
  `policy_digest` removed and the member `domain` set to `task-runtime.policy`.
- The digest of an acceptance, an admission, and a lease, as the references name them, is the
  record digest of the next section.

## Integrity

- The manifest digest covers every member of the manifest but itself and the signature, and the
  manifest lists the digest of every other file. So the manifest digest binds every file.
- The signature covers the manifest digest, so a signed bundle binds every file to the key that
  signed.
- Without a signature, a party that can rewrite the bundle can rewrite all of it: it can change a
  record and its entry, recompute each hash, and recompute the manifest. The links of the chain
  file do not prevent this, because the chain has no key.
- A `(seq, hash)` pair that a reader keeps outside the bundle proves the row of the file at that
  `seq`, and the rows before it that are linked to it without a gap: each of them has a `hash`
  that the `prev_hash` of the row after it names. The pair proves no later row, because the entry
  and the `hash` of a later row are free. A pair for a row that is not in the file proves nothing
  about the file. The head of the database is such a pair, and it proves nothing about a bundle
  unless the file holds that row.

## Recomputing

A reader needs only this text to check a bundle. The command `task-runtime-verify` does it; see
[evidence-verifier.md](./evidence-verifier.md). A reader recomputes the `hash` of each row from
the `prev_hash` and the entry of that row, and needs no other row for it.

**The hash of a row.** The hash of a row is the SHA-256 of the RFC 8785 bytes of one object. The
object has the eight members of the entry: `kind`, `object`, `object_version`, `object_digest`,
`actor`, `reason`, `at`, and `details`. An empty `reason` or `details` is `null`, and neither is
left out. The object also has `prev_hash`, the `hash` text of the row before it, and `domain`, set
to `task-runtime.evidence-entry`. The `hash` of a row is `sha-256:` and 64 lowercase hex characters.
The first row of the database chain has the `prev_hash` `sha-256:` followed by 64 zeros. The
`prev_hash` of the first row of a bundle names a row that the bundle does not hold, so a reader
takes it from the row.

**The digest of a record.** The digest of a record is the SHA-256 of the RFC 8785 bytes of the
record, with the member `domain` added. The record file holds the record, so a reader adds the
member to the parsed file and encodes it again. The domain depends on the kind:

| kind | `domain` |
|---|---|
| `tasks`, `actions`, `receipts`, `approvals`, `grants`, `context_refs`, `placements`, `profiles`, `policies` | `task-runtime.row.<kind>` |
| `acceptances` | `task-runtime.record.execution-profile-acceptance` |
| `admission_evidence` | `task-runtime.record.execution-admission-evidence` |
| `leases` | `task-runtime.record.execution-lease` |

The first row of the table is the row domain. The three other kinds use the domain of the
reference digest that other records carry to name them. A profile and a policy have a reference
digest under another domain, as the section on binding says. The digest has the `sha-256:` form.

**What an entry carries.** An entry about a record carries `object`, which is the `object` of the
manifest record, `object_version`, which is the `object_version` of the manifest record, and
`object_digest`, which is the digest of the record as above. The entry at `entry_seq` is the last
row about the record in the file, so a reader checks that its `object_version` and
`object_digest` equal the manifest version and the recomputed digest. The row `kind` says what
happened, for example `task.created` or `grant.issued`; it does not enter the digest of the
record.

**A redacted approval.** An approval file has its nonce replaced, so its digest matches neither
the `object_digest` of its entry nor the `binding_digest` that the record carries, and the file
does not parse as an approval, because the parser checks that digest. A reader does not check an
approval against the chain. It checks that the manifest lists the record as redacted with the two
member paths, and that the nonce members hold `redacted:` followed by a digest.

## Digest and signature

`manifest_digest` is the SHA-256 digest of the RFC 8785 bytes of the manifest without the members
`manifest_digest` and `signature`, and with the member `domain` set to
`task-runtime.evidence-bundle-manifest`. The backup manifest forms its digest the same way under
its own domain.

The signature is an Ed25519 signature over these bytes: the ASCII text
`task-runtime/evidence-bundle/v1`, one line feed, and the digest text with its `sha-256:`
prefix. A reader checks it with strict verification. `signing_input` in `task-runtime-runtime`
returns these bytes.

The bundle holds the identifier of the key and the signature. It never holds the public key. A
reader maps the identifier to a public key that it trusts and holds outside the bundle.

To sign, the caller names a key identifier. The operator configures each key in
`RuntimeConfig::evidence_signing_keys`: the identifier, the reference of the credential that holds
the seed, and the organizations whose bundles the key may sign. A key identifier has the form of
a bundle name above. An identifier that is not valid, not configured, or not allowed for the
organization of the task is `INPUT_AMBIGUOUS`, with one message, and the export reads no secret.

The secret source resolves the credential reference to the seed, which must be exactly 64
lowercase hex characters. Every failure after that point gives `DEPENDENCY_UNAVAILABLE` with one
message, so the caller learns nothing about whether the secret exists or what form it has. The
seed and the key stay in zeroizing memory and drop right after the signature.

## Redaction

One class exists: `default`. It replaces the nonce of each approval, which sits in two members:
`/nonce` and `/binding/approval/nonce`. Each member becomes `redacted:` followed by the digest text
of the SHA-256 of the ASCII text `task-runtime/approval-nonce/v1`, one line feed, and the nonce.
`redacted_nonce` returns it. The manifest lists each such record with the two member paths.

Every other member stays. That includes `bounded_result`, `canonical_parameters`, and
`binding.action.parameters`: they are bounded stored values, and the runtime stores no payload
bytes.

## What a bundle does not prove

- An unsigned bundle proves no origin. A signed bundle proves only that the holder of the key
  signed that manifest.
- The rows before the first row of the chain file, the rows between two rows with a gap, and the
  rows after the last row of the file are not in the bundle. The database can hold later rows,
  for this task and for others, and the `head` of the manifest is not the head of the database. A
  reader that wants them needs a copy of the chain from outside.
- A policy has no row in the file. It is bound only by the digests that the own records carry. The
  export checks it against the stored policy, but a reader of the bundle cannot repeat that check.
- Without a signature, a party that can rewrite the bundle can remove a row, a record, and its
  manifest line, or change a record and its entry, and recompute every digest. A reader cannot
  detect this without a signature or a pair that it keeps outside the bundle.
- A redacted record is not checked against its chain digest. The chain digest covers the nonce,
  and the bundle does not hold it.
- A chain without a key can be rewritten by whoever writes the database file. A pair that a reader
  keeps outside the bundle is the check against that, for the row at its `seq` and the rows before
  it that are linked to it without a gap. It cannot detect that a bundle is cut short or older than
  the database.
- The bundle leaves out a policy version that a lease names and that the database never stored.
