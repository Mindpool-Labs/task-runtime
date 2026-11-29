# Backup and restore

A backup is a directory that holds a consistent copy of the database and the task files. A restore
puts that copy back into a state directory in two steps: an offline step that copies the files, and
a step at the next start that quarantines the work that the copy may have lost track of.

## The backup directory

```
<backup>/
  store.db               a consistent copy of the database
  inputs/<task_id>.json  the input file of every stored task
  outputs/<task_id>.json the output file of every task that recorded an output
  manifest.json          the list of the files above, with their digests
```

A backup does not hold workspaces or lease files. Both are rebuilt when a task starts again.

Every file has mode 0600, and every directory has mode 0700. The destination must be an absolute path
and must not exist. `Runtime::backup` first reserves it with an exclusive `create_dir`, writes the
backup to a sibling directory named `<backup>.partial-<nonce>`, and renames that directory onto the
reserved one as its last step. The destination holds nothing until the backup is whole. A failure
removes both directories.

`Runtime::backup` needs the `runtime_administrator` role. It reads the profiles and the trust source
through the adapters first. A profile that has expired, or that is not yet valid, does not block a
backup: the manifest names a profile by its identity, version, and digest, and the digest must match
the profile bytes. The call then holds the file lock while it copies the database and the task
files, so no task file is created or replaced meanwhile. A task file that its record names, and that
is missing or does not match its recorded digest, fails the backup with `DEPENDENCY_UNAVAILABLE` and
names the task. A backup changes no stored row and adds no evidence entry.

## The manifest

`manifest.json` is canonical JSON. These are its members.

| Member | Meaning |
| --- | --- |
| `schema_version` | The version of the manifest form, `"1.0"`. |
| `database_epoch` | The epoch of the copied database. |
| `store_schema` | The schema number of the copied database. |
| `taken_at` | The trusted time of the backup. |
| `software_version` | The version of the runtime that took the backup. |
| `database` | `{"path": "store.db", "sha256": <digest>, "bytes": <n>}`. |
| `files` | One `{"path", "sha256", "bytes"}` for each copied file, sorted by path. |
| `workflows` | `{"workflow_id", "workflow_version", "workflow_digest"}` for each configured workflow. |
| `adapters` | `{"id", "version"}` for each action adapter. |
| `profiles` | `{"profile_id", "profile_version", "profile_digest"}` for each configured profile. |
| `trust_source` | `{"id", "version", "digest"}`, or `null` when no profile is configured. |
| `evidence_head` | `{"seq", "hash"}` of the last evidence row of the copy, or `null` for an empty log. |
| `manifest_digest` | The digest of every other member. |

The paths are relative, use `/`, and are only `inputs/<task_id>.json` or `outputs/<task_id>.json`.
The `manifest_digest` is the SHA-256 of the canonical bytes of the manifest without that member and
with the member `"domain": "task-runtime.backup-manifest"` added. The file
`fixtures/canonical/backup-manifest-v1.json` holds two manifests with their canonical bytes and
digests, computed independently of the runtime.

## Check a backup

`verify_backup(<backup>)` runs offline and changes nothing. It checks that:

- the manifest reads strictly and its digest matches;
- `store_schema` is not above the schema that this build writes (`SCHEMA_UNSUPPORTED` otherwise);
- every listed path has the form `inputs/<task_id>.json` or `outputs/<task_id>.json`, and the paths
  are sorted;
- every listed file exists, the directory holds no file that the manifest does not list, and the
  database and every listed file match their size and digest;
- the epoch and the evidence head of the copied database are the ones in the manifest.

Any other mismatch is `INPUT_AMBIGUOUS`, and the message names the rule that refused. The directory
argument must be an absolute path. The check reads the database file in place, on a read-only
connection that applies no migration and writes nothing, and it makes no copy of it.

## Restore

`restore_state(<backup>, <state_dir>)` runs offline, with no principal. The operator runs it with
file access to the state directory, and both paths must be absolute. It does these steps in order:

1. It takes the lock of the state directory. A runtime that uses the directory holds that lock, and
   the call is refused.
2. It checks the backup as `verify_backup` does.
3. It writes the marker `restore-pending.json`, a copy of `manifest.json`.
4. It moves what exists of `store.db`, `store.db-wal`, `store.db-shm`, `inputs`, `outputs`,
   `leases`, and `workspaces` into `replaced-<nonce>/`. Nothing is deleted.
5. It copies `inputs/` and `outputs/` in, and `store.db` last. Each file goes through a temporary
   name and a rename, has mode 0600, and is synced.

A stop at any point leaves the marker. A second call with the same backup finishes the work. A call
with another backup is refused while the marker names a different manifest.

## Begin the restore

While the marker exists, the runtime does not serve. Every call that writes or starts work returns
`QUARANTINED_RESTORE` and changes nothing: `create_task`, `issue_grant`, `revoke_grant`,
`start_task`, `resume_task`, `cancel_task`, `propose_action`, `submit_approval`, `deny_approval`,
`dispatch`, `retry`, `request_inference`, `settle_unknown_inference`, `recover`, `lease_tick`,
`lifecycle_poll`, `query_target`, `record_reconciliation`, `release_known_no_effect`, `backup`, and
`clear_restore_quarantine`. Calls that only read, and `begin_restore`, work.

`Runtime::begin_restore` needs the `runtime_administrator` role. It does this:

1. It checks that the marker exists, and that the open database is the file `store.db` of the
   state directory: the file must have the epoch and the evidence head of the open database. A
   runtime over a file that a restore set aside is refused. The call checks this again after its
   finish entry and before it renames the marker, because two fresh copies of one backup have one
   identity until the call writes to one of them. A mismatch is refused and the marker stays, so
   the next start runs the restore on the file that is in the state directory. The call then
   checks that the database is the one that the marker names. The epoch must be the one in the marker, and the chain must hold the
   evidence head of the marker. The entries after that head decide the rest:
   - No entry follows the head. The database is a fresh copy, and the call goes on.
   - The first entry that follows is not a `restore.begun` entry. The database holds other changes,
     and the call is refused.
   - No `restore.finished` entry follows. An earlier `begin_restore` stopped, and the call goes on.
   - The first `restore.finished` entry is the last entry of the chain. A `begin_restore` finished
     and nothing ran after it. The call only renames the marker, writes nothing to the database,
     and returns that restore epoch with empty lists.
   - Any entry follows the first `restore.finished` entry. The database served after a restore, and
     the call is refused.

   A marker with no head follows the same rules, with the whole chain as the entries after the head.
   A refusal is `INPUT_AMBIGUOUS`. A refusal of the first check or of the head rule changes nothing.
   The second check refuses after the writes of the call, and they stay in the database that it
   refused. The proof that a restore finished is in the
   chain, so it travels with a backup. The file `restored-<restore_epoch>.json` is a record for the
   operator only: no check reads it, and `restore_state` never moves or removes it.
2. In one transaction, it begins a new restore epoch and writes its chain entry first. It adds a
   `QUARANTINED_RESTORE` quarantine, at the run epoch of the task, for every task that had not
   ended. It moves every `Approved` approval to `Expired`. It moves the open attempt of each
   quarantined task to `ReconcileNeeded`, with a receipt whose acknowledgement and outcome are
   unknown, and moves the task to `ReconcileNeeded` with it. A task that waited for approval goes
   through its approval-stored step first. The restore closes no attempt as having had no effect:
   a restored database cannot prove that the target did not act after the backup.
3. It runs the recovery steps that mark reserved inference requests unknown, pause tasks that have
   no run, stop leases, and put each attempt in reconciliation to the target status query. A
   recovery sends no request to an action target. A `Succeeded` or `Failed` answer closes the
   attempt with that outcome. A "never ran" answer does not close it while the task holds an open
   restore quarantine, because the restored database may not know a later attempt of the same
   operation. The call writes nothing local for that answer, as for a query that fails. The task
   goes to the `manual` list of the report, and `query_target` leaves it the same way. A reconciler
   closes the attempt with `release_known_no_effect` after checking the target.
4. In its own transaction, it writes one `restore.finished` chain entry for the restore epoch, the
   last entry that the call writes.
5. It renames the marker to `restored-<restore_epoch>.json`.

A call that repeats after a stop before the finish entry is safe. It begins another restore epoch,
and the store supersedes the restore quarantines of the earlier epoch. A call that repeats after a
stop between the finish entry and the rename, with no work after it, only renames the marker.

An attempt that never reserved anything reconciles with an unknown settlement, because the real
charge is not known. A reconciler records its outcome with `record_reconciliation`, or releases it
with `release_known_no_effect`, as for any attempt of unknown outcome.

## Release a restored task

A restored task stays quarantined. `Runtime::clear_restore_quarantine` needs the `reconciler` role
for the organization of the task. It is refused with `RECONCILIATION_REQUIRED` while the task holds
any attempt that is not closed. Otherwise it clears the open restore quarantine and records
`reconciler:<subject>` as the clearer.

A task that holds an open quarantine does not work. `start_task` refuses it with the reason of the
quarantine, in its early check and again inside its commit. `resume_task` refuses it as well. After
the quarantine clears, a `start_task` of a task that was ready, or a `resume_task` of a paused task,
lets it work. A resume raises the run epoch, and the store keeps refusing dispatch at the old one.

## What a backup does not hold

- Workspaces and lease files. A restored task starts a new workspace and a new lease.
- Anything that happened after the backup. A target may have acted on a request that the copy never
  recorded. The quarantine exists so that a reconciler establishes what the target holds before the
  task runs again.
- Credentials, role maps, policy files, and the other inputs of the adapters. The manifest records
  the identity and digest of the profiles and the trust source that the runtime used, and the
  operator restores the rest.

## Check the schema of a state directory

`check_schema(<state_dir>)` runs offline, needs an absolute path, and changes nothing. It returns
`Empty` when the directory has no database, `Current` when the schema is the one this build writes,
and `Older { stored, latest }` when a migration is due. A newer schema is `SCHEMA_UNSUPPORTED`.

An upgrade of an older database through a staged backup is not part of this release. The store has
one schema, and opening a store applies any migration that is due.
