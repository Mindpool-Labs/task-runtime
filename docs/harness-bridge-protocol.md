# Harness bridge protocol

A started run gives its harness one line channel. The harness sends requests on that
channel, and the runtime answers each request in turn. This document defines the envelope,
the operations, the binding of each call, and the end of a run.

## Transport

- The channel carries one JSON object per line. A line never holds a line break.
- Each line is strict JSON. A floating-point number is refused.
- A line longer than the configured `bridge_max_line_bytes` is refused. The runtime does not
  read its members.
- The runtime handles one request at a time. It reads the next line after it sends the answer.

## Request

```text
{"op": "<operation>", "id": "<request identifier>", ...members of the operation}
```

- `id` holds 1 to 64 bytes. Each byte is a letter, a digit, `.`, `_`, or `-`.
- A member that the operation does not list is refused with `UNKNOWN_SECURITY_FIELD`.
- The request names no task and no run epoch. The runtime binds every call to the task
  and the run epoch that the run serves.

## Response

```text
{"id": "<echoed identifier>", "ok": true, "result": {...}}
{"id": "<echoed identifier>", "ok": false, "error": {...}}
```

- A line that is not an object, that is not strict JSON, or that has no valid `id`
  receives `"id": null`.
- A line that names an unknown operation receives its `id`, with `INPUT_AMBIGUOUS`.
- The `error` object has these members: `reason_code`, `message`, `correlation_id`, `state`,
  `state_version`, `retryable`, and `retry_condition`.
- Task states and action states are written in their Rust variant names, such as `Running`
  and `ApprovalPending`. An outcome state is written in snake case, such as `known_no_effect`.
  A reason code is written in upper snake case, such as `INPUT_AMBIGUOUS`.

## Operations

Each operation takes the members listed below, and returns the result members listed
after the arrow.

- `get_task_context`: no members. Result: `workflow_id`, `workflow_version`, `run_epoch`,
  `input`, `context_refs`.
- `request_inference`: `messages`, `max_units`, `max_prompt_units`. Result: `inference_id`,
  `text`, `prompt_units`, `completion_units`, `truncated`.
- `propose_action`: `adapter_id`, `action`, `request_idempotency_key`. Result: `action_id`,
  `attempt_id`, `state`, `approval_id`.
- `get_action`: `action_id`. Result: `action_id`, `attempt_id`, `state`, `outcome_state`,
  `outcome_reason_code`.
- `record_checkpoint`: `checkpoint`. Result: `context_ref_id`, `version`.
- `finish`: `result`. Result: `task_state`.

### `get_task_context`

Returns the workflow of the task, its run epoch, its input, and the current version of each
context reference in task order. The runtime reads the input file and checks it against the
input digest of the task. A file that does not match is refused with `INPUT_AMBIGUOUS`.

### `request_inference`

- `messages` is a list of objects. Each object holds `role` and `content`. The role is
  `system`, `user`, or `assistant`. The list is not empty.
- `max_units` bounds the prompt and the generated tokens together. It is from 2 to 2^53 - 1.
- `max_prompt_units` bounds the prompt tokens. It is from 1 to one less than `max_units`.
- The generated bound is `max_units - max_prompt_units`.
- The prompt estimate is the UTF-8 byte count of the messages, plus
  `inference_message_overhead_units` for each message and once for the reply. The estimate
  assumes that one token covers at least one byte of text. An estimate above `max_prompt_units`
  is refused with `BUDGET_UNAVAILABLE`, before any reservation is made.
- The request uses the inference grant of the task. The grant names the action `inference`,
  the audience `inference`, and the endpoint of the placement as its target.
- The reservation holds `max_units` tokens until the request settles.
- A completed request settles the tokens that the endpoint reports.
- A request that the endpoint refuses, or that the adapter does not send, settles zero tokens.
- A transport failure or a timeout leaves the reservation held. The request is recorded as
  unknown, and the answer is `OUTCOME_UNKNOWN`.
- Message text never appears in the evidence. The evidence holds the prompt digest.

### `propose_action`

- `adapter_id` names an action adapter that the workflow lists.
- `action` holds the raw input of the adapter. It must not hold a security member:
  `subject`, `audience`, `grant`, `policy`, `task_id`, `org_id`, or `run_epoch`.
- `request_idempotency_key` names the request for the idempotency record. It is 1 to 64 bytes of
  letters, digits, `.`, `_`, and `-`. Another key is refused with `INPUT_AMBIGUOUS`, and the
  refusal writes no evidence.
- A retry with the same key, `adapter_id`, and `action` returns the stored attempt. The same key
  with other parameters is refused with `IDEMPOTENCY_CONFLICT`.
- For a `change-review` task, the `repository`, `change_number`, `head_revision`, and
  `merge_method` of `action` must equal the task input. Another value is refused with
  `INPUT_AMBIGUOUS`.
- The result names the attempt. `approval_id` is set when the attempt waits for approval,
  and it is `null` otherwise. The approver reads the request with that identifier.
- A task with an open action refuses a second proposal with `INPUT_AMBIGUOUS`.
- A refused proposal writes no action row. The runtime records the refusal in the evidence.

### `get_action`

Returns the current attempt of an action of this task, with its outcome when one is recorded.
An action of another task is refused with `INPUT_AMBIGUOUS`, the same as an unknown identifier.

### `record_checkpoint`

- `checkpoint` holds `context_ref_id`, `customer_uri`, `content_digest`, `media_type`,
  `size_bound`, and `redaction_class`.
- The task must be running at the run epoch of the run. Otherwise the request is refused with
  `STALE_STATE_VERSION`, and nothing is written. A task that waits for approval refuses it.
- A task with an open action refuses the request with `INPUT_AMBIGUOUS`. A checkpoint would
  change the binding of that action.
- A `context_ref_id` of `null` creates a new reference with version 1.
- A `context_ref_id` that names a checkpoint of this task stores the next version.
- A new reference is listed on the task. A new version is not listed twice.
- The reference uses the retention class of the task. Its authority relevance is
  `invalidates_resume`.

### `finish`

- The task must be running at the run epoch, with no open action. Otherwise the request is
  refused.
- `result` is a version 1 workflow result. The runtime writes its canonical bytes to the
  output file of the task, with mode 0600. A file that holds other bytes is left by an earlier
  run that stopped before its record, so it is replaced. A file that holds the same bytes is
  kept.
- Before the output is written, the runtime checks the claims of the result against its records:
  - The newest receipted attempt is the newest attempt of the task, over every attempt of every
    action in insertion order, that holds a receipt.
  - A non-null `action_outcome` must name a receipt of this task. The receipt's attempt must be
    the newest receipted attempt, closed in the state of the outcome. `proposed_action` must
    equal the resolved parameters of that attempt. `reconciliation_state` must be `null`, because
    no record of a reconciliation exists yet.
  - When the task has a receipted attempt, `action_outcome` must be present and name the newest
    one. A `null` outcome is refused in that case, even when a later attempt closed without a
    receipt, such as a denied one or a denied retry. When no attempt holds a receipt, a `null`
    outcome is accepted.
  - `inference_units_used` must equal the sum of the tokens that the reservations of this task's
    inference requests have settled.
  - `host_time_units_used` has no record yet, so the runtime does not check it.
- A claim that does not match is refused with `INPUT_AMBIGUOUS`. The task stays running, and no
  output file is written.
- The output is recorded as a context reference with authority relevance `none`.
- The task moves to `Succeeded`, and its lease stops with `NORMAL_STOP`. The output and the
  end of the task are stored in one transaction.
- After a successful finish, the runtime stops the workspace and the run ends.

## End of a run

| Event | Result |
|-------|--------|
| `finish` accepted | Task `Succeeded`, lease stopped with `NORMAL_STOP` |
| Channel ends or fails, task running, no open action | Task `Failed` |
| Channel ends, attempt `Ready` or `IntentRecorded` | No effect known; task `Failed` |
| Channel ends, attempt `Proposed` or `ApprovalPending` | Attempt `Cancelled`; task `Failed` |
| Channel ends, attempt `Dispatching` or later | Task keeps state; cancel recorded (see below) |
| Channel ends, task paused for approval | Request cancelled; task `Cancelled` by `runtime` |
| Cancel request | Run loop stops the workspace; the cancel rules set the task state |

"Dispatching or later" means `Dispatching`, `Acknowledged`, or `ReconcileNeeded`. Such an
attempt may have reached its target, so it keeps its state and its outcome stays open. A cancel
request that is already recorded keeps its subject and time.

On every end, the runtime stops the workspace once. The live lease of the task stops with
`NORMAL_STOP`.

## Reason codes

The bridge uses these codes:

- `UNKNOWN_SECURITY_FIELD`: a request member is not listed for the operation, or a proposed
  action names a security member such as `subject`, `grant`, or `task_id`.
- `INPUT_AMBIGUOUS`: a line, a member, an identifier, or a stored record does not match.
- `STALE_STATE_VERSION`: the task is not running at the run epoch.
- `BUDGET_UNAVAILABLE`: the grant does not hold the requested tokens.
- `OUTCOME_UNKNOWN`: an inference request may have reached the endpoint.
- `GRANT_MISSING`, `GRANT_EXPIRED`, `GRANT_REVOKED`, `POLICY_CHANGED`: no grant of the task
  covers a proposed action, or the policy changed.

## Extended bridge v0.3

The host selects v0.3 with `Runtime::start_task_v03`. This stores the policy before
the channel opens. For an already admitted run, `Runtime::enable_v03` installs the
policy once. A governed run cannot resume through the legacy entry point.
The host supplies the admitted model identities, endpoint clearance, budget, and workflow
permissions. A guest cannot select this mode or set a task, parent, run epoch, or call class.
A v0.2 response never includes interrupts. The host omits an empty queue in both modes.

### Delivery and receipt

Both successful and refused v0.3 responses can have a top-level `pending_interrupts` array.
Each entry contains `run_epoch`, `interrupt_seq`, `event_id`, and `interrupt`.
The last member follows [the interrupt schema](../schemas/bridge-interrupt-v1.schema.json).
The runtime repeats pending entries with the same identifiers until receipt. Use the sequence
of each entry separately. Delivery order can differ from sequence order.

| Request | Additional members | Result |
|---|---|---|
| `poll_interrupts` | None | Empty object. Pending entries travel on the envelope. |
| `ack_interrupt` | `interrupt_seq` | Empty object. Repeated receipt is safe. |
| `request_critic` | `authorization_id`, `files`, optional `role` equal to `critic` | `child_id` |

Poll or acknowledge a new sequence at most once per 100 milliseconds. Earlier requests return `BUDGET_UNAVAILABLE`.
A repeated acknowledgement succeeds without writing evidence.
A receipt removes only that sequence from the host-bound run. It grants no permission.
A batch contains at most eight entries, ordered by halt, drain, directive, then advisory.
The queue holds 64 entries. Ordinary traffic stops at 61 so a halt, a drain, and a scope
reduction can always be stored. Equal pending watermarks share one sequence.

| Kind | Severity | Payload and deadline rules |
|---|---|---|
| `budget_watermark` | `advisory` | `unit` is `operations` or `tokens`. Counts are `budget_used_ppm` and `remaining_units`. Omit the deadline, including null. |
| `lease_expiring` | `drain` | Supply `lease_expires_at_ms`. The required top-level `effective_deadline_ms` cannot be later. |
| `approver_directive` | `directive` | Supply `directive_code`, `applied_policy_generation`, and optionally `pending_operation_digest`. Approval and denial refer to a specific operation. A narrower scope increments the generation and closes dispatch for this run. |
| `browser_guard_intercept` | `directive` | Only the matching `guard_reason_code` and `allowed_alternative_code` are accepted. Page content is forbidden. |
| `policy_revoked` | `halt` | Supply `revocation_reason_code` and `revoked_generation`. The host closes dispatch immediately, before it stops workspaces. |

The host stores the event and the new authority state in one SQLite transaction.
A task lock orders that commit against each broker send, model send, and child launch.
The adapter accepts work on the first poll after the durable claim. The host releases
the lock while it waits for the result. A timeout or missing terminal result leaves the
reservation held. For v0.3, `get_action` reports an unknown outcome as `outcome_uncertain`.
The host projects only identifiers and closed status codes. It withholds provider fields,
credentials, and target response bodies from every inference destination.

### Reviews and model placement

A host-issued authorization binds the parent, epoch, generation, step, lease, and both
budget units. Only a root with a hard cap and delegation permission can redeem it.
A retry with the same bundle returns the existing live child. Another parent cannot
consume the authorization. Writable subagents are refused.

The `files` object maps allowlisted relative paths to UTF-8 strings. The maximum is
128 files and 262144 content bytes, subject to the line limit. Each name is at most
100 bytes. Components use ASCII letters, digits, dot, underscore, and hyphen. Empty
components, dot, double dot, and file-directory collisions are refused. The host builds
a USTAR image of regular files and hashes all sectors. The enclave adapter needs a
host-owned image store configured with `with_data_root`. The create request carries
`data_drive.image_digest` as 64 lowercase hexadecimal digits. The secondary drive is
read-only. The host never mounts a guest file system.

A Critic inherits the profile, admission, labels, obligations, and denials. Its depth is
one and its action list is empty. It can use only capable endpoints common to its role
and parent. Its channel calls `critic_inference` with the host-held child handle.
At most two reviews can be active. The default lifetime limit is eight. An active
child share is unavailable to the parent. After termination and final call settlement,
the host charges actual usage once and returns the unused share. Accounting after
revocation cannot restore dispatch authority.

The host invokes `compact` synchronously. The task, admitted profile, compaction grant,
and feasible supply list must all permit the same verified local owned endpoint.
The host registry supplies the endpoint and model pair. The placement estimate must also name the `owned` tier.
An empty intersection returns `COMPACTION_DENIED`. The default limit is 150000 parts
per million of each original unit. A compaction query does not advance placement.
Primary placement uses schema version 2. A changed or shortened message prefix
increments `prefix_epoch` on dispatch. An append preserves the epoch.

The signed export includes host decisions, interrupt sequences, review bindings, call
claims, prefix epochs, and settlements. Offline verification checks the signature,
hash links, parent and child bindings, generations, and call bounds without a live service.
