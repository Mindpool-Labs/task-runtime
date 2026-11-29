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
