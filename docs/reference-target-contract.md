# Reference target contract

This document describes the HTTP exchanges that the reference adapters make with an external
change target and with a chat-completion endpoint. Each rule is stated where it applies. The
adapters in `task-runtime-adapters` implement these rules, and the tests in that crate check them.

## Transport rules

- Every request goes to an origin of the form `https://<host>`. An optional `:443` port is
  accepted and dropped. Any other scheme, port, path, query, fragment, user information, IP
  literal, uppercase letter, or whitespace is refused before a request is built.
- The host is one to 253 bytes of DNS labels. Each label is one to 63 bytes of `a-z`, `0-9`,
  and `-`. No label starts or ends with `-`. The last label starts with a letter, so a numeric
  address form such as `0x7f000001` is refused.
- A transport must not follow a redirect. Every 3xx status is an unknown outcome for a write.
- A transport must refuse a destination that resolves to a loopback, private, link-local, or
  metadata address, before it connects. The transport resolves the host name once, and it checks
  every address that the lookup returns. One refused address refuses the whole name. The transport
  then connects to an address that it checked, and it does not resolve the name again.
- The refused ranges are the loopback, private, link-local, unspecified, multicast, broadcast,
  CGNAT, documentation, and reserved ranges of IPv4. The IPv6 rule accepts only the global unicast
  block `2000::/3`, and it refuses the documentation, Teredo, and 6to4 sub-ranges of that block. An
  IPv4-mapped IPv6 address takes the verdict of its IPv4 address.
- The transport verifies the certificate of the origin host, and it sends that host as the server
  name. The roots are the roots of the operating system store.
- The transport speaks HTTP/1.1 and sends `Connection: close`. A status line that is not
  `HTTP/1.1` is an unknown outcome.
- The transport writes the request head in this order: the request line, `Host`,
  `Authorization`, the adapter headers in the order the adapter gives them, `Content-Length` for a
  `POST`, and `Connection: close`. The body follows the head. A header named `Host`, `Connection`,
  `Content-Length`, `Transfer-Encoding`, `Upgrade`, or `Expect` is not sent.
- A response carries its body either with `Content-Length`, with `Transfer-Encoding: chunked`, or
  with neither. A response that carries both, or a coding other than `chunked`, is an unknown
  outcome. A response with neither is read until the peer closes the connection.
- Each request has a timeout in milliseconds and a bound on the response body. The timeout covers
  the lookup, the connection, the handshake, the write, and the read together. The transport
  must refuse a body above the bound, and it refuses before it buffers the body. A
  `Content-Length` is checked before the body is read, and each chunk size is checked before its
  data is read. The bound is 65536 bytes for the merge, status, push, and open routes, and 1048576
  bytes for the completion route.
- The credential is sent as the `Authorization` header with the value `Bearer <credential>`. The
  adapter sends the credential only in that header. The credential must be visible ASCII, so it
  cannot add a space or a line break to the header.

## Merge route

`POST /repos/{repository}/changes/{change_number}/merge`

Headers, in this order:

| header | value |
|---|---|
| `Authorization` | `Bearer <credential>` |
| `Idempotency-Key` | the operation identifier |
| `Attempt-Id` | the attempt identifier |
| `Content-Type` | `application/json` |

The operation identifier names the action. A retry of the action keeps the operation identifier.
Each send has its own attempt identifier.

The body is the RFC 8785 canonical form of this object. The keys are sorted, with no spaces:

```json
{"head_revision":"<40 or 64 lowercase hexadecimal characters>","merge_method":"<method>","operation_id":"<operation identifier>"}
```

The target must merge only the head that the request names.

### Duties of the target

The target must do three things.

1. For each attempt, it records the attempt before it acts on the request, and it keeps the record.
2. For each attempt, when the status is asked and the target has no record of that attempt, it
   closes the attempt. A closed attempt is one that the target will refuse if its request arrives
   later. The target then answers the status with `"closed": true`.
3. For each operation, it performs at most one effect. When a new attempt of an operation arrives
   after that operation took effect, the target gives the first answer again and does not perform
   the effect a second time.
4. For each operation, it binds every attempt to the request of the first attempt. A later attempt
   must carry the same repository, change number, head revision, and merge method as the first. A
   later attempt with any other request is refused with status `422`.

The attempt duties (1 and 2) fence a late request. The operation duties (3 and 4) bind the one
effect of the operation identifier to one request. They are separate duties, and each is needed.

### Responses to the merge route

| status | body | outcome |
|---|---|---|
| 200 | `{"merged": true, "head_revision": "<h>", "merge_revision": "<rev>"}` with `<h>` equal to the requested head | accepted, succeeded |
| 200 | the same body with `<h>` different from the requested head, or without `head_revision` | unknown; the caller must reconcile |
| 405 | `{"reason": "already_merged", "head_revision": "<h>", "merge_revision": "<rev>"}` with `<h>` equal to the requested head | accepted, succeeded |
| 405 | the same body with `<h>` different from the requested head | rejected, failed, `TARGET_CONFLICT`; the change is merged at another head, and the bounded result records `"merged": true`, `"reason": "already_merged"`, and `<h>` |
| 409 | `{"reason": "head_moved"}` | rejected, failed, `TARGET_CONFLICT` |
| 400, 401, 403, 404, 422 | any body | rejected, `TARGET_DENIED`; nothing ran. The rejection keeps the SHA-256 digest of the refusal body |
| 200 without the members above | any body | unknown; the caller must reconcile |
| 405 or 409 | any other body | unknown; the caller must reconcile |
| any other status | any body | unknown; the caller must reconcile |

A revision must be exactly 40 or 64 lowercase hexadecimal characters. A `200` or `405` answer
whose revision does not meet this rule is an unknown outcome. A `405` answer whose `head_revision`
is missing or malformed is an unknown outcome. A `200` body that is not valid JSON, or that does
not carry `"merged": true` and a valid revision, is an unknown outcome. Members that the adapter
does not read are ignored.

An unknown outcome is never reported as a failure. A failure lets the caller retry the action. A
retry with a new attempt identifier is safe only when the status of the earlier attempt is known.

## Status route

`GET /repos/{repository}/changes/{change_number}/merge/{operation_id}/attempts/{attempt_id}`

The only header is `Authorization`. The request has no body. The answer concerns one attempt.

| status | body | outcome |
|---|---|---|
| 200 | `{"operation": "merged", "head_revision": "<h>", "merge_revision": "<rev>"}` with `<h>` equal to the requested head and a valid revision | succeeded; the provider identifier is `<rev>` |
| 200 | `{"operation": "merged", ...}` for another head, or a revision that is not valid | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 200 | `{"operation": "rejected", "reason": "head_moved"}` | failed, `TARGET_CONFLICT`; this includes an attempt whose change merged at another head |
| 200 | `{"operation": "rejected", "reason": "<other>"}` | failed, `TARGET_DENIED` |
| 200 | `{"operation": "unknown", "closed": true}` | known no effect; the attempt is closed, so its request will be refused |
| 200 | `{"operation": "unknown"}` without `"closed": true` | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 200 | `{"operation": "pending"}`, or any other body | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 401, 403, 404 | any body | refused, `TARGET_DENIED` |
| any other status | any body | unavailable, `DEPENDENCY_UNAVAILABLE` |

`known no effect` proves that nothing ran, and only because the target closed the attempt. A
merged answer for another head is not an answer for the requested head.

## Push-branch route

`POST /repos/{repository}/branches/{branch}/push`

Headers, in this order: `Authorization`, `Idempotency-Key`, `Attempt-Id`, and `Content-Type`. The
header values follow the same rules as the merge route.

The branch name is one to 100 bytes of `a-z`, `0-9`, `.`, `_`, and `-`. The name does not start
with `.` or `-`, does not end with `.`, and does not hold `..`.

The body is the RFC 8785 canonical form of this object. The keys are sorted, with no spaces:

```json
{"branch":"<branch>","head_revision":"<40 or 64 lowercase hexadecimal characters>","operation_id":"<operation identifier>"}
```

The target must point the branch at the head that the request names, or it must refuse the
request. The duties of the target for the merge route apply to this route as well. The branch and
the head revision take the place of the change and the merge method.

| status | body | outcome |
|---|---|---|
| 200 | `{"pushed": true, "head_revision": "<h>"}` with `<h>` equal to the requested head | accepted, succeeded; the provider identifier is `<h>` |
| 200 | the same body with `<h>` different from the requested head, or without `pushed` set to `true` | unknown; the caller must reconcile |
| 409 | `{"reason": "branch_moved"}` | rejected, failed, `TARGET_CONFLICT` |
| 400, 401, 403, 404, 422 | any body | rejected, `TARGET_DENIED`; nothing ran. The rejection keeps the SHA-256 digest of the refusal body |
| any other status | any body | unknown; the caller must reconcile |

## Push-branch status route

`GET /repos/{repository}/branches/{branch}/push/{operation_id}/attempts/{attempt_id}`

The only header is `Authorization`. The request has no body. The answer concerns one attempt.

| status | body | outcome |
|---|---|---|
| 200 | `{"operation": "pushed", "head_revision": "<h>"}` with `<h>` equal to the requested head | succeeded; the provider identifier is `<h>` |
| 200 | `{"operation": "pushed", ...}` for another head, or without a head | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 200 | `{"operation": "rejected", "reason": "branch_moved"}` | failed, `TARGET_CONFLICT` |
| 200 | `{"operation": "rejected", "reason": "<other>"}` | failed, `TARGET_DENIED` |
| 200 | `{"operation": "unknown", "closed": true}` | known no effect; the attempt is closed, so its request will be refused |
| 200 | `{"operation": "unknown"}` without `"closed": true`, `{"operation": "pending"}`, or any other body | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 401, 403, 404 | any body | refused, `TARGET_DENIED` |
| any other status | any body | unavailable, `DEPENDENCY_UNAVAILABLE` |

## Open-pull-request route

`POST /repos/{repository}/changes`

Headers, in this order: `Authorization`, `Idempotency-Key`, `Attempt-Id`, and `Content-Type`.

The source branch and the target branch follow the branch name rule of the push route. The title
is one to 200 bytes of printable ASCII, from `0x20` to `0x7e`. A title with a control byte is
refused before a request is built.

The body is the RFC 8785 canonical form of this object. The keys are sorted, with no spaces:

```json
{"head_revision":"<40 or 64 lowercase hexadecimal characters>","operation_id":"<operation identifier>","source_branch":"<branch>","target_branch":"<branch>","title":"<title>"}
```

The duties of the target for the merge route apply to this route as well. The source branch, the
target branch, the title, and the head revision take the place of the change and the merge method.

| status | body | outcome |
|---|---|---|
| 201 | `{"opened": true, "change_number": <n>, "head_revision": "<h>"}` with `<h>` equal to the requested head and `<n>` an integer from 1 to 2^53 - 1 | accepted, succeeded; the provider identifier is the decimal form of `<n>` |
| 201 | the same body with `<h>` different from the requested head, `<n>` out of range, or without `opened` set to `true` | unknown; the caller must reconcile |
| 409 | `{"reason": "change_exists"}` | rejected, failed, `TARGET_CONFLICT` |
| 400, 401, 403, 404, 422 | any body | rejected, `TARGET_DENIED`; nothing ran. The rejection keeps the SHA-256 digest of the refusal body |
| any other status | any body | unknown; the caller must reconcile |

## Open-pull-request status route

`GET /repos/{repository}/changes/open/{operation_id}/attempts/{attempt_id}`

The only header is `Authorization`. The request has no body. The answer concerns one attempt.

| status | body | outcome |
|---|---|---|
| 200 | `{"operation": "opened", "change_number": <n>, "head_revision": "<h>"}` with `<h>` equal to the requested head and `<n>` in range | succeeded; the provider identifier is the decimal form of `<n>` |
| 200 | `{"operation": "opened", ...}` for another head, with `<n>` out of range, or without a head | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 200 | `{"operation": "rejected", "reason": "change_exists"}` | failed, `TARGET_CONFLICT` |
| 200 | `{"operation": "rejected", "reason": "<other>"}` | failed, `TARGET_DENIED` |
| 200 | `{"operation": "unknown", "closed": true}` | known no effect; the attempt is closed, so its request will be refused |
| 200 | `{"operation": "unknown"}` without `"closed": true`, `{"operation": "pending"}`, or any other body | unavailable, `DEPENDENCY_UNAVAILABLE` |
| 401, 403, 404 | any body | refused, `TARGET_DENIED` |
| any other status | any body | unavailable, `DEPENDENCY_UNAVAILABLE` |

## Chat-completion route

`POST /v1/chat/completions`

Headers, in this order: `Authorization: Bearer <credential>` and `Content-Type: application/json`.
No other header is sent. The body is a JSON object with the members `model`, `messages`, and
`max_tokens`. Each message is an object with `role` (`system`, `user`, or `assistant`) and
`content`.

One inference unit is one token, either a prompt token or a generated token. The request has two
bounds. The total bound is `max_units`, from 2 to 2^53 - 1. The prompt bound is `max_prompt_units`,
from 1 to one less than the total. The body sends `max_tokens` as the generated share,
`max_units - max_prompt_units`.

| status | body | outcome |
|---|---|---|
| 200 | `choices[0].message.content` is a string, `choices[0].finish_reason` is a string, and `usage.prompt_tokens` and `usage.completion_tokens` are integers | completed; the text, the prompt and generated units, the truncation flag, and the body digest are returned |
| 200 without those members | any body | unknown; the caller must reconcile |
| 400, 401, 403, 404, 422 | any body | rejected, `TARGET_DENIED`; nothing ran |
| any other status | any body | unknown; the caller must reconcile |

The truncation flag is set when `finish_reason` is `length`, which means that generation stopped at
the generated bound. A prompt above its bound is still returned, and the caller settles the
overage.

An unknown completion outcome keeps its budget reservation held. The endpoint offers no status
route, so the reservation stays held until an operator settles it.

A completion for an endpoint other than the configured one is refused before a request is built.

## Idempotency

The `Idempotency-Key` header and the `operation_id` member carry the operation identifier. The
target performs at most one effect per operation identifier. A later attempt of an operation that
already took effect receives the first answer, and no second effect is performed.

The `Attempt-Id` header carries the attempt identifier. It is a fence, and it is separate from the
idempotency key. A request of a closed attempt is refused, even when its operation has no effect.

The caller must send the same operation identifier for each retry of one action, and a new attempt
identifier for each send. The adapters send the identifiers that the caller gives them, and they
do not create new ones.
