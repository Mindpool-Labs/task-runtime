# The guard program

`task-runtime-guard` starts the harness of a task and stops it at the end of its execution lease.
It reads the lease from a file. It does not talk to the daemon, so it enforces the stop bound
when the daemon is gone.

## Use

```
task-runtime-guard [--boot-generation-file <path>] [--drain-seconds <n>] --lease <path> -- <command...>
```

- `--lease` names the file that holds the execution lease. The guard parses it strictly.
- `--boot-generation-file` names a file that holds the boot generation as a decimal number. The
  guard reads it at start and at every tick. Without it, the guard uses the boot generation of the
  host, the same number that the system clock of the adapters reports.
- `--drain-seconds` is the length of the drain window for a lease in `bounded_drain` mode. It
  defaults to 0, and it never exceeds the duration of the lease.
- The command after `--` is the harness.

The process workspace adapter writes the lease file and starts the guard with these arguments.

## Start

The guard refuses to start the harness, and exits with status 3, when:

- the lease is draining, stopped, or has a reason other than `LEASE_ACTIVE`;
- the wall clock is before `issued_at`, or at or after `not_after`;
- the boot generation differs from the one in the lease, or cannot be read.

A bad argument, a lease that cannot be read or parsed, or a command that cannot run exits with
status 2. In every refusal the harness does not run.

## Bound

At start the guard computes the time from the wall clock to `not_after` once, and it records the
wall time and the monotonic time of the start. The guard checks every second, and it wakes earlier
for the drain point and for the bound. It stops the harness at the earlier of two events: the
monotonic time since the start reaches the remaining time, or the wall clock reaches `not_after`.

Time is uncertain when the boot generation changes or cannot be read, or when the wall time since
the start and the monotonic time since the start differ by more than 5 seconds. Both times are
measured against the start of the guard, so a wall clock that steps back by more than 5 seconds
stops the harness at once, and several short suspends add up instead of passing one by one. The
guard then kills the harness at once.

| Lease mode | Action |
|---|---|
| `terminate` | `SIGKILL` to the harness group at the bound |
| `bounded_drain` | `SIGTERM` at the bound minus the drain window, then `SIGKILL` at the bound |

Uncertain time skips the drain. For a stop, the guard sends `SIGKILL` to the harness group through
`/bin/kill` first, while the harness leader is alive and not reaped, so the group identifier stays
reserved. If that program cannot start, or a signal ends it before its own exit, the guard kills the leader by its process number, still
without reaping it, and tries to start the program again with a growing wait that reaches 1
second. It does not give up, and it does not exit. Only after the program has run does the guard
reap the harness and exit with status 3, so status 3 means that the group kill ran. A diagnostic
message is written after the stop action, and a failure to write it changes nothing.

## Exit status

| Status | Meaning |
|---|---|
| 0 and above, from the harness | The harness ended by itself with that status. |
| 1 | A signal ended the harness. |
| 2 | A bad argument, a bad lease, or a command that cannot run. |
| 3 | The guard refused to start, or stopped the harness. |

## Signals and streams

The harness runs in a process group of its own. It uses the standard streams of the guard, so the
bridge lines pass through. The guard sends signals with `/bin/kill`. On `SIGTERM`, `SIGINT`, or
`SIGHUP` the guard kills the harness group and exits with status 3.

## Limits

- The guard holds the harness by process group only. A process that leaves the group is not
  stopped. The `process` profile has no isolation of its own, so this is a limit of that profile.
- A `SIGKILL` of the guard cannot be handled, and it leaves the harness running.
- When the harness ends by itself, the guard kills the leftover members of its group once and at
  once. After the harness leader ended, this program does not hold the group identifier reserved
  across that step.
- A host that sleeps shows as a gap between the clocks. The gaps add up against the start, so the guard stops the harness once they pass 5 seconds.
- An argument that is not valid UTF-8 exits with status 2.
