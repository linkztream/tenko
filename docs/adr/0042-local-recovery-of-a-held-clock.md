# ADR 0042: Local diagnosis and recovery of a held clock

- Status: Proposed
- Date: 2026-12-22
- Amends: [ADR 0023](0023-no-root-after-installation.md) (I3, item 11), [ADR 0040](0040-root-command-for-the-local-stop.md) (items 2 and 3)

## Context

A host's administrator must be able to recover Tenko without the API, a sign-in, a trusted clock or a controller ([VISION.md](../VISION.md), "Recovery when Tenko is broken"). A held clock that waits for a person is confirmed in the web UI. That needs a controller and a sign-in, which a wrong clock can prevent ([cluster.md](../cluster.md) section 12.8). The attacker of ADR 0023 controls the service account. "Root" on Windows is an elevated administrator or SYSTEM.

## Decision

1. **Root asks, the running service acts.** `tenko recover clock` writes a request to `recover` beside `tenko.toml`, where only root can write. The service acts on it at most once, as its own account, without a restart, and never changes it. The command never sets the host's time, stops or starts the service, or runs a file of the layout.
2. **Both systems have one command**, in root's script of ADR 0040 and the MSI's `tenko.exe`, with the same steps, exit statuses and request.
3. **`tenko recover` alone changes nothing.** It shows whether the clock is held, why and since when, the host's time and the next step. It marks the service's own word, and calls unknown what it cannot read or what may be old.
4. **The command asks and tells the outcome.** It shows the hold and what confirming a wrong time can cost, and acts only on a yes typed at a terminal, which no option replaces. It asks again when the clock steps or the hold changes before the yes. It waits a limited time, then removes the request. Success is no hold at all in a state written after the request, told as the service's own word and as "no hold now", not as the effect of this yes. A new hold is a failure that names it. Without proof the command says so and that the hold may still have ended, names the service's log, and fails.
5. **A request names its hold** by reason and start, with the host's time at the yes and the caller, and holds no secret. The service checks that its hold has that reason and start, and that its clock has moved since the request only as the monotonic clock has. Once its record is safe, it checks this again, and that the request still stands, in the same step that ends the hold. If that fails, it refuses and ends no hold. It also refuses a request that is older than the command waits, and one found at the service's start. Every refusal gives a warning.
6. **A process with more rights than the service account follows no link** or junction in any component of a path that account can write, the data directory itself included. On Linux the account reads the clock's state for root and gets no open file of root's. On Windows the command judges the opened file, not its name. Only a regular file is read, bounded in size and time, checked for its form and never executed.
7. **Every confirm by this command has an audit record, on every node.** The service ends the hold only when its record is safe: in the store or, while no store takes it, in the data directory, also across a restart. This record says that the confirm was accepted, never that the hold ended; what came of it is a record of its own, and without one the outcome is unknown. A node without the controller role hands its records to a controller when it can. No waiting record replaces another. A record names the node, the hold, the time of the yes, and the caller as not verified, so that one that arrives twice reads as one confirm. The command writes to the operating system's log before the request, or makes none, and again with the outcome in the words of item 4; that never replaces a record.

### Trust

Only root writes the command, its lock and the configuration that names the data directory. No other account can open the lock, so none can hold it, and only the service account can also read the request.

| File | Written by | Read by | When its check fails |
|---|---|---|---|
| The request | Root | The service, as data | Refused |
| `clock.json` | The service account | Root, by item 6 | Unknown state, no request |
| A waiting record | The service account | The service; a controller, as that node's word | Kept, with a warning and a finding |

On both systems the service refuses a request when another account than root, its own included, owns or may write the file or its folder, and when it cannot tell. Before it reads the configuration, the command refuses such a folder too, also for `tenko recover` alone, and a lock that is a link. On Windows an owner or a writer counts as root only when `exec.unsafe_owner` counts it so.

## What this changes

- ADR 0023, I3: confirming a held clock without the web UI is a step for root.
- ADR 0023, item 11: `exec.unsafe_owner` lets the elevated `tenko.exe recover` read `clock.json` alone in the data directory, by item 6.
- ADR 0040, items 2 and 3: the script also knows `recover`, for root alone. It replaces `/etc/tenko/recover` in one step, under its own lock. The state and the caller's name reach that file, but no command line. The account reads `clock.json` under ADR 0041, items 2 and 4.

I1, I2, I10 and NEVER-02 hold, and I5 as ADR 0040 left it. NEVER-03 holds as for the offline commands: the actor is the system component, and Tenko does not claim to know the person.

## Consequences

- The command is built after 0.1.0. The documented ways stay on every node that does not have it, and where the folder fails the check under Trust.
- A node gets the command from its next installer or MSI run or, as a Windows service registered by hand, from its new `tenko.exe`, not from a web UI update; without the controller role only once a way to hand over its records exists. The container image gets none: it has no operating system's log.
- The state and the request name their format. An unknown format is a refused request, or an unknown state; the command then names the next step: the installer, the MSI or, for a Windows service registered by hand, which the MSI refuses, a new `tenko.exe` ([upgrades.md](../upgrades.md) section 7.4). The service reads a state without a format as today's, and the version before this one still reads the hold in a new state, so the format ends no hold, at an update or at a rollback.
- A waiting record is outside the audit chain until the store takes it.
- Before the contract is frozen, item 6, the service's check of the folder, and who can open the lock and read the request are measured on Windows, and on both systems whether the operating system's log reports a line it did not take. A system that fails gets no command.
- Any other request, as for a lost sign-in, needs its own ADR.

## Alternatives considered

All pause DNS and DHCP, and are rejected as the lasting design by the order of `CONTRIBUTING.md`:

- **The service reads the request only at its start.** Correctness: after a restart the hold is often not the one the person saw.
- **An offline command, run as the service account.** Usability: no supported way to run it on Windows is known.
- **A restart without the saved hold.** Correctness: the service then trusts whatever the clock says.
