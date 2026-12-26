# ADR 0040: Root's command for the local stop of a role

- Status: Proposed (a change of items 2 and 3 proposed in ADR 0042)
- Date: 2026-11-30
- Amends: [ADR 0023](0023-no-root-after-installation.md) (the files the installer writes as root in threat-model property 1, I3, I5, item 3, and the implementation state for an administrator working as root)

## Context

Root on the machine of a node must be able to keep its `dns` or `dhcp` role off, whatever the controllers store or send (OPS-31, [cluster.md](../cluster.md) section 13.6). After ADR 0023 no root-owned Tenko binary exists on a Linux node, the command line `/opt/tenko/cli/tenko` is never on root's `PATH` (I10), and the binary refuses root (`exec.unsafe_owner`). Root therefore has no Tenko command. A root-owned copy of the release binary would be a whole API client run as root, of a version other than the service's.

## Decision

1. **The stop is one root-owned file.** `/etc/tenko/local-stop`, beside `tenko.toml`, holds one role name per line, `dns` or `dhcp`, and exists only while a role is stopped. The service reads it once at start, after `--roles`, the stored set and the file, keeps the named roles off and never writes it. A file it cannot trust stops both roles.
2. **Root's command is a shell script, not a binary.** The installer writes `/usr/local/sbin/tenko` (`root:root 0755`) at every run and `--uninstall` removes it. As root it handles exactly `dns|dhcp shutdown|start|restart`: it runs system tools by absolute path or a fixed `PATH`, reads and writes only `/etc/tenko/local-stop` (a temporary file in `/etc/tenko`, mode 0644 before the rename) under its lock `/etc/tenko/.local-stop-lock` (root's, 0600), waits for a start in progress to end, then restarts a service that is running or reloading with `systemctl try-restart tenko.service`. Every other call as root is refused and names an account in `tenko-cli` or the client on a workstation. It never executes a file of the layout as root, and no word of its arguments reaches a command line, a file name or the file unless it is one of the fixed words.
3. **Another account is handed to the command line.** For the role verbs the script refuses another account with exit status 2 and the `sudo` form. Every other call runs `/opt/tenko/cli/tenko` with the same arguments as that account, because `/usr/local/sbin` comes before the command line on the `PATH` of ordinary users on some distributions. The account it runs as never changes. An account outside `tenko-cli` is told that the command line is for the members of that group, and a caller whose real and effective user ids differ is refused.
4. **A node you do not trust is stopped as a whole.** The service obeys a file it reads itself; a compromised service runs a binary it can write and holds `CAP_NET_BIND_SERVICE`, so it can ignore the stop. The stop is for a node that is trusted; a node that is not is taken off the network by stopping the service through the service manager.

## What this changes in ADR 0023

- Threat model, property 1: on a rerun as root the installer also writes `/usr/local/sbin/tenko`.
- I3: a role that root stopped on its machine stays off until root lifts the stop; every other step of operating still needs no root.
- I5: root's command `/usr/local/sbin/tenko` is a Tenko process outside the layout. It runs as whoever calls it. As root it executes no file of the layout. As another account it hands the call to the command line, which only the service account and the members of `tenko-cli` can execute.
- Item 3: the refusal of the layout's binary for root also names root's command for the local stop; the binaries of the node gain the root-owned script, which has no version and knows one file.
- Implementation state, an administrator working as root: with the script on root's `PATH`, `runuser -u <account> -- tenko …` reaches the script as that account, which hands the call to the command line; `runuser -u <account> -- /opt/tenko/cli/tenko …` works as before.

I1, I2 and I10 hold as they are: root executes only its own script and system tools, writes only in `/etc/tenko`, and the command line stays off root's `PATH`. The rejected wrapper that runs the layout's binary as the service account stays rejected.

## Consequences

- Each verb that changes the stop, and `restart`, restarts the whole service, and each restart counts toward the unit's start limit; the command prints the service manager's text when a restart fails.
- The default `secure_path` of `sudo` on RHEL and its compatibles does not search `/usr/local/sbin`, so the documents give the full path.
- A version from before the local stop does not read the file: a rollback to it runs a stopped role ([upgrades.md](../upgrades.md) section 7.6).
- On Windows the service reads the same file beside its configuration. It is written there by the MSI's `tenko.exe`, run elevated by an administrator, which does not depend on this script ([cluster.md](../cluster.md) section 13.6).

## Alternatives considered

- **A root-owned copy of the release binary.** Rejected: a whole API client run as root, which drifts from the service's version and reads the stop file in a second version.
- **Verbs of the installer** (`install.sh --stop-role dns`). Rejected: the script must be at hand and its words are not the command's.
- **The service watches the file and stops the role in place.** Rejected: the stop would depend on the service's own loop, and a start needs a restart anyway.
