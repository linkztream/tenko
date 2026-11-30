# ADR 0041: The installer's calls to the running node run as the service account

- Status: Proposed
- Date: 2026-11-30
- Amends: [ADR 0023](0023-no-root-after-installation.md) (threat-model property 1, the trust table of the node's binaries, step 2 of the migration of an installed node, and "How the shape keeps I1, I2 and I10")

## Context

Property 1 of ADR 0023 says that no process running as root executes or loads a file the service account can write. `tenko health` and `tenko setup` are HTTPS clients of the running service, which runs as that account, and they trust the CA root in the data directory, which the account writes: the certificate they load and every answer they parse are the account's input. ADR 0023 names them among the commands root runs of the installer's own copy of the release. The same rule places them with the account. A process of the account is also readable by the account (`/proc/<pid>/environ` of a process with its user id), so what root hands such a process must be what the account may hold.

## Decision

1. **Root runs the installer's copy of the release only for `--version` and `config check`.** Both read only what root wrote; `config check` runs under `env -i`.
2. **Every call of the installer to the running node runs that copy as the account.** `tenko health`, `tenko health --live` and `tenko setup` run through `as_tenko`, in a session of their own without a terminal, with `--ca-file <data_dir>/tls/ca-root.pem`. Root keeps no copy of the CA root and reads of these processes only their exit status and what they print, through the installer's filter that keeps printable characters only.
3. **No secret in an argument.** `tenko setup` reads the administrator's password from a pipe (`as_tenko --stdin`, which refuses a terminal) and the setup token from `TENKO_SETUP_TOKEN`.
4. **Root's environment stays root's.** Every process `as_tenko` starts gets only `PATH`, `TENKO_SETUP_TOKEN` and `TENKO_CREDENTIALS` of root's environment; `runuser` and `su` add `HOME`, `SHELL`, `USER` and `LOGNAME` of the account, `setpriv` adds nothing. `TENKO_CREDENTIALS` names a file in the installer's temporary directory that never exists, so the client reads no stored credentials. The list is a subshell that removes the export of every other name and of every function, not `env -i NAME=value`, which would put the setup token in an argument list. A name that is not a shell name cannot be removed that way, so the installer refuses to run while root's environment holds one, and names it.
5. **The account proves it can run the copy before the installer changes the service.** `as_tenko test -x` on the copy, before the stop of an upgrade, the layout, the unit and the start; otherwise the installer stops with a text that names the temporary directory and `TMPDIR`.

## What this changes in ADR 0023

- Threat model, property 1: the installer runs its verified copy of the release as root for `--version` and `config check` only; `health` and `setup` run that copy as the account.
- The trust table, "The installer's downloaded release", "Executed by": root (`--version`, `config check`), and the account from the root-owned staging copy (`health`, `setup`, `upgrade check`, `upgrade layout`).
- Migration, step 2: the copy runs as root only for `--version` and `config check`; the health and setup calls run it as the account.
- "How the shape keeps I1, I2 and I10": the installer reads the CA root's fingerprint as the account, not the CA root; `deploy/proxmox/test/install-sh-test.sh --unit` also checks that root runs the copy for nothing but `--version` and `config check`, and runs `health` and `setup` through each branch of `as_tenko`.

I1, I2 and I10 hold as they are.

## Consequences

- A temporary directory the account cannot reach (a `TMPDIR` inside a directory of root's, or a file system mounted `noexec`) stops the installer before it changes the service, with a text that names it.
- An exported variable whose name is not a shell name, which `sudo` with its default `env_reset` never passes, stops the installer before it changes anything.
- A proxy in root's environment does not reach the client; its calls go to loopback.
- The manual procedure of [upgrades.md](../upgrades.md) section 7.3 and its short form in `deploy/README.md` run every Tenko command as the account under `env -i`, with fixed values only.

## Alternatives considered

- **`env -i NAME=value` in `as_tenko`.** Rejected: the setup token would stand in the argument list of `env`, which every local user can read while it runs.
- **A client run as root with a copy of the CA root.** Rejected: root would still load a certificate and parse answers that the account controls.
