# Deployment

Tenko DDI is one binary, `tenko`. `tenko serve` runs the roles of a node; every other
command (`config`, `setup`, `login`, `prefix`, `import`, `export`, ...) is the
command-line client of the API. The `controller` role is the REST API and web UI on one
port (8443 by default), the replicated store, IPAM and the zone service. Next to it the
`dns` role (port 53, section "DNS: the dns role and port 53"), the `dhcp` role (UDP 67,
section "DHCP: the dhcp role and UDP 67") and the `probe` role run in the same process when
they are listed. A role list without `controller` runs the probe role only, and exits with
status 2 when it names `dns` or `dhcp`.

| Path | Contents |
|---|---|
| `tenko.example.toml` | Every configuration key with its default and its environment name |
| `systemd/tenko.service` | Hardened unit for Linux (`Type=notify`) |
| `Dockerfile` | Multi-stage build of the container image (build from the repository root) |
| `compose/controller.example.yml` | The controller on a bridge network, key from a Docker secret |
| `compose/macvlan.example.yml` | The same on a macvlan network, for the probe and for the dhcp role in direct mode |
| `install.sh` | The Linux installer: one command installs or upgrades a node (below) |
| `compose/quickstart.example.yml` | The published image with the dns role, for the Docker quick start (below) |
| `proxmox/` | Proxmox VE container scripts, the Tenko container among them, see [proxmox/README.md](proxmox/README.md) |
| `windows/` | The Windows service, see [windows/README.md](windows/README.md) |
| `windows/wix/`, `windows/build-msi.ps1` | The Windows MSI installer, see [windows/README.md](windows/README.md#msi-installer) |

## Install in one command

Three ways to a running node, each in one command, and the same command again upgrades it
(OPS-01, OPS-13, OPS-14, OPS-23, OPS-24; the key-encryption key of IAM-15):

- **A Linux machine** (a VM or a server with Debian 12, Ubuntu 24.04 or a RHEL 9
  compatible, x86_64, systemd): `install.sh`.
- **A Proxmox VE host**: `proxmox/ct/tenko.sh` creates an unprivileged container and runs
  `install.sh` in it.
- **Docker**: `compose/quickstart.example.yml` with the published image.

A virtual machine needs no script of its own: install the distribution, then run
`install.sh` in it as on any Linux machine.

### Synchronize the host's clock first

Tenko never sets the clock. It judges leases, certificates and approvals by it. Synchronize it
before the first start: a clock that is corrected by more than five seconds after Tenko has
started is a jump, and parts of Tenko then wait until an administrator confirms the clock
([cluster.md](../docs/cluster.md), section 12.8).

In an Active Directory domain, take the time from the domain controllers. A domain
controller that keeps time from its own clock reports an error of about ten seconds. If the
host does not accept it, raise `RootDistanceMaxSec=` (systemd-timesyncd) or `maxdistance`
(chrony). Otherwise point every node at the same approved sources, four where you can, and
prefer sources with NTS (authenticated NTP): in chrony, the option `nts` on a `server` line. A host that asks Tenko itself for names needs at least one time server by address: with a wrong clock no DNSSEC signature is valid, so the name of a time server in a signed zone cannot be looked up.
A container uses the clock of its host: synchronize the host.

`timedatectl` on Linux and `w32tm /query /status` on Windows show whether the host is
synchronized. Synchronized means that the host follows its source, not that the source is
right. Tenko does not check this for you yet.

### A Linux machine

While the repository is private, bring the binary along: copy the release asset
`tenko-<version>-linux-x86_64` (or your own build, `target/x86_64-unknown-linux-musl/release/tenko`,
see Build) and `install.sh` to the machine, then, as root:

```
bash install.sh --binary ./tenko-0.2.0-linux-x86_64
```

Downloaded from the release, the script fetches the binary itself and verifies it against
the release's `SHA256SUMS`; for the private repository it needs a fine-grained token that
can read the contents, which it sends to the GitHub API on curl's standard input only:

```
curl -fsSLO https://github.com/linkztream/tenko/releases/latest/download/install.sh
bash install.sh                                   # public repository
read -rs GITHUB_TOKEN && export GITHUB_TOKEN && bash install.sh   # private: paste the token
```

Run the file; piped into bash it still asks its questions on the terminal, but read it
first. Without `--yes` it asks, with `whiptail` when installed and plain prompts otherwise:
the security profile first, the roles only under the Hardened profile, the modules, the
host name, the addresses of the dns role and whether it forwards (none, the default: it
resolves names outside the zones itself), the data directory, and an
administrator for first-run setup (empty: setup in the browser with the setup token). On a
rerun with an existing `/etc/tenko/tenko.toml` it asks nothing and keeps the file.
Unattended, every answer is a flag:

```
printf '%s\n' "$ADMIN_PASSWORD" | bash install.sh --yes --binary ./tenko-0.2.0-linux-x86_64 \
  --roles controller,dns --host-name tenko.example.test --forwarders 192.0.2.1,192.0.2.2 \
  --admin admin --password-stdin
```

The first administrator signs in with a password of at least 12 characters that is not
digits only, in every profile, Home included: an administrator never signs in with a PIN
(under Home a PIN of six digits or more stays a choice for the other people). The installer
refuses a shorter or numeric password with exit 2 before it installs anything, and the
server checks the rest (a breached password, a simple pattern) at setup
([../docs/SECURITY-PROFILES.md](../docs/SECURITY-PROFILES.md), "PINs").

**Roles and the security profile.** Which roles a node runs is a runtime decision, made on
the Nodes page of the web UI ([../docs/cluster.md](../docs/cluster.md), section 13). What a
role needs from root is the installer's: the drop-ins `systemd/probe.conf` and
`systemd/dhcp-direct.conf` (`CAP_NET_RAW` for the probe role's raw methods and the dhcp
role's direct mode), the role's ports on the host firewall (firewalld or ufw, when one is
active; with neither, the closing lines name the ports for the network's firewall), and
systemd-resolved's stub listener off for the dns role on every address. So:

| Profile | The roles question | Prepared for | The node starts with |
|---|---|---|---|
| Home, Standard, Lab | Not asked | Every role | Every role; trim the set on the Nodes page (`--roles` names another starting set, and the machine is still prepared for every role) |
| Hardened | Asked (`--roles` unattended, default `controller,dns`) | The chosen roles only | The chosen roles |

The installer records what it prepared in `/etc/tenko/prepared-roles` (root's, readable by
the service; it changes nothing and nothing in it is run). The node reads it at start, and
the Nodes page says per role whether the machine is prepared for it: an administrator may
switch on a role that is not, and the page names what is missing and the command that
prepares it. Before it sets anything up, the installer's dependency check lists what the
prepared roles miss and asks once whether to set it up now (yes by default, `--yes` answers
yes); `--check` only reports, `--prepare` sets up and changes nothing else:

```
sudo bash install.sh --check                                    # exit 11 when something is missing
sudo bash install.sh --prepare                                  # outside Hardened: every role
sudo bash install.sh --prepare --roles controller,dns,probe    # Hardened: these roles
```

| Flag | Default | Meaning |
|---|---|---|
| `--profile home\|standard\|hardened\|lab` | `home` | The security profile ([../docs/SECURITY-PROFILES.md](../docs/SECURITY-PROFILES.md)); it decides what the machine is prepared for (above) |
| `--roles controller[,dns][,dhcp][,probe]` | every role; `controller,dns` under Hardened | The roles the node starts with (the dhcp role also needs `[dhcp] listen` in `tenko.toml`, section "DHCP" below). Outside Hardened it narrows the starting set only; under Hardened it also names the roles the machine is prepared for, and `--reconfigure --roles` without the probe role removes `probe.conf`. On a node that has started before the roles are in the store: `--reconfigure --roles` writes the file and the drop-ins but cannot change the running set; change it on the nodes page of the web UI, with `tenko node roles set <id> --roles ...`, or with `PUT /api/v1/nodes/{id}/roles` ([../docs/cluster.md](../docs/cluster.md), section 13) |
| `--modules wizard\|all\|<list>` | `wizard` | `ipam,dns,dhcp,discovery`; `wizard` leaves the choice to first-run setup |
| `--host-name <name>` | `hostname -f` | The name clients use: the certificate and the passkey ID; not an address |
| `--dns-address all\|<addr>,...` | `all` | Where the dns role answers; port 53 unless given (`192.0.2.53`, `[2001:db8::53]:5353`) |
| `--forwarders <addr>,...\|none` | none | Upstream resolvers that get every name outside the zones: the installer writes them as `[dns] forwarders` with `[dns.recursion] enabled = false`. With `none` it writes no forwarders and the node resolves such names itself from the root servers (the built-in recursion). With `--reconfigure` the flag rewrites both keys. The interactive question offers what the node does today (the file's list only while the recursion is off, else none, naming a list the file holds beside the recursion), and an answer rewrites the keys only when it differs from that, so Enter changes nothing; a rerun without either leaves them as they are |
| `--data-dir <path>` | `/var/lib/tenko` | The data directory, on SSD or NVMe (OPS-19); another path gets a drop-in. An existing directory is taken only when it is empty (it becomes the account's, mode 0700) or already the account's own (owner `tenko`, mode 0700, kept as it is); anything else is refused with the reason, exit 2 |
| `--version latest\|<x.y.z>` | `latest` | The release to install |
| `--language en\|sv` | `en` | The default UI language, with `--admin` |
| `--admin <name>` | none | Complete first-run setup with this administrator |
| `--password-stdin` | | The administrator's password from standard input (or `TENKO_ADMIN_PASSWORD`): at least 12 characters, not digits only, never a PIN; refused before installing otherwise |
| `--binary <file>` | | Install this file instead of a download |
| `--token-stdin` | `TENKO_INSTALL_TOKEN`, else `GITHUB_TOKEN` | The token for the private repository from the first line of standard input (with `--password-stdin` the password follows on the next line); the variables do the same. The token is never printed, and it reaches curl on its standard input, in no argument list. `--token <token>` still works but is deprecated with a warning: an argument is visible to every process on the host |
| `--repo <owner/name>` | `linkztream/tenko` | The GitHub repository |
| `--release-url <url>` | | An https directory URL with `SHA256SUMS` and the binary instead of GitHub (a mirror). Plain http is accepted only for an address of this host's loopback interface (a test server); every download restricts the protocol of the request and of every redirect to HTTPS |
| `--kek auto\|sealed\|file` | `auto` | The key-encryption key, see below; `sealed` fails where sealing does not work |
| `--keep-resolved-stub` | | Never turn off the stub listener of systemd-resolved; remembered in `/etc/tenko/installer.state` for later runs |
| `--check` | | The dependency check only, on an installed machine (before installing, the pre-flight is `--dry-run`): the drop-ins, `CAP_NET_RAW` of the running service, the firewall ports, the resolved stub and the record of the prepared roles; changes nothing, exit 11 when something is missing. It also warns when `ip` (the package iproute2) is missing, which the server needs to read the neighbor tables and the default routes; the installer does not install it |
| `--prepare` | | Set up what the prepared roles miss (asked once, yes by default) and nothing else: no download, no change to `tenko.toml`; restarts the service when its unit changed. Under Hardened, `--roles` names the roles to prepare |
| `--use-self` | no (asked in interactive mode, default no) | With the dns role, point this host's own resolver at Tenko (`127.0.0.1`) once the node listens there; `--uninstall` restores the previous resolver |
| `--setup-token` | | Print the one-time setup token of this node and nothing else, read as the service account in a session of its own and shown only in the token's shape; exit 1 when there is none (setup is complete, or the server has not started). The way to read the token at root's prompt, see "First-run setup" below |
| `--reconfigure` | | Change `tenko.toml` by the answers you give; every other value of the file (`[dns] listen`, `[dhcp]`, `[server]`, `[tls]`, `[kek]`, `[dns.recursion]`, the profile, comments) is carried over, one output line per section; the old file stays as `tenko.toml.<time>.bak` |
| `--yes` | | No questions; the defaults for what no flag gives |
| `--no-start` | | Everything except enabling and starting the service (containers without systemd) |
| `--dry-run` | | Print every step, change nothing |
| `--uninstall [--purge]` | | Remove the service and the binary, the role drop-ins, the firewall ports the installer opened and `/etc/tenko/prepared-roles`; `--purge` also the data, `/etc/tenko` and the account. Both wait for the account's processes to end first and leave the data in place while one still runs |

What it does, in this order:

1. Checks the host: root, x86_64 (other architectures stop: there is no release binary for
   them), the distribution (others get a warning), systemd as PID 1 and its version (250 or
   later for encrypted credentials), `curl` when it downloads, `useradd`, and the ports:
   8443/tcp, 53 when the node starts with the dns role, and UDP 67 when it starts with the
   dhcp role (another DHCP server on every address, such as dnsmasq, isc-dhcp-server or Kea,
   stops it with the program's name; one bound to a single address only warns). When the
   starting set was not chosen (no `--roles` outside Hardened), a taken port leaves that
   role out of the starting set instead, with a warning; the machine stays prepared for it.
   When systemd-resolved's stub listener
   holds 127.0.0.53:53 and the dns role is to answer on every address, it asks (`--yes`
   answers yes) to set `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/tenko.conf`
   and points `/etc/resolv.conf` at `/run/systemd/resolve/resolv.conf`, so the host keeps
   resolving names; `--uninstall` puts both back. Any other program on port 53 stops it
   with the program's name.
2. Gets the binary: `--binary`, or the release asset `tenko-<version>-linux-x86_64`, kept
   only when its SHA-256 is the one `SHA256SUMS` lists, and checked to report the version
   asked for. A file that cannot be the binary is refused with the reason: its size (under
   1 MiB: a script, an empty or partial file), its type (`file` says it is not an ELF
   x86_64 executable), or the first two lines it printed to `--version` when it does not run.
   The Linux asset is verified by `SHA256SUMS` only until a detached signature
   exists (the SIGNING marks in the release workflow): a checksum from the same release
   shows that the file is whole, not who published it.
3. Creates the account `tenko`, the group `tenko-cli`, `/etc/tenko` (0750 root:tenko), the
   data directory (0711 tenko) and `/var/log/tenko`. It copies the release into a root-owned
   temporary directory that the account may pass, checks the configuration with it and has
   the account run `tenko upgrade layout --data-dir <data_dir>` from that copy, which writes
   `<data_dir>/updates/<version>/tenko` and the link `current` (the temporary directory goes
   when the installer ends). It then sets up the command line ("The command line on the
   node", below). No file `/usr/local/bin/tenko` is written.
4. Creates the key-encryption key (below), writes `/etc/tenko/tenko.toml` from the answers
   (short, with the keys of `tenko.example.toml` it sets: `data_dir`, `roles`, `modules`,
   `[profile]`, `[server] listen` on IPv4 and IPv6 (`0.0.0.0:8443` and `[::]:8443`; IPv4
   only on a kernel without IPv6), `[tls]` with the host name and `localhost` on the
   certificate, plus the host's IPv4 and global IPv6 addresses when it has them, `[dns]
   listen` and `forwarders` when the machine is prepared for the dns role (with
   `[dns.recursion] enabled = false` when `--forwarders` names resolvers), a commented
   `[dhcp] listen` example when it is prepared for the dhcp role, and `[kek]` for a key file)
   and checks it with `tenko config check`. With the dhcp role it closes with a reminder:
   set `[dhcp] listen` (section "DHCP" below).
   On a rerun with `--reconfigure` it changes the file that is there by your answers and
   carries the rest over (see the option); the old file stays as `tenko.toml.<time>.bak`.
5. Installs `systemd/tenko.service` unchanged (the script carries a copy; a test keeps the
   two equal) with its drop-ins, runs the dependency check of the prepared roles (above:
   the role drop-ins, the firewall ports, the resolved stub, `/etc/tenko/prepared-roles`)
   and sets up what is missing after one question, enables and starts the service, and
   waits until `tenko health` reports the node ready.
6. With `--admin`, completes first-run setup with `tenko setup`; otherwise it reads the
   setup token. The closing lines name the URL, the CA root and its SHA-256, the setup
   token or the administrator, the data directory, the key and how to back it up. Root
   opens no path under the data directory for any of it and runs no client of the node: the
   account computes the CA root's fingerprint, runs `tenko health` and `tenko setup` over
   loopback from root's own copy of the release with the CA root of its data directory (the
   password through a pipe, the token in the environment, and of root's environment only
   `PATH`, the token and the path of the credentials file, no exported function), and reads
   the token out of its file (ADR 0041). A name in root's environment that is not a shell
   name stops the installer before it changes anything. Root reads the exit statuses, the journal and what the account prints,
   and shows each value through a filter that keeps printable characters only (the token
   only in the token's shape).
7. With `--use-self` (or a yes to the question in interactive mode) and the dns role
   answering on `127.0.0.1`, once the node accepts connections there: points the host's
   resolver at Tenko. With systemd-resolved running, `DNS=127.0.0.1` and `Domains=~.` go
   into `/etc/systemd/resolved.conf.d/tenko.conf` (next to `DNSStubListener=no` where step 1
   turned the stub off) and the service restarts; otherwise `/etc/resolv.conf` becomes
   `nameserver 127.0.0.1`, with its `search`, `domain` and `options` lines kept, and the
   previous file or link is recorded. Names Tenko does not serve it resolves itself, or
   sends to the resolvers of `--forwarders` when they were given. Without the flag the host
   keeps resolving through its uplink. `--uninstall` puts the previous resolver back before
   it stops the service. With `--no-start` nothing is changed; run the installer again with
   `--use-self` once the node runs.

**The key-encryption key on each kind of host.** The installer prefers the unit's sealed
credential (section Linux: systemd): it encrypts a new key with `systemd-creds` into
`/etc/tenko/kek.cred`, then proves with a transient unit, as the account `tenko` and in a
sandbox, that the service manager hands it to a service, before the unit relies on it.
Where either step fails it writes the key as a plain file and says why:

| Host | Key |
|---|---|
| A VM or a server, systemd 250 or later | Sealed: `/etc/tenko/kek.cred`, host key (and TPM2 where present) |
| An unprivileged LXC container (Proxmox) | A plain file where `systemd-creds` cannot seal there or the credential does not reach the service |
| A Docker container with systemd (seen under WSL) | A plain file: `systemd-creds` seals, but the credential never reaches the service |
| No systemd (`--no-start` in a container), systemd older than 250 | A plain file |
| An installation made by hand without `/etc/tenko/kek.cred` | Kept as it is: `tenko.toml`'s `[kek]` decides, by default key generations in `<data_dir>/kek`. An offline command that would write a new plain key there is refused ([../docs/backup.md](../docs/backup.md) section 6) |

The plain file is `/etc/tenko/kek.key` (0640 root:tenko, 64 hexadecimal digits), outside
the data directory, so a backup of the data does not carry it; `tenko.toml` names it in
`[kek]` (`provider = "file"`), and the server warns at every start, by design. The unit
stays as shipped: the drop-in `/etc/systemd/system/tenko.service.d/kek-file.conf` holds an
empty `LoadCredentialEncrypted=` (which resets the unit's credential list) and
`UnsetEnvironment=TENKO_KEK__PROVIDER TENKO_KEK__CREDENTIAL`, so that `tenko.toml` decides.
A drop-in rather than an edited unit: a rerun replaces the unit with the released one and
keeps the decision, and `systemctl cat tenko` shows both. When the first start of a fresh
sealed key fails because the key did not arrive (status 243, or the `kek` step failing),
the installer turns it into the plain file once and starts again; the server stopped at its
first step and encrypted nothing. A key that exists is never replaced.

**Seal a plain key later**, on a host where `systemd-creds` and credential delivery work,
as root (the key keeps its identifier, so nothing is re-wrapped):

```
systemd-creds encrypt --name=tenko_kek /etc/tenko/kek.key /etc/tenko/kek.cred
chmod 0600 /etc/tenko/kek.cred
rm /etc/systemd/system/tenko.service.d/kek-file.conf
# delete the [kek] section (provider = "file", path = ...) from /etc/tenko/tenko.toml
systemctl daemon-reload && systemctl restart tenko
journalctl -u tenko -n 50 | grep 'from a systemd credential'
shred -u /etc/tenko/kek.key          # once the offline copy of the key is safe
```

**The command line on the node.** `/opt/tenko/cli/tenko` is a root-owned link to
`<data_dir>/updates/current/tenko`, so it follows every update and switch back, and
`/etc/profile.d/tenko-cli.sh` adds `/opt/tenko/cli` to `PATH` for the members of `tenko-cli`, never for root.
The group `tenko-cli` is the gate: `<data_dir>/updates` is `tenko:tenko-cli` 0750, and the
group has no members until you add one: `usermod -aG tenko-cli alice` (effective at the next
login). Root never runs `tenko` on the node; the binary refuses root with exit status 2
(`exec.unsafe_owner`). As root, run it as a member, with the command in
[../docs/upgrades.md](../docs/upgrades.md) section 9.2, or from a workstation. Add only
accounts that operate Tenko and have no administrative rights: a member runs a program that
the service account can replace.

**Run again: the upgrade.** With a newer binary (or `--version`, or a newer `latest`) the
script stops the service, copies the release into its own root-owned temporary directory and
runs `tenko upgrade check` from that copy on the stopped node as the account `tenko`, in a
session of its own without root's terminal, with its report read from a file and shown
through a filter (status 0 or 10 goes on; anything else starts the old version again and
stops with status 8, nothing changed). It then has the account run `tenko upgrade layout
--data-dir <data_dir>` from the same copy, which switches `updates/current` (and `previous`),
and starts the unit ([../docs/upgrades.md](../docs/upgrades.md) section 7.3). Every run also
removes the `/usr/local/bin/tenko` that installers up to 0.0.11 left behind (`--repair`
does this and the rest of the new shape without downloading anything).
The data, the key and the configuration are not touched. The same version changes nothing
and says so; a missing piece (the unit, the account) is put back. An older binary than the
running one is kept aside: going back is a rollback (docs/upgrades.md section 7.6). Take a
snapshot or a backup first, as for any upgrade.

**Uninstall.** `bash install.sh --uninstall` stops and removes the unit, its drop-ins, the command
line (`/opt/tenko/cli`, `/etc/profile.d/tenko-cli.sh`) and any `/usr/local/bin/tenko` of an
earlier installer, and keeps the data directory, `/etc/tenko` (the configuration and
the key) and the account, so the same command installs it again with its data. It removes
`<data directory>/updates`, which holds binaries and not data (one per installed version and
the links `current` and `previous`): the next install recreates it from the installed binary
and starts the layout afresh, so after an uninstall there is no previous version to roll back
to. That directory is the account's, so the account removes it (`rm --one-file-system`, in a
session of its own); one that is not the account's own is left with a warning, and so is
everything while a process of the account still runs (the script waits a few seconds for the
stopped service to end).
`--uninstall --purge` also removes the group `tenko-cli` and deletes the data directory, `/etc/tenko` and the log directory, as
root, each on its own file system and without following links, only once the unit is gone
and no process of the account runs (otherwise everything is kept, with the reason, and the
script exits 1); without `--yes` it asks you to type `purge`.

**Exit statuses** of `install.sh`: 0 done or nothing to change, 1 an unexpected failure, 2
usage, 3 an unsupported host, 4 a port taken by another program, 5 the download or the
checksum, 6 the configuration, 7 the service did not start or become ready, 8 the upgrade
was refused, 9 first-run setup failed (the node runs), 10 canceled at a question.

### A Proxmox VE host

On the host, as root, from a checkout (the binary copied to the host first):

```
bash deploy/proxmox/ct/tenko.sh --binary /root/tenko-0.2.0-linux-x86_64
```

It shows the container settings and the Tenko answers in one dialog ("Advanced" asks each),
creates an unprivileged Ubuntu 24.04 container, pushes the binary and `install.sh` into it,
runs the installer unattended and prints the container ID, its address, the URL and the
setup token. `--update <ctid>` runs the installer again in that container, which upgrades
it. [proxmox/README.md](proxmox/README.md), "The Tenko container", has the settings and the
one-command form, which runs the release file `tenko-proxmox.sh`:

```
bash -c "$(curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/linkztream/tenko/releases/latest/download/tenko-proxmox.sh)"
```

That script carries its release's tag and the SHA-256 of every file it fetches from that
release (the libraries, the container's install script and `install.sh`), and runs none that
differs.

### Docker

The published image `ghcr.io/linkztream/tenko:<version>` (amd64) with
`compose/quickstart.example.yml`: the controller with the dns role, the state volume, ports
8443 and 53 (UDP and TCP), the key-encryption key as a Docker secret. In an empty directory:

```
echo "$GHCR_TOKEN" | docker login ghcr.io -u <github user> --password-stdin   # while private
cp <checkout>/deploy/compose/quickstart.example.yml compose.yml
echo TENKO_VERSION=0.2.0 > .env
umask 077 && mkdir -p secrets && openssl rand -hex 32 > secrets/tenko_kek
sudo chown 65532:65532 secrets/tenko_kek && chmod 0400 secrets/tenko_kek
docker compose up -d
docker compose exec tenko tenko setup token
```

Then open `https://<host>:8443/` and enter the token. The login token is a classic personal
access token with `read:packages`, or a fine-grained one that can read the package. Keep
an offline copy of `secrets/tenko_kek`, and keep it off the data volume. When
systemd-resolved runs on the Docker host, its 127.0.0.53:53 collides with port 53 published
on every address: set `TENKO_DNS_BIND` in `.env` to the host's own address (the file's
header explains it).

**Upgrade.** Change `TENKO_VERSION` in `.env` and run `docker compose up -d`; the volume
keeps the data, and the new version migrates it at its first start after copying the
store aside (check first as in [../docs/upgrades.md](../docs/upgrades.md) section 7.5). The
updates page of the web UI announces new versions and shows the pull command; it cannot
install them in a container (`TENKO_UPDATES__CONTAINER=true`).

## Build

```
cd ui && npm ci && npm run build && cd ..
cargo build --release --locked -p tenko --target x86_64-unknown-linux-musl   # Linux
cargo build --release --locked -p tenko        # Windows: target\release\tenko.exe
```

On Linux, build the static musl binary that the releases ship, which lands in
`target/x86_64-unknown-linux-musl/release/tenko`. It needs the target
(`rustup target add x86_64-unknown-linux-musl`), `musl-gcc` (the `musl-tools` package on
Debian and Ubuntu) and `make`. A glibc build of the same source is not a supported binary: its
allocator keeps the start-up peak and its idle memory fails M9 (below 100 MB)
([bench/phase1-server/results/2026-10-16-m9-linux-memory.md](../bench/phase1-server/results/2026-10-16-m9-linux-memory.md)).

The musl binary uses jemalloc as its allocator instead of musl's own malloc, which serializes
the many small allocations of the replicated store's write path across threads: a zone import
and a DNSSEC signing pass ran about three times slower than with jemalloc, and NSEC3 signing
of a million records missed its 5 minutes. jemalloc is built from source by the
`tikv-jemalloc-sys` crate (hence `make`), only for this target; Windows and glibc builds keep
the system allocator. Its options are compiled in from `.cargo/config.toml`
(`JEMALLOC_SYS_WITH_MALLOC_CONF`): one background thread purges freed pages at once and one
arena serves all threads, so the idle memory stays at the level of musl's malloc. Run cargo
inside the repository (it reads `.cargo/config.toml` from the current directory upward), or
the options are not applied. mimalloc was tried first and fails M9: it
keeps freed memory on idle threads and asks for huge pages. The figures:
[M9](../bench/phase1-server/results/2026-10-19-m9-idle-rss.md),
[M18](../bench/phase2-dns/results/2026-10-19-m18-zone-load.md),
[M20](../bench/phase2-dns/results/2026-10-19-m20-signing.md).

The build script of `tenko-api` embeds `ui/dist` into the binary. A release build refuses
the placeholder page; for Rust-only development set `TENKO_UI_STUB=1` and build without
Node.js. The container image builds the UI and the binary itself:

```
docker build -f deploy/Dockerfile -t tenko .
```

## Configure and check

Copy `tenko.example.toml` to `/etc/tenko/tenko.toml` (Linux) or
`C:\ProgramData\Tenko\tenko.toml` (Windows) and delete what you do not change. Then check
it:

```
tenko config check --config /etc/tenko/tenko.toml
```

The command validates the file and prints the effective configuration without secrets.
Exit status 3 means the configuration is invalid; the message names the key. On a Linux node
there is no `tenko` for root: check with the release file you hold (`./tenko config check
...`) or as the account, with a copy the account may run
([../docs/backup.md](../docs/backup.md) section 3 has the form).

The order of precedence is the built-in defaults, the file, the `TENKO_*` environment
variables, then the flags `--data-dir` and `--roles`. A variable is `TENKO_` plus the key
in upper case, with a double underscore between a section and its key: `TENKO_DATA_DIR`,
`TENKO_TLS__MODE`, `TENKO_KEK__PATH`. Lists take a TOML array or, for most keys, a
comma-separated string.
`TENKO_CONFIG` names the file like `--config`. `TENKO_URL`, `TENKO_CA_FILE`,
`TENKO_TOKEN`, `TENKO_CREDENTIALS` and `TENKO_SETUP_TOKEN` belong to the client commands.
On a node, a client command without `--url`, `TENKO_URL` or a sign-in reads the file of
`TENKO_CONFIG` or `/etc/tenko/tenko.toml` for the node's own API and its CA root, so
`tenko login -u admin` there needs no more; a sign-in to another node wins. An account that
cannot read that file and the data directory, as a member of `tenko-cli` cannot, gives the
node's address and its CA root once: `tenko ca-root --url https://localhost:8443
--fingerprint <the fingerprint the installer printed> --output ~/tenko-ca.pem`, then
`tenko login -u admin --url https://localhost:8443 --ca-file ~/tenko-ca.pem`.

## Run

```
tenko serve --config /etc/tenko/tenko.toml [--data-dir PATH] [--roles controller]
```

`tenko serve` stays in the foreground, logs to standard error (`log.format` = `text` or
`json`; `log.file` adds a file, rotated by size with `log.max_file_mb` and
`log.keep_files`) and prints the console notes to standard output. It starts thirteen steps
in order, each logged with its duration: `kek`, `store`, `cluster` (the controller cluster;
nothing to do on a single controller), `vault`, `tls`, `auth`, `languages` (language packs of
the data directory), `ipam`, `jobs`, `connectors`, `nodes` (the node transport), `scans`
(the scan control and the probe role in process), `api`. After the last step the leader
supervisor starts the leader-only services on the controller that leads. A step that fails stops the start with exit status 4 and a
message that names the step and its code. `GET /api/v1/health/ready` answers 200 when the
node serves requests and 503 while it starts or shuts down; `GET /api/v1/health` is the
liveness probe. `SIGINT` and `SIGTERM` shut the server down gracefully: open requests
finish, the job runner stops and the store makes its state durable.

The data directory (`data_dir`, required: in the file, with `--data-dir` or with
`TENKO_DATA_DIR`) holds `kek/` (key generations, when no key file is configured), `store/`
(the redb files), `tls/ca-root.pem` (the public root of the internal CA) and `logs/`. It is
created with mode 0700. **Put it on SSD or NVMe.** The store fsyncs on every commit;
rotating and SMR disks are not supported (OPS-19). At start the server measures the fsync
median of the data directory, logs it, and warns when it is above 10 ms.

### TLS

`[tls] mode` has four values. `internal_ca` (the default) makes Tenko its own CA and issue
the server certificate for the host name; install `<data_dir>/tls/ca-root.pem` on admin
clients, or pass it to the command line with `--ca-file`. The root is also served at
`GET /api/v1/system/ca-root`; `tenko ca-root --url <url> --fingerprint <sha256> -o ca-root.pem`
downloads it before the client trusts the server, and accepts it only when its SHA-256
matches the fingerprint the server prints at start (console and log). `imported` serves your
certificate chain and key (`cert_path`, `key_path`, PEM) and reloads them when the files
change. `reverse_proxy` ends TLS in HAProxy, nginx or Caddy in front of Tenko: Tenko
accepts plain HTTP, or the PROXY protocol, only from `trusted_proxies`, takes the client
address, scheme and host from the proxy, and needs `public_host`, the name clients use,
which is also the passkey relying-party ID; every other peer gets 403, health probes
included. Passkeys work from `https://<public_host>` and from the ports Tenko listens on;
a proxy that serves the UI on another port needs that origin in `[auth] origins`. `plain` is plain HTTP from everyone and exists for the Lab profile only.

### First-run setup

A new installation has no administrator. While setup is open, every start of `tenko serve`
writes a new one-time setup token to `<data_dir>/setup-token` before the server is ready, and
keeps it out of the log: the log only says that first-run setup is open and names the command
that prints the token. The file holds the token and a newline and is readable by the service
account only (mode 0600 on Linux; on Windows it inherits the access control list of the data
directory, which `tenko service install` restricts to the service account, Administrators and
SYSTEM). The token changes at every start, and the file is removed when setup completes.
`tenko setup token` accepts the file only in the token's own shape (four groups of five
characters of `A`-`Z` and `2`-`7`) and prints the token alone. Print it on the node, as the
account that runs the server. On a systemd node the account's process runs in a session of
its own, detached from root's terminal (`setsid`), without root's environment (`env -i`) and
with `/dev/null` as its standard input, and what it printed passes through a filter before it
reaches the terminal; the installer does the same with `--setup-token`:

```
bash install.sh --setup-token                                # systemd, as root: the installer's way
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- /var/lib/tenko/updates/current/tenko setup token --config /etc/tenko/tenko.toml </dev/null 2>&1 | tr -cd '\n[:print:]'
docker exec tenko tenko setup token                          # container; docker compose exec tenko tenko setup token
tenko setup token --data-dir C:\ProgramData\Tenko             # Windows, in an administrator shell
```

`tenko setup token` finds the data directory like `tenko serve` does (`--data-dir`, else
`TENKO_DATA_DIR`, else `data_dir` of the file named by `--config` or `TENKO_CONFIG`) and prints
the token alone. Exit status 1 and a message on standard error mean that no server has
written a token there yet or that setup is complete. Standard output of the server shows the
token itself only when it is a terminal (`tenko serve` at a prompt, `docker run -it`); anywhere
else the console block names the file, so the journal and the container log never carry it.

Open the URL the server prints in a browser and enter the token, or complete setup without
a browser. The command asks for the token and the password; `--setup-token` (or
`TENKO_SETUP_TOKEN`) and `--password-stdin` supply them without a prompt:

```
tenko setup --url https://ddi.example.org:8443 --ca-file ca-root.pem \
  --admin alice --host-name ddi.example.org [--profile home|standard|hardened|lab]
```

`--host-name` is the name clients use (the TLS subject and the passkey relying-party ID),
not an IP address. Then sign in; the command stores a personal API token, readable by your
account only, for the other client commands:

```
tenko login --url https://ddi.example.org:8443 --ca-file ca-root.pem --user alice
tenko prefix list
```

### Exit statuses

| Status | Meaning |
|---|---|
| 0 | Success; for `tenko serve`, a graceful shutdown |
| 1 | An unexpected failure: I/O, a server that stopped with an error, a bug |
| 2 | Usage: invalid arguments, a command that does not exist on this platform, or roles that Phase 1 does not implement |
| 3 | The configuration is invalid (`tenko serve`, `tenko config check`, `tenko upgrade check`), or `tenko serve` found a data directory of a newer format than it reads (`upgrade.format_newer`) |
| 4 | `tenko serve` refused to start: a start step failed |
| 5 | The server answered with an error (the problem code is printed), or gave no answer in time: a change may have been made; read it before you try again |
| 6 | Not signed in, or the stored credentials were refused: run `tenko login` |
| 7 | The server could not be reached (name, connection, TLS): nothing was sent |
| 8 | A job or an import ended without success |
| 9 | `tenko audit verify`: the audit chain does not verify |
| 10 | `tenko upgrade check`: the data directory needs a migration and the dry run passed |
| 11 | `tenko upgrade check`: this binary refuses the data directory (a newer format, a missing migration, records that disagree, or a migration that failed in the dry run) |
| 12 | `tenko serve`: stopped on purpose to be started again (an installed update, a switch back to the previous version, a changed module set); the service manager starts it |

## Linux: systemd

`install.sh` does all of this in one command, the key-encryption key and the upgrade included
(section "Install in one command"); this section is what it does, by hand.

`systemd/tenko.service` runs `/var/lib/tenko/updates/current/tenko serve --config
/etc/tenko/tenko.toml` as the unprivileged user `tenko`, `Type=notify` (the server sends `READY=1` once the API listens
and `STOPPING=1` at shutdown), with the state in `/var/lib/tenko` (`StateDirectory=`,
mode 0711), no capabilities, and system call and address-family filters. Configuration and
start refusals (exit 2, 3, 4) are not restarted. It needs systemd 250 or later. The header
of the unit lists the install steps; in short, as root (where the account `tenko` exists
already, start its four commands in the form of [../docs/backup.md](../docs/backup.md) section 3):

```
useradd --system --home-dir /var/lib/tenko --no-create-home --shell /usr/sbin/nologin tenko
groupadd --system tenko-cli
install -d -m 0750 -o root -g tenko /etc/tenko
install -m 0640 -o root -g tenko deploy/tenko.example.toml /etc/tenko/tenko.toml   # then edit

# the version the service starts: laid out by the account from a copy that it cannot change
install -d -m 0711 -o tenko -g tenko /var/lib/tenko
d="$(mktemp -d)" && chmod 0711 "$d"
install -m 0755 target/x86_64-unknown-linux-musl/release/tenko "$d/tenko"   # from the repository root
runuser -u tenko -- "$d/tenko" config check --config /etc/tenko/tenko.toml
runuser -u tenko -- "$d/tenko" upgrade layout --data-dir /var/lib/tenko
runuser -u tenko -g tenko -G tenko-cli -- chgrp tenko-cli /var/lib/tenko/updates
runuser -u tenko -- chmod 0750 /var/lib/tenko/updates

# the command line, for members of tenko-cli (the installer also writes /etc/profile.d/tenko-cli.sh)
install -d -m 0755 /opt/tenko/cli
ln -sfn /var/lib/tenko/updates/current/tenko /opt/tenko/cli/tenko
rm -rf "$d"

umask 077                                  # the key-encryption key, once, see below
openssl rand -hex 32 | tee /dev/shm/tenko-kek.hex \
  | systemd-creds encrypt --name=tenko_kek - /etc/tenko/kek.cred
# keep /dev/shm/tenko-kek.hex in a password manager, then:  shred -u /dev/shm/tenko-kek.hex

install -m 0644 deploy/systemd/tenko.service /etc/systemd/system/tenko.service
systemctl daemon-reload && systemctl enable --now tenko
```

**What the service may execute.** Every path the service can write is mounted noexec for it
(`NoExecPaths=`), so the service does not execute a file the `tenko` account writes there
(the store, the logs, `/tmp`, the rest of the data directory). This keeps a stray file from
running as a program. It does not stop an attacker who controls the account, who can write
the two executable directories below. The rest of the system is read-only for the service
(`ProtectSystem=strict`) and stays executable: the system programs the service starts (`ip` and `ping` for the probe role, `systemd-creds`
for the key providers that seal, the interpreter of an installed plugin). Two directories of
the data directory are the exceptions (`ExecPaths=`):

| Path | Written by | Executable, and why |
|---|---|---|
| `/var/lib/tenko` (the data directory) | the service | no |
| `/var/log/tenko`, `/tmp`, `/var/tmp` (private to the service) | the service | no (`/dev/shm`, `/run` and `/proc` are noexec already) |
| `/var/lib/tenko/updates` | the service (the update layout, [../docs/upgrades.md](../docs/upgrades.md) section 9) | yes: `current`, which `ExecStart=` runs, and the new version that an update's dry run starts from `updates/<version>/` |
| `/var/lib/tenko/plugins` | an administrator, as the service account ([../docs/plugins.md](../docs/plugins.md) section 10) | yes: installed plugins. This row goes when plugins run in a unit of their own ([../docs/adr/0032-plugins-as-processes.md](../docs/adr/0032-plugins-as-processes.md)) |

The two exceptions start with `-`, because the layout and the plugin directory may not exist
yet. With `--data-dir`, the installer's drop-in `data-dir.conf` adds that directory to
`NoExecPaths=` and its `updates` and `plugins` to `ExecPaths=`. (`NoExecPaths=/` with a list of
exceptions would not do the same: the mounts systemd makes for the service's state, log and
temporary directories keep exec, and an exception for `/usr` makes `/usr` writable again.)
`systemd/check-hardening.sh` asserts both lists, that every path a drop-in makes writable is
noexec, and the unit's other settings that keep the account in its place (`User=tenko`, no
`+` or `!` command prefix, `ReadWritePaths=`, `PrivateIPC=yes`), besides the exposure score.

**Plugins.** A plugin is trusted like Tenko itself. Install only plugins whose source you
trust: Tenko does not sign or check them. An installed plugin runs as the `tenko` account,
with no sandbox of its own. The protocol hands it only the secrets of its own connector, per
call, but the plugin can read and write what the account can, the store and the key that
protects the vault included. Copy a plugin in as the account, never as root
([../docs/plugins.md](../docs/plugins.md) section 10).

**The memory cap.** `install.sh` writes the drop-in `tenko.service.d/memory.conf` with
`MemoryMax=` and `MemoryHigh=` for the roles the machine is prepared for, so that a process
that runs away (a flood of work, a leak) is restarted by systemd instead of pushing the host
into swap or making the kernel kill another service. Every role of the node stops while it
restarts. `MemoryMax=` is the sum of the roles' budgets below, but never more than nine
tenths of the host's memory (the container's, in a container); `MemoryHigh=` is nine tenths
of `MemoryMax=`, above which the kernel reclaims memory and slows the service before the
hard cap restarts it. The budgets are the measured peaks at each role's documented load,
with room:

| Role | Budget | What it covers |
|---|---|---|
| controller | 2048 MiB | about 120 MiB idle with every role (M34, static musl build); password hashing up to 512 MiB (`[auth] password_hash_memory_mib`, 64 MiB per processor, 8 at most); a zone-file import of up to 1 GiB; the store's caches |
| dns | 5120 MiB | a start with 7.2 million RRsets holds the zone image (3.7 GiB) and the index (0.9 GiB) at once ([../docs/dns.md](../docs/dns.md), the M18 measurements); the resolver cache is 128 MiB at most |
| dhcp | 512 MiB | 100,000 leases: the lease table about 20 MiB, the store's share 34 to 47 MiB (M30) |
| probe | 256 MiB | the bounded state of the scans; not measured on its own |

A node prepared for every role (outside the Hardened profile) gets 7936 MiB, or nine tenths
of a smaller host: 1843 MiB in the Proxmox container's default 2 GiB. To change the cap,
run `systemctl edit tenko` and set both under `[Service]`, for example `MemoryHigh=3G` and
`MemoryMax=4G`; `infinity` removes the cap. The override sorts after `memory.conf` and wins
over it, and a rerun of the installer rewrites `memory.conf` (with the roles of that run)
but never the override. A node that hits the cap shows `oom-kill` in
`journalctl -u tenko`; raise the cap if its load is real. Two
things to know: the cap is computed from the host's memory when the installer runs, so after
giving the host or container more memory, run the installer again (or set the cap with
`systemctl edit tenko`); and an update installed from the web UI checks the new version on a
copy of the data directory in the same service, so its memory counts against the cap too: a
node that runs close to its cap should get more room before an update.

**The key-encryption key.** The vault encrypts secrets with a key-encryption key (KEK). On
Linux the default provider runs `systemd-creds encrypt` itself, which the unprivileged
`tenko` account cannot do without a TPM2 it may open; where sealing fails the KEK becomes a
plain file in `<data_dir>/kek` with a warning. The unit therefore hands the KEK over as an
encrypted credential (`LoadCredentialEncrypted=`): systemd decrypts `/etc/tenko/kek.cred`
with the host key or the TPM2 at each start and gives the service a read-only copy in
`/run/credentials/tenko.service/`, and the unit tells tenko to read it with the
`systemd_credential` provider (`TENKO_KEK__PROVIDER=systemd_credential`, credential name
`tenko_kek`). At rest the key is sealed to the host. The credential holds the key as 64
hexadecimal digits (what `openssl rand -hex 32` prints), 32 raw bytes or base64. The server
logs "loaded the key-encryption key from a systemd credential" at each start and does not
warn about a plain file. The credential is bound to the host: keep the offline copy of the
key, because a copy of the data directory opens on a new host only after `systemd-creds
encrypt` was run there with the same key. Such a copy needs both the data directory and the
key; keep them in different places. A backup file (`tenko backup create`) needs neither the
old key nor the old host: the new host seals the backup's keys with its own key
([../docs/backup.md](../docs/backup.md) section 6).

The unit alone names the sealed key. An offline command (`backup restore`, an offline `backup
create`, `kek rotate`, `cluster join`) therefore runs through the service manager with the
unit's own settings; started with `runuser` it is refused (`vault.kek.unavailable`) before it
writes anything. [../docs/backup.md](../docs/backup.md) section 6 has the commands.

If the unit fails at once with status 243/CREDENTIALS, `/etc/tenko/kek.cred` is missing or
was encrypted with another `--name`. The unit comments describe the alternative for hosts
where the `tenko` account can use a TPM2. An installation that used the unit of an earlier
release (`TENKO_KEK__PROVIDER=file` with the credential as the key file) switches to the new
provider without re-wrapping anything: the key identifier is the same.

**Logs.** The log goes to the journal (`journalctl -u tenko`). `LogsDirectory=tenko` also
creates `/var/log/tenko`, owned by `tenko` (mode 0750) and writable by the service, for a
log file: set `file = "/var/log/tenko/tenko.log"` in the `[log]` section of `tenko.toml`.
The server rotates that file itself, by size, so no `logrotate` rule is needed.
`max_file_mb` (default 64) is the size at which `tenko.log` becomes `tenko.log.1`, and
`keep_files` (default 5) is how many rotated files are kept, `tenko.log.1` to
`tenko.log.5`; the oldest is deleted.

**Start time.** `TimeoutStartSec=` is 120 seconds. When the data directory is of an older
format, the start migrates it first. While the migration runs, tenko sends
`EXTEND_TIMEOUT_USEC` to systemd, so a long migration does not hit the start timeout; a
start that makes no progress still fails. See [../docs/upgrades.md](../docs/upgrades.md).

**Versions.** A node runs one version, the one the link `/var/lib/tenko/updates/current`
names: `ExecStart=` runs `/var/lib/tenko/updates/current/tenko serve`, and `ExecStartPre=`
runs the same binary's `tenko upgrade layout --data-dir /var/lib/tenko`, which reads no
configuration, changes no version and opens the versions `current` and `previous` name to the
command line (the leading `-` of the line keeps a failure from stopping a start). The layout
is made at install, by the account, from a copy of the release (step 3 in the header of the
unit). An update installed from the web UI is a switch of the link and a restart; `RestartForceExitStatus=12` makes systemd start the
server again when it stops itself with status 12, and `SuccessExitStatus=12` keeps that
deliberate stop out of the journal as a failure of the unit. A unit that runs a file outside the
layout is not supported. An installation made before the layout existed gets it when the
installer runs again. The format of the data directory, the
procedure for upgrades and rollbacks, and the layout are described in
[../docs/upgrades.md](../docs/upgrades.md).

**The probe role.** The base unit has no capability. To run the probe role next to the
controller (`--roles controller,probe`, or `roles = "controller,probe"` in `tenko.toml`),
install the drop-in `systemd/probe.conf` (`install.sh` does this itself: outside the
Hardened profile always, under Hardened when the probe role is chosen, and `--reconfigure
--roles` without the role removes it there):

```
install -d /etc/systemd/system/tenko.service.d
install -m 0644 deploy/systemd/probe.conf /etc/systemd/system/tenko.service.d/probe.conf
systemctl daemon-reload && systemctl restart tenko
```

It adds `CAP_NET_RAW` (the only capability, ambient so the unprivileged account has it),
and the address family `AF_PACKET` (layer-2 sockets for the raw scan methods, which do not
run yet); it lists `AF_NETLINK` again because it resets the base unit's list, which already
has it for the `ip` command that reads the neighbor tables and the default routes. Every
other hardening setting stays. The probe works without it; the capability only makes
`tenko node scan status` report raw sockets as available (see
[../docs/scanning.md](../docs/scanning.md), section 9). `systemd-analyze security` rates
the unit 1.6 without the drop-in and 1.7 with it (systemd 255).

**The dhcp role.** UDP 67 is below 1024 and covered by the base unit's
`CAP_NET_BIND_SERVICE`, so relay mode needs no change. Direct mode (the broadcasts of clients
on a link) needs the drop-in `systemd/dhcp-direct.conf`, which grants the same
capability and address families as the probe drop-in (`install.sh` puts it in place
outside the Hardened profile always, and under Hardened when the dhcp role is chosen and
`[dhcp] listen` has a listener in direct mode, run `install.sh --prepare` after setting
it); section "DHCP: the dhcp role and UDP 67" has the steps and the reasons.

**The smoke test.** `systemd/smoke.sh` checks the unit end to end on a host where systemd
is PID 1; the CI job `systemd-smoke` runs it on a Linux runner on the weekly schedule
and when the workflow is started by hand. It installs the binary,
the account, a smoke configuration, the unit and the credential, starts the service,
checks the key source and the log directory, stops and starts it, completes first-run
setup, installs the same binary as the next version from a release source on the loopback
interface (the service exits with status 12 and systemd starts it again), reads the
neighbor tables (the scan methods `arp` and `nd` as the account under a copy of the
unit) and the default route (the root of the topology map) under the shipped unit, runs
the probe drop-in, and fails if the `systemd-analyze security` score is 2.5 or higher. Run it by
hand on a test VM with a debug build (only debug builds can install themselves as a newer
version):

```
cargo build -p tenko
sudo bash deploy/systemd/smoke.sh target/debug/tenko
```

Do not run it on a production host. It replaces `/opt/tenko/cli/tenko` and lays the layout out again,
replaces `/etc/tenko/tenko.toml` and `/etc/tenko/kek.cred`, and deletes `/var/lib/tenko` and
`/var/log/tenko` at the start; it refuses to run when `/var/lib/tenko` exists and an earlier
run of the script did not make it (`SMOKE_FORCE=1` overrides that on a throwaway VM). It
talks to the loopback interface only. Each step prints a line that starts with `==>`. On
failure it prints the journal of the unit and the tenko log. At the end it stops and
disables the unit and removes the drop-ins it added; `KEEP=1` leaves everything in place
for inspection.

## Containers

The quick start with the published image and the dns role is
`compose/quickstart.example.yml` (section "Install in one command", Docker).

The image runs `tenko serve` as the non-root user `nonroot` (65532) with no configuration
file: the defaults plus `TENKO_*` variables, and `TENKO_DATA_DIR=/var/lib/tenko`. It
exposes 8443/tcp (API and web UI) and 8444/tcp (the cluster port, below). A volume at
`/var/lib/tenko` keeps the state; use SSD or NVMe.

```
docker run -d --name tenko -p 8443:8443 -v tenko-data:/var/lib/tenko \
  --stop-timeout 30 tenko
docker exec tenko tenko setup token
```

There is no systemd-creds or TPM in a container, so without a key file the KEK is a plain
file on the data volume, and an offline command that would write a new one (`backup restore`,
`kek rotate`, `cluster join`) is refused unless you ask for it
([../docs/backup.md](../docs/backup.md) section 6). Provide the key as a Docker secret and keep it off the data volume:
`TENKO_KEK__PROVIDER=file` and `TENKO_KEK__PATH=/run/secrets/tenko_kek`, a file readable by
uid 65532 holding 32 raw bytes, 64 hexadecimal digits or base64 (`openssl rand -hex 32`).
The server warns about the file provider at every start, by design. A key stored on the
data volume protects nothing.

- `compose/controller.example.yml`: the controller on a bridge network with ports 8443 and
  8444 published, the key as a Docker secret, the settings as environment variables, a
  read-only root file system, and a commented variant behind a reverse proxy.
  The three example files that build `deploy/Dockerfile` do a full build by default;
  exporting `TENKO_BUILD_TREE` to a value unique to the checkout reuses the build cache.
- `compose/macvlan.example.yml`: the controller and a separate probe service on a macvlan
  network, each with its own address on the segment. Nothing is published. The DHCP role
  will need layer-2 access to the client segment, so the bridge network does not work for
  it (OPS-14); the controller alone does not need macvlan, but a probe that scans a segment
  does. The parent interface, subnet and addresses are environment variables with the
  documentation values as defaults.
- `compose/host.example.yml`: the controller with the probe role in the same process on the
  host's network (`network_mode: host`).
- `compose/smoke-macvlan.sh`: starts the macvlan example on a dummy parent interface and
  checks it; the CI runs it (below).
- `compose/lab-cluster/`: the cluster lab, not an example to deploy: three controllers
  joined with `tenko cluster join`, two probes and HAProxy in front (`reverse_proxy` mode,
  health checks on `/api/v1/health/ready`, cookie stickiness), with `smoke.sh` for failover
  and a partition. Its README has the commands; `docs/cluster.md` section 12.10 says what
  the lab covers.
- `compose/lab-dns/`: the DNS lab, BIND 9 as the plain, DoT and DoH upstream of one node, with `smoke.sh` for the cache and serve-stale (its README).
- `compose/driver/`: the lab driver, the container the cluster, DNS and DHCP labs are driven
  from inside their own networks (`Dockerfile`, BIND's image with curl, openssl and python3), and
  the shell library of both sides (`host.sh` on the host, `ctl.sh` in the driver). A lab's
  `smoke.sh` needs Docker with the compose plugin and bash on the host, nothing else, so it
  runs from Git Bash on Windows against Docker Desktop as well as on a Linux Docker host.

The image is distroless and static (no shell, no curl, no C library: the binary is the
static musl build). Its `HEALTHCHECK` runs `tenko health`, which
asks `/api/v1/health/ready` over `https://localhost:8443` with the internal CA root and exits
0 when the node is ready (5 when it answers that it is not, 7 when it cannot be reached). In
`reverse_proxy` mode add `127.0.0.1` to the trusted proxies or override the check; probes
from outside must come from a trusted proxy address there.
Run the other `tenko` commands in the same image, for example
`docker run --rm --entrypoint /usr/local/bin/tenko tenko config check`. Allow 30 seconds
for a stop (`--stop-timeout 30` or `stop_grace_period`); the default of 10 is too short.

**Updates.** A container is updated by pulling a new image and creating the container
again. The data volume keeps the state, and the server migrates the data directory at its
first start with the new image, after copying the store aside. The image sets
`TENKO_UPDATES__CONTAINER=true` (`/.dockerenv` and `/run/.containerenv` are recognized as
well), so the web UI announces new versions and shows the command that pulls them, for
example `docker pull ghcr.io/linkztream/tenko:0.2.0`; it installs nothing itself. Pin the
version in the tag instead of `latest`, and check the volume with the new image before you
switch:

```
docker run --rm -v tenko-data:/var/lib/tenko --entrypoint /usr/local/bin/tenko \
  ghcr.io/linkztream/tenko:0.2.0 upgrade check
```

### The cluster port (8444)

Controllers that join each other and nodes (probes) talk gRPC over mutual TLS on 8444/tcp.
Only a controller that has cluster members or enrolled nodes needs it reachable: the server
opens the port once a node is enrolled or an enrollment token is waiting, and a member of a
cluster opens it at once. The `[cluster] listen` setting defaults to `0.0.0.0:8444`, which
is every interface of the container, so a published port reaches it; the compose files set
`TENKO_CLUSTER__LISTEN='["0.0.0.0:8444"]'` anyway, so that a configuration file cannot
narrow it by accident. `TENKO_CLUSTER__LISTEN='[]'` keeps the port closed. Publish it
(`-p 8444:8444`) on a controller with nodes or members, and allow it in the firewall from
the node and controller networks only; do not publish it on a stand-alone controller. A
layer 4 forwarder in front of it works, a proxy that terminates TLS does not. When nodes
reach the controller under another name or port than the one they enrolled through (NAT, a
published port other than 8444), set `TENKO_CLUSTER__ADVERTISE='["ddi.example.org:8444"]'`.
See [../docs/cluster.md](../docs/cluster.md) section 7.

### The integration listener (8445)

Integrations that authenticate with client certificates of the integration CA (ADR 0035)
talk mutual TLS on 8445/tcp. The server opens it while an enrollment code waits or an
integration certificate is in use. `[integrations] listen` defaults to `0.0.0.0:8445`; an
IPv6 address listens on IPv6 only, so list `"[::]:8445"` as well when integrations come over
IPv6, and `TENKO_INTEGRATIONS__LISTEN='[]'` keeps it closed. Publish it (`-p 8445:8445`) only
when integrations use certificates, and allow it from the automation hosts only. TLS must
end at the server: a layer 4 forwarder works, a proxy that terminates TLS does not, since a
certificate a proxy forwards is never trusted. `install.sh` opens 8445/tcp on firewalld or
ufw beside 8443 and 8444.

### A probe in a container

A probe is the same image with `--roles probe`. It keeps its identity in `/var/lib/tenko`,
which must be a volume that survives the container. Create a token on the controller
(`tenko node enroll-token --roles probe --name <name>`, or in the web UI), enroll once into
the volume, then run the node. `compose/macvlan.example.yml` has the commands in its header:

```
docker compose -f macvlan.example.yml --profile probe run --rm --no-deps \
  --entrypoint /usr/local/bin/tenko probe node enroll --controller https://192.0.2.10:8443 \
  --token <token> --ca-fingerprint <sha256> --address 192.0.2.11 --data-dir /var/lib/tenko
docker compose -f macvlan.example.yml --profile probe up -d probe
```

The image's `HEALTHCHECK` asks the API on 8443, which a probe does not serve; the example
replaces it with `tenko node status --check`, which also checks the connection to the
controller. In Phase 1 the probe role runs in two ways: inside the controller's process
(`--roles controller,probe`, no enrollment; `host.example.yml`), or as a node of its own
(`--roles probe`, enrolled; `macvlan.example.yml`). The image has no `ping` command and no
`ip` command: ICMP echo works through an unprivileged datagram socket, which needs
`net.ipv4.ping_group_range` to admit gid 65532 (Docker sets it in the network namespace of a
bridge or macvlan container; with host networking the host's value applies), and the
neighbor methods `arp` and `nd` of the scanner and the default route of the topology map,
which run `ip`, read nothing: each run of `arp` and `nd` fails with "the ip command is not
installed".

### Capabilities

The controller and every scan method of this release need no capability, and the examples
drop all of them. `NET_RAW` is needed only by the raw-socket methods (`arp_sweep`,
`tcp_syn`, `os_fingerprint`, `lldp`), which are declared but do not run yet
([../docs/scanning.md](../docs/scanning.md) section 9). The examples carry `cap_add:
[NET_RAW]` commented out. Without `cap_drop: [ALL]`, Docker's default set already has it.
`tenko node scan status` inside the container shows whether the process holds it.

The dhcp role in direct mode needs `NET_RAW` too (it binds the interface and answers by
link-layer unicast), and `NET_BIND_SERVICE` where the host's sysctl for privileged ports
applies (host networking); relay mode needs neither (section "DHCP: the dhcp role and UDP 67").

### Host networking

`network_mode: host` puts the container into the host's network namespace
(`compose/host.example.yml`). Use it when the probe must see the segments the host itself is
on without a macvlan network (with macvlan the host cannot reach its own containers unless
a shim interface exists), or when you want no port publishing: the API and the cluster port
bind on the host's addresses. The price is no network isolation: the process can bind and
see every address and interface of the host, it competes with other services for ports,
Docker manages no firewall rules for it (the host firewall is the only protection of 8443
and 8444), and `ports:` and `networks:` do not apply. Narrow `TENKO_SERVER__LISTEN` and
`TENKO_CLUSTER__LISTEN` to the addresses that should serve. Only Linux has a real host
network; Docker Desktop does not give one.

The dhcp role in direct mode needs one of the two: a bridge network does not carry the
link's broadcasts. Relay mode works on a bridge network with `-p 67:67/udp` (section "DHCP:
the dhcp role and UDP 67").

### LXC

Tenko runs in a plain LXC container or a Proxmox VE container (an unprivileged one is the
default there), installed from the Linux binary with the unit in `deploy/systemd` (see
Linux: systemd above), not from the image. On Proxmox VE, `proxmox/ct/tenko.sh` creates the
container and runs `install.sh` in it (section "Install in one command"), which also picks
the key-encryption key that works there. The cluster transport needs no special
capability. To check on a given host, from inside the container, in this order:

- **API, store, cluster port.** These are ordinary TCP listeners and file I/O; they work in
  an unprivileged container. Start the unit, see `systemctl is-active tenko` report it active
  (the unit is of `Type=notify`, so active means ready), and from another controller or node check
  that 8444/tcp is reachable. The cluster port must be reachable between every pair of
  controllers and from the node networks to each controller. Give the container a bridged
  `veth` with its own address on the network the others reach (Proxmox: a bridged NIC, not
  NAT behind the Proxmox host unless you forward 8443 and 8444 and set `[cluster]
  advertise`).
- **Data directory on SSD (OPS-19).** `/var/lib/tenko` must be on SSD or NVMe storage: the
  store fsyncs on every commit. In Proxmox put the container's root disk or a mount point
  for `/var/lib/tenko` on SSD-backed storage (not on a rotating disk or an SMR disk, and
  not on a network file system that does not honor fsync). The server logs the median
  fsync at start and warns above 10 ms; read that line after the first start.
- **Raw sockets.** `CAP_NET_RAW` is a capability over the container's own network
  namespace, and an unprivileged container owns that namespace through its user namespace,
  so the container's root, and a service started with the capability inside it, can
  normally open raw and packet sockets on the container's own interfaces. LXC's default
  configuration drops capabilities such as `sys_module` and `sys_time` but not `net_raw`;
  a site configuration with `lxc.cap.drop` that lists it, or with `lxc.cap.keep`
  that omits it, removes it. This is a claim about the kernel and the container runtime,
  not something Tenko guarantees, so test it: `grep CapEff /proc/self/status` inside the
  container and `tenko node scan status` (it prints `raw sockets: yes` when bit 13 is in
  the effective set). The capability also has to reach the `tenko` account: use the
  `deploy/systemd/probe.conf` drop-in (`AmbientCapabilities=CAP_NET_RAW`). The raw methods
  do not run yet, so this only matters when they arrive. The capability never reaches
  other containers' or the host's interfaces: a probe in a container sees the segments its
  own interfaces are on.
- **The dhcp role.** Relay mode binds a unicast address on UDP 67 and works in an
  unprivileged container (the unit's `CAP_NET_BIND_SERVICE` is enough; the gateway must
  relay to the container's address). Direct mode needs `CAP_NET_RAW` and `AF_PACKET` in the
  container, which an unprivileged container usually withholds: check as for raw sockets
  above, and use the `deploy/systemd/dhcp-direct.conf` drop-in so that the capability
  reaches the `tenko` account; otherwise use relay mode.
- **systemd inside the container** works with the unit of `deploy/systemd`, but some of its
  hardening options need privileges that an unprivileged container does not have, and the
  unit then fails to start with status 226/NAMESPACE or 218/CAPABILITIES (`journalctl -u
  tenko`). The typical ones are `PrivateDevices=`, `ProtectKernelTunables=`,
  `ProtectKernelModules=`, `ProtectKernelLogs=`, `ProtectControlGroups=`, `ProtectClock=`,
  `ProtectProc=`, `ProtectHostname=`, `PrivateTmp=`, `ProtectSystem=` and
  `NoExecPaths=` (mount namespaces need a container that allows them), `PrivateIPC=` (an
  IPC namespace), `RestrictNamespaces=` and `SystemCallFilter=`. Do not
  edit the unit; relax only the failing options in a drop-in, one at a time, and keep the
  rest:

  ```
  # /etc/systemd/system/tenko.service.d/lxc.conf
  [Service]
  PrivateDevices=no
  ProtectKernelTunables=no
  ProtectKernelModules=no
  ProtectKernelLogs=no
  ProtectControlGroups=no
  ```

  then `systemctl daemon-reload && systemctl restart tenko`. The container is the isolation
  boundary then, so keep it unprivileged and do not give it extra devices or host
  mounts. Setting `features: nesting=1` on a Proxmox container lets systemd create the mount
  namespaces that `PrivateTmp=` and `ProtectSystem=` need on some hosts; try it before
  relaxing those. Leave the AppArmor profile of the container at its default; nothing in
  Tenko needs it unconfined. `systemd-creds` and TPM are usually unavailable in a container; use
  the `file` KEK provider with the key outside the data directory, as in the section on
  secrets above.

Upgrades in LXC are binary upgrades with `tenko upgrade` as on any Linux host
([../docs/upgrades.md](../docs/upgrades.md)); take a snapshot of the container first.

The Proxmox VE scripts in [proxmox/](proxmox/README.md) create a Tenko container
(`ct/tenko.sh`, section "Install in one command") and the container of the self-hosted CI
runner (`ct/tenko-ci-runner.sh`), a build machine, not a Tenko installation.

### Smoke test of the macvlan example

`compose/smoke-macvlan.sh` creates a dummy link `tenkosmoke0`, builds the image (or uses
`IMAGE=<tag>`), starts the controller on a macvlan network on it, waits for the
`HEALTHCHECK`, checks `/api/v1/health/ready` from a throwaway container on the same network,
runs first-run setup, enrolls the probe with a token and checks that it runs, then removes
everything, the link included, even on failure. It needs root (sudo), Docker with the compose
and buildx plugins, and `ip`, and the Docker daemon must run in the network namespace of the
shell that creates the link (a Linux host, or docker.io inside a WSL distribution; the engine
of Docker Desktop runs elsewhere and does not see the link). The Docker host cannot reach
macvlan children, which is why every check runs in a container.

## DNS: the dns role and port 53

A controller node answers DNS when its roles list `dns` and the DNS module is on. For the
node's first start, `roles = "controller,dns"` in tenko.toml (or `TENKO_ROLES`) gives it the
role; from then on the Nodes page or `tenko node roles set` does, and the file does not.
`--roles controller,dns` on the command line wins over both
([../docs/cluster.md](../docs/cluster.md), section 13.1). The `[dns]` section says where it
answers (`listen`, default `0.0.0.0:53` and `[::]:53`), how many workers it runs, the default
forwarder, and the query log; see the section in `tenko.example.toml` and [../docs/dns.md](../docs/dns.md) sections 8 and 9. Names outside
the zones are resolved by the node's own recursion; `[dns] forwarders` gets them only with
`[dns.recursion] enabled = false` (or in a view whose resolution is `forward`,
[../docs/dns-resolver.md](../docs/dns-resolver.md) section 10.1). `tenko config check`
validates it. The role starts after the API and the start fails with `start.dns.bind` (exit
status 4) when a listen address cannot be bound. `tenko serve` prints `dns role answering on
...` below its ready line, which says how names outside the zones are resolved and, when the
upstreams of `[dns] forwarders` get no query, why; `GET /api/v1/nodes/{id}/dns` reports the
role, with that sentence in its `problems`, and `GET /api/v1/system/status` warns with
`dns.recursion.forwarders_unused`.

Check a node from another host with any DNS client, for example
`dig @192.0.2.53 www.example.test A` and `dig +tcp @192.0.2.53 www.example.test A`.

**Another resolver on port 53.** Only one process can hold UDP and TCP 53 on an address.
Move the other one off it, or give Tenko other addresses in `[dns] listen`:

- systemd-resolved listens on 127.0.0.53 and 127.0.0.54 only; it does not conflict with
  Tenko on the host's own addresses, but it does with `0.0.0.0:53`. List the host's
  addresses in `listen`, or set `DNSStubListener=no` in `/etc/systemd/resolved.conf` and
  restart systemd-resolved.
- dnsmasq, unbound, bind9, Pi-hole and the Windows DNS Server role take the port on every
  address by default: stop them or narrow them to other addresses first.
- A host with more than one address on a network answers from the address its routing
  picks when `listen` holds a wildcard address: list each address instead (the server logs
  a note at start).

**Linux (systemd).** Port 53 is below 1024: the unit `systemd/tenko.service` grants
`CAP_NET_BIND_SERVICE` (bounding set and ambient), the only capability of the base unit; the
probe drop-in keeps it. Without systemd, `setcap cap_net_bind_service+ep` on the binary
does the same (repeat it after every update). Open the firewall for UDP and TCP 53 to the
clients that may ask, for example `nft add rule inet filter input udp dport 53 accept` and
the same for `tcp dport 53`, narrowed to their networks.

**Containers.** Docker and Podman let an unprivileged process bind ports below 1024 inside
the container's own network namespace (`net.ipv4.ip_unprivileged_port_start=0`), so the
image needs no capability on a bridge or macvlan network: publish the port with
`-p 53:53/udp -p 53:53/tcp` (bridge) or give the container its own address (macvlan). With
`network_mode: host` the host's sysctl applies: add `cap_add: [NET_BIND_SERVICE]`, or give
the dns role a port above 1023. Set the role and its addresses with variables:
`TENKO_ROLES=controller,dns`, `TENKO_DNS__LISTEN=0.0.0.0:53,[::]:53`, and to forward every
name outside the zones `TENKO_DNS__FORWARDERS=192.0.2.1,192.0.2.2` with
`TENKO_DNS__RECURSION__ENABLED=false`.

**Windows.** The service needs no privilege for port 53. The Windows DNS Server role and
Internet Connection Sharing hold the port (see [windows/README.md](windows/README.md),
"Coexistence with Windows roles"); stop them first. Allow DNS through Windows Defender
Firewall for the service's binary, for example in an elevated PowerShell:

```
New-NetFirewallRule -DisplayName "Tenko DNS (UDP)" -Direction Inbound -Protocol UDP -LocalPort 53 -Program "C:\ProgramData\Tenko\updates\current\tenko.exe" -Action Allow
New-NetFirewallRule -DisplayName "Tenko DNS (TCP)" -Direction Inbound -Protocol TCP -LocalPort 53 -Program "C:\ProgramData\Tenko\updates\current\tenko.exe" -Action Allow
```

Use the path the service runs (`<data_dir>\updates\current\tenko.exe` in the version
layout, see windows/README.md), and narrow the rules with
`-RemoteAddress` to the client networks. On Windows the UDP workers of an address share one
socket; `[dns] workers` sets how many threads read it.

## DHCP: the dhcp role and UDP 67

A controller node serves DHCPv4 when `roles` lists `dhcp` and the DHCP module is on: `roles =
"controller,dhcp"` or `"controller,dns,dhcp"` in tenko.toml (or `--roles`, `TENKO_ROLES`; the
installer offers both). The scopes, options, classes and leases live in the store; the
`[dhcp]` section of `tenko.toml` says where and how this node listens (`listen`, `port`,
`workers`, `offer_secs`, ...), see `tenko.example.toml`. Nothing is served until `listen`
names an address, and `tenko config check` validates the section. DHCPv6 (UDP 547) comes in
Slice 9 and is not served yet; the port is named here so that you can plan the firewall.

**Relay mode and direct mode.** A listener has a mode:

| | `relay` | `direct` |
|---|---|---|
| Binds | the node's unicast address, UDP 67 | `0.0.0.0:67`, tied to `interface` with `SO_BINDTODEVICE` (Linux); the interface's address (Windows) |
| Hears | relayed (unicast) traffic only: the gateway forwards the clients' broadcasts | also the broadcasts of clients on the link |
| Answers a client without an address | to the relay agent, which delivers it | Linux with the capabilities below: a link-layer unicast through an `AF_PACKET` socket; otherwise, and on Windows: by broadcast |
| Linux capabilities | `CAP_NET_BIND_SERVICE` (the base unit has it) | `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`; address families `AF_NETLINK` and `AF_PACKET` |
| Unprivileged LXC | works | usually not: it needs `CAP_NET_RAW` and `AF_PACKET` in the container |
| Containers | works with a published port (`-p 67:67/udp`) | needs `network_mode: host` or a macvlan network |

The reference topology uses relay mode only: the gateway relays every network, the node's
own included, to one Tenko node (its address, UDP 67). Configure the gateway's relay (DHCP
relay, "ip helper-address") with the node's address, and set `[dhcp] listen = [{ address =
"192.0.2.10", mode = "relay" }]` to that same address. Use direct mode only for a link
without a relay agent: `listen = [{ address = "192.0.2.10", mode = "direct", interface =
"eth0" }]`.

**Linux (systemd).** Port 67 is below 1024, covered by the `CAP_NET_BIND_SERVICE` of the
base unit `systemd/tenko.service` (which it also needs for 547 later); relay mode needs
nothing more. Direct mode needs the drop-in `systemd/dhcp-direct.conf`:

```
install -d /etc/systemd/system/tenko.service.d
install -m 0644 deploy/systemd/dhcp-direct.conf /etc/systemd/system/tenko.service.d/dhcp-direct.conf
systemctl daemon-reload && systemctl restart tenko
```

It adds `CAP_NET_RAW` (bounding set and ambient: `SO_BINDTODEVICE` and the link-layer reply
need it) and the address families `AF_NETLINK` (the interface list) and `AF_PACKET`. It
grants the same set as the probe drop-in `systemd/probe.conf`, so one of the two is enough
when both roles run. Every other hardening setting stays. Without systemd,
`setcap cap_net_bind_service,cap_net_raw+ep` on the binary does the same (repeat it after
every update). The installer opens UDP 67 and 547 on firewalld or ufw when one is active
(for every address: narrow the rules to the relay agents, or to the clients' link in direct
mode, if the host is reachable from networks that should not reach it); with another
firewall open them yourself, for example `nft add rule inet filter input udp dport { 67, 547 }
accept`, narrowed to those networks. `install.sh` puts the drop-in in place as described
under "The dhcp role" in the Linux section; `install.sh --check` tells whether it is there.

**Another DHCP server on UDP 67.** Only one process can hold UDP 67 on an address.
dnsmasq, isc-dhcp-server, Kea, and the DHCP service of a hypervisor or home router software
on the same host hold it on every address by default: stop and disable them first, or
narrow them to other addresses. The installer stops with the program's name when another
process holds UDP 67 on every address. Never run two DHCP servers for one network without a
failover relationship.

**Containers.** Relay mode works on a bridge network: publish the port with `-p
67:67/udp`, and point the gateway's relay at the Docker host's address. A relayed packet
carries the gateway's address as its source and the relay's address in `giaddr`, so the
published port needs no host networking. Direct mode needs the broadcasts of the link, which
a bridge network does not carry: use `network_mode: host` (`compose/host.example.yml`) or a
macvlan network (`compose/macvlan.example.yml`), and give the container `cap_add:
[NET_RAW]` (and `NET_BIND_SERVICE` with host networking, where the host's sysctl for
privileged ports applies; a macvlan or bridge container may bind port 67 without it). Set
the listener with variables, for example
`TENKO_DHCP__LISTEN='[{ address = "192.0.2.10", mode = "relay" }]'`.

**LXC and Proxmox VE.** An unprivileged container binds UDP 67 on its own address without
trouble, so relay mode works there: give the container a bridged NIC with its own address,
and let the gateway relay to it. Direct mode needs `CAP_NET_RAW` and `AF_PACKET` inside the
container, which an unprivileged container usually does not get (see "LXC" above for how to
check with `grep CapEff /proc/self/status`); use relay mode, or a privileged container or a
virtual machine for direct mode.

**Windows.** The service needs no privilege for port 67; the Windows DHCP Server role holds
the port (see [windows/README.md](windows/README.md), "Coexistence with Windows roles"):
stop and remove it first. The MSI adds a firewall rule for UDP 67 when `TENKO_ROLES` names
the dhcp role. Direct mode answers by broadcast on Windows.

## DNS over TLS and DNS over HTTPS

The dns role can serve DNS over TLS (DoT, RFC 7858) and DNS over HTTPS (DoH, RFC 8484) to its
clients; both are off by default. `[dns.tls] dot = true` listens on each `[dns] listen`
address on port 853, `doh = true` on port 443 with the path `/dns-query` (`dot_listen` and
`doh_listen` choose other addresses). `tenko serve` ends its `dns role answering on ...` line
with `DoT on ..., DoH on ... with <certificate>`. The details, the limits and the metrics are
in [../docs/dns-resolver.md](../docs/dns-resolver.md) section 7.

**Ports and capability.** 853 and 443 are below 1024, like 53: the systemd unit's
`CAP_NET_BIND_SERVICE` covers them, a container publishes them (`-p 853:853/tcp -p
443:443/tcp`), and the firewall opens TCP 853 and TCP 443 to the clients, for example
`nft add rule inet filter input tcp dport { 853, 443 } accept`, narrowed to their networks.
On Windows add two `New-NetFirewallRule` lines as for port 53 with `-Protocol TCP
-LocalPort 853` and `443`. DoH cannot share the API's port: with the API on `0.0.0.0:443`,
give DoH another address or port (`tenko config check` says so).

**The certificate** is the API's unless `[dns.tls] certificate` and `key` name one of their
own (PEM, leaf first, watched for changes like the imported mode):

- `[tls] mode = "internal_ca"`: the internal CA's certificate for the host name. Clients
  must trust `<data_dir>/tls/ca-root.pem` and ask for a name on the certificate (add the
  resolver's name to `[tls] alt_names`, its address to `[tls] addresses`). Phones and
  browsers that take a resolver by name only trust a public CA: use the imported mode or a
  certificate of DoT and DoH's own for them. Check with
  `kdig @192.0.2.53 +tls-ca=ca-root.pem +tls-hostname=tenko.example.test www.example.test`
  and `kdig @192.0.2.53 +https +tls-ca=ca-root.pem +tls-hostname=tenko.example.test
  www.example.test`.
- `[tls] mode = "imported"`: the imported files; a renewed certificate written over them
  (by an ACME client outside Tenko, for example) is served on the next handshake without a
  restart, and open connections keep the old one until they close.
- `[tls] mode = "reverse_proxy"`: the API has no certificate. Either give DoT and DoH their
  own (`[dns.tls] certificate`, `key`), or let the proxy end their TLS too (below).

**Behind HAProxy.** With `[dns.tls] behind_proxy = true` the proxy ends TLS and Tenko serves
plain DNS (DoT) and plain HTTP (DoH) on internal addresses, only to `[tls] trusted_proxies`;
with `proxy_protocol = true` every connection starts with a PROXY protocol v2 header that
carries the client's address (else DoH reads `X-Forwarded-For`, DoT sees the proxy):

```toml
[tls]
trusted_proxies = ["192.0.2.10"]

[dns.tls]
dot = true
doh = true
behind_proxy = true
proxy_protocol = true
dot_listen = ["192.0.2.53:8853"]
doh_listen = ["192.0.2.53:8443"]
```

```
# DoT: TCP mode, TLS ends here, the DNS stream goes on in plain.
frontend dot
    mode tcp
    bind :853 ssl crt /etc/haproxy/certs/dns.example.test.pem alpn dot
    timeout client 60s
    default_backend tenko_dot

backend tenko_dot
    mode tcp
    timeout server 60s
    server tenko 192.0.2.53:8853 send-proxy-v2 check check-send-proxy

# DoH: HTTPS, /dns-query only.
frontend doh
    mode http
    bind :443 ssl crt /etc/haproxy/certs/dns.example.test.pem alpn h2,http/1.1
    acl dns_query path /dns-query
    http-request deny unless dns_query
    default_backend tenko_doh

backend tenko_doh
    mode http
    server tenko 192.0.2.53:8443 send-proxy-v2 check check-send-proxy
```

Without `send-proxy-v2` (and with `proxy_protocol = false`), add `option forwardfor` to the
DoH backend so the client's address reaches the query log and the views.
`check-send-proxy` makes the health check send a PROXY header too (a `LOCAL` one, which
Tenko accepts); a bare `check` connects without it and is counted as a failed handshake in
`tenko_dns_tls_handshake_failures_total`. When the console's
frontend already holds `:443`, route `/dns-query` there to `tenko_doh` with a
`use_backend tenko_doh if { path /dns-query }` line instead of a second frontend.

The example has no HTTP cache, and DoH needs none. Do not put a shared cache in front of
`/dns-query`: a DoH answer can differ per client (views, the recursion access list, policy
by client address), and no cache key separates clients. Tenko marks every answer
`Cache-Control: private` and every other status it sends `no-store`; a cache configured to ignore
them stores answers again. A cache that held answers of an earlier Tenko must be purged
under `/dns-query` after the upgrade. See
[../docs/dns-resolver.md](../docs/dns-resolver.md) section 7.1.

## Windows

`tenko service install` registers `tenko serve` as a Windows service; see
[windows/README.md](windows/README.md).

## Upgrades

A node has a binary, which has a version, and a data directory, which has a format. A new
binary migrates an older format when it starts, after copying the store aside; an older
binary refuses a newer format and changes nothing. `tenko upgrade check`, run with the new
binary on the stopped node, dry-runs the migration on a copy and reports with an exit
status: 0 nothing to do, 10 a migration is needed and passed, 11 refused (see the exit
statuses above). In short, on Linux with the shipped unit, as root (the installer does all
of it: `bash install.sh --binary <file>` or `--version <x.y.z>`):

```
systemctl stop tenko
install -d -m 0711 /srv/upgrade                                  # only root can write there
copy="/srv/upgrade/tenko-$(date +%Y%m%d-%H%M%S)"                 # a new name at every run
cp -a /var/lib/tenko "$copy"                                     # and keep the key apart
d="$(mktemp -d)" && chmod 0711 "$d"                              # root-owned, the account may pass
install -m 0755 tenko-0.2.0-linux-x86_64 "$d/tenko"
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- "$d/tenko" upgrade check \
  --config /etc/tenko/tenko.toml --data-dir /var/lib/tenko </dev/null >"$d/check.txt" 2>&1
echo "exit status $?"                                             # 0 or 10 means go on
tr -cd '\n[:print:]' <"$d/check.txt"
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- "$d/tenko" upgrade layout \
  --data-dir /var/lib/tenko </dev/null 2>&1 | tr -cd '\n[:print:]'  # switch `current`, set `previous`
systemctl start tenko
journalctl -u tenko --since '10 minutes ago' | grep -E 'data format|migrat'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin TENKO_CREDENTIALS=/nonexistent setsid -w runuser -u tenko -- \
  "$d/tenko" health --live --url https://ddi.example.org:8443 --ca-file /var/lib/tenko/tls/ca-root.pem \
  </dev/null 2>&1 | tr -cd '\n[:print:]' | head -n 20
rm -rf "$d"
```

`$d/tenko` is the new binary, verified against `SHA256SUMS` of the release, in a directory
root owns and the account may only pass. The account runs that copy for every step, with
the CA root of its own directory, and its output reaches the terminal only through `tr`.
`env -i` in front of `setsid` keeps root's environment, a `TENKO_TOKEN` included, from
every process of the account; root runs neither that copy nor the layout's (ADR 0041). To
roll back, stop the unit and move the link back as the account, with the commands of
[../docs/upgrades.md](../docs/upgrades.md) section 7.6. When the new
version migrated the data (`store/format` names a newer format than the old binary
writes), the old binary refuses the directory: restore the store from
`upgrade-backups/<name>/store` or from the backup first. Containers and the Windows
service have their own steps there (sections 7.4 to 7.6).

A start that has to migrate first checks that the file system has room for the copy of the
store (`upgrade.no_space`, exit status 4, nothing changed) and, under systemd, keeps
extending the start timeout while it copies and migrates.

A controller cluster is upgraded one member at a time, and its data keeps the old format
until every voter runs the new binary; the leader migrates then. Run
`tenko cluster upgrade-check` with the new binary first: it lists every member's version,
protocol majors, Raft wire version and data formats, says whether the new binary can replace
them (exit 0) or not (exit 11), and prints the order: learners, the following voters, and the
leader last after `tenko cluster step-down`. Wait until `tenko cluster members` shows each
member caught up on its new version before the next one. `GET /api/v1/system/status` shows
the stored format and, while a migration waits, the voters that block it
(`data_format.pending`).

[../docs/upgrades.md](../docs/upgrades.md) has the full procedure for Linux, Windows and
containers, the rolling upgrade of a controller cluster, the rollback in detail, updates installed from the web UI, how the release
manifest and the layout work, and the convention that developers follow when stored data
changes. [windows/README.md](windows/README.md) has the Windows commands.
