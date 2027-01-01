#!/usr/bin/env bash
# Tenko DDI installer for Linux: one command from a fresh machine to a running node, and the
# same command again to upgrade it. For Debian 12, Ubuntu 24.04 and RHEL 9 compatibles on
# x86_64 with systemd; the release binary is static, so other distributions with systemd 250
# or later work too. deploy/README.md, section "Install in one command", has the details.
#
# Usage, as root:
#   bash install.sh                                   # asks a few questions
#   bash install.sh --yes --profile hardened --roles controller,dns   # unattended
#   bash install.sh --binary ./tenko-0.2.0-linux-x86_64   # a local binary instead of a download
#   bash install.sh --check                           # an installed machine against what its roles need: report only
#   bash install.sh --prepare                         # set up what the roles miss, nothing else
#   bash install.sh --setup-token                     # print the setup token of this node
#   bash install.sh --repair                          # bring an older installer's node to one version
#   bash install.sh --uninstall [--purge]
# Download it first and run the file (`curl -fsSLO <url>/install.sh && bash install.sh`);
# piped into bash it cannot ask questions. `bash install.sh --help` lists every option.
#
# Root and the service account (docs/adr/0023-no-root-after-installation.md): root runs
# nothing the account can write, never opens a path inside the data directory and follows no
# link there (it reads the metadata of a path there with stat, which does not follow links,
# and the name `current` points at with readlink). What must happen there (tenko upgrade
# check and tenko upgrade layout from root's copy of the release, the setup token, the CA
# root's fingerprint, the modes and the group of the command line's gate, the removal of the
# updates layout) and every call to the running node (tenko health and tenko setup, from the
# same copy, with the CA root of the data directory) is run as the account in a session of
# its own, without root's terminal, with /dev/null as standard input, or a pipe for the
# setup password, and with only three names of root's environment (as_tenko; ADR 0041). Root
# runs its copy only for --version and config check, which read nothing the account can write. What root prints of the account's output passes
# through `clean`, which keeps printable ASCII only, and a setup token is kept only
# in the token's own shape. An existing --data-dir is taken only when it is empty or already
# the account's own (owner tenko, mode 0711 or the 0700 of older installers). Release files travel over HTTPS only (plain
# http is accepted for a loopback address, a test server); every curl call restricts the
# protocol of the request and of every redirect. A GitHub token comes from
# TENKO_INSTALL_TOKEN, GITHUB_TOKEN or --token-stdin, never from an argument.
#
# What it does: checks the host (root, x86_64, systemd and its version, the tools, free
# ports 8443, 53 and, with the dhcp role, UDP 67), gets the binary (the GitHub release asset
# tenko-<version>-linux-x86_64, verified against the release's SHA256SUMS, or --binary),
# creates the service account `tenko`, has the account put the binary into its version layout
# (<data_dir>/updates/<version>, the link `current`), writes
# /etc/tenko/tenko.toml from the answers and checks it with `tenko config check`, creates
# the key-encryption key (sealed with
# systemd-creds where that works, a plain file /etc/tenko/kek.key with a warning where it
# does not), installs the unit of deploy/systemd/tenko.service (embedded below) with its
# drop-ins, puts the command line in place (the group tenko-cli, the link
# /opt/tenko/cli/tenko to the version `current` names, /etc/profile.d/tenko-cli.sh, which adds
# it to the PATH of the members of tenko-cli, never root's) and root's command
# /usr/local/sbin/tenko for the local stop of the dns and dhcp roles, starts the unit, waits for `tenko health`,
# optionally completes first-run setup, and prints the URL, the setup token, and where the
# data and the key are. The node runs one version: the server, the command line and the
# unit's start-up step all run the binary `current` names.
#
# Roles and the security profile: the profile is asked first. Roles are a runtime decision
# (the Nodes page of the web UI, docs/cluster.md section 13), but what a role needs from root
# is the installer's: the drop-ins probe.conf and dhcp-direct.conf (CAP_NET_RAW), the ports on
# the host firewall (firewalld or ufw, when one is active), systemd-resolved's stub listener
# off for the dns role on every address. Outside the Hardened profile the roles question is
# not asked: the machine is prepared for every role and the node starts with every role (the
# operator trims the set on the Nodes page; --roles still names the starting set). Under
# Hardened the question is asked and only the chosen roles are prepared. The dependency check
# then tests what the prepared roles need and asks whether to set up what is missing (yes by
# default; --yes answers yes). --check needs an installed machine (before installing, the
# pre-flight is --dry-run) and only reports (exit 11 when something is missing);
# --prepare sets up what is missing and changes nothing else (no download, no configuration),
# with --roles under Hardened to prepare more roles. What was prepared is recorded in
# /etc/tenko/prepared-roles (root's, readable by the service), which the node reads at start
# and reports per role on the Nodes page.
#
# Run again: a newer version is an upgrade (`tenko upgrade check` with the new binary on the
# stopped node, then `tenko upgrade layout`, both as the account, which switches `current`,
# and a start; docs/upgrades.md section 7.3). The data directory and the key are never
# touched. The same version changes nothing and says so; missing pieces are put back. A node
# that an installer up to 0.0.11 set up (a bootstrap binary /usr/local/bin/tenko that the
# unit's start-up step runs) is brought to one version by any run; --repair does only that,
# without a download.
# --reconfigure changes /etc/tenko/tenko.toml by the answers given as flags or at the
# questions and carries every other value over (a hand-set [dns] listen, [tls], [kek], ...),
# saying so per section. A node that has started before keeps its roles in the store, so
# --roles then writes the file (and, under Hardened, the drop-ins) but does not change the
# running set. A rerun reads the profile from /etc/tenko/prepared-roles (else tenko.toml):
# outside Hardened it prepares every role, under Hardened the recorded roles and the file's.
#
# Exit statuses:
#   0  done, or nothing to change
#   1  an unexpected failure
#   2  usage: an unknown option or an invalid value
#   3  this host is not supported: not root, not x86_64, no systemd, a tool is missing
#   4  a port that the node needs is taken by another program
#   5  the binary could not be downloaded or does not match SHA256SUMS
#   6  the configuration is invalid (tenko config check)
#   7  the service did not start or did not become ready
#   8  the upgrade was refused (tenko upgrade check), nothing was changed
#   9  first-run setup failed (the node runs; complete setup in the browser)
#  10  canceled at a question
#  11  --check: something the prepared roles need is missing
# --repair exits 0, 1, 2, 3 or 7 with these meanings.
#
# License: Business Source License 1.1; see LICENSE.md at the repository root.

# Validators are called by name (check_or_die), and /etc/os-release is the host's.
# shellcheck disable=SC1091,SC2329
set -Eeuo pipefail
umask 077

readonly E_FAIL=1 E_USAGE=2 E_HOST=3 E_PORT=4 E_DOWNLOAD=5 E_CONFIG=6 E_START=7 E_UPGRADE=8
readonly E_SETUP=9 E_CANCEL=10 E_MISSING=11

# ── Fixed paths (the unit names them) ───────────────────────────────────────────────────────
# The binary that installers up to 0.0.11 put on PATH and ran from the unit's start-up step;
# --repair and an upgrade remove it (is_old_bootstrap), nothing writes it any more.
readonly OLD_BIN=/usr/local/bin/tenko
# The command line of the node (ADR 0023 item 3): a link to the layout's current binary, for
# the members of the group tenko-cli, on the PATH of the members only, never root's.
readonly CLI_GROUP=tenko-cli
readonly CLI_DIR=/opt/tenko/cli
readonly CLI_LINK=/opt/tenko/cli/tenko
readonly PROFILE_D=/etc/profile.d/tenko-cli.sh
# Root's command for the local stop of the dns and dhcp roles (root_command_text, ADR 0040).
readonly ROOT_CMD=/usr/local/sbin/tenko
readonly ETC=/etc/tenko
readonly CONFIG=/etc/tenko/tenko.toml
readonly KEK_CRED=/etc/tenko/kek.cred
readonly KEK_FILE=/etc/tenko/kek.key
readonly STATE_FILE=/etc/tenko/installer.state
# What this machine is prepared for, which the node reads at start (crates/tenko/src/prepared.rs).
readonly PREPARED_FILE=/etc/tenko/prepared-roles
readonly UNIT=/etc/systemd/system/tenko.service
readonly DROPIN_DIR=/etc/systemd/system/tenko.service.d
readonly DROPIN_KEK=/etc/systemd/system/tenko.service.d/kek-file.conf
readonly DROPIN_DATA=/etc/systemd/system/tenko.service.d/data-dir.conf
readonly DROPIN_PROBE=/etc/systemd/system/tenko.service.d/probe.conf
readonly DROPIN_DHCP=/etc/systemd/system/tenko.service.d/dhcp-direct.conf
readonly DROPIN_MEMORY=/etc/systemd/system/tenko.service.d/memory.conf
# The dependency check works on these two (the tests point them at a directory of their own;
# they are set here, never from the environment).
PREP_DROPINS="$DROPIN_DIR" PREP_RECORD="$PREPARED_FILE"
readonly RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/tenko.conf
readonly RESOLV_CONF=/etc/resolv.conf
readonly RESOLV_MARK='# Written by the Tenko installer (--use-self)'
readonly LOG_DIR=/var/log/tenko
readonly DEFAULT_DATA_DIR=/var/lib/tenko
readonly API_PORT_DEFAULT=8443
readonly CLUSTER_PORT_DEFAULT=8444
# The integration listener of client certificates (ADR 0035); its default address in tenko.toml.
readonly INTEGRATION_PORT=8445
# Every role, in the order tenko lists them; outside the Hardened profile the machine is
# prepared for all of them and the node starts with all of them.
readonly ALL_ROLES=controller,dns,dhcp,probe

# ── Options ─────────────────────────────────────────────────────────────────────────────────
OPT_YES=0 OPT_DRY=0 OPT_NO_START=0 OPT_RECONFIGURE=0 OPT_UNINSTALL=0 OPT_PURGE=0
OPT_ROLES="" OPT_MODULES="" OPT_PROFILE="" OPT_HOST="" OPT_DNS_ADDRESS="" OPT_FORWARDERS=""
OPT_DATA_DIR="" OPT_VERSION="" OPT_LANGUAGE="" OPT_ADMIN="" OPT_PASSWORD_STDIN=0
OPT_BINARY="" OPT_TOKEN="" OPT_REPO="" OPT_RELEASE_URL="" OPT_KEK="" OPT_KEEP_STUB=0 OPT_USE_SELF=0
OPT_CHECK=0 OPT_PREPARE=0 OPT_TOKEN_STDIN=0 OPT_SETUP_TOKEN=0 OPT_REPAIR=0 TOKEN_FLAG=0
SET_ROLES=0 SET_MODULES=0 SET_FORWARDERS=0 SET_DNS_ADDRESS=0 SET_ADMIN=0

usage() {
  cat <<'EOF'
Usage: bash install.sh [options]          as root

Answers (asked when --yes is not given; the default is in brackets):
  --profile home|standard|hardened|lab   security profile, asked first [home]. Outside
                                      hardened the machine is prepared for every role (the
                                      drop-ins, the firewall ports, the resolved stub) and the
                                      node starts with every role; under hardened only the
                                      roles of --roles (or the question) are prepared
  --roles controller[,dns][,dhcp][,probe]   the roles the node starts with [every role;
                                      controller,dns under hardened, where it is asked]. Outside
                                      hardened it narrows only the starting set: the machine is
                                      still prepared for every role. The dhcp role needs
                                      [dhcp] listen in tenko.toml, see deploy/README.md,
                                      section "DHCP". The probe role probes an address before
                                      the dhcp role offers it (conflict detection) and runs the
                                      discovery scans; its raw methods need the drop-in
                                      probe.conf (CAP_NET_RAW; ICMP needs nothing). Under
                                      hardened, --reconfigure --roles without it removes it.
                                      A node that has started before keeps its roles in the
                                      store: --reconfigure --roles writes the file and the
                                      drop-ins but cannot change the running set; change it on
                                      the nodes page of the web UI, with `tenko node roles set
                                      <id> --roles ...`, or with PUT /api/v1/nodes/{id}/roles
                                      (docs/cluster.md, section 13)
  --modules all|<list>|wizard         product modules: ipam,dns,dhcp,discovery; wizard leaves
                                      the choice to first-run setup [wizard]
  --host-name <name>                  the name clients use, not an address [hostname -f]
  --dns-address all|<addr>[,<addr>]   where the dns role answers, port 53 unless given [all]
  --forwarders <addr>[,<addr>]|none   send every name outside the zones to these upstream
                                      resolvers (writes [dns.recursion] enabled = false), or
                                      none: the node resolves such names itself from the root
                                      servers, its built-in recursion [none]
  --data-dir <path>                   the data directory, on SSD or NVMe [/var/lib/tenko]. An
                                      existing directory is taken only when it is empty or
                                      already the account's own (owner tenko)
  --version latest|<x.y.z>            the release to install [latest]
  --language en|sv                    default UI language, for --admin [en]
  --admin <name>                      complete first-run setup with this administrator; the
                                      password from --password-stdin or TENKO_ADMIN_PASSWORD.
                                      Without it, setup happens in the browser with the token
  --password-stdin                    read the administrator's password from standard input.
                                      An administrator's password has at least 12 characters
                                      and is not digits only, in every profile (never a PIN);
                                      a shorter or numeric one is refused before installing

The binary:
  --binary <file>                     install this file instead of downloading a release
  --token-stdin                       read the GitHub token for a private repository from
                                      standard input (its first line; with --password-stdin
                                      the password follows on the next line). Without it the
                                      token comes from TENKO_INSTALL_TOKEN or GITHUB_TOKEN
  --token <token>                     deprecated: the token in an argument is visible to every
                                      process on the host; use --token-stdin or the variables
  --repo <owner/name>                 the GitHub repository [linkztream/tenko]
  --release-url <url>                 an https directory URL with SHA256SUMS and the binary,
                                      instead of GitHub (a mirror); plain http only for an
                                      address of this host's loopback interface

Behavior:
  -y, --yes                           unattended: no questions, defaults for what is not given
  --kek auto|sealed|file              the key-encryption key: sealed with systemd-creds, a plain
                                      file, or sealed where that works [auto]
  --keep-resolved-stub                never turn off systemd-resolved's stub listener on port 53
                                      (remembered for later runs)
  --check                             compares an installed machine with what its prepared roles
                                      need (drop-ins, CAP_NET_RAW of the running service,
                                      firewall ports, the resolved stub, the record
                                      prepared-roles); changes nothing, exit 11 when something
                                      is missing. Before installing, use --dry-run
  --prepare                           set up what the prepared roles miss (asked, yes by
                                      default) and nothing else: no download, no configuration
                                      change; restarts the service when its unit changed. With
                                      --roles under hardened: prepare these roles
  --use-self                          with the dns role: point this host's own resolver at Tenko
                                      (127.0.0.1) once the node listens; --uninstall restores
                                      the previous resolver [asked in interactive mode, default no]
  --setup-token                       print the one-time setup token of this node and nothing
                                      else (read as the service account, in a session of its
                                      own); exit 1 when there is none (setup is complete, or
                                      the server has not started)
  --repair                            bring a node that an installer up to 0.0.11 set up to one
                                      version: the unit without the bootstrap binary, the
                                      command line (/opt/tenko/cli/tenko for the group
                                      tenko-cli) and the removal of /usr/local/bin/tenko.
                                      Downloads nothing and changes no configuration or data;
                                      restarts the service when its unit changed; a node in
                                      that shape already is left as it is
  --reconfigure                       change /etc/tenko/tenko.toml by the answers you give: every
                                      other value of the file (listen addresses, [tls], [kek],
                                      [dns.recursion], ...) is carried over; the old file is
                                      kept as tenko.toml.<time>.bak
  --no-start                          everything except enabling and starting the service
  --dry-run                           print every step, change nothing
  --uninstall                         remove the service, the command line and the version
                                      layout; keep data, key, config
  --purge                             with --uninstall: also the data, the key, the configuration,
                                      the service account and the group tenko-cli
  -h, --help                          this text

Exit statuses: 0 done, 1 failure, 2 usage, 3 unsupported host, 4 port taken, 5 download or
checksum, 6 configuration, 7 start, 8 upgrade refused, 9 setup failed, 10 canceled,
11 something missing (--check).
EOF
}

# ── Messages ────────────────────────────────────────────────────────────────────────────────
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RED=$'\e[31m' C_GREEN=$'\e[32m' C_YELLOW=$'\e[33m' C_BLUE=$'\e[36m' C_BOLD=$'\e[1m' C_OFF=$'\e[0m'
else
  C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_BOLD="" C_OFF=""
fi
info() { printf '  %s..%s  %s\n' "$C_BLUE" "$C_OFF" "$*"; }
ok() { printf '  %sok%s  %s\n' "$C_GREEN" "$C_OFF" "$*"; }
warn() { printf '  %s!!%s  %s\n' "$C_YELLOW" "$C_OFF" "$*"; }
err() { printf '  %sxx%s  %s\n' "$C_RED" "$C_OFF" "$*" >&2; }
bold() { printf '%s%s%s\n' "$C_BOLD" "$*" "$C_OFF"; }
die() {
  local code="$1"
  shift
  err "$*"
  exit "$code"
}
have() { command -v "$1" >/dev/null 2>&1; }
# same_file <a> <b>: the same bytes (sha256sum is in coreutils; minimal images lack cmp).
same_file() { [[ "$(sha256sum <"$1")" == "$(sha256sum <"$2")" ]]; }

TMP=""
cleanup() { [[ -n "$TMP" ]] && rm -rf "$TMP"; return 0; }
trap cleanup EXIT
trap 'err "Failed at line ${LINENO}: ${BASH_COMMAND}"; exit "$E_FAIL"' ERR

# ── Dry run: every change goes through run or put ───────────────────────────────────────────
CHANGED=0
# run <command>...: runs the command, or prints it in a dry run.
run() {
  CHANGED=$((CHANGED + 1))
  if ((OPT_DRY)); then
    printf '  [dry-run] %s\n' "$*"
    return 0
  fi
  "$@"
}
# put <file> <mode> <owner:group>: writes standard input to the file through a temporary
# file in the same directory, unless the file already has exactly that content and mode.
# Returns 0 when it wrote (or would write), 1 when nothing changed.
put() {
  local file="$1" mode="$2" owner="$3" tmp
  tmp="$(mktemp "${TMP}/put.XXXXXX")"
  cat >"$tmp"
  if [[ -f "$file" ]] && same_file "$tmp" "$file" &&
    [[ "$(stat -c '%a %U:%G' "$file")" == "${mode#0} ${owner}" ]]; then
    rm -f "$tmp"
    return 1
  fi
  CHANGED=$((CHANGED + 1))
  if ((OPT_DRY)); then
    printf '  [dry-run] write %s (mode %s, %s, %s lines)\n' "$file" "$mode" "$owner" "$(wc -l <"$tmp")"
    rm -f "$tmp"
    return 0
  fi
  install -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$tmp" "${file}.new"
  mv -f "${file}.new" "$file"
  rm -f "$tmp"
  return 0
}

# ── The service account's processes ─────────────────────────────────────────────────────────
# Root executes nothing the account can write (docs/adr/0023-no-root-after-installation.md,
# I1 and I2; docs/adr/0041-installer-clients-as-the-account.md for the calls to the running
# node). Of a process it runs as the account, root reads the exit status and the output
# through `clean`, nothing else. That process gets no hold on root's session: as_tenko starts
# it in a session of its own, with no controlling terminal, /dev/null (or the caller's pipe)
# as standard input, and only PATH, TENKO_SETUP_TOKEN and TENKO_CREDENTIALS of root's
# environment. PATH finds the system tools; TENKO_SETUP_TOKEN is the setup token of `tenko
# setup`; TENKO_CREDENTIALS names a file that TMP never holds, so a client reads no stored
# credentials whatever HOME it gets. Its standard output and error are the caller's, which are
# never the terminal: every caller sends them to a file of TMP or reads them into a variable,
# and prints what it needs through `clean`.

# as_tenko [--cli-group | --stdin] <command>...: runs the command as the service account, in
# a session of its own. With --cli-group the process also holds the group tenko-cli, which
# the account is not a member of: only the command that gives updates/ that group needs it.
# With --stdin it reads the caller's standard input, which must be a pipe, never a terminal.
as_tenko() {
  local runuser_opts=() setpriv_groups=(--init-groups) su_opts=() in=/dev/null
  if [[ "$1" == --cli-group ]]; then
    runuser_opts=(-g tenko -G "$CLI_GROUP") setpriv_groups=(--groups "$CLI_GROUP") su_opts=(-g tenko -G "$CLI_GROUP")
    shift
  elif [[ "$1" == --stdin ]]; then
    [[ ! -t 0 ]] || die "$E_FAIL" "as_tenko --stdin reads a pipe, never a terminal"
    in=/dev/stdin
    shift
  fi
  have setsid || die "$E_HOST" "setsid is missing (the util-linux package)"
  (
    export TENKO_CREDENTIALS="${TMP}/no-credentials"
    # Root's environment stays root's: only these names reach the account's process, and no
    # exported function (main refuses a name that is not a shell name, which bash cannot drop).
    # shellcheck disable=SC2163 # "$name" holds the name whose export goes.
    for name in $(compgen -e); do [[ " PATH TENKO_CREDENTIALS TENKO_SETUP_TOKEN " == *" $name "* ]] || export -n "$name"; done
    # shellcheck disable=SC2046 # One word for each function name.
    export -fn $(compgen -A function)
    if have runuser; then
      setsid -w runuser -u tenko "${runuser_opts[@]}" -- "$@" <"$in"
    elif have setpriv; then
      setsid -w setpriv --reuid=tenko --regid=tenko "${setpriv_groups[@]}" -- "$@" <"$in"
    else
      setsid -w su "${su_opts[@]}" -s /bin/sh tenko -c "$(printf '%q ' "$@")" <"$in"
    fi
  )
}

# clean [<lines>]: standard input reduced to what root prints of an account process's output:
# printable ASCII and newlines only, at most 40 lines (or <lines>) of 400 characters each.
# Control characters, escape sequences and bytes outside ASCII are dropped.
clean() { LC_ALL=C tr -cd '\n[:print:]' | cut -c1-400 | head -n "${1:-40}"; }

# admin_secret_problem <secret>: what is wrong with the first administrator's password, or
# nothing. An administrator's password has at least 12 characters and is not digits only, in
# every profile (an administrator never signs in with a PIN), and no line break or carriage
# return, because `tenko setup` reads it as one line from a pipe. This is checked before anything
# is installed; the server stays the authority for the rest (a breached password, a simple
# pattern) and refuses those at setup. The secret itself is never printed.
readonly ADMIN_MIN_LENGTH=12
admin_secret_problem() {
  if [[ "$1" =~ ^[0-9]+$ ]]; then
    printf "it is digits only: an administrator's password is never a PIN (at least %d characters, not digits only)" "$ADMIN_MIN_LENGTH"
  elif ((${#1} < ADMIN_MIN_LENGTH)); then
    printf "it is too short: an administrator's password has at least %d characters" "$ADMIN_MIN_LENGTH"
  elif [[ "$1" == *[$'\n\r']* ]]; then
    printf "it has a line break or a carriage return: tenko setup reads the password as one line"
  fi
}

# valid_setup_token <text>: the shape of a setup token, four groups of five base32 characters.
valid_setup_token() { [[ "$1" =~ ^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$ ]]; }
valid_fingerprint() { [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }

# read_setup_token: the setup token the running server wrote, read out of its file by the
# account (no binary runs) and kept only in a token's shape; nothing when setup is complete
# or the server has not started on the data directory yet.
read_setup_token() {
  local token
  token="$(as_tenko cat "${DATA_DIR}/setup-token" 2>/dev/null | clean 1 || true)"
  valid_setup_token "$token" && printf '%s' "$token"
  return 0
}

# ca_fingerprint: the SHA-256 fingerprint of the CA root, computed by the account with
# openssl (root parses nothing of the data directory); nothing when it cannot be computed.
ca_fingerprint() {
  local fp
  have openssl || return 0
  fp="$(as_tenko openssl x509 -in "${DATA_DIR}/tls/ca-root.pem" -noout -fingerprint -sha256 2>/dev/null |
    clean 1 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f' || true)"
  valid_fingerprint "$fp" && printf '%s' "$fp"
  return 0
}

# account_pids: the processes of the service account, one pid per line; nothing when the
# account does not exist. Root reads /proc, which the kernel writes.
account_pids() {
  local uid p
  uid="$(id -u tenko 2>/dev/null)" || return 0
  if have pgrep; then
    pgrep -u "$uid" 2>/dev/null || true
    return 0
  fi
  for p in /proc/[0-9]*; do
    [[ "$(awk '/^Uid:/ {print $2; exit}' "${p}/status" 2>/dev/null)" == "$uid" ]] && echo "${p##*/}"
  done
  return 0
}

# wait_account_gone: true once no process of the account runs, waiting up to 15 seconds for
# the processes of a stopped service to end.
wait_account_gone() {
  local _
  for _ in $(seq 1 15); do
    [[ -z "$(account_pids)" ]] && return 0
    sleep 1
  done
  [[ -z "$(account_pids)" ]]
}

# ── Questions ───────────────────────────────────────────────────────────────────────────────
TTY=""
use_whiptail() { [[ -n "$TTY" ]] && have whiptail && [[ -n "${TERM:-}" && "$TERM" != "dumb" ]]; }
canceled() { die "$E_CANCEL" "Canceled; nothing was changed"; }

# ask <var> <question> <default>: one line of text.
ask() {
  local var="$1" q="$2" def="$3" ans=""
  if use_whiptail; then
    ans="$(whiptail --title "Tenko DDI" --inputbox "$q" 12 76 "$def" 3>&1 1>&2 2>&3 <"$TTY")" || canceled
  else
    printf '%s\n  [%s]: ' "$q" "$def" >"$TTY"
    IFS= read -r ans <"$TTY" || canceled
    [[ -z "$ans" ]] && ans="$def"
  fi
  printf -v "$var" '%s' "$ans"
}

# ask_menu <var> <question> <default> <choice> <text> ...: one of the choices.
ask_menu() {
  local var="$1" q="$2" def="$3" ans="" items=() i
  shift 3
  items=("$@")
  if use_whiptail; then
    ans="$(whiptail --title "Tenko DDI" --default-item "$def" --menu "$q" 18 76 8 "${items[@]}" \
      3>&1 1>&2 2>&3 <"$TTY")" || canceled
  else
    printf '%s\n' "$q" >"$TTY"
    for ((i = 0; i < ${#items[@]}; i += 2)); do
      printf '    %-20s %s\n' "${items[i]}" "${items[i + 1]}" >"$TTY"
    done
    printf '  [%s]: ' "$def" >"$TTY"
    IFS= read -r ans <"$TTY" || canceled
    [[ -z "$ans" ]] && ans="$def"
  fi
  printf -v "$var" '%s' "$ans"
}

# ask_yes_no <question> <default yes|no>: true for yes.
ask_yes_no() {
  local q="$1" def="$2" ans="" flags=()
  if ((OPT_YES)); then
    [[ "$def" == "yes" ]]
    return
  fi
  if use_whiptail; then
    [[ "$def" == "no" ]] && flags=(--defaultno)
    whiptail --title "Tenko DDI" "${flags[@]}" --yesno "$q" 14 76 <"$TTY" 2>/dev/null
    return
  fi
  printf '%s\n  [%s]: ' "$q" "$def" >"$TTY"
  IFS= read -r ans <"$TTY" || canceled
  ans="${ans:-$def}"
  [[ "${ans,,}" == y || "${ans,,}" == yes ]]
}

# ask_secret <var> <question> [<check>]: twice, hidden, until both agree and <check> (a
# function that prints what is wrong with the entry, or nothing) has nothing to say.
ask_secret() {
  local var="$1" q="$2" check="${3:-}" a="" b="" problem=""
  while true; do
    if use_whiptail; then
      a="$(whiptail --title "Tenko DDI" --passwordbox "$q" 10 76 3>&1 1>&2 2>&3 <"$TTY")" || canceled
      b="$(whiptail --title "Tenko DDI" --passwordbox "Again, to confirm" 10 76 3>&1 1>&2 2>&3 <"$TTY")" || canceled
    else
      printf '%s: ' "$q" >"$TTY"
      IFS= read -rs a <"$TTY" || canceled
      printf '\nAgain, to confirm: ' >"$TTY"
      IFS= read -rs b <"$TTY" || canceled
      printf '\n' >"$TTY"
    fi
    if [[ -n "$a" && "$a" == "$b" ]]; then
      [[ -z "$check" ]] || problem="$("$check" "$a")"
      if [[ -z "$problem" ]]; then
        printf -v "$var" '%s' "$a"
        return 0
      fi
      printf 'Refused, %s; again.\n' "$problem" >"$TTY"
      continue
    fi
    printf 'The two entries differ or are empty; again.\n' >"$TTY"
  done
}

# ── Validation ──────────────────────────────────────────────────────────────────────────────
valid_ipv4() {
  local ip="$1" o IFS=.
  [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  for o in $ip; do
    [[ "$o" == 0 || "$o" =~ ^[1-9][0-9]*$ ]] && ((o <= 255)) || return 1
  done
}
valid_ipv6() { [[ "$1" =~ ^[0-9A-Fa-f:.]+$ && "$1" == *:*:* && "$1" != *:::* ]]; }
valid_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535)); }
valid_hostname() {
  local label IFS=.
  [[ -n "$1" && ${#1} -le 253 && "$1" != *..* && "$1" != .* && "$1" != *. ]] || return 1
  valid_ipv4 "$1" && return 1
  for label in $1; do
    [[ ${#label} -le 63 && "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] || return 1
  done
}
# valid_roles: controller, then any of dns, dhcp and probe in the order given, each once.
valid_roles() {
  local role list=",$1,"
  [[ "$1" =~ ^controller(,(dns|dhcp|probe)){0,3}$ ]] || return 1
  for role in dns dhcp probe; do
    [[ "${list/,${role},/,}" != *",${role},"* ]] || return 1
  done
  return 0
}
valid_modules() {
  local m IFS=,
  [[ "$1" == "wizard" || "$1" == "all" ]] && return 0
  [[ -n "$1" ]] || return 1
  for m in $1; do
    [[ "$m" == ipam || "$m" == dns || "$m" == dhcp || "$m" == discovery ]] || return 1
  done
}
valid_profile() { [[ "$1" =~ ^(home|standard|hardened|lab)$ ]]; }
valid_language() { [[ "$1" == en || "$1" == sv ]]; }
valid_version() { [[ "$1" == latest || "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; }
valid_admin() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$ ]]; }
valid_kek() { [[ "$1" =~ ^(auto|sealed|file)$ ]]; }
valid_repo() { [[ "$1" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; }
valid_data_dir() {
  [[ "$1" == /* && "$1" != / && "$1" =~ ^[A-Za-z0-9/._-]+$ && "$1" != *..* ]] || return 1
  [[ "$1" != /home/* && "$1" != /root/* && "$1" != /run/* && "$1" != /tmp/* && "$1" != /etc/* && "$1" != /usr/* ]]
}

# url_host <url>: the host of an http or https URL, without user, brackets and port.
url_host() {
  local h="${1#*://}"
  h="${h%%/*}" h="${h%%\?*}" h="${h##*@}"
  if [[ "$h" == \[* ]]; then
    h="${h#[}" h="${h%%]*}"
  else
    h="${h%%:*}"
  fi
  printf '%s' "$h"
}

# loopback_host <host>: an address of this host's loopback interface, or localhost.
loopback_host() { [[ "$1" =~ ^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ || "${1,,}" == ::1 || "${1,,}" == localhost ]]; }

# valid_url <url>: https, or http to a loopback address (a test server on this host) and
# nowhere else: a release file is run as root, so it travels authenticated or not at all.
valid_url() {
  [[ "$1" =~ ^https://[^/]+ ]] && return 0
  [[ "$1" =~ ^http://[^/]+ ]] && loopback_host "$(url_host "$1")"
}

# url_proto <url>: the value of curl's --proto for a URL valid_url admitted: https, and
# plain http only when the URL itself is http (loopback). Every curl call also carries
# --proto-redir '=https', so no redirect leaves TLS.
url_proto() { if [[ "$1" == http://* ]]; then printf '=http,https'; else printf '=https'; fi; }

# check_data_dir: an existing data directory is taken only when it is empty (it becomes the
# account's, 0711) or already the account's own (owner tenko, mode 0711 or 0700, kept).
# Anything else is refused with the reason: root changes the owner of nothing that holds
# files, and follows no link into a directory the account can write.
check_data_dir() {
  local owner mode
  [[ -L "$DATA_DIR" ]] && die "$E_USAGE" "--data-dir ${DATA_DIR} is a symbolic link; give the directory itself"
  [[ -e "$DATA_DIR" ]] || return 0
  [[ -d "$DATA_DIR" ]] || die "$E_USAGE" "--data-dir ${DATA_DIR} exists and is not a directory"
  owner="$(stat -c %U "$DATA_DIR")" mode="$(stat -c %a "$DATA_DIR")"
  [[ "$owner" == tenko && ("$mode" == 711 || "$mode" == 700) ]] && return 0
  [[ -z "$(ls -A "$DATA_DIR" 2>/dev/null)" ]] && return 0
  die "$E_USAGE" "--data-dir ${DATA_DIR} exists, is not empty, and is not the account's data directory (owner ${owner}, mode ${mode}; a data directory is owned by tenko with mode 0711, 0700 before this installer). Give an empty directory or another path. A data directory of an earlier Tenko installation is taken as it is once its owner and mode are set, as root, before this script runs: chown tenko:tenko ${DATA_DIR} && chmod 0711 ${DATA_DIR}"
}

# dns_listen <answer>: the [dns] listen entries as TOML strings, comma separated, or fails.
# "all" is every address of the host; an address without a port gets 53.
dns_listen() {
  local a host port out=() IFS=,
  if [[ "$1" == all ]]; then
    printf '"0.0.0.0:53", "[::]:53"'
    return 0
  fi
  [[ -n "$1" ]] || return 1
  for a in $1; do
    a="${a// /}"
    if [[ "$a" =~ ^\[([^]]+)\](:([0-9]+))?$ ]]; then
      host="${BASH_REMATCH[1]}" port="${BASH_REMATCH[3]:-53}"
      valid_ipv6 "$host" && valid_port "$port" || return 1
      out+=("\"[${host}]:${port}\"")
    elif valid_ipv6 "$a"; then
      out+=("\"[${a}]:53\"")
    else
      host="${a%%:*}" port=53
      [[ "$a" == *:* ]] && port="${a#*:}"
      valid_ipv4 "$host" && valid_port "$port" || return 1
      out+=("\"${host}:${port}\"")
    fi
  done
  local joined
  printf -v joined '%s, ' "${out[@]}"
  printf '%s' "${joined%, }"
}

# forwarder_list <answer>: the [dns] forwarders as TOML strings, comma separated ("none": empty).
forwarder_list() {
  local a out=() IFS=,
  [[ "$1" == none || -z "$1" ]] && return 0
  for a in $1; do
    a="${a// /}"
    if valid_ipv4 "${a%%:*}" && { [[ "$a" != *:* ]] || valid_port "${a#*:}"; }; then
      out+=("\"${a}\"")
    elif valid_ipv6 "$a"; then
      out+=("\"${a}\"")
    else
      return 1
    fi
  done
  local joined
  printf -v joined '%s, ' "${out[@]}"
  printf '%s' "${joined%, }"
}

# ── Reading and editing a kept tenko.toml ───────────────────────────────────────────────────
# --reconfigure changes the file the operator has, not a new one: these helpers read a key and
# replace, insert or drop one, and leave every other line (and its comments) as it is. awk
# only reads text here; nothing in the file is run. A header is a line that starts with `[`
# outside a multi-line value; `depth` follows the brackets of such a value.
TOML_LIB="$(
  cat <<'TOML_LIB_END'
function strip(line,    out, i, c, q) {
  out = ""; q = ""
  for (i = 1; i <= length(line); i++) {
    c = substr(line, i, 1)
    if (q != "") {
      out = out c
      if (c == "\\" && q == "\"") { i++; out = out substr(line, i, 1) } else if (c == q) q = ""
      continue
    }
    if (c == "\"" || c == "\047") { q = c; out = out c; continue }
    if (c == "#") break
    out = out c
  }
  return out
}
function delta(text,    o, c) {
  gsub(/"[^"]*"/, "", text); gsub("\047[^\047]*\047", "", text)
  o = gsub(/\[/, "", text); c = gsub(/\]/, "", text)
  return o - c
}
function is_header(s) { return s ~ /^[ \t]*\[/ }
function header_name(s) {
  sub(/^[ \t]*\[+/, "", s); sub(/\][ \t]*\]?[ \t]*$/, "", s); gsub(/[ \t]/, "", s)
  return s
}
function is_key(s, key) { return match(s, "^[ \t]*" key "[ \t]*=") }
function value_of(s) { s = substr(s, index(s, "=") + 1); sub(/^[ \t]+/, "", s); return s }
TOML_LIB_END
)
"
# toml_get <file> <section> <key>: the value of the key, comments removed and a multi-line
# array on one line; nothing when the key is absent. The section "" is the top level.
toml_get() {
  T_SEC="$2" T_KEY="$3" awk "${TOML_LIB}"'
BEGIN { sec = ENVIRON["T_SEC"]; key = ENVIRON["T_KEY"]; cur = ""; depth = 0; capture = 0; v = "" }
{
  s = strip($0)
  if (depth > 0) {
    depth += delta(s)
    if (capture) { v = v " " s; if (depth <= 0) { print v; exit } }
    next
  }
  if (is_header(s)) { cur = header_name(s); next }
  if (cur == sec && is_key(s, key)) {
    v = value_of(s); depth = delta(v)
    if (depth <= 0) { print v; exit }
    capture = 1
    next
  }
  if (index(s, "=") > 0) { depth = delta(value_of(s)); if (depth < 0) depth = 0 }
}' "$1"
}

# toml_set <section> <key> <value>, standard input to standard output: the key set to the
# value (TOML text), in place when it exists (a multi-line array included), else added at the
# end of the section, and the section added at the end of the file when it is missing. An
# empty value drops the key.
toml_set() {
  T_SEC="$1" T_KEY="$2" T_VAL="$3" awk "${TOML_LIB}"'
BEGIN { sec = ENVIRON["T_SEC"]; key = ENVIRON["T_KEY"]; val = ENVIRON["T_VAL"]
        cur = ""; depth = 0; skip = 0; done = 0; nheld = 0; seen = (sec == "") }
function flush(    i) { for (i = 1; i <= nheld; i++) print held[i]; nheld = 0 }
function leave() { if (!done && cur == sec && val != "") { print key " = " val; done = 1 } }
{
  s = strip($0)
  if (depth > 0) {
    depth += delta(s)
    if (!skip) print $0
    if (depth <= 0) skip = 0
    next
  }
  if (s ~ /^[ \t]*$/) { held[++nheld] = $0; next }
  if (is_header(s)) {
    if (cur == sec) leave()
    cur = header_name(s)
    if (cur == sec) seen = 1
    flush(); print $0; next
  }
  if (!done && cur == sec && is_key(s, key)) {
    depth = delta(value_of(s)); if (depth < 0) depth = 0
    skip = (depth > 0); done = 1
    flush()
    if (val != "") print key " = " val
    next
  }
  if (index(s, "=") > 0) { depth = delta(value_of(s)); if (depth < 0) depth = 0 }
  flush(); print $0
}
END {
  if (cur == sec) leave()
  flush()
  if (!done && !seen && val != "") { print ""; print "[" sec "]"; print key " = " val }
}'
}

# toml_sections <file>: the section names in file order, once each; "(top level)" first when
# the file has keys before its first header.
toml_sections() {
  awk "${TOML_LIB}"'
BEGIN { depth = 0; top = 0 }
{
  s = strip($0)
  if (depth > 0) { depth += delta(s); next }
  if (is_header(s)) { n = header_name(s); if (!(n in seen)) { seen[n] = 1; print n }; seen_header = 1; next }
  if (index(s, "=") > 0) {
    if (!seen_header && !top) { top = 1; print "(top level)" }
    depth = delta(value_of(s)); if (depth < 0) depth = 0
  }
}' "$1"
}

# toml_section_text <file> <section>: the lines of the section and of its sub-tables, comments
# removed (to look for a setting such as mode = "direct").
toml_section_text() {
  T_SEC="$2" awk "${TOML_LIB}"'
BEGIN { sec = ENVIRON["T_SEC"]; cur = ""; depth = 0 }
{
  s = strip($0)
  if (depth == 0 && is_header(s)) { cur = header_name(s); next }
  if (cur == sec || index(cur, sec ".") == 1) print s
  if (depth > 0) depth += delta(s)
  else if (index(s, "=") > 0) { depth = delta(value_of(s)); if (depth < 0) depth = 0 }
}' "$1"
}

# toml_strings: the quoted strings of a value on standard input, unquoted, one per line.
toml_strings() { grep -oE '"([^"\\]|\\.)*"' | sed 's/^"//; s/"$//' || true; }

# dns_binds_wildcard <answer>: the answer makes the dns role listen on every address.
dns_binds_wildcard() { dns_listen "$1" | grep -E '"(0\.0\.0\.0|\[::\]):' >/dev/null; }

# listen_answer <[dns] listen value>: the --dns-address answer that gives the same listen.
listen_answer() {
  local list
  list="$(toml_strings <<<"$1" | paste -sd, -)"
  if [[ "$list" == "0.0.0.0:53,[::]:53" ]]; then list=all; fi
  printf '%s' "$list"
}

# primary_ipv4: the address of the interface with the default route.
primary_ipv4() {
  have ip || return 0
  ip -4 -o route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1
}

# primary_ipv6: the global address of the interface with the default IPv6 route, or nothing
# (no IPv6 route, or only a link-local address).
primary_ipv6() {
  local addr
  have ip || return 0
  addr="$(ip -6 -o route get 2001:db8::1 2>/dev/null | sed -n 's/.* src \([0-9A-Fa-f:]*\).*/\1/p' | head -n 1)"
  [[ -n "$addr" && "${addr,,}" != fe80:* && "${addr,,}" != ::1 ]] && valid_ipv6 "$addr" && printf '%s' "$addr"
  return 0
}

# ── Versions ────────────────────────────────────────────────────────────────────────────────
# version_of <binary>: the version the binary reports.
version_of() { "$1" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' | head -n 1; }

# Anything smaller is not the Tenko binary (the release asset is several MiB).
readonly MIN_BINARY_BYTES=1048576

# check_binary <file> <name>: dies with the reason when the file cannot be the Tenko binary:
# too small (a script, an empty or partial download), not an ELF x86_64 executable, or one
# that does not run (the first two lines of what it printed are shown).
check_binary() {
  local f="$1" name="$2" size kind first out rc=0
  size="$(stat -c %s "$f")"
  if ((size == 0)); then
    die "$E_DOWNLOAD" "${name} is empty (0 bytes), not the Tenko binary"
  elif ((size < MIN_BINARY_BYTES)); then
    first="$(head -c 80 "$f" | head -n 1 | tr -cd '[:print:]')"
    die "$E_DOWNLOAD" "${name} is ${size} bytes, far too small for the Tenko binary (several MiB); it is not the binary${first:+ (it starts with: ${first})}. Pass the release file tenko-<version>-linux-x86_64"
  fi
  if have file; then
    kind="$(file -b "$f" 2>/dev/null || true)"
    if [[ "$kind" != *"ELF 64-bit LSB"* || "$kind" != *"x86-64"* ]]; then
      die "$E_DOWNLOAD" "${name} is not an ELF x86_64 executable (file says: ${kind:-nothing}); a static x86_64 Linux binary is needed"
    fi
  fi
  out="$("$f" --version 2>&1)" || rc=$?
  if ((rc != 0)); then
    die "$E_DOWNLOAD" "${name} does not run here (exit ${rc}): $(printf '%s\n' "$out" | head -n 2 | tr '\n' ' ')"
  fi
}

# version_cmp <a> <b>: prints -1, 0 or 1 (SemVer precedence: a pre-release ranks below its
# release; pre-release identifiers compare in version order).
version_cmp() {
  local a="$1" b="$2" ca cb pa="" pb="" first
  ca="${a%%-*}" cb="${b%%-*}"
  [[ "$a" == *-* ]] && pa="${a#*-}"
  [[ "$b" == *-* ]] && pb="${b#*-}"
  if [[ "$ca" != "$cb" ]]; then
    first="$(printf '%s\n%s\n' "$ca" "$cb" | sort -t. -k1,1n -k2,2n -k3,3n | head -n 1)"
    [[ "$first" == "$ca" ]] && echo -1 || echo 1
    return
  fi
  if [[ "$pa" == "$pb" ]]; then echo 0; return; fi
  [[ -z "$pa" ]] && { echo 1; return; }
  [[ -z "$pb" ]] && { echo -1; return; }
  first="$(printf '%s\n%s\n' "$pa" "$pb" | sort -V | head -n 1)"
  [[ "$first" == "$pa" ]] && echo -1 || echo 1
}

# ── GitHub releases ─────────────────────────────────────────────────────────────────────────
# The token goes to curl on standard input (-H @-): it is in no argument list. curl does not
# send it on to the storage host that an asset download redirects to. TENKO_GITHUB_API
# points the calls at a test server (https, or http on a loopback address). Every call
# restricts the protocol of the request (url_proto) and of every redirect to https.
GITHUB_API="${TENKO_GITHUB_API:-https://api.github.com}"
gh_api() {
  printf 'Authorization: Bearer %s\n' "$OPT_TOKEN" |
    curl -fsSL --proto "$(url_proto "$GITHUB_API")" --proto-redir '=https' --retry 2 --connect-timeout 10 \
      -H @- -H 'Accept: application/vnd.github+json' "${GITHUB_API}/repos/${OPT_REPO}/$1"
}
gh_asset() {
  printf 'Authorization: Bearer %s\n' "$OPT_TOKEN" |
    curl -fsSL --proto "$(url_proto "$GITHUB_API")" --proto-redir '=https' --retry 3 --retry-delay 2 \
      --connect-timeout 10 -H @- -H 'Accept: application/octet-stream' \
      -o "$2" "${GITHUB_API}/repos/${OPT_REPO}/releases/assets/$1"
}
fetch() {
  curl -fsSL --proto "$(url_proto "$1")" --proto-redir '=https' --retry 3 --retry-delay 2 \
    --connect-timeout 10 -o "$2" "$1"
}

# release_tag: the tag_name of the release JSON on standard input.
release_tag() {
  if have jq; then
    jq -r '.tag_name // empty'
  else
    grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n 1 | sed -E 's/.*"([^"]*)"$/\1/'
  fi
}

# release_asset_id <name>: the id of the asset of that name in the release JSON on standard
# input. Without jq the asset API URLs and the names are read in document order: each asset
# object has its "url" (…/releases/assets/<id>) before its "name".
release_asset_id() {
  if have jq; then
    jq -r --arg n "$1" '.assets[]? | select(.name == $n) | .id' | head -n 1
    return
  fi
  grep -oE '"url"[[:space:]]*:[[:space:]]*"https://api\.github\.com/repos/[^"]+/releases/assets/[0-9]+"|"name"[[:space:]]*:[[:space:]]*"[^"]*"' |
    awk -v want="$1" '
      /^"url"/ { n = split($0, p, "/"); id = p[n]; gsub(/[^0-9]/, "", id); next }
      /^"name"/ {
        if (id != "") {
          v = $0; sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", v); sub(/"$/, "", v)
          if (v == want) { print id; exit }
          id = ""
        }
      }'
}

# sums_version: the version of the Linux binary that the SHA256SUMS on standard input lists.
sums_version() {
  grep -oE '[[:space:]]\*?tenko-[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?-linux-x86_64$' |
    head -n 1 | sed -E 's/^[[:space:]]\*?tenko-//; s/-linux-x86_64$//'
}

# get_binary: sets NEW_BIN (a verified executable in TMP) and NEW_VERSION.
get_binary() {
  local want="$OPT_VERSION" name sums json tag id_bin id_sums base
  if [[ -n "$OPT_BINARY" ]]; then
    [[ -f "$OPT_BINARY" ]] || die "$E_USAGE" "--binary: no such file: ${OPT_BINARY}"
    NEW_BIN="${TMP}/tenko"
    cp "$OPT_BINARY" "$NEW_BIN"
    chmod 0755 "$NEW_BIN"
    check_binary "$NEW_BIN" "$OPT_BINARY"
    NEW_VERSION="$(version_of "$NEW_BIN" || true)"
    [[ -n "$NEW_VERSION" ]] || die "$E_DOWNLOAD" "${OPT_BINARY} reports no version ($("$NEW_BIN" --version 2>&1 | head -n 2 | tr '\n' ' '))"
    if [[ "$want" != latest && "$want" != "$NEW_VERSION" ]]; then
      die "$E_USAGE" "--binary is version ${NEW_VERSION}, not the --version ${want}"
    fi
    ok "Binary ${OPT_BINARY}: version ${NEW_VERSION} (local file, not verified against SHA256SUMS)"
    return 0
  fi
  have curl || die "$E_HOST" "curl is missing; install it, or pass --binary <file>"
  sums="${TMP}/SHA256SUMS"
  if [[ -n "$OPT_RELEASE_URL" ]]; then
    base="${OPT_RELEASE_URL%/}"
    info "Reading ${base}/SHA256SUMS"
    fetch "${base}/SHA256SUMS" "$sums" || die "$E_DOWNLOAD" "Could not download ${base}/SHA256SUMS"
    [[ "$want" == latest ]] && want="$(sums_version <"$sums")"
    [[ -n "$want" ]] || die "$E_DOWNLOAD" "SHA256SUMS at ${base} lists no tenko-<version>-linux-x86_64"
    name="tenko-${want}-linux-x86_64"
    info "Downloading ${name}"
    fetch "${base}/${name}" "${TMP}/${name}" || die "$E_DOWNLOAD" "Could not download ${base}/${name}"
  elif [[ -n "$OPT_TOKEN" ]]; then
    info "Looking up the release ${want} of ${OPT_REPO} (GitHub API, with the token)"
    if [[ "$want" == latest ]]; then
      json="$(gh_api releases/latest)" || die "$E_DOWNLOAD" "No latest release of ${OPT_REPO} (or the token cannot read it)"
    else
      json="$(gh_api "releases/tags/v${want}")" || die "$E_DOWNLOAD" "No release v${want} of ${OPT_REPO} (or the token cannot read it)"
    fi
    tag="$(release_tag <<<"$json")"
    want="${tag#v}"
    valid_version "$want" || die "$E_DOWNLOAD" "The release has no usable tag: '${tag}'"
    name="tenko-${want}-linux-x86_64"
    id_sums="$(release_asset_id SHA256SUMS <<<"$json")"
    id_bin="$(release_asset_id "$name" <<<"$json")"
    [[ -n "$id_sums" && -n "$id_bin" ]] || die "$E_DOWNLOAD" "Release ${tag} has no ${name} or no SHA256SUMS"
    info "Downloading ${name}"
    gh_asset "$id_sums" "$sums" || die "$E_DOWNLOAD" "Could not download SHA256SUMS of ${tag}"
    gh_asset "$id_bin" "${TMP}/${name}" || die "$E_DOWNLOAD" "Could not download ${name}"
  else
    base="https://github.com/${OPT_REPO}/releases"
    if [[ "$want" == latest ]]; then
      info "Looking up the latest release of ${OPT_REPO}"
      fetch "${base}/latest/download/SHA256SUMS" "$sums" ||
        die "$E_DOWNLOAD" "Could not download ${base}/latest/download/SHA256SUMS. A private repository needs --token (or GITHUB_TOKEN); or pass --binary <file>"
      want="$(sums_version <"$sums")"
      [[ -n "$want" ]] || die "$E_DOWNLOAD" "The latest SHA256SUMS lists no tenko-<version>-linux-x86_64"
    fi
    name="tenko-${want}-linux-x86_64"
    info "Downloading ${name}"
    fetch "${base}/download/v${want}/SHA256SUMS" "$sums" ||
      die "$E_DOWNLOAD" "Could not download SHA256SUMS of v${want}. A private repository needs --token (or GITHUB_TOKEN); or pass --binary <file>"
    fetch "${base}/download/v${want}/${name}" "${TMP}/${name}" || die "$E_DOWNLOAD" "Could not download ${name}"
  fi
  # The binary is kept only when its SHA-256 is the one SHA256SUMS lists for its name.
  if ! (cd "$TMP" && grep -E "[[:space:]]\*?${name//./\\.}\$" SHA256SUMS | sha256sum --check --strict --quiet >/dev/null 2>&1); then
    rm -f "${TMP:?}/${name}"
    die "$E_DOWNLOAD" "${name} does not match SHA256SUMS (or is not listed there); nothing was installed"
  fi
  NEW_BIN="${TMP}/tenko"
  mv "${TMP}/${name}" "$NEW_BIN"
  chmod 0755 "$NEW_BIN"
  check_binary "$NEW_BIN" "$name"
  NEW_VERSION="$(version_of "$NEW_BIN" || true)"
  [[ "$NEW_VERSION" == "$want" ]] || die "$E_DOWNLOAD" "${name} reports version '${NEW_VERSION}', not ${want}"
  ok "Downloaded ${name}, SHA-256 verified against SHA256SUMS"
}

# ── State of this host ──────────────────────────────────────────────────────────────────────
SYSTEMD=0 SYSTEMD_VERSION=0 IN_CONTAINER=""
detect_host() {
  local arch os_id="" os_version="" pretty=""
  arch="$(uname -m)"
  [[ "$arch" == x86_64 ]] ||
    die "$E_HOST" "This is ${arch}; Tenko releases ship a binary for x86_64 Linux only (build from source for other architectures)"
  if [[ -r /etc/os-release ]]; then
    os_id="$(. /etc/os-release && echo "${ID:-}")"
    os_version="$(. /etc/os-release && echo "${VERSION_ID:-}")"
    pretty="$(. /etc/os-release && echo "${PRETTY_NAME:-}")"
  fi
  case "${os_id}:${os_version%%.*}" in
  debian:12 | ubuntu:24 | rhel:9 | rocky:9 | almalinux:9 | centos:9 | ol:9) ok "${pretty:-$os_id $os_version}" ;;
  *) warn "Written for Debian 12, Ubuntu 24.04 and RHEL 9 compatibles; this is ${pretty:-unknown}, continuing" ;;
  esac
  if [[ -d /run/systemd/system ]] && have systemctl; then
    SYSTEMD=1
    SYSTEMD_VERSION="$(systemctl --version 2>/dev/null | awk 'NR == 1 {print $2}' | grep -oE '^[0-9]+' || echo 0)"
  fi
  if have systemd-detect-virt; then
    IN_CONTAINER="$(systemd-detect-virt -c 2>/dev/null || true)"
    [[ "$IN_CONTAINER" == none ]] && IN_CONTAINER=""
  fi
  if ((SYSTEMD)); then
    if ((SYSTEMD_VERSION >= 250)); then
      ok "systemd ${SYSTEMD_VERSION}${IN_CONTAINER:+, in a container (${IN_CONTAINER})}"
    else
      warn "systemd ${SYSTEMD_VERSION} is older than 250: no encrypted credentials, so the key-encryption key is a plain file; unit options newer than this systemd are ignored with a warning"
    fi
  elif ((OPT_NO_START)); then
    warn "systemd is not running here; with --no-start the unit is installed but not started"
  elif ((!OPT_UNINSTALL)); then
    die "$E_HOST" "systemd is not running here (PID 1 is $(ps -o comm= -p 1 2>/dev/null || echo unknown)); use a host with systemd, the container image (deploy/README.md, Containers), or --no-start"
  fi
}

# is_old_bootstrap: OLD_BIN is the bootstrap binary an installer up to 0.0.11 put there for
# this node, which --repair and an upgrade remove: a regular file (not a link) that root
# owns, that reports itself as tenko, and that the start-up step of this node's unit runs. A
# file an operator put there for another reason stays. A drop-in of the operator's that runs
# it too (a `systemctl edit` of an older procedure) stops the run with its name instead: the
# start would fail once the file is gone.
is_old_bootstrap() {
  local dropin strict="${1:-}"
  [[ -f "$OLD_BIN" && ! -L "$OLD_BIN" && "$(stat -c %U "$OLD_BIN")" == root ]] || return 1
  "$OLD_BIN" --version 2>/dev/null | head -n 1 | grep -E '^tenko [0-9]+\.[0-9]+\.[0-9]+' >/dev/null || return 1
  [[ -f "$UNIT" ]] && grep -qF "ExecStartPre=${OLD_BIN} upgrade layout" "$UNIT" || return 1
  [[ -n "$strict" ]] || return 0
  for dropin in "$DROPIN_DIR"/*.conf; do
    [[ -f "$dropin" ]] && grep -qF "$OLD_BIN" "$dropin" &&
      die "$E_FAIL" "${dropin} runs ${OLD_BIN}, which this installer removes: delete that line from the drop-in (systemctl edit tenko) and run this script again"
  done
  return 0
}

# Installed state, read before anything changes.
OLD_VERSION="" OLD_RUNNING="" HAVE_CONFIG=0 KEK_MODE="" ACTIVE=0 OLD_BOOTSTRAP=0
detect_installed() {
  local current
  if is_old_bootstrap strict; then
    OLD_BOOTSTRAP=1
    OLD_VERSION="$(version_of "$OLD_BIN" || true)"
  fi
  [[ -f "$CONFIG" ]] && HAVE_CONFIG=1
  if [[ -L "${DATA_DIR}/updates/current" ]]; then
    current="$(readlink "${DATA_DIR}/updates/current")"
    current="${current##*/}"
    valid_version "$current" && OLD_RUNNING="$current"
  fi
  # The running version is the newer of an old installer's bootstrap binary and the layout's
  # `current` (an update installed from the web UI moves only `current`).
  if [[ -n "$OLD_RUNNING" && -n "$OLD_VERSION" && "$(version_cmp "$OLD_RUNNING" "$OLD_VERSION")" == 1 ]]; then
    OLD_VERSION="$OLD_RUNNING"
  elif [[ -z "$OLD_VERSION" ]]; then
    OLD_VERSION="$OLD_RUNNING"
  fi
  if [[ -f "$KEK_CRED" ]]; then
    KEK_MODE=sealed
  elif [[ -f "$KEK_FILE" ]]; then
    KEK_MODE="file"
  elif [[ -d "${DATA_DIR}/store" ]]; then
    # An installation made by hand without the credential (its lines commented out in the
    # unit): the [kek] section of tenko.toml decides, by default with key generations in
    # <data_dir>/kek. Kept as it is.
    KEK_MODE=config
  fi
  if ((SYSTEMD)) && systemctl is-active --quiet tenko 2>/dev/null; then ACTIVE=1; fi
}

# ── Answers ─────────────────────────────────────────────────────────────────────────────────
DATA_DIR="" ROLES="" MODULES="" PROFILE="" HOST_NAME="" DNS_ADDRESS="" FORWARDERS=""
LANGUAGE="" ADMIN="" PASSWORD="" API_PORT="$API_PORT_DEFAULT" USE_SELF=0 USE_SELF_DONE=0 STUB_OFF=0
CLUSTER_PORT="$CLUSTER_PORT_DEFAULT"
# PREPARE_ROLES: the roles the machine is prepared for (every role outside Hardened).
# ROLES_DEFAULTED: the starting set was not chosen (no --roles, no question), so a port
# conflict leaves a role out of it instead of stopping the install.
PREPARE_ROLES="" ROLES_DEFAULTED=0 ROLES_CHOSEN=0 REC_PROFILE="" REC_ROLES=""

# in_set <role> <comma list>: the role is in the list.
in_set() { [[ ",$2," == *",$1,"* ]]; }

# canonical_roles <comma list>...: the roles of the lists, once each, in the order tenko lists
# them, with controller first (the installer installs controllers only).
canonical_roles() {
  local role all out=controller
  all="$(IFS=,; echo "$*")"
  for role in dns dhcp probe; do
    in_set "$role" "$all" && out+=",${role}"
  done
  printf '%s' "$out"
}

# read_record: the profile and the roles of the record of the last run (REC_PROFILE,
# REC_ROLES), nothing when there is none. Only text is read; nothing in it is run.
read_record() {
  REC_PROFILE="" REC_ROLES=""
  [[ -f "$PREP_RECORD" ]] || return 0
  local v
  v="$(sed -n 's/^[[:space:]]*profile[[:space:]]*=[[:space:]]*//p' "$PREP_RECORD" | tail -n 1 | tr -d '[:space:]')"
  if valid_profile "$v"; then REC_PROFILE="$v"; fi
  v="$(sed -n 's/^[[:space:]]*roles[[:space:]]*=[[:space:]]*//p' "$PREP_RECORD" | tail -n 1 | tr -d '[:space:]')"
  if [[ -n "$v" ]]; then REC_ROLES="$(canonical_roles "$v")"; fi
  return 0
}

# prepare_roles: what the machine is prepared for. Outside Hardened every role. Under
# Hardened the roles named by --roles (or the question), else the recorded ones and the
# file's, so that a rerun takes nothing away.
prepare_roles() {
  if [[ "$PROFILE" != hardened ]]; then
    PREPARE_ROLES="$ALL_ROLES"
  elif ((SET_ROLES || ROLES_CHOSEN)); then
    PREPARE_ROLES="$(canonical_roles "$ROLES")"
  else
    PREPARE_ROLES="$(canonical_roles "$REC_ROLES" "$ROLES")"
  fi
}

check_or_die() {
  local fn="$1" value="$2" what="$3"
  "$fn" "$value" || die "$E_USAGE" "${what}: invalid value '${value}'"
}

# What the configuration on the host says, as answers (FILE_VAL, only for the keys it sets
# to a usable value): roles, modules, profile, host, dns (the --dns-address form), fwd (the
# --forwarders form), recursion_off ([dns.recursion] enabled = false) and data_dir.
declare -A FILE_VAL=()
read_config_values() {
  local v cfg="${1:-$CONFIG}"
  FILE_VAL=()
  [[ -f "$cfg" ]] || return 0
  v="$(toml_get "$cfg" "" roles | toml_strings | head -n 1)"
  if valid_roles "$v"; then FILE_VAL[roles]="$v"; fi
  v="$(toml_get "$cfg" "" modules | toml_strings | paste -sd, -)"
  if [[ -n "$v" ]] && valid_modules "$v"; then FILE_VAL[modules]="$v"; fi
  v="$(toml_get "$cfg" profile name | toml_strings | head -n 1)"
  if valid_profile "$v"; then FILE_VAL[profile]="$v"; fi
  v="$(toml_get "$cfg" tls host_name | toml_strings | head -n 1)"
  if valid_hostname "$v"; then FILE_VAL[host]="$v"; fi
  v="$(toml_get "$cfg" "" data_dir | toml_strings | head -n 1)"
  if valid_data_dir "$v"; then FILE_VAL[data_dir]="$v"; fi
  v="$(listen_answer "$(toml_get "$cfg" dns listen)")"
  if [[ -n "$v" ]] && dns_listen "$v" >/dev/null; then FILE_VAL[dns]="$v"; fi
  v="$(toml_get "$cfg" dns forwarders)"
  if [[ -n "$v" ]]; then
    v="$(toml_strings <<<"$v" | paste -sd, -)"
    v="${v:-none}"
    if forwarder_list "$v" >/dev/null; then FILE_VAL[fwd]="$v"; fi
  fi
  if [[ "$(toml_get "$cfg" dns.recursion enabled)" =~ ^false[[:space:]]*$ ]]; then FILE_VAL[recursion_off]=1; fi
  v="$(toml_get "$cfg" server listen | toml_strings | head -n 1)"
  v="${v##*:}"
  if valid_port "$v"; then API_PORT="$v"; fi
  v="$(toml_get "$cfg" cluster listen | toml_strings | head -n 1)"
  v="${v##*:}"
  if valid_port "$v"; then CLUSTER_PORT="$v"; fi
  return 0
}

# seed_from_config: a kept configuration names the host name and the roles the unit serves
# (the probe drop-in follows them, as do the port checks and the closing lines). With
# --reconfigure every answer not given as a flag starts from the file, so that the questions
# offer the file's values and nothing is reset to a default.
seed_from_config() {
  read_config_values "${1:-$CONFIG}"
  ((HAVE_CONFIG)) || return 0
  [[ -z "$OPT_HOST" && -n "${FILE_VAL[host]:-}" ]] && HOST_NAME="${FILE_VAL[host]}"
  if ((!OPT_RECONFIGURE)); then
    [[ -n "${FILE_VAL[roles]:-}" ]] && ROLES="${FILE_VAL[roles]}"
    # The profile decides what the machine is prepared for: the one of the last run's
    # record, else the file's.
    [[ -z "$OPT_PROFILE" ]] && PROFILE="${REC_PROFILE:-${FILE_VAL[profile]:-$PROFILE}}"
    [[ -n "${FILE_VAL[dns]:-}" ]] && DNS_ADDRESS="${FILE_VAL[dns]}"
    return 0
  fi
  [[ -z "$OPT_ROLES" && -n "${FILE_VAL[roles]:-}" ]] && ROLES="${FILE_VAL[roles]}"
  [[ -z "$OPT_MODULES" && -n "${FILE_VAL[modules]:-}" ]] && MODULES="${FILE_VAL[modules]}"
  [[ -z "$OPT_PROFILE" && -n "${FILE_VAL[profile]:-}" ]] && PROFILE="${FILE_VAL[profile]}"
  ((!SET_DNS_ADDRESS)) && [[ -n "${FILE_VAL[dns]:-}" ]] && DNS_ADDRESS="${FILE_VAL[dns]}"
  ((!SET_FORWARDERS)) && [[ -n "${FILE_VAL[fwd]:-}" ]] && FORWARDERS="${FILE_VAL[fwd]}"
  return 0
}

# ask_forwarders: the forwarders question. Its default is what the node does today: on a kept
# file the file's list only while [dns.recursion] is off, else none (a list the file names
# beside the recursion is shown, not offered). An answer applies, like the flag, only when it
# differs from that default, so that Enter never changes how the node resolves.
ask_forwarders() {
  local before="$FORWARDERS" offered="$FORWARDERS" note=""
  if ((HAVE_CONFIG)) && [[ -z "${FILE_VAL[recursion_off]:-}" ]]; then
    offered=none
    [[ "$before" == none ]] ||
      note=" ${CONFIG} lists ${before}, which get no query while the recursion runs (a view whose resolution is forward excepted); type them to send every such name to them."
  fi
  while true; do
    ask FORWARDERS "Names outside your zones: none to resolve them on this node from the root servers (its built-in recursion), or a list of upstream resolvers that get every such name.${note}" "$offered"
    forwarder_list "$FORWARDERS" >/dev/null && break
    printf 'Not a resolver list: %s\n' "$FORWARDERS" >"$TTY"
  done
  if ((HAVE_CONFIG)) && [[ "$(forwarder_list "$FORWARDERS")" == "$(forwarder_list "$offered")" ]]; then
    FORWARDERS="$before"
  else
    SET_FORWARDERS=1
  fi
}

# answers: the defaults, the flags, and in interactive mode the questions.
answers() {
  local default_host
  default_host="$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo tenko)"
  valid_hostname "$default_host" || default_host="$(hostname 2>/dev/null || echo tenko)"
  ROLES="$OPT_ROLES"
  MODULES="${OPT_MODULES:-wizard}"
  PROFILE="${OPT_PROFILE:-home}"
  HOST_NAME="${OPT_HOST:-$default_host}"
  DNS_ADDRESS="${OPT_DNS_ADDRESS:-all}"
  FORWARDERS="${OPT_FORWARDERS:-none}"
  read_record
  seed_from_config "$CONFIG"
  LANGUAGE="${OPT_LANGUAGE:-en}"
  ADMIN="$OPT_ADMIN"

  local write_config=1
  ((HAVE_CONFIG && !OPT_RECONFIGURE)) && write_config=0

  # The profile first: it decides whether the roles are asked at all.
  if ((!OPT_YES && write_config)); then
    while true; do
      [[ -n "$OPT_PROFILE" ]] || ask_menu PROFILE "Security profile (docs/SECURITY-PROFILES.md)" "$PROFILE" \
        home "One box runs all roles, sane defaults" \
        standard "A business network, the default for organizations" \
        hardened "Regulated environments; prepares only the roles you choose" \
        lab "Permissive, for testing and training"
      valid_profile "$PROFILE" && break
      OPT_PROFILE=""
    done
  fi
  check_or_die valid_profile "$PROFILE" --profile
  # The roles the node starts with: under Hardened the question (the machine is prepared for
  # these only); otherwise every role, trimmed later on the Nodes page.
  if [[ -z "$ROLES" ]]; then
    ROLES_DEFAULTED=1
    if [[ "$PROFILE" == hardened ]]; then ROLES=controller,dns; else ROLES="$ALL_ROLES"; fi
  fi
  if ((!OPT_YES && write_config)) && [[ "$PROFILE" == hardened ]]; then
    while true; do
      if ((!SET_ROLES)); then
        # WP7.5: the two choices with the dhcp role.
        ask_menu ROLES "Roles of this node (the Hardened profile prepares the machine for these only)" "$ROLES" \
          controller "API, web UI, store and IPAM" \
          controller,dns "The same, and DNS on port 53" \
          controller,dhcp "The same, and DHCP on UDP port 67 (no DNS)" \
          controller,dns,dhcp "The same, and DNS on port 53 and DHCP on UDP port 67"
      fi
      valid_roles "$ROLES" && break
      printf 'Not a choice: %s\n' "$ROLES" >"$TTY"
      SET_ROLES=0
    done
    # The probe role goes with any choice of the menu, so it is its own question; the
    # default follows the dhcp role, whose conflict detection needs it.
    if ((!SET_ROLES)) && [[ "$ROLES" != *probe* ]]; then
      local probe_default=no
      [[ "$ROLES" == *dhcp* ]] && probe_default=yes
      if ask_yes_no "Also run the probe role on this node?

The probe role probes an address before the dhcp role offers it (conflict detection, on by default with the dhcp role) and runs the discovery scans. It needs CAP_NET_RAW for ARP and the raw scan methods, which the installer grants with the drop-in probe.conf; ICMP works without it." "$probe_default"; then
        ROLES+=",probe"
      fi
    fi
    # The roles are an answer now: under Hardened they name what is prepared.
    ROLES_CHOSEN=1 ROLES_DEFAULTED=0
  fi
  check_or_die valid_roles "$ROLES" --roles
  prepare_roles
  if [[ "$PROFILE" != hardened ]] && ((write_config)); then
    if ((SET_ROLES)); then
      info "Profile ${PROFILE}: the machine is prepared for every role; --roles ${ROLES} is the set the node starts with, and the Nodes page switches on the others"
    elif ((!HAVE_CONFIG)); then
      info "Profile ${PROFILE}: the machine is prepared for every role and the node starts with all of them; trim the set on the Nodes page of the web UI"
    fi
  fi

  if ((!OPT_YES && write_config)); then
    while true; do
      [[ -n "$OPT_MODULES" ]] || ask MODULES "Product modules: wizard (first-run setup asks), all, or a list of ipam,dns,dhcp,discovery" "$MODULES"
      valid_modules "$MODULES" && break
      printf 'Not a module list: %s\n' "$MODULES" >"$TTY"
      OPT_MODULES=""
    done
    while true; do
      [[ -n "$OPT_HOST" ]] || ask HOST_NAME "Host name clients use for this node (the TLS name and the passkey ID; not an address)" "$HOST_NAME"
      valid_hostname "$HOST_NAME" && break
      printf 'Not a host name: %s\n' "$HOST_NAME" >"$TTY"
      OPT_HOST=""
    done
    # The dns role's settings when the machine is prepared for it, so that the role finds them
    # when it is switched on later.
    if in_set dns "$PREPARE_ROLES"; then
      while true; do
        ((SET_DNS_ADDRESS)) || ask DNS_ADDRESS "Addresses the dns role answers on: all, or a list such as 192.0.2.53,2001:db8::53" "$DNS_ADDRESS"
        dns_listen "$DNS_ADDRESS" >/dev/null && break
        printf 'Not an address list: %s\n' "$DNS_ADDRESS" >"$TTY"
        SET_DNS_ADDRESS=0
      done
      ((SET_FORWARDERS)) || ask_forwarders
      if ((!OPT_USE_SELF)) && [[ "$ROLES" == *dns* ]] && dns_listen "$DNS_ADDRESS" | grep -E '"(0\.0\.0\.0|127\.0\.0\.1):53"' >/dev/null; then
        ask_yes_no "Use Tenko as this host's own resolver (127.0.0.1)?

Names the host looks up then go through Tenko: your zones first, then the rest as Tenko resolves it (its own recursion, or the forwarders you gave). --uninstall puts the previous resolver back. Choose no to leave the host's resolver as it is." no &&
          OPT_USE_SELF=1
      fi
    fi
    while true; do
      [[ -n "$OPT_DATA_DIR" ]] || ask DATA_DIR "Data directory (on SSD or NVMe)" "$DATA_DIR"
      valid_data_dir "$DATA_DIR" && break
      printf 'Not a usable data directory: %s\n' "$DATA_DIR" >"$TTY"
      OPT_DATA_DIR=""
    done
  fi

  check_or_die valid_modules "$MODULES" --modules
  check_or_die valid_hostname "$HOST_NAME" --host-name
  check_or_die valid_language "$LANGUAGE" --language
  dns_listen "$DNS_ADDRESS" >/dev/null || die "$E_USAGE" "--dns-address: invalid value '${DNS_ADDRESS}'"
  forwarder_list "$FORWARDERS" >/dev/null || die "$E_USAGE" "--forwarders: invalid value '${FORWARDERS}'"
  check_or_die valid_data_dir "$DATA_DIR" --data-dir
  USE_SELF="$OPT_USE_SELF"
  ((USE_SELF)) && check_use_self "$write_config"

  if ((!write_config)) && { ((SET_ROLES || SET_MODULES || SET_FORWARDERS || SET_DNS_ADDRESS)) ||
    [[ -n "$OPT_PROFILE" || -n "$OPT_HOST" || -n "$OPT_DATA_DIR" ]]; }; then
    warn "${CONFIG} exists and is kept; the configuration flags apply with --reconfigure"
  fi
}

# warn_roles_in_store: --reconfigure --roles on a node that has started before. The roles of a
# node are in the store since its first start (docs/cluster.md, section 13); the file's roles
# seeded them once and change nothing now. The file and the drop-ins follow the new roles,
# so that a change made in the web UI works at the restart.
warn_roles_in_store() {
  ((HAVE_CONFIG && OPT_RECONFIGURE)) || return 0
  [[ -d "${DATA_DIR}/store" ]] || return 0
  ((SET_ROLES)) || [[ "$ROLES" != "${FILE_VAL[roles]:-$ROLES}" ]] || return 0
  warn "--roles ${ROLES} is written to ${CONFIG}, but this node has started before and keeps its roles in the store, so the running set does not change; change it on the nodes page of the web UI, with tenko node roles set <id> --roles ${ROLES}, or with PUT /api/v1/nodes/{id}/roles (docs/cluster.md, section 13); the drop-ins for the new roles are put in place now, so the change works at the restart"
  return 0
}

# check_use_self <1 when the configuration is written now>: --use-self needs the dns role,
# answering on 127.0.0.1 port 53 (a resolver address has no port). A kept configuration is
# read for both; a [dns] section without a listen line answers on every address.
check_use_self() {
  local listen
  if (($1)); then
    [[ "$ROLES" == *dns* ]] || die "$E_USAGE" "--use-self needs the dns role (--roles controller,dns)"
    listen="$(dns_listen "$DNS_ADDRESS")"
  else
    grep -qE '^roles = ".*dns' "$CONFIG" ||
      die "$E_USAGE" "--use-self needs the dns role, and ${CONFIG} does not list it (--reconfigure --roles controller,dns)"
    listen="$(awk '/^\[dns\]/ {f = 1; next} /^\[/ {f = 0} f && /^listen/' "$CONFIG")"
    [[ -n "$listen" ]] || listen='"0.0.0.0:53"'
  fi
  grep -qE '"(0\.0\.0\.0|127\.0\.0\.1):53"' <<<"$listen" ||
    die "$E_USAGE" "--use-self needs the dns role to answer on 127.0.0.1 port 53: --dns-address all, or a list with 127.0.0.1"
}

# setup_answers: first-run setup now (an administrator) or in the browser.
setup_answers() {
  ((OPT_NO_START)) && return 0
  if ((!OPT_YES)) && [[ -z "$ADMIN" ]] && ((!HAVE_CONFIG)); then
    ask ADMIN "First administrator for setup now (empty: complete setup in the browser with the setup token)" ""
  fi
  [[ -z "$ADMIN" ]] && return 0
  check_or_die valid_admin "$ADMIN" --admin
  check_or_die valid_language "$LANGUAGE" --language
  if ((!OPT_YES)) && ((!SET_ADMIN)) && [[ -z "$OPT_LANGUAGE" ]]; then
    ask_menu LANGUAGE "Default language of the web UI" "$LANGUAGE" en English sv Svenska
    check_or_die valid_language "$LANGUAGE" --language
  fi
  if [[ -z "$PASSWORD" ]]; then
    if ((OPT_YES)) || [[ -z "$TTY" ]]; then
      die "$E_USAGE" "--admin needs the password: --password-stdin or TENKO_ADMIN_PASSWORD"
    fi
    ask_secret PASSWORD "Password of ${ADMIN} (at least ${ADMIN_MIN_LENGTH} characters, not digits only; an administrator never signs in with a PIN)" admin_secret_problem
  fi
}

# ── Steps ───────────────────────────────────────────────────────────────────────────────────
step_ports() {
  local holder line
  if ((ACTIVE)); then
    # The node holds its own ports. Only the stub of systemd-resolved can still be in the way,
    # when --reconfigure moves the dns role to every address.
    if ((HAVE_CONFIG && OPT_RECONFIGURE)) && [[ "$ROLES" == *dns* ]] && resolved_stub_holds_53; then
      step_resolved_stub
    fi
    return 0
  fi
  have ss || {
    warn "ss (iproute2) is missing; the ports are not checked before the start"
    return 0
  }
  if line="$(ss -Hltnp "sport = :${API_PORT}" 2>/dev/null | head -n 1)" && [[ -n "$line" ]]; then
    holder="$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | sed 's/users:(("//' || true)"
    die "$E_PORT" "Port ${API_PORT}/tcp is taken by ${holder:-another program}; stop it first"
  fi
  # WP7.5: the dhcp role binds UDP 67. Another DHCP server (dnsmasq, isc-dhcp-server, Kea)
  # on every address of the host holds the port against any address the role would use, so
  # that stops the install; one bound to a single address (a hypervisor's bridge) only
  # conflicts when [dhcp] listen names that address, so it is a warning.
  if [[ "$ROLES" == *dhcp* ]]; then
    local listen67 local67 dhcp_other=""
    listen67="$(ss -Hlnup 'sport = :67' 2>/dev/null)" || true
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      holder="$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | sed 's/users:(("//' || true)"
      local67="$(awk '{for (i = 1; i <= NF; i++) if ($i ~ /:67$/) {print $i; exit}}' <<<"$line")"
      if [[ "$local67" == 0.0.0.0:67 || "$local67" == '*:67' || "$local67" == '[::]:67' ]]; then
        dhcp_other="${holder:-unknown}"
      else
        warn "${holder:-A program} holds UDP ${local67}; the dhcp role must not listen on that address"
      fi
    done <<<"$listen67"
    if [[ -n "$dhcp_other" ]] && ((ROLES_DEFAULTED)); then
      leave_out dhcp "port 67/udp is taken by ${dhcp_other} on every address (another DHCP server)"
    elif [[ -n "$dhcp_other" ]]; then
      die "$E_PORT" "Port 67/udp is taken by ${dhcp_other} on every address, another DHCP server (dnsmasq, isc-dhcp-server, kea-dhcp4 or a hypervisor's DHCP service); stop and disable it first"
    fi
  fi
  [[ "$ROLES" == *dns* ]] || return 0
  local listen53 stub=0 other=""
  listen53="$(ss -Hlnup 'sport = :53' 2>/dev/null; ss -Hlntp 'sport = :53' 2>/dev/null)" || true
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    holder="$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | sed 's/users:(("//' || true)"
    if [[ "$holder" == systemd-resolve* ]]; then
      stub=1
    else
      other="${holder:-unknown}"
    fi
  done <<<"$listen53"
  if [[ -n "$other" ]] && ((ROLES_DEFAULTED)); then
    leave_out dns "port 53 is taken by ${other}"
    return 0
  elif [[ -n "$other" ]]; then
    die "$E_PORT" "Port 53 is taken by ${other}; stop it or narrow it to other addresses, or give the dns role other addresses with --dns-address"
  fi
  ((stub)) || return 0
  step_resolved_stub
}

# leave_out <role> <why>: a role of the default starting set whose port is taken does not
# start; the machine stays prepared for it, and the Nodes page switches it on once the port
# is free.
leave_out() {
  local role="$1" r out=""
  for r in ${ROLES//,/ }; do
    [[ "$r" == "$role" ]] || out+="${out:+,}${r}"
  done
  ROLES="$out"
  warn "The ${role} role is left out of the roles this node starts with: $2. The machine is still prepared for it; switch it on from the Nodes page once the port is free"
}

# resolved_stub_holds_53: systemd-resolved listens on port 53 (its stub, 127.0.0.53).
resolved_stub_holds_53() {
  have ss || return 1
  { ss -Hlnup 'sport = :53' 2>/dev/null; ss -Hlntp 'sport = :53' 2>/dev/null; } |
    grep 'users:(("systemd-resolve' >/dev/null
}

# step_resolved_stub: the stub of systemd-resolved holds 127.0.0.53:53. The dns role may listen
# on other addresses; on every address it needs the stub off, which is asked and done here
# unless --keep-resolved-stub forbids it (exit 4, before the configuration is written).
step_resolved_stub() {
  if ! dns_binds_wildcard "$DNS_ADDRESS"; then
    ok "systemd-resolved holds 127.0.0.53:53 only; the dns role answers on ${DNS_ADDRESS}"
    return 0
  fi
  if keep_stub; then
    die "$E_PORT" "systemd-resolved's stub listener holds 127.0.0.53:53 and --keep-resolved-stub was given, but the dns role would listen on every address (${DNS_ADDRESS}); give it this host's addresses: --dns-address <addr>[,<addr>], or [dns] listen in ${CONFIG}"
  fi
  if ! ask_yes_no "systemd-resolved listens on 127.0.0.53:53, which the dns role on every address (0.0.0.0:53) needs.

Turn its stub listener off (DNSStubListener=no in ${RESOLVED_DROPIN}) and point /etc/resolv.conf at the upstream list, so that name resolution on this host keeps working?" yes; then
    die "$E_PORT" "Port 53 is held by systemd-resolved; run again with --dns-address <this host's addresses>, or allow the change"
  fi
  resolved_stub_off
}

# keep_stub: --keep-resolved-stub, given now or at an earlier run (the state file remembers it).
keep_stub() { ((OPT_KEEP_STUB)) || [[ "$(state_get keep_resolved_stub)" == 1 ]]; }

# resolved_stub_off: turns systemd-resolved's stub listener off and points /etc/resolv.conf at
# the upstream list; --uninstall puts both back.
resolved_stub_off() {
  info "Turning off systemd-resolved's stub listener"
  run install -d -m 0755 /etc/systemd/resolved.conf.d
  printf '# Written by the Tenko installer: the dns role of Tenko answers on port 53.\n[Resolve]\nDNSStubListener=no\n' |
    put "$RESOLVED_DROPIN" 0644 root:root || true
  local target
  target="$(readlink /etc/resolv.conf 2>/dev/null || true)"
  if [[ "$target" == *stub-resolv.conf ]]; then
    state_set resolv_conf_link "$target"
    run ln -sfn /run/systemd/resolve/resolv.conf /etc/resolv.conf
  fi
  state_set resolved_stub_off 1
  STUB_OFF=1
  run systemctl restart systemd-resolved
  ok "systemd-resolved no longer listens on port 53; /etc/resolv.conf lists the upstream resolvers"
}

# state_set <key> <value>: a line of the installer's state file (what to undo at --uninstall).
state_set() {
  local tmp
  ((OPT_DRY)) && return 0
  # An existing directory is not touched: the account tenko owns its group once step_dirs ran.
  [[ -d "$ETC" ]] || install -d -m 0750 -o root -g root "$ETC"
  tmp="$(mktemp "${TMP}/state.XXXXXX")"
  [[ -f "$STATE_FILE" ]] && grep -v "^${1}=" "$STATE_FILE" >"$tmp" || true
  printf '%s=%s\n' "$1" "$2" >>"$tmp"
  install -m 0600 -o root -g root "$tmp" "$STATE_FILE"
}
state_get() {
  [[ -f "$STATE_FILE" ]] || return 0
  sed -n "s/^${1}=//p" "$STATE_FILE" | tail -n 1
}

# resolved_manages: systemd-resolved runs and /etc/resolv.conf is one of its files, so the
# host's lookups follow resolved's settings.
resolved_manages() {
  local target
  ((SYSTEMD)) && systemctl is-active --quiet systemd-resolved 2>/dev/null || return 1
  target="$(readlink -f "$RESOLV_CONF" 2>/dev/null || true)"
  [[ "$target" == /run/systemd/resolve/* || "$target" == /usr/lib/systemd/resolv.conf ]]
}

# node_listens_dns: something accepts a TCP connection on 127.0.0.1:53. A query would prove
# more, but the node answers a name it does not serve only once a root server or an upstream
# has, so the listener is what can be checked at once.
node_listens_dns() {
  have timeout || return 0
  for _ in 1 2 3 4 5; do
    timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/53' 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

# resolved_dropin: the drop-in of systemd-resolved: the stub listener off where the installer
# turned it off, and Tenko as the DNS server for every name (the routing domain ~.).
resolved_dropin() {
  printf '# Written by the Tenko installer.\n[Resolve]\n'
  if ((STUB_OFF)) || [[ "$(state_get resolved_stub_off)" == 1 ]]; then
    printf '# The dns role of Tenko answers on port 53.\nDNSStubListener=no\n'
  fi
  if (($1)); then
    printf '# --use-self: this host resolves through Tenko (127.0.0.1), which resolves a name it does\n# not serve itself or through its forwarders. `install.sh --uninstall` removes this.\nDNS=127.0.0.1\nDomains=~.\n'
  fi
}

# write_resolv_conf: standard input becomes /etc/resolv.conf, written in place (it can be a
# bind mount in a container, which a rename cannot replace); a symbolic link is removed first.
write_resolv_conf() {
  local tmp
  tmp="$(mktemp "${TMP}/resolv.XXXXXX")"
  cat >"$tmp"
  CHANGED=$((CHANGED + 1))
  if ((OPT_DRY)); then
    printf '  [dry-run] write %s (mode 0644, root:root, %s lines)\n' "$RESOLV_CONF" "$(wc -l <"$tmp")"
    rm -f "$tmp"
    return 0
  fi
  [[ -L "$RESOLV_CONF" ]] && rm -f "$RESOLV_CONF"
  cat "$tmp" >"$RESOLV_CONF"
  chmod 0644 "$RESOLV_CONF"
  rm -f "$tmp"
}

# step_use_self: with --use-self, the host's resolver becomes 127.0.0.1, after the node listens.
# systemd-resolved: DNS= in the installer's drop-in. Otherwise /etc/resolv.conf, whose
# previous state is kept for --uninstall. Both are recorded in the installer's state file.
step_use_self() {
  ((USE_SELF)) || return 0
  if ((OPT_NO_START)); then
    warn "--use-self: the node is not started (--no-start), so the host's resolver is not changed; run the installer again with --use-self once it runs"
    return 0
  fi
  if ((!OPT_DRY)) && ! node_listens_dns; then
    warn "--use-self: nothing listens on 127.0.0.1:53, so the host's resolver is not changed (see journalctl -u tenko)"
    return 0
  fi
  if resolved_manages; then
    [[ -d /etc/systemd/resolved.conf.d ]] || run install -d -m 0755 /etc/systemd/resolved.conf.d
    if resolved_dropin 1 | put "$RESOLVED_DROPIN" 0644 root:root; then
      info "Pointing the host at Tenko through systemd-resolved (DNS=127.0.0.1)"
      state_set use_self resolved
      run systemctl restart systemd-resolved
    fi
    ok "The host resolves through Tenko: DNS=127.0.0.1 in ${RESOLVED_DROPIN}"
  elif grep -qF "$RESOLV_MARK" "$RESOLV_CONF" 2>/dev/null; then
    ok "${RESOLV_CONF} points at Tenko already"
  else
    local link="" kept
    kept="$(grep -E '^(search|domain|options)[[:space:]]' "$RESOLV_CONF" 2>/dev/null || true)"
    if [[ -L "$RESOLV_CONF" ]]; then
      link="$(readlink "$RESOLV_CONF")"
      state_set use_self_resolv_link "$link"
    elif [[ -f "$RESOLV_CONF" ]]; then
      [[ -d "$ETC" ]] || run install -d -m 0750 -o root -g root "$ETC"
      run cp -p "$RESOLV_CONF" "${ETC}/resolv.conf.before"
      state_set use_self_resolv_backup "${ETC}/resolv.conf.before"
    fi
    state_set use_self resolv_conf
    info "Pointing ${RESOLV_CONF} at Tenko"
    {
      printf '%s: this host resolves through Tenko; install.sh --uninstall restores the previous file.\nnameserver 127.0.0.1\n' "$RESOLV_MARK"
      [[ -z "$kept" ]] || printf '%s\n' "$kept"
    } | write_resolv_conf
    ok "The host resolves through Tenko: ${RESOLV_CONF} lists 127.0.0.1 only"
  fi
  USE_SELF_DONE=1
  return 0
}

# restore_host_resolver: undoes step_use_self (before the service stops, so that the host
# never points at a node that is gone).
restore_host_resolver() {
  local mode link backup
  mode="$(state_get use_self)"
  [[ -n "$mode" ]] || return 0
  case "$mode" in
  resolved)
    if [[ "$(state_get resolved_stub_off)" == 1 ]]; then
      STUB_OFF=1
      resolved_dropin 0 | put "$RESOLVED_DROPIN" 0644 root:root || true
    else
      run rm -f "$RESOLVED_DROPIN"
    fi
    ((SYSTEMD)) && run systemctl restart systemd-resolved
    ;;
  resolv_conf)
    if grep -qF "$RESOLV_MARK" "$RESOLV_CONF" 2>/dev/null; then
      link="$(state_get use_self_resolv_link)"
      backup="$(state_get use_self_resolv_backup)"
      if [[ -n "$link" ]]; then
        run ln -sfn "$link" "$RESOLV_CONF"
      elif [[ -n "$backup" && -f "$backup" ]]; then
        write_resolv_conf <"$backup"
        run rm -f "$backup"
      fi
    else
      warn "${RESOLV_CONF} was changed since --use-self; left as it is"
    fi
    ;;
  esac
  ok "The host's resolver is back as it was before --use-self"
}

step_account() {
  if id -u tenko >/dev/null 2>&1; then
    ok "Service account tenko exists"
    return 0
  fi
  have useradd || die "$E_HOST" "useradd is missing (the passwd or shadow-utils package)"
  local nologin=/usr/sbin/nologin
  [[ -x "$nologin" ]] || nologin=/sbin/nologin
  run useradd --system --home-dir "$DATA_DIR" --no-create-home --shell "$nologin" tenko
  ok "Created the service account tenko"
}

step_dirs() {
  if [[ ! -d "$ETC" ]] || [[ "$(stat -c '%a %U:%G' "$ETC")" != "750 root:tenko" ]]; then
    run install -d -m 0750 -o root -g tenko "$ETC"
  fi
  # check_data_dir admitted the directory: absent, empty, or the account's own already.
  # Mode 0711: the members of tenko-cli pass through it to updates/ (step_cli).
  if [[ ! -d "$DATA_DIR" ]]; then
    run install -d -m 0711 -o tenko -g tenko "$DATA_DIR"
    ok "Created the data directory ${DATA_DIR}"
  elif [[ "$(stat -c %U "$DATA_DIR")" != tenko ]]; then
    run chown tenko:tenko "$DATA_DIR"
    run chmod 0711 "$DATA_DIR"
    ok "Took the empty directory ${DATA_DIR} as the data directory (owner tenko, mode 0711)"
  fi
  [[ -d "$LOG_DIR" ]] || run install -d -m 0750 -o tenko -g tenko "$LOG_DIR"
}

# stage_for_account: the account runs NEW_BIN itself, root's verified copy in TMP, which root
# owns and the account may pass but not list (0711): the account runs a file it cannot
# change, and root runs nothing the account can write. It proves that the account can run the
# copy, so that a TMP the account cannot reach stops here, not in a wait for the node.
stage_for_account() {
  chmod 0711 "$TMP"
  as_tenko test -x "$NEW_BIN" || die "$E_HOST" "The account tenko cannot run ${NEW_BIN}: a directory above ${TMP} is closed to it, or its file system is mounted noexec. Choose another temporary directory with TMPDIR, for example: TMPDIR=/var/tmp bash install.sh ..."
}

# step_layout: the account copies NEW_BIN into its layout, <data_dir>/updates/<version>/, and
# points `current` at it when it is newer (tenko upgrade layout from NEW_BIN). The unit
# starts what `current` names; root writes nothing under the data directory.
step_layout() {
  local rc=0
  CHANGED=$((CHANGED + 1))
  if ((OPT_DRY)); then
    printf '  [dry-run] %s upgrade layout --data-dir %s (as tenko)\n' "$NEW_BIN" "$DATA_DIR"
    return 0
  fi
  as_tenko "$NEW_BIN" upgrade layout --data-dir "$DATA_DIR" >"${TMP}/layout.out" 2>&1 || rc=$?
  if ((rc != 0)); then
    clean 20 <"${TMP}/layout.out" | sed 's/^/      /' >&2
    die "$E_FAIL" "tenko upgrade layout failed as the account (exit ${rc})"
  fi
  ok "Tenko ${NEW_VERSION} is in the version layout: $(clean 1 <"${TMP}/layout.out")"
}

# step_binary: the account proves first that it can run NEW_BIN (stage_for_account), before
# anything changes the service: the upgrade's stop, the layout, the unit, the start.
step_binary() {
  ((OPT_DRY)) || stage_for_account
  if [[ -z "$OLD_VERSION" ]]; then
    step_layout
    return 0
  fi
  case "$(version_cmp "$NEW_VERSION" "$OLD_VERSION")" in
  0)
    if [[ "$OLD_RUNNING" == "$NEW_VERSION" ]]; then
      ok "Tenko ${NEW_VERSION} is installed already"
    else
      step_layout
    fi
    ;;
  1) step_upgrade ;;
  *)
    ok "Tenko ${OLD_VERSION} is installed, newer than ${NEW_VERSION}; the binary is kept (a downgrade is a rollback: docs/upgrades.md, section 7.6)"
    ;;
  esac
}

UPGRADED=0
step_upgrade() {
  local rc=0 was_active="$ACTIVE"
  info "Upgrading ${OLD_VERSION} to ${NEW_VERSION}"
  if ((was_active)); then
    run systemctl stop tenko
  fi
  if [[ -d "${DATA_DIR}/store" ]]; then
    info "Checking the data directory with ${NEW_VERSION} (tenko upgrade check, a dry run on a copy)"
    if ((OPT_DRY)); then
      printf '  [dry-run] %s upgrade check --config %s --data-dir %s (as tenko)\n' "$NEW_BIN" "$CONFIG" "$DATA_DIR"
    else
      # The account's report lands in a file of root's and is shown through the filter.
      as_tenko "$NEW_BIN" upgrade check --config "$CONFIG" --data-dir "$DATA_DIR" \
        >"${TMP}/check.out" 2>&1 || rc=$?
      clean 60 <"${TMP}/check.out" | sed 's/^/      /'
      if ((rc != 0 && rc != 10)); then
        ((was_active)) && systemctl start tenko || true
        die "$E_UPGRADE" "tenko upgrade check refused the data directory (exit ${rc}); ${OLD_VERSION} keeps running and nothing was changed. See docs/upgrades.md, section 5.3"
      fi
      if ((rc == 10)); then
        ok "The data directory needs a migration, and its dry run passed"
      else
        ok "The data directory needs no migration"
      fi
    fi
  fi
  step_layout
  UPGRADED=1
}

# ── The command line of the node (ADR 0023 item 3) ──────────────────────────────────────────
# profile_text: /etc/profile.d/tenko-cli.sh, which puts the command line on the PATH of the
# login shells of the members of tenko-cli, never root's: an account outside the group, an
# administrator included, carries no PATH into a plain `su` that leads to the layout.
profile_text() {
  cat <<PROFILE_END
# Written by the Tenko installer: the command line of Tenko on this node, for the members of
# the group ${CLI_GROUP} (docs/upgrades.md, section 9.2). Never on root's PATH (ADR 0023).
if [ "\$(id -u)" -ne 0 ] && id -Gn | tr ' ' '\n' | grep -qx ${CLI_GROUP}; then
  case ":\${PATH}:" in
  *":${CLI_DIR}:"*) ;;
  *) PATH="\${PATH}:${CLI_DIR}" && export PATH ;;
  esac
fi
PROFILE_END
}

# root_command_text: /usr/local/sbin/tenko, root's command for the local stop of the dns and
# dhcp roles (docs/cluster.md, section 13.6; ADR 0040). It knows six fixed word pairs, runs
# root's own tools by absolute path or a fixed PATH, reads and writes only
# /etc/tenko/local-stop under its lock (root's 0600, so no other account can hold it), and
# never executes a file of the layout as root: any other call by another account runs the
# command line as that account.
root_command_text() {
  cat <<'ROOT_COMMAND_END'
#!/bin/sh -p
# Written by the Tenko installer: root's command for the local stop of the dns and dhcp roles
# of this machine (docs/cluster.md, section 13.6). Any other call runs the command line.
caller_path=$PATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin && export PATH
role='' verb='' new='' said='' t='' w=''
case "$#/${1-}/${2-}" in
2/dns/shutdown | 2/dns/start | 2/dns/restart | 2/dhcp/shutdown | 2/dhcp/start | 2/dhcp/restart) role=$1 verb=$2 ;;
esac
fail() { printf '%s\n' "tenko${role:+ $role $verb}: $2" >&2; exit "$1"; }
uid=$(/usr/bin/id -u) && [ "$uid" = "$(/usr/bin/id -ru)" ] || fail 2 "run it as root or as one account, not with a mixed user id"
if [ "$uid" != 0 ]; then
  [ -n "$role" ] || [ -x /opt/tenko/cli/tenko ] || fail 2 "the command line is for the members of the group tenko-cli"
  [ -n "$role" ] || PATH=$caller_path exec /opt/tenko/cli/tenko "$@"
  fail 2 "[node.local_stop.privilege] run it as root: sudo /usr/local/sbin/tenko $role $verb"
fi
[ -n "$role" ] || fail 2 "as root this command only stops, starts and restarts the dns or dhcp role of this machine (tenko dns shutdown); run every other command from an account in tenko-cli, or with the client on your workstation"
f=/etc/tenko/local-stop
[ "$(find "${f%/*}" -maxdepth 0 ! -perm /022)" = "${f%/*}" ] && [ ! -L /etc/tenko/.local-stop-lock ] || fail 1 "[node.local_stop.write] group or others may write /etc/tenko, or its lock is a link; remove /etc/tenko/.local-stop-lock if it is one and run the installer again, which repairs the directory; nothing changed"
umask 077 && command exec 9>/etc/tenko/.local-stop-lock && flock 9 || fail 1 "[node.local_stop.write] /etc/tenko/.local-stop-lock could not be locked; nothing changed"
if [ ! -e "$f" ] && [ ! -L "$f" ]; then now=''
elif [ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] && [ "$(wc -c <"$f")" -le 4096 ] && [ "$(find "$f" ! -perm /022)" = "$f" ] && ! grep -qvx -e dns -e dhcp "$f"; then now=$(sort -u "$f")
else now='dhcp dns'; printf '%s\n' "tenko: $f cannot be trusted, so the service keeps both dns and dhcp off; \"start\" of a role rewrites it" >&2; fi
case " $(echo $now) " in *" $role "*) stopped=already ;; *) stopped=not ;; esac
scopes='' && [ "$role" = dns ] || scopes="if the node has the DHCP role, every active scope then serves clients again: before that, untick Serve clients in the web UI, on the Settings tab of each scope that must not"
case $verb/$stopped in
start/not) echo "$role: not stopped on this machine; nothing changed (a service that started before a stop was lifted still keeps the role off: systemctl restart tenko applies it)."; exit 0 ;;
shutdown/already) echo "$role: already stopped on this machine; nothing changed (a service that started before the stop still runs the role: systemctl restart tenko applies it).${scopes:+ \"/usr/local/sbin/tenko $role start\" lifts the stop; $scopes.}"; exit 0 ;;
restart/already) fail 2 "[node.local_stop.stopped] the $role role is stopped on this machine; \"/usr/local/sbin/tenko $role start\" lifts the stop and starts it" ;;
shutdown/not) new="$now $role" && said="stopped on this machine; nothing the controllers store or send starts it again, and \"/usr/local/sbin/tenko $role start\" lifts the stop; ${scopes:+$scopes; }" ;;
start/already) new=$(printf '%s\n' $now | grep -vx "$role") ; said="the local stop is lifted (still stopped: $(echo ${new:-none})); the role runs if the node's role set has it (the Nodes page); " ;;
esac
if [ "$verb" != restart ]; then
  if [ -z "$new" ]; then rm -f "$f"; else t=$(mktemp /etc/tenko/.local-stop.XXXXXX) && chmod 0644 "$t" && printf '%s\n' $new | sort -u >"$t" && sync "$t" && mv -fT "$t" "$f"; fi ||
    { [ -z "$t" ] || rm -f "$t"; fail 1 "[node.local_stop.write] $f could not be written; nothing changed"; }
fi
while state=$(/usr/bin/systemctl show -p ActiveState --value tenko.service) || fail 1 "[node.local_stop.manager] ${said:+the stop is written; }the state of the service could not be read; systemctl status tenko shows whether it runs (journalctl -u tenko)"; [ "$state" = activating ]; do [ -n "$w" ] || echo "$role: the service is starting; waiting for its start to end before the restart"; w=1; sleep 1; done
case $state in active | reloading | refreshing) ;; *)
  [ "$verb" != restart ] || fail 2 "the service is not running; start it with: systemctl start tenko"
  echo "$role: ${said}the service is not running, so this applies at its next start."; exit 0 ;;
esac
out=$(/usr/bin/systemctl try-restart tenko.service 2>&1) || fail 1 "[node.local_stop.manager] ${said:+the stop is written; }the service did not restart: $out; systemctl status tenko shows whether it runs (journalctl -u tenko)"
echo "$role: ${said}the service restarted."
ROOT_COMMAND_END
}

# step_cli: one version on the node. The group tenko-cli; the data directory passable (0711);
# its updates/ open to that group alone (group tenko-cli, 0750: the gate); the versions that
# `current` and `previous` name open below the gate (0755, for a running version older than
# this installer, which does not open them itself); the link /opt/tenko/cli/tenko to
# `current`; the profile.d entry; and the old installers' bootstrap binary removed. Every
# change under the data directory is made by the account (as_tenko); root reads only the
# metadata of paths there, with stat, which follows no link, and the account follows the
# links `current` and `previous` itself.
step_cli() {
  local updates="${DATA_DIR}/updates" link modes old_version
  if ! getent group "$CLI_GROUP" >/dev/null 2>&1; then
    have groupadd || die "$E_HOST" "groupadd is missing (the passwd or shadow-utils package)"
    run groupadd --system "$CLI_GROUP"
    ok "Created the group ${CLI_GROUP}, without members"
  fi
  if [[ -d "$DATA_DIR" && ! -L "$DATA_DIR" && "$(stat -c %a "$DATA_DIR")" != 711 ]]; then
    run as_tenko chmod 0711 "$DATA_DIR"
    ok "${DATA_DIR} is passable for the members of ${CLI_GROUP} (mode 0711, set by the account)"
  fi
  if [[ -L "$updates" ]]; then
    warn "${updates} is a link, not the account's directory; left as it is, and the command line stays closed"
  elif [[ -d "$updates" ]]; then
    if [[ "$(stat -c '%G %a' "$updates")" != "${CLI_GROUP} 750" ]]; then
      run as_tenko --cli-group chgrp "$CLI_GROUP" "$updates"
      run as_tenko chmod 0750 "$updates"
      ok "${updates} is open to the group ${CLI_GROUP} alone (mode 0750, set by the account)"
    fi
    for link in current previous; do
      [[ -L "${updates}/${link}" ]] || continue
      modes="$(as_tenko stat -Lc %a "${updates}/${link}/" "${updates}/${link}/tenko" 2>/dev/null | clean 2 | paste -sd ' ' -)" || true
      if [[ "$modes" != "755 755" ]]; then
        run as_tenko chmod 0755 "${updates}/${link}/" "${updates}/${link}/tenko" ||
          warn "The version that ${link} names could not be opened below the gate; the next start opens it"
        ok "The version that ${link} names is open below the gate (mode 0755, set by the account)"
      fi
    done
  elif ((OPT_DRY)); then
    printf '  [dry-run] chgrp %s %s; chmod 0750 %s (as tenko)\n' "$CLI_GROUP" "$updates" "$updates"
  fi
  # Root's directories: an existing one that another account owns or may write is refused,
  # since the members of tenko-cli run what its link names.
  local dir
  for dir in /opt/tenko "$CLI_DIR"; do
    if [[ -L "$dir" ]] || { [[ -e "$dir" ]] && [[ "$(stat -c %U "$dir")" != root || $((8#$(stat -c %a "$dir") & 8#022)) != 0 ]]; }; then
      die "$E_FAIL" "${dir} exists and is not root's own directory without group or other write; fix or remove it and run this script again"
    fi
    [[ -d "$dir" ]] || run install -d -m 0755 -o root -g root "$dir"
  done
  if [[ -d "$CLI_LINK" && ! -L "$CLI_LINK" ]]; then
    die "$E_FAIL" "${CLI_LINK} is a directory; remove it and run this script again"
  fi
  if [[ "$(readlink "$CLI_LINK" 2>/dev/null || true)" != "${updates}/current/tenko" ]]; then
    run ln -sfn "${updates}/current/tenko" "$CLI_LINK"
    ok "${CLI_LINK} runs the version that current names, for the members of ${CLI_GROUP}"
  fi
  if profile_text | put "$PROFILE_D" 0644 root:root; then
    ok "Wrote ${PROFILE_D} (${CLI_DIR} on the PATH of the members of ${CLI_GROUP}, never root's)"
  fi
  if root_command_text | put "$ROOT_CMD" 0755 root:root; then
    ok "Wrote ${ROOT_CMD}: root stops a role of this machine with sudo ${ROOT_CMD} dns shutdown (or dhcp; start lifts it)"
  fi
  if ((OLD_BOOTSTRAP)); then
    old_version="$(version_of "$OLD_BIN" || true)"
    # The unit systemd has loaded may still name the old binary in its start-up step.
    if ((UNIT_CHANGED && SYSTEMD)); then run systemctl daemon-reload; fi
    run rm -f "$OLD_BIN"
    OLD_BOOTSTRAP=0
    ok "Removed ${OLD_BIN} (${old_version:-a Tenko binary}, the bootstrap of an older installer): the node runs one version"
  fi
}

kek_file_section() {
  printf '\n[kek]\n'
  printf '# A plain key file: systemd-creds could not seal the key on this host (the installer\n'
  printf '# said why). It lives outside the data directory, so a backup of the data does not\n'
  printf '# carry it. deploy/README.md, "Install in one command", says how to seal it later.\n'
  printf 'provider = "file"\npath = "%s"\n' "$KEK_FILE"
}

# config_add_kek_file: a kept configuration without a [kek] section gets the section of a
# new plain key file.
config_add_kek_file() {
  if grep -q '^[[:space:]]*\[kek\]' "$CONFIG" 2>/dev/null; then
    die "$E_CONFIG" "${CONFIG} has a [kek] section; set provider = \"file\" and path = \"${KEK_FILE}\" in it, or run with --reconfigure"
  fi
  if ((OPT_DRY)); then
    printf '  [dry-run] add [kek] provider = "file", path = "%s" to %s\n' "$KEK_FILE" "$CONFIG"
    return 0
  fi
  { cat "$CONFIG"; kek_file_section; } | put "$CONFIG" 0640 root:tenko || true
  ok "Added the [kek] section of the key file to ${CONFIG}"
  WROTE_CONFIG=1
}

# config_dns_section <listen> <forwarders>: the [dns] section of a configuration written by
# the installer (the TOML strings, comma separated). Forwarders turn the built-in recursion
# off, since a recursing node asks them only for a view whose resolution is forward.
config_dns_section() {
  printf '\n[dns]\n'
  printf "# Where the dns role answers (UDP and TCP). Port 53 needs the unit's CAP_NET_BIND_SERVICE.\n"
  printf 'listen = [%s]\n' "$1"
  if [[ -z "$2" ]]; then
    printf '# Names outside the zones: the built-in recursion resolves them from the root servers.\n'
    printf '# To send every such name to upstream resolvers instead, list them here and add\n'
    printf '# [dns.recursion] with enabled = false (install.sh --reconfigure --forwarders does both).\n'
    printf 'forwarders = []\n'
    return 0
  fi
  printf '# Every name outside the zones goes to these upstream resolvers (install.sh --forwarders);\n'
  printf '# the answers are still validated with DNSSEC. Forwarding rules of the store go first.\n'
  printf 'forwarders = [%s]\n' "$2"
  printf '\n[dns.recursion]\n'
  printf '# Off, so that the forwarders above answer every name outside the zones: with it on, they\n'
  printf '# would serve only a view whose resolution is forward.\n'
  printf 'enabled = false\n'
}

# config_dhcp_section: the [dhcp] section of a configuration written by the installer.
# WP7.5: the dhcp role serves nothing until [dhcp] listen names an address.
config_dhcp_section() {
  cat <<'DHCP_SECTION_END'

[dhcp]
# Where the dhcp role listens (UDP 67): the node's own unicast address for a gateway that
# relays to it (relay mode), or an interface for the broadcasts of clients on its link
# (direct mode, which needs the drop-in deploy/systemd/dhcp-direct.conf). Set it, then
# restart the service. Every key: tenko.example.toml.
# listen = [{ address = "192.0.2.10", mode = "relay" }]
# listen = [{ address = "192.0.2.10", mode = "direct", interface = "eth0" }]
DHCP_SECTION_END
}

# carry_changed <answer> <value> <1 when the flag was given>: the answer differs from what the
# configuration says, or was given as a flag and the configuration does not set it. What is
# not changed stays in the file as it is.
carry_changed() {
  if [[ -z "${FILE_VAL[$1]+set}" ]]; then
    (($3))
  else
    [[ "$2" != "${FILE_VAL[$1]}" ]]
  fi
}

# carry_set <section> <key> <value>: the kept configuration (CARRY_FILE) with the key set; an
# empty value drops it. CARRY_SET lists what the answers replaced, for the report.
CARRY_FILE="" CARRY_SET=() CARRY_ADDED=()
carry_set() {
  toml_set "$1" "$2" "$3" <"$CARRY_FILE" >"${CARRY_FILE}.next"
  mv -f "${CARRY_FILE}.next" "$CARRY_FILE"
  CARRY_SET+=("${1:-(top level)}|$2")
}

# carry_append <section> <text>: a section the kept configuration lacks (a role gained, a
# key file), added at the end.
carry_append() {
  [[ -z "$(tail -c 1 "$CARRY_FILE")" ]] || echo >>"$CARRY_FILE"
  printf '%s
' "$2" >>"$CARRY_FILE"
  CARRY_ADDED+=("$1")
}

# config_carry: writes CARRY_FILE, the kept configuration with only the answers that differ
# from it applied, and says per section what was carried over. A value the operator did not
# give again is not reset to a default: [dns] listen, [dhcp], [server], [tls], [kek],
# [dns.recursion] and every other section stay as they are.
config_carry() {
  local src="${1:-$CONFIG}" sections s e keys fwd
  CARRY_FILE="${TMP}/tenko.toml.carry" CARRY_SET=() CARRY_ADDED=()
  cp "$src" "$CARRY_FILE"
  sections="$(toml_sections "$src")"
  if carry_changed roles "$ROLES" "$SET_ROLES"; then carry_set "" roles "\"${ROLES}\""; fi
  if carry_changed modules "$MODULES" "$SET_MODULES"; then
    case "$MODULES" in
    wizard) carry_set "" modules "" ;;
    all) carry_set "" modules '["all"]' ;;
    *) carry_set "" modules "[\"${MODULES//,/\", \"}\"]" ;;
    esac
  fi
  if [[ -n "$OPT_DATA_DIR" ]] && carry_changed data_dir "$DATA_DIR" 1; then carry_set "" data_dir "\"${DATA_DIR}\""; fi
  if carry_changed profile "$PROFILE" "$([[ -n "$OPT_PROFILE" ]] && echo 1 || echo 0)"; then
    carry_set profile name "\"${PROFILE}\""
  fi
  if carry_changed host "$HOST_NAME" "$([[ -n "$OPT_HOST" ]] && echo 1 || echo 0)"; then
    carry_set tls host_name "\"${HOST_NAME}\""
  fi
  if [[ "$ROLES" == *dns* ]]; then
    if grep -qx dns <<<"$sections"; then
      if [[ "$(dns_listen "$DNS_ADDRESS")" != "$(dns_listen "${FILE_VAL[dns]:-$DNS_ADDRESS}")" ]] ||
        { [[ -z "${FILE_VAL[dns]:-}" ]] && ((SET_DNS_ADDRESS)); }; then
        carry_set dns listen "[$(dns_listen "$DNS_ADDRESS")]"
      fi
      # Forwarders given (a flag or an answer) are made effective: recursion off with a list,
      # the key dropped with none. An answer not given leaves both as the file has them.
      fwd="$(forwarder_list "$FORWARDERS")"
      if [[ "$fwd" != "$(forwarder_list "${FILE_VAL[fwd]:-$FORWARDERS}")" ]] || ((SET_FORWARDERS)); then
        [[ -n "${FILE_VAL[fwd]:-}" && "$fwd" == "$(forwarder_list "${FILE_VAL[fwd]}")" ]] ||
          carry_set dns forwarders "[${fwd}]"
        carry_set dns.recursion enabled "${fwd:+false}"
      fi
    else
      carry_append dns "$(config_dns_section "$(dns_listen "$DNS_ADDRESS")" "$(forwarder_list "$FORWARDERS")")"
    fi
  fi
  if [[ "$ROLES" == *dhcp* ]] && ! grep -qx dhcp <<<"$sections"; then
    carry_append dhcp "$(config_dhcp_section)"
  fi
  if [[ "$KEK_TARGET" == file ]] && ! grep -qx kek <<<"$sections"; then
    carry_append kek "$(kek_file_section)"
  fi
  while IFS= read -r s; do
    keys=""
    for e in "${CARRY_SET[@]}"; do
      [[ "${e%%|*}" == "$s" ]] && keys+=", ${e#*|}"
    done
    if [[ "$s" == "(top level)" ]]; then s="the top-level keys"; else s="[${s}]"; fi
    info "Carried over ${s} of ${CONFIG}${keys:+, except ${keys#, } (your answer)}"
  done <<<"$sections"
  for s in "${CARRY_ADDED[@]}"; do
    info "Added [${s}] (the roles or the key file need it)"
  done
  return 0
}

step_config() {
  local modules_line listen forwarders tls_addresses ip ip6 api_listen api_note kek_section=""
  if ((HAVE_CONFIG && !OPT_RECONFIGURE)); then
    ok "Keeping ${CONFIG} (--reconfigure changes it by the answers you give)"
    if ((FRESH_KEY)) && [[ "$KEK_MODE" == file ]]; then
      config_add_kek_file
    fi
    return 0
  fi
  if ((HAVE_CONFIG)); then
    config_carry "$CONFIG"
    if same_file "$CARRY_FILE" "$CONFIG"; then
      ok "${CONFIG} needs no change"
      return 0
    fi
    if ((!OPT_DRY)); then
      local backup
      backup="${CONFIG}.$(date -u +%Y%m%dT%H%M%SZ).bak"
      cp -p "$CONFIG" "$backup"
      ok "Kept the previous configuration as ${backup}"
    fi
    put "$CONFIG" 0640 root:tenko <"$CARRY_FILE" || true
    ok "Changed ${CONFIG}"
    WROTE_CONFIG=1
    return 0
  fi
  case "$MODULES" in
  wizard) modules_line='# modules = ["ipam", "dns", "dhcp", "discovery"]   # not set: first-run setup asks' ;;
  all) modules_line='modules = ["all"]' ;;
  *) modules_line="modules = [\"${MODULES//,/\", \"}\"]" ;;
  esac
  ip="$(primary_ipv4 || true)"
  tls_addresses='"127.0.0.1"'
  [[ -n "$ip" ]] && tls_addresses+=", \"${ip}\""
  ip6="$(primary_ipv6 || true)"
  [[ -n "$ip6" ]] && tls_addresses+=", \"${ip6}\""
  # IPv4 and IPv6 as the dns role does; a kernel without IPv6 has no [::] to bind.
  api_listen="\"0.0.0.0:${API_PORT}\""
  api_note=" (IPv4 only: this kernel has no IPv6)"
  if [[ -e /proc/net/if_inet6 ]]; then
    api_listen+=", \"[::]:${API_PORT}\""
    api_note=" on IPv4 and IPv6, as the dns role below"
  fi
  if [[ "$KEK_TARGET" == file ]]; then
    kek_section="$(kek_file_section)
"
  fi
  local body
  body="# Tenko DDI node configuration, written by install.sh on $(date -u +%Y-%m-%d).
# Every key with its default and its environment name: tenko.example.toml (deploy/ in the
# repository). Check the file with: tenko config check --config ${CONFIG}
# The key-encryption key is set by the unit (a systemd credential) or in [kek] below.

data_dir = \"${DATA_DIR}\"
roles = \"${ROLES}\"
${modules_line}

[profile]
# The security profile until first-run setup stores the one chosen there.
name = \"${PROFILE}\"

[server]
# The API and the web UI${api_note}
listen = [${api_listen}]

[tls]
# Tenko's internal CA issues the server certificate. Install ${DATA_DIR}/tls/ca-root.pem
# on admin clients. The names below are on the certificate until setup stores a host name.
mode = \"internal_ca\"
host_name = \"${HOST_NAME}\"
alt_names = [\"localhost\"]
addresses = [${tls_addresses}]
${kek_section}"
  # The sections of every role the machine is prepared for, so that a role switched on from
  # the Nodes page finds its settings.
  if in_set dns "$PREPARE_ROLES" || [[ "$ROLES" == *dns* ]]; then
    listen="$(dns_listen "$DNS_ADDRESS")"
    forwarders="$(forwarder_list "$FORWARDERS")"
    body+="$(config_dns_section "$listen" "$forwarders")
"
  fi
  if in_set dhcp "$PREPARE_ROLES" || [[ "$ROLES" == *dhcp* ]]; then
    body+="$(config_dhcp_section)
"
  fi
  printf '%s' "$body" | put "$CONFIG" 0640 root:tenko || true
  ok "Wrote ${CONFIG}"
  WROTE_CONFIG=1
}

step_config_check() {
  local out rc=0
  # A release older than the running one (kept, not installed) does not judge a file the
  # running version may have keys for; a file this run wrote is checked always.
  if ((!WROTE_CONFIG)) && [[ -n "$OLD_VERSION" && "$(version_cmp "$NEW_VERSION" "$OLD_VERSION")" == -1 ]]; then
    ok "tenko config check skipped: ${NEW_VERSION} is older than the installed ${OLD_VERSION}"
    return 0
  fi
  if ((OPT_DRY)); then
    printf '  [dry-run] %s config check --config %s\n' "$NEW_BIN" "$CONFIG"
    return 0
  fi
  # A clean environment: TENKO_* variables of this shell would be checked too, and the
  # service does not see them.
  out="$(env -i PATH="$PATH" "$NEW_BIN" config check --config "$CONFIG" 2>&1 >/dev/null)" || rc=$?
  if ((rc != 0)); then
    printf '%s\n' "$out" | sed 's/^/      /' >&2
    die "$E_CONFIG" "tenko config check refused ${CONFIG} (exit ${rc})"
  fi
  ok "tenko config check: ${CONFIG} is valid"
}

# The key-encryption key. KEK_TARGET is what a new key becomes; an existing key is never
# touched (KEK_MODE).
KEK_TARGET="" KEK_REASON="" NEW_KEY=""
plan_kek() {
  if [[ -n "$KEK_MODE" ]]; then
    KEK_TARGET="$KEK_MODE"
    [[ -n "$OPT_KEK" && "$OPT_KEK" != auto && "$OPT_KEK" != "$KEK_MODE" ]] &&
      warn "--kek ${OPT_KEK} is ignored: the existing key (${KEK_MODE}) is never replaced; deploy/README.md says how to seal a plain key"
    return 0
  fi
  KEK_TARGET="${OPT_KEK:-auto}"
  if [[ "$KEK_TARGET" == file ]]; then
    KEK_REASON="--kek file was given"
    return 0
  fi
  local why=""
  if ((!SYSTEMD)); then
    why="systemd is not running here, and only its service manager hands a sealed key to the service"
  elif ((SYSTEMD && SYSTEMD_VERSION < 250)); then
    why="systemd ${SYSTEMD_VERSION} has no encrypted credentials (250 or later needed)"
  elif ! have systemd-creds; then
    why="systemd-creds is not installed"
  fi
  if [[ -n "$why" ]]; then
    [[ "$KEK_TARGET" == sealed ]] && die "$E_HOST" "--kek sealed: ${why}"
    KEK_TARGET="file" KEK_REASON="$why"
    return 0
  fi
  if ((OPT_DRY)); then
    KEK_TARGET=sealed
    return 0
  fi
  # Try it: encrypt a key and decrypt it again. In an unprivileged container (no host key,
  # no TPM2) this is where sealing fails.
  local key="" out back=""
  key="$(new_key)"
  out="${TMP}/kek.cred"
  if printf '%s' "$key" | systemd-creds encrypt --name=tenko_kek - "$out" >"${TMP}/creds.log" 2>&1 &&
    back="$(systemd-creds decrypt --name=tenko_kek "$out" - 2>>"${TMP}/creds.log")" &&
    [[ "$back" == "$key" ]]; then
    KEK_TARGET=sealed
    NEW_KEY="$key"
  else
    why="$(tail -n 1 "${TMP}/creds.log" 2>/dev/null)"
    [[ "$KEK_TARGET" == sealed ]] && die "$E_HOST" "--kek sealed: systemd-creds cannot seal a key here: ${why:-no message}"
    KEK_TARGET="file" KEK_REASON="systemd-creds cannot seal a key here${IN_CONTAINER:+ (a ${IN_CONTAINER} container)}: ${why:-no message}"
    NEW_KEY="$key"
  fi
  rm -f "$out"
}

# credential_delivered <file> [<user>]: true when the service manager hands the sealed key to a
# service as the unit does (LoadCredentialEncrypted=, as the tenko account, in a sandbox),
# checked with a transient unit that prints the SHA-256 of what it received. In some
# containers systemd-creds seals and the credential still never reaches the service.
credential_delivered() {
  local want got
  want="$(printf '%s' "$NEW_KEY" | sha256sum | cut -d' ' -f1)"
  # shellcheck disable=SC2016 # Expanded by the transient unit's shell.
  got="$(systemd-run --quiet --wait --pipe --collect -p "User=${2:-tenko}" -p PrivateDevices=yes \
    -p ProtectSystem=strict -p "LoadCredentialEncrypted=tenko_kek:$1" \
    /bin/sh -c 'sha256sum <"$CREDENTIALS_DIRECTORY/tenko_kek"' </dev/null 2>"${TMP}/deliver.log" |
    cut -d' ' -f1)" || true
  [[ -n "$got" && "$got" == "$want" ]]
}

new_key() {
  if have openssl; then
    openssl rand -hex 32
  else
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

step_kek() {
  case "$KEK_MODE" in
  sealed)
    ok "Keeping the sealed key-encryption key ${KEK_CRED}"
    return 0
    ;;
  file)
    ok "Keeping the key-encryption key file ${KEK_FILE}"
    return 0
    ;;
  config)
    warn "No key in ${ETC}: the [kek] section of ${CONFIG} decides (by default key generations in ${DATA_DIR}/kek, as installed by hand). Kept as it is"
    return 0
    ;;
  esac
  if ((OPT_DRY)); then
    printf '  [dry-run] create the key-encryption key: %s\n' "$([[ "$KEK_TARGET" == sealed ]] && echo "$KEK_CRED (systemd-creds encrypt --name=tenko_kek)" || echo "$KEK_FILE (plain file)")"
    CHANGED=$((CHANGED + 1))
    return 0
  fi
  [[ -n "$NEW_KEY" ]] || NEW_KEY="$(new_key)"
  [[ "$NEW_KEY" =~ ^[0-9a-f]{64}$ ]] || die "$E_FAIL" "Could not create a key-encryption key"
  if [[ "$KEK_TARGET" == sealed ]]; then
    printf '%s' "$NEW_KEY" | systemd-creds encrypt --name=tenko_kek - "${KEK_CRED}.new" >/dev/null 2>&1 ||
      die "$E_FAIL" "systemd-creds encrypt failed"
    chmod 0600 "${KEK_CRED}.new"
    if credential_delivered "${KEK_CRED}.new"; then
      mv -f "${KEK_CRED}.new" "$KEK_CRED"
      CHANGED=$((CHANGED + 1))
      ok "Created the key-encryption key, sealed with systemd-creds: ${KEK_CRED}"
    else
      rm -f "${KEK_CRED}.new"
      [[ "$OPT_KEK" == sealed ]] && die "$E_HOST" "--kek sealed: the service manager does not hand encrypted credentials to services here"
      KEK_TARGET="file"
      KEK_REASON="the service manager does not hand encrypted credentials to services here${IN_CONTAINER:+ (a ${IN_CONTAINER} container)}, although systemd-creds can seal"
    fi
  fi
  if [[ "$KEK_TARGET" == file ]]; then
    printf '%s\n' "$NEW_KEY" | put "$KEK_FILE" 0640 root:tenko || true
    warn "The key-encryption key is a plain file, ${KEK_FILE}, because ${KEK_REASON}."
    warn "Anyone who can read it (root, the tenko account) can decrypt the vault; it is kept out of ${DATA_DIR}, so a backup of the data does not carry it."
    warn "To seal it later on a host where systemd-creds works: deploy/README.md, \"Install in one command\", \"Seal a plain key later\"."
  fi
  KEK_MODE="$KEK_TARGET"
  NEW_KEY=""
}

# The unit of deploy/systemd/tenko.service, unchanged. `install.sh --print-unit` prints it;
# the test compares it with the file.
unit_text() {
  cat <<'TENKO_UNIT_END'
# Hardened systemd unit for Tenko DDI: the controller role (REST API, web UI, replicated
# store, IPAM) and, when tenko.toml lists them, the dns role (port 53) and the dhcp role
# (UDP port 67) in the same process. The dhcp role in relay mode needs nothing beyond this
# unit; its direct mode needs the drop-in deploy/systemd/dhcp-direct.conf (see the end of
# this file).
#
# Needs systemd 250 or later (LoadCredentialEncrypted= and the %d specifier): Debian 12,
# Ubuntu 24.04, RHEL 9 and newer.
#
# Install (as root; deploy/install.sh does all of this, and deploy/README.md walks through it):
#   1. Create the service account and the group of the command line:
#        useradd --system --home-dir /var/lib/tenko --no-create-home \
#                --shell /usr/sbin/nologin tenko
#        groupadd --system tenko-cli
#   2. Create /etc/tenko, readable by the service account but not writable by it, and put
#      the configuration (deploy/tenko.example.toml) in it:
#        install -d -m 0750 -o root -g tenko /etc/tenko
#        install -m 0640 -o root -g tenko deploy/tenko.example.toml /etc/tenko/tenko.toml
#   3. Lay out the version the service starts, as the account, from a copy of the release
#      file in a directory that root owns and the account may only pass (never a file the
#      account can write, and never root running anything in the data directory). Where the
#      account exists already, start its four commands in the form of docs/backup.md section 3:
#        install -d -m 0711 -o tenko -g tenko /var/lib/tenko
#        d="$(mktemp -d)" && chmod 0711 "$d"
#        install -m 0755 tenko-<version>-linux-x86_64 "$d/tenko"
#        runuser -u tenko -- "$d/tenko" config check --config /etc/tenko/tenko.toml
#        runuser -u tenko -- "$d/tenko" upgrade layout --data-dir /var/lib/tenko
#        runuser -u tenko -g tenko -G tenko-cli -- chgrp tenko-cli /var/lib/tenko/updates
#        runuser -u tenko -- chmod 0750 /var/lib/tenko/updates
#      The last two lines are the gate of the command line: only members of tenko-cli pass
#      updates/. The account changes the group of its own directory, holding tenko-cli for
#      that one command only; the running service never holds it.
#   4. The command line for members of tenko-cli (never on root's PATH):
#        install -d -m 0755 /opt/tenko/cli
#        ln -sfn /var/lib/tenko/updates/current/tenko /opt/tenko/cli/tenko
#      and /etc/profile.d/tenko-cli.sh, which adds /opt/tenko/cli to the PATH of the members
#      of tenko-cli, never root's (install.sh writes it).
#   5. Create the key-encryption key as an encrypted credential, once (see the section
#      "Key-encryption key" below; keep an offline copy of the key, see deploy/README.md):
#        openssl rand -hex 32 | systemd-creds encrypt --name=tenko_kek - /etc/tenko/kek.cred
#        chmod 0600 /etc/tenko/kek.cred
#   6. Install this file as /etc/systemd/system/tenko.service, then run:
#        systemctl daemon-reload && systemctl enable --now tenko
#   7. While first-run setup is open the server keeps a one-time setup token in
#      /var/lib/tenko/setup-token (never in the journal); print it with
#        bash install.sh --setup-token
#      and complete setup in the web UI or with `tenko setup`.
#
# If the unit fails at once with status 243/CREDENTIALS, /etc/tenko/kek.cred is missing or
# was created with another --name. Exit statuses 2, 3 and 4 of `tenko serve` (usage,
# invalid configuration or a data directory of a newer format, a start step failed) are not
# retried; see `journalctl -u tenko`. Exit status 12 asks for a restart (an update installed
# from the web UI, a changed module set, a switch back to the previous version) and is
# always restarted.
#
# Versions (OPS-24, docs/upgrades.md section 9, ADR 0023): the node runs one version, the one
# the link /var/lib/tenko/updates/current points at. ExecStart= runs it; ExecStartPre= runs
# the same binary's `upgrade layout`, which changes no version and opens the versions current
# and previous name to the command line; members of tenko-cli run it through
# /opt/tenko/cli/tenko. An update installed from the web UI writes a new version into the
# layout, moves `current` and restarts. Every command of this unit runs as User=tenko: no line
# has the + or ! prefix that would run it with full privileges.

[Unit]
Description=Tenko DDI (DNS, DHCP and IPAM): controller
After=network-online.target
Wants=network-online.target
# Give up after five failed starts within five minutes instead of looping.
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
# `tenko serve` sends READY=1 once the API listens and STOPPING=1 when it shuts down, from
# its main process (NOTIFY_SOCKET).
Type=notify
NotifyAccess=main
# The configuration file names the node's settings; --roles defaults to the file's value
# ("controller"). A controller node runs the dns, dhcp and probe roles in its process when
# they are listed (roles = "controller,dns,dhcp"); a role list without `controller` exits
# with status 2 when it names dns or dhcp. The binary is the version that `current` points
# at (see the top). The start-up step runs the same binary as the account; it reads no
# configuration file and its leading "-" makes systemd go on whatever it exits with, so it
# never stops a start, whatever version wrote tenko.toml.
ExecStartPre=-/var/lib/tenko/updates/current/tenko upgrade layout --data-dir /var/lib/tenko
ExecStart=/var/lib/tenko/updates/current/tenko serve --config /etc/tenko/tenko.toml
# The data directory is the state directory below; the unit pins it so that a data_dir in
# tenko.toml cannot point at a path the sandbox makes read-only.
Environment=TENKO_DATA_DIR=/var/lib/tenko

Restart=on-failure
# One second from an exit to the next start, so that a restart after an update or a module
# change leaves DNS and DHCP unanswered as briefly as possible. A crash loop is bounded by
# counting starts, not by this delay: the start limit above, and the attempt record of an
# update, which switches back to the previous version at the second start of a version that
# did not become ready (docs/upgrades.md section 8.6). The delay only spaces the starts.
RestartSec=1s
# 12: stopped to be restarted (an installed update, a module change, a switch back).
# Status 12 is a deliberate stop, so it counts as a success: the journal does not log
# "Failed with result 'exit-code'" before the restart that RestartForceExitStatus= makes.
SuccessExitStatus=12
RestartForceExitStatus=12
# Tells tenko that this unit restarts it after status 12, so that it may install updates
# from the web UI and apply a module change by restarting itself. tenko does not infer this
# from the variables systemd passes to every process (INVOCATION_ID, NOTIFY_SOCKET).
Environment=TENKO_SUPERVISED=1
# 2 usage, 3 invalid configuration or a newer data format, 4 a start step failed (key,
# store, port, ...): the same start would fail again, so do not loop. 1 (unexpected
# failure) is retried.
RestartPreventExitStatus=2 3 4
# Starting opens the store and runs the fsync probe; the server reports readiness (READY=1)
# when it is done. When the data directory is of an older format, the start migrates it
# first (docs/upgrades.md, section 7) and sends EXTEND_TIMEOUT_USEC to systemd while the
# migration runs, so a long migration does not hit this timeout; the timeout applies again
# to the rest of the start. A start that makes no progress still fails after this time.
TimeoutStartSec=120s
# A stop lets open requests finish (server.shutdown_grace_secs, 10 s), stops the job runner
# (up to 15 s) and makes the store durable.
TimeoutStopSec=30s

# Identity
User=tenko
Group=tenko
# The API listens on 8443 (above 1024) and nothing opens raw sockets. The one capability is
# CAP_NET_BIND_SERVICE, for the dns role on port 53 ([dns] listen) and the dhcp role on UDP
# port 67 ([dhcp] listen; 547 joins it with DHCPv6, which is not served yet); a node with
# neither role does not use it, and removing both lines' value takes it away again.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

# Key-encryption key (KEK) of the vault
# The vault needs a 256-bit KEK at every start. This unit passes it as a systemd credential
# and tells tenko to read it with the `systemd_credential` provider (the environment beats
# tenko.toml). Why not the default provider ("platform", which runs `systemd-creds encrypt`
# itself as the tenko user)?
#   * The host key /var/lib/systemd/credential.secret is readable by root only, so the
#     unprivileged tenko account can seal only with a TPM2 it may open (/dev/tpmrm0, which
#     PrivateDevices= hides) or, from systemd 256, with `systemd-creds --user`. Where
#     sealing fails, the platform provider falls back to a plain 0600 file in
#     <data dir>/kek and warns at every start: the key then sits next to the data it
#     protects, and in the same backups.
#   * LoadCredentialEncrypted= is decrypted by the service manager (root; host key and/or
#     TPM2) and handed to the service as a read-only file in a RAM-backed directory that
#     only the service account (and root) can read ($CREDENTIALS_DIRECTORY, %d). At rest
#     the key is /etc/tenko/kek.cred, sealed to this host.
# The `systemd_credential` provider reads that file. The credential holds the key as 32 raw
# bytes, 64 hexadecimal digits or base64, so `openssl rand -hex 32` (install step 4) is
# right. The server logs "loaded the key-encryption key from a systemd credential" at every
# start and reports the protection "systemd-creds (host key)"; it does not warn about a plain
# file. Later key generations (a rotation) are wrapped under the credential in
# <data dir>/kek and have the same protection.
# The credential name (tenko_kek) must match the --name used when encrypting and
# `kek.credential` in tenko.toml (default tenko_kek).
# To rotate the root key, add a second credential (for example tenko_kek_old) with another
# LoadCredentialEncrypted= line and list its name under `retired` in the [kek] section of
# tenko.toml (see tenko.example.toml).
LoadCredentialEncrypted=tenko_kek:/etc/tenko/kek.cred
Environment=TENKO_KEK__PROVIDER=systemd_credential
Environment=TENKO_KEK__CREDENTIAL=tenko_kek
# Alternative on a host where the tenko account may use a TPM2 (untested here): drop the
# three lines above, add SupplementaryGroups=tss, PrivateDevices=no, DevicePolicy=closed and
# DeviceAllow=/dev/tpmrm0 rw, and set TENKO_KEK__PROVIDER=systemd_creds with
# TENKO_KEK__WITH_KEY=tpm2. The service then spawns systemd-creds (allowed by the system
# call filter below). A credential encrypted with a TPM2 can also stay with the provider
# above if you declare it: TENKO_KEK__WITH_KEY=tpm2 (tenko cannot see how it was sealed).

# Filesystem
# /var/lib/tenko holds kek/ (later key generations; the root key is the credential), store/ (redb files, fsynced
# on every commit), tls/ca-root.pem, logs/ and updates/. Mode 0711: others may pass through
# it to updates/ (group tenko-cli, 0750, the command line's gate) and list nothing; every
# directory with data in it is 0700 (UMask= below). systemd applies the mode when it creates
# the directory; the installer sets it, as the account, on an existing one.
# Put it on SSD or NVMe (OPS-19); the server logs the fsync median at start and warns
# above 10 ms.
StateDirectory=tenko
StateDirectoryMode=0711
# /var/log/tenko, created and owned by the service account, the only place besides the state
# directory that the service may write. It is for `log.file = "/var/log/tenko/tenko.log"` in
# tenko.toml (the journal gets the log either way). The server rotates that file itself by
# size: [log] max_file_mb (default 64) is the size at which tenko.log moves to tenko.log.1,
# and keep_files (default 5) is how many rotated files stay (tenko.log.1 to tenko.log.5;
# the oldest is deleted). Nothing else (logrotate) needs to run.
LogsDirectory=tenko
LogsDirectoryMode=0750
UMask=0077
# /etc and the rest of the system are read-only for the service. Imported TLS certificates
# (tls.mode = "imported") are read from /etc/tenko/tls, readable by group tenko.
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
# Execution: every path the service can write is mounted noexec for it, so a file the
# account writes there (the store, the logs, /tmp, the rest of the data directory) never
# runs, even when the account was taken over. Everything else is read-only for the service
# (ProtectSystem=strict) and stays executable: the system programs the service starts (ip
# for the neighbor tables and the routes, ping for the probe role, systemd-creds for the
# KEK providers that seal, the interpreter of an installed plugin). The writable paths are
# the state and log directories and the private /tmp and /var/tmp; /dev/shm, /run and
# /proc are noexec already. Two directories of the state directory stay executable:
#   /var/lib/tenko/updates     written by the service (the update layout, docs/upgrades.md
#                              section 9): the versions it installed, `current` that
#                              ExecStart= runs, and the new version an update's dry run starts
#   /var/lib/tenko/plugins     written by an administrator (docs/plugins.md section 10):
#                              installed plugins, which the service starts. This entry goes
#                              when plugins run in a unit of their own (ADR 0032)
# A leading "-": the path may not exist (plugins/ until one is installed). A data
# directory elsewhere is added to both lists by the installer's drop-in data-dir.conf.
# NoExecPaths=/ with ExecPaths= would not do the same: the mounts systemd makes for the
# service (StateDirectory=, LogsDirectory=, PrivateTmp=) are mounts of their own that keep
# exec, and an ExecPaths= of /usr makes it writable again. deploy/systemd/check-hardening.sh
# asserts both lists.
NoExecPaths=/var/lib/tenko /var/log/tenko /tmp /var/tmp
ExecPaths=-/var/lib/tenko/updates -/var/lib/tenko/plugins

# Kernel and process isolation
ProtectHostname=yes
ProtectClock=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectProc=invisible
ProcSubset=pid
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RemoveIPC=yes
# An IPC namespace of its own: no System V IPC object or POSIX message queue of the host is
# reachable, and the service uses none.
PrivateIPC=yes
# No core dumps: process memory holds the unsealed KEK and data keys.
LimitCORE=0

# Network
# TCP and UDP listeners (AF_INET, AF_INET6: the API, the dns role, the dhcp role in relay
# mode, the forwarder's upstream queries), the sd_notify socket (AF_UNIX), and netlink
# (AF_NETLINK), through which `ip` reads the neighbor tables for the scanner and the default
# routes for the topology, since ProcSubset=pid hides /proc/net. Over netlink the service
# can list interfaces, addresses, routes, neighbors and the sockets of its network namespace,
# and change none of them: that needs CAP_NET_ADMIN, which the service does not hold.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

# System calls
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# Back from @privileged: capset(2), with which `ip` (iproute2 built with libcap) lowers its
# own capabilities at start; refused, it exits with status 1 and prints nothing. capset can
# only lower or rearrange capabilities within the permitted set, and with NoNewPrivileges=yes
# and a bounding set of the one capability CAP_NET_BIND_SERVICE (Identity, above) it grants
# nothing.
SystemCallFilter=capset
# A call outside the filter fails with EPERM instead of killing the service.
SystemCallErrorNumber=EPERM

# Limits
# One descriptor per open connection (server.max_connections, default 20000, and the dns
# role's TCP connections, [dns.tcp] max_connections, default 1000) plus the store files,
# the dns role's UDP sockets (one per worker and listen address on Linux) and the
# forwarder's upstream sockets.
LimitNOFILE=65536

# The probe role: deploy/systemd/probe.conf is a drop-in for `--roles controller,probe`
# (CAP_NET_RAW and the address families the scan methods need). Install it as
# /etc/systemd/system/tenko.service.d/probe.conf; see its header.
#
# The dhcp role: it runs in this process when tenko.toml lists it (roles =
# "controller,dhcp"). In relay mode (the gateway relays to the node's unicast address,
# [dhcp] listen with mode = "relay") it binds UDP 67 and needs nothing but the
# CAP_NET_BIND_SERVICE above. Direct mode (the node hears the broadcasts of clients on its
# link) binds the interface with SO_BINDTODEVICE and answers a client without an address
# through an AF_PACKET socket, which needs CAP_NET_RAW and AF_PACKET:
# deploy/systemd/dhcp-direct.conf is the drop-in for that. Install it as
# /etc/systemd/system/tenko.service.d/dhcp-direct.conf; see its header.

[Install]
WantedBy=multi-user.target
TENKO_UNIT_END
}

# The drop-in of deploy/systemd/probe.conf, unchanged: CAP_NET_RAW and the address families
# of the raw scan methods, for the probe role (deploy/systemd/smoke.sh compares the
# installed file with the one in the repository).
probe_dropin_text() {
  cat <<'TENKO_PROBE_END'
# Drop-in for the probe role of Tenko DDI: lets the unit run `tenko serve --roles
# controller,probe` (or roles = "controller,probe" in tenko.toml).
#
# Install (as root):
#   install -d /etc/systemd/system/tenko.service.d
#   install -m 0644 deploy/systemd/probe.conf /etc/systemd/system/tenko.service.d/probe.conf
#   systemctl daemon-reload && systemctl restart tenko
# Without systemd, `setcap cap_net_raw+ep` on the binary does the same for the capability
# (repeat it after every update, because a replaced file loses it).
# To remove it: delete the file, then `systemctl daemon-reload && systemctl restart tenko`.
#
# What it opens up, compared with the base unit (whose only capability is
# CAP_NET_BIND_SERVICE, for the dns role on port 53, which stays):
#   * CAP_NET_RAW, in the bounding set and as an ambient capability, so the unprivileged
#     account `tenko` may open raw sockets. The scan methods that need them (arp_sweep,
#     tcp_syn, os_fingerprint, lldp and dhcp_snoop; docs/scanning.md, section 9) run with
#     it (WP3.14) and answer `unsupported` without it, so `tenko node scan status` reports
#     "raw sockets: yes" once it is granted. The probe role works without it; grant it to
#     use those methods.
#   * AF_NETLINK: the `nd` method reads the IPv6 neighbor table with the `ip` command, which
#     talks to the kernel over netlink, and the scanner lists interfaces.
#   * AF_PACKET: layer-2 sockets for the raw methods above.
# Everything else in the base unit stays: no new privileges, the system call filter, a
# read-only system, and the state directory as the only writable place besides the log
# directory.
#
# Listing only what is new is not enough for these three settings: the base unit sets the
# first two to empty and gives the third a shorter list, so each is reset below and given
# its full value.
#
# The ICMP echo of the scan method `icmp` uses an unprivileged datagram socket when
# net.ipv4.ping_group_range admits the group `tenko`, and the `ping` command otherwise; it
# needs no capability.

[Service]
AmbientCapabilities=
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW
RestrictAddressFamilies=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
TENKO_PROBE_END
}

# The drop-in of deploy/systemd/dhcp-direct.conf, unchanged: CAP_NET_RAW and the address
# families of the dhcp role's direct mode (deploy/proxmox/test/install-sh-test.sh compares it
# with the file).
dhcp_direct_dropin_text() {
  cat <<'TENKO_DHCP_END'
# Drop-in for the direct mode of the dhcp role of Tenko DDI: lets the unit hear the
# broadcasts of DHCP clients on a link ([dhcp] listen with mode = "direct" and an
# `interface` in tenko.toml, roles = "controller,dhcp").
#
# Install (as root):
#   install -d /etc/systemd/system/tenko.service.d
#   install -m 0644 deploy/systemd/dhcp-direct.conf /etc/systemd/system/tenko.service.d/dhcp-direct.conf
#   systemctl daemon-reload && systemctl restart tenko
# Without systemd, `setcap cap_net_bind_service,cap_net_raw+ep` on the binary does the same
# for the capabilities (repeat it after every update, because a replaced file loses it).
# To remove it: delete the file, then `systemctl daemon-reload && systemctl restart tenko`.
#
# Relay mode needs none of this: it binds the node's unicast address on UDP 67, where only
# relayed traffic arrives, and the base unit's CAP_NET_BIND_SERVICE covers the port. Install
# this drop-in only when a link has no relay agent.
#
# What it opens up, compared with the base unit (whose only capability is
# CAP_NET_BIND_SERVICE, for UDP 67 and port 53, which stays):
#   * CAP_NET_RAW, in the bounding set and as an ambient capability, so the unprivileged
#     account `tenko` may bind a socket to an interface (SO_BINDTODEVICE, which direct mode
#     uses to hear the broadcasts of one link only) and open the AF_PACKET socket with
#     which it answers a client that has no address yet by a link-layer unicast. Without
#     the capability the server answers such a client by broadcast.
#   * AF_NETLINK: the server lists the interfaces and their addresses.
#   * AF_PACKET: the link-layer replies named above.
# Everything else in the base unit stays: no new privileges, the system call filter, a
# read-only system, and the state directory as the only writable place besides the log
# directory.
#
# Listing only what is new is not enough for these three settings: the base unit sets the
# first two to empty and gives the third a shorter list, so each is reset below and given
# its full value.
#
# probe.conf grants the same set of capabilities and address families, so either drop-in is
# enough when the dhcp role and the probe role run together; installing both changes
# nothing, because each resets the settings and gives them the same value.

[Service]
AmbientCapabilities=
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW
RestrictAddressFamilies=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
TENKO_DHCP_END
}

# dhcp_direct_wanted: the dhcp role is listed or prepared and [dhcp] in the configuration has a
# listener in direct mode, which binds an interface and answers through a raw socket.
dhcp_direct_wanted() {
  local cfg="${1:-$CONFIG}"
  { [[ "$ROLES" == *dhcp* ]] || in_set dhcp "$PREPARE_ROLES"; } && [[ -f "$cfg" ]] || return 1
  toml_section_text "$cfg" dhcp | grep -E 'mode[[:space:]]*=[[:space:]]*"direct"' >/dev/null
}

# ── The memory cap ──────────────────────────────────────────────────────────────────────────
# The unit caps the service's memory so that a run-away process (a flood of work, a leak) is
# restarted by systemd instead of pushing the host into swap or making the kernel kill
# another service; every role of the node stops with it while it restarts. The cap is the
# sum of the prepared roles' budgets in MiB, each the measured peak of its documented load
# with room (deploy/README.md, "The memory cap", gives the measurements), and never above
# nine tenths of the host's memory: a cap above that protects nothing.
#   controller  2048  idle about 100; password hashing up to 512 (64 MiB per processor, 8 at
#                     most); a zone-file import of up to 1 GiB; the store's caches
#   dns         5120  a start with 7.2 million RRsets holds the zone image (3.7 GiB) and the
#                     index (0.9 GiB) at once; the resolver cache is 128 MiB at most
#   dhcp         512  100,000 leases: the table about 20, the store's share 34 to 47
#   probe        256  bounded scan state; not measured on its own
# MemoryHigh= is nine tenths of MemoryMax=: above it the kernel reclaims and slows the
# service down before the hard cap restarts it. An operator changes both with
# `systemctl edit tenko` (an override sorts after this drop-in and wins over it;
# MemoryMax=infinity and MemoryHigh=infinity remove the cap), and a rerun of the installer
# rewrites this drop-in, never the override.
memory_budget_mib() {
  local role mib=0
  for role in ${1//,/ }; do
    case "$role" in
    controller) mib=$((mib + 2048)) ;;
    dns) mib=$((mib + 5120)) ;;
    dhcp) mib=$((mib + 512)) ;;
    probe) mib=$((mib + 256)) ;;
    esac
  done
  echo "$mib"
}

# host_memory_mib: MemTotal of /proc/meminfo in MiB (in a container with lxcfs, the
# container's memory), or 0 when it cannot be read.
host_memory_mib() {
  awk '/^MemTotal:[[:space:]]+[0-9]+ kB$/ { print int($2 / 1024); found = 1 } END { if (!found) print 0 }' /proc/meminfo 2>/dev/null || echo 0
}

# memory_dropin <roles> <host MiB>: the text of the drop-in memory.conf.
memory_dropin() {
  local roles="$1" host="$2" budget max high
  budget="$(memory_budget_mib "$roles")"
  max="$budget"
  ((host > 0 && host * 9 / 10 < max)) && max=$((host * 9 / 10))
  high=$((max * 9 / 10))
  echo "# Written by the Tenko installer: the memory cap of the roles ${roles//,/, }"
  echo "# (budget ${budget} MiB$( ((max < budget)) && echo ", nine tenths of this host's ${host} MiB is less"))."
  echo "# To change it, run systemctl edit tenko and set MemoryHigh= and MemoryMax= under"
  echo "# [Service] (infinity removes the cap); the installer rewrites this file, not the override."
  echo "[Service]"
  echo "MemoryHigh=${high}M"
  echo "MemoryMax=${max}M"
}

step_memory() {
  [[ -d "$DROPIN_DIR" ]] || run install -d -m 0755 "$DROPIN_DIR"
  if memory_dropin "$PREPARE_ROLES" "$(host_memory_mib)" | put "$DROPIN_MEMORY" 0644 root:root; then
    ok "Capped the service's memory at $(sed -n 's/^MemoryMax=//p' "$DROPIN_MEMORY" 2>/dev/null || echo "the roles' budget") (${DROPIN_MEMORY})"
    UNIT_CHANGED=1
  fi
  return 0
}

step_unit() {
  local changed=0
  [[ -d /etc/systemd/system ]] || run install -d -m 0755 /etc/systemd/system
  unit_text | put "$UNIT" 0644 root:root && changed=1
  if [[ "$KEK_MODE" == file || "$KEK_MODE" == config ]]; then
    [[ -d "$DROPIN_DIR" ]] || run install -d -m 0755 "$DROPIN_DIR"
    # A drop-in instead of an edited unit: the shipped unit stays as released (a rerun
    # replaces it), and the empty LoadCredentialEncrypted= resets the credential list.
    {
      echo "# Written by the Tenko installer. The key-encryption key is not a systemd credential"
      echo "# on this host: no LoadCredentialEncrypted= (an empty assignment resets the list),"
      echo "# and tenko.toml's [kek] section decides the provider."
      echo "[Service]"
      echo "LoadCredentialEncrypted="
      echo "UnsetEnvironment=TENKO_KEK__PROVIDER TENKO_KEK__CREDENTIAL"
    } | put "$DROPIN_KEK" 0644 root:root && changed=1
  elif [[ -f "$DROPIN_KEK" ]]; then
    run rm -f "$DROPIN_KEK"
    changed=1
  fi
  if [[ "$DATA_DIR" != "$DEFAULT_DATA_DIR" ]]; then
    [[ -d "$DROPIN_DIR" ]] || run install -d -m 0755 "$DROPIN_DIR"
    {
      echo "# Written by the Tenko installer: the data directory is ${DATA_DIR}."
      echo "[Service]"
      echo "Environment=TENKO_DATA_DIR=${DATA_DIR}"
      echo "ReadWritePaths=${DATA_DIR}"
      echo "NoExecPaths=${DATA_DIR}"
      echo "ExecPaths=-${DATA_DIR}/updates -${DATA_DIR}/plugins"
      echo "ExecStartPre="
      echo "ExecStartPre=-${DATA_DIR}/updates/current/tenko upgrade layout --data-dir ${DATA_DIR}"
      echo "ExecStart="
      echo "ExecStart=${DATA_DIR}/updates/current/tenko serve --config ${CONFIG}"
    } | put "$DROPIN_DATA" 0644 root:root && changed=1
  elif [[ -f "$DROPIN_DATA" ]]; then
    run rm -f "$DROPIN_DATA"
    changed=1
  fi
  # The drop-ins of the roles (probe.conf, dhcp-direct.conf) are step_prepare's.
  if ((changed)); then
    if [[ -f "$DROPIN_KEK" || -f "$DROPIN_DATA" || -f "$DROPIN_PROBE" || -f "$DROPIN_DHCP" ]]; then
      ok "Installed the unit ${UNIT} with drop-ins in ${DROPIN_DIR}"
    else
      ok "Installed the unit ${UNIT}"
    fi
    UNIT_CHANGED=1
  else
    ok "The unit is current"
  fi
}

# ── What the roles need: the dependency check ───────────────────────────────────────────────
# The prepared roles (PREPARE_ROLES: every role outside Hardened, the chosen ones under
# Hardened) need, from root: the drop-ins that grant CAP_NET_RAW (and a running service that
# has it), their ports on the host firewall when firewalld or ufw is active, systemd-resolved's
# stub listener off for the dns role on every address, and the record prepared-roles that
# the node reads. deps_check lists what is missing (TODO_*) with the step that sets it up;
# step_prepare asks once and runs them. Nothing here is run as root on behalf of the service:
# the service only reads the record.

# wanted_dropins: the drop-ins of the prepared roles, one per line. Outside Hardened both
# (the probe's raw methods, the dhcp role's direct mode whenever it is configured); under
# Hardened probe.conf with the probe role, dhcp-direct.conf with a direct listener.
wanted_dropins() {
  in_set probe "$PREPARE_ROLES" && echo probe.conf
  if in_set dhcp "$PREPARE_ROLES" && { [[ "$PROFILE" != hardened ]] || dhcp_direct_wanted "$CONFIG"; }; then
    echo dhcp-direct.conf
  fi
  return 0
}

# dropin_text <name>: the shipped text of a role's drop-in.
dropin_text() {
  case "$1" in
  probe.conf) probe_dropin_text ;;
  dhcp-direct.conf) dhcp_direct_dropin_text ;;
  esac
}

# present_dropins: the role drop-ins in place, one per line.
present_dropins() {
  local d
  for d in probe.conf dhcp-direct.conf; do
    if [[ -f "${PREP_DROPINS}/${d}" ]]; then echo "$d"; fi
  done
  return 0
}

# dns_ports: the ports of the dns role's listen addresses, once each.
dns_ports() { { dns_listen "$DNS_ADDRESS" | grep -oE ':[0-9]+"' | tr -d ':"' | sort -un; } || true; }

# wanted_ports: the ports of the prepared roles as <port>/<proto>, one per line: the API, the
# cluster port and the integration listener of the controller, TCP and UDP of the dns role,
# UDP 67 and 547 (DHCPv6) of the dhcp role.
wanted_ports() {
  local p
  echo "${API_PORT}/tcp"
  echo "${CLUSTER_PORT}/tcp"
  echo "${INTEGRATION_PORT}/tcp"
  if in_set dns "$PREPARE_ROLES"; then
    for p in $(dns_ports); do printf '%s/tcp\n%s/udp\n' "$p" "$p"; done
  fi
  if in_set dhcp "$PREPARE_ROLES"; then printf '67/udp\n547/udp\n'; fi
  return 0
}

# port_role <port/proto>: the role a port is for.
port_role() {
  case "$1" in
  "${API_PORT}/tcp" | "${CLUSTER_PORT}/tcp" | "${INTEGRATION_PORT}/tcp") echo controller ;;
  67/udp | 547/udp) echo dhcp ;;
  *) echo dns ;;
  esac
}

# firewall_kind: the active host firewall: firewalld, ufw or none.
FIREWALL=""
firewall_kind() {
  if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
    echo firewalld
  elif have ufw && ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
    echo ufw
  else
    echo none
  fi
}

# firewall_has <port/proto>: the active firewall lets the port in.
firewall_has() {
  case "$FIREWALL" in
  firewalld) firewall-cmd --query-port="$1" >/dev/null 2>&1 ;;
  ufw) ufw status 2>/dev/null | grep -E "^${1}[[:space:]]+ALLOW" >/dev/null ;;
  *) return 0 ;;
  esac
}

# state_add <key> <item>: the item added to a comma list of the state file, once.
state_add() {
  local list
  list="$(state_get "$1")"
  in_set "$2" "$list" || state_set "$1" "${list:+${list},}$2"
}

# service_lacks_net_raw: the running service's bounding set lacks CAP_NET_RAW (it started
# before its drop-in was put in place). Root reads the process's status; nothing is run.
service_lacks_net_raw() {
  ((SYSTEMD)) || return 1
  local pid bnd
  pid="$(systemctl show -p MainPID --value tenko 2>/dev/null || true)"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  bnd="$(sed -n 's/^CapBnd:[[:space:]]*//p' "/proc/${pid}/status" 2>/dev/null || true)"
  [[ "$bnd" =~ ^[0-9a-fA-F]+$ ]] || return 1
  (((16#$bnd >> 13) & 1)) && return 1
  return 0
}

# record_text <roles>: the record of what this machine is prepared for, read by the node at
# start (crates/tenko/src/prepared.rs). No date in it: a rerun that changes nothing leaves it.
record_text() {
  local roles="$1" dropins ports stub=absent
  dropins="$(present_dropins | paste -sd, -)"
  ports="$(PREPARE_ROLES="$roles" wanted_ports | paste -sd, -)"
  if ((STUB_OFF)) || [[ "$(state_get resolved_stub_off)" == 1 ]]; then
    stub=off
  elif keep_stub; then
    stub=kept
  fi
  cat <<RECORD_END
# Written by the Tenko installer (deploy/install.sh): what this machine is prepared for.
# tenko serve reads it at start and reports it per role (GET /api/v1/system/status, the
# Nodes page); it changes nothing and nothing in it is run. A rerun of the installer rewrites
# it; bash install.sh --check compares the machine with it.
[prepared]
profile=${PROFILE}
roles=${roles}
dropins=${dropins}
ports=${ports}
firewall=${FIREWALL:-none}
resolved_stub=${stub}
RECORD_END
}

TODO_TEXT=() TODO_FIX=() TODO_ROLE=() DEP_OK=() DEP_NOTES=()
todo() {
  TODO_ROLE+=("$1")
  TODO_TEXT+=("$2")
  TODO_FIX+=("$3")
}

# deps_check: what the prepared roles need and this machine lacks (TODO_*), what is in place
# (DEP_OK) and what the operator decided otherwise (DEP_NOTES).
deps_check() {
  TODO_TEXT=() TODO_FIX=() TODO_ROLE=() DEP_OK=() DEP_NOTES=()
  FIREWALL="$(firewall_kind)"
  local d f p role wanted
  wanted="$(wanted_dropins)"
  for d in $wanted; do
    f="${PREP_DROPINS}/${d}"
    role=probe
    [[ "$d" == dhcp-direct.conf ]] && role=dhcp
    if [[ ! -f "$f" ]]; then
      todo "$role" "the drop-in ${f} (CAP_NET_RAW for the ${role} role)" "fix_dropin ${d}"
    elif [[ "$(dropin_text "$d" | sha256sum)" != "$(sha256sum <"$f")" ]]; then
      DEP_NOTES+=("${f} differs from the one the installer ships; it is left as it is")
    else
      DEP_OK+=("the drop-in ${f}")
    fi
  done
  # Under Hardened a drop-in that no prepared role needs any more goes (a file that differs
  # from the shipped one is the operator's and stays).
  if [[ "$PROFILE" == hardened ]]; then
    for d in probe.conf dhcp-direct.conf; do
      f="${PREP_DROPINS}/${d}"
      [[ -f "$f" ]] || continue
      grep -qx "$d" <<<"$wanted" && continue
      [[ "$(dropin_text "$d" | sha256sum)" == "$(sha256sum <"$f")" ]] || continue
      todo - "removing ${f}: no role prepared under Hardened needs it" "fix_remove_dropin ${d}"
    done
  fi
  if [[ -n "$wanted" ]] && ((ACTIVE)) && ! grep -q '^fix_dropin' < <(printf '%s\n' "${TODO_FIX[@]}") &&
    service_lacks_net_raw; then
    todo probe "a restart of the running service, which lacks CAP_NET_RAW (it started before its drop-in)" fix_restart
  fi
  # Where the server looks for it (never on PATH).
  if [[ -x /usr/sbin/ip || -x /usr/bin/ip || -x /sbin/ip || -x /bin/ip ]]; then
    DEP_OK+=("ip (iproute2), with which the server reads the neighbor tables and the default routes")
  else
    DEP_NOTES+=("ip is missing: install the package iproute2, or the scan methods arp and nd fail and the topology has no default route")
  fi
  if [[ "$FIREWALL" == none ]]; then
    DEP_OK+=("no host firewall is active (firewalld, ufw); the network's firewall must let in $(wanted_ports | paste -sd, - | sed 's/,/, /g')")
  else
    for p in $(wanted_ports); do
      if firewall_has "$p"; then
        DEP_OK+=("${p} is open on ${FIREWALL}")
      else
        todo "$(port_role "$p")" "${p} on ${FIREWALL}" "fix_port ${p}"
      fi
    done
  fi
  if in_set dns "$PREPARE_ROLES" && ((!STUB_OFF)) && dns_binds_wildcard "$DNS_ADDRESS" && resolved_stub_holds_53; then
    if keep_stub; then
      DEP_NOTES+=("systemd-resolved's stub listener holds 127.0.0.53:53 and --keep-resolved-stub keeps it: the dns role needs [dns] listen on this host's addresses in ${CONFIG}")
    else
      todo dns "systemd-resolved's stub listener off: it holds 127.0.0.53:53, which the dns role on every address needs" fix_stub
    fi
  fi
  if [[ ! -f "$PREP_RECORD" ]] || [[ "$(record_text "$PREPARE_ROLES" | sha256sum)" != "$(sha256sum <"$PREP_RECORD")" ]]; then
    todo - "the record ${PREP_RECORD} of what this machine is prepared for" fix_record
  fi
  return 0
}

fix_dropin() {
  [[ -d "$PREP_DROPINS" ]] || run install -d -m 0755 "$PREP_DROPINS"
  dropin_text "$1" | put "${PREP_DROPINS}/$1" 0644 root:root || true
  UNIT_CHANGED=1
  ok "Installed the drop-in ${PREP_DROPINS}/$1 (CAP_NET_RAW)"
}
fix_remove_dropin() {
  run rm -f "${PREP_DROPINS}/$1"
  UNIT_CHANGED=1
  ok "Removed ${PREP_DROPINS}/$1"
}
fix_restart() { NEED_RESTART=1; }
fix_port() {
  case "$FIREWALL" in
  firewalld)
    run firewall-cmd --quiet --permanent --add-port="$1"
    run firewall-cmd --quiet --add-port="$1"
    ;;
  ufw) run ufw allow "$1" comment 'Tenko DDI' ;;
  esac
  state_set firewall "$FIREWALL"
  state_add firewall_ports "$1"
  ok "Opened ${1} on ${FIREWALL}"
}
fix_stub() { resolved_stub_off; }
# fix_record: the record, with the roles whose needs are all in place (RECORD_ROLES).
fix_record() {
  local dir
  dir="$(dirname "$PREP_RECORD")"
  [[ -d "$dir" ]] || run install -d -m 0750 -o root -g tenko "$dir"
  if record_text "${RECORD_ROLES:-$PREPARE_ROLES}" | put "$PREP_RECORD" 0640 root:tenko; then
    ok "Recorded in ${PREP_RECORD}: prepared for ${RECORD_ROLES:-$PREPARE_ROLES}"
  fi
}

# step_prepare: the dependency check; what is missing is listed and, after one question (yes
# by default, --yes answers yes), set up. With --check only the report.
NEED_RESTART=0 RECORD_ROLES=""
step_prepare() {
  local i parts=() gaps="" role
  if ((OPT_KEEP_STUB && !OPT_CHECK)); then state_set keep_resolved_stub 1; fi
  deps_check
  for i in "${DEP_NOTES[@]}"; do warn "$i"; done
  if ((OPT_CHECK)); then
    for i in "${DEP_OK[@]}"; do ok "$i"; done
    for i in "${!TODO_TEXT[@]}"; do warn "missing (${TODO_ROLE[i]/#-/the machine}): ${TODO_TEXT[i]}"; done
    return 0
  fi
  if ((${#TODO_TEXT[@]} == 0)); then
    ok "Prepared for the roles ${PREPARE_ROLES//,/, }$([[ "$PROFILE" == hardened ]] && echo " (Hardened: the chosen roles only)")"
    return 0
  fi
  info "The roles ${PREPARE_ROLES//,/, } need what this machine lacks:"
  for i in "${TODO_TEXT[@]}"; do printf '      - %s\n' "$i"; done
  if ask_yes_no "Set up what the roles need now?

$(printf -- '- %s\n' "${TODO_TEXT[@]}")

Choose no to leave the machine as it is: those roles then run without it, and bash install.sh --prepare sets it up later." yes; then
    for i in "${!TODO_FIX[@]}"; do
      [[ "${TODO_FIX[i]}" == fix_record ]] && continue
      read -ra parts <<<"${TODO_FIX[i]}"
      "${parts[@]}"
    done
    RECORD_ROLES="$PREPARE_ROLES"
  else
    # The record names only the roles whose needs are all in place.
    for i in "${!TODO_ROLE[@]}"; do
      role="${TODO_ROLE[i]}"
      [[ "$role" == - || "$role" == controller ]] || in_set "$role" "$gaps" || gaps+="${gaps:+,}${role}"
    done
    RECORD_ROLES="controller"
    for role in dns dhcp probe; do
      in_set "$role" "$PREPARE_ROLES" && ! in_set "$role" "$gaps" && RECORD_ROLES+=",${role}"
    done
    warn "Left as it is${gaps:+: the role(s) ${gaps//,/, } run without what they miss}; bash install.sh --prepare sets it up later"
  fi
  if [[ ! -f "$PREP_RECORD" ]] || [[ "$(record_text "$RECORD_ROLES" | sha256sum)" != "$(sha256sum <"$PREP_RECORD")" ]]; then
    fix_record
  fi
}

step_start() {
  if ((OPT_NO_START)); then
    ok "Not started (--no-start). Start it with: systemctl enable --now tenko"
    return 0
  fi
  ((UNIT_CHANGED)) && run systemctl daemon-reload
  if ! systemctl is-enabled --quiet tenko 2>/dev/null; then
    run systemctl enable tenko
  fi
  if ((ACTIVE)) && ((!UPGRADED)) && ((UNIT_CHANGED || WROTE_CONFIG || NEED_RESTART)); then
    info "Restarting tenko for the changed unit or configuration"
    run systemctl restart tenko
  elif ! systemctl is-active --quiet tenko 2>/dev/null || ((UPGRADED)); then
    info "Starting tenko"
    run systemctl reset-failed tenko 2>/dev/null || true
    run systemctl start --no-block tenko
  fi
  ((OPT_DRY)) && return 0
  wait_ready
}

# wait_ready: until `tenko health` answers. The account runs the client, root's copy of the
# release, over loopback with the CA root of its data directory (as_tenko), so root parses
# neither the certificate nor the node's answers; it shows the answer and the journal through
# `clean`.
wait_ready() {
  local deadline=$((SECONDS + ${TENKO_READY_SECONDS:-180})) state status ca="${DATA_DIR}/tls/ca-root.pem"
  stage_for_account
  info "Waiting for the node to become ready (tenko health)"
  while ((SECONDS < deadline)); do
    state="$(systemctl show -p ActiveState --value tenko 2>/dev/null || true)"
    if [[ "$state" == failed ]]; then
      status="$(systemctl show -p ExecMainStatus --value tenko 2>/dev/null || true)"
      start_failed "$status"
      return 0
    fi
    if [[ "$state" == active ]] &&
      as_tenko "$NEW_BIN" health --url "https://localhost:${API_PORT}" --ca-file "$ca" >/dev/null 2>&1; then
      ok "The node is ready: $(as_tenko "$NEW_BIN" health --live --url "https://localhost:${API_PORT}" --ca-file "$ca" 2>/dev/null | clean 1 || true)"
      return 0
    fi
    sleep 2
  done
  show_journal
  die "$E_START" "The node did not become ready in ${TENKO_READY_SECONDS:-180} s; see journalctl -u tenko"
}

# show_journal: the last lines of the unit's journal on standard error, through the filter
# (the service, the account, writes them).
show_journal() {
  journalctl -u tenko -n 30 --no-pager 2>/dev/null | clean 30 | sed 's/^/      /' >&2 || true
}

# start_failed <status>: a fresh sealed key that never reaches the server (status 243,
# CREDENTIALS, or the kek start step failing with status 4) becomes a plain file once: the
# server stopped at its first step and encrypted nothing. Anything else stops with the journal.
RETRIED_KEK=0
start_failed() {
  local status="$1" invocation kek_failed=0
  invocation="$(systemctl show -p InvocationID --value tenko 2>/dev/null || true)"
  if [[ "$status" == 4 && -n "$invocation" ]] &&
    journalctl --no-pager -q "_SYSTEMD_INVOCATION_ID=${invocation}" 2>/dev/null | grep 'vault.kek.unavailable' >/dev/null; then
    kek_failed=1
  fi
  if [[ "$status" == 243 || "$kek_failed" == 1 ]] && [[ "$KEK_MODE" == sealed && "$FRESH_KEY" == 1 && "$RETRIED_KEK" == 0 ]]; then
    RETRIED_KEK=1
    warn "The server did not receive the sealed key (status ${status}); it stopped at its first step, so the key becomes a plain file instead"
    local key
    key="$(systemd-creds decrypt --name=tenko_kek "$KEK_CRED" - 2>/dev/null || true)"
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] || key="$(new_key)"
    KEK_MODE="" KEK_TARGET="file" KEK_REASON="the server did not receive the sealed credential here (status ${status})" NEW_KEY="$key"
    rm -f "$KEK_CRED"
    step_kek
    config_add_kek_file
    step_config_check
    step_unit
    systemctl daemon-reload
    systemctl reset-failed tenko || true
    systemctl start --no-block tenko
    wait_ready
    return 0
  fi
  show_journal
  if [[ "$status" == 226 || "$status" == 218 ]] && [[ -n "$IN_CONTAINER" ]]; then
    err "The unit's sandbox needs privileges this container lacks (status ${status}); deploy/README.md, LXC, has the drop-in that relaxes only the failing options"
  fi
  die "$E_START" "tenko failed to start (status ${status:-unknown}); see journalctl -u tenko"
}

# step_setup: the setup token, read as the account (read_setup_token: nothing when setup is
# complete already), and with --admin first-run setup over loopback by root's copy of the
# release (NEW_BIN in TMP, never the layout's binary), run as the account like wait_ready's
# client: the password through a pipe, the token in the environment, never in an argument;
# the command's output lands in a file of root's and is shown through the filter.
SETUP_TOKEN="" SETUP_DONE=0
step_setup() {
  ((OPT_NO_START || OPT_DRY)) && return 0
  SETUP_TOKEN="$(read_setup_token)"
  [[ -n "$SETUP_TOKEN" && -n "$ADMIN" ]] || return 0
  info "Completing first-run setup with the administrator ${ADMIN}"
  local rc=0
  printf '%s\n' "$PASSWORD" | TENKO_SETUP_TOKEN="$SETUP_TOKEN" as_tenko --stdin "$NEW_BIN" setup \
    --url "https://localhost:${API_PORT}" --ca-file "${DATA_DIR}/tls/ca-root.pem" --admin "$ADMIN" \
    --host-name "$HOST_NAME" --profile "$PROFILE" --language "$LANGUAGE" --password-stdin >"${TMP}/setup.log" 2>&1 || rc=$?
  PASSWORD=""
  if ((rc != 0)); then
    clean <"${TMP}/setup.log" | sed 's/^/      /' >&2
    SETUP_FAILED="$rc"
    err "tenko setup failed (exit ${rc}); the node runs, complete setup in the browser with the token below"
    return 0
  fi
  SETUP_DONE=1 SETUP_TOKEN=""
  ok "First-run setup is complete: ${ADMIN} is the administrator, profile ${PROFILE}"
}

# print_setup_token: --setup-token: the token of this node on standard output and nothing
# else, for a script or an operator at root's prompt; exit 1 with the reason when there is
# none. The token is read as the account in a session of its own and kept only in its shape.
print_setup_token() {
  local token
  [[ "$(id -u)" == 0 ]] || die "$E_HOST" "Run as root (sudo bash install.sh --setup-token)"
  [[ -f "$UNIT" && -f "$CONFIG" ]] || die "$E_USAGE" "Tenko is not installed here (${UNIT}, ${CONFIG})"
  TMP="$(mktemp -d)"
  data_dir_from_dropin
  token="$(read_setup_token)"
  [[ -n "$token" ]] ||
    die "$E_FAIL" "No setup token in ${DATA_DIR}: first-run setup is complete, or the server has not started on it yet (journalctl -u tenko)"
  printf '%s\n' "$token"
  exit 0
}

# data_dir_from_dropin: an installation with another data directory names it in its drop-in.
data_dir_from_dropin() {
  if [[ -z "$OPT_DATA_DIR" && -f "$DROPIN_DATA" ]]; then
    DATA_DIR="$(sed -n 's/^Environment=TENKO_DATA_DIR=//p' "$DROPIN_DATA" | tail -n 1)"
    DATA_DIR="${DATA_DIR:-$DEFAULT_DATA_DIR}"
  fi
}

# token_command: how an operator prints the setup token again, at root's prompt: this script,
# or the same pattern by hand (the account in a session of its own, without root's environment
# and terminal, the output filtered).
token_command() {
  printf 'bash install.sh --setup-token'
}
token_command_by_hand() {
  printf "env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- cat %s/setup-token </dev/null 2>&1 | tr -cd '\\\\n[:print:]'" "$DATA_DIR"
}

summary() {
  local ip url fp="" SHOWN_VERSION="$NEW_VERSION"
  # A newer version that runs already (an older binary was given) is the one to name.
  if [[ -n "$OLD_VERSION" && "$(version_cmp "$OLD_VERSION" "$NEW_VERSION")" == 1 ]]; then
    SHOWN_VERSION="$OLD_VERSION"
  fi
  ip="$(primary_ipv4 || true)"
  url="https://${HOST_NAME}:${API_PORT}/"
  echo
  if ((CHANGED == 0)); then
    bold "  Tenko ${SHOWN_VERSION} is installed and up to date; nothing was changed"
  elif ((OPT_DRY)); then
    bold "  Dry run: the steps above were printed, nothing was changed"
    return 0
  else
    bold "  Tenko ${SHOWN_VERSION} is installed"
  fi
  # The fingerprint is the account's computation (ca_fingerprint), shown in its shape only.
  ((OPT_NO_START)) || fp="$(ca_fingerprint)"
  printf '    %-14s %s\n' "Web UI:" "$url"
  [[ -n "$ip" ]] && printf '    %-14s %s\n' "" "https://${ip}:${API_PORT}/"
  [[ -n "$fp" ]] && printf '    %-14s %s\n' "CA root:" "${DATA_DIR}/tls/ca-root.pem (SHA-256 ${fp})"
  if ((SETUP_DONE)); then
    printf '    %-14s %s\n' "Administrator:" "$ADMIN (sign in at the URL)"
  elif [[ -n "$SETUP_TOKEN" ]]; then
    # round2: the token is shown once here; say so and where it comes from again.
    printf '    %-14s %s\n' "Setup token:" "$SETUP_TOKEN" "" "(a one-time token, valid while setup is open; it changes at every start)" \
      "" "(print it again: $(token_command), or by hand:" "" " $(token_command_by_hand))"
  elif ((OPT_NO_START)); then
    printf '    %-14s %s\n' "Setup:" "after the first start: $(token_command), or by hand:" "" " $(token_command_by_hand)"
  fi
  printf '    %-14s %s\n' "Next:" "docs/QUICKSTART.md in the repository: the roles, a first network, the firewall ports."
  printf '    %-14s %s\n' "Data:" "$DATA_DIR" "Configuration:" "$CONFIG"
  printf '    %-14s %s\n' "Command line:" "${CLI_LINK}, the version that runs, for the members of ${CLI_GROUP}:" \
    "" "usermod -aG ${CLI_GROUP} <account> (an account that operates Tenko; never root)"
  ((USE_SELF_DONE)) && printf '    %-14s %s\n' "Host resolver:" "127.0.0.1 (Tenko; --uninstall restores the previous one)"
  # WP7.5: the dhcp role needs an address to listen on, and direct mode a drop-in.
  # The roles: what the machine is prepared for, and what the node starts with.
  printf '    %-14s %s\n' "Roles:" "the node starts with ${ROLES//,/, }; the Nodes page of the web UI changes the set" \
    "Prepared for:" "${RECORD_ROLES:-$PREPARE_ROLES}" "" "(${PREPARED_FILE}; bash install.sh --check compares)"
  if [[ "$PROFILE" == hardened ]]; then
    printf '    %-14s %s\n' "" "Hardened: only these roles are prepared; bash install.sh --prepare --roles <roles> adds one."
  fi
  if [[ "${FIREWALL:-none}" == none ]]; then
    printf '    %-14s %s\n' "Firewall:" "no host firewall is active; the network's must let in $(wanted_ports | paste -sd, - | sed 's/,/, /g')"
  else
    printf '    %-14s %s\n' "Firewall:" "the ports of the prepared roles are open on ${FIREWALL}"
  fi
  # WP7.5: the dhcp role needs an address to listen on, and direct mode a drop-in.
  if [[ "$ROLES" == *dhcp* ]] || in_set dhcp "$PREPARE_ROLES"; then
    printf '    %-14s %s\n' "DHCP:" "set [dhcp] listen in ${CONFIG} (relay mode: the node's address, the gateway relays to it;" \
      "" "direct mode: an interface, which needs the drop-in ${DROPIN_DHCP}" \
      "" "that bash install.sh --prepare puts in place); then restart the service."
    if [[ "$ROLES" != *probe* ]]; then
      printf '    %-14s %s\n' "" "Conflict detection (docs/dhcp.md, section 14.5) is off without the probe role:" \
        "" "switch on the probe role on the Nodes page."
    fi
  fi
  if [[ -f "$DROPIN_PROBE" ]]; then
    printf '    %-14s %s\n' "Probe:" "${DROPIN_PROBE} grants CAP_NET_RAW (ARP for the dhcp role's conflict" \
      "" "detection, the raw scan methods)."
  fi
  case "$KEK_MODE" in
  sealed)
    printf '    %-14s %s\n' "Key:" "${KEK_CRED} (sealed with systemd-creds to this host)"
    printf '    %-14s %s\n' "Back it up:" "systemd-creds decrypt --name=tenko_kek ${KEK_CRED} -   (keep the output offline)"
    ;;
  file)
    printf '    %-14s %s\n' "Key:" "${KEK_FILE} (a plain file, not sealed)"
    printf '    %-14s %s\n' "Back it up:" "cat ${KEK_FILE}   (keep the output offline)"
    ;;
  config) printf '    %-14s %s\n' "Key:" "as [kek] of ${CONFIG} says (default ${DATA_DIR}/kek, inside the data directory)" ;;
  esac
  printf '    %-14s %s\n' "" "A backup needs the data directory and the key, kept in different places;" \
    "" "a store restored without its key cannot open its secrets."
  printf '    %-14s %s\n' "Logs:" "journalctl -u tenko" "Upgrade:" "run this script again" \
    "Remove:" "bash install.sh --uninstall   (keeps the data and the key; --purge removes them)"
  echo
}

# ── Uninstall ───────────────────────────────────────────────────────────────────────────────
# close_firewall_ports: the ports the installer opened (the state file lists them), closed
# again; ports that were open before the installer stay.
close_firewall_ports() {
  local fw ports p
  fw="$(state_get firewall)"
  ports="$(state_get firewall_ports)"
  [[ -n "$fw" && -n "$ports" ]] || return 0
  for p in ${ports//,/ }; do
    case "$fw" in
    firewalld)
      if have firewall-cmd; then
        { run firewall-cmd --quiet --permanent --remove-port="$p" && run firewall-cmd --quiet --remove-port="$p"; } || true
      fi
      ;;
    ufw) if have ufw; then run ufw delete allow "$p" || true; fi ;;
    esac
  done
  ok "Closed the ports the installer opened on ${fw}: ${ports//,/, }"
}

uninstall() {
  local link
  is_old_bootstrap && OLD_BOOTSTRAP=1
  [[ -f "$UNIT" || -L "$CLI_LINK" || "$OLD_BOOTSTRAP" == 1 ]] || ((OPT_PURGE)) || {
    ok "Tenko is not installed; nothing to remove"
    return 0
  }
  if ((OPT_PURGE)) && ((!OPT_YES)); then
    local answer=""
    [[ -n "$TTY" ]] || die "$E_USAGE" "--purge without --yes needs a terminal to confirm"
    printf 'This deletes %s, %s (the key and the configuration), %s and the account tenko.\nType purge to go on: ' \
      "$DATA_DIR" "$ETC" "$LOG_DIR" >"$TTY"
    IFS= read -r answer <"$TTY" || canceled
    [[ "$answer" == purge ]] || canceled
  fi
  restore_host_resolver
  if ((SYSTEMD)) && [[ -f "$UNIT" ]]; then
    systemctl is-active --quiet tenko 2>/dev/null && run systemctl stop tenko
    systemctl is-enabled --quiet tenko 2>/dev/null && run systemctl disable tenko
  fi
  [[ -f "$DROPIN_KEK" ]] && run rm -f "$DROPIN_KEK"
  [[ -f "$DROPIN_DATA" ]] && run rm -f "$DROPIN_DATA"
  [[ -f "$DROPIN_PROBE" ]] && run rm -f "$DROPIN_PROBE"
  [[ -f "$DROPIN_DHCP" ]] && run rm -f "$DROPIN_DHCP"
  [[ -f "$DROPIN_MEMORY" ]] && run rm -f "$DROPIN_MEMORY"
  [[ -d "$DROPIN_DIR" ]] && [[ -z "$(ls -A "$DROPIN_DIR")" ]] && run rmdir "$DROPIN_DIR"
  [[ -f "$UNIT" ]] && run rm -f "$UNIT"
  ((SYSTEMD)) && run systemctl daemon-reload
  ((OLD_BOOTSTRAP)) && run rm -f "$OLD_BIN"
  [[ -L "$CLI_LINK" ]] && run rm -f "$CLI_LINK"
  [[ -d "$CLI_DIR" && -z "$(ls -A "$CLI_DIR")" ]] && run rmdir "$CLI_DIR"
  [[ -d /opt/tenko && -z "$(ls -A /opt/tenko)" ]] && run rmdir /opt/tenko
  [[ -f "$PROFILE_D" ]] && run rm -f "$PROFILE_D"
  [[ -f "$ROOT_CMD" ]] && run rm -f "$ROOT_CMD"
  ok "Removed the service and the command line (${CLI_LINK}, ${PROFILE_D}, ${ROOT_CMD})"
  close_firewall_ports
  # The record describes the drop-ins and the ports, which are gone now.
  [[ -f "$PREPARED_FILE" ]] && run rm -f "$PREPARED_FILE"
  # From here on nothing of the account's may still run: a process of it could change the
  # data directory while it is removed, and userdel refuses while one exists. The stopped
  # service gets a few seconds to end.
  local pids=""
  if ((!OPT_DRY)) && ! wait_account_gone; then
    pids="$(account_pids | paste -sd, -)"
  fi
  ((OPT_PURGE)) || remove_updates "$pids"
  if [[ "$(state_get resolved_stub_off)" == 1 ]]; then
    run rm -f "$RESOLVED_DROPIN"
    link="$(state_get resolv_conf_link)"
    [[ -n "$link" ]] && run ln -sfn "$link" /etc/resolv.conf
    ((SYSTEMD)) && run systemctl restart systemd-resolved
    ok "systemd-resolved listens on 127.0.0.53 again"
  fi
  if ((OPT_PURGE)) && [[ -n "$pids" ]]; then
    warn "Processes of the account tenko are still running (pid ${pids}); ${DATA_DIR}, ${ETC}, ${LOG_DIR} and the account are kept. Stop them (systemctl stop tenko; pkill -u tenko) and run bash install.sh --uninstall --purge again"
    PURGE_LEFT=1
  elif ((OPT_PURGE)); then
    # The unit is gone and the account runs nothing: the directories go as root, each on
    # its own file system (a mount inside them is left), and a link is removed, not followed.
    [[ -d "$DATA_DIR" ]] && run rm -rf --one-file-system "$DATA_DIR"
    [[ -d "$ETC" ]] && run rm -rf --one-file-system "$ETC"
    [[ -d "$LOG_DIR" ]] && run rm -rf --one-file-system "$LOG_DIR"
    id -u tenko >/dev/null 2>&1 && run userdel tenko
    getent group "$CLI_GROUP" >/dev/null 2>&1 && run groupdel "$CLI_GROUP"
    ok "Purged ${DATA_DIR}, ${ETC}, ${LOG_DIR}, the account tenko and the group ${CLI_GROUP}"
  else
    [[ -f "$STATE_FILE" ]] && run rm -f "$STATE_FILE"
    ok "Kept ${DATA_DIR}, ${ETC} (configuration and key) and the account tenko; --purge removes them"
  fi
}

# remove_updates <pids>: <data_dir>/updates holds binaries (one per version, plus the links
# current and previous), not data; the next install's `tenko upgrade layout` recreates it. It
# is the account's directory, so the account removes it (root deletes nothing inside the
# data directory); a directory that is not the account's own, or one a running process of
# the account may still use, is left as it is.
PURGE_LEFT=0
remove_updates() {
  local dir="${DATA_DIR}/updates" pids="$1"
  [[ -e "$dir" || -L "$dir" ]] || return 0
  if [[ -n "$pids" ]]; then
    warn "Processes of the account tenko are still running (pid ${pids}); ${dir} is left as it is"
    return 0
  fi
  if [[ -L "$dir" ]] || [[ "$(stat -c %U "$dir" 2>/dev/null)" != tenko ]]; then
    warn "${dir} is not the account's own directory (a link, or another owner); left as it is"
    return 0
  fi
  CHANGED=$((CHANGED + 1))
  if ((OPT_DRY)); then
    printf '  [dry-run] rm -rf --one-file-system %s (as tenko)\n' "$dir"
    return 0
  fi
  if as_tenko rm -rf --one-file-system "$dir" >"${TMP}/rm.out" 2>&1; then
    ok "Removed ${dir} (the binaries of the installed versions; a reinstall starts the layout afresh, so going back to the previous version is not possible after an uninstall)"
  else
    warn "Could not remove ${dir} as the account: $(clean 3 <"${TMP}/rm.out" | tr '\n' ' ')"
  fi
}

# ── Repair ──────────────────────────────────────────────────────────────────────────────────
# repair: --repair, the one root step for a node that an installer up to 0.0.11 set up
# (docs/upgrades.md, section 9.5): the unit without the bootstrap binary in its start-up step,
# the command line and its gate (step_cli), and the bootstrap binary removed. It downloads
# nothing and runs no Tenko binary but the old bootstrap's --version (a file of root's); it
# changes no configuration and no data, says what it changed, and on a node in that shape
# already changes nothing.
repair() {
  [[ -f "$UNIT" && -f "$CONFIG" ]] ||
    die "$E_USAGE" "Tenko is not installed here (${UNIT}, ${CONFIG}); run bash install.sh without --repair"
  detect_installed
  [[ -n "$OLD_RUNNING" ]] ||
    die "$E_USAGE" "${DATA_DIR}/updates/current names no version: the service has not started from the version layout yet; run bash install.sh without --repair"
  if ((ACTIVE)); then info "Installed: Tenko ${OLD_RUNNING}, running"; else info "Installed: Tenko ${OLD_RUNNING}, not running"; fi
  UNIT_CHANGED=0
  step_unit
  step_cli
  ((SYSTEMD && UNIT_CHANGED)) && run systemctl daemon-reload
  if ((SYSTEMD && CHANGED > 0 && ACTIVE)); then
    if ((OPT_NO_START)); then
      ok "Not restarted (--no-start): systemctl restart tenko applies the repair"
    else
      info "Restarting tenko with the repaired shape"
      # Type=notify: systemctl returns once the server reports ready, or fails.
      if ! run systemctl restart tenko; then
        show_journal
        die "$E_START" "tenko failed to start with the repaired unit; see journalctl -u tenko"
      fi
    fi
  fi
  echo
  if ((CHANGED == 0)); then
    bold "  This node runs one version, ${OLD_RUNNING}; nothing was changed"
  elif ((OPT_DRY)); then
    bold "  Dry run: the steps above were printed, nothing was changed"
  else
    bold "  This node runs one version, ${OLD_RUNNING}: the server, the unit's start-up step and ${CLI_LINK}"
    printf '    %-14s %s\n' "Command line:" "for the members of ${CLI_GROUP}: usermod -aG ${CLI_GROUP} <account> (never root)"
  fi
  exit 0
}

# ── Arguments ───────────────────────────────────────────────────────────────────────────────
need() { [[ $# -ge 2 && -n "$2" ]] || die "$E_USAGE" "$1 needs a value"; }
parse_args() {
  while (($#)); do
    case "$1" in
    -y | --yes) OPT_YES=1 ;;
    --dry-run) OPT_DRY=1 ;;
    --no-start) OPT_NO_START=1 ;;
    --reconfigure) OPT_RECONFIGURE=1 ;;
    --uninstall) OPT_UNINSTALL=1 ;;
    --purge) OPT_PURGE=1 ;;
    --password-stdin) OPT_PASSWORD_STDIN=1 ;;
    --keep-resolved-stub) OPT_KEEP_STUB=1 ;;
    --check) OPT_CHECK=1 ;;
    --prepare) OPT_PREPARE=1 ;;
    --print-unit)
      unit_text
      exit 0
      ;;
    --use-self) OPT_USE_SELF=1 ;;
    -h | --help)
      usage
      exit 0
      ;;
    --roles) need "$@"; OPT_ROLES="$2" SET_ROLES=1; shift ;;
    --modules) need "$@"; OPT_MODULES="$2" SET_MODULES=1; shift ;;
    --profile) need "$@"; OPT_PROFILE="$2"; shift ;;
    --host-name) need "$@"; OPT_HOST="$2"; shift ;;
    --dns-address) need "$@"; OPT_DNS_ADDRESS="$2" SET_DNS_ADDRESS=1; shift ;;
    --forwarders) need "$@"; OPT_FORWARDERS="$2" SET_FORWARDERS=1; shift ;;
    --data-dir) need "$@"; OPT_DATA_DIR="${2%/}"; shift ;;
    --version) need "$@"; OPT_VERSION="${2#v}"; shift ;;
    --language) need "$@"; OPT_LANGUAGE="$2"; shift ;;
    --admin) need "$@"; OPT_ADMIN="$2" SET_ADMIN=1; shift ;;
    --binary) need "$@"; OPT_BINARY="$2"; shift ;;
    --token) need "$@"; OPT_TOKEN="$2" TOKEN_FLAG=1; shift ;;
    --token-stdin) OPT_TOKEN_STDIN=1 ;;
    --setup-token) OPT_SETUP_TOKEN=1 ;;
    --repair) OPT_REPAIR=1 ;;
    --repo) need "$@"; OPT_REPO="$2"; shift ;;
    --release-url) need "$@"; OPT_RELEASE_URL="$2"; shift ;;
    --kek) need "$@"; OPT_KEK="$2"; shift ;;
    --*=*) set -- "${1%%=*}" "${1#*=}" "${@:2}"; continue ;;
    *) die "$E_USAGE" "Unknown option: $1 (see --help)" ;;
    esac
    shift
  done
  ((OPT_PURGE && !OPT_UNINSTALL)) && die "$E_USAGE" "--purge goes with --uninstall"
  ((OPT_CHECK && OPT_PREPARE)) && die "$E_USAGE" "--check reports and --prepare sets up; give one of them"
  ((OPT_UNINSTALL && (OPT_CHECK || OPT_PREPARE))) && die "$E_USAGE" "--check and --prepare do not go with --uninstall"
  ((OPT_RECONFIGURE && (OPT_CHECK || OPT_PREPARE))) && die "$E_USAGE" "--check and --prepare change no configuration; --reconfigure goes without them"
  ((OPT_SETUP_TOKEN && (OPT_UNINSTALL || OPT_CHECK || OPT_PREPARE || OPT_RECONFIGURE || OPT_DRY || OPT_REPAIR))) &&
    die "$E_USAGE" "--setup-token prints the token and does nothing else; give it alone"
  ((OPT_REPAIR && (OPT_UNINSTALL || OPT_CHECK || OPT_PREPARE || OPT_RECONFIGURE))) &&
    die "$E_USAGE" "--repair changes only the shape of the installation; give it alone (--dry-run and --data-dir go with it)"
  ((OPT_REPAIR)) && [[ -n "$OPT_BINARY" || "${OPT_VERSION:-latest}" != latest ]] &&
    die "$E_USAGE" "--repair downloads and installs nothing; run bash install.sh --binary or --version without --repair to install a release"
  OPT_VERSION="${OPT_VERSION:-latest}"
  OPT_REPO="${OPT_REPO:-${TENKO_REPO:-linkztream/tenko}}"
  # The token, in this order: --token (deprecated), the first line of standard input with
  # --token-stdin, TENKO_INSTALL_TOKEN, GITHUB_TOKEN. It is never printed, and the variables
  # are dropped from the environment of everything this script runs.
  local line
  if ((OPT_TOKEN_STDIN)); then
    IFS= read -r line || true
    [[ -n "$line" ]] || die "$E_USAGE" "--token-stdin: standard input has no token"
    [[ -n "$OPT_TOKEN" ]] || OPT_TOKEN="$line"
    line=""
  fi
  OPT_TOKEN="${OPT_TOKEN:-${TENKO_INSTALL_TOKEN:-${GITHUB_TOKEN:-}}}"
  unset TENKO_INSTALL_TOKEN
  export -n GITHUB_TOKEN 2>/dev/null || true
  check_or_die valid_version "$OPT_VERSION" --version
  check_or_die valid_repo "$OPT_REPO" --repo
  [[ -z "$OPT_KEK" ]] || check_or_die valid_kek "$OPT_KEK" --kek
  [[ -z "$OPT_ADMIN" ]] || check_or_die valid_admin "$OPT_ADMIN" --admin
  [[ -z "$OPT_RELEASE_URL" ]] || valid_url "$OPT_RELEASE_URL" ||
    die "$E_USAGE" "--release-url: an https URL (plain http only to an address of this host's loopback interface), not '${OPT_RELEASE_URL}'"
  valid_url "$GITHUB_API" ||
    die "$E_USAGE" "TENKO_GITHUB_API: an https URL (plain http only to an address of this host's loopback interface), not '${GITHUB_API}'"
  DATA_DIR="${OPT_DATA_DIR:-$DEFAULT_DATA_DIR}"
  local password_from="" problem
  if ((OPT_PASSWORD_STDIN)); then
    IFS= read -r PASSWORD || true
    [[ -n "$PASSWORD" ]] || die "$E_USAGE" "--password-stdin: standard input has no password"
    password_from="--password-stdin"
  elif [[ -n "${TENKO_ADMIN_PASSWORD:-}" ]]; then
    PASSWORD="$TENKO_ADMIN_PASSWORD"
    password_from="TENKO_ADMIN_PASSWORD"
  fi
  unset TENKO_ADMIN_PASSWORD
  # The administrator's password is refused here, before anything is installed, rather than
  # by the server at the end of the installation.
  if [[ -n "$PASSWORD" ]]; then
    problem="$(admin_secret_problem "$PASSWORD")"
    [[ -z "$problem" ]] || die "$E_USAGE" "${password_from}: the administrator's password is refused, ${problem}"
  fi
}

main() {
  parse_args "$@"
  # A name that is not a shell name cannot be removed from the environment as_tenko hands on.
  bad="$(env -0 | tr '\n\0' ' \n' | sed 's/=.*//' | grep -vxE '[A-Za-z_][A-Za-z0-9_]*|BASH_FUNC_.+%%' | head -n 1 || true)"
  [[ -z "$bad" ]] || die "$E_HOST" "Root's environment holds '$(printf '%s' "$bad" | clean 1)', which is not a shell name, so the installer cannot keep it from the service account: run the installer without it (for example under env -i, or with sudo)"
  ((OPT_SETUP_TOKEN)) && print_setup_token
  # --check and --repair ask nothing.
  if ((!OPT_YES && !OPT_CHECK && !OPT_REPAIR)); then
    if { : >/dev/tty; } 2>/dev/null; then
      TTY=/dev/tty
    else
      die "$E_USAGE" "No terminal to ask on: pass --yes with the answers as flags"
    fi
  fi
  echo
  bold "  Tenko DDI installer"
  echo
  if ((TOKEN_FLAG)); then
    warn "--token is deprecated: a token in an argument is visible to every process on this host. Pass it with --token-stdin, or in TENKO_INSTALL_TOKEN or GITHUB_TOKEN"
  fi
  if [[ "$(id -u)" != 0 ]]; then
    ((OPT_DRY || OPT_CHECK)) || die "$E_HOST" "Run as root (sudo bash install.sh ...)"
    warn "Not root: $( ((OPT_CHECK)) && echo "a check only" || echo "a dry run only"), some checks are skipped"
  fi
  TMP="$(mktemp -d)"
  detect_host
  data_dir_from_dropin
  if ((OPT_UNINSTALL)); then
    uninstall
    ((PURGE_LEFT)) && exit "$E_FAIL"
    exit 0
  fi
  ((OPT_REPAIR)) && repair
  detect_installed
  if [[ -n "$OLD_VERSION" ]]; then
    if ((ACTIVE)); then
      info "Installed: Tenko ${OLD_VERSION}, running"
    else
      info "Installed: Tenko ${OLD_VERSION}, not running"
    fi
  fi
  if ((OPT_CHECK || OPT_PREPARE)); then
    prepare_only
  fi
  answers
  check_data_dir
  warn_roles_in_store
  setup_answers
  get_binary
  plan_kek
  FRESH_KEY=0
  [[ -z "$KEK_MODE" ]] && FRESH_KEY=1
  step_ports
  step_account
  step_dirs
  step_binary
  WROTE_CONFIG=0 UNIT_CHANGED=0 NEED_RESTART=0
  step_kek
  step_config
  step_config_check
  step_unit
  step_cli
  step_prepare
  step_memory
  step_start
  step_setup
  step_use_self
  summary
  [[ -n "${SETUP_FAILED:-}" ]] && exit "$E_SETUP"
  exit 0
}

# prepare_only: --check and --prepare on an installed node: the dependency check of the roles
# the machine is prepared for, read from the record and tenko.toml (the profile, the roles of
# the file, the dns role's addresses, the ports), and nothing else: no download, no change to
# the configuration. --prepare sets up what is missing and restarts the service when its unit
# changed; --check only reports and exits 11 when something is missing.
prepare_only() {
  [[ -f "$UNIT" && -f "$CONFIG" ]] ||
    die "$E_USAGE" "Tenko is not installed here (${UNIT}, ${CONFIG}); run bash install.sh without --check and --prepare first"
  HAVE_CONFIG=1
  read_record
  read_config_values
  ROLES="${FILE_VAL[roles]:-controller}"
  PROFILE="${OPT_PROFILE:-${REC_PROFILE:-${FILE_VAL[profile]:-home}}}"
  check_or_die valid_profile "$PROFILE" --profile
  DNS_ADDRESS="${FILE_VAL[dns]:-all}"
  if ((SET_ROLES)); then
    check_or_die valid_roles "$OPT_ROLES" --roles
    if [[ "$PROFILE" == hardened ]]; then
      PREPARE_ROLES="$(canonical_roles "$OPT_ROLES")"
    else
      info "Profile ${PROFILE}: the machine is prepared for every role; --roles changes nothing here"
      PREPARE_ROLES="$ALL_ROLES"
    fi
  else
    prepare_roles
  fi
  info "Profile ${PROFILE}: the roles this machine is prepared for are ${PREPARE_ROLES//,/, }"
  UNIT_CHANGED=0 NEED_RESTART=0
  step_prepare
  if ((OPT_CHECK)); then
    if ((${#TODO_TEXT[@]} > 0)); then
      warn "${#TODO_TEXT[@]} thing(s) missing; bash install.sh --prepare sets them up"
      exit "$E_MISSING"
    fi
    ok "Everything the prepared roles need is in place"
    exit 0
  fi
  # The cap follows the prepared roles, which --prepare --roles may have changed.
  step_memory
  if ((SYSTEMD)); then
    ((UNIT_CHANGED)) && run systemctl daemon-reload
    if ((ACTIVE)) && ((UNIT_CHANGED || NEED_RESTART)); then
      info "Restarting tenko, so that it runs with what was set up"
      run systemctl restart tenko
    fi
  fi
  if ((CHANGED == 0)); then
    bold "  This machine is prepared for the roles ${PREPARE_ROLES//,/, }; nothing was changed"
  elif ((OPT_DRY)); then
    bold "  Dry run: the steps above were printed, nothing was changed"
  else
    bold "  This machine is prepared for the roles ${PREPARE_ROLES//,/, }"
  fi
  exit 0
}

# Sourced (the tests), only the functions are defined; run (a file, bash -c, a pipe), it installs.
if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
