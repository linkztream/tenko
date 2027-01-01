#!/usr/bin/env bash
# Checks of deploy/install.sh, the Linux installer that install/tenko-install.sh runs in a
# Proxmox container:
#   (1) its parsers and validators, sourced, against test/fixtures/tenko-release.json, and its
#       refusal of a file that is not the binary (a script, an empty file, a text file), the
#       profile and the roles question (Hardened asks, every other profile prepares every
#       role) and the dependency check with --check, yes and no, on a directory of its own;
#   (2) a dry run in ubuntu:24.04 that changes nothing;
#   (3) an unattended --no-start install of a local binary in ubuntu:24.04, debian:12-slim and
#       rockylinux/rockylinux:9-minimal (the release workflow's smoke images): the files and
#       their modes, `tenko config check`, `tenko serve` started by hand as the service account
#       until `tenko health` answers, the setup token, the rerun that changes nothing,
#       --reconfigure, --uninstall that keeps the data and the key, a reinstall that keeps the
#       key, --uninstall --purge;
#   (4) the download paths against a loopback server: a release directory (--release-url)
#       with SHA256SUMS, a wrong checksum refused with exit 5, and the GitHub API path with a
#       token (TENKO_GITHUB_API), whose Authorization header must arrive and whose token must
#       appear in no argument list;
#   (5) with --systemd <newer binary>: the whole life in a systemd container: the sealed key,
#       first-run setup with --admin, the rerun, the upgrade to the newer binary through the
#       updates layout, the fallback to a plain key file when systemd-creds cannot seal, an
#       installation made by hand without a credential, uninstall and purge.
#
# Usage, as root where Docker runs (WSL or Linux):
#   bash deploy/proxmox/test/install-sh-test.sh <tenko musl binary> [--systemd <newer binary>]
#   bash deploy/proxmox/test/install-sh-test.sh --unit     (1) only, no Docker
# The binaries are static musl builds of the same source; the newer one reports a higher
# version (bump crates/tenko/Cargo.toml in a copy of the tree to build it).
#
# License: Business Source License 1.1; see LICENSE.md at the repository root.

set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${here}/../../.." && pwd)"
installer="${repo}/deploy/install.sh"
unit="${repo}/deploy/systemd/tenko.service"
failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() {
  printf 'FAIL  %s\n' "$*"
  failures=$((failures + 1))
}
expect() { if [[ "$3" == "$2" ]]; then pass "$1: $3"; else fail "$1: want \"$2\", got \"$3\""; fi; }
has() { if grep -qF -- "$2" <<<"$1"; then pass "$3"; else fail "$3 (missing: $2)"; fi; }
lacks() { if grep -qF -- "$2" <<<"$1"; then fail "$3 (found: $2)"; else pass "$3"; fi; }

# ── (1) unit checks ─────────────────────────────────────────────────────────────────────────
unit_checks() {
  echo "== (1) parsers and validators"
  (
    # shellcheck source=../../install.sh
    source "$installer"
    set +eE
    trap - ERR
    expect "the embedded unit is deploy/systemd/tenko.service" "same" \
      "$(cmp -s <(unit_text) "$unit" && echo same || echo differs)"
    # Root changes nothing under the data directory (ADR 0023, I2): a command run as root
    # (run) that names a path below it runs as the account (run as_tenko), except the link
    # /opt/tenko/cli/tenko, whose target text names the layout (making a link opens nothing).
    expect "root runs nothing on a path below the data directory" "" \
      "$(grep -nE '(^|[ ;&(])run ' "$installer" | grep -E '\$\{?DATA_DIR\}?/|\$\{?updates\}?' |
        grep -vE 'run as_tenko |run ln -sfn "\$\{updates\}/current/tenko" "\$CLI_LINK"|(die|warn|ok|info) "|^[0-9]+:[[:space:]]*#')"
    # Root executes no file of the layout and nothing through the command-line link (I1):
    # the binaries root runs are its own copy of the release (NEW_BIN) and the old bootstrap.
    expect "root executes nothing in the layout or through the link" "" \
      "$(grep -nE '(^[[:space:]]*|\$\(|; |&& |\|\| |\| )(run )?"?\$\{?(CLI_LINK|DATA_DIR|updates)\b' "$installer" |
        grep -vE '(die|warn|ok|info) "|>"\$TTY"$')"
    # Root runs its copy only for --version and config check (ADR 0041): every other command
    # of it, a call to the node among them, runs as the account.
    expect "root runs its copy only for --version and config check" "" \
      "$(grep -nE '\$\{?NEW_BIN\}?"? +([a-z-]|\\$)' "$installer" |
        sed -E 's/as_tenko( --[a-z-]+)? "?\$\{?NEW_BIN|\$\{?NEW_BIN\}?"? (--version|config check)//g' | grep -E '\$\{?NEW_BIN\}?"? +([a-z-]|\\$)')"
    prof="$(profile_text)"
    has "$prof" 'if [ "$(id -u)" -ne 0 ] && id -Gn | tr' "profile.d: the command line only for members of tenko-cli, never root"
    has "$prof" 'PATH="${PATH}:/opt/tenko/cli"' "profile.d: appended, never ahead of the system's commands"
    lacks "$prof" "secure_path" "profile.d: sudo's secure_path is not touched"
    # Root's command (ADR 0040), a POSIX shell script. As another account, a role verb is
    # refused with root's form and every other call runs the command line, with the caller's
    # PATH. Root's own branch writes /etc/tenko, so deploy/systemd/smoke.sh proves it.
    rc="$(mktemp -d)"
    root_command_text | sed "s#/opt/tenko/cli/tenko#${rc}/cli#" >"${rc}/tenko"
    printf '#!/bin/sh\necho "cli $* PATH=$PATH"\n' >"${rc}/cli" && chmod 0755 "${rc}/cli"
    expect "root command: POSIX sh syntax" "0" "$(sh -n "${rc}/tenko"; echo $?)"
    out="$(root_command_text | sed "s#/usr/bin/id -ru#echo 0#; s#/usr/bin/id -u#echo 1000#; s#/opt/tenko/cli/tenko#${rc}/cli#" | sh -s zone list 2>&1)"
    expect "root command: a mixed user id is refused" "2" "$?"
    has "$out" "not with a mixed user id" "root command: a mixed user id runs no command line"
    if [[ "$(id -u)" != 0 ]]; then
      out="$(sh "${rc}/tenko" dhcp start 2>&1)"
      expect "root command: a role verb of another account is refused" "2" "$?"
      expect "root command: the refusal names root's form" \
        "tenko dhcp start: [node.local_stop.privilege] run it as root: sudo /usr/local/sbin/tenko dhcp start" "$out"
      expect "root command: another call runs the command line as the caller" \
        "cli zone list PATH=/caller/bin:/usr/bin:/bin" "$(PATH=/caller/bin:/usr/bin:/bin sh "${rc}/tenko" zone list)"
      expect "root command: a role verb with another word is not one" \
        "cli dns start --now PATH=/usr/bin:/bin" "$(PATH=/usr/bin:/bin sh "${rc}/tenko" dns start --now)"
      chmod 0644 "${rc}/cli"
      out="$(sh "${rc}/tenko" zone list 2>&1)"
      expect "root command: a caller outside tenko-cli is refused" "2" "$?"
      has "$out" "the command line is for the members of the group tenko-cli" "root command: with a sentence"
    else
      echo "SKIP  the root command's checks as another account (this runs as root)"
    fi
    # Root's branch, on a copy whose uid, /etc/tenko and service manager are stand-ins: the
    # file it writes, what it restarts and what it refuses. The smoke runs the real one.
    mkdir "${rc}/etc" && chmod 0755 "${rc}/etc"
    # The state is read once as written, then reads "active"; "broken" makes the read fail. Every
    # read is logged beside the restarts, so the checks see the order of reads and restart.
    printf '#!/bin/sh\n[ "$1" = show ] && { s=$(cat %s/state 2>/dev/null || echo active); echo active >%s/state; [ "$s" != broken ] || exit 1; echo "show $s" >>%s/restarts; echo "$s"; exit 0; }\necho "$*" >>%s/restarts\n[ ! -e %s/fail ] || { echo "Job failed."; exit 1; }\n' \
      "$rc" "$rc" "$rc" "$rc" "$rc" >"${rc}/systemctl" && chmod 0755 "${rc}/systemctl"
    root_command_text | sed "s#/usr/bin/id -ru#echo 0#; s#/usr/bin/id -u#echo 0#; s#/etc/tenko/#${rc}/etc/#g; s#/usr/bin/systemctl#${rc}/systemctl#g" >"${rc}/root"
    as_root() { sh "${rc}/root" "$@" 2>&1; }
    stop_file() { if [[ -e "${rc}/etc/local-stop" ]]; then stat -c '%a' "${rc}/etc/local-stop" | tr '\n' ' ' && paste -sd, "${rc}/etc/local-stop"; else echo none; fi; }
    out="$(as_root dns shutdown)"
    has "$out" "dns: stopped on this machine;" "root command: dns shutdown"
    lacks "$out" "scope" "root command: a stop of dns says nothing of scopes"
    expect "root command: the stop file, mode 0644" "644 dns" "$(stop_file)"
    has "$(as_root dns shutdown)" "dns: already stopped on this machine; nothing changed (a service that started before the stop still runs the role: systemctl restart tenko applies it)." \
      "root command: shutdown twice says what a first call that was broken off leaves"
    expect "root command: shutdown twice restarts once" "show active try-restart tenko.service" "$(paste -sd' ' "${rc}/restarts")"
    for out in first second; do
      has "$(as_root dhcp shutdown)" "lifts the stop; if the node has the DHCP role, every active scope then serves clients again: before that, untick Serve clients" \
        "root command: the ${out} dhcp shutdown says what a start brings back, and where it is switched off"
    done
    expect "root command: both stopped" "644 dhcp,dns" "$(stop_file)"
    out="$(as_root dns restart)"
    expect "root command: restart of a stopped role is refused" "2" "$?"
    has "$out" "[node.local_stop.stopped]" "root command: with its code"
    has "$(as_root dns start)" "still stopped: dhcp" "root command: start lifts its role alone"
    as_root dhcp start >/dev/null
    expect "root command: the last start removes the file" "none" "$(stop_file)"
    has "$(as_root dhcp start)" "dhcp: not stopped on this machine; nothing changed (a service that started before a stop was lifted still keeps the role off: systemctl restart tenko applies it)." \
      "root command: start twice says what a first call that was broken off leaves"
    printf 'dns \n' >"${rc}/etc/local-stop"
    out="$(as_root dns start)"
    has "$out" "still stopped: dhcp" "root command: an unreadable stop reads as both stopped"
    has "$out" "cannot be trusted, so the service keeps both dns and dhcp off" "root command: and says why"
    chmod 0664 "${rc}/etc/local-stop"
    has "$(as_root dhcp start)" "still stopped: dns" "root command: a group-writable stop reads as both stopped"
    chmod 0775 "${rc}/etc"
    out="$(as_root dns start)"
    expect "root command: a group-writable directory is refused" "1 644 dns" "$? $(stop_file)"
    has "$out" "run the installer again" "root command: the installer repairs it"
    chmod 0755 "${rc}/etc" && echo kept >"${rc}/target" && ln -sf "${rc}/target" "${rc}/etc/.local-stop-lock"
    out="$(as_root dns start)"
    expect "root command: a lock that is a link is refused" "1 kept 644 dns" "$? $(cat "${rc}/target") $(stop_file)"
    has "$out" "its lock is a link" "root command: says so"
    rm "${rc}/etc/.local-stop-lock" && as_root dns start >/dev/null
    out="$(as_root zone list)"
    expect "root command: root's other calls are refused" "2" "$?"
    has "$out" "from an account in tenko-cli" "root command: naming an account in tenko-cli"
    echo inactive >"${rc}/state"
    has "$(as_root dhcp shutdown)" "the service is not running, so this applies at its next start" "root command: a stopped service"
    echo activating >"${rc}/state" && : >"${rc}/restarts"
    out="$(as_root dhcp start)"
    expect "root command: a starting service is restarted once its start has ended" "show activating show active try-restart tenko.service" "$(paste -sd' ' "${rc}/restarts")"
    has "$out" "dhcp: the service is starting; waiting for its start to end before the restart" "root command: says that it waits"
    echo broken >"${rc}/state"
    out="$(as_root dhcp shutdown)"
    expect "root command: a state that cannot be read" "1" "$?"
    has "$out" "[node.local_stop.manager] the stop is written; the state of the service could not be read" "root command: says so"
    as_root dhcp start >/dev/null
    rm -f "${rc}/state" && touch "${rc}/fail"
    out="$(as_root dns shutdown)"
    expect "root command: a failed restart" "1" "$?"
    has "$out" "[node.local_stop.manager] the stop is written; the service did not restart: Job failed.; systemctl status tenko" "root command: says so"
    expect "root command: the stop stays" "644 dns" "$(stop_file)"
    rm -f "${rc}/fail"
    if [[ "$(id -u)" != 0 ]]; then
      chmod 0555 "${rc}/etc"
      out="$(as_root dhcp shutdown)"
      expect "root command: a failed write" "1" "$?"
      has "$out" "[node.local_stop.write]" "root command: with its code"
      expect "root command: the stop and the directory unchanged" "644 dns .local-stop-lock local-stop" "$(stop_file) $(LC_ALL=C ls -A "${rc}/etc" | paste -sd' ')"
      chmod 0755 "${rc}/etc"
    else
      echo "SKIP  the root command's failed write (root writes a read-only directory)"
    fi
    # The fixed PATH: no command of the caller's PATH runs as root.
    mkdir "${rc}/evil"
    for c in grep sort mktemp mv rm find wc chmod flock sync cat; do
      printf '#!/bin/sh\ntouch %s/planted\nexit 1\n' "$rc" >"${rc}/evil/$c" && chmod 0755 "${rc}/evil/$c"
    done
    PATH="${rc}/evil:$PATH" sh "${rc}/root" dhcp shutdown >/dev/null 2>&1
    expect "root command: a fixed PATH" "absent 644 dhcp,dns" "$([[ -e ${rc}/planted ]] && echo present || echo absent) $(stop_file)"
    rm -rf "$rc"
    # The memory cap: the prepared roles' budgets, never above nine tenths of the host.
    expect "memory budget of controller" "2048" "$(memory_budget_mib controller)"
    expect "memory budget of every role" "7936" "$(memory_budget_mib controller,dns,dhcp,probe)"
    expect "memory budget of controller,dhcp" "2560" "$(memory_budget_mib controller,dhcp)"
    mem="$(memory_dropin controller,dns 65536)"
    has "$mem" "MemoryMax=7168M" "a large host: MemoryMax= is the budget"
    has "$mem" "MemoryHigh=6451M" "MemoryHigh= is nine tenths of MemoryMax="
    lacks "$mem" "is less" "a large host: the budget applies"
    mem="$(memory_dropin controller,dns,dhcp,probe 2048)"
    has "$mem" "MemoryMax=1843M" "a 2 GiB container: nine tenths of its memory"
    has "$mem" "nine tenths of this host's 2048 MiB is less" "the drop-in says why"
    has "$(memory_dropin controller 0)" "MemoryMax=2048M" "an unknown host size: the budget"
    has "$(memory_dropin controller 4096)" "systemctl edit tenko" "the drop-in says how to change it"
    expect "the host's memory is read" "yes" "$(m="$(host_memory_mib)"; [[ "$m" =~ ^[0-9]+$ ]] && ((m > 0)) && echo yes || echo no)"
    expect "version_cmp 0.2.0 0.10.0" "-1" "$(version_cmp 0.2.0 0.10.0)"
    expect "version_cmp 0.3.0 0.3.0-rc.1" "1" "$(version_cmp 0.3.0 0.3.0-rc.1)"
    expect "version_cmp 0.3.0-rc.2 0.3.0-rc.10" "-1" "$(version_cmp 0.3.0-rc.2 0.3.0-rc.10)"
    expect "version_cmp 1.0.0 1.0.0" "0" "$(version_cmp 1.0.0 1.0.0)"
    expect "dns_listen all" '"0.0.0.0:53", "[::]:53"' "$(dns_listen all)"
    expect "dns_listen with ports and IPv6" '"192.0.2.53:53", "198.51.100.1:5353", "[2001:db8::53]:53", "[2001:db8::1]:53"' \
      "$(dns_listen '192.0.2.53, 198.51.100.1:5353,2001:db8::53,[2001:db8::1]')"
    expect "dns_listen refuses a name" "1" "$(dns_listen tenko.example.test >/dev/null; echo $?)"
    expect "dns_listen refuses 192.0.2.300" "1" "$(dns_listen 192.0.2.300 >/dev/null; echo $?)"
    expect "forwarder_list" '"192.0.2.1", "192.0.2.2:5353", "2001:db8::1"' "$(forwarder_list 192.0.2.1,192.0.2.2:5353,2001:db8::1)"
    expect "forwarder_list none" "" "$(forwarder_list none)"
    expect "sums_version" "0.2.0-rc.1" "$(printf '%s  tenko-0.2.0-rc.1-windows-x86_64.exe\n%s  tenko-0.2.0-rc.1-linux-x86_64\n%s  install.sh\n' aa bb cc | sums_version)"
    for mode in jq no-jq; do
      if [[ "$mode" == jq ]] && ! command -v jq >/dev/null 2>&1; then
        echo "SKIP  jq is not installed here"
        continue
      fi
      if [[ "$mode" == no-jq ]]; then have() { [[ "$1" != jq ]] && command -v "$1" >/dev/null 2>&1; }; fi
      expect "release_tag (${mode})" "v0.0.1" "$(release_tag <"${here}/fixtures/tenko-release.json")"
      expect "release_asset_id of the binary (${mode})" "102" "$(release_asset_id tenko-0.0.1-linux-x86_64 <"${here}/fixtures/tenko-release.json")"
      expect "release_asset_id of SHA256SUMS (${mode})" "101" "$(release_asset_id SHA256SUMS <"${here}/fixtures/tenko-release.json")"
      expect "release_asset_id of a missing asset (${mode})" "" "$(release_asset_id tenko-9.9.9-linux-x86_64 <"${here}/fixtures/tenko-release.json")"
      expect "release_asset_id of compact JSON (${mode})" "102" \
        "$(tr -d '\n ' <"${here}/fixtures/tenko-release.json" | release_asset_id tenko-0.0.1-linux-x86_64)"
    done
    # check_binary_case <what> <file> <exit> <message part> <message part>: check_binary refuses
    # the file with that status and says why.
    check_binary_case() {
      local out rc=0
      out="$(check_binary "$2" "$2" 2>&1)" || rc=$?
      expect "check_binary refuses ${1}: exit" "$3" "$rc"
      has "$out" "$4" "check_binary refuses ${1}: says why"
      has "$out" "$5" "check_binary refuses ${1}: shows what it is"
    }
    local v tmp
    tmp="$(mktemp -d)"
    cp "$installer" "${tmp}/tenko"
    check_binary_case "install.sh copied as tenko" "${tmp}/tenko" 5 "bytes, far too small for the Tenko binary" "starts with: #!/usr/bin/env bash"
    : >"${tmp}/empty"
    check_binary_case "an empty file" "${tmp}/empty" 5 "is empty (0 bytes)" "not the Tenko binary"
    printf 'this is not a program\n' >"${tmp}/text"
    check_binary_case "a text file" "${tmp}/text" 5 "is 22 bytes" "starts with: this is not a program"
    if command -v file >/dev/null 2>&1; then
      head -c 2097152 /dev/zero >"${tmp}/zeros"
      check_binary_case "2 MiB of zeros" "${tmp}/zeros" 5 "is not an ELF x86_64 executable" "file says:"
      if [[ -x /usr/sbin/nologin ]] && file -b /usr/sbin/nologin | grep 'ELF 64-bit LSB.*x86-64' >/dev/null; then
        # What nologin says to --version and how it exits differs between its implementations
        # (shadow, util-linux) and hosts (/etc/nologin.txt replaces the text), so the case
        # expects what this host's nologin does. One that exits 0 is no refusal: skipped.
        local said said_rc=0
        /usr/sbin/nologin --version >"${tmp}/said" 2>&1 || said_rc=$?
        said="$(head -n 1 "${tmp}/said" | tr -cd '[:print:]')"
        if ((said_rc != 0)) && [[ -n "$said" ]]; then
          cp /usr/sbin/nologin "${tmp}/nologin"
          head -c 2097152 /dev/zero >>"${tmp}/nologin"
          chmod 0755 "${tmp}/nologin"
          check_binary_case "an ELF that exits with a message" "${tmp}/nologin" 5 "does not run here (exit ${said_rc})" "$said"
        else
          echo "SKIP  nologin --version exits ${said_rc} here: the ELF that exits with a message"
        fi
      fi
    else
      echo "SKIP  file is not installed here: the ELF checks"
    fi
    rm -rf "$tmp"
    expect "--help lists --use-self" "yes" "$(bash "$installer" --help | grep -- '--use-self' >/dev/null && echo yes)"
    for v in tenko tenko.example.test a-b.example.test; do expect "valid_hostname ${v}" 0 "$(valid_hostname "$v"; echo $?)"; done
    for v in 192.0.2.1 -tenko "two words" tenko_1 ""; do expect "valid_hostname refuses '${v}'" 1 "$(valid_hostname "$v"; echo $?)"; done
    for v in /var/lib/tenko /srv/tenko-data /data/tenko; do expect "valid_data_dir ${v}" 0 "$(valid_data_dir "$v"; echo $?)"; done
    for v in / relative /home/user/tenko /tmp/x "/srv/with space" /srv/../etc; do expect "valid_data_dir refuses '${v}'" 1 "$(valid_data_dir "$v"; echo $?)"; done
    for v in controller controller,dns controller,dhcp,probe controller,dns,dhcp,probe controller,probe,dns; do expect "valid_roles ${v}" 0 "$(valid_roles "$v"; echo $?)"; done
    for v in dns probe "controller, dns" "controller," controller,dns,dns controller,scan; do expect "valid_roles refuses '${v}'" 1 "$(valid_roles "$v"; echo $?)"; done
    for v in wizard all ipam ipam,dns,discovery; do expect "valid_modules ${v}" 0 "$(valid_modules "$v"; echo $?)"; done
    for v in "" ipam,foo "ipam dns"; do expect "valid_modules refuses '${v}'" 1 "$(valid_modules "$v"; echo $?)"; done
    echo "== (1b) the shipped drop-ins, the toml helpers and the rerun of a configuration"
    expect "the embedded probe drop-in is deploy/systemd/probe.conf" "same" \
      "$(cmp -s <(probe_dropin_text) "${repo}/deploy/systemd/probe.conf" && echo same || echo differs)"
    expect "the embedded dhcp drop-in is deploy/systemd/dhcp-direct.conf" "same" \
      "$(cmp -s <(dhcp_direct_dropin_text) "${repo}/deploy/systemd/dhcp-direct.conf" && echo same || echo differs)"
    work="$(mktemp -d)"
    TMP="$work"
    cfg="${work}/tenko.toml"
    cat >"$cfg" <<'CFG_END'
# Tenko DDI node configuration, hand edited
data_dir = "/var/lib/tenko"
roles = "controller,dns"
# modules = ["ipam", "dns", "dhcp", "discovery"]   # not set

[profile]
name = "standard"

[server]
listen = ["0.0.0.0:9443", "[::]:9443"]

[tls]
mode = "internal_ca"
host_name = "tenko.example.test"
addresses = ["127.0.0.1", "192.0.2.10"]

[kek]
provider = "file"
path = "/etc/tenko/kek.key"

[dns]
# Held by hand: the resolved stub keeps 127.0.0.53:53
listen = [
  "192.0.2.10:53", # the one address of the node
]
forwarders = ["192.0.2.1"]

[dns.recursion]
enabled = true
roots = [
  ["a", "b"],
]
CFG_END
    expect "toml_get of a multi-line array" '[ "192.0.2.10:53", ]' \
      "$(toml_get "$cfg" dns listen | tr -s ' ')"
    expect "toml_get of a key in a section" '["192.0.2.1"]' "$(toml_get "$cfg" dns forwarders)"
    expect "toml_get of a top-level key" '"controller,dns"' "$(toml_get "$cfg" "" roles)"
    expect "toml_get of a key the file lacks" "" "$(toml_get "$cfg" "" modules)"
    expect "toml_sections" "(top level) profile server tls kek dns dns.recursion" "$(toml_sections "$cfg" | paste -sd' ' -)"
    expect "toml_set replaces a multi-line array and nothing else" "same" \
      "$(toml_set dns listen '["198.51.100.7:53"]' <"$cfg" | diff <(sed '/^listen = \[$/,/^\]$/c listen = ["198.51.100.7:53"]' "$cfg") - >/dev/null && echo same || echo differs)"
    expect "toml_set keeps the file when the value is the same" "same" \
      "$(toml_set dns forwarders '["192.0.2.1"]' <"$cfg" | cmp -s - "$cfg" && echo same || echo differs)"
    expect "toml_set drops a key" "0" "$(toml_set dns forwarders '' <"$cfg" | grep -c '^forwarders')"

    # The answers of an installer run, as answers() leaves them before the file is read.
    rerun_defaults() {
      ROLES=controller,dns MODULES=wizard PROFILE=home HOST_NAME=default.example.test
      DNS_ADDRESS=all FORWARDERS=none API_PORT=8443
      OPT_ROLES="" OPT_MODULES="" OPT_PROFILE="" OPT_HOST="" OPT_DATA_DIR="" OPT_DNS_ADDRESS="" OPT_FORWARDERS=""
      SET_ROLES=0 SET_MODULES=0 SET_FORWARDERS=0 SET_DNS_ADDRESS=0
      HAVE_CONFIG=1 OPT_RECONFIGURE=1 KEK_TARGET=file DATA_DIR=/var/lib/tenko
    }
    # --reconfigure --roles controller,dns,dhcp,probe, nothing else given.
    rerun_defaults
    OPT_ROLES=controller,dns,dhcp,probe SET_ROLES=1 ROLES=controller,dns,dhcp,probe
    seed_from_config "$cfg"
    config_carry "$cfg" >"${work}/carry.out"
    carried="$(cat "$CARRY_FILE")"
    out="$(cat "${work}/carry.out")"
    has "$carried" 'roles = "controller,dns,dhcp,probe"' "reconfigure: the roles are the ones given"
    has "$carried" '  "192.0.2.10:53", # the one address of the node' "reconfigure: [dns] listen is carried over, comment and all"
    lacks "$carried" '0.0.0.0:53' "reconfigure: [dns] listen is not reset to every address"
    has "$carried" 'forwarders = ["192.0.2.1"]' "reconfigure: the forwarders are carried over, not reset"
    has "$carried" 'listen = ["0.0.0.0:9443", "[::]:9443"]' "reconfigure: [server] listen is carried over"
    has "$carried" 'host_name = "tenko.example.test"' "reconfigure: [tls] is carried over"
    has "$carried" 'name = "standard"' "reconfigure: the profile is carried over"
    has "$carried" 'roots = [' "reconfigure: [dns.recursion] is carried over"
    expect "reconfigure: one [kek] section" "1" "$(grep -c '^\[kek\]' <<<"$carried")"
    expect "reconfigure: the dhcp role adds [dhcp] once" "1" "$(grep -c '^\[dhcp\]' <<<"$carried")"
    expect "reconfigure: the API port follows [server] listen" "9443" "$API_PORT"
    expect "reconfigure: the host name is the file's" "tenko.example.test" "$HOST_NAME"
    for sec in "the top-level keys" "[profile]" "[server]" "[tls]" "[kek]" "[dns]" "[dns.recursion]"; do
      has "$out" "..  Carried over ${sec} of" "reconfigure: says that ${sec} is carried over"
    done
    has "$out" "Carried over the top-level keys of ${CONFIG}, except roles (your answer)" "reconfigure: names the answer that replaced a top-level key"
    has "$out" "Added [dhcp]" "reconfigure: says that [dhcp] is new"
    lacks "$out" "Added [dns]" "reconfigure: [dns] is not added again"
    # Only the dns address given: the rest, the forwarders included, stays.
    rerun_defaults
    OPT_DNS_ADDRESS=198.51.100.7 SET_DNS_ADDRESS=1 DNS_ADDRESS=198.51.100.7
    seed_from_config "$cfg"
    config_carry "$cfg" >"${work}/carry.out"
    carried="$(cat "$CARRY_FILE")"
    has "$carried" 'listen = ["198.51.100.7:53"]' "reconfigure: --dns-address replaces [dns] listen"
    lacks "$carried" '192.0.2.10:53' "reconfigure: the multi-line listen is gone, not duplicated"
    has "$carried" 'forwarders = ["192.0.2.1"]' "reconfigure: --dns-address leaves the forwarders"
    has "$(cat "${work}/carry.out")" "Carried over [dns] of ${CONFIG}, except listen (your answer)" "reconfigure: names the key the flag replaced"
    # Nothing given: the file comes out as it went in.
    rerun_defaults
    seed_from_config "$cfg"
    config_carry "$cfg" >"${work}/carry.out"
    expect "reconfigure with no answers changes nothing" "same" "$(cmp -s "$CARRY_FILE" "$cfg" && echo same || echo differs)"
    expect "the dns answer is the file's own listen" "192.0.2.10:53" "$DNS_ADDRESS"

    # The two shapes of [dns] a new installation writes; crates/tenko/tests/acceptance_dns.rs
    # runs a node on each of these files.
    expect "--forwarders: every name to them, the recursion off" "same" \
      "$(cmp -s <(config_dns_section '"192.0.2.53:53"' '"192.0.2.1"') "${here}/fixtures/install-dns-forwarders.toml" && echo same || echo differs)"
    expect "no --forwarders: none written, the built-in recursion" "same" \
      "$(cmp -s <(config_dns_section '"192.0.2.53:53"' '') "${here}/fixtures/install-dns-recursion.toml" && echo same || echo differs)"
    # --reconfigure --forwarders with the file's own list, which a recursing node never asks
    # (the file above): the list becomes effective.
    rerun_defaults
    OPT_FORWARDERS=192.0.2.1 SET_FORWARDERS=1 FORWARDERS=192.0.2.1
    seed_from_config "$cfg"
    config_carry "$cfg" >"${work}/carry.out"
    carried="$(cat "$CARRY_FILE")"
    after_recursion() { grep -A1 -xF '[dns.recursion]' <<<"$carried" | tail -n 1; }
    expect "reconfigure --forwarders: the recursion is turned off" "enabled = false" "$(after_recursion)"
    lacks "$carried" 'enabled = true' "reconfigure --forwarders: the old switch is replaced, not doubled"
    has "$carried" 'roots = [' "reconfigure --forwarders: the rest of [dns.recursion] stays"
    has "$(cat "${work}/carry.out")" "Carried over [dns.recursion] of ${CONFIG}, except enabled (your answer)" "reconfigure --forwarders: says so"
    # --reconfigure --forwarders none: no forwarders, and the switch goes so the recursion applies.
    rerun_defaults
    OPT_FORWARDERS=none SET_FORWARDERS=1
    seed_from_config "$cfg"
    config_carry "$cfg" >"${work}/carry.out"
    carried="$(cat "$CARRY_FILE")"
    has "$carried" 'forwarders = []' "reconfigure --forwarders none: no forwarders"
    expect "reconfigure --forwarders none: no recursion switch" "0" "$(grep -c '^enabled' <<<"$carried")"
    # A file without [dns.recursion] gains it with the forwarders.
    printf '[dns]\nlisten = ["192.0.2.10:53"]\nforwarders = []\n' >"${work}/plain.toml"
    rerun_defaults
    OPT_FORWARDERS=192.0.2.7 SET_FORWARDERS=1 FORWARDERS=192.0.2.7
    seed_from_config "${work}/plain.toml"
    config_carry "${work}/plain.toml" >/dev/null
    carried="$(cat "$CARRY_FILE")"
    has "$carried" 'forwarders = ["192.0.2.7"]' "reconfigure --forwarders on a recursing file: the list"
    expect "reconfigure --forwarders on a recursing file: the recursion off" "enabled = false" "$(after_recursion)"
    # Interactive --reconfigure: the forwarders question offers what the node does today, and
    # Enter (an empty answer) leaves the file as it is.
    ask_case() { # <file> <answer, empty: Enter>
      (
        ANSWER="$2"
        ask() { printf 'offered=%s\nquestion=%s\n' "$3" "$2"; printf -v "$1" '%s' "${ANSWER:-$3}"; }
        rerun_defaults
        seed_from_config "$1"
        ask_forwarders
        config_carry "$1" >/dev/null
        cmp -s "$CARRY_FILE" "$1" && echo "file=same" || echo "file=changed"
        echo "after=$(grep -A1 -xF '[dns.recursion]' "$CARRY_FILE" | tail -n 1)"
      )
    }
    out="$(ask_case "$cfg" "")"
    has "$out" "offered=none" "interactive: an unused list is not offered, none is"
    has "$out" "${CONFIG} lists 192.0.2.1, which get no query" "interactive: the question shows the unused list"
    has "$out" "file=same" "interactive: Enter on the unused list leaves the file, the recursion stays on"
    out="$(ask_case "$cfg" 192.0.2.1)"
    has "$out" "after=enabled = false" "interactive: typing the list makes it effective"
    printf '[kek]\nprovider = "file"\n\n[dns]\nlisten = ["192.0.2.10:53"]\nforwarders = ["192.0.2.1"]\n\n[dns.recursion]\nenabled = false\n' >"${work}/forwarding.toml"
    out="$(ask_case "${work}/forwarding.toml" "")"
    has "$out" "offered=192.0.2.1" "interactive: a list in use is offered"
    has "$out" "file=same" "interactive: Enter on a list in use leaves the file"

    # The stub of systemd-resolved: the dns role on every address is refused with --keep-resolved-stub.
    ss() {
      case "$*" in
      *-Hlnup*"sport = :53"*) echo 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=13))' ;;
      esac
      return 0
    }
    stub_case() { # <active> <dns address> <keep stub>: step_ports in a subshell, its output and status
      rerun_defaults
      ACTIVE="$1" DNS_ADDRESS="$2" OPT_KEEP_STUB="$3"
      (step_ports 2>&1)
      echo "rc=$?"
    }
    out="$(stub_case 1 all 1)"
    has "$out" "rc=4" "stub: the dns role on every address with --keep-resolved-stub exits 4 on a rerun of a running node"
    has "$out" "--keep-resolved-stub was given" "stub: says why"
    has "$out" "--dns-address <addr>[,<addr>], or [dns] listen in" "stub: says what to do"
    out="$(stub_case 0 all 1)"
    has "$out" "rc=4" "stub: the same on a first start"
    out="$(stub_case 1 192.0.2.10 1)"
    has "$out" "rc=0" "stub: the node's own address is fine with --keep-resolved-stub"
    has "$out" "answers on 192.0.2.10" "stub: says where the dns role answers"
    out="$(stub_case 1 '0.0.0.0:53' 1)"
    has "$out" "rc=4" "stub: 0.0.0.0:53 is every address too"
    unset -f ss stub_case

    # --roles on a node that has started before.
    rerun_defaults
    DATA_DIR="${work}/data"
    ROLES=controller,dns,dhcp,probe SET_ROLES=1
    expect "roles: nothing to say on a node that has not started" "" "$(warn_roles_in_store)"
    mkdir -p "${DATA_DIR}/store"
    out="$(warn_roles_in_store)"
    has "$out" "!!" "roles: a warning line when the store exists"
    expect "roles: exactly one line" "1" "$(wc -l <<<"$out")"
    has "$out" "nodes page of the web UI" "roles: names the web UI"
    has "$out" "tenko node roles set <id> --roles controller,dns,dhcp,probe" "roles: names the command"
    has "$out" "PUT /api/v1/nodes/{id}/roles" "roles: names the API"
    OPT_RECONFIGURE=0
    expect "roles: silent without --reconfigure" "" "$(warn_roles_in_store)"
    expect "--help says it too" "yes" "$(bash "$installer" --help | tr -s ' \n' '  ' | grep 'tenko node roles set <id> --roles ...' >/dev/null && echo yes)"

    # The dhcp role's direct mode brings its drop-in.
    cat >"${work}/direct.toml" <<'CFG_END'
[dhcp]
# listen = [{ address = "192.0.2.10", mode = "relay" }]
listen = [{ address = "192.0.2.10", mode = "direct", interface = "eth0" }]
CFG_END
    ROLES=controller,dhcp
    expect "dhcp_direct_wanted with a direct listener" 0 "$(dhcp_direct_wanted "${work}/direct.toml"; echo $?)"
    ROLES=controller
    expect "dhcp_direct_wanted without the dhcp role" 1 "$(dhcp_direct_wanted "${work}/direct.toml"; echo $?)"
    ROLES=controller,dhcp
    expect "dhcp_direct_wanted without a direct listener" 1 "$(dhcp_direct_wanted "$cfg"; echo $?)"
    printf '[dhcp]\n# listen = [{ address = "192.0.2.10", mode = "direct", interface = "eth0" }]\n' >"${work}/commented.toml"
    expect "dhcp_direct_wanted ignores a comment" 1 "$(dhcp_direct_wanted "${work}/commented.toml"; echo $?)"

    echo "== (1c) the profile decides the roles question; the dependency check"
    # The questions answered from REPLIES (empty: the default); QUESTIONS records what was asked.
    QUESTIONS=() REPLIES=() NEXT=""
    next_reply() { NEXT="${REPLIES[0]-}"; REPLIES=("${REPLIES[@]:1}"); }
    ask() { QUESTIONS+=("$2"); next_reply; printf -v "$1" '%s' "${NEXT:-$3}"; }
    ask_menu() { QUESTIONS+=("$2"); next_reply; printf -v "$1" '%s' "${NEXT:-$3}"; }
    ask_yes_no() { QUESTIONS+=("${1%%$'\n'*}"); next_reply; [[ "${NEXT:-$2}" == yes ]]; }
    asked() { printf '%s\n' "${QUESTIONS[@]}"; }
    PREP_RECORD="${work}/prepared-roles" PREP_DROPINS="${work}/dropins"
    fresh_defaults() { # a fresh interactive install, no flags
      OPT_YES=0 HAVE_CONFIG=0 OPT_RECONFIGURE=0 OPT_USE_SELF=0 OPT_LANGUAGE="" OPT_ADMIN=""
      OPT_ROLES="" OPT_MODULES="" OPT_PROFILE="" OPT_HOST="" OPT_DATA_DIR="" OPT_DNS_ADDRESS="" OPT_FORWARDERS=""
      SET_ROLES=0 SET_MODULES=0 SET_FORWARDERS=0 SET_DNS_ADDRESS=0 ROLES_DEFAULTED=0 ROLES_CHOSEN=0 PREPARE_ROLES=""
      DATA_DIR=/var/lib/tenko QUESTIONS=()
      rm -f "$PREP_RECORD"
    }
    # Hardened: the profile is asked first, then the roles, and only those are prepared.
    fresh_defaults
    REPLIES=(hardened "controller,dns" yes)
    answers >"${work}/answers.out" 2>&1
    expect "hardened: the profile is the first question" "Security profile (docs/SECURITY-PROFILES.md)" "${QUESTIONS[0]}"
    has "$(asked)" "Roles of this node (the Hardened profile prepares the machine for these only)" "hardened: the roles are asked"
    has "$(asked)" "Also run the probe role on this node?" "hardened: the probe role is asked"
    expect "hardened: the starting set" "controller,dns,probe" "$ROLES"
    expect "hardened: prepared for the chosen roles only" "controller,dns,probe" "$PREPARE_ROLES"
    # Every other profile: no roles question, every role prepared and started.
    for profile in home standard lab; do
      fresh_defaults
      REPLIES=("$profile")
      answers >"${work}/answers.out" 2>&1
      lacks "$(asked)" "Roles of this node" "${profile}: the roles are not asked"
      lacks "$(asked)" "Also run the probe role" "${profile}: the probe role is not asked"
      expect "${profile}: the node starts with every role" "controller,dns,dhcp,probe" "$ROLES"
      expect "${profile}: prepared for every role" "controller,dns,dhcp,probe" "$PREPARE_ROLES"
    done
    has "$(cat "${work}/answers.out")" "the machine is prepared for every role and the node starts with all of them" "says that every role is prepared"
    has "$(asked)" "Addresses the dns role answers on" "the dns settings are asked for the prepared dns role"
    # --roles outside Hardened names the starting set only, with a note.
    fresh_defaults
    OPT_YES=1 OPT_PROFILE=standard OPT_ROLES=controller SET_ROLES=1
    answers >"${work}/answers.out" 2>&1
    expect "--roles outside hardened: the starting set" "controller" "$ROLES"
    expect "--roles outside hardened: still prepared for every role" "controller,dns,dhcp,probe" "$PREPARE_ROLES"
    has "$(cat "${work}/answers.out")" "--roles controller is the set the node starts with" "--roles outside hardened: says so"
    # --yes under Hardened without --roles: the default pair, prepared alone.
    fresh_defaults
    OPT_YES=1 OPT_PROFILE=hardened
    answers >"${work}/answers.out" 2>&1
    expect "--yes hardened: the default roles" "controller,dns" "$ROLES"
    expect "--yes hardened: prepared for them only" "controller,dns" "$PREPARE_ROLES"
    # A rerun under Hardened keeps what the record names; --roles names it anew.
    PROFILE=hardened ROLES=controller,dns SET_ROLES=0
    printf '[prepared]\nprofile=hardened\nroles=controller,dns,probe\n' >"$PREP_RECORD"
    read_record
    expect "read_record: the profile" "hardened" "$REC_PROFILE"
    prepare_roles
    expect "hardened rerun: the recorded roles stay prepared" "controller,dns,probe" "$PREPARE_ROLES"
    SET_ROLES=1 ROLES=controller,dhcp
    prepare_roles
    expect "hardened --roles: exactly the roles given" "controller,dhcp" "$PREPARE_ROLES"
    expect "canonical_roles" "controller,dns,probe" "$(canonical_roles probe,dns "" controller)"

    # The dependency check, on a directory of its own: a missing drop-in found, set up on yes.
    put() { cat >"$1"; CHANGED=$((CHANGED + 1)); return 0; }
    state_set() { :; }
    state_get() { :; }
    firewall_kind() { echo none; }
    resolved_stub_holds_53() { return 1; }
    prep_defaults() {
      fresh_defaults
      ACTIVE=0 SYSTEMD=0 STUB_OFF=0 OPT_KEEP_STUB=0 OPT_CHECK=0 OPT_DRY=0 UNIT_CHANGED=0 NEED_RESTART=0
      PROFILE=home ROLES=controller,dns PREPARE_ROLES=controller,dns,dhcp,probe DNS_ADDRESS=all
      API_PORT=8443 CLUSTER_PORT=8444 RECORD_ROLES=""
      rm -rf "$PREP_DROPINS"
      mkdir -p "$PREP_DROPINS"
      dhcp_direct_dropin_text >"${PREP_DROPINS}/dhcp-direct.conf"
    }
    prep_defaults
    deps_check
    has "$(printf '%s\n' "${TODO_TEXT[@]}")" "the drop-in ${PREP_DROPINS}/probe.conf (CAP_NET_RAW for the probe role)" "check: finds the missing probe.conf"
    lacks "$(printf '%s\n' "${TODO_TEXT[@]}")" "dhcp-direct.conf" "check: the dhcp drop-in in place is not missing"
    has "$(printf '%s\n' "${TODO_TEXT[@]}")" "the record ${PREP_RECORD}" "check: finds the missing record"
    has "$(printf '%s\n' "${DEP_OK[@]}")" "no host firewall is active" "check: no firewall, says which ports the network must let in"
    # --check only reports.
    OPT_CHECK=1
    out="$(step_prepare 2>&1)"
    has "$out" "missing (probe): the drop-in" "--check: reports the missing drop-in"
    expect "--check: changes nothing" "no" "$([[ -f "${PREP_DROPINS}/probe.conf" || -f "$PREP_RECORD" ]] && echo yes || echo no)"
    OPT_CHECK=0
    # Yes: the drop-in and the record are set up, and the unit is reloaded.
    REPLIES=(yes)
    step_prepare >"${work}/prepare.out" 2>&1
    has "$(asked)" "Set up what the roles need now?" "prepare: asks once"
    expect "prepare: probe.conf is the shipped one" "same" "$(cmp -s <(probe_dropin_text) "${PREP_DROPINS}/probe.conf" && echo same || echo differs)"
    expect "prepare: the unit is reloaded" "1" "$UNIT_CHANGED"
    record="$(cat "$PREP_RECORD" 2>/dev/null)"
    has "$record" "roles=controller,dns,dhcp,probe" "record: every role"
    has "$record" "profile=home" "record: the profile"
    has "$record" "dropins=probe.conf,dhcp-direct.conf" "record: the drop-ins"
    has "$record" "ports=8443/tcp,8444/tcp,8445/tcp,53/tcp,53/udp,67/udp,547/udp" "record: the ports of every role"
    lacks "$record" "20" "record: no date, so a rerun that changes nothing leaves it"
    deps_check
    expect "after prepare: nothing is missing" "0" "${#TODO_TEXT[@]}"
    out="$(step_prepare 2>&1)"
    has "$out" "Prepared for the roles controller, dns, dhcp, probe" "a second run: says the machine is prepared"
    # No: nothing is set up, and the record leaves out the role that misses something.
    prep_defaults
    REPLIES=(no)
    step_prepare >"${work}/prepare.out" 2>&1
    expect "declined: no drop-in" "no" "$([[ -f "${PREP_DROPINS}/probe.conf" ]] && echo yes || echo no)"
    has "$(cat "$PREP_RECORD")" "roles=controller,dns,dhcp" "declined: the record leaves the probe role out"
    lacks "$(cat "$PREP_RECORD")" "probe" "declined: no probe in the record"
    has "$(cat "${work}/prepare.out")" "Left as it is: the role(s) probe run without what they miss" "declined: says so"
    # Under Hardened a drop-in no prepared role needs goes.
    prep_defaults
    probe_dropin_text >"${PREP_DROPINS}/probe.conf"
    PROFILE=hardened PREPARE_ROLES=controller,dns
    deps_check
    has "$(printf '%s\n' "${TODO_TEXT[@]}")" "removing ${PREP_DROPINS}/probe.conf" "hardened: an unneeded probe.conf goes"
    has "$(printf '%s\n' "${TODO_TEXT[@]}")" "removing ${PREP_DROPINS}/dhcp-direct.conf" "hardened: an unneeded dhcp-direct.conf goes"
    lacks "$(printf '%s\n' "${TODO_TEXT[@]}")" "67/udp" "hardened: no dhcp port without the dhcp role"
    # A drop-in the operator changed stays, outside Hardened as inside.
    prep_defaults
    echo '# mine' >"${PREP_DROPINS}/probe.conf"
    deps_check
    has "$(printf '%s\n' "${DEP_NOTES[@]}")" "probe.conf differs from the one the installer ships; it is left as it is" "an operator's drop-in stays"
    # ufw: the ports that are not open are opened.
    prep_defaults
    probe_dropin_text >"${PREP_DROPINS}/probe.conf"
    : >"${work}/ufw.log"
    ufw() {
      case "$1" in
      status) printf 'Status: active\n\nTo                         Action      From\n8443/tcp                   ALLOW       Anywhere\n' ;;
      *) echo "ufw $*" >>"${work}/ufw.log" ;;
      esac
    }
    firewall_kind() { echo ufw; }
    deps_check
    lacks "$(printf '%s\n' "${TODO_TEXT[@]}")" "8443/tcp" "ufw: an open port is not missing"
    has "$(printf '%s\n' "${TODO_TEXT[@]}")" "547/udp on ufw" "ufw: DHCPv6 is missing"
    REPLIES=(yes)
    step_prepare >"${work}/prepare.out" 2>&1
    has "$(cat "${work}/ufw.log")" "ufw allow 53/udp comment Tenko DDI" "ufw: opens the dns port"
    has "$(cat "${work}/ufw.log")" "ufw allow 8444/tcp comment Tenko DDI" "ufw: opens the cluster port"
    has "$(cat "${work}/ufw.log")" "ufw allow 8445/tcp comment Tenko DDI" "ufw: opens the integration listener"
    lacks "$(cat "${work}/ufw.log")" "allow 8443/tcp" "ufw: leaves the open port"
    has "$(cat "$PREP_RECORD")" "firewall=ufw" "record: the firewall"
    unset -f ufw
    # The resolved stub: in the way of the dns role on every address, unless it is kept.
    prep_defaults
    probe_dropin_text >"${PREP_DROPINS}/probe.conf"
    firewall_kind() { echo none; }
    resolved_stub_holds_53() { return 0; }
    deps_check
    has "$(printf '%s\n' "${TODO_TEXT[@]}")" "systemd-resolved's stub listener off" "stub: in the way of the prepared dns role"
    OPT_KEEP_STUB=1
    deps_check
    lacks "$(printf '%s\n' "${TODO_TEXT[@]}")" "stub listener off" "stub: --keep-resolved-stub keeps it"
    has "$(printf '%s\n' "${DEP_NOTES[@]}")" "--keep-resolved-stub keeps it" "stub: and says what the dns role then needs"
    DNS_ADDRESS=192.0.2.53 OPT_KEEP_STUB=0
    deps_check
    lacks "$(printf '%s\n' "${TODO_TEXT[@]}")" "stub listener off" "stub: a dns role on the host's own address does not need it off"
    expect "--help names --check and --prepare" "yes" "$(bash "$installer" --help | grep -- '--prepare' >/dev/null && bash "$installer" --help | grep -- '--check' >/dev/null && echo yes)"

    echo "== (1d) root and the service account: the filter, the URLs, the data directory, the token"
    expect "--help names --setup-token and --token-stdin" "yes" \
      "$(bash "$installer" --help | grep -- '--setup-token' >/dev/null && bash "$installer" --help | grep -- '--token-stdin' >/dev/null && echo yes)"
    # clean keeps printable ASCII and newlines, at most the given lines, and 400 characters a line.
    expect "clean drops control characters, escapes and non-ASCII" "[31mred[0m linetab" \
      "$(printf '\033[31mred\033[0m line\ttab\001\n' | clean | tr -d '\n'; printf 'ä' | clean)"
    expect "clean keeps at most the given lines" "2" "$(printf 'a\nb\nc\n' | clean 2 | wc -l | tr -d ' ')"
    expect "clean cuts a line at 400 characters" "400" "$(head -c 1000 /dev/zero | tr '\0' x | clean | tr -d '\n' | wc -c | tr -d ' ')"
    expect "valid_setup_token: a token" 0 "$(valid_setup_token ABCDE-FGHIJ-KLMNO-PQRST; echo $?)"
    for v in abcde-fghij-klmno-pqrst ABCDE-FGHIJ-KLMNO-PQRS "ABCDE FGHIJ KLMNO PQRST" "ABCD1-FGHIJ-KLMNO-PQRST" "" "rm -rf /"; do
      expect "valid_setup_token refuses '${v}'" 1 "$(valid_setup_token "$v"; echo $?)"
    done
    expect "valid_fingerprint" 0 "$(valid_fingerprint "$(printf '%064d' 0 | tr 0 a)"; echo $?)"
    expect "valid_fingerprint refuses a short one" 1 "$(valid_fingerprint abc; echo $?)"
    # The URLs: https anywhere, http on loopback only; every curl call restricts the protocol.
    expect "url_host of a bracketed IPv6 URL" "::1" "$(url_host 'http://[::1]:8080/x/SHA256SUMS')"
    expect "url_host of a URL with a port and a user" "127.0.0.1" "$(url_host 'http://user@127.0.0.1:8080/x')"
    for v in https://github.com/x https://198.51.100.7/x http://127.0.0.1:8080/rel http://localhost/rel 'http://[::1]:8080/rel' http://127.4.5.6/rel; do
      expect "valid_url ${v}" 0 "$(valid_url "$v"; echo $?)"
    done
    for v in http://198.51.100.7/x http://releases.example.test/x ftp://127.0.0.1/x http://127.0.0.1.example.test/x file:///tmp/x "" https://; do
      expect "valid_url refuses '${v}'" 1 "$(valid_url "$v"; echo $?)"
    done
    expect "url_proto of https" "=https" "$(url_proto https://github.com/x)"
    expect "url_proto of loopback http" "=http,https" "$(url_proto http://127.0.0.1:8080/x)"
    parse_case() { # <args>...: parse_args in a subshell, its output and status
      (parse_args "$@" 2>&1)
      echo "rc=$?"
    }
    out="$(parse_case --yes --release-url http://198.51.100.7/rel)"
    has "$out" "rc=2" "--release-url over plain http to another host: exit 2"
    has "$out" "--release-url: an https URL (plain http only to an address of this host's loopback interface)" "and says why"
    out="$(parse_case --yes --release-url http://127.0.0.1:8080/rel)"
    has "$out" "rc=0" "--release-url over plain http to loopback: accepted"
    out="$(TENKO_GITHUB_API=http://api.example.test parse_case --yes)"
    has "$out" "rc=0" "TENKO_GITHUB_API is read when the script starts, not by parse_args"
    out="$(GITHUB_API=http://api.example.test parse_case --yes)"
    has "$out" "rc=2" "a plain http API URL to another host: exit 2"
    has "$out" "TENKO_GITHUB_API: an https URL" "and names the variable"
    # The token: --token-stdin (the first line; the password next), the variables, --token.
    out="$(printf 'tok-from-stdin\npw-from-stdin\n' | (parse_args --yes --token-stdin --password-stdin 2>&1; printf 'token=%s password=%s flag=%s\n' "$OPT_TOKEN" "$PASSWORD" "$TOKEN_FLAG"))"
    has "$out" "token=tok-from-stdin password=pw-from-stdin flag=0" "--token-stdin: the first line is the token, the second the password"
    # The administrator's password: at least 12 characters and not digits only, in every
    # profile; refused by parse_args, before anything is installed, without the password.
    out="$(printf '481273905162\n' | parse_case --yes --admin admin --password-stdin)"
    has "$out" "rc=2" "a digits-only administrator password: exit 2"
    has "$out" "--password-stdin: the administrator's password is refused, it is digits only" "and says why"
    lacks "$out" "481273905162" "and does not print it"
    out="$(TENKO_ADMIN_PASSWORD=Short-pw1 parse_case --yes --admin admin)"
    has "$out" "rc=2" "a short administrator password: exit 2"
    has "$out" "TENKO_ADMIN_PASSWORD: the administrator's password is refused, it is too short" "and says why"
    out="$(TENKO_ADMIN_PASSWORD=Example-pass-4821 parse_case --yes --admin admin)"
    has "$out" "rc=0" "an administrator password of 12 characters or more, not digits only: accepted"
    expect "admin_secret_problem of a good password" "" "$(admin_secret_problem 'Example-pass-4821')"
    expect "admin_secret_problem: a carriage return" "it has a line break or a carriage return: tenko setup reads the password as one line" \
      "$(admin_secret_problem $'Example-pass-4821\r')"
    out="$(printf '\n' | parse_case --yes --token-stdin)"
    has "$out" "rc=2" "--token-stdin without a line: exit 2"
    out="$(export TENKO_INSTALL_TOKEN=tok-from-env GITHUB_TOKEN=other; parse_args --yes 2>&1; printf 'token=%s env=%s\n' "$OPT_TOKEN" "${TENKO_INSTALL_TOKEN:-unset}")"
    has "$out" "token=tok-from-env env=unset" "TENKO_INSTALL_TOKEN beats GITHUB_TOKEN and is dropped from the environment"
    out="$(export GITHUB_TOKEN=tok-from-gh; parse_args --yes 2>&1; printf 'token=%s\n' "$OPT_TOKEN")"
    has "$out" "token=tok-from-gh" "GITHUB_TOKEN still works"
    out="$( (parse_args --yes --token tok-from-arg 2>&1; printf 'token=%s flag=%s\n' "$OPT_TOKEN" "$TOKEN_FLAG"))"
    has "$out" "token=tok-from-arg flag=1" "--token is taken and marked for the deprecation warning"
    out="$(parse_case --yes --setup-token --uninstall)"
    has "$out" "rc=2" "--setup-token goes alone"
    # The data directory: absent or empty is taken, the account's own is kept, the rest refused.
    data_case() { # <path>: check_data_dir in a subshell, its output and status
      (DATA_DIR="$1"; check_data_dir 2>&1)
      echo "rc=$?"
    }
    mkdir -p "${work}/dd/empty" "${work}/dd/full"
    echo x >"${work}/dd/full/file"
    ln -s "${work}/dd/full" "${work}/dd/link"
    : >"${work}/dd/file"
    has "$(data_case "${work}/dd/absent")" "rc=0" "data dir: an absent directory is fine"
    has "$(data_case "${work}/dd/empty")" "rc=0" "data dir: an empty directory is taken"
    out="$(data_case "${work}/dd/full")"
    has "$out" "rc=2" "data dir: a directory with files that is not the account's: exit 2"
    has "$out" "exists, is not empty, and is not the account's data directory" "data dir: says why"
    has "$out" "chown tenko:tenko ${work}/dd/full && chmod 0711 ${work}/dd/full" "data dir: says what to do"
    out="$(data_case "${work}/dd/link")"
    has "$out" "rc=2" "data dir: a symbolic link: exit 2"
    has "$out" "is a symbolic link" "data dir: says so"
    has "$(data_case "${work}/dd/file")" "exists and is not a directory" "data dir: a file is refused"
    # What root reads of the account's output: the token in its shape, the fingerprint the
    # account computed.
    # The account's process is stood in for: whatever `tenko setup token` printed.
    TOKEN_FILE="${work}/token.txt"
    as_tenko() { cat "$TOKEN_FILE"; }
    printf 'ABCDE-FGHIJ-KLMNO-PQRST\n' >"$TOKEN_FILE"
    expect "read_setup_token: a token" "ABCDE-FGHIJ-KLMNO-PQRST" "$(read_setup_token)"
    printf 'ABCDE-FGHIJ-KLMNO-PQRST\nsecond line\n' >"$TOKEN_FILE"
    expect "read_setup_token: the first line only" "ABCDE-FGHIJ-KLMNO-PQRST" "$(read_setup_token)"
    printf '\033[31mABCDE-FGHIJ-KLMNO-PQRST\033[0m\n' >"$TOKEN_FILE"
    expect "read_setup_token: a token wrapped in escape sequences is nothing" "" "$(read_setup_token)"
    printf 'not a token\n' >"$TOKEN_FILE"
    expect "read_setup_token: anything else is nothing" "" "$(read_setup_token)"
    printf 'ABCDE-FGHIJ-KLMNO-PQRST and more\n' >"$TOKEN_FILE"
    expect "read_setup_token: a token with a tail is nothing" "" "$(read_setup_token)"
    as_tenko() { "$@"; }
    DATA_DIR="${work}/data"
    mkdir -p "${DATA_DIR}/tls"
    if command -v openssl >/dev/null 2>&1; then
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=tenko.example.test \
        -keyout "${work}/ca.key" -out "${DATA_DIR}/tls/ca-root.pem" -days 1 >/dev/null 2>&1
      want="$(openssl x509 -in "${DATA_DIR}/tls/ca-root.pem" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')"
      expect "ca_fingerprint: the account's computation, lower-case hex" "$want" "$(ca_fingerprint)"
      as_tenko() { echo "sha256 Fingerprint=not:a:fingerprint"; }
      expect "ca_fingerprint: anything else is nothing" "" "$(ca_fingerprint)"
    else
      echo "SKIP  openssl is not installed here: the fingerprint"
    fi
    # The updates layout goes as the account, and only when it is the account's own.
    DATA_DIR="${work}/data2"
    mkdir -p "${DATA_DIR}/updates/0.0.1"
    OPT_DRY=0
    out="$(remove_updates "" 2>&1)"
    has "$out" "is not the account's own directory" "remove_updates: a directory of another owner is left"
    expect "remove_updates: and stays" "present" "$(test -d "${DATA_DIR}/updates" && echo present)"
    out="$(remove_updates "4242" 2>&1)"
    has "$out" "Processes of the account tenko are still running (pid 4242)" "remove_updates: a running process of the account leaves it"
    rm -rf "$work"
    exit "$failures"
  )
  failures=$((failures + $?))
  echo "== (1e) the calls to the running node, as the account"
  (
    # shellcheck source=../../install.sh
    source "$installer"
    set +eE
    trap - ERR
    # They go through the real as_tenko on each of its branches: stand-ins for setsid and the
    # three tools mark the process as the account's when they are asked for the account, and
    # a stand-in for the release records how it was started. The container stage runs the
    # tools themselves.
    work="$(mktemp -d)"
    TMP="$work" DATA_DIR="${work}/data" log="${work}/client.log" NEW_BIN="${work}/client" ca="${work}/data/tls/ca-root.pem"
    printf '#!/bin/sh\nIFS= read -r line\nprintf "%%s args=%%s stdin=%%s token=%%s credentials=%%s leak=%%s\\n" "${ACCOUNT:-root}" "$*" "$line" "${TENKO_SETUP_TOKEN-}" "${TENKO_CREDENTIALS-}" "${TENKO_TOKEN-}${HTTPS_PROXY-}$(tr "\\0" "\\n" </proc/$$/environ | grep BASH_FUNC_)" >>"%s"\necho ready\n' \
      "$log" >"$NEW_BIN" && chmod 0755 "$NEW_BIN"
    setsid() { shift && "$@"; }
    runuser() { [[ "$1 $2" == "-u tenko" ]] || return 99; shift 3 && ACCOUNT=tenko "$@"; }
    setpriv() { [[ "$1 $2" == "--reuid=tenko --regid=tenko" ]] || return 99; shift 4 && ACCOUNT=tenko "$@"; }
    su() { [[ "$3" == tenko ]] || return 99; ACCOUNT=tenko /bin/sh -c "$5"; }
    # Secrets in root's environment, which the account's process must not see.
    export TENKO_TOKEN=root-token HTTPS_PROXY=http://user:secret@proxy.example.test:3128
    leakfn() { echo function-secret; } && export -f leakfn
    have() { [[ " $hidden " != *" $1 "* ]] && command -v "$1" >/dev/null 2>&1; }
    systemctl() { echo active; }
    read_setup_token() { echo ABCDE-FGHIJ-KLMNO-PQRST; }
    API_PORT=8443 TENKO_READY_SECONDS=10 ADMIN=admin HOST_NAME=tenko.example.test PROFILE=home LANGUAGE=en OPT_NO_START=0 OPT_DRY=0
    # The tools ahead of the branch under test are hidden from as_tenko.
    hidden=""
    for branch in runuser setpriv su; do
      : >"$log" && PASSWORD=pw-from-the-pipe
      has "$(wait_ready 2>&1)" "The node is ready: ready" "wait_ready (${branch}): ready from the account's client"
      step_setup >/dev/null 2>&1
      expect "health, health --live and setup run as the account (${branch})" "tenko tenko tenko" "$(cut -d' ' -f1 "$log" | paste -sd' ')"
      has "$(cat "$log")" "tenko args=health --url https://localhost:8443 --ca-file ${ca} stdin= token= credentials=${TMP}/no-credentials" \
        "health (${branch}): the account's CA root, /dev/null as input, no stored credentials"
      has "$(cat "$log")" "--password-stdin stdin=pw-from-the-pipe token=ABCDE-FGHIJ-KLMNO-PQRST credentials=${TMP}/no-credentials" \
        "setup (${branch}): the password through the pipe, the token in the environment"
      lacks "$(sed 's/ stdin=.*//' "$log")" "ABCDE-FGHIJ-KLMNO-PQRST" "setup (${branch}): the token is in no argument"
      lacks "$(cat "$log")" "root-token" "root's environment stays root's (${branch}): no TENKO_TOKEN"
      lacks "$(cat "$log")" "user:secret" "root's environment stays root's (${branch}): no proxy password"
      lacks "$(cat "$log")" "function-secret" "root's environment stays root's (${branch}): no exported function"
      hidden+=" ${branch}"
    done
    # A copy the account cannot run stops the installer before it waits for the node.
    chmod 0644 "$NEW_BIN"
    out="$(wait_ready 2>&1)"
    has "$out" "The account tenko cannot run ${NEW_BIN}" "wait_ready: a copy the account cannot run is named"
    has "$out" "TMPDIR" "wait_ready: the refusal says how to choose another directory"
    lacks "$out" "Waiting for the node" "wait_ready: the refusal comes before the wait"
    rm -rf "$work"
    exit "$failures"
  )
  failures=$((failures + $?))
}

unit_checks
if [[ "${1:-}" == "--unit" ]]; then
  ((failures == 0)) && echo "== install.sh checks: all passed" || echo "== install.sh checks: ${failures} failed"
  exit $((failures > 0))
fi

binary="${1:?usage: install-sh-test.sh <tenko musl binary> [--systemd <newer binary>]}"
[[ -x "$binary" ]] || {
  echo "not an executable: ${binary}" >&2
  exit 2
}
binary="$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")"
version="$("$binary" --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -n 1)"
newer=""
if [[ "${2:-}" == "--systemd" ]]; then
  newer="${3:?--systemd needs the newer binary}"
  newer="$(cd "$(dirname "$newer")" && pwd)/$(basename "$newer")"
fi
work="$(mktemp -d)"
server_pid=""
containers=()
cleanup() {
  [[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null
  local c
  for c in "${containers[@]}"; do docker rm -f "$c" >/dev/null 2>&1; done
  rm -rf "$work"
}
trap cleanup EXIT
chmod 0755 "$work"
cp "$installer" "${work}/install.sh"
cp "$binary" "${work}/tenko"
cp "$unit" "${work}/tenko.service"
[[ -n "$newer" ]] && cp "$newer" "${work}/tenko-next"

# Run under a pseudo terminal (script) in the container: the installer's as_tenko must give
# the account's process a session of its own, no controlling terminal and /dev/null as its
# standard input, while root's own shell has the terminal.
cat >"${work}/tty-check.sh" <<'TTY_END'
#!/bin/bash
source /i/install.sh
set +eE
trap - ERR
TMP="$(mktemp -d)"
# Fields of /proc/<pid>/stat: 6 the session id, 7 the controlling terminal (0: none).
parent_sid="$(awk '{print $6}' /proc/self/stat)"
printf 'parent tty=%s\n' "$(awk '{print $7}' /proc/self/stat)"
as_tenko /bin/sh -c 'set -- $(cat /proc/$$/stat); printf "child tty=%s stdin=%s sid=%s\n" "$7" "$(readlink /proc/$$/fd/0)" "$6"' 2>&1 |
  sed "s/ sid=${parent_sid}\$/ session=inherited/; s/ sid=[0-9]*\$/ session=own/"
# With --stdin, on each branch of as_tenko this image has (the tools ahead of it hidden): the
# caller's pipe is the input and the setup token reaches the account's process, root's other
# variables do not, still with no terminal. A terminal as input is refused.
hidden=""
have() { [[ " $hidden " != *" $1 "* ]] && command -v "$1" >/dev/null 2>&1; }
for tool in runuser setpriv su; do
  command -v "$tool" >/dev/null 2>&1 && printf 'pw\n' | TENKO_SETUP_TOKEN=tok HTTPS_PROXY=http://user:secret@proxy.example.test:3128 \
    as_tenko --stdin /bin/sh -c 'set -- $(cat /proc/$$/stat); echo "line=$(cat) token=${TENKO_SETUP_TOKEN-} proxy=${HTTPS_PROXY-} user=$(id -un) tty=$7"' 2>&1 |
    sed "s/^/stdin ${tool} /"
  hidden+=" ${tool}"
done
(as_tenko --stdin true) 2>&1 | sed 's/^/terminal /'
TTY_END

# The script that runs in each container: POSIX tools only (the minimal images lack most).
cat >"${work}/inside.sh" <<'INSIDE_END'
#!/bin/bash
set -uo pipefail
failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
mode() { stat -c '%a %U:%G' "$1" 2>/dev/null; }
as_tenko() {
  # setpriv runs the command in place (runuser forks), so a signal reaches tenko itself.
  if command -v setpriv >/dev/null 2>&1; then setpriv --reuid=tenko --regid=tenko --init-groups -- "$@"; else runuser -u tenko -- "$@"; fi
}
cd /tmp
install_args=(--yes --no-start --binary /i/tenko --host-name tenko.example.test --forwarders 192.0.2.1)
# Root runs its own copy of the release, never the layout's binary (the binary refuses root
# when its file is another account's).
install -m 0755 /i/tenko /root/tenko
current=/var/lib/tenko/updates/current/tenko

echo "-- an existing --data-dir is taken only when it is empty or the account's own"
mkdir -p /srv/taken /srv/empty
echo x >/srv/taken/file
out="$(bash /i/install.sh "${install_args[@]}" --data-dir /srv/taken 2>&1)"; rc=$?
[ "$rc" = 2 ] && pass "a directory with files that is not the account's: exit 2" || { fail "taken: exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
printf '%s\n' "$out" | grep 'exists, is not empty, and is not the account' >/dev/null && pass "says why" || fail "no reason given"
check "nothing was installed" test ! -e /etc/tenko/tenko.toml
out="$(bash /i/install.sh "${install_args[@]}" --dry-run --data-dir /srv/empty 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "an empty directory is taken (dry run)" || { fail "empty: exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
printf '%s\n' "$out" | grep 'chown tenko:tenko /srv/empty' >/dev/null && pass "and becomes the account's" || fail "no chown line"

echo "-- install"
out="$(bash /i/install.sh "${install_args[@]}" 2>&1)"; rc=$?
printf '%s\n' "$out" | sed 's/^/      /'
[ "$rc" = 0 ] && pass "install exit 0" || fail "install exit ${rc}"
check "no binary on root's PATH" test ! -e /usr/local/bin/tenko
[ "$(readlink /opt/tenko/cli/tenko)" = "$current" ] && pass "/opt/tenko/cli/tenko -> ${current}" || fail "command line: $(readlink /opt/tenko/cli/tenko)"
[ "$(mode /opt/tenko/cli)" = "755 root:root" ] && pass "/opt/tenko/cli 0755 root" || fail "/opt/tenko/cli: $(mode /opt/tenko/cli)"
[ "$(mode /etc/profile.d/tenko-cli.sh)" = "644 root:root" ] && pass "profile.d entry 0644 root" || fail "profile.d: $(mode /etc/profile.d/tenko-cli.sh)"
[ "$(mode /usr/local/sbin/tenko)" = "755 root:root" ] && pass "root's command 0755 root" || fail "root's command: $(mode /usr/local/sbin/tenko)"
check "the group tenko-cli" getent group tenko-cli
[ "$(mode /var/lib/tenko/updates)" = "750 tenko:tenko-cli" ] && pass "updates/ 0750 tenko:tenko-cli (the gate)" || fail "updates/: $(mode /var/lib/tenko/updates)"
[ "$(stat -Lc '%a %U' /var/lib/tenko/updates/current)" = "755 tenko" ] && pass "the running version 0755 below the gate" || fail "version directory: $(stat -Lc '%a %U' /var/lib/tenko/updates/current)"
[ "$(mode /etc/tenko)" = "750 root:tenko" ] && pass "/etc/tenko 0750 root:tenko" || fail "/etc/tenko: $(mode /etc/tenko)"
[ "$(mode /etc/tenko/tenko.toml)" = "640 root:tenko" ] && pass "tenko.toml 0640 root:tenko" || fail "tenko.toml: $(mode /etc/tenko/tenko.toml)"
[ "$(mode /etc/tenko/kek.key)" = "640 root:tenko" ] && pass "kek.key 0640 root:tenko (no systemd-creds here)" || fail "kek.key: $(mode /etc/tenko/kek.key)"
[ "$(mode /var/lib/tenko)" = "711 tenko:tenko" ] && pass "data directory 0711 tenko" || fail "data directory: $(mode /var/lib/tenko)"
check "the unit is deploy/systemd/tenko.service" sh -c '[ "$(sha256sum </etc/systemd/system/tenko.service)" = "$(sha256sum </i/tenko.service)" ]'
check "the KEK drop-in resets the credential" grep -qx 'LoadCredentialEncrypted=' /etc/systemd/system/tenko.service.d/kek-file.conf
check "tenko.toml: every role outside Hardened" grep -qx 'roles = "controller,dns,dhcp,probe"' /etc/tenko/tenko.toml
check "prepared-roles: every role" grep -qx 'roles=controller,dns,dhcp,probe' /etc/tenko/prepared-roles
check "the probe drop-in is in place" test -f /etc/systemd/system/tenko.service.d/probe.conf
check "tenko.toml: the file provider" grep -qx 'provider = "file"' /etc/tenko/tenko.toml
check "tenko.toml: forwarders" grep -qx 'forwarders = \["192.0.2.1"\]' /etc/tenko/tenko.toml
check "tenko.toml: --forwarders turns the recursion off" grep -qx 'enabled = false' /etc/tenko/tenko.toml
check "tenko.toml: the API listens on IPv4 and IPv6" grep -qx 'listen = \["0.0.0.0:8443", "\[::\]:8443"\]' /etc/tenko/tenko.toml
check "tenko config check" /root/tenko config check --config /etc/tenko/tenko.toml
key_before="$(sha256sum </etc/tenko/kek.key)"

echo "-- tenko serve by hand, as tenko"
# Started directly, not through the as_tenko function: a function in the background runs in a
# subshell, and the signal below would reach that shell instead of tenko.
if command -v setpriv >/dev/null 2>&1; then
  setpriv --reuid=tenko --regid=tenko --init-groups -- env TENKO_DATA_DIR=/var/lib/tenko "$current" serve --config /etc/tenko/tenko.toml >/tmp/serve.log 2>&1 &
else
  su -s /bin/sh tenko -c "exec env TENKO_DATA_DIR=/var/lib/tenko $current serve --config /etc/tenko/tenko.toml" >/tmp/serve.log 2>&1 &
fi
pid=$!
ready=0
for _ in $(seq 90); do
  kill -0 "$pid" 2>/dev/null || break
  if [ -f /var/lib/tenko/tls/ca-root.pem ] &&
    /root/tenko health --url https://localhost:8443 --ca-file /var/lib/tenko/tls/ca-root.pem >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" = 1 ]; then pass "tenko health: ready at https://localhost:8443"; else fail "not ready"; sed 's/^/      /' /tmp/serve.log | tail -n 30; fi
for _ in $(seq 20); do grep -q 'dns role answering' /tmp/serve.log && break; sleep 1; done
grep -q 'dns role answering' /tmp/serve.log && pass "the dns role answers on port 53 (as the tenko account)" || fail "no dns role line"
grep -q 'THE KEY-ENCRYPTION KEY IS A PLAIN FILE' /tmp/serve.log && pass "the file provider warns, as documented" || fail "no file-provider warning"
token="$(as_tenko "$current" setup token --config /etc/tenko/tenko.toml --data-dir /var/lib/tenko 2>/dev/null)"
[ -n "$token" ] && pass "tenko setup token prints a token" || fail "no setup token"
printf '%s' "$token" | grep -E '^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$' >/dev/null && pass "the token has the token's shape" || fail "token shape: ${token}"
out="$(bash /i/install.sh --setup-token 2>&1)"; rc=$?
[ "$rc" = 0 ] && [ "$out" = "$token" ] && pass "install.sh --setup-token prints the same token, alone" || fail "--setup-token: exit ${rc}: ${out}"
if command -v script >/dev/null 2>&1; then
  out="$(script -qec 'bash /i/tty-check.sh' /dev/null 2>&1)"
  printf '%s\n' "$out" | grep 'parent tty=[1-9]' >/dev/null && pass "under a pseudo terminal, root's shell has a controlling terminal" || fail "no tty for the parent: ${out}"
  printf '%s\n' "$out" | grep 'child tty=0 ' >/dev/null && pass "as_tenko: the account's process has no controlling terminal" || fail "the account's process has a tty: ${out}"
  printf '%s\n' "$out" | grep 'stdin=/dev/null' >/dev/null && pass "as_tenko: standard input is /dev/null" || fail "stdin: ${out}"
  printf '%s\n' "$out" | grep 'session=own' >/dev/null && pass "as_tenko: the account's process is in a session of its own" || fail "session: ${out}"
  for tool in runuser setpriv su; do
    if ! command -v "$tool" >/dev/null 2>&1; then echo "SKIP  as_tenko --stdin through ${tool}: not in this image"; continue; fi
    printf '%s\n' "$out" | grep -x "stdin ${tool} line=pw token=tok proxy= user=tenko tty=0" >/dev/null &&
      pass "as_tenko --stdin through ${tool}: the pipe and the token reach the account, root's proxy does not, no terminal" || fail "--stdin through ${tool}: ${out}"
  done
  printf '%s\n' "$out" | grep 'terminal .*reads a pipe, never a terminal' >/dev/null && pass "as_tenko --stdin refuses a terminal" || fail "--stdin on a terminal: ${out}"
else
  echo "SKIP  script is not installed here: the terminal check"
fi
kill -TERM "$pid"; status=0; wait "$pid" || status=$?
[ "$status" = 0 ] && pass "SIGTERM: exit 0" || fail "serve exit ${status}"

echo "-- the same version again"
out="$(bash /i/install.sh "${install_args[@]}" 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "rerun exit 0" || fail "rerun exit ${rc}"
printf '%s\n' "$out" | grep 'nothing was changed' >/dev/null && pass "rerun: nothing was changed" || { fail "rerun changed something"; printf '%s\n' "$out" | sed 's/^/      /'; }

echo "-- --reconfigure --roles controller"
out="$(bash /i/install.sh "${install_args[@]}" --reconfigure --roles controller 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "reconfigure exit 0" || { fail "reconfigure exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
check "roles = controller" grep -qx 'roles = "controller"' /etc/tenko/tenko.toml
check "[dns] stays for the prepared dns role" grep -q "^\[dns\]" /etc/tenko/tenko.toml
check "the old file is kept as .bak" sh -c 'ls /etc/tenko/tenko.toml.*.bak'
check "the key is unchanged" sh -c '[ "$(sha256sum </etc/tenko/kek.key)" = "'"$key_before"'" ]'

echo "-- --uninstall leaves an updates directory that is not the account's own"
rm -rf /var/lib/tenko/updates
mkdir -p /var/lib/tenko/updates/0.0.1
printf 'binary' >/var/lib/tenko/updates/0.0.1/tenko
out="$(bash /i/install.sh --yes --uninstall 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "uninstall exit 0" || { fail "uninstall exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
check "a root-owned updates/ stays" test -f /var/lib/tenko/updates/0.0.1/tenko
printf '%s\n' "$out" | grep "is not the account's own directory" >/dev/null && pass "and the closing lines say so" || fail "no line about the owner"
rm -rf /var/lib/tenko/updates
out="$(bash /i/install.sh "${install_args[@]}" 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "reinstall exit 0" || { fail "reinstall exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }

echo "-- --uninstall keeps the data and the key, removes the updates layout as the account"
# round2: a layout as a running node leaves it (binaries and the two links), next to the store.
as_tenko sh -c 'mkdir -p /var/lib/tenko/updates/0.0.1 /var/lib/tenko/updates/0.0.2 &&
  printf binary >/var/lib/tenko/updates/0.0.1/tenko && printf binary >/var/lib/tenko/updates/0.0.2/tenko &&
  ln -sfn /var/lib/tenko/updates/0.0.2 /var/lib/tenko/updates/current &&
  ln -sfn /var/lib/tenko/updates/0.0.1 /var/lib/tenko/updates/previous'
out="$(bash /i/install.sh --yes --uninstall 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "uninstall exit 0" || { fail "uninstall exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
check "updates/ removed" test ! -e /var/lib/tenko/updates
printf '%s\n' "$out" | grep 'Removed /var/lib/tenko/updates' >/dev/null && pass "the closing lines say so" || fail "no updates line in the output"
check "command line removed" test ! -e /opt/tenko/cli/tenko -a ! -e /etc/profile.d/tenko-cli.sh -a ! -e /usr/local/sbin/tenko
check "unit removed" test ! -e /etc/systemd/system/tenko.service
check "drop-ins removed" test ! -e /etc/systemd/system/tenko.service.d
check "data kept" test -d /var/lib/tenko/store
check "key kept" test -f /etc/tenko/kek.key

echo "-- install again: the key and the configuration are kept"
out="$(bash /i/install.sh "${install_args[@]}" 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "reinstall exit 0" || { fail "reinstall exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
printf '%s\n' "$out" | grep 'Keeping the key-encryption key file' >/dev/null && pass "the key file is kept" || fail "key not kept"
check "the key is unchanged" sh -c '[ "$(sha256sum </etc/tenko/kek.key)" = "'"$key_before"'" ]'

echo "-- --uninstall --purge leaves everything while a process of the account runs"
if command -v setpriv >/dev/null 2>&1; then
  setpriv --reuid=tenko --regid=tenko --init-groups -- sleep 300 &
else
  runuser -u tenko -- sleep 300 &
fi
sleeper=$!
sleep 1
out="$(bash /i/install.sh --yes --uninstall --purge 2>&1)"; rc=$?
[ "$rc" = 1 ] && pass "purge with a running process of the account: exit 1" || { fail "purge exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
printf '%s\n' "$out" | grep 'Processes of the account tenko are still running' >/dev/null && pass "says why" || fail "no reason given"
check "data kept" test -d /var/lib/tenko/store
check "key kept" test -f /etc/tenko/kek.key
check "account kept" id tenko
kill -TERM "$sleeper" 2>/dev/null; wait "$sleeper" 2>/dev/null

echo "-- --uninstall --purge"
out="$(bash /i/install.sh --yes --uninstall --purge 2>&1)"; rc=$?
[ "$rc" = 0 ] && pass "purge exit 0" || { fail "purge exit ${rc}"; printf '%s\n' "$out" | sed 's/^/      /'; }
check "data removed" test ! -e /var/lib/tenko
check "/etc/tenko removed" test ! -e /etc/tenko
check "account removed" sh -c '! id tenko'
check "group removed" sh -c '! getent group tenko-cli'
exit "$failures"
INSIDE_END

# run_inside <image> [docker options]: inside.sh in a throwaway container of the image.
run_inside() {
  local image="$1" name rc=0 prep=""
  shift
  name="tenko-install-test-$$-${#containers[@]}"
  containers+=("$name")
  case "$image" in
  # The minimal image has no useradd; a RHEL 9 host has it (shadow-utils).
  rockylinux*) prep="microdnf install -y -q shadow-utils util-linux >/dev/null 2>&1 || microdnf install -y shadow-utils util-linux;" ;;
  esac
  docker run --rm --name "$name" -v "${work}:/i:ro" "$@" "$image" bash -c "${prep} bash /i/inside.sh" || rc=$?
  return "$rc"
}

for image in ubuntu:24.04 debian:12-slim rockylinux/rockylinux:9-minimal; do
  echo
  echo "== (3) install.sh --no-start in ${image}"
  if run_inside "$image"; then pass "${image}: every check"; else fail "${image}: see the FAIL lines above"; fi
done

echo
echo "== (2) dry run in ubuntu:24.04"
out="$(docker run --rm -v "${work}:/i:ro" ubuntu:24.04 bash -c \
  'bash /i/install.sh --dry-run --yes --no-start --binary /i/tenko --host-name tenko.example.test 2>&1; echo "EXIT=$?"; for p in /etc/tenko /opt/tenko /var/lib/tenko /etc/profile.d/tenko-cli.sh /usr/local/sbin/tenko /etc/systemd/system/tenko.service; do [ -e "$p" ] && echo "EXISTS $p"; done; id tenko >/dev/null 2>&1 && echo "EXISTS user"; true')"
printf '%s\n' "$out" | grep -E '\[dry-run\]|EXIT|EXISTS' | sed 's/^/      /'
has "$out" "EXIT=0" "dry run exit 0"
has "$out" "[dry-run] useradd --system" "dry run: the account"
has "$out" "upgrade layout --data-dir /var/lib/tenko (as tenko)" "dry run: the binary, laid out by the account"
has "$out" "[dry-run] ln -sfn /var/lib/tenko/updates/current/tenko /opt/tenko/cli/tenko" "dry run: the command line"
has "$out" "[dry-run] write /usr/local/sbin/tenko (mode 0755, root:root" "dry run: root's command"
has "$out" "[dry-run] write /etc/tenko/tenko.toml" "dry run: the configuration"
has "$out" "[dry-run] create the key-encryption key: /etc/tenko/kek.key" "dry run: the key"
has "$out" "[dry-run] write /etc/systemd/system/tenko.service" "dry run: the unit"
lacks "$out" "EXISTS" "the dry run changed nothing"
out="$(docker run --rm -v "${work}:/i:ro" ubuntu:24.04 bash -c \
  'bash /i/install.sh --dry-run --yes --no-start --use-self --binary /i/tenko --host-name tenko.example.test 2>&1; echo "EXIT=$?"')"
has "$out" "EXIT=0" "dry run --use-self: exit 0"
has "$out" "--use-self: the node is not started (--no-start)" "dry run --use-self: says that --no-start leaves the resolver"
out="$(docker run --rm -v "${work}:/i:ro" ubuntu:24.04 bash -c \
  'bash /i/install.sh --dry-run --yes --no-start --use-self --roles controller --binary /i/tenko 2>&1; echo "EXIT=$?"; bash /i/install.sh --dry-run --yes --no-start --use-self --dns-address 192.0.2.53 --binary /i/tenko 2>&1; echo "EXIT=$?"')"
has "$out" "--use-self needs the dns role (--roles controller,dns)" "--use-self without the dns role is refused"
has "$out" "--use-self needs the dns role to answer on 127.0.0.1 port 53" "--use-self with a dns address that excludes loopback is refused"
expect "both refusals exit 2" "2 2" "$(grep -o 'EXIT=[0-9]*' <<<"$out" | sed 's/EXIT=//' | paste -sd' ')"

echo
echo "== (4) downloads from a loopback server"
mkdir -p "${work}/srv/good" "${work}/srv/bad" "${work}/srv/api/repos/linkztream/tenko/releases/assets"
cp "$binary" "${work}/srv/good/tenko-${version}-linux-x86_64"
(cd "${work}/srv/good" && sha256sum "tenko-${version}-linux-x86_64" >SHA256SUMS && printf '%064d  install.sh\n' 0 >>SHA256SUMS)
cp "$binary" "${work}/srv/bad/tenko-${version}-linux-x86_64"
printf '%064d  tenko-%s-linux-x86_64\n' 0 "$version" >"${work}/srv/bad/SHA256SUMS"
sed "s/0\.0\.1/${version}/g" "${here}/fixtures/tenko-release.json" >"${work}/srv/api/repos/linkztream/tenko/releases/latest"
cp "${work}/srv/good/SHA256SUMS" "${work}/srv/api/repos/linkztream/tenko/releases/assets/101"
cp "$binary" "${work}/srv/api/repos/linkztream/tenko/releases/assets/102"
token="test-token-for-the-loopback-server-4c1e"
cat >"${work}/server.py" <<'EOF'
import functools, http.server, sys
directory, port_file, auth_log, expected = sys.argv[1:5]
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        got = self.headers.get("Authorization")
        state = "absent" if got is None else ("matching" if got == "Bearer " + expected else "wrong")
        with open(auth_log, "a") as f:
            f.write(f"{self.path} authorization={state} accept={self.headers.get('Accept')}\n")
        super().do_GET()
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=directory))
with open(port_file, "w") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
EOF
python3 "${work}/server.py" "${work}/srv" "${work}/port" "${work}/auth.log" "$token" &
server_pid=$!
for _ in $(seq 50); do [[ -s "${work}/port" ]] && break; sleep 0.1; done
url="http://127.0.0.1:$(cat "${work}/port")"
# curl is not in the image; a wrapper records every curl argument list.
cat >"${work}/download.sh" <<'EOF'
#!/bin/bash
set -u
apt-get update -q >/dev/null 2>&1 && apt-get install -y -q --no-install-recommends curl ca-certificates >/dev/null 2>&1
real="$(command -v curl)"
mkdir -p /opt/wrap
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>/tmp/curl-args.log\nexec %s "$@"\n' "$real" >/opt/wrap/curl
chmod 0755 /opt/wrap/curl
export PATH="/opt/wrap:$PATH"
base="$1" token="$2"
echo "-- a wrong checksum"
bash /i/install.sh --yes --no-start --release-url "${base}/bad" --version "$3" --host-name tenko.example.test >/tmp/bad.log 2>&1
echo "BAD_EXIT=$?"
grep -o 'does not match SHA256SUMS[^;]*' /tmp/bad.log
[ -e /var/lib/tenko/updates ] && echo "BAD_INSTALLED"
echo "-- a release directory, latest from SHA256SUMS"
bash /i/install.sh --yes --no-start --release-url "${base}/good" --host-name tenko.example.test >/tmp/good.log 2>&1
echo "GOOD_EXIT=$?"
grep -o 'SHA-256 verified against SHA256SUMS' /tmp/good.log
echo "tenko $(basename "$(readlink /var/lib/tenko/updates/current)")"
bash /i/install.sh --yes --uninstall --purge >/dev/null 2>&1
echo "-- a release URL over plain http to another host is refused"
bash /i/install.sh --yes --no-start --release-url http://198.51.100.7/rel --host-name tenko.example.test >/tmp/http.log 2>&1
echo "HTTP_EXIT=$?"
grep -o 'plain http only to an address of this host.s loopback interface' /tmp/http.log | head -n 1
echo "-- the GitHub API with the token in TENKO_INSTALL_TOKEN"
TENKO_GITHUB_API="${base}/api" TENKO_INSTALL_TOKEN="$token" bash /i/install.sh --yes --no-start --host-name tenko.example.test >/tmp/api.log 2>&1
echo "API_EXIT=$?"
grep -o 'SHA-256 verified against SHA256SUMS' /tmp/api.log
bash /i/install.sh --yes --uninstall --purge >/dev/null 2>&1
echo "-- the GitHub API with the token on standard input"
printf '%s\n' "$token" | TENKO_GITHUB_API="${base}/api" bash /i/install.sh --yes --no-start --token-stdin --host-name tenko.example.test >/tmp/stdin.log 2>&1
echo "STDIN_EXIT=$?"
grep -o 'SHA-256 verified against SHA256SUMS' /tmp/stdin.log
bash /i/install.sh --yes --uninstall --purge >/dev/null 2>&1
echo "-- --token still works and warns"
TENKO_GITHUB_API="${base}/api" bash /i/install.sh --yes --no-start --token "$token" --host-name tenko.example.test >/tmp/flag.log 2>&1
echo "FLAG_EXIT=$?"
grep -o -- '--token is deprecated' /tmp/flag.log | head -n 1
grep -c . /tmp/curl-args.log | sed 's/^/CURL_CALLS=/'
grep -vc -- '--proto-redir =https' /tmp/curl-args.log | sed 's/^/CURL_WITHOUT_PROTO_REDIR=/'
grep -vc -- '--proto =http,https' /tmp/curl-args.log | sed 's/^/CURL_WITHOUT_PROTO=/'
grep -qF "$token" /tmp/curl-args.log /tmp/api.log /tmp/stdin.log /tmp/flag.log && echo "TOKEN_LEAKED"
true
EOF
out="$(docker run --rm --network host -v "${work}:/i:ro" ubuntu:24.04 bash /i/download.sh "$url" "$token" "$version" 2>&1)"
printf '%s\n' "$out" | sed 's/^/      /'
has "$out" "BAD_EXIT=5" "a wrong checksum: exit 5"
has "$out" "does not match SHA256SUMS" "a wrong checksum: the message"
lacks "$out" "BAD_INSTALLED" "a wrong checksum: nothing installed"
has "$out" "GOOD_EXIT=0" "release directory: exit 0"
has "$out" "tenko ${version}" "release directory: the binary installed"
has "$out" "HTTP_EXIT=2" "a release URL over plain http to another host: exit 2"
has "$out" "plain http only to an address of this host" "and says why"
has "$out" "API_EXIT=0" "GitHub API with the token in TENKO_INSTALL_TOKEN: exit 0"
has "$out" "STDIN_EXIT=0" "GitHub API with the token on standard input: exit 0"
has "$out" "FLAG_EXIT=0" "GitHub API with --token: exit 0"
has "$out" "--token is deprecated" "--token warns"
has "$out" "CURL_WITHOUT_PROTO_REDIR=0" "every curl call restricts the protocol of a redirect to https"
has "$out" "CURL_WITHOUT_PROTO=0" "every curl call restricts the protocol of the request (loopback: http and https)"
lacks "$out" "TOKEN_LEAKED" "the token is in no curl argument list and not in the output"
for path in /api/repos/linkztream/tenko/releases/latest /api/repos/linkztream/tenko/releases/assets/101 /api/repos/linkztream/tenko/releases/assets/102; do
  grep -q "^${path} authorization=matching" "${work}/auth.log" && pass "GET ${path} with the Authorization header" ||
    fail "GET ${path}: $(grep -F "$path" "${work}/auth.log" | head -n 1)"
done
grep -q '^/api/repos/linkztream/tenko/releases/assets/102 .*accept=application/octet-stream' "${work}/auth.log" &&
  pass "the asset is asked for as application/octet-stream" || fail "asset Accept header"
grep -q '^/good/.* authorization=absent' "${work}/auth.log" && pass "the release directory gets no token" ||
  fail "release directory: $(grep -F /good/ "${work}/auth.log" | head -n 1)"

# ── (5) systemd ─────────────────────────────────────────────────────────────────────────────
if [[ -n "$newer" ]]; then
  echo
  echo "== (5) the whole life in a systemd container"
  if [[ -d /run/systemd/system ]] && command -v systemd-creds >/dev/null 2>&1; then
    # The check install.sh runs before it trusts a sealed key, against this host's service
    # manager (a transient unit as nobody; nothing is installed).
    delivery() {
      (
        # shellcheck source=../../install.sh
        source "$installer"
        set +eE
        trap - ERR
        TMP="$(mktemp -d)"
        NEW_KEY="$(openssl rand -hex 32)"
        printf '%s' "$NEW_KEY" | systemd-creds encrypt --name=tenko_kek - "${TMP}/k.cred" >/dev/null 2>&1
        [[ "$1" == wrong ]] && NEW_KEY="$(openssl rand -hex 32)"
        if credential_delivered "${TMP}/k.cred" nobody; then echo delivered; else echo "not delivered"; fi
        rm -rf "$TMP"
      )
    }
    expect "this host: credential_delivered" delivered "$(delivery right)"
    expect "this host: credential_delivered compares the content" "not delivered" "$(delivery wrong)"
  fi
  docker build -q -t tenko-install-test-systemd - >/dev/null <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus \
      iproute2 openssl ca-certificates systemd-resolved && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
  sysname="tenko-install-test-systemd-$$"
  containers+=("$sysname")
  docker run -d --name "$sysname" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock -v "${work}:/i:ro" --hostname tenko tenko-install-test-systemd >/dev/null
  in_sys() { docker exec -i "$sysname" bash -c "$1"; }
  for _ in $(seq 60); do
    state="$(in_sys 'systemctl is-system-running 2>/dev/null' || true)"
    [[ "$state" == running || "$state" == degraded ]] && break
    sleep 1
  done
  pass "systemd in the container: ${state}"
  # As on Ubuntu and Debian with systemd-resolved: /etc/resolv.conf is the link to the stub's
  # file (Docker mounts a plain file there, which the installer could not replace by a link).
  in_sys 'umount /etc/resolv.conf 2>/dev/null; ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf'
  expect "/etc/resolv.conf is the stub's link" "../run/systemd/resolve/stub-resolv.conf" "$(in_sys 'readlink /etc/resolv.conf')"
  # An administrator's password: at least 12 characters and not digits only, in every
  # profile (Home included), generated per run.
  password="Run-$(od -An -N9 -tx1 /dev/urandom | tr -d ' \n')-Aa1"
  args="--yes --binary /i/tenko --host-name tenko.example.test --forwarders 192.0.2.1"

  # Whether this container's service manager hands encrypted credentials to services (a
  # Docker container under WSL does not, although systemd-creds seals): the installer must
  # notice that by itself and fall back to a plain key file.
  delivers="$(in_sys 'openssl rand -hex 32 | systemd-creds encrypt --name=probe - /root/probe.cred >/dev/null 2>&1 &&
    systemd-run --quiet --wait --pipe --collect -p LoadCredentialEncrypted=probe:/root/probe.cred /bin/sh -c "test -s \"\$CREDENTIALS_DIRECTORY/probe\"" </dev/null >/dev/null 2>&1 && echo yes || echo no; rm -f /root/probe.cred')"
  echo "      the container's service manager delivers encrypted credentials: ${delivers}"

  echo "-- install, start, setup"
  rc=0
  out="$(printf '%s\n' "$password" | in_sys "bash /i/install.sh ${args} --admin admin --password-stdin 2>&1")" || rc=$?
  printf '%s\n' "$out" | sed 's/^/      /'
  expect "install exit" 0 "$rc"
  if [[ "$delivers" == yes ]]; then
    has "$out" "sealed with systemd-creds" "the key is sealed with systemd-creds"
    has "$(in_sys 'journalctl -u tenko --no-pager')" "loaded the key-encryption key from a systemd credential" "the server reads the credential"
  else
    has "$out" "because the service manager does not hand encrypted credentials to services here" "no delivery: the installer notices and says why"
    expect "no delivery: a plain key file instead" "file" "$(in_sys 'test -f /etc/tenko/kek.key && ! test -e /etc/tenko/kek.cred && echo file')"
  fi
  has "$out" "The node is ready" "the node is ready"
  has "$out" "First-run setup is complete" "setup with --admin"
  lacks "$out" "$password" "the password appears nowhere"
  expect "the service" active "$(in_sys 'systemctl is-active tenko')"
  expect "the setup token is gone" none "$(in_sys 'test -e /var/lib/tenko/setup-token && echo present || echo none')"
  expect "the layout runs" "${version}" "$(in_sys 'readlink /var/lib/tenko/updates/current')"
  # One version on the node (ADR 0023 item 3): the server, the command line of the members of
  # tenko-cli and the unit's start-up step all run the binary that `current` names.
  in_sys 'install -m 0755 /i/tenko /root/tenko-root'
  in_sys 'useradd --create-home --shell /bin/bash alice && usermod -aG tenko-cli alice && useradd --create-home --shell /bin/bash outsider'
  member_version() { in_sys 'runuser -l alice -c "tenko --version"' 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -n 1; }
  server_version() { in_sys '/root/tenko-root health --live --json --url https://localhost:8443 --ca-file /var/lib/tenko/tls/ca-root.pem' | grep -oE '"version": *"[^"]*"' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[^"]*'; }
  expect "a member of tenko-cli runs the version that runs" "$(server_version)" "$(member_version)"
  expect "an account outside tenko-cli cannot run it" "refused" "$(in_sys 'runuser -l outsider -c "/opt/tenko/cli/tenko --version" >/dev/null 2>&1 && echo ran || echo refused')"
  expect "root's login PATH has no tenko" "none" "$(in_sys 'bash -lc "command -v tenko || echo none"')"
  expect "an account outside tenko-cli has no tenko on its PATH" "none" "$(in_sys 'runuser -l outsider -c "command -v tenko || echo none"')"
  has "$(in_sys '/opt/tenko/cli/tenko health --url https://localhost:8443; echo "EXIT=$?"' 2>&1)" "EXIT=2" "the layout's binary refuses root (exec.unsafe_owner, exit 2)"
  # systemd-resolved holds 127.0.0.53:53; the dns role on every address needs the port.
  has "$out" "systemd-resolved no longer listens on port 53" "the stub listener is turned off (--yes)"
  expect "the drop-in of systemd-resolved" present "$(in_sys 'test -f /etc/systemd/resolved.conf.d/tenko.conf && echo present')"
  has "$(in_sys 'ss -Hlnup "sport = :53"')" "tenko" "tenko holds UDP port 53"

  echo "-- the same version again"
  out="$(in_sys "bash /i/install.sh ${args} 2>&1")"
  has "$out" "nothing was changed" "rerun: nothing was changed"

  echo "-- --use-self, systemd-resolved"
  out="$(in_sys "bash /i/install.sh ${args} --use-self --dry-run 2>&1")"
  has "$out" "[dry-run] write /etc/systemd/resolved.conf.d/tenko.conf" "dry run --use-self: the drop-in of systemd-resolved"
  has "$out" "[dry-run] systemctl restart systemd-resolved" "dry run --use-self: resolved restarts"
  expect "the dry run wrote no DNS=" "stub only" "$(in_sys 'grep -q "^DNS=" /etc/systemd/resolved.conf.d/tenko.conf && echo has DNS || echo stub only')"
  rc=0
  out="$(in_sys "bash /i/install.sh ${args} --use-self 2>&1")" || rc=$?
  printf '%s\n' "$out" | grep -E '!!|ok  The host|xx' | sed 's/^/      /'
  expect "--use-self exit" 0 "$rc"
  has "$out" "The host resolves through Tenko: DNS=127.0.0.1" "--use-self: systemd-resolved is pointed at Tenko"
  expect "the drop-in" "DNS=127.0.0.1" "$(in_sys 'grep "^DNS=" /etc/systemd/resolved.conf.d/tenko.conf')"
  expect "the drop-in keeps the stub off" "DNSStubListener=no" "$(in_sys 'grep "^DNSStubListener=" /etc/systemd/resolved.conf.d/tenko.conf')"
  has "$(in_sys 'resolvectl dns 2>&1')" "127.0.0.1" "systemd-resolved lists 127.0.0.1 as a DNS server"
  expect "/etc/tenko keeps its group" "750 root:tenko" "$(in_sys 'stat -c "%a %U:%G" /etc/tenko')"
  expect "the state records it" "resolved" "$(in_sys "sed -n 's/^use_self=//p' /etc/tenko/installer.state")"
  out="$(in_sys "bash /i/install.sh ${args} --use-self 2>&1")"
  has "$out" "nothing was changed" "--use-self again: nothing was changed"

  echo "-- upgrade to the newer binary"
  next="$("${work}/tenko-next" --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -n 1)"
  rc=0
  out="$(in_sys "bash /i/install.sh --yes --binary /i/tenko-next 2>&1")" || rc=$?
  printf '%s\n' "$out" | sed 's/^/      /'
  expect "upgrade exit" 0 "$rc"
  has "$out" "Upgrading ${version} to ${next}" "upgrade announced"
  has "$out" "The data directory needs" "tenko upgrade check ran"
  expect "the layout runs" "$next" "$(in_sys 'readlink /var/lib/tenko/updates/current')"
  expect "previous" "$version" "$(in_sys 'readlink /var/lib/tenko/updates/previous')"
  has "$(in_sys '/root/tenko-root health --live --url https://localhost:8443 --ca-file /var/lib/tenko/tls/ca-root.pem')" "$next" "health --live reports ${next}"
  expect "a member runs ${next} after the upgrade" "$next" "$(member_version)"
  expect "setup is still complete" none "$(in_sys 'test -e /var/lib/tenko/setup-token && echo present || echo none')"
  out="$(in_sys "bash /i/install.sh --yes --binary /i/tenko 2>&1")"
  has "$out" "newer than ${version}; the binary is kept" "an older binary does not downgrade"

  echo "-- uninstall keeps the data and the key, purge removes them"
  in_sys 'bash /i/install.sh --yes --uninstall >/dev/null 2>&1'
  expect "after uninstall" "no unit, data, key" "$(in_sys 'test -e /etc/systemd/system/tenko.service || printf "no unit, "; test -d /var/lib/tenko/store && printf "data, "; { test -f /etc/tenko/kek.cred || test -f /etc/tenko/kek.key; } && echo key')"
  expect "systemd-resolved listens on 127.0.0.53 again" stub "$(in_sys 'test ! -e /etc/systemd/resolved.conf.d/tenko.conf && ss -Hlnup "sport = :53" | grep -q systemd-resolve && echo stub')"
  in_sys 'bash /i/install.sh --yes --uninstall --purge >/dev/null 2>&1'
  expect "after purge" "gone" "$(in_sys 'test -e /var/lib/tenko || test -e /etc/tenko || id tenko >/dev/null 2>&1 || echo gone')"

  echo "-- --use-self without systemd-resolved: /etc/resolv.conf, restored by --uninstall"
  in_sys 'systemctl stop systemd-resolved'
  before="$(in_sys 'readlink /etc/resolv.conf || sha256sum </etc/resolv.conf')"
  rc=0
  out="$(in_sys "bash /i/install.sh ${args} --use-self 2>&1")" || rc=$?
  printf '%s\n' "$out" | grep -E '!!|ok  The host|xx' | sed 's/^/      /'
  expect "--use-self exit" 0 "$rc"
  has "$out" "/etc/resolv.conf lists 127.0.0.1 only" "--use-self: /etc/resolv.conf is pointed at Tenko"
  expect "resolv.conf names Tenko" "nameserver 127.0.0.1" "$(in_sys 'grep ^nameserver /etc/resolv.conf')"
  has "$(in_sys 'cat /etc/resolv.conf')" "Written by the Tenko installer (--use-self)" "resolv.conf says who wrote it"
  expect "the state records the link it replaced" "present" "$(in_sys 'grep -q "^use_self=resolv_conf" /etc/tenko/installer.state && grep -q "^use_self_resolv_link=" /etc/tenko/installer.state && echo present')"
  in_sys 'bash /i/install.sh --yes --uninstall >/dev/null 2>&1'
  expect "--uninstall restores resolv.conf" "$before" "$(in_sys 'readlink /etc/resolv.conf || sha256sum </etc/resolv.conf')"
  in_sys 'bash /i/install.sh --yes --uninstall --purge >/dev/null 2>&1; systemctl start systemd-resolved'

  echo "-- systemd-creds cannot seal: a plain key file and the drop-in"
  in_sys 'mkdir -p /opt/shim && printf "#!/bin/sh\necho \"Failed to determine local credential key: Operation not permitted\" >&2\nexit 1\n" >/opt/shim/systemd-creds && chmod 0755 /opt/shim/systemd-creds'
  rc=0
  out="$(in_sys "PATH=/opt/shim:\$PATH bash /i/install.sh ${args} 2>&1")" || rc=$?
  printf '%s\n' "$out" | grep -E '!!|ok  (The node|Created|Wrote)' | sed 's/^/      /'
  expect "fallback install exit" 0 "$rc"
  has "$out" "The key-encryption key is a plain file, /etc/tenko/kek.key, because systemd-creds cannot seal a key here" "the warning says why"
  has "$out" "Seal a plain key later" "the warning says how to seal it later"
  expect "the service with the drop-in" active "$(in_sys 'systemctl is-active tenko')"
  has "$(in_sys 'systemctl show -p DropInPaths --value tenko')" "kek-file.conf" "the drop-in is loaded"
  has "$(in_sys 'journalctl -u tenko --no-pager')" "THE KEY-ENCRYPTION KEY IS A PLAIN FILE" "the server uses the key file"
  in_sys 'bash /i/install.sh --yes --uninstall --purge >/dev/null 2>&1'

  echo "-- a node as an installer up to 0.0.11 left it, without a credential: the newer installer and --repair"
  # The bootstrap binary on PATH, which the unit's start-up step runs, a data directory of
  # mode 0700, no command line: the unit is the shipped one with the old start-up step.
  in_sys 'userdel alice; userdel outsider; groupdel tenko-cli; true'
  in_sys 'install -m 0755 /i/tenko /usr/local/bin/tenko && useradd --system --home-dir /var/lib/tenko --no-create-home --shell /usr/sbin/nologin tenko &&
    install -d -m 0750 -o root -g tenko /etc/tenko && install -d -m 0700 -o tenko -g tenko /var/lib/tenko &&
    printf "data_dir = \"/var/lib/tenko\"\nroles = \"controller\"\n[tls]\nalt_names = [\"localhost\"]\n" >/etc/tenko/tenko.toml && chmod 0640 /etc/tenko/tenko.toml && chgrp tenko /etc/tenko/tenko.toml &&
    sed -e "s/^LoadCredentialEncrypted=/# LoadCredentialEncrypted=/" -e "s/^Environment=TENKO_KEK__/# Environment=TENKO_KEK__/" \
      -e "s|^ExecStartPre=.*|ExecStartPre=/usr/local/bin/tenko upgrade layout --config /etc/tenko/tenko.toml|" \
      -e "s/^StateDirectoryMode=0711/StateDirectoryMode=0700/" /i/tenko.service >/etc/systemd/system/tenko.service &&
    systemctl daemon-reload && systemctl start tenko && sleep 8 && systemctl is-active tenko && test -d /var/lib/tenko/store'
  expect "the old shape: the start-up step runs the bootstrap binary" "yes" "$(in_sys 'grep -q "^ExecStartPre=/usr/local/bin/tenko" /etc/systemd/system/tenko.service && test -f /usr/local/bin/tenko && echo yes')"
  rc=0
  out="$(in_sys "bash /i/install.sh --repair --dry-run 2>&1")" || rc=$?
  expect "--repair --dry-run exit" 0 "$rc"
  has "$out" "[dry-run] rm -f /usr/local/bin/tenko" "--repair --dry-run: names the removal"
  expect "--repair --dry-run changed nothing" "yes" "$(in_sys 'test -f /usr/local/bin/tenko && ! test -e /opt/tenko && echo yes')"
  rc=0
  out="$(in_sys "bash /i/install.sh --repair 2>&1")" || rc=$?
  printf '%s\n' "$out" | sed 's/^/      /'
  expect "--repair exit" 0 "$rc"
  has "$out" "Removed /usr/local/bin/tenko (${version}, the bootstrap of an older installer)" "--repair removes the bootstrap binary"
  has "$out" "This node runs one version, ${version}" "--repair says the node runs one version"
  expect "the bootstrap binary is gone" none "$(in_sys 'test -e /usr/local/bin/tenko && echo present || echo none')"
  expect "the unit is the shipped one" same "$(in_sys 'cmp -s /etc/systemd/system/tenko.service /i/tenko.service && echo same || echo differs')"
  expect "the gate" "750 tenko:tenko-cli" "$(in_sys 'stat -c "%a %U:%G" /var/lib/tenko/updates')"
  expect "the data directory" "711" "$(in_sys 'stat -c %a /var/lib/tenko')"
  expect "the service after --repair" active "$(in_sys 'systemctl is-active tenko')"
  in_sys 'useradd --create-home --shell /bin/bash alice && usermod -aG tenko-cli alice'
  expect "a member runs the version that runs" "$(server_version)" "$(member_version)"
  out="$(in_sys "bash /i/install.sh --repair 2>&1")"
  has "$out" "nothing was changed" "--repair again: nothing was changed"
  out="$(in_sys "bash /i/install.sh --repair --binary /i/tenko 2>&1; echo EXIT=\$?")"
  has "$out" "EXIT=2" "--repair with --binary is refused: it installs nothing"

  echo "-- the newer installer upgrades a node of the old shape and repairs it on the way"
  in_sys 'cp /i/tenko /usr/local/bin/tenko && chmod 0755 /usr/local/bin/tenko &&
    sed -i "s|^ExecStartPre=.*|ExecStartPre=/usr/local/bin/tenko upgrade layout --config /etc/tenko/tenko.toml|" /etc/systemd/system/tenko.service &&
    systemctl daemon-reload && systemctl restart tenko'
  rc=0
  out="$(in_sys "bash /i/install.sh --yes --binary /i/tenko-next 2>&1")" || rc=$?
  printf '%s\n' "$out" | grep -E '!!|ok  (The node|Installed|Removed|Tenko)' | sed 's/^/      /'
  expect "hand-made install upgraded, exit" 0 "$rc"
  has "$out" "No key in /etc/tenko: the [kek] section" "the hand-made key is kept"
  expect "the service after the upgrade" active "$(in_sys 'systemctl is-active tenko')"
  expect "the layout runs" "$next" "$(in_sys 'readlink /var/lib/tenko/updates/current')"
  expect "no new key file" none "$(in_sys 'test -e /etc/tenko/kek.key -o -e /etc/tenko/kek.cred && echo present || echo none')"
  expect "the bootstrap binary is gone after the upgrade" none "$(in_sys 'test -e /usr/local/bin/tenko && echo present || echo none')"
  expect "the versions on the node: the server and the command line" "$next $next" "$(server_version) $(member_version)"
fi

echo
if ((failures > 0)); then
  echo "== install.sh checks: ${failures} failed"
  exit 1
fi
echo "== install.sh checks: all passed"
