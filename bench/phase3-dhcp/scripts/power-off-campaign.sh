#!/usr/bin/env bash
# E24 / M32 of docs/plans/phase-3-plan.md: the power-off campaign on the lab VM, the one
# home of its procedure. Per run it starts the test node (`child_node` of
# crates/tenko-dhcp/tests/lease_crash.rs) on the VM over ssh with its output appended to
# one log here, off the VM; waits until the operator has hard-stopped the VM (the ssh
# session ends) and started it again; stops unless the VM's boot id changed (a dropped
# link or a dead child is no power-off) and writes `last -x` to the checks file (a power-off
# leaves no shutdown record); closes the run's log with a `CUT <n>` marker; copies the data
# directory to cut-<n> (kept as the cut left it) and check-<n> (the check opens the store
# and writes); checks check-<n> against the whole log (verify_after_power_off) and appends
# its result line to the checks file. A failed check stops the campaign.
#
# Usage: power-off-campaign.sh <user@node-vm> <test binary on the VM> <directory on the VM>
#                              <log here> [runs, default 5]
# The log and the directory must not exist: a campaign starts empty, and the script makes
# the directory. Paths on the VM take letters, digits and . _ / - only.
set -euo pipefail
export LC_ALL=C

[ $# -ge 4 ] || { sed -n '2,16p' "$0"; exit 2; }
NODE="$1"; BIN="$2"; DIR="$3"; LOG="$4"; RUNS="${5:-5}"
CHECKS="$LOG.checks"
# The paths go into commands the VM's shell reads: only a plain absolute path is quoted safely.
for path in "$DIR" "$BIN"; do
  [[ "$path" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "not a plain absolute path: $path" >&2; exit 2; }
done
[ ! -e "$LOG" ] || { echo "$LOG exists: a campaign starts with a new log" >&2; exit 2; }

SSH=(ssh -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o ConnectTimeout=5)
"${SSH[@]}" "$NODE" "mkdir -- '$DIR'" || { echo "$DIR exists on the VM or cannot be made" >&2; exit 2; }
: > "$LOG"
boot_id() { "${SSH[@]}" "$NODE" cat /proc/sys/kernel/random/boot_id; }

for n in $(seq 1 "$RUNS"); do
  before="$(boot_id)"
  echo "run $n: the load runs; hard-stop the VM at the hypervisor when told, then start it"
  "${SSH[@]}" "$NODE" "TENKO_LEASE_CRASH_CHILD='$DIR/data' '$BIN' child_node --exact --ignored --nocapture --test-threads 1" >> "$LOG" || true
  printf '\nCUT %d\n' "$n" >> "$LOG"
  tries=0
  until "${SSH[@]}" "$NODE" true 2> /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -le 120 ] || { echo "the VM does not answer ssh" >&2; exit 1; }
    sleep 5
  done
  [ "$(boot_id)" != "$before" ] || { echo "run $n: the VM did not reboot: the cut was no power-off" >&2; exit 1; }
  { echo "run $n: last -x"; "${SSH[@]}" "$NODE" 'last -x | head -3'; } >> "$CHECKS"
  "${SSH[@]}" "$NODE" "cp -a '$DIR/data' '$DIR/cut-$n' && cp -a '$DIR/cut-$n' '$DIR/check-$n'"
  scp -q -- "$LOG" "$NODE:$DIR/log.txt"
  out="$("${SSH[@]}" "$NODE" "TENKO_LEASE_CRASH_VERIFY='$DIR/check-$n' TENKO_LEASE_CRASH_LOG='$DIR/log.txt' '$BIN' verify_after_power_off --exact --ignored --nocapture" 2>&1 || true)"
  line="$(printf '%s\n' "$out" | grep -o 'POWER-OFF OK check=2 cuts=.*' || true)"
  [ -n "$line" ] || { printf '%s\n' "$out" >&2; echo "run $n: the check failed" >&2; exit 1; }
  printf '%s\n' "$line" | tee -a "$CHECKS"
done
