#!/usr/bin/env bash
# E24 / M32 of docs/plans/phase-3-plan.md: the power-off campaign on the lab VM, the one
# home of its procedure. Per run it starts the test node (`child_node` of
# crates/tenko-dhcp/tests/lease_crash.rs) on the VM over ssh with its output appended to
# one log here, off the VM; waits until the operator has hard-stopped the VM (the ssh
# session ends) and started it again; closes the run's log with a `CUT <n>` marker; copies
# the data directory to cut-<n> (kept as the cut left it) and check-<n> (the check opens
# the store and writes); checks check-<n> against the whole log (verify_after_power_off)
# and appends its result line to the checks file. A failed check stops the campaign.
#
# Usage: power-off-campaign.sh <user@node-vm> <test binary on the VM> <directory on the VM>
#                              <log here> [runs, default 5]
# The log must not exist: a campaign starts on an empty directory, which the script makes.
set -euo pipefail
export LC_ALL=C

[ $# -ge 4 ] || { sed -n '2,14p' "$0"; exit 2; }
NODE="$1"; BIN="$2"; DIR="$3"; LOG="$4"; RUNS="${5:-5}"
CHECKS="$LOG.checks"
case "$DIR" in /?*) ;; *) echo "the directory on the VM must be an absolute path" >&2; exit 2 ;; esac
[ ! -e "$LOG" ] || { echo "$LOG exists: a campaign starts with a new log" >&2; exit 2; }

SSH=(ssh -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o ConnectTimeout=5)
D="$(printf '%q' "$DIR")"; B="$(printf '%q' "$BIN")"
"${SSH[@]}" "$NODE" "rm -rf $D && mkdir -p $D"
: > "$LOG"

for n in $(seq 1 "$RUNS"); do
  echo "run $n: the load runs; hard-stop the VM at the hypervisor when told, then start it"
  "${SSH[@]}" "$NODE" "TENKO_LEASE_CRASH_CHILD=$D/data $B child_node --exact --ignored --nocapture --test-threads 1" >> "$LOG" || true
  printf '\nCUT %d\n' "$n" >> "$LOG"
  tries=0
  until "${SSH[@]}" "$NODE" true 2> /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -le 120 ] || { echo "the VM does not answer ssh" >&2; exit 1; }
    sleep 5
  done
  "${SSH[@]}" "$NODE" "rm -rf $D/cut-$n $D/check-$n && cp -a $D/data $D/cut-$n && cp -a $D/cut-$n $D/check-$n"
  scp -q "$LOG" "$NODE:$DIR/log.txt"
  out="$("${SSH[@]}" "$NODE" "TENKO_LEASE_CRASH_VERIFY=$D/check-$n TENKO_LEASE_CRASH_LOG=$D/log.txt $B verify_after_power_off --exact --ignored --nocapture" 2>&1 || true)"
  line="$(printf '%s\n' "$out" | grep -o 'POWER-OFF OK cuts=.*' || true)"
  [ -n "$line" ] || { printf '%s\n' "$out" >&2; echo "run $n: the check failed" >&2; exit 1; }
  printf '%s\n' "$line" | tee -a "$CHECKS"
done
