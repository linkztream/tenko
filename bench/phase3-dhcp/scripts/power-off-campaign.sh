#!/usr/bin/env bash
# E24 / M32 of docs/plans/phase-3-plan.md: the power-off campaign on the lab VM, the one
# home of its procedure. It writes to the checks file the commit and the sha256 of the test
# binary on the VM. Per run it waits for the VM's clock to synchronize; starts the test
# node (`child_node` of crates/tenko-dhcp/tests/lease_crash.rs) on the VM over ssh with its
# output appended to one log here, off the VM; waits until the operator has hard-stopped
# the VM (the ssh session ends) and started it again; stops unless the VM's boot id changed
# (a dropped link or a dead child is no power-off) and writes the VM's last reboot and
# shutdown records to the checks file (a power-off leaves no shutdown record); closes the
# run's log with a `CUT <n>` marker; copies the data directory to cut-<n> (kept as the cut
# left it) and check-<n> (the check opens the store and writes); checks check-<n> against
# the whole log (verify_after_power_off) and appends its result line to the checks file.
# Every failure goes to the checks file as well and stops the campaign.
#
# Usage: power-off-campaign.sh <user@node-vm> <test binary on the VM> <directory on the VM>
#                              <log here> <commit of the binary, 40 hex> [runs, default 5]
# The log, its checks file and the directory must not exist: a campaign starts empty, and
# the script makes them. Paths on the VM take letters, digits and . _ / - only.
set -euo pipefail
export LC_ALL=C

[ $# -ge 5 ] || { sed -n '2,18p' "$0"; exit 2; }
NODE="$1"; BIN="$2"; DIR="$3"; LOG="$4"; COMMIT="$5"; RUNS="${6:-5}"
CHECKS="$LOG.checks"
refuse() { echo "$*" >&2; exit 2; }
# The paths go into commands the VM's shell reads: only a plain absolute path is quoted safely.
for path in "$DIR" "$BIN"; do
  [[ "$path" =~ ^/[A-Za-z0-9._/-]+$ ]] || refuse "not a plain absolute path: $path"
done
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || refuse "the commit must be 40 hex digits: $COMMIT"
[[ "$RUNS" =~ ^[1-9][0-9]*$ ]] || refuse "the runs must be a positive integer: $RUNS"
[[ "$LOG" != *:* ]] || refuse "the log path must have no colon (scp reads it as a host): $LOG"
if [ -e "$LOG" ] || [ -e "$CHECKS" ]; then
  refuse "$LOG or $CHECKS exists: a campaign starts with a new log"
fi
: > "$LOG"; : > "$CHECKS"
fail() { printf '%s\n' "$*" | tee -a "$CHECKS" >&2; exit 1; }

SSH=(ssh -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o ConnectTimeout=5)
"${SSH[@]}" "$NODE" "mkdir -- '$DIR'" || fail "$DIR exists on the VM or cannot be made"
sum="$("${SSH[@]}" "$NODE" "sha256sum -- '$BIN'")" || fail "the binary cannot be read on the VM"
printf 'commit %s binary %s\n' "$COMMIT" "${sum%% *}" >> "$CHECKS"
boot_id() { "${SSH[@]}" "$NODE" cat /proc/sys/kernel/random/boot_id; }
synced() { [ "$("${SSH[@]}" "$NODE" timedatectl show -p NTPSynchronized --value)" = yes ]; }
# The lab VM's clock synchronized about 40 s after boot; the limit leaves room for a slower one.
CLOCK_WAIT=180

for n in $(seq 1 "$RUNS"); do
  waited=0
  until synced; do
    [ "$waited" -lt "$CLOCK_WAIT" ] || fail "run $n: the VM's clock is not synchronized after $CLOCK_WAIT s"
    sleep 5
    waited=$((waited + 5))
  done
  echo "run $n: the VM's clock synchronized after a wait of $waited s" >> "$CHECKS"
  before="$(boot_id)" || fail "run $n: the VM's boot id cannot be read"
  echo "run $n: the load runs; hard-stop the VM at the hypervisor when told, then start it"
  "${SSH[@]}" "$NODE" "TENKO_LEASE_CRASH_CHILD='$DIR/data' '$BIN' child_node --exact --ignored --nocapture --test-threads 1" >> "$LOG" || true
  printf '\nCUT %d\n' "$n" >> "$LOG"
  tries=0
  until "${SSH[@]}" "$NODE" true 2> /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -le 120 ] || fail "run $n: the VM does not answer ssh"
    sleep 5
  done
  after="$(boot_id)" || fail "run $n: the VM's boot id cannot be read"
  [ "$after" != "$before" ] || fail "run $n: the VM did not reboot: the cut was no power-off"
  { echo "run $n: last -x reboot shutdown"; "${SSH[@]}" "$NODE" 'last -x reboot shutdown | head -3'; } >> "$CHECKS" || fail "run $n: the reboot records cannot be read"
  "${SSH[@]}" "$NODE" "cp -a '$DIR/data' '$DIR/cut-$n' && cp -a '$DIR/cut-$n' '$DIR/check-$n'" || fail "run $n: the copies failed"
  scp -q -- "$LOG" "$NODE:$DIR/log.txt" || fail "run $n: the log did not reach the VM"
  out="$("${SSH[@]}" "$NODE" "TENKO_LEASE_CRASH_VERIFY='$DIR/check-$n' TENKO_LEASE_CRASH_LOG='$DIR/log.txt' '$BIN' verify_after_power_off --exact --ignored --nocapture" 2>&1 || true)"
  line="$(printf '%s\n' "$out" | grep -o 'POWER-OFF OK check=2 cuts=.*' || true)"
  [ -n "$line" ] || { printf '%s\n' "$out" >&2; fail "run $n: the check failed"; }
  printf '%s\n' "$line" | tee -a "$CHECKS"
done
