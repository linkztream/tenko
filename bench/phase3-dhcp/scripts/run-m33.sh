#!/usr/bin/env bash
# M33: what the metrics cost on the DORA path (OPS-21, E32, and the "without metrics" of E22).
#
# The method is M22's (bench/phase2-dns): two servers of crates/tenko-dhcp/examples/dhcp_server.rs
# at once, one with `--metrics on` and one with `--metrics off`, so that whatever else the machine
# does costs both the same. Each has one worker, the queue store, 5,000 new exchanges per second
# for 25 s from a load client of its own, and two processors that nothing else here uses. Every
# pair has fresh servers; the two swap ports and processors from pair to pair and the start order
# every two pairs, so that none of it follows the metrics. A server's CPU is the run time of its
# threads in /proc/<pid>/task/*/schedstat, in nanoseconds: a run costs three to five seconds of
# CPU, too little for the 10 ms ticks of /proc/<pid>/stat.
#
# 20 cost pairs, or 40, and among them half as many control pairs with the metrics off in both
# servers, which show the method's own error: at most 30 minutes in all.
#
# The rule, set on 2026-12-30 before the second run; its bound of 50 microseconds was chosen
# after the result of the first run was seen:
#
# 1. CPU: the cost over all exchanges is below 2 percent, and its standard error over the pairs
#    is at most 0.7 points. When the error is larger, the CPU is not settled.
# 2. p99: each pair gives the difference in p99 between its two servers, in microseconds. D is
#    the mean over the cost pairs less the mean over the control pairs; E is twice the standard
#    error of D (the two series' variances, each over its number of pairs, added). The p99 holds
#    when D + E is below 50; D counts here as at least the mean over the cost pairs alone and as
#    at least zero, so a control above zero does not lower it, an E of 50 or more never passes,
#    and a D below zero proves no gain. The p99 is broken when D - E is 50 or more, or when 40
#    cost pairs are done and D + E is still 50 or more with E at most 25. Else it is not settled.
# 3. PASS when both hold, FAIL when one is broken and both are settled, else NOT SETTLED, which
#    after the first 20 cost pairs asks for 20 more, once. Only a PASS file is read as a result
#    by the exit tests; a run that is FAIL or NOT SETTLED is never repeated until it passes: the
#    README says that the next run needs a stated reason (a quieter machine, more pairs, a change
#    to the code, or a change of the rule that the owner decided), and that every run's file is
#    kept.
# 4. The control pairs lie among the cost pairs: one after every second cost pair.
#
# The result file goes to standard output, the progress to standard error. The script stops,
# without a result, when a machine is not quiet at the start, when fewer than 99.99 percent of the
# exchanges are answered (the p99 does not count a lost one, the slowest of all; the message tells a
# server that fell behind from a load client that did) and when a pair is lost. A load that starts
# later is not seen: keep the machine free.
#
# Usage, on Linux with the static musl build of the example:
#   run-m33.sh --binary PATH --reason TEXT > bench/phase3-dhcp/results/<date>-<time>-m33-metrics-cost.md
#   run-m33.sh --binary PATH --reason TEXT --load USER@HOST --server-addr ADDR --load-addr ADDR > ...
#   run-m33.sh --binary PATH --quick
#
#   --reason  why this run is made (rule 3), for the result file; only a trial needs none
#   --quick   a trial of 80 s, never a result: four pairs and two control pairs of 10 s
#   --load    the load clients run on this second machine, reached with ssh and a key; the servers
#             stay on this one and listen on --server-addr (UDP 6767, 6768), the clients on
#             --load-addr (UDP 6868, 6869). Without it all runs on loopback.
#
# One machine needs eight processors, two machines four each. The files needed beside this one:
# m33-report.py here and bench/phase2-dns/scripts/lib.sh.
set -u
export LC_ALL=C

SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../phase2-dns/scripts/lib.sh
. "$SCRIPTS/../../phase2-dns/scripts/lib.sh"
REPORT="$SCRIPTS/m33-report.py"

BINARY=""; REASON=""; QUICK=0; LOAD=""; SERVER_ADDR=127.0.0.1; LOAD_ADDR=127.0.0.1
RATE=5000; SECS=25; PAIRS=20; QUIET=0.5
SERVER_CPUS=(0,1 2,3); LOAD_CPUS=(4,5 6,7); NEED=8; MACHINES=(servers)
TMP=$(mktemp -d); REMOTE=""; RUNNING=()
TSV="$TMP/pairs.tsv"

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$1" >&2; }
die() {
  printf 'STOPPED, no result: %s\n' "$1" >&2
  [ ! -s "$TSV" ] || { echo "the pairs until then:"; cat "$TSV"; } >&2
  exit 2
}
cleanup() {
  [ ${#RUNNING[@]} = 0 ] || kill "${RUNNING[@]}" 2> /dev/null
  [ -z "$REMOTE" ] || on_load "rm -r '$REMOTE'"
  rm -rf "$TMP"
}
# Runs a command line where the load clients run.
on_load() { if [ -n "$LOAD" ]; then ssh -o BatchMode=yes "$LOAD" "$1"; else bash -c "$1"; fi; }
trap cleanup EXIT
trap 'exit 130' INT TERM

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY="${2:?}"; shift 2 ;;
    --reason) REASON="${2:?}"; shift 2 ;;
    --quick) QUICK=1; SECS=10; PAIRS=4; shift ;;
    --load) LOAD="${2:?}"; shift 2 ;;
    --server-addr) SERVER_ADDR="${2:?}"; shift 2 ;;
    --load-addr) LOAD_ADDR="${2:?}"; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[ -x "$BINARY" ] || die "--binary must name the built dhcp_server example"
[ "$QUICK" = 1 ] || [ -n "$REASON" ] || die "--reason must say why this run is made (rule 3)"
[ -z "$REASON" ] || printf -- '- The reason for this run: %s\n' "$REASON" >> "$TMP/setup"
check_linkage "$BINARY" 0
python3 "$REPORT" check || die "m33-report.py does not pass its own check"
if [ -n "$LOAD" ]; then
  LOAD_CPUS=("${SERVER_CPUS[@]}"); NEED=4; MACHINES+=("load clients")
  case "$SERVER_ADDR$LOAD_ADDR" in *127.0.0.1*) die "--load needs --server-addr and --load-addr" ;; esac
fi

# Each machine: processors enough, and quiet.
for where in "${MACHINES[@]}"; do
  run=on_load; [ "$where" != servers ] || run="bash -c"
  read -r cpus load <<< "$($run 'echo "$(nproc) $(cut -d" " -f1 /proc/loadavg)"')"
  [ "${cpus:-0}" -ge "$NEED" ] || die "the machine of the $where has ${cpus:-no} processors, M33 needs $NEED"
  awk -v l="$load" -v q="$QUIET" 'BEGIN { exit !(l <= q) }' \
    || die "the machine of the $where is not quiet: load $load over the last minute, at most $QUIET (see top)"
  machine=$($run "$(declare -f machine_line); machine_line")
  printf -- '- The machine of the %s: %s, load %s at the start\n' "$where" "${machine#machine: }" "$load" >> "$TMP/setup"
done
# From the machine's own disk: a slow mount would delay a start by seconds.
cp "$BINARY" "$TMP/dhcp_server" || die "the binary does not fit in $TMP"
BINARY="$TMP/dhcp_server"; CLIENT="$BINARY"
echo "- The binary (static): SHA-256 \`$(sha256sum "$BINARY" | cut -d' ' -f1)\`" >> "$TMP/setup"
if [ -n "$LOAD" ]; then
  REMOTE=$(on_load "mktemp -d") || die "no ssh to the load machine"
  scp -q -o BatchMode=yes "$BINARY" "$LOAD:$REMOTE/dhcp_server" || die "the binary did not reach the load machine"
  CLIENT="$REMOTE/dhcp_server"
fi

cpu_ns() { cat "/proc/$1/task/"*/schedstat 2> /dev/null | awk '{ ns += $1 } END { printf "%.0f", ns }'; }

# pair SERIES NUMBER METRICS: a server with METRICS (side a) and one without metrics (side b).
pair() {
  local series="$1" i="$2" side slot order=(a b) before after line started answered counted pids=()
  local -A metrics=([a]="$3" [b]=off) slots=([a]=$(((i + 1) % 2)) [b]=$((i % 2))) pid cpu
  local lost="pair $i of the $series series is lost"
  [ $(((i - 1) / 2 % 2)) = 0 ] || order=(b a)
  for side in "${order[@]}"; do
    slot=${slots[$side]}
    taskset -c "${SERVER_CPUS[$slot]}" "$BINARY" serve --listen "$SERVER_ADDR:$((6767 + slot))" \
      --relay-port $((6868 + slot)) --workers 1 --store queue --metrics "${metrics[$side]}" \
      --seconds $((SECS + 3)) > "$TMP/server-$side" 2>&1 &
    pid[$side]=$!; RUNNING+=("$!")
    for _ in $(seq 1 200); do grep -q '^serving' "$TMP/server-$side" && break; sleep 0.05; done
    grep -q "^serving .* metrics ${metrics[$side]}," "$TMP/server-$side" \
      || die "$lost: a server did not start: $(cat "$TMP/server-$side")"
  done
  for side in a b; do cpu[$side]=$(cpu_ns "${pid[$side]}"); done
  for side in "${order[@]}"; do
    slot=${slots[$side]}
    on_load "exec taskset -c ${LOAD_CPUS[$slot]} '$CLIENT' load --server $SERVER_ADDR:$((6767 + slot)) \
      --bind $LOAD_ADDR:$((6868 + slot)) --mode dora --clients $((RATE * SECS)) --rate $RATE \
      --seconds $SECS" > "$TMP/load-$side" 2>&1 &
    pids+=("$!"); RUNNING+=("$!")
  done
  for load in "${pids[@]}"; do wait "$load" || die "$lost: a load client failed: $(cat "$TMP"/load-*)"; done
  for side in a b; do
    before=${cpu[$side]}; after=$(cpu_ns "${pid[$side]}")
    cpu[$side]=$((after - before))
    [ "${cpu[$side]}" -gt 0 ] || die "$lost: no CPU time of the server with metrics ${metrics[$side]}"
  done
  for side in a b; do
    # started, completed, p99
    line=$(sed -nE 's/^dora: started ([0-9]+), completed ([0-9]+),.* p99 ([0-9]+) .*/\1\t\2\t\3/p' "$TMP/load-$side")
    [ -n "$line" ] || die "$lost: no figures from a load client: $(cat "$TMP/load-$side")"
    read -r started answered _ <<< "$line"
    [ $((answered * 10000)) -ge $((RATE * SECS * 9999)) ] \
      || die "$lost: of $((RATE * SECS)) exchanges the load client started $started, and the server with metrics ${metrics[$side]} answered $answered"
    # The server's own counters show that the switch did what its name says.
    wait "${pid[$side]}" || die "$lost: a server ended with an error: $(cat "$TMP/server-$side")"
    counted=$(sed -nE 's/^server: .*request answered ([0-9]+),.*/\1/p' "$TMP/server-$side")
    if [ "${metrics[$side]}" = off ]; then [ "$counted" = 0 ]; else [ "${counted:-0}" -ge "$answered" ]; fi \
      || die "$lost: with metrics ${metrics[$side]} a server counted ${counted:-nothing} of $answered requests"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$series" "$i" "$side" "${metrics[$side]}" "${cpu[$side]}" "$line" >> "$TSV"
  done
  RUNNING=()
  say "$series pair $i: $(tail -n 2 "$TSV" | awk '{ printf "%smetrics %s %.2f us per exchange, p99 %s us", sep, $4, $5 / $7 / 1000, $8; sep = "; " }')"
}

# cost_pairs FROM TO: with a control pair after every second one.
cost_pairs() {
  local i
  for i in $(seq "$1" "$2"); do
    pair cost "$i" on
    [ $((i % 2)) = 1 ] || pair control $((i / 2)) off
  done
}

begin=$(date +%s)
cost_pairs 1 "$PAIRS"
if [ "$QUICK" = 0 ] && ! python3 "$REPORT" settled "$TSV"; then
  say "not settled after $PAIRS pairs: $PAIRS more"
  cost_pairs $((PAIRS + 1)) $((PAIRS * 2))
fi
echo "- $RATE new exchanges per second to each server for $SECS s a pair, $(($(date +%s) - begin)) s for all pairs" >> "$TMP/setup"
python3 "$REPORT" "$([ "$QUICK" = 1 ] && echo trial || echo result)" "$TSV" "$TMP/setup"
