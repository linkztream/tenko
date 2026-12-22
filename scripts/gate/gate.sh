#!/usr/bin/env bash
# The gate: builds the branch merge-<name> in the gate's worktree from origin/main and the items
# of a spec file, regenerates the generated files and runs every check of the project, in order.
# scripts/gate/README.md describes the steps, the configuration, the guards and the output.
#
#   scripts/gate/gate.sh <name> <commit>...                    every step, the commits picked in order
#   scripts/gate/gate.sh <name> <spec file>                    every step, the items of a spec file
#   scripts/gate/gate.sh <name> --continue-from <step>         merge-<name> as it stands, from a step on
#   scripts/gate/gate.sh <name> <commit>... --dry-run          print what would run, run nothing
#   scripts/gate/gate.sh --list                                the steps
#
# Exit codes: 0 green, 1 a step failed or a guard refused, 2 bad usage or configuration.

set -u
shopt -u patsub_replacement 2>/dev/null # a & in a configured value stays a & in --dry-run
GATE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

IDS=(apply regenerate spelling test-lint ui ui-build fmt clippy clippy-linux nextest cluster self-test trace changelog deny fuzz build e2e)
TITLES=(
  "apply"
  "regenerate: openapi, ui types, i18n, traces"
  "spelling"
  "test lint, copy lint"
  "ui typecheck, lint, tests"
  "ui build + size"
  "fmt"
  "clippy"
  "clippy (linux, wsl)"
  "nextest"
  "cargo test, one process per test binary (as the CI cluster job)"
  "self-test of the gate (linux, wsl)"
  "trace check, script tests"
  "changelog"
  "deny"
  "fuzz check"
  "server build with embedded ui"
  "e2e"
)
REQUIRED=(TENKO_GATE_WORKTREE TENKO_GATE_OUT_DIR TENKO_GATE_TARGET_DIR TENKO_GATE_TESTS_TARGET_DIR
  TENKO_GATE_FUZZ_TARGET_DIR TENKO_GATE_WSL_DISTRO TENKO_GATE_WSL_CHECKOUT)

usage() {
  sed -n '6,10s/^#   //p' "${BASH_SOURCE[0]}" >&2
  exit 2
}
die() {
  echo "gate: $*" >&2
  exit 2
}

# Output: the whole run goes to the log; step headings, the test summaries, the reruns and the
# result also go to the terminal (descriptor 3), and so does the end of a failed step's output.
tell() {
  echo "$*"
  echo "$*" >&3
}
step() {
  tell ""
  tell "=== $1 ($(date +%H:%M:%S)) ==="
  STEP_START=$(($(wc -l < "$LOG") + 1))
}
# The tests that passed only alone, kept across the runs of one name (--continue-from adds to them).
note() {
  echo "$1" >> "$NOTES"
  tell "  $1"
}
finish() {
  if [ -s "$NOTES" ]; then
    tell "failed in a full run, then passed or failed alone:"
    while read -r n; do tell "  $n"; done < "$NOTES"
  fi
  write_result "$2"
  tell "gate $NAME: $1; log $LOG; result $RESULT"
}
fail() {
  STATUS[$CURRENT]=fail
  echo "### FAILED: $1"
  echo "--- the end of the step's output:" >&3
  tail -n +"$STEP_START" "$LOG" | tail -20 >&3
  finish "RED at step $CURRENT ($1)" "GATE_RED $CURRENT: $1"
  exit 1
}
# The result file: one line per step with its status, the test counts and their floors, the
# branch, HEAD and the verdict, GATE_GREEN only when every step passed on this HEAD. The HEAD
# is the one the passed steps ran on (pinned after apply and regenerate), not one a step or
# something beside the gate moved to.
write_result() {
  local id
  {
    for id in "${IDS[@]}"; do echo "step $id ${STATUS[$id]:-not-run}"; done
    for id in nextest ui e2e; do echo "tests-$id ${INFO[tests-$id]:-}"; done
    for id in nextest ui e2e; do echo "floor-$id ${INFO[floor-$id]:-}"; done
    echo "branch $(git rev-parse --abbrev-ref HEAD 2>/dev/null)"
    echo "head ${CHECK_HEAD:-$(git rev-parse HEAD 2>/dev/null)}"
    echo "$1"
  } > "$RESULT"
}
# The test count of a tests-<kind> line on standard input: the tests nextest ran, the UI tests
# that ran (passed or failed, skipped ones left out), the end-to-end tests that passed (flaky
# ones included).
test_count() {
  case $1 in
    nextest) grep -oE '[0-9]+ tests? run' | grep -oE '^[0-9]+' ;;
    ui) awk '{ t = 0; for (i = 2; i <= NF; i++) if ($i ~ /^(passed|failed)$/) t += $(i - 1); if (t) print t }' ;;
    e2e) grep -oE '[0-9]+ (passed|flaky)' | awk '{ s += $1 } END { if (NR) print s }' ;;
  esac | head -1
}
# Fewer tests than the floor means tests were lost, not that they pass. The floor is the count
# of the last green gate, or the number in TENKO_GATE_MIN_TESTS (nextest),
# TENKO_GATE_MIN_UI_TESTS or TENKO_GATE_MIN_E2E_TESTS after a deliberate removal of tests.
check_floor() { # <kind> <environment variable>
  local count min source
  count=$(test_count "$1" <<< "${INFO[tests-$1]:-}")
  [ -n "$count" ] || fail "$1 (no test count in its output)"
  if [ -n "${!2:-}" ]; then
    min=${!2} source=$2
  else
    min=$(grep "^tests-$1 " "$LAST_GREEN" 2>/dev/null | test_count "$1") source=$LAST_GREEN
  fi
  INFO[floor-$1]=${min:+"$min ($source)"}
  [ -z "$min" ] || [ "$count" -ge "$min" ] || fail "$1 ran $count tests, fewer than the floor of $min ($source)"
}

# What the guard holds HEAD to, recorded by the first step: the base, then the subject of every
# requested item in order.
expected_subjects() {
  local kind ref rest
  git merge-base origin/main HEAD || return 1
  while read -r kind ref rest; do
    case $kind in
      pick) git log -1 --format=%s "$ref" || return 1 ;;
      squash) echo "$rest" ;;
    esac
  done < <(tr -d '\r' < "$SPEC")
}

# Before every step after the first and before the result: the gate runs in its worktree, on
# merge-<name>, on a clean tree, and HEAD is the requested commits on the recorded base (plus a
# regeneration commit), unchanged since the checks began. A refusal is a red step.
guard() {
  local here branch changes actual expected
  here=$(pwd -P)
  [ "$here" = "$WT_REAL" ] || fail "guard: the gate runs in $here, not in its worktree $WT_REAL"
  branch=$(git rev-parse --abbrev-ref HEAD) || fail "guard: no git branch in $here"
  [ "$branch" = "merge-$NAME" ] || fail "guard: the branch is $branch, not merge-$NAME"
  changes=$(git status --porcelain) || fail "guard: git status failed"
  [ -z "$changes" ] || fail "guard: the worktree is not clean: $(echo "$changes" | head -5 | paste -sd' ' -)"
  [ -s "$EXPECT" ] || fail "guard: no record of the requested commits ($EXPECT); run the gate from its first step"
  BASE=$(head -1 "$EXPECT")
  expected=$(tail -n +2 "$EXPECT")
  git merge-base --is-ancestor "$BASE" HEAD || fail "guard: HEAD is not built on the recorded base $BASE"
  actual=$(git log --reverse --format=%s "$BASE..HEAD") || fail "guard: cannot list the commits on $BASE"
  [ "$actual" = "$expected" ] || [ "$actual" = "$expected"$'\n'"$REGEN_SUBJECT" ] ||
    fail "guard: HEAD is not exactly the requested commits on $BASE; requested: $(echo "$expected" | paste -sd'|' -); found: $(echo "$actual" | paste -sd'|' -)"
  [ -z "$CHECK_HEAD" ] || [ "$(git rev-parse HEAD)" = "$CHECK_HEAD" ] || fail "guard: HEAD moved from $CHECK_HEAD during the gate"
}
# The final statuses of a nextest test that did not pass.
NOT_PASSED='FAIL|FAIL \+ LEAK|XFAIL|TIMEOUT|LEAK-FAIL|SIG[A-Z]+|ABORT'

# ---------------------------------------------------------------------------------------------
# The steps, in order. Each runs in the gate's worktree on merge-<name>.

step_apply() {
  node "$GATE_DIR/apply.mjs" "$NAME" "$SPEC" 2>&1 ||
    fail "$(tail -n +"$STEP_START" "$LOG" | sed -n 's/^apply: //p' | tail -1)"
  expected_subjects > "$EXPECT" || fail "cannot record the requested commits in $EXPECT"
}

step_regenerate() {
  CARGO_TARGET_DIR="$T_MAIN" cargo run -q -p tenko --locked -- openapi > docs/api/openapi.json || fail openapi
  (cd ui && node scripts/api-types.mjs && node scripts/i18n.mjs >/dev/null) || fail ui-regen
  node scripts/requirement-trace.mjs >/dev/null && node scripts/requirement-trace.mjs --phase 2 >/dev/null &&
    node scripts/requirement-trace.mjs --phase 3 >/dev/null && node scripts/requirement-trace.mjs --phase 4 >/dev/null ||
    fail trace-regen
  git add -A "${GENERATED[@]}"
  git diff --cached --stat | tail -3
  git commit -q -m "$REGEN_SUBJECT" 2>/dev/null || echo "nothing to regenerate"
}

step_spelling() {
  node scripts/spelling.mjs || fail spelling
}

step_test_lint() {
  node scripts/test-lint.mjs || fail test-lint
  node scripts/test-lint.mjs --grown-since "$BASE" || fail test-lint-grown
  node scripts/copy-lint.mjs || fail copy-lint
  node scripts/copy-lint.mjs --grown-since "$BASE" || fail copy-lint-grown
}

# A UI test file that fails in the full run is run again alone: one that passes alone is named
# in the result, one that fails alone too fails the step.
step_ui() {
  local out="$P-ui-tests.txt" rc files f counted failed=""
  (cd ui && npm run -s typecheck && npm run -s lint) || fail ui
  (cd ui && npm run -s test) > "$out" 2>&1
  rc=$?
  grep -E "×|FAIL |Test Files|Tests |Errors " "$out" | head -40
  grep -E "^\s*(Test Files|Tests|Errors) " "$out" >&3
  INFO[tests-ui]=$(grep -m1 -E '^\s*Tests ' "$out" | sed -E 's/^\s+//')
  check_floor ui TENKO_GATE_MIN_UI_TESTS
  [ "$rc" = 0 ] && return 0
  # An error outside a test names no file to run alone; a rerun of the failed files would hide it.
  ! grep -qE "Unhandled (Error|Rejection)|^\s*Errors\s+[0-9]+ error" "$out" || fail "ui (errors outside the tests in $out)"
  files=$(grep -oE "FAIL +[^ >]+" "$out" | awk '{print $2}' | sort -u)
  [ -n "$files" ] || fail "ui (no failed test file named in $out)"
  # A failed file the list missed would never be rerun: the summary's count must be covered.
  counted=$(grep -m1 -E '^\s*Test Files ' "$out" | grep -oE '[0-9]+ failed' | grep -oE '^[0-9]+')
  [ -n "$counted" ] && [ "$counted" -le "$(wc -w <<< "$files")" ] ||
    fail "ui (the summary counts ${counted:-no} failed files, the output names $(wc -w <<< "$files"))"
  tell "the UI tests failed in the full run; each failed file alone:"
  for f in $files; do
    if (cd ui && npx vitest run "$f" 2>&1 | grep -E "Test Files|Tests |×"; exit "${PIPESTATUS[0]}"); then
      note "ui $f: passed alone"
    else
      note "ui $f: failed alone too"
      failed="$failed $f"
    fi
  done
  [ -z "$failed" ] || fail "ui (failed alone too:$failed)"
}

step_ui_build() {
  (cd ui && { npm run -s build 2>&1 | tail -3; [ "${PIPESTATUS[0]}" = 0 ] || exit 1; } &&
    { npm run -s size 2>&1 | tail -4; exit "${PIPESTATUS[0]}"; }) || fail ui-build
}

step_fmt() {
  cargo fmt --all -- --check || fail fmt
}

step_clippy() {
  CARGO_TARGET_DIR="$T_MAIN" cargo clippy --workspace --all-targets --all-features --locked -- -D warnings 2>&1 |
    grep -v "^\s*Compiling\|^\s*Checking\|^\s*Blocking\|^\s*Finished" | head -80
  [ "${PIPESTATUS[0]}" = 0 ] || fail clippy
}

# Runs a command line in the checkout inside WSL, at merge-<name>, which that checkout fetches from
# this repository's git directory. Returns the command's failure; the step fails here when WSL
# does not answer and when the checkout is not at the merge commit afterwards.
# pipefail carries a failure out: wsl.exe hands the command line to a shell that expands it
# once more, so a `${PIPESTATUS[0]}` in it is empty before the pipeline has run.
in_wsl() { # <command line>
  local sha common at rc
  local -x WSL_UTF8=1 # wsl.exe writes its own messages in UTF-16 otherwise
  sha=$(git rev-parse HEAD)
  common=$(git rev-parse --path-format=absolute --git-common-dir)
  wsl -d "$DISTRO" -- true || fail "$CURRENT (WSL runs no command in the distribution $DISTRO)"
  (wsl -d "$DISTRO" -- bash -lc "set -o pipefail; cd $WSL_CHECKOUT && git -c gc.auto=0 -c maintenance.auto=false fetch -q \"\$(wslpath -u '$common')\" merge-$NAME && git checkout -q -f --detach $sha && git clean -fdq && $1" 2>&1 |
    grep -v "Failed to translate"; exit "${PIPESTATUS[0]}") || return
  at=$(wsl -d "$DISTRO" -- bash -lc "cd $WSL_CHECKOUT && git rev-parse HEAD")
  rc=$? at=${at//$'\r'/}
  [ "$at" = "$sha" ] || fail "$CURRENT (the WSL checkout is at ${at:-an unknown commit}, not $sha; wsl ended with status $rc)"
}

step_clippy_linux() {
  in_wsl "TENKO_UI_STUB=1 CARGO_INCREMENTAL=0 cargo clippy --workspace --all-targets --locked -- -D warnings 2>&1 | { grep -vE '^\s*(Compiling|Checking)' || true; } | tail -20" ||
    fail clippy-linux
}

# Every test runs; the tests that fail in the full run run again alone, on one thread. One that
# passes alone is named in the result, one that fails alone too fails the step.
step_nextest() {
  local out="$P-nextest.txt" alone="$P-nextest-alone.txt" rc failed filter="" named=0 counted="" status test
  CARGO_TARGET_DIR="$T_TESTS" cargo nextest run --workspace --all-features --locked --test-threads "$THREADS" --no-fail-fast 2>&1 |
    grep -v "^\s*Compiling\|^\s*Checking\|^\s*Blocking\|^\s*Finished\|^\s*PASS\|^\s*SLOW" > "$out"
  rc=${PIPESTATUS[0]}
  tail -40 "$out"
  echo "nextest exit $rc"
  grep -E '^\s*Summary' "$out" >&3
  cp target/nextest/default/junit.xml "$P-junit.xml" 2>/dev/null || true
  INFO[tests-nextest]=$(grep -m1 -E '^\s*Summary' "$out" | sed -E 's/^\s+//')
  check_floor nextest TENKO_GATE_MIN_TESTS
  [ "$rc" = 0 ] && return 0
  # Each failed test once, with its binary: nextest prints it twice, and two binaries can hold a
  # test of the same name.
  failed=$(sed -nE "s/^\s*($NOT_PASSED) \[[^]]*\] \([^)]*\) //p" "$out" | sort -u)
  [ -n "$failed" ] || fail "nextest (no failed test named in $out)"
  while read -r _ test; do
    filter+="${filter:+|}test(=$test)" named=$((named + 1))
  done <<< "$failed"
  # A failed test the list missed would never be rerun: the summary's count must be covered. That
  # is every test it does not count as passed; it counts failed, timed out and not started apart.
  [[ ${INFO[tests-nextest]} =~ ([0-9]+)\ tests?\ run:\ ([0-9]+)\ passed ]] &&
    counted=$((BASH_REMATCH[1] - BASH_REMATCH[2]))
  [ -n "$counted" ] && [ "$counted" -le "$named" ] ||
    fail "nextest (the summary counts ${counted:-an unknown number of} tests that did not pass, the output names $named)"
  tell "nextest failed in the full run; the failed tests alone, one thread:"
  CARGO_TARGET_DIR="$T_TESTS" cargo nextest run --workspace --all-features --locked --test-threads 1 --no-fail-fast --no-tests=fail -E "$filter" 2>&1 |
    grep -E "^\s*(Summary|PASS|$NOT_PASSED) \[" > "$alone"
  rc=${PIPESTATUS[0]}
  cat "$alone"
  while read -r status test; do
    note "nextest $test: $([ "$status" = PASS ] && echo passed alone || echo "$status alone too")"
  done < <(sed -nE "s/^\s*(PASS|$NOT_PASSED) \[[^]]*\] \([^)]*\) (.*)$/\1 \2/p" "$alone" | sort -u)
  [ "$rc" = 0 ] || fail "nextest (also alone)"
}

# The tests of the CI cluster job (.github/workflows/ci.yml), as it runs them: one process per
# test binary, where its tests share state.
step_cluster() {
  local smoke=() f
  for f in crates/tenko/tests/cluster_smoke*.rs; do [ -e "$f" ] && smoke+=(--test "$(basename "$f" .rs)"); done
  { CARGO_TARGET_DIR="$T_TESTS" cargo test --locked -p tenko-store --test conformance_mem --test conformance_raft &&
    CARGO_TARGET_DIR="$T_TESTS" cargo test --locked -p tenko-cluster --tests &&
    CARGO_TARGET_DIR="$T_TESTS" cargo test --locked -p tenko --test node_cluster "${smoke[@]}"; } 2>&1 |
    grep -E "^test result|\.\.\. FAILED|panicked at" | tail -30
  [ "${PIPESTATUS[0]}" = 0 ] || fail "cargo test in one process"
}

# After `node --test`: its whole output is in the log; the terminal gets the counts and, on a
# failure, every failed case at any depth with its diagnostic block.
node_tests_passed() { # <the exit status>
  tail -n +"$STEP_START" "$LOG" | grep -E "^# (pass|fail) " >&3
  [ "$1" = 0 ] && return 0
  echo "--- the failed script tests:" >&3
  tail -n +"$STEP_START" "$LOG" | awk '/^ *not ok /{p=1} p; p && /^ *\.\.\.$/{p=0}' | head -200 >&3
  return 1
}

# The stub gates of scripts/gate.test.mjs run on Linux: in Git Bash a fork stalls or loses a
# pipe now and then. On Windows the trace step runs only the cases that need Windows, so a case
# skipped here would run nowhere.
step_self_test() {
  in_wsl "node --test --test-reporter=tap scripts/gate.test.mjs"
  node_tests_passed $? || fail self-test
  # Node counts no skipped case when a whole suite is skipped, and a file without tests as one
  # passed test, so the lines are read. Green takes the suite "the gate script" passed with cases
  # in it (a nested suite is an ok line too, only its type tells it from a case), and the three
  # counts of zero at the end of the output. So a lost line cannot hide the mark of a case
  # or of this suite; it can hide the mark of another suite, also of one nested in this one.
  awk -v from="$STEP_START" '
    NR < from { next }
    /^ *(not )?ok .* # (SKIP|TODO)/ { print; bad = 1 }
    /^# Subtest: / { cases = 0 }
    /^ +type: .test./ { cases++ }
    /^ok [0-9]+ - the gate script\r?$/ { ran = cases }
    /^# (fail|skipped|todo) 0\r?$/ { zero[$2] = 1 }
    END { exit !(ran && zero["fail"] && zero["skipped"] && zero["todo"] && !bad) }' "$LOG" >&3 ||
    fail "self-test (a case was skipped or marked as todo, or the stub gates did not run to their end)"
}

step_trace() {
  node scripts/requirement-trace.mjs --check || fail trace1
  node scripts/requirement-trace.mjs --phase 2 --check || fail trace2
  node scripts/requirement-trace.mjs --phase 3 --check || fail trace3
  node scripts/requirement-trace.mjs --phase 4 --check || fail trace4
  node --test "scripts/*.test.mjs" 2>&1
  node_tests_passed $? || fail script-tests
}

step_changelog() {
  node scripts/changelog.mjs validate || fail changelog-validate
  node scripts/changelog.mjs check --base "$BASE" --head HEAD || fail changelog-check
}

step_deny() {
  cargo deny check 2>&1 | grep -E "advisories|bans|licenses|sources" | tail -2
  [ "${PIPESTATUS[0]}" = 0 ] || fail deny
}

step_fuzz() {
  (cd fuzz && CARGO_TARGET_DIR="$T_FUZZ" cargo check --locked 2>&1 | tail -2; exit "${PIPESTATUS[0]}") || fail fuzz
}

# The server with the real UI, the binary the end-to-end tests drive.
step_build() {
  unset TENKO_UI_STUB
  (CARGO_TARGET_DIR="$T_TESTS" cargo build -p tenko --locked 2>&1 | tail -2; exit "${PIPESTATUS[0]}") || fail build
}

step_e2e() {
  local out="$P-e2e.txt" rc
  unset TENKO_UI_STUB
  (cd ui && TENKO_BIN="$T_TESTS/debug/tenko.exe" TENKO_E2E_MEASURE=1 CI=1 npm run -s e2e) > "$out" 2>&1
  rc=$?
  tail -15 "$out"
  INFO[tests-e2e]=$(grep -E '^\s*[0-9]+ (passed|failed|flaky|skipped|did not run)' "$out" | sed -E 's/^\s+//' | paste -sd, -)
  [ "$rc" = 0 ] || fail e2e
  check_floor e2e TENKO_GATE_MIN_E2E_TESTS
}

# ---------------------------------------------------------------------------------------------
# The command line

NAME="" SPEC="" FROM=apply DRY="" ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --list)
      for i in "${!IDS[@]}"; do printf '%-13s %s\n' "${IDS[$i]}" "${TITLES[$i]}"; done
      exit 0
      ;;
    --continue-from)
      [ $# -ge 2 ] || usage
      FROM=$2
      shift 2
      ;;
    --dry-run) DRY=1; shift ;;
    -*) usage ;;
    *)
      if [ -z "$NAME" ]; then NAME=$1; else ARGS+=("$1"); fi
      shift
      ;;
  esac
done
[ -n "$NAME" ] || usage
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "a name has letters, digits, dot, dash and underscore only: $NAME"
START=-1
for i in "${!IDS[@]}"; do [ "${IDS[$i]}" = "$FROM" ] && START=$i; done
[ "$START" -ge 0 ] || die "unknown step $FROM; the steps are: ${IDS[*]}"
if [ "$FROM" != apply ]; then
  [ ${#ARGS[@]} -eq 0 ] || die "--continue-from continues merge-$NAME as it stands; it takes no commits or spec file"
elif [ ${#ARGS[@]} -eq 1 ] && [ -f "${ARGS[0]}" ]; then
  [ -r "${ARGS[0]}" ] || die "cannot read the spec file ${ARGS[0]}"
  SPEC="$(cd "$(dirname "${ARGS[0]}")" && pwd -P)/$(basename "${ARGS[0]}")"
else
  [ ${#ARGS[@]} -gt 0 ] || die "a run from the first step needs the commits to pick or a spec file"
fi

missing=()
for v in "${REQUIRED[@]}"; do [ -n "${!v:-}" ] || missing+=("$v"); done
[ ${#missing[@]} -eq 0 ] ||
  die "missing configuration: ${missing[*]} (scripts/gate/README.md, example in scripts/gate/gate.env.example)"
WT=$TENKO_GATE_WORKTREE OUT=$TENKO_GATE_OUT_DIR
T_MAIN=$TENKO_GATE_TARGET_DIR T_TESTS=$TENKO_GATE_TESTS_TARGET_DIR T_FUZZ=$TENKO_GATE_FUZZ_TARGET_DIR
DISTRO=$TENKO_GATE_WSL_DISTRO WSL_CHECKOUT=$TENKO_GATE_WSL_CHECKOUT
THREADS=${TENKO_GATE_TEST_THREADS:-6} JOBS=${TENKO_GATE_BUILD_JOBS:-6} MIN_FREE=${TENKO_GATE_MIN_FREE_GB:-150}
[[ "$THREADS" =~ ^[1-9][0-9]*$ && "$JOBS" =~ ^[1-9][0-9]*$ ]] ||
  die "TENKO_GATE_TEST_THREADS and TENKO_GATE_BUILD_JOBS are positive numbers"
for v in TENKO_GATE_MIN_FREE_GB TENKO_GATE_MIN_TESTS TENKO_GATE_MIN_UI_TESTS TENKO_GATE_MIN_E2E_TESTS; do
  [[ "${!v:-0}" =~ ^[0-9]+$ ]] || die "$v is a number: ${!v}"
done
# Relative paths would land inside the worktree or, for the fuzz package, under fuzz/.
for v in TENKO_GATE_WORKTREE TENKO_GATE_OUT_DIR TENKO_GATE_TARGET_DIR TENKO_GATE_TESTS_TARGET_DIR TENKO_GATE_FUZZ_TARGET_DIR; do
  [[ "${!v}" =~ ^([A-Za-z]:)?/ ]] || die "$v is not an absolute path: ${!v}"
done
# The outputs of a run; a run with --continue-from keeps its own beside those of the full run.
P="$OUT/gate-$NAME$([ "$START" -gt 0 ] && echo "-from-$FROM")"
NOTES="$OUT/gate-$NAME-alone.txt"
# Shared by the runs of one name: the requested commits and the result a --continue-from run
# builds on. The last green result holds the test count a later gate must reach.
EXPECT="$OUT/gate-$NAME-expect.txt" RESULT="$OUT/gate-$NAME-result.txt" LAST_GREEN="$OUT/gate-last-green.txt"
REGEN_SUBJECT="chore: regenerate the OpenAPI document, the UI types and the traces"
GENERATED=(':(glob)docs/api/openapi.json' ':(glob)ui/src/api/generated/**' ':(glob)ui/src/i18n/generated/**' ':(glob)docs/plans/phase-*-trace.md')
BASE=origin/main CHECK_HEAD="" CURRENT=setup
declare -A STATUS=() INFO=()
mkdir -p "$OUT" || die "cannot create $OUT"
if [ "$FROM" = apply ] && [ -z "$SPEC" ]; then
  SPEC="$OUT/gate-$NAME-spec.txt"
  printf 'pick %s\n' "${ARGS[@]}" > "$SPEC" || die "cannot write $SPEC"
fi

export CARGO_BUILD_JOBS=$JOBS CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_INCREMENTAL=0
export TENKO_DNSSEC_DOCKER=false TENKO_UI_STUB=1

# A function's definition with the configuration filled in.
filled() {
  local body v
  body=$(declare -f "$1")
  for v in T_MAIN T_TESTS T_FUZZ P NAME THREADS DISTRO WSL_CHECKOUT BASE; do body=${body//\$$v/${!v}}; done
  echo "$body"
}
if [ -n "$DRY" ]; then
  echo "cd $WT"
  echo "export CARGO_BUILD_JOBS=$JOBS CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_INCREMENTAL=0"
  echo "export TENKO_DNSSEC_DOCKER=false TENKO_UI_STUB=1"
  echo
  filled in_wsl
  for ((i = START; i < ${#IDS[@]}; i++)); do
    echo
    echo "=== ${TITLES[$i]} ==="
    if [ "${IDS[$i]}" = apply ]; then
      node "$GATE_DIR/apply.mjs" "$NAME" "$SPEC" --dry-run || exit 2
      continue
    fi
    filled "step_${IDS[$i]//-/_}" | sed '1,2d;$d'
  done
  exit 0
fi

for tool in git node npm npx cargo wsl; do
  command -v "$tool" > /dev/null || die "$tool is not on PATH"
done
for sub in nextest deny; do
  cargo "$sub" --version > /dev/null 2>&1 || die "cargo $sub is not installed"
done
# The step self-test needs Node in the distribution, half an hour into a run.
ci_node=$(sed -nE 's/^ *node-version: ([0-9]+).*/\1/p' "$GATE_DIR/../../.github/workflows/ci.yml" | sort -n | tail -1)
[ -n "$ci_node" ] || die "cannot read the Node version of CI in .github/workflows/ci.yml"
wsl_node=$(WSL_UTF8=1 wsl -d "$DISTRO" -- bash -lc "node --version" 2>&1 | grep -v "Failed to translate")
[[ $wsl_node =~ (^|$'\n')v([0-9]+)\. && ${BASH_REMATCH[2]} -ge $ci_node ]] ||
  die "the distribution $DISTRO needs Node $ci_node or later on the PATH of a login shell; node --version there: ${wsl_node:-no output}"
git -C "$WT" rev-parse --is-inside-work-tree > /dev/null 2>&1 || die "TENKO_GATE_WORKTREE is not a git worktree: $WT"
WT_REAL=$(cd "$WT" && pwd -P)
case "$GATE_DIR/" in
  "$WT_REAL"/*) die "run the gate from another checkout than TENKO_GATE_WORKTREE: its first step resets that worktree" ;;
esac
cd "$WT" || die "cannot enter $WT"
# A full drive kills builds and the store under test halfway; 0 turns the check off.
if [ "$MIN_FREE" -gt 0 ]; then
  d=$T_TESTS
  while [ ! -d "$d" ]; do
    [ "$(dirname "$d")" != "$d" ] && [ "$(dirname "$d")" != . ] || die "cannot measure the free space of $T_TESTS: no directory of its path exists"
    d=$(dirname "$d")
  done
  free=$(df -BG --output=avail "$d") || die "cannot read the free space of $d"
  free=$(tail -1 <<< "$free" | tr -dc 0-9)
  [ "${free:-0}" -ge "$MIN_FREE" ] || die "the drive of $T_TESTS has ${free:-0} GB free, TENKO_GATE_MIN_FREE_GB asks for $MIN_FREE"
fi
if [ "$START" -gt 0 ]; then
  [ "$(git rev-parse --abbrev-ref HEAD)" = "merge-$NAME" ] || die "--continue-from $FROM continues merge-$NAME, which is not checked out in $WT"
  # The steps before the continued one count as the last run of this name left them, only when
  # that run ended on this HEAD; otherwise they did not run, and the gate cannot be green.
  if [ -r "$RESULT" ] && [ "$(sed -n 's/^head //p' "$RESULT")" = "$(git rev-parse HEAD)" ]; then
    while read -r key val; do
      case $key in
        step) STATUS[${val%% *}]=${val#* } ;;
        tests-* | floor-*) INFO[$key]=$val ;;
      esac
    done < "$RESULT"
  fi
  for ((i = START; i < ${#IDS[@]}; i++)); do unset "STATUS[${IDS[$i]}]" "INFO[tests-${IDS[$i]}]" "INFO[floor-${IDS[$i]}]"; done
  CHECK_HEAD=$(git rev-parse HEAD)
fi
LOG="$P.log"
: > "$LOG" || die "cannot write $LOG"
[ "$START" -gt 0 ] || : > "$NOTES"
write_result GATE_RUNNING
exec 3>&1 > "$LOG" 2>&1

for ((i = START; i < ${#IDS[@]}; i++)); do
  CURRENT=${IDS[$i]}
  step "${TITLES[$i]}"
  [ "$CURRENT" = apply ] || guard
  "step_${CURRENT//-/_}" || fail "the step ended with status $?"
  STATUS[$CURRENT]=pass
  # The regeneration may add one commit of generated files on the pinned HEAD, nothing else.
  [ "$CURRENT" != regenerate ] || [ "$(git rev-parse HEAD)" = "$CHECK_HEAD" ] ||
    { [ "$(git rev-parse HEAD^)" = "$CHECK_HEAD" ] && [ "$(git log -1 --format=%s)" = "$REGEN_SUBJECT" ] &&
      git diff --quiet HEAD^ HEAD -- . "${GENERATED[@]/#:(glob)/:(exclude,glob)}"; } ||
    fail "HEAD moved during the regeneration to more than a commit of the generated files"
  case $CURRENT in apply | regenerate) CHECK_HEAD=$(git rev-parse HEAD) ;; esac
done
CURRENT=done
step "done"
guard
not_passed=""
for id in "${IDS[@]}"; do [ "${STATUS[$id]:-}" = pass ] || not_passed="$not_passed $id"; done
[ -z "$not_passed" ] || fail "steps that did not run or pass on this HEAD:$not_passed"
# Counts carried from an earlier run meet the floor as it stands now.
if [ "$START" -gt 0 ]; then
  check_floor nextest TENKO_GATE_MIN_TESTS
  check_floor ui TENKO_GATE_MIN_UI_TESTS
  check_floor e2e TENKO_GATE_MIN_E2E_TESTS
fi
tell "GATE_GREEN"
finish GREEN GATE_GREEN
# Only a full run sets the floors: a continued one may carry counts of an earlier run.
[ "$START" -gt 0 ] || cp "$RESULT" "$LAST_GREEN" || tell "cannot copy the result to $LAST_GREEN"
