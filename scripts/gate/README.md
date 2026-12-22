# The gate

The gate is the full local check that runs before changes are merged into `main`. It builds
the branch `merge-<name>` from `origin/main` and the commits named on its command line (or
the items of a spec file), regenerates
the generated files, and runs every check of the project in order: the same checks as CI and
more, on the merged result, on one machine. `CONTRIBUTING.md` (section "The gate") says when
it runs and what a red step means.

| File | What it does |
|---|---|
| `gate.sh` | The entry point: applies the commits or the spec, runs the steps behind the guards, writes the log and the result file. |
| `apply.mjs` | The first step: builds `merge-<name>` from the spec file and resolves conflicts by rule. |
| `merge-changelog.mjs` | Merges the conflicts git leaves in `CHANGELOG.md`, both sides kept. |
| `watch-ci.sh` | Waits for the GitHub Actions runs of a commit and prints the jobs that did not succeed. |
| `gate.env.example` | An example of the configuration. |

The tests are `scripts/gate.test.mjs` (`node --test "scripts/*.test.mjs"`): the Node parts,
and `gate.sh` itself run against a temporary repository with stub `cargo`, `npm`, `npx` and
`wsl`. Only a real run proves the checks themselves. These stub gates run on Linux, in the
step `self-test` and in CI: Git Bash now and then stalls or loses a pipe when it starts a
process, and 14 of about 3300 recorded stub gates on Windows went red without a defect in
`gate.sh`. Windows runs only the suite "the gate script on this platform", for what Linux cannot
show: a whole gate with a regeneration commit on paths with a drive letter, a red step from a
pipe of Git Bash, the refusal outside the worktree, and a drive that does not exist.

## Requirements

The gate runs on Windows in Git Bash, with WSL for the Linux clippy and the gate's self-test:

- `git`, `node` (22), `npm`, `cargo` with `cargo-nextest` and `cargo-deny`, and `wsl` on
  `PATH`;
- a git worktree of your clone used by the gate alone (`git worktree add <dir>`), so that the
  branches a spec names are visible there, with `npm ci` and the Playwright browsers
  installed in its `ui/`;
- a clone of the repository inside the WSL distribution, with Rust and `node` (22) installed
  there, on the `PATH` of a login shell (`bash -lc`);
- `gh`, signed in, for `watch-ci.sh`.

## Configuration

The scripts read environment variables; nothing machine-specific is in the repository. Copy
`gate.env.example` outside the repository, set your values and load it in the shell that runs
the gate. Paths are read by Windows programs, so write them as `F:/dir` (drive letter, forward
slashes, no spaces). A required variable that is missing stops the gate before it starts, with
the names of all missing ones.

| Variable | Required | Meaning |
|---|---|---|
| `TENKO_GATE_WORKTREE` | yes | The gate's worktree. Its first step resets it (`git reset --hard`) to a fresh `merge-<name>`: never a checkout you work in. The gate refuses to run from scripts inside it. |
| `TENKO_GATE_OUT_DIR` | yes | Where the log and the outputs of each run go (see Output). |
| `TENKO_GATE_TARGET_DIR` | yes | Cargo target directory of the OpenAPI generation and the clippy run. |
| `TENKO_GATE_TESTS_TARGET_DIR` | yes | Cargo target directory of nextest and of the server build the end-to-end tests drive. |
| `TENKO_GATE_FUZZ_TARGET_DIR` | yes | Cargo target directory of the fuzz package's check. |
| `TENKO_GATE_WSL_DISTRO` | yes | The WSL distribution of the Linux clippy and the self-test (`wsl -d <name>`). |
| `TENKO_GATE_WSL_CHECKOUT` | yes | The clone inside that distribution, as its shell writes it (`'~/tenko'`, quoted). |
| `TENKO_GATE_TEST_THREADS` | no, 6 | Test threads of the full nextest run. |
| `TENKO_GATE_BUILD_JOBS` | no, 6 | `CARGO_BUILD_JOBS` of every cargo command. |
| `TENKO_GATE_MIN_FREE_GB` | no, 150 | The gate does not start when the drive of `TENKO_GATE_TESTS_TARGET_DIR` has fewer GB free, or when no directory of that path exists; `0` turns the check off. |
| `TENKO_GATE_MIN_TESTS`, `TENKO_GATE_MIN_UI_TESTS`, `TENKO_GATE_MIN_E2E_TESTS` | no | The floor of the nextest, UI and end-to-end counts instead of the last green gate's (see The result file). |
| `TENKO_GATE_GITHUB_REPO` | for `watch-ci.sh` | The repository on GitHub, `<owner>/<repository>`. |

Keep the target directories between runs: a run then builds only what changed.

## Running it

From a fresh shell or session, in any checkout other than the gate's worktree:

```sh
. ~/tenko-gate.env
scripts/gate/gate.sh batch 0a1b2c3d 4e5f6a7b           # every step, the commits picked in order
scripts/gate/gate.sh batch spec-batch.txt              # every step, the items of a spec file
scripts/gate/gate.sh batch --continue-from nextest     # merge-batch as it stands, from nextest on
scripts/gate/gate.sh batch 0a1b2c3d --dry-run          # print what a run would execute
scripts/gate/gate.sh --list                            # the steps
```

`<name>` names the branch `merge-<name>` and the output files (letters, digits, `.`, `-`,
`_`). One argument that is an existing file is a spec file; otherwise every argument is a
commit, written as `pick <commit>` to `gate-<name>-spec.txt` in the output directory.
`--continue-from <step>` continues the branch already checked out in the gate's worktree, for
example after a red step that the machine caused; it takes no commits. It refuses an unknown
step. The steps before it count as the last run of the same name left them, and only when
that run ended on the same HEAD: otherwise they did not run on this HEAD, and the gate is red
at its end with their names. `--dry-run` needs the configuration but runs nothing: it prints
the git commands of the apply step and the commands of every later step with the
configuration filled in.

There is no other launcher: a generated or copied script loses the guards below. A gate that
merges a change of `gate.sh` itself must be started from that change's own `gate.sh`: the steps
are those of the script you start, so a step the change adds would otherwise never run.

### The guards

A false green is the failure the gate must never have. The script runs with `set -u`, every
command's failure goes to the step's failure path, a pipeline takes the status of its first
command (`${PIPESTATUS[0]}`; inside `wsl`, `set -o pipefail`, because `wsl.exe` expands the
command line once more), and a step function that returns a failure fails its step. The first
step records the base commit and the subject of every requested commit in
`gate-<name>-expect.txt`. Before every later step, and again before the result, the gate
refuses (a red step named `guard: ...`) when:

- the current directory is not `TENKO_GATE_WORKTREE`;
- the branch is not `merge-<name>`;
- the worktree has a change or an untracked file;
- HEAD is not exactly the requested commits, in order, on the recorded base, plus at most the
  regeneration commit (a commit too many or too few, or a different base);
- HEAD moved after the apply or the regeneration step (the result then names the HEAD the
  passed steps ran on, so a `--continue-from` on the moved HEAD does not count them); the
  regeneration step itself may add one commit, with its own subject and only generated files;
- there is no record of the requested commits (a `--continue-from` without a first run).

The terminal shows each step's heading as it starts, the test summaries, the reruns and the
result, and for a red step the last 20 lines of its output; everything goes to the log. The
last line is the result:

```text
GATE_GREEN
gate batch: GREEN; log F:/gate-out/gate-batch.log; result F:/gate-out/gate-batch-result.txt
gate batch: RED at step apply (conflict in crates/tenko-dns/src/lib.rs (0a1b2c3d)); log F:/gate-out/gate-batch.log; result F:/gate-out/gate-batch-result.txt
```

Exit codes: 0 green, 1 a step failed or a guard refused, 2 bad usage or configuration. Before the first step the
gate checks the configuration (required variables present, paths absolute) and that `git`,
`node`, `npm`, `npx`, `cargo`, `cargo nextest`, `cargo deny` and `wsl` are there, and that the
WSL distribution has Node, at least the major version that `ci.yml` uses. The commits
on the merge branch carry the git identity configured for the gate's worktree.

### The spec file

One item per line, applied in order onto `origin/main`; blank lines and lines starting with
`#` are ignored.

```text
# squash <branch> <subject>: the branch as one commit
squash topic/dhcp-relay fix(dhcp): a relayed request keeps its gateway address
# pick <commit>: the commit with its own message
pick 0a1b2c3d
```

A squash commit's message is the subject, then the messages of the branch's commits, oldest
first; `Changelog: none` stays only when every commit carries it. `Signed-off-by:` lines are
removed from every message. A conflict is resolved by rule:

- `CHANGELOG.md`: both sides kept (`merge-changelog.mjs`). Lines a side adds under the heading
  above the conflict come first, subsections of the same name are merged, and subsections are
  ordered as the changelog grammar lists them (`scripts/README.md`).
- `docs/api/openapi.json`, `ui/src/api/generated/`, `ui/src/i18n/generated/`,
  `docs/plans/*-trace.md`: the incoming side; the next step regenerates them.
- Anything else stops the gate with the file, the item and the first 80 lines of its diff.

After the last item the apply step fails when `CHANGELOG.md` holds a conflict marker or when
its Unreleased section names a work package (`WP` and a digit).

## The steps

`--list` prints them with their identifiers, which `--continue-from` takes and the result line names.

| Step | Heading | What it runs | What a green step proves |
|---|---|---|---|
| `apply` | apply | `apply.mjs` (above), then `git log --oneline origin/main..HEAD` | The changes apply onto `origin/main` without a conflict that needs a person. |
| `regenerate` | regenerate: openapi, ui types, i18n, traces | `tenko openapi`, `ui/scripts/api-types.mjs`, `ui/scripts/i18n.mjs`, `requirement-trace.mjs` for phases 1 to 4; commits what changed | The generated files match the merged source (a commit "chore: regenerate ..." when they did not). |
| `spelling` | spelling | `scripts/spelling.mjs` | American English in the tracked files. |
| `test-lint` | test lint, copy lint | `scripts/test-lint.mjs` and `scripts/copy-lint.mjs`, each then with `--grown-since` the recorded base | No test breaks the standing rules and no product code copies a fact a home holds beyond the baselines, and neither baseline grew. |
| `ui` | ui typecheck, lint, tests | `npm run typecheck`, `npm run lint`, `npm run test` in `ui/` | The UI type-checks, passes the linters and the message and API type checks, and every unit test passes. |
| `ui-build` | ui build + size | `npm run build`, `npm run size` | The UI builds and stays within its size budget. |
| `fmt` | fmt | `cargo fmt --all -- --check` | The Rust code is formatted. |
| `clippy` | clippy | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | No clippy warning on Windows, all features. |
| `clippy-linux` | clippy (linux, wsl) | the same clippy (without `--all-features`) on the merge commit in the WSL clone, checked out with `-f` and cleaned first; the step fails when that clone is not at the merge commit afterwards | No warning in the Linux-only code. |
| `nextest` | nextest | `cargo nextest run --workspace --all-features --locked --no-fail-fast` | Every Rust test passes (see Reruns), and no fewer run than in the last green gate. |
| `cluster` | cargo test, one process per test binary | what the CI cluster job runs (a script test fails when the two differ): `cargo test --locked` of `tenko-store`'s `conformance_mem` and `conformance_raft`, of `-p tenko-cluster --tests`, and of `tenko`'s `node_cluster` and `cluster_smoke*` | The cluster's tests pass with the tests of one binary in one process. |
| `self-test` | self-test of the gate (linux, wsl) | `node --test scripts/gate.test.mjs` in the WSL clone, on the merge commit as `clippy-linux` does it | `gate.sh` goes red and green where it must; the step fails when a case is skipped or marked as todo, or when the suite "the gate script" did not run to its end, because nothing else in the gate runs it. |
| `trace` | trace check, script tests | `requirement-trace.mjs --check` for phases 1 to 4, `node --test "scripts/*.test.mjs"` | The committed traces are current and the scripts' tests pass (of `gate.test.mjs`, what runs on Windows). |
| `changelog` | changelog | `changelog.mjs validate`, `changelog.mjs check --base <recorded base> --head HEAD` | The changelog parses, and a product change comes with an entry or `Changelog: none`. |
| `deny` | deny | `cargo deny check` | Advisories, bans, licenses and sources pass `deny.toml`. |
| `fuzz` | fuzz check | `cargo check --locked` in `fuzz/` | The fuzz targets still build against the changed crates. |
| `build` | server build with embedded ui | `cargo build -p tenko --locked` without `TENKO_UI_STUB` | The server builds with the real UI. |
| `e2e` | e2e | `npm run e2e` in `ui/` against that binary, with `TENKO_E2E_MEASURE=1` | Every end-to-end scenario passes, and the measured budgets hold on this machine. |

Every cargo command runs with `CARGO_BUILD_JOBS` from the configuration,
`CARGO_PROFILE_DEV_DEBUG=line-tables-only`, `CARGO_INCREMENTAL=0` and
`TENKO_DNSSEC_DOCKER=false`; the steps up to `fuzz` also with `TENKO_UI_STUB=1`.

### Reruns

A test that fails in the full run, on a machine loaded by everything else the gate does, is
run again alone to tell load from a defect:

- `ui`: each failed test file again alone (`npx vitest run <file>`), wherever it lives
  (`src/`, `scripts/`, `e2e/support/`). An error outside the tests (an unhandled error or
  rejection) names no file to rerun and fails the step at once, and so does a summary that
  counts more failed files than the output names.
- `nextest`: every test that did not pass (failed, timed out, leaked a process or ended on a
  signal) again, together on one thread (`--test-threads 1`, a filter of their names,
  `--no-tests=fail` so that a filter that matches nothing fails). A summary that counts more
  tests that did not pass than the output names fails the step at once.

When every rerun passes, the step is green, and the result names each test that passed only
alone above the last line. When one fails alone too, the step is red. The names are kept in
`gate-<name>-alone.txt` for every run of that name, so a later `--continue-from` run names them too;
a run from the first step starts the list again. A test that passes only alone still has a
cause, in the product or in the test; the gate never hides it.

## Output

In `TENKO_GATE_OUT_DIR`, for a run named `<name>`; a run with `--continue-from <step>` writes
its log and test outputs as `gate-<name>-from-<step>*`, beside those of the full run:

| File | Content |
|---|---|
| `gate-<name>.log` | The whole run. |
| `gate-<name>-ui-tests.txt` | The output of the UI unit tests. |
| `gate-<name>-nextest.txt` | The nextest output without the passing tests. |
| `gate-<name>-nextest-alone.txt` | The rerun of the failed tests, when there was one. |
| `gate-<name>-junit.xml` | nextest's JUnit report of the full run. |
| `gate-<name>-alone.txt` | The tests that failed in a full run, and how they did alone (shared by the runs of one name). |
| `gate-<name>-e2e.txt` | The output of the end-to-end tests. |
| `gate-<name>-spec.txt` | The spec the gate wrote for the commits on its command line. |
| `gate-<name>-expect.txt` | The base and the subjects of the requested commits, which the guards check (shared by the runs of one name). |
| `gate-<name>-result.txt` | The result (shared by the runs of one name, see below). |
| `gate-last-green.txt` | A copy of the last green result of any name. |

### The result file

Written when the gate starts (`GATE_RUNNING`), and again when it ends, so it never shows an
older verdict:

```text
step apply pass
step regenerate pass
step spelling fail
step test-lint not-run
...
tests-nextest Summary [ 812.004s] 4321 tests run: 4321 passed, 12 skipped
tests-ui Tests  1234 passed (1234)
tests-e2e 78 passed (6.1m)
floor-nextest 4321 (F:/gate-out/gate-last-green.txt)
floor-ui 1234 (F:/gate-out/gate-last-green.txt)
floor-e2e 78 (F:/gate-out/gate-last-green.txt)
branch merge-batch
head 0a1b2c3d...
GATE_RED spelling: spelling
```

One line per step (`pass`, `fail` or `not-run`), the nextest Summary line, the UI and
end-to-end counts with their floors, the branch, the HEAD the passed steps ran on, and the
verdict on the last line: `GATE_GREEN` only when every step passed on this HEAD, else
`GATE_RED <step>: <reason>`. A step fails when its count is below its floor: tests lost are
not tests passed. The floor is the count in `gate-last-green.txt` (the tests nextest ran, the
UI tests that ran, skipped ones left out, the end-to-end tests passed or flaky). Only a full
green run writes that file, so the floors follow the last full green gate of any batch; a
`--continue-from` run checks the counts it carries against them too. After a deliberate
removal of tests, or to pass a batch after a green one that was never pushed, set
`TENKO_GATE_MIN_TESTS`, `TENKO_GATE_MIN_UI_TESTS` or `TENKO_GATE_MIN_E2E_TESTS` to the new
count for that run; the result records the floor and where it came from.

## Troubleshooting

- **`regenerate` red with "HEAD moved during the regeneration"**: the regeneration commit
  holds a file outside the generated paths (`GENERATED` in `gate.sh`: the OpenAPI document,
  `ui/src/api/generated/`, `ui/src/i18n/generated/`, `docs/plans/phase-*-trace.md`), or HEAD
  changed while the step ran. Find what wrote that file; the gate never commits it.
- **`clippy-linux` red without a clippy warning in the log**: a git command in the WSL clone
  failed. The step's output and the stderr of the HEAD check after it are in the log, and the
  reason names the exit status of `wsl` in that check. One such failure was seen once under
  heavy load and not again; the likely causes are Windows holding a lock on a file just written
  in the clone's `.git`, or an automatic `git gc` that the fetch started. The gate's fetch in the
  WSL clone therefore runs with `-c gc.auto=0 -c maintenance.auto=false`. Run the gate again
  with `--continue-from clippy-linux`; if it repeats, the log names the command.
- **`clippy-linux` or `self-test` red with "WSL runs no command in the distribution"**: WSL did
  not start, or `TENKO_GATE_WSL_DISTRO` names no distribution (`wsl -l -v` lists them). The log
  holds the message of `wsl`. Before the first step the same fault ends the gate with exit
  code 2 and "needs Node", with what the distribution answered.
- **`self-test` red**: with a case in the log that failed (`not ok`), was skipped (`# SKIP`) or is
  marked as todo (`# TODO`, also when it passed) the red is real. Without one, a git command in
  the WSL clone failed, or the output of `wsl` was lost in the pipe of Git Bash it passes, or
  `gate.test.mjs` lacks the suite "the gate script" or its cases. Run the step again with
  `--continue-from self-test`; one that repeats is real.
- **`trace` red at `script-tests`**: the terminal shows every failed case of the script tests
  with its message, and the log holds their whole output. On Windows `scripts/gate.test.mjs` runs
  four stub gates; it clears the `TENKO_GATE_*` and `STUB_*` variables of the gate around it
  before each. Git Bash now and then stalls or loses a pipe when it starts a process. These are
  the signs in the kept logs of stub gates that went red without a defect in `gate.sh`:
  - `Bad file descriptor`, and its red step is the one that runs that pipe;
  - it ended with `ETIMEDOUT`, and its log holds `WFSO timed out` or `fork: retry` (a fork
    stalled about 300 s);
  - it is red at a WSL step with `the WSL checkout is at an unknown commit`;
  - it is red at `ui` with `no test count in its output`;
  - the `git clone` of its fixture failed (`failed to create directory`, `hardlink cannot be
    checked`).

  A sign is no proof: a defect in `gate.sh` or in the test can print the same. To tell, run the
  same step again with `--continue-from trace` and nothing else on the machine. Of ten such
  reruns on the same HEAD, nine passed the step and one was red with another sign. Red again,
  or a failed case without one of these signs, is a real red until its cause is known.

  The test's `wsl` stub runs the WSL command line in Git Bash, so the test suite is more exposed
  to that fault than a real gate's WSL step. In a real gate, a line that `gate.sh`'s own pipe
  loses can still hide two faults of the step `self-test`, which is then green: the `# SKIP`
  or `# TODO` line of a suite beside or inside "the gate script", because Node does not count
  the mark of a suite; and the line `# Subtest: the gate script` when that suite has no case,
  because the cases of the suite before it then count as its own.
- **A failed case of `scripts/gate.test.mjs` does not say why**: it keeps its temporary folders,
  and the log names them (`keeps its folders`). One of them holds the whole log of the stub gate
  (`gate-test*.log`) and the calls of the stubs (`stub.log`); for the step `self-test` they are
  in the WSL distribution. A run of the tests a day later removes them.
- **A stub gate run in `scripts/gate.test.mjs` is slow**: on Windows one run takes 7 to 21 s
  under the whole script suite, and took 304 s once beside two cargo builds. A run is stopped after
  1000 s and then fails with the end of the gate's log.

## `watch-ci.sh`

```sh
scripts/gate/watch-ci.sh <commit>      # every workflow run of that commit
scripts/gate/watch-ci.sh --run <id>    # one run
```

It waits for the runs to start (up to five minutes) and to complete, prints each run's
conclusion and every job that neither succeeded nor was skipped. Exit codes: 0 every run
succeeded or was skipped, 1 a run did not succeed or none started, 2 bad usage or
configuration.
