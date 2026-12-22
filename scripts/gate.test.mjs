// Tests of the gate's Node parts (scripts/gate/): the changelog conflict merge on conflicts git
// itself writes, the spec file, the conflict rules, the commit messages, and the apply step
// against throw-away git repositories, and gate.sh itself with stub commands. Run with
// `node --test "scripts/*.test.mjs"`; Windows skips most cases of gate.sh (linuxOnly below).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, afterEach, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { parseChangelog } from "./changelog.mjs";
import { conflictRule, packageNumbers, parseSpec, squashMessage, withoutSignOff } from "./gate/apply.mjs";
import { mergeChangelogConflicts } from "./gate/merge-changelog.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const applyScript = path.join(here, "gate", "apply.mjs");
const gitAvailable = spawnSync("git", ["--version"], { encoding: "utf8" }).status === 0;
const skipWithoutGit = { skip: gitAvailable ? false : "git is not available" };

/** @type {string[]} the running case's folders */
const tempDirs = [];
/** @type {string[]} */
const passedDirs = [];
after(() => passedDirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
// A failed case keeps its folders, with the whole log of its stub gates, and names them.
afterEach((t) => {
  const dirs = tempDirs.splice(0);
  if (/** @type {import("node:test").TestContext} */ (t).passed) passedDirs.push(...dirs);
  else console.log(`the failed case "${t.name}" keeps its folders: ${dirs.join(" ")}`);
});
// Sweeps the folders of failed cases and of a run that was stopped. Errors are ignored: another run may hold one.
for (const d of readdirSync(os.tmpdir())) {
  if (d.startsWith("tenko-gate-test-")) {
    try {
      if (Date.now() - statSync(path.join(os.tmpdir(), d)).mtimeMs > 86_400_000) rmSync(path.join(os.tmpdir(), d), { recursive: true, force: true });
    } catch {}
  }
}
const tempDir = () => {
  const dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), "tenko-gate-test-")));
  tempDirs.push(dir);
  return dir;
};

/** git with no global or system configuration, a fixed identity and git's default conflict style. */
const gitEnv = (/** @type {string} */ dir) => {
  /** @type {Record<string, string | undefined>} */
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: path.join(dir, ".no-global-config"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Test Author",
    GIT_AUTHOR_EMAIL: "author@example.com",
    GIT_COMMITTER_NAME: "Test Author",
    GIT_COMMITTER_EMAIL: "author@example.com",
    // Nothing may wait on a terminal: no prompt, no editor.
    GIT_TERMINAL_PROMPT: "0",
    GIT_EDITOR: "true",
  };
  for (const name of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"]) {
    delete env[name];
  }
  return env;
};

const git = (/** @type {string} */ cwd, /** @type {string[]} */ ...args) => {
  const r = spawnSync("git", args, { cwd, env: gitEnv(cwd), encoding: "utf8" });
  assert.equal(r.status, 0, `git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
};

// Entries of the project's own changelog.
const E1 =
  "- The info count in the status bar is a link too (API-08): it opens Discovery filtered by `severity=info`, in the same plain ink as before, still outside the totals.";
const E2 = "- `GET /nodes/{id}/dhcp` lists the proxy DHCP listeners of `[dhcp] proxy` with the mode `proxy`, port and one worker each.";
const E3 =
  "- The dependency `tokio` is 1.54.1: earlier versions let `AsyncFd::new` take a descriptor without owning it, which the I/O safety rules forbid (RUSTSEC-2026-0386).";
const E4 = "- An approval of a proposal is checked on every plan it applies, the retries after a stale plan included.";

const HEAD = "# Changelog\n\n## [Unreleased]\n\n";
const TAIL = "\n## [0.0.11] - 2026-11-01\n\n### Added\n\n- One binary, `tenko`.\n";

/**
 * The file git writes when the current and the incoming side changed the same place of `base`.
 * @param {string} base
 * @param {string} current
 * @param {string} incoming
 */
function conflicted(base, current, incoming) {
  const dir = tempDir();
  const [b, c, i] = ["base", "current", "incoming"].map((n) => path.join(dir, n));
  writeFileSync(/** @type {string} */ (b), base);
  writeFileSync(/** @type {string} */ (c), current);
  writeFileSync(/** @type {string} */ (i), incoming);
  const r = spawnSync("git", ["merge-file", "-p", "-L", "current", "-L", "base", "-L", "incoming", "current", "base", "incoming"], {
    cwd: dir,
    env: gitEnv(dir),
    encoding: "utf8",
  });
  assert.ok(r.status !== null && r.status > 0, `git merge-file found no conflict: ${r.stderr}`);
  assert.match(r.stdout, /^<<<<<<< current$/m);
  return r.stdout;
}

describe("the changelog conflict merge", skipWithoutGit, () => {
  test("two changes adding entries under the same heading keep both, the current one first", () => {
    const base = `${HEAD}### Fixed\n\n${E1}\n${TAIL}`;
    const text = conflicted(base, `${HEAD}### Fixed\n\n${E1}\n${E2}\n${TAIL}`, `${HEAD}### Fixed\n\n${E1}\n${E3}\n${TAIL}`);
    const merged = mergeChangelogConflicts(text);
    assert.equal(merged, `${HEAD}### Fixed\n\n${E1}\n${E2}\n${E3}\n${TAIL}`);
    assert.equal(parseChangelog(merged).sections[0]?.entries, 3);
  });

  test("two changes adding different headings get them in the grammar's order", () => {
    const base = `${HEAD}### Added\n\n${E1}\n${TAIL}`;
    const security = `\n### Security\n\n${E4}\n`;
    const fixed = `\n### Fixed\n\n${E3}\n`;
    // The incoming side's heading comes earlier in the grammar than the current side's.
    const merged = mergeChangelogConflicts(
      conflicted(base, `${HEAD}### Added\n\n${E1}\n${security}${TAIL}`, `${HEAD}### Added\n\n${E1}\n${fixed}${TAIL}`),
    );
    assert.equal(merged, `${HEAD}### Added\n\n${E1}\n\n### Fixed\n\n${E3}\n\n### Security\n\n${E4}\n${TAIL}`);
    const unreleased = /** @type {import("./changelog.mjs").Section} */ (parseChangelog(merged).sections[0]);
    assert.equal(unreleased.entries, 3);
    assert.equal(unreleased.security, true);
  });

  test("an entry under the heading above the conflict stays there when the other side adds a heading", () => {
    // Both append at the end of the file, so git cannot place one after the other by itself.
    const base = `${HEAD}### Added\n\n${E1}\n`;
    const merged = mergeChangelogConflicts(
      conflicted(base, `${HEAD}### Added\n\n${E1}\n${E2}\n`, `${HEAD}### Added\n\n${E1}\n\n### Fixed\n\n${E3}\n`),
    );
    assert.equal(merged, `${HEAD}### Added\n\n${E1}\n${E2}\n\n### Fixed\n\n${E3}\n`);
  });

  test("two changes adding the same new heading get one heading with both entries", () => {
    const base = `${HEAD}### Added\n\n${E1}\n${TAIL}`;
    const merged = mergeChangelogConflicts(
      conflicted(
        base,
        `${HEAD}### Added\n\n${E1}\n\n### Security\n\n${E4}\n${TAIL}`,
        `${HEAD}### Added\n\n${E1}\n\n### Security\n\n${E3}\n${TAIL}`,
      ),
    );
    assert.equal(merged, `${HEAD}### Added\n\n${E1}\n\n### Security\n\n${E4}\n${E3}\n${TAIL}`);
  });

  test("Action required comes after every other subsection", () => {
    const text = `${HEAD}<<<<<<< current\n### Action required\n\nRestart.\n=======\n### Added\n\n${E1}\n>>>>>>> incoming\n${TAIL}`;
    assert.equal(mergeChangelogConflicts(text), `${HEAD}### Added\n\n${E1}\n\n### Action required\n\nRestart.\n${TAIL}`);
  });

  test("a marker that is not part of a whole conflict is refused", () => {
    assert.throws(() => mergeChangelogConflicts(`${HEAD}<<<<<<< current\n${E1}\n${TAIL}`), /a conflict marker survived/);
    assert.throws(() => mergeChangelogConflicts(`${HEAD}${E1}\n=======\n${E2}\n${TAIL}`), /a conflict marker survived/);
  });
});

describe("the spec file", () => {
  test("squash and pick items in order; blank lines and comments are skipped", () => {
    const spec = "# a batch\n\npick 0a1b2c3d\nsquash topic/a  fix(dns): a subject with  two spaces\n  pick 4e5f6a7b  \n";
    assert.deepEqual(parseSpec(spec), [
      { kind: "pick", commit: "0a1b2c3d" },
      { kind: "squash", branch: "topic/a", subject: "fix(dns): a subject with  two spaces" },
      { kind: "pick", commit: "4e5f6a7b" },
    ]);
  });

  test("a subject may hold quotes, dollars and backticks", () => {
    assert.deepEqual(parseSpec('squash b fix: the "$x" and `y`'), [{ kind: "squash", branch: "b", subject: 'fix: the "$x" and `y`' }]);
  });

  for (const [spec, reason] of [
    ["merge topic/a", /line 1: unknown item "merge"/],
    ["squash topic/a", /line 1: a squash needs a subject/],
    ["\npick 0a1b2c3d 4e5f6a7b", /line 2: a pick takes one commit/],
    ["pick", /line 1: an item needs a branch or a commit/],
    ["pick --upload-pack=x", /line 1: a branch or a commit cannot start with -/],
    ["# only a comment\n", /the spec file has no item/],
  ]) {
    test(`refuses ${JSON.stringify(spec)}`, () => assert.throws(() => parseSpec(/** @type {string} */ (spec)), reason));
  }
});

describe("the conflict rules", () => {
  for (const [file, rule] of [
    ["CHANGELOG.md", "changelog"],
    ["docs/api/openapi.json", "generated"],
    ["ui/src/api/generated/schema.ts", "generated"],
    ["ui/src/i18n/generated/en.ts", "generated"],
    ["docs/plans/phase-3-trace.md", "generated"],
    ["docs/CHANGELOG.md", "stop"],
    ["docs/plans/phase-3-plan.md", "stop"],
    ["docs/api/README.md", "stop"],
    ["crates/tenko/src/main.rs", "stop"],
  ]) {
    test(`${file}: ${rule}`, () => assert.equal(conflictRule(/** @type {string} */ (file)), rule));
  }
});

describe("the commit messages", () => {
  test("a squash has the subject, then every message oldest first, without sign-off lines", () => {
    const messages = [
      "fix(dns): first\n\nWhy the first.\n\nSigned-off-by: A <a@example.com>\n",
      "test(dns): second\n\nChangelog: none\n",
    ];
    assert.equal(
      squashMessage("fix(dns): the subject", messages),
      "fix(dns): the subject\n\nfix(dns): first\n\nWhy the first.\n\ntest(dns): second\n\n",
    );
  });

  test("a squash keeps Changelog: none only when every commit carries it", () => {
    const none = ["test: a\n\nChangelog: none\n", "test: b\n\nChangelog: none\n"];
    assert.equal(squashMessage("test: both", none), "test: both\n\ntest: a\n\nChangelog: none\n\ntest: b\n\nChangelog: none\n");
  });

  test("a picked message loses its sign-off lines and the blank lines they leave", () => {
    assert.equal(withoutSignOff("fix: x\n\nBody.\n\nSigned-off-by: A <a@example.com>\nSigned-off-by: B <b@example.com>\n"), "fix: x\n\nBody.\n\n");
  });

  test("a work package number under Unreleased is found with its line, one in a released section is not", () => {
    assert.deepEqual(packageNumbers(`${HEAD}### Fixed\n\n- The import (WP18.1) is bounded.\n${TAIL}- WP3.\n`), [
      "7:- The import (WP18.1) is bounded.",
    ]);
    assert.deepEqual(packageNumbers("## [Unreleased]\n### Nonsense\n- WP1\n"), ["3:- WP1"], "a changelog that does not parse");
    assert.deepEqual(packageNumbers("# Changelog\n- WP1\n"), []);
  });
});

/**
 * An origin repository with a changelog and a clone of it in which the tests build branches
 * and run the apply step.
 */
function origin(/** @type {Record<string, string>} */ base = {}) {
  const remote = tempDir();
  git(remote, "init", "-q", "-b", "main");
  writeFileSync(path.join(remote, "CHANGELOG.md"), `${HEAD}### Fixed\n\n${E1}\n${TAIL}`);
  writeFileSync(path.join(remote, "README.md"), "base\n");
  for (const [file, text] of Object.entries(base)) {
    mkdirSync(path.dirname(path.join(remote, file)), { recursive: true });
    writeFileSync(path.join(remote, file), text);
  }
  git(remote, "add", "--all");
  git(remote, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "chore: base");
  const clone = tempDir();
  git(clone, "clone", "-q", remote, ".");
  git(clone, "config", "commit.gpgsign", "false");
  /** A commit on a new branch from origin/main that writes the given files. */
  const change = (/** @type {string} */ branch, /** @type {Record<string, string>} */ files, /** @type {string} */ message) => {
    git(clone, "checkout", "-q", "-B", branch, "origin/main");
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(clone, file)), { recursive: true });
      writeFileSync(path.join(clone, file), text);
    }
    git(clone, "add", "--all");
    git(clone, "commit", "-q", "-m", message);
    const sha = git(clone, "rev-parse", "HEAD").trim();
    git(clone, "checkout", "-q", "--detach");
    return sha;
  };
  const run = (/** @type {string} */ spec, /** @type {string[]} */ extra = []) => {
    const file = path.join(tempDir(), "spec.txt");
    writeFileSync(file, spec);
    return spawnSync(process.execPath, [applyScript, "test", file, ...extra], { cwd: clone, env: gitEnv(clone), encoding: "utf8" });
  };
  return { clone, change, run };
}

describe("the apply step", skipWithoutGit, () => {
  test("picks two changes to the same changelog place and keeps both entries", () => {
    const { clone, change, run } = origin();
    const a = change("a", { "CHANGELOG.md": `${HEAD}### Fixed\n\n${E1}\n${E2}\n${TAIL}` }, "fix: a\n\nSigned-off-by: A <a@example.com>");
    const b = change("b", { "CHANGELOG.md": `${HEAD}### Fixed\n\n${E1}\n${E3}\n${TAIL}` }, "fix: b");
    const r = run(`pick ${a}\npick ${b}\n`);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /changelog conflict merged, both sides kept/);
    assert.equal(git(clone, "rev-parse", "--abbrev-ref", "HEAD").trim(), "merge-test");
    assert.equal(readFileSync(path.join(clone, "CHANGELOG.md"), "utf8"), `${HEAD}### Fixed\n\n${E1}\n${E2}\n${E3}\n${TAIL}`);
    assert.equal(git(clone, "log", "--format=%s", "origin/main..HEAD"), "fix: b\nfix: a\n");
    assert.doesNotMatch(git(clone, "log", "--format=%B", "origin/main..HEAD"), /Signed-off-by/);
  });

  test("squashes a branch with its subject and the messages of its commits", () => {
    const { clone, change, run } = origin();
    change("topic", { "README.md": "one\n" }, "docs: one\n\nChangelog: none");
    git(clone, "checkout", "-q", "topic");
    writeFileSync(path.join(clone, "README.md"), "two\n");
    git(clone, "commit", "-q", "-am", "docs: two\n\nSigned-off-by: A <a@example.com>");
    git(clone, "checkout", "-q", "--detach");
    const r = run('squash topic docs: the "README" in one commit\n');
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(git(clone, "log", "-1", "--format=%B"), 'docs: the "README" in one commit\n\ndocs: one\n\ndocs: two\n\n');
    assert.equal(git(clone, "rev-list", "--count", "origin/main..HEAD").trim(), "1");
  });

  test("a conflict in a generated file takes the incoming side", () => {
    const { clone, change, run } = origin();
    const a = change("a", { "docs/api/openapi.json": "{}\n" }, "feat: a");
    const b = change("b", { "docs/api/openapi.json": '{"b":1}\n' }, "feat: b");
    const r = run(`pick ${a}\npick ${b}\n`);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /took the incoming docs\/api\/openapi\.json \(regenerated below\)/);
    assert.equal(readFileSync(path.join(clone, "docs/api/openapi.json"), "utf8"), '{"b":1}\n');
  });

  test("any other conflict stops with the file and the item named", () => {
    const { change, run } = origin();
    const a = change("a", { "README.md": "a\n" }, "docs: a");
    const b = change("b", { "README.md": "b\n" }, "docs: b");
    const r = run(`pick ${a}\npick ${b}\n`);
    assert.equal(r.status, 1);
    assert.match(r.stdout, new RegExp(`### unresolved conflict in README.md \\(${b}\\)`));
    assert.match(r.stderr, new RegExp(`apply: conflict in README.md \\(${b}\\)`));
  });

  test("a work package number under Unreleased stops the apply", () => {
    const { change, run } = origin();
    const a = change("a", { "CHANGELOG.md": `${HEAD}### Fixed\n\n${E1}\n- The import (WP18.1) is bounded.\n${TAIL}` }, "fix: a");
    const r = run(`pick ${a}\n`);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /apply: package number in the changelog/);
  });

  test("a dry run prints the git commands and changes nothing", () => {
    const { clone, run } = origin();
    const before = git(clone, "rev-parse", "HEAD");
    const r = run("pick 0a1b2c3d\nsquash topic fix: x\n", ["--dry-run"]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^git checkout -q -B merge-test origin\/main$/m);
    assert.match(r.stdout, /^git cherry-pick 0a1b2c3d$/m);
    assert.match(r.stdout, /^git merge --squash topic$/m);
    assert.equal(git(clone, "rev-parse", "HEAD"), before);
  });

  test("a bad name or spec is a usage error", () => {
    const { run } = origin();
    assert.equal(run("merge x\n").status, 2);
    const r = spawnSync(process.execPath, [applyScript, "a b", "spec.txt"], { encoding: "utf8" });
    assert.equal(r.status, 2);
  });
});

// gate.sh runs against a clone whose base holds stand-ins for the project's scripts, with stub
// cargo, npm, npx, wsl, wslpath and df on PATH. Every stub call is logged; STUB_FAIL fails the call whose
// command line holds it, STUB_DO runs in the call whose command line holds STUB_AT, STUB_TWO_FAILS
// is the name of the second of two failed Rust tests, STUB_STATUS the word nextest gives it and
// STUB_RUN how many tests ran, STUB_CUT is a sed script that ends in the address of the lines that
// the output of wsl (with exit status 0) and of that failed nextest run loses, and STUB_WSL_NODE is
// what `node --version` prints in wsl.
const gateScript = path.join(here, "gate", "gate.sh");
const bashAvailable = spawnSync("bash", ["--version"], { encoding: "utf8" }).status === 0;
const skipWithoutBash = { skip: gitAvailable && bashAvailable ? false : "git or bash is not available" };
// Git Bash's fork stalls for minutes or loses a pipe now and then, and a stub gate forks hundreds
// of times. Windows runs the suite "the gate script on this platform" only; Linux runs every case.
const linuxOnly = {
  skip: skipWithoutBash.skip || (process.platform === "win32" && "runs on Linux: the gate's step self-test; runner: ci.yml#changelog"),
};
const STUB = `#!/usr/bin/env bash
cmd="$(basename "$0") $*"
echo "$cmd" >> "$STUB_LOG"
# wsl runs its command line here as wsl.exe does: the line after -- is joined, quoted as the
# Windows command line quotes it, and expanded by a default shell before the bash it names runs
# it. -lc becomes -c so that a login profile keeps the stubs on PATH.
if [[ $cmd == "wsl "* ]]; then
  if [ -n "\${STUB_WSL_NODE:-}" ] && [[ $cmd == *"node --version" ]]; then echo "$STUB_WSL_NODE"; exit 0; fi
  [ -z "\${STUB_NO_WSL:-}" ] || { echo "stub: no such distribution"; exit 255; }
  shift 3
  raw=""
  for a in "$@"; do [ "$a" = -lc ] && a=-c; a=\${a//\\\\/\\\\\\\\}; a=\${a//\\"/\\\\\\"}; raw+=" \\"$a\\""; done
  [ -z "\${STUB_CUT:-}" ] || raw+=" | sed '$STUB_CUT d'"
  exec bash -c "$raw"
fi
if [[ $cmd == "wslpath "* ]]; then echo "$2"; exit 0; fi
if [ -n "\${STUB_AT:-}" ] && [[ $cmd == *"$STUB_AT"* ]]; then eval "$STUB_DO"; fi
if [ -n "\${STUB_FAIL:-}" ] && [[ $cmd == *"$STUB_FAIL"* ]]; then echo "stub failure"; exit 1; fi
case $cmd in
  "cargo run "*) echo "\${STUB_OPENAPI:-base}" ;;
  "cargo nextest run "*" -E "*)
    status=PASS; [ -z "\${STUB_ALONE_FAILS:-}" ] || status=FAIL
    printf '        %s [   0.010s] (1/2) tenko-dns tests::one\\n        %s [   0.010s] (2/2) tenko-ipam %s\\n' "$status" "$status" "\${STUB_TWO_FAILS:-}"
    [ "$status" = PASS ] || exit 1 ;;
  "cargo nextest run "*)
    if [ -n "\${STUB_TWO_FAILS:-}" ]; then
      # As nextest 0.9.148 does: a timeout is counted apart, and each failed test is printed twice.
      one="        FAIL [   0.010s] ( 3/10) tenko-dns tests::one" two="     \${STUB_STATUS:-TIMEOUT} [   0.010s] ( 7/10) tenko-ipam $STUB_TWO_FAILS"
      printf '%s\\n' "$one" "$two" "     Summary [   1.000s] \${STUB_RUN:-10} tests run: 8 passed, 1 failed, 1 timed out, 0 skipped" "$one" "$two" | sed "\${STUB_CUT:-/^$/} d"
      exit 1
    fi
    echo "     Summary [   1.000s] \${STUB_TESTS:-10} tests run: \${STUB_TESTS:-10} passed, 0 skipped" ;;
  "npm run -s test")
    if [ -n "\${STUB_UI:-}" ]; then printf '%s\\n' "$STUB_UI"; exit 1; fi
    printf ' Test Files  1 passed (1)\\n      %s\\n' "\${STUB_UI_LINE:-Tests  5 passed (5)}" ;;
  "npm run -s e2e") echo "  \${STUB_E2E_TESTS:-3} passed (1.0s)" ;;
  "df "*) printf 'Avail\\n%s\\n' "\${STUB_DF:- 500G}" ;;
esac
`;
const ciYml = readFileSync(path.join(here, "..", ".github", "workflows", "ci.yml"), "utf8");
const ciNode = Number(/node-version: (\d+)/.exec(ciYml)?.[1]);
const NODE_STUB = `const call = process.argv.slice(1).join(" ").replaceAll("\\\\", "/");
if (process.env.STUB_FAIL && call.includes(process.env.STUB_FAIL)) { console.log("stub failure"); process.exit(1); }
`;
const STEPS = bashAvailable
  ? spawnSync("bash", [gateScript, "--list"], { encoding: "utf8" }).stdout.split("\n").filter(Boolean).map((l) => l.split(/\s+/)[0])
  : [];
const fwd = (/** @type {string} */ p) => p.replaceAll("\\", "/");
/** @type {{ seconds: number, what: string }[]} */
const gateSeconds = [];
after(() => {
  const total = gateSeconds.reduce((sum, run) => sum + run.seconds, 0);
  const slowest = gateSeconds.sort((a, b) => b.seconds - a.seconds).slice(0, 3);
  console.log(`# gate runs: ${gateSeconds.length}, total ${total} s; slowest: ${slowest.map((s) => `${s.seconds} s ${s.what}`).join(" | ")}`);
});

function gateFixture(/** @type {Record<string, string>} */ extra = {}) {
  /** @type {Record<string, string>} */
  const base = {
    ...extra,
    "docs/api/openapi.json": "base\n",
    "ui/src/api/generated/types.ts": "x\n",
    "ui/src/i18n/generated/messages.ts": "x\n",
    "docs/plans/phase-1-trace.md": "x\n",
    "fuzz/README.md": "x\n",
    "scripts/ok.test.mjs": 'import { test } from "node:test";\ntest("ok", () => {});\n',
    // The self-test the stub gate runs in its "WSL" clone, with the suite name step_self_test asks for.
    "scripts/gate.test.mjs":
      'import assert from "node:assert/strict";\nimport { describe, test } from "node:test";\nconst mode = process.env.STUB_SELF_TEST;\ndescribe("the gate script on this platform", { skip: mode === "skip-other", todo: mode === "throw-other" }, () => { if (mode === "throw-other") throw new Error("the planted failure"); test("one", () => {}); });\nif (mode !== "gone") describe("the gate script", { skip: mode === "skip" }, () => {\n  if (mode !== "empty") describe("in", () => {\n    if (mode !== "nested") test("one", { skip: mode === "skip-one", todo: /todo/.test(mode) }, () => assert.ok(!["fail", "todo"].includes(mode), "the planted failure"));\n  });\n});\n',
  };
  for (const s of ["scripts/spelling", "scripts/test-lint", "scripts/copy-lint", "scripts/requirement-trace", "scripts/changelog", "ui/scripts/api-types", "ui/scripts/i18n"]) {
    base[`${s}.mjs`] = NODE_STUB;
  }
  const { clone, change } = origin(base);
  const commits = [change("a", { "README.md": "a\n" }, "fix: a"), change("b", { "b.txt": "b\n" }, "feat: b")];
  const stubs = tempDir();
  const linuxCheckout = tempDir(); // the clone "inside WSL"
  git(linuxCheckout, "clone", "-q", clone, ".");
  for (const name of ["cargo", "npm", "npx", "wsl", "wslpath", "df"]) writeFileSync(path.join(stubs, name), STUB, { mode: 0o755 });
  const out = fwd(tempDir());
  const log = `${out}/stub.log`;
  const resultFile = `${out}/gate-test-result.txt`;
  /**
   * @param {string[]} args after the name
   * @param {Record<string, string>} [extra] environment
   * @param {{ script?: string, cwd?: string }} [where]
   */
  const run = (args, extra = {}, { script = gateScript, cwd = clone } = {}) => {
    const env = gitEnv(clone);
    delete env.NODE_TEST_CONTEXT; // the gate's own `node --test` must not report to this runner
    // These tests also run inside a real gate: its settings must not reach the stub gate.
    for (const k of Object.keys(env)) if (/^(TENKO_GATE_|STUB_)/i.test(k)) delete env[k];
    const pathKey = Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "PATH";
    env[pathKey] = `${stubs}${path.delimiter}${env[pathKey]}`;
    Object.assign(env, {
      TENKO_GATE_WORKTREE: fwd(clone),
      TENKO_GATE_OUT_DIR: out,
      TENKO_GATE_TARGET_DIR: `${out}/t`,
      TENKO_GATE_TESTS_TARGET_DIR: `${out}/tt`,
      TENKO_GATE_FUZZ_TARGET_DIR: `${out}/tf`,
      TENKO_GATE_WSL_DISTRO: "stub",
      TENKO_GATE_WSL_CHECKOUT: fwd(linuxCheckout),
      STUB_LOG: log,
      ...extra,
    });
    rmSync(log, { force: true });
    // A run takes 7 to 21 s under the full script suite. A Git Bash fork can stall about 300 s
    // (log lines `WFSO timed out`, `fork: retry`) and bash retries it; two stalls plus a normal
    // run must fit, so 1000 s. It still ends a hang.
    const started = Date.now();
    const r = spawnSync("bash", [script, "test", ...args], { cwd, env, encoding: "utf8", timeout: 1_000_000 });
    const read = (/** @type {string} */ f) => (existsSync(f) ? readFileSync(f, "utf8") : "");
    const seconds = Math.round((Date.now() - started) / 1000);
    const gateLog = read(`${out}/gate-test${args[0] === "--continue-from" ? `-from-${args[1]}` : ""}.log`);
    const tail = (/** @type {string} */ text) => text.split("\n").slice(-25).join("\n");
    // The step headings carry their start time: the longest gap names the slow step.
    const starts = [...gateLog.matchAll(/^=== (.*) \((\d\d):(\d\d):(\d\d)\) ===$/gm)].map((m) => ({ step: m[1], at: +m[2] * 3600 + +m[3] * 60 + +m[4] }));
    const slowStep = starts.slice(0, -1).map((s, i) => ({ step: s.step, took: /** @type {{ at: number }} */ (starts[i + 1]).at - s.at })).reduce((a, b) => (b.took > a.took ? b : a), { step: "none", took: 0 });
    gateSeconds.push({ seconds, what: `${args[0]?.startsWith("--") ? args.join(" ") : "full run"} ${JSON.stringify(extra)}; longest step ${slowStep.step} ${slowStep.took} s` });
    if (r.error !== undefined) {
      // A run that hangs fails with what it got to, so that slow and stuck can be told apart.
      const stall = /WFSO timed out|fork: retry/.test(gateLog) ? "Git Bash fork stall (not a gate defect): " : "";
      throw new Error(`${stall}gate run ${args.join(" ")} ended after ${seconds} s: ${r.error.message}\n--- terminal:\n${tail(r.stdout ?? "")}\n--- stub calls:\n${tail(read(log))}\n--- log:\n${tail(gateLog)}`);
    }
    return { status: r.status, stdout: r.stdout, stderr: r.stderr, result: read(resultFile), calls: read(log), log: tail(gateLog) };
  };
  return { clone, commits, linuxCheckout, out, resultFile, run };
}

/**
 * @param {{ status: number | null, stdout: string, result: string, log: string }} r
 * @param {string} step
 */
function assertRedAt(r, step) {
  const seen = `${r.result}--- the end of the gate log:\n${r.log}`;
  assert.equal(r.status, 1, seen);
  assert.doesNotMatch(r.stdout, /GATE_GREEN/);
  assert.match(r.result, new RegExp(`^step ${step} fail$`, "m"), seen);
  assert.match(r.result, new RegExp(`\\nGATE_RED ${step}: [^\\n]*\\n$`), seen);
}

// What a Linux run cannot show: the drive letters in every path, Git Bash's own pipes and tools, and
// the root of a drive. One whole gate and three that stop early.
describe("the gate script on this platform", skipWithoutBash, () => {
  test("a gate is green, red when the first command of a pipe fails, and refused outside its worktree", () => {
    const { clone, commits, run } = gateFixture();
    // With a regeneration commit: Git Bash must pass its pathspecs, `:(glob)` and `:(exclude,glob)`, unchanged.
    const green = run(commits, { STUB_OPENAPI: "changed" });
    assert.equal(green.status, 0, green.stdout + green.stderr);
    assert.match(green.stdout, /^GATE_GREEN$/m);
    assertRedAt(run(["--continue-from", "clippy"], { STUB_FAIL: "cargo clippy" }), "clippy");
    // The incident: a launcher without its `cd`, started in another checkout of the same branch.
    const other = tempDir();
    git(other, "clone", "-q", clone, "."); // checks out merge-test, the clone's branch
    assert.equal(git(other, "rev-parse", "HEAD"), git(clone, "rev-parse", "HEAD"));
    const script = path.join(tempDir(), "gate.sh");
    writeFileSync(script, readFileSync(gateScript, "utf8").replace(/^cd "\$WT" \|\| die .*$/m, "").replace(/^GATE_DIR=.*$/m, `GATE_DIR="${fwd(path.dirname(gateScript))}"`));
    const r = run(["--continue-from", "spelling"], {}, { script, cwd: other });
    assert.equal(r.status, 1, r.stdout);
    assert.doesNotMatch(r.stdout, /GATE_GREEN/);
    assert.match(r.stdout, /guard: the gate runs in .*, not in its worktree/);
  });

  test("a target directory on a drive that does not exist is refused", () => {
    const { run } = gateFixture();
    const nowhere = run(["--continue-from", "clippy"], { TENKO_GATE_TESTS_TARGET_DIR: "Q:/no-such-drive/verify-tests" });
    assert.equal(nowhere.status, 2);
    assert.match(nowhere.stderr, /cannot measure the free space of Q:\/no-such-drive\/verify-tests: no directory of its path exists/);
  });
});

// The gate's step self-test asks for this suite by its name.
describe("the gate script", linuxOnly, () => {
  test("a green run picks the commits, may add a regeneration commit and lists every step as passed", () => {
    const { clone, commits, run } = gateFixture();
    // The skipped case is in the output of an earlier step, which the self-test does not read.
    const r = run(commits, { STUB_OPENAPI: "changed", STUB_AT: "cargo fmt", STUB_DO: "echo 'ok 1 - x # SKIP'" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /^GATE_GREEN$/m);
    assert.equal(STEPS.length, 18);
    for (const id of STEPS) assert.match(r.result, new RegExp(`^step ${id} pass$`, "m"));
    assert.match(r.result, /^tests-nextest Summary \[ {3}1\.000s\] 10 tests run: 10 passed, 0 skipped$/m);
    assert.match(r.result, /^tests-ui Tests {2}5 passed \(5\)$/m);
    assert.match(r.result, /^tests-e2e 3 passed \(1\.0s\)$/m);
    assert.match(r.result, /^branch merge-test$/m);
    assert.match(r.result, new RegExp(`^head ${git(clone, "rev-parse", "HEAD").trim()}$`, "m"));
    assert.match(r.result, /\nGATE_GREEN\n$/);
    assert.equal(
      git(clone, "log", "--format=%s", "origin/main..HEAD"),
      "chore: regenerate the OpenAPI document, the UI types and the traces\nfeat: b\nfix: a\n",
    );
  });

  test("a failing step stops the gate before the next one", () => {
    const { commits, run } = gateFixture();
    const r = run(commits, { STUB_FAIL: "scripts/spelling.mjs" });
    assertRedAt(r, "spelling");
    assert.match(r.result, /^step fmt not-run$/m);
    assert.doesNotMatch(r.calls, /cargo fmt/);
  });

  for (const [call, step] of [
    ["cargo clippy", "clippy"],
    ["cargo clippy --workspace --all-targets --locked", "clippy-linux"], // the clippy inside wsl
    ["cargo nextest run", "nextest"],
    ["cargo test --locked -p tenko-store", "cluster"],
    ["cargo test --locked -p tenko-cluster", "cluster"],
    ["cargo test --locked -p tenko --test node_cluster", "cluster"],
  ]) {
    test(`a failure inside a pipe stops the gate (${step})`, () => {
      const { commits, run } = gateFixture();
      assertRedAt(run(commits, { STUB_FAIL: /** @type {string} */ (call) }), /** @type {string} */ (step));
    });
  }

  for (const [what, act, message] of /** @type {[string, string, RegExp][]} */ ([
    ["another branch", "git checkout -q -b elsewhere", /guard: the branch is elsewhere, not merge-test/],
    ["a dirty tree", "echo dirty > README.md", /guard: the worktree is not clean/],
    ["an extra commit", "git commit -q --allow-empty -m 'fix: extra'", /guard: HEAD is not exactly the requested commits/],
    ["a missing commit", "git reset -q --hard HEAD~1", /guard: HEAD is not exactly the requested commits/],
  ])) {
    test(`the guard refuses ${what} before the next step`, () => {
      const { commits, run } = gateFixture();
      const r = run(commits, { STUB_AT: "cargo fmt", STUB_DO: act });
      assertRedAt(r, "clippy");
      assert.match(r.result, message);
      assert.doesNotMatch(r.calls, /cargo clippy/);
    });
  }

  test("--continue-from skips the earlier steps and is green on the same HEAD", () => {
    const { commits, run } = gateFixture();
    assertRedAt(run(commits, { STUB_FAIL: "cargo clippy" }), "clippy");
    const r = run(["--continue-from", "clippy"]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /^GATE_GREEN$/m);
    assert.doesNotMatch(r.calls, /cargo fmt|npm run -s test/);
    assert.match(r.calls, /cargo clippy/);
    for (const id of STEPS) assert.match(r.result, new RegExp(`^step ${id} pass$`, "m"));
  });

  test("--continue-from does not count steps that passed on a HEAD that was amended later", () => {
    const { commits, run } = gateFixture();
    const amend = "echo x > extra.txt && git add extra.txt && git commit -q --amend --no-edit";
    const first = run(commits, { STUB_AT: "cargo fmt", STUB_DO: amend });
    assertRedAt(first, "clippy");
    assert.match(first.result, /guard: HEAD moved/);
    const r = run(["--continue-from", "clippy"]);
    assert.equal(r.status, 1, r.stdout);
    assert.doesNotMatch(r.stdout, /GATE_GREEN/);
    assert.match(r.result, /\nGATE_RED done: steps that did not run or pass on this HEAD: apply regenerate spelling test-lint ui ui-build fmt\n$/);
  });

  test("nextest runs every test, and every test that failed is run again alone", () => {
    const { commits, run } = gateFixture();
    const r = run(commits, { STUB_TWO_FAILS: "tests::two" });
    assert.equal(r.status, 0, r.stdout + r.log);
    assert.match(r.calls, /^cargo nextest run .*--no-fail-fast(?!.* -E )/m);
    assert.match(r.calls, /^cargo nextest run .*--test-threads 1 .* -E test\(=tests::one\)\|test\(=tests::two\)$/m);
    assert.match(r.stdout, /nextest tenko-dns tests::one: passed alone/);
    assert.match(r.stdout, /nextest tenko-ipam tests::two: passed alone/);
    const alone = run(commits, { STUB_TWO_FAILS: "tests::two", STUB_ALONE_FAILS: "1" });
    assertRedAt(alone, "nextest");
    assert.match(alone.result, /nextest \(also alone\)/);
  });

  test("two test binaries that fail a test of the same name are both run again alone", () => {
    const { commits, run } = gateFixture();
    const r = run(commits, { STUB_TWO_FAILS: "tests::one" });
    assert.equal(r.status, 0, r.stdout + r.log);
    for (const binary of ["tenko-dns", "tenko-ipam"]) assert.match(r.stdout, new RegExp(`nextest ${binary} tests::one: passed alone`));
  });

  test("nextest runs a test again alone whatever word it gives the failure", () => {
    const { commits, run } = gateFixture();
    for (const status of ["FAIL + LEAK", "XFAIL", "LEAK-FAIL", "SIGSEGV", "ABORT"]) {
      const r = run(commits, { STUB_TWO_FAILS: "tests::two", STUB_STATUS: status });
      assert.equal(r.status, 0, status + r.stdout + r.log);
      assert.match(r.stdout, /nextest tenko-ipam tests::two: passed alone/);
    }
  });

  for (const [what, env, reason] of /** @type {[string, Record<string, string>, RegExp][]} */ ([
    ["names fewer failed tests than its summary counts", { STUB_CUT: "/tests::two/" }, /nextest \(the summary counts 2 tests that did not pass, the output names 1\)/],
    ["has a summary that is cut at the count of passed tests", { STUB_CUT: "/Summary/s/ passed.*//;/^$/" }, /nextest \(the summary counts an unknown number of tests that did not pass, the output names 2\)/],
    ["has no summary", { STUB_CUT: "/Summary/" }, /nextest \(no test count in its output\)/],
    ["says that the run was interrupted", { STUB_RUN: "10/20" }, /nextest \(the summary counts 12 tests that did not pass, the output names 2\)/],
  ])) {
    test(`a failed nextest run whose output ${what} fails the step`, () => {
      const { commits, run } = gateFixture();
      const r = run(commits, { STUB_TWO_FAILS: "tests::two", ...env });
      assertRedAt(r, "nextest");
      assert.match(r.result, reason);
      assert.doesNotMatch(r.calls, /^cargo nextest run .* -E /m);
    });
  }

  test("a change to HEAD during the regeneration fails it", () => {
    const { commits, run } = gateFixture();
    const amend = "echo x > extra.txt && git add extra.txt && git commit -q --amend --no-edit";
    const r = run(commits, { STUB_AT: "cargo run", STUB_DO: amend });
    assertRedAt(r, "regenerate");
    assert.match(r.result, /HEAD moved during the regeneration/);
  });

  for (const file of ["README.md", "docs/plans/notes.md"]) {
    test(`a regeneration commit that also changes ${file}, which is not generated, fails it`, () => {
      const { commits, run } = gateFixture();
      const r = run(commits, { STUB_OPENAPI: "changed", STUB_AT: "cargo run", STUB_DO: `echo x > ${file} && git add ${file}` });
      assertRedAt(r, "regenerate");
    });
  }

  test("counts carried by --continue-from meet the floor, and only a full run sets it", () => {
    const { commits, out, run } = gateFixture();
    const first = run(commits);
    assert.equal(first.status, 0, first.stdout + first.stderr);
    const lowered = { STUB_TESTS: "9", TENKO_GATE_MIN_TESTS: "9" };
    assertRedAt(run(commits, { ...lowered, STUB_FAIL: "cargo test --locked -p tenko-store" }), "cluster");
    const r = run(["--continue-from", "cluster"]);
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.result, /\nGATE_RED done: nextest ran 9 tests, fewer than the floor of 10 [^\n]*\n$/);
    const passed = run(["--continue-from", "cluster"], lowered);
    assert.equal(passed.status, 0, passed.stdout + passed.stderr);
    assert.match(readFileSync(`${out}/gate-last-green.txt`, "utf8"), /10 tests run/);
  });

  test("the cluster step runs what the CI cluster job runs", () => {
    const tests = (/** @type {string} */ text) => [...text.matchAll(/cargo test --locked (-p [^\n;&]+?)\s*(?:&&|;|$)/gm)].map((m) => m[1]);
    const gate = /^step_cluster\(\) \{\n[\s\S]*?\n\}/m.exec(readFileSync(gateScript, "utf8"));
    const ci = /- name: Cluster tests\n[\s\S]*?(?=\n\s*- name:|\n\n)/.exec(ciYml);
    assert.ok(gate && ci, "the gate's step_cluster or CI's Cluster tests step is gone");
    assert.deepEqual(tests(gate[0]), tests(ci[0]));
    assert.equal(tests(ci[0]).length, 3);
  });

  test("a UI test file that fails outside src/ is run again alone too", () => {
    const { commits, run } = gateFixture();
    const r = run(commits, {
      STUB_UI: " FAIL  src/a.test.ts > a > flaky\n FAIL  scripts/b.test.mjs > b > broken\n Test Files  2 failed | 3 passed (5)\n      Tests  2 failed | 8 passed (10)",
      STUB_FAIL: "npx vitest run scripts/b.test.mjs",
    });
    assertRedAt(r, "ui");
    assert.match(r.result, /failed alone too: scripts\/b\.test\.mjs/);
    assert.match(r.calls, /npx vitest run src\/a\.test\.ts/);
  });

  test("more failed UI test files in the summary than named in the output fail the step", () => {
    const { commits, run } = gateFixture();
    const r = run(commits, { STUB_UI: " FAIL  src/a.test.ts > a > flaky\n Test Files  2 failed | 3 passed (5)\n      Tests  2 failed | 8 passed (10)" });
    assertRedAt(r, "ui");
    assert.match(r.result, /the summary counts 2 failed files, the output names 1/);
  });

  test("the WSL checkout is forced to the merge commit, and a checkout elsewhere fails the step", () => {
    const { clone, commits, linuxCheckout, run } = gateFixture();
    writeFileSync(path.join(linuxCheckout, "README.md"), "changed in the WSL clone\n");
    writeFileSync(path.join(linuxCheckout, "left-over.txt"), "x\n");
    const green = run(commits);
    assert.equal(green.status, 0, green.stdout);
    assert.equal(git(linuxCheckout, "rev-parse", "HEAD"), git(clone, "rev-parse", "HEAD"));
    assert.equal(git(linuxCheckout, "status", "--porcelain"), "");
    for (const [act, message] of /** @type {[string, RegExp][]} */ ([
      ["git checkout -q --detach HEAD~1", /the WSL checkout is at [0-9a-f]{40}, not \w+; wsl ended with status 0\)/],
      ["rm .git/HEAD", /the WSL checkout is at an unknown commit, not \w+; wsl ended with status 128\)/],
    ])) {
      const r = run(commits, { STUB_AT: "cargo clippy --workspace --all-targets --locked", STUB_DO: act });
      assertRedAt(r, "clippy-linux");
      assert.match(r.result, message);
    }
  });

  const notRun = /\nGATE_RED self-test: self-test \(a case was skipped or marked as todo, or the stub gates did not run to their end\)\n$/;
  for (const [what, env, reason, shown] of /** @type {[string, Record<string, string>, RegExp, RegExp][]} */ ([
    ["a case fails", { STUB_SELF_TEST: "fail" }, /\nGATE_RED self-test: self-test\n$/, /not ok 1 - one\n[\s\S]*the planted failure/],
    ["the suite is skipped", { STUB_SELF_TEST: "skip" }, notRun, /^ok 2 - the gate script # SKIP$/m],
    ["one case is skipped", { STUB_SELF_TEST: "skip-one" }, notRun, /^ {8}ok 1 - one # SKIP$/m],
    ["another suite is skipped", { STUB_SELF_TEST: "skip-other" }, notRun, /^ok 1 - the gate script on this platform # SKIP$/m],
    ["another suite is marked as todo", { STUB_SELF_TEST: "throw-other" }, notRun, /^not ok 1 - the gate script on this platform # TODO$/m],
    ["a failed case is marked as todo", { STUB_SELF_TEST: "todo" }, notRun, /^ {8}not ok 1 - one # TODO$/m],
    ["a passed case is marked as todo", { STUB_SELF_TEST: "todo-passed" }, notRun, /^ {8}ok 1 - one # TODO$/m],
    ["the suite is not declared", { STUB_SELF_TEST: "gone" }, notRun, /^ok 1 - the gate script on this platform$/m],
    ["the suite has no case", { STUB_SELF_TEST: "empty" }, notRun, /^ok 2 - the gate script$/m],
    ["the suite has a nested suite without a case", { STUB_SELF_TEST: "nested" }, notRun, /^ {6}type: 'suite'$/m],
    ["the end of its output is lost", { STUB_CUT: "/^# tests/,$" }, notRun, /^ok 2 - the gate script$/m],
    ["only the line of a skipped case is lost", { STUB_SELF_TEST: "skip-one", STUB_CUT: "/# SKIP/" }, notRun, /^(?![\s\S]*# SKIP)[\s\S]*\n# skipped 1\n/],
    ["only the line of a todo case is lost", { STUB_SELF_TEST: "todo-passed", STUB_CUT: "/# TODO/" }, notRun, /^(?![\s\S]*# TODO)[\s\S]*\n# todo 1\n/],
  ])) {
    test(`the self-test in the WSL checkout stops the gate when ${what}`, () => {
      const { commits, run } = gateFixture();
      const r = run(commits, env);
      assertRedAt(r, "self-test");
      assert.match(r.result, reason);
      assert.match(r.stdout, shown);
    });
  }

  test("a WSL that does not answer fails each step that needs it, and says so", () => {
    const { commits, run } = gateFixture();
    const down = { STUB_NO_WSL: "1", STUB_WSL_NODE: `v${ciNode}.0.0` }; // it answered at the start
    for (const [args, step] of /** @type {[string[], string][]} */ ([[commits, "clippy-linux"], [["--continue-from", "self-test"], "self-test"]])) {
      const r = run(args, down);
      assertRedAt(r, step);
      assert.match(r.result, /\(WSL runs no command in the distribution stub\)\n$/);
    }
  });

  for (const [what, env, seen] of /** @type {[string, Record<string, string>, string][]} */ ([
    ["no Node", { STUB_WSL_NODE: "bash: line 1: node: command not found" }, "bash: line 1: node: command not found"],
    ["an older Node than CI", { STUB_WSL_NODE: `v${ciNode - 1}.99.0` }, `v${ciNode - 1}.99.0`],
    ["no answer", { STUB_NO_WSL: "1" }, "stub: no such distribution"],
  ])) {
    test(`a WSL distribution with ${what} is refused before the first step`, () => {
      const { commits, run } = gateFixture();
      const r = run(commits, env);
      assert.equal(r.status, 2, r.stdout + r.stderr);
      assert.ok(r.stderr.includes(`the distribution stub needs Node ${ciNode} or later on the PATH of a login shell; node --version there: ${seen}`), r.stderr);
      assert.equal(r.stdout + r.result, "");
    });
  }

  test("a dry run prints the command lines of the WSL steps and runs nothing", () => {
    const { commits, linuxCheckout, run } = gateFixture();
    const r = run([...commits, "--dry-run"]);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.includes(`wsl -d "stub" -- bash -lc "set -o pipefail; cd ${fwd(linuxCheckout)} && git `), r.stdout);
    assert.match(r.stdout, /in_wsl "node --test --test-reporter=tap scripts\/gate\.test\.mjs"/);
    assert.equal(r.calls, "");
  });

  test("the free space is checked by default and parsed from df", () => {
    const { out, run } = gateFixture();
    const target = `${out}/not-yet/verify-tests`;
    const low = run(["--continue-from", "clippy"], { STUB_DF: "   84G", TENKO_GATE_TESTS_TARGET_DIR: target });
    assert.equal(low.status, 2);
    assert.ok(low.stderr.includes(`the drive of ${target} has 84 GB free, TENKO_GATE_MIN_FREE_GB asks for 150`), low.stderr);
    assert.match(low.calls, /^df -BG --output=avail /m);
    const off = run(["--continue-from", "clippy"], { STUB_DF: "   84G", TENKO_GATE_MIN_FREE_GB: "0" });
    assert.doesNotMatch(off.stderr, /GB free/);
    assert.doesNotMatch(off.calls, /^df /m);
  });

  test("--continue-from keeps the guards", () => {
    const { clone, commits, run } = gateFixture();
    assertRedAt(run(commits, { STUB_FAIL: "cargo clippy" }), "clippy");
    writeFileSync(path.join(clone, "README.md"), "dirty\n");
    const r = run(["--continue-from", "clippy"]);
    assertRedAt(r, "clippy");
    assert.match(r.result, /guard: the worktree is not clean/);
  });

  test("--continue-from without an earlier result on this HEAD names the steps that did not run", () => {
    const { commits, resultFile, run } = gateFixture();
    assertRedAt(run(commits, { STUB_FAIL: "cargo clippy" }), "clippy");
    rmSync(resultFile);
    const r = run(["--continue-from", "clippy"]);
    assert.equal(r.status, 1, r.stdout);
    assert.doesNotMatch(r.stdout, /GATE_GREEN/);
    assert.match(r.result, /\nGATE_RED done: steps that did not run or pass on this HEAD: apply regenerate spelling test-lint ui ui-build fmt\n$/);
  });

  test("--continue-from refuses an unknown step", () => {
    const { run } = gateFixture();
    const r = run(["--continue-from", "lint"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /unknown step lint/);
  });

  test("fewer tests than the last green gate fail it, unless a lower floor is set and recorded", () => {
    const { commits, out, run } = gateFixture();
    const first = run(commits);
    assert.equal(first.status, 0, first.stdout + first.stderr);
    assert.match(readFileSync(`${out}/gate-last-green.txt`, "utf8"), /10 tests run/);
    const fewer = run(commits, { STUB_TESTS: "9" });
    assertRedAt(fewer, "nextest");
    assert.match(fewer.result, /nextest ran 9 tests, fewer than the floor of 10 \(.*gate-last-green\.txt\)/);
    const lowered = run(commits, { STUB_TESTS: "9", TENKO_GATE_MIN_TESTS: "9" });
    assert.equal(lowered.status, 0, lowered.stdout);
    assert.match(lowered.result, /^floor-nextest 9 \(TENKO_GATE_MIN_TESTS\)$/m);
    assert.match(lowered.result, /^floor-ui 5 \(.*gate-last-green\.txt\)$/m);
    assertRedAt(run(commits, { STUB_TESTS: "9", STUB_UI_LINE: "Tests  4 passed (4)" }), "ui");
    // Skipped tests do not count, as nextest counts the tests it ran.
    assertRedAt(run(commits, { STUB_TESTS: "9", STUB_UI_LINE: "Tests  4 passed | 1 skipped (5)" }), "ui");
    assertRedAt(run(commits, { STUB_TESTS: "9", STUB_E2E_TESTS: "2" }), "e2e");
  });

  test("a failing script test is named with its message in the log and on the terminal", () => {
    const bad = 'import assert from "node:assert/strict";\nimport { describe, test } from "node:test";\ndescribe("outer", () => test("inner case", () => assert.equal(1, 2, "the planted failure")));\n';
    const { commits, out, run } = gateFixture({ "scripts/bad.test.mjs": bad });
    const r = run(commits);
    assertRedAt(r, "trace");
    assert.match(readFileSync(`${out}/gate-test.log`, "utf8"), /not ok 1 - inner case\n[\s\S]*the planted failure/);
    assert.match(r.stdout, /not ok 1 - inner case\n[\s\S]*the planted failure/);
  });

  test("the settings of a surrounding gate do not reach a stub gate", () => {
    const { commits, run } = gateFixture();
    const surrounding = { TENKO_GATE_MIN_TESTS: "99", TENKO_GATE_MIN_FREE_GB: "9999", STUB_FAIL: "cargo fmt" };
    Object.assign(process.env, surrounding);
    try {
      const r = run(commits);
      assert.equal(r.status, 0, r.stdout + r.stderr);
    } finally {
      for (const k of Object.keys(surrounding)) delete process.env[k];
    }
  });
});
