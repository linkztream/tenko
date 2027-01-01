// Root changes nothing below the data directory (ADR 0023, I2): the service account owns it
// and can put a link there, which root would follow. So the documents give a command that
// writes there only in a form that runs it as the account (docs/backup.md, section 3). The
// same holds for /srv/backup, where the account writes the backups of the examples.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const ROOT = new URL("../", import.meta.url);
const WRITES =
  /(?:(?:^|[\s;&|(])(?:mv|rm|rmdir|cp|ln|install|mkdir|touch|tee|dd|truncate|shred|chown|chmod|chgrp|sed -i)\s[^;&|]*?|(?<!-)>\s*"?)(?:\/var\/lib\/tenko|\/srv\/backup|<data_dir>)\//;
// Commands that write elsewhere and name such a path as text only.
const ALLOWED = new Set(["ln -sfn /var/lib/tenko/updates/current/tenko /opt/tenko/cli/tenko"]);

// The command lines of a document: the lines of its code blocks, with a continued line as
// one, and the code in its text.
function commands(text) {
  const found = [];
  let block = false;
  for (const line of text.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    if (/^\s*```/.test(line)) block = !block;
    else if (block) found.push(line.trim());
    else found.push(...[...line.matchAll(/`([^`]+)`/g)].map((span) => span[1]));
  }
  return found;
}

// shortcut: one command per line, a second one after a `runuser` on its line is not seen.
const asRoot = (command) => WRITES.test(command) && !/runuser -u |docker run /.test(command) && !ALLOWED.has(command);

test("a command that writes below the data directory as root is found", () => {
  const text = [
    "Run `echo 1 > /var/lib/tenko/store/node-id` now.",
    "```sh",
    "mv /var/lib/tenko/a \\",
    "  /var/lib/tenko/b",
    "cp -a /var/lib/tenko /srv/upgrade/copy",
    "/opt/tenko/cli/tenko -> /var/lib/tenko/updates/current/tenko",
    "env -i setsid -w runuser -u tenko -- rm /var/lib/tenko/a </dev/null",
    "```",
  ].join("\n");
  assert.deepEqual(commands(text).filter(asRoot), ["echo 1 > /var/lib/tenko/store/node-id", "mv /var/lib/tenko/a    /var/lib/tenko/b"]);
});

test("no document has root change a file below the data directory", () => {
  const files = readdirSync(new URL("docs/", ROOT), { recursive: true })
    .map((name) => `docs/${name.replaceAll("\\", "/")}`)
    .filter((name) => name.endsWith(".md"));
  const problems = [...files, "deploy/README.md"].flatMap((name) =>
    commands(readFileSync(new URL(name, ROOT), "utf8"))
      .filter(asRoot)
      .map((command) => `${name}: ${command}`),
  );
  assert.deepEqual(problems, [], "use a form of docs/backup.md, section 3");
});
