// Root, or an elevated prompt on Windows, changes nothing in a directory that the service
// account can write (ADR 0023, I2): the account can put a link there, which root would follow.
// So the documents give a command that writes there only in a form that runs it as the account
// (docs/backup.md, section 3); Windows has no such form. The same holds for /srv/backup, where
// the account writes the backups of the examples.
//
// What no pattern here sees: a sentence without a command, a verb that is not in the list, a
// `cd` into the directory first, a command that only reads there, a path in a variable, and a
// copy into a directory of root that holds something of the account, such as an earlier copy
// under /srv/upgrade (docs/upgrades.md, section 7.3, step 3). A reader looks for those.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const ROOT = new URL("../", import.meta.url);
const PLACE =
  /(?:\/var\/(?:lib|log)\/tenko|\/srv\/backup|<data[ _]dir>|(?:C:\\ProgramData|%ProgramData%|\$env:ProgramData)\\Tenko)(?![\w.-])/;
const WRITES = [
  /(?:^|[\s;&|(])(?:mv|rm|rmdir|unlink|cp|rsync|ln|(?<!service )install|mkdir|touch|tee|dd|truncate|shred|chown|chmod|chgrp|tar|sed -i\S*|find(?=[^;&|]*\s-delete))\s[^;&|]*?/,
  /(?:^|[\s;&|(])(?:Rename-Item|Move-Item|Remove-Item|Copy-Item|robocopy|Set-Content|Out-File|icacls)\s[^;&|]*?/,
  /(?:^|[\s;&|(])curl(?:\s[^;&|]*?)?\s-\w*o\s+"?/,
  /(?<!-)>\s*"?/,
].map((start) => new RegExp(start.source + PLACE.source));
// What the account does on a line: from `runuser` to the next sign of root's shell outside
// quotes. A quote that stays open goes on to the end of the line.
const BY_ACCOUNT = /runuser -u (?:'[^']*(?:'|$)|"[^"]*(?:"|$)|[^'"|;&<>])*/g;
const ALLOWED = new Set([
  // Names the path as text only.
  "ln -sfn /var/lib/tenko/updates/current/tenko /opt/tenko/cli/tenko",
  // Reads the stopped directory and follows no link in it; the name is new at every run.
  'cp -a /var/lib/tenko "$copy"',
  // Makes the directory itself, which lies in one of root's.
  "install -d -m 0711 -o tenko -g tenko /var/lib/tenko",
  // What `tenko service install` does itself, before the account can write there.
  'icacls <data_dir> /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"',
  'icacls <data_dir> /grant:r "<account>:(OI)(CI)F"',
  // On a Windows DHCP server; the text leaves out a host where a Tenko service can write there.
  'cmd /c rmdir /s /q "%ProgramData%\\Tenko\\mirror"',
]);

// The command lines of a document: the lines of its code blocks, with a continued line as
// one and without a comment at its end, and the code in its text.
function commands(text) {
  const found = [];
  let block = false;
  for (const line of text.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    if (/^\s*```/.test(line)) block = !block;
    else if (block) found.push(line.replace(/\s+# .*$/, "").trim());
    else found.push(...[...line.matchAll(/`([^`]+)`/g)].map((span) => span[1]));
  }
  return found;
}

const asRoot = (command) =>
  WRITES.some((write) => write.test(command.replace(BY_ACCOUNT, ""))) && !ALLOWED.has(command);

// One line per verb, directory and form: each fails when its part of the pattern goes.
test("a command that writes in a directory of the account as root is found", () => {
  const found = [
    "mv /var/lib/tenko/a /root/a",
    "rm -f /var/log/tenko/a",
    'rmdir "/var/lib/tenko/a"',
    "cp -a /root/a /var/lib/tenko/a",
    "ln -s a /var/lib/tenko/b",
    "install -m 0600 a <data_dir>/b",
    "mkdir -p <data dir>/a",
    "touch /srv/backup/a",
    "date | tee /var/lib/tenko/a",
    "dd if=a of=/var/lib/tenko/b",
    "truncate -s 0 /var/lib/tenko/a",
    "shred -u /var/lib/tenko/a",
    "chown -R tenko:tenko /var/lib/tenko",
    "chmod 0600 /var/lib/tenko/a",
    "chgrp tenko /var/lib/tenko/a",
    "sed -i s/a/b/ /var/lib/tenko/a",
    "sed -i.bak s/a/b/ /var/lib/tenko/a",
    "unlink /var/lib/tenko/a",
    "rsync -a /root/a/ /var/lib/tenko/a/",
    "tar -xzf a.tgz -C /var/lib/tenko",
    "curl -fLo /var/lib/tenko/a https://ddi.example.org/a",
    "find /var/lib/tenko/a -mindepth 1 -delete",
    "echo 1 > /var/lib/tenko/a",
    'env -i setsid -w runuser -u tenko -- cat a </dev/null >"/var/lib/tenko/b"',
    "env -i setsid -w runuser -u tenko -- cat a </dev/null | tee /var/lib/tenko/b",
    "env -i setsid -w runuser -u tenko -- true; rm /var/lib/tenko/a",
    String.raw`Rename-Item C:\ProgramData\Tenko\a b`,
    String.raw`Move-Item "$env:ProgramData\Tenko\a" D:\a`,
    String.raw`Remove-Item -Recurse %ProgramData%\Tenko\a`,
    String.raw`Copy-Item .\a C:\ProgramData\Tenko\a`,
    String.raw`robocopy C:\ProgramData\Tenko D:\a /E`,
    String.raw`Set-Content C:\ProgramData\Tenko\a 1`,
    String.raw`1 | Out-File C:\ProgramData\Tenko\a`,
    String.raw`icacls C:\ProgramData\Tenko /reset`,
  ];
  const fine = [
    "cp -a /var/lib/tenko.old /srv/upgrade/copy",
    "/opt/tenko/cli/tenko -> /var/lib/tenko/updates/current/tenko",
    "env -i setsid -w runuser -u tenko -- rm /var/lib/tenko/a </dev/null 2>&1 | tr -cd '\\n[:print:]'",
    "env -i setsid -w runuser -u tenko -- sh -c 'echo 1 > /var/lib/tenko/a' </dev/null",
    "env -i setsid -w runuser -u tenko -- sh -c 'cd /root; rm /var/lib/tenko/a",
    "env -i setsid -w runuser -u tenko -- cat /var/lib/tenko/a </dev/null >/root/a",
    "find /var/lib/tenko -name a",
    "curl --cacert /var/lib/tenko/tls/ca-root.pem -o /root/a https://ddi.example.org/a",
    String.raw`Remove-Item C:\ProgramData\TenkoSmoke`,
  ];
  assert.deepEqual([...found, ...fine].filter(asRoot), found);
});

test("the commands of a document are the lines of its blocks and the code in its text", () => {
  const text = ["Run `rm a` now.", "```sh", "mv a \\", "  b  # aside", "```", "`rm c`"].join("\n");
  assert.deepEqual(commands(text), ["rm a", "mv a    b", "rm c"]);
});

test("no document has root change a file in a directory of the account", () => {
  const problems = ["docs/", "deploy/"].flatMap((folder) =>
    readdirSync(new URL(folder, ROOT), { recursive: true })
      .map((name) => folder + name.replaceAll("\\", "/"))
      .filter((name) => name.endsWith(".md"))
      .flatMap((name) =>
        commands(readFileSync(new URL(name, ROOT), "utf8"))
          .filter(asRoot)
          .map((command) => `${name}: ${command}`),
      ),
  );
  assert.deepEqual(problems, [], "use a form of docs/backup.md, section 3");
});
