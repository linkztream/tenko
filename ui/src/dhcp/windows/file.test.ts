// Row P1 of the page Move from Windows: what is not the file, or a part of it, is refused with the
// name of the field, whoever wrote it; and the bytes that Windows PowerShell 5.1 writes are read.
/// <reference types="node" />
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { CATALOG } from "../../api/mock/dhcp-model";
import { addressesOf, readMoveFile, wordsOf } from "./file";
import { CONTENT, moveFile } from "./testkit";

/** What Windows PowerShell 5.1 (5.1.26100) wrote with ConvertTo-Json and Set-Content -Encoding UTF8: a byte order mark, CRLF, escaped markup and a letter outside ASCII. */
const WINDOWS_POWERSHELL = [
  "77u/ew0KICAgICJmb3JtYXQiOiAgInRlbmtvLWRoY3AtbW92ZS8xIiwNCiAgICAibWFkZSI6ICAiMjAyNi0xMi0zMVQxODowMDowMFoiLA0KICAgICJuZXR3b3JrIjogICIyMDMuMC4xMTMuMjI0Lz",
  "I3IiwNCiAgICAibmFtZSI6ICAiS29udG9yZXQgXHUwMDI2IHbDpW5pbmcgXHUwMDNjMlx1MDAzZSIsDQogICAgInBvb2wiOiAgew0KICAgICAgICAgICAgICAgICAiZmlyc3QiOiAgIjIwMy4wLjEx",
  "My4yNDAiLA0KICAgICAgICAgICAgICAgICAibGFzdCI6ICAiMjAzLjAuMTEzLjI1MCINCiAgICAgICAgICAgICB9LA0KICAgICJsZWFzZV9zZWNzIjogIDI4ODAwLA0KICAgICJvcHRpb25zIjogIF",
  "sNCiAgICAgICAgICAgICAgICAgICAgew0KICAgICAgICAgICAgICAgICAgICAgICAgImNvZGUiOiAgMywNCiAgICAgICAgICAgICAgICAgICAgICAgICJkYXRhIjogICJDQjAwNzFFMSINCiAgICAg",
  "ICAgICAgICAgICAgICAgfSwNCiAgICAgICAgICAgICAgICAgICAgew0KICAgICAgICAgICAgICAgICAgICAgICAgImNvZGUiOiAgNiwNCiAgICAgICAgICAgICAgICAgICAgICAgICJkYXRhIjogIC",
  "JjMDAwMDIzNWM2MzM2NDM1Ig0KICAgICAgICAgICAgICAgICAgICB9LA0KICAgICAgICAgICAgICAgICAgICB7DQogICAgICAgICAgICAgICAgICAgICAgICAiY29kZSI6ICAxNSwNCiAgICAgICAg",
  "ICAgICAgICAgICAgICAgICJkYXRhIjogICI2NTc4NjE2ZDcwNmM2NTJlNzQ2NTczNzQiDQogICAgICAgICAgICAgICAgICAgIH0sDQogICAgICAgICAgICAgICAgICAgIHsNCiAgICAgICAgICAgIC",
  "AgICAgICAgICAgICJjb2RlIjogIDQyLA0KICAgICAgICAgICAgICAgICAgICAgICAgImRhdGEiOiAgImMwMDAwMjNjIg0KICAgICAgICAgICAgICAgICAgICB9DQogICAgICAgICAgICAgICAgXSwN",
  "CiAgICAibGVmdCI6ICBbDQogICAgICAgICAgICAgICAgIHsNCiAgICAgICAgICAgICAgICAgICAgICJjb2RlIjogIDQzLA0KICAgICAgICAgICAgICAgICAgICAgImxldmVsIjogICJzZXJ2ZXIiLA",
  "0KICAgICAgICAgICAgICAgICAgICAgInJlYXNvbiI6ICAiYmluYXJ5Ig0KICAgICAgICAgICAgICAgICB9DQogICAgICAgICAgICAgXQ0KfQ0K",
].join("");

const bytes = Uint8Array.from(atob(WINDOWS_POWERSHELL), (c) => c.charCodeAt(0));
const UNREAD = { problem: { kind: "unread" } };
const field = (name: string) => ({ problem: { kind: "field", field: name } });
const without = (name: string) => JSON.stringify(Object.fromEntries(Object.entries(CONTENT).filter(([key]) => key !== name)));

describe("the file of the script", () => {
  it.each([
    ["with a byte order mark", bytes],
    ["without one", bytes.slice(3)],
  ])("is read as Windows PowerShell 5.1 wrote it, %s", async (_, content) => {
    expect([...bytes.slice(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(await readMoveFile(new File([content], "tenko-prepare.json"))).toEqual({
      file: { ...CONTENT, name: "Kontoret & våning <2>", left: [{ code: 43, level: "server", reason: "binary" }] },
    });
  });

  // GuideStart.Tests.ps1 beside the script proves that the script writes this very file.
  it("is read as the script writes it, with each value as a person reads it", async () => {
    const fixture = readFileSync("../deploy/windows/move/tests/fixtures/tenko-prepare.json");
    const { file, problem } = await readMoveFile(new File([fixture], "tenko-prepare.json"));
    expect(problem).toBeUndefined();
    const { options, left, ...network } = file!;
    expect(network).toEqual({
      format: "tenko-dhcp-move/1",
      made: "2026-12-31T12:00:00Z",
      network: "192.0.2.0/24",
      name: "Office",
      pool: { first: "192.0.2.162", last: "192.0.2.219" },
      lease_secs: 1800,
    });
    const words = options.map(({ code, data }) => {
      const known = CATALOG.find((o) => o.code === code);
      return `${known?.name} (${code}): ${wordsOf(data, known?.kind)}`;
    });
    expect(words).toEqual([
      "routers (3): 192.0.2.1",
      "domain-name-servers (6): 192.0.2.5, 192.0.2.6",
      "domain-name (15): corp.example.test",
      "ntp-servers (42): 192.0.2.5",
      "time-offset (2): 0xfffff1f0",
      "interface-mtu (26): 1500",
      "netbios-node-type (46): 8",
    ]);
    expect(left.map(({ code, level, reason }) => `${code} ${level} ${reason}`)).toEqual([
      "6 server class",
      "51 scope class",
      "43 scope class",
      "43 scope binary",
      "119 scope unreadable",
      "121 scope binary",
      "66 reservation reservation",
    ]);
  });

  it("says the addresses of an option, and none when they are cut", () => {
    expect(addressesOf("c0000235c6336435")).toEqual(["192.0.2.53", "198.51.100.53"]);
    expect(addressesOf("c0000235c633")).toEqual([]);
  });

  it.each([
    ["ipv4_address", "c0000235c6336435", "192.0.2.53, 198.51.100.53"],
    ["ipv4_address", "c00002", "0xc00002"],
    ["classless_routes", "18c0000ac0000201" + "00cb007106" + "20c6336407c0000202", "192.0.10.0/24 via 192.0.2.1, 0.0.0.0/0 via 203.0.113.6, 198.51.100.7/32 via 192.0.2.2"],
    ["classless_routes", "18c0000ac00002", "0x18c0000ac00002"],
    ["classless_routes", "21c0000ac000c0000201", "0x21c0000ac000c0000201"],
    ["string", "76c3a572642e74657374", "v\u00e5rd.test"],
    // Not UTF-8, a line break, a mark that turns the text around, a byte order mark, an end that is no character.
    ["string", "e5", "0xe5"],
    ["string", "610a62", "0x610a62"],
    ["string", "61e280ae62", "0x61e280ae62"],
    ["string", "efbbbf61", "0xefbbbf61"],
    ["string", "6100", "0x6100"],
    ["u8", "08", "8"],
    ["u16", "05dc", "1500"],
    ["u32", "ffffffff", "4294967295"],
    ["u16", "05dc05dc", "0x05dc05dc"],
    ["fqdn", "076578616d706c6500", "0x076578616d706c6500"],
    ["bool", "01", "0x01"],
  ] as const)("says the value of an option of the kind %s: %s", (kind, data, words) => {
    expect(wordsOf(data, kind)).toBe(words);
  });
});

describe("P1: a file that is not read", () => {
  it.each(["pins.csv", "pins-preview (1).CSV"])("%s is for the import page", async (name) => {
    expect(await readMoveFile(moveFile({}, name))).toEqual({ problem: { kind: "list" } });
  });

  it.each([
    ["empty", ""],
    ["a text", "IN TENKO, BEFORE THE EVENING"],
    ["cut in the middle", JSON.stringify(CONTENT).slice(0, 200)],
    ["no object", "[]"],
    ["null", "null"],
    ["a hundred thousand lists deep and cut", "[".repeat(100_000)],
    ["a hundred thousand lists deep", "[".repeat(100_000) + "]".repeat(100_000)],
  ])("is refused: %s", async (_, content) => {
    expect(await readMoveFile(moveFile(content))).toEqual(UNREAD);
  });

  it("is refused in UTF-16, as Windows PowerShell writes with >", async () => {
    const text = JSON.stringify(CONTENT);
    const wide = new Uint8Array([0xff, 0xfe, ...[...text].flatMap((c) => [c.charCodeAt(0), 0])]);
    expect(await readMoveFile(new File([wide], "tenko-prepare.json"))).toEqual(UNREAD);
  });

  it("is refused in the ANSI of Windows, which would show another name", async () => {
    const [before, after] = JSON.stringify({ ...CONTENT, name: "?" }).split("?") as [string, string];
    expect(await readMoveFile(new File([before, new Uint8Array([0xe5]), after], "tenko-prepare.json"))).toEqual(UNREAD);
  });

  it("is refused by its size, before its content is read", async () => {
    const good = JSON.stringify(CONTENT);
    const full = moveFile(good.padEnd(256 * 1024, " "));
    expect((await readMoveFile(full)).file).toBeDefined();
    const large = moveFile(good.padEnd(256 * 1024 + 1, " "));
    const read = vi.spyOn(large, "arrayBuffer");
    expect(await readMoveFile(large)).toEqual(UNREAD);
    expect(read).not.toHaveBeenCalled();
  });

  it.each(Object.keys(CONTENT))("names the field %s when it is missing", async (name) => {
    expect(await readMoveFile(moveFile(without(name)))).toEqual(field(name));
  });

  it.each([
    ["format", { format: "tenko-dhcp-move/2" }],
    ["made", { made: "2026-12-31 18:00" }],
    ["made", { made: "2026-13-31T18:00:00Z" }],
    ["network", { network: "203.0.113.225/27" }],
    ["network", { network: "203.0.0.0/7" }],
    ["network", { network: "203.0.113.224/31" }],
    ["network", { network: "2001:db8::/64" }],
    ["network", { network: 5 }],
    ["name", { name: "Office\u202e" }],
    ["name", { name: "Office\nSecond line" }],
    ["name", { name: "x".repeat(65) }],
    ["pool", { pool: ["203.0.113.240", "203.0.113.250"] }],
    ["pool.first", { pool: { first: "203.0.113.999", last: "203.0.113.250" } }],
    ["pool.last", { pool: { first: "203.0.113.240" } }],
    ["pool.size", { pool: { ...CONTENT.pool, size: 11 } }],
    ["pool", { pool: { first: "203.0.113.240", last: "192.0.2.1" } }],
    ["pool", { pool: { first: "203.0.113.200", last: "203.0.113.250" } }],
    ["pool", { pool: { first: "203.0.113.250", last: "203.0.113.240" } }],
    ["lease_secs", { lease_secs: 59 }],
    ["lease_secs", { lease_secs: 31_536_001 }],
    ["lease_secs", { lease_secs: "28800" }],
    ["lease_secs", { lease_secs: 3600.5 }],
    ["options", { options: { code: 3, data: "cb0071e1" } }],
    ["options", { options: Array.from({ length: 65 }, (_, i) => ({ code: i + 100, data: "00" })) }],
    ["options", { options: [CONTENT.options[2], CONTENT.options[2]] }],
    ["options[0].code", { options: [{ code: 0, data: "00" }] }],
    ["options[0].code", { options: [{ code: 255, data: "00" }] }],
    ["options[1].data", { options: [CONTENT.options[0], { code: 15, data: "" }] }],
    ["options[0].data", { options: [{ code: 15, data: "abc" }] }],
    ["options[0].data", { options: [{ code: 15, data: "00".repeat(256) }] }],
    ["options[0].data", { options: [{ code: 3, data: "cb0071" }] }],
    ["options[0].name", { options: [{ code: 3, data: "cb0071e1", name: "Router" }] }],
    ["options[0]", { options: [null] }],
    ["left", { left: Array.from({ length: 257 }, () => ({ code: 43, level: "server", reason: "binary" })) }],
    ["left[0].level", { left: [{ code: 43, level: "toString", reason: "binary" }] }],
    ["left[0].reason", { left: [{ code: 43, level: "server", reason: "other" }] }],
    ["servers", { servers: ["one", "two"] }],
  ])("names the field %s of %j", async (name, change) => {
    expect(await readMoveFile(moveFile(change as Parameters<typeof moveFile>[0]))).toEqual(field(name));
  });

  it.each([
    ["the first address of the pool is the router", 3, "cb0071f0", "203.0.113.240"],
    ["the last address of the pool is the router", 3, "cb0071e1cb0071fa", "203.0.113.250"],
    ["a DNS server lies in the pool", 6, "c0000235cb0071f5", "203.0.113.245"],
  ])("is refused when a device could get the address of another: %s", async (_, code, data, address) => {
    expect(await readMoveFile(moveFile({ options: [{ code, data }] }))).toEqual({ problem: { kind: "taken", field: address } });
  });

  it("is read when the router stands beside the pool, and any other option names an address in it", async () => {
    expect((await readMoveFile(moveFile({ options: [{ code: 3, data: "cb0071efcb0071fb" }, { code: 42, data: "cb0071f5" }] }))).file).toBeDefined();
  });

  it("names an unknown field that hides behind the prototype, and no more of a long name than a line", async () => {
    expect(await readMoveFile(moveFile(JSON.stringify(CONTENT).replace("{", '{"__proto__":{},')))).toEqual(field("__proto__"));
    expect(await readMoveFile(moveFile({ ["y".repeat(5000)]: 1 } as never))).toEqual(field("y".repeat(64)));
  });
});
