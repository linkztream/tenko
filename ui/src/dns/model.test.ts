// The pure DNS helpers: names relative to a zone, the zone of a name, reverse names, the
// presentation form and the parsing of record data (with the round trip between them), the
// rows of the record grid, the zone predicates, the diff kind, list splitting and the access
// list entries.
import { describe, expect, it } from "vitest";
import type { AclEntry, RecordData, RecordDiff, RrSet } from "./api";
import {
  EDITABLE_TYPES,
  editText,
  MAX_TTL,
  aclEntryText,
  canonical,
  diffKind,
  inZone,
  isEditableType,
  isOwned,
  isReverse,
  ownerName,
  parseAclEntries,
  parseFields,
  parseRecord,
  parseRecords,
  parseTtl,
  recordRows,
  recordText,
  relativeName,
  reverseName,
  sameDiffs,
  sameRecord,
  splitList,
  targetName,
  validName,
  zoneFor,
} from "./model";

const ZONE = "example.test";

describe("canonical", () => {
  it("lowercases and drops the trailing dot", () => {
    expect(canonical("WWW.Example.Test.")).toBe("www.example.test");
    expect(canonical("  mail.example.test ")).toBe("mail.example.test");
  });
  it("keeps the root and the empty name", () => {
    expect(canonical(".")).toBe(".");
    expect(canonical("")).toBe("");
  });
});

describe("validName", () => {
  it("accepts ordinary, underscore and wildcard names", () => {
    expect(validName("www.example.test")).toBe(true);
    expect(validName("_ldap._tcp.example.test")).toBe(true);
    expect(validName("*.example.test")).toBe(true);
    expect(validName("1.2.0.192.in-addr.arpa")).toBe(true);
    expect(validName(".")).toBe(true);
  });
  it("refuses empty, malformed and over-long names", () => {
    expect(validName("")).toBe(false);
    expect(validName("a..b")).toBe(false);
    expect(validName("-a.example.test")).toBe(false);
    expect(validName("a b.example.test")).toBe(false);
    expect(validName("www.*.example.test")).toBe(false);
    expect(validName(`${"a".repeat(64)}.example.test`)).toBe(false);
    expect(validName(`${"a.".repeat(130)}test`)).toBe(false);
  });
});

describe("inZone", () => {
  it("takes the apex and the names below it", () => {
    expect(inZone("example.test", ZONE)).toBe(true);
    expect(inZone("www.example.test", ZONE)).toBe(true);
  });
  it("refuses a name that only shares the ending", () => {
    expect(inZone("badexample.test", ZONE)).toBe(false);
    expect(inZone("example.test.other", ZONE)).toBe(false);
  });
  it("takes every name in the root zone", () => {
    expect(inZone("anything.test", ".")).toBe(true);
  });
});

describe("ownerName", () => {
  it("makes @ and nothing the apex", () => {
    expect(ownerName("@", ZONE)).toBe(ZONE);
    expect(ownerName("", ZONE)).toBe(ZONE);
    expect(ownerName("  ", ZONE)).toBe(ZONE);
  });
  it("takes a trailing dot as absolute", () => {
    expect(ownerName("www.example.test.", ZONE)).toBe("www.example.test");
    expect(ownerName("other.test.", ZONE)).toBe("other.test");
  });
  it("keeps a name that already carries the zone suffix", () => {
    expect(ownerName("www.example.test", ZONE)).toBe("www.example.test");
    expect(ownerName("example.test", ZONE)).toBe(ZONE);
  });
  it("appends the zone to a relative name", () => {
    expect(ownerName("www", ZONE)).toBe("www.example.test");
    expect(ownerName("A.B", ZONE)).toBe("a.b.example.test");
    expect(ownerName("www", ".")).toBe("www");
  });
});

describe("targetName", () => {
  it("makes a single label relative to the zone", () => {
    expect(targetName("mail", ZONE)).toBe("mail.example.test");
    expect(targetName("mail", ".")).toBe("mail");
  });
  it("takes a dotted name as absolute", () => {
    expect(targetName("mail.other.test", ZONE)).toBe("mail.other.test");
    expect(targetName("Mail.Other.Test.", ZONE)).toBe("mail.other.test");
  });
  it("takes @ as the apex", () => {
    expect(targetName("@", ZONE)).toBe(ZONE);
  });
});

describe("relativeName", () => {
  it("shows the apex as @", () => {
    expect(relativeName(ZONE, ZONE)).toBe("@");
  });
  it("strips the zone suffix", () => {
    expect(relativeName("www.example.test", ZONE)).toBe("www");
    expect(relativeName("a.b.example.test", ZONE)).toBe("a.b");
  });
  it("leaves a name outside the zone", () => {
    expect(relativeName("www.other.test", ZONE)).toBe("www.other.test");
    expect(relativeName("www.test", ".")).toBe("www.test");
  });
});

describe("zoneFor", () => {
  const zones = [{ name: "example.test" }, { name: "lab.example.test" }, { name: "2.0.192.in-addr.arpa" }];
  it("picks the longest matching suffix", () => {
    expect(zoneFor("host.lab.example.test", zones)?.name).toBe("lab.example.test");
    expect(zoneFor("lab.example.test", zones)?.name).toBe("lab.example.test");
    expect(zoneFor("www.example.test", zones)?.name).toBe("example.test");
  });
  it("does not depend on the order of the zones", () => {
    expect(zoneFor("host.lab.example.test", [...zones].reverse())?.name).toBe("lab.example.test");
  });
  it("answers undefined when no zone matches", () => {
    expect(zoneFor("www.other.test", zones)).toBeUndefined();
    expect(zoneFor("www.example.test", [])).toBeUndefined();
  });
});

describe("reverseName", () => {
  it("reverses the octets of an IPv4 address", () => {
    expect(reverseName("192.0.2.11")).toBe("11.2.0.192.in-addr.arpa");
  });
  it("reverses the 32 nibbles of an IPv6 address", () => {
    const name = reverseName("2001:db8::1");
    const nibbles = "20010db8000000000000000000000001".split("").reverse().join(".");
    expect(name).toBe(`${nibbles}.ip6.arpa`);
    expect(name?.split(".").length).toBe(34);
  });
  it("answers undefined for an invalid address", () => {
    expect(reverseName("192.0.2.256")).toBeUndefined();
    expect(reverseName("not an address")).toBeUndefined();
    expect(reverseName("")).toBeUndefined();
  });
});

describe("recordText", () => {
  it("writes address and name data as they are", () => {
    expect(recordText({ type: "A", address: "192.0.2.1" })).toBe("192.0.2.1");
    expect(recordText({ type: "CNAME", target: "www.example.test" })).toBe("www.example.test");
    expect(recordText({ type: "NS", host: "ns1.example.test" })).toBe("ns1.example.test");
  });
  it("writes MX and SRV with their numbers", () => {
    expect(recordText({ type: "MX", preference: 10, exchange: "mail.example.test" })).toBe("10 mail.example.test");
    expect(recordText({ type: "SRV", priority: 0, weight: 100, port: 389, target: "nas.example.test" })).toBe(
      "0 100 389 nas.example.test",
    );
  });
  it("quotes TXT strings and escapes quotes and backslashes", () => {
    expect(recordText({ type: "TXT", strings: ["v=spf1 mx -all"] })).toBe('"v=spf1 mx -all"');
    expect(recordText({ type: "TXT", strings: ["a", "b"] })).toBe('"a" "b"');
    expect(recordText({ type: "TXT", strings: ['say "hi" \\ bye'] })).toBe('"say \\"hi\\" \\\\ bye"');
  });
  it("writes CAA with a quoted value", () => {
    expect(recordText({ type: "CAA", flags: 0, tag: "issue", value: "ca.example.test" })).toBe('0 issue "ca.example.test"');
  });
  it("writes SOA in its field order", () => {
    const soa: RecordData = {
      type: "SOA",
      mname: "ns1.example.test",
      rname: "hostmaster.example.test",
      serial: 2026101701,
      refresh: 3600,
      retry: 900,
      expire: 1209600,
      minimum: 300,
    };
    expect(recordText(soa)).toBe("ns1.example.test hostmaster.example.test 2026101701 3600 900 1209600 300");
  });
  it("writes HTTPS and SVCB data as SvcParams in key order, not as JSON", () => {
    // Given in the wrong order on purpose: alpn (1) h2, h3 and ipv4hint (4) 192.0.2.10.
    const https: RecordData = {
      type: "HTTPS",
      priority: 1,
      target: ".",
      params: [
        { key: 4, value: "c000020a" },
        { key: 1, value: "026832026833" },
      ],
    };
    expect(recordText(https)).toBe("1 . alpn=h2,h3 ipv4hint=192.0.2.10");
  });
  it("writes an alias record as its priority and target", () => {
    expect(recordText({ type: "SVCB", priority: 0, target: "svc.example.test", params: [] })).toBe("0 svc.example.test");
    expect(recordText({ type: "HTTPS", priority: 0, target: "www.example.test", params: [] })).toBe("0 www.example.test");
  });
});

describe("parseRecord", () => {
  it("parses A and AAAA and lowercases the IPv6 address", () => {
    expect(parseRecord("A", " 192.0.2.1 ", ZONE)).toEqual({ ok: true, data: { type: "A", address: "192.0.2.1" } });
    expect(parseRecord("AAAA", "2001:DB8::1", ZONE)).toEqual({ ok: true, data: { type: "AAAA", address: "2001:db8::1" } });
  });
  it("answers ipv4 and ipv6 for the wrong family or garbage", () => {
    expect(parseRecord("A", "2001:db8::1", ZONE)).toEqual({ ok: false, code: "ipv4" });
    expect(parseRecord("A", "192.0.2.300", ZONE)).toEqual({ ok: false, code: "ipv4" });
    expect(parseRecord("AAAA", "192.0.2.1", ZONE)).toEqual({ ok: false, code: "ipv6" });
    expect(parseRecord("AAAA", "nope", ZONE)).toEqual({ ok: false, code: "ipv6" });
  });
  it("parses CNAME, DNAME, PTR and NS targets, relative or absolute", () => {
    expect(parseRecord("CNAME", "www", ZONE)).toEqual({ ok: true, data: { type: "CNAME", target: "www.example.test" } });
    expect(parseRecord("DNAME", "other.test.", ZONE)).toEqual({ ok: true, data: { type: "DNAME", target: "other.test" } });
    expect(parseRecord("PTR", "nas.example.test", ZONE)).toEqual({ ok: true, data: { type: "PTR", target: "nas.example.test" } });
    expect(parseRecord("NS", "ns1", ZONE)).toEqual({ ok: true, data: { type: "NS", host: "ns1.example.test" } });
  });
  it("answers target for two words or a bad name", () => {
    expect(parseRecord("CNAME", "a b", ZONE)).toEqual({ ok: false, code: "target" });
    expect(parseRecord("NS", "bad!name", ZONE)).toEqual({ ok: false, code: "target" });
    expect(parseRecord("PTR", "a..b", ZONE)).toEqual({ ok: false, code: "target" });
  });
  it("parses MX and refuses a bad preference or shape with mx", () => {
    expect(parseRecord("MX", "10 mail", ZONE)).toEqual({
      ok: true,
      data: { type: "MX", preference: 10, exchange: "mail.example.test" },
    });
    expect(parseRecord("MX", "65536 mail", ZONE)).toEqual({ ok: false, code: "mx" });
    expect(parseRecord("MX", "-1 mail", ZONE)).toEqual({ ok: false, code: "mx" });
    expect(parseRecord("MX", "mail", ZONE)).toEqual({ ok: false, code: "mx" });
    expect(parseRecord("MX", "10 mail extra", ZONE)).toEqual({ ok: false, code: "mx" });
  });
  it("parses SRV and refuses a bad count or number with srv", () => {
    expect(parseRecord("SRV", "0 100 389 nas.example.test", ZONE)).toEqual({
      ok: true,
      data: { type: "SRV", priority: 0, weight: 100, port: 389, target: "nas.example.test" },
    });
    expect(parseRecord("SRV", "0 100 389", ZONE)).toEqual({ ok: false, code: "srv" });
    expect(parseRecord("SRV", "0 100 70000 nas", ZONE)).toEqual({ ok: false, code: "srv" });
    expect(parseRecord("SRV", "a 100 389 nas", ZONE)).toEqual({ ok: false, code: "srv" });
  });
  it("parses TXT quoted, several strings and unquoted", () => {
    expect(parseRecord("TXT", '"v=spf1 mx -all"', ZONE)).toEqual({ ok: true, data: { type: "TXT", strings: ["v=spf1 mx -all"] } });
    expect(parseRecord("TXT", '"a" "b"', ZONE)).toEqual({ ok: true, data: { type: "TXT", strings: ["a", "b"] } });
    expect(parseRecord("TXT", "plain text", ZONE)).toEqual({ ok: true, data: { type: "TXT", strings: ["plain text"] } });
  });
  it("answers txt for an unterminated or garbled quote", () => {
    expect(parseRecord("TXT", '"open', ZONE)).toEqual({ ok: false, code: "txt" });
    expect(parseRecord("TXT", '"a" b', ZONE)).toEqual({ ok: false, code: "txt" });
  });
  it("parses CAA and lowercases the tag", () => {
    expect(parseRecord("CAA", '0 ISSUE "ca.example.test"', ZONE)).toEqual({
      ok: true,
      data: { type: "CAA", flags: 0, tag: "issue", value: "ca.example.test" },
    });
  });
  it("answers caa for a bad flag, tag or value", () => {
    expect(parseRecord("CAA", '256 issue "ca.example.test"', ZONE)).toEqual({ ok: false, code: "caa" });
    expect(parseRecord("CAA", '0 is-sue "x"', ZONE)).toEqual({ ok: false, code: "caa" });
    expect(parseRecord("CAA", "0 issue", ZONE)).toEqual({ ok: false, code: "caa" });
    expect(parseRecord("CAA", '0 issue "a" "b"', ZONE)).toEqual({ ok: false, code: "caa" });
  });
  it("parses DS and gives the digest in lower case, as the API returns it", () => {
    const digest = "0123456789ABCDEF".repeat(4);
    expect(parseRecord("DS", `12345 13 2 ${digest}`, ZONE)).toEqual({
      ok: true,
      data: { type: "DS", key_tag: 12345, algorithm: 13, digest_type: 2, digest: digest.toLowerCase() },
    });
  });
  it("joins a DS digest printed with white space", () => {
    const parsed = parseRecord("DS", `12345 13 2 ${"AB".repeat(28)} \t${"CD".repeat(4)}`, ZONE);
    expect(parsed).toMatchObject({ ok: true, data: { digest: "ab".repeat(28) + "cd".repeat(4) } });
  });
  it.each([
    ["a key tag above 65535", `65536 13 2 ${"ab".repeat(32)}`, "key_tag", "range"],
    ["an algorithm above 255", `12345 256 2 ${"ab".repeat(32)}`, "algorithm", "range"],
    ["a digest type above 255", `12345 13 256 ${"ab".repeat(32)}`, "digest_type", "range"],
    ["an odd number of hex digits", "12345 13 3 abc", "digest", "hex"],
    ["a digest that is not hexadecimal", `12345 13 2 ${"xy".repeat(32)}`, "digest", "hex"],
    ["no digest", "12345 13 2", "digest", "hex"],
    ["a missing field", `12345 13 ${"ab".repeat(32)}`, "digest_type", "range"],
    ["the name and IN DS in front", `lab.example.test. IN DS 12345 13 2 ${"ab".repeat(32)}`, "key_tag", "range"],
  ])("names the bad field of a DS with %s", (_name, text, field, code) => {
    expect(parseRecord("DS", text, ZONE)).toMatchObject({ ok: false, field, code });
  });
  it("takes the largest key tag, algorithm and digest type", () => {
    expect(parseRecord("DS", "65535 255 255 ab", ZONE)).toMatchObject({ ok: true, data: { key_tag: 65535, algorithm: 255, digest_type: 255 } });
  });
  it.each([
    [1, 20],
    [2, 32],
    [4, 48],
  ])("asks for the whole digest of digest type %i: %i octets", (digestType, octets) => {
    const parse = (length: number) => parseRecord("DS", `12345 13 ${digestType} ${"ab".repeat(length)}`, ZONE);
    expect(parse(octets).ok).toBe(true);
    expect(parse(octets - 1)).toEqual({ ok: false, field: "digest", code: "hex_length", args: { count: 2 * octets, given: 2 * (octets - 1) } });
    expect(parse(octets + 1)).toEqual({ ok: false, field: "digest", code: "hex_length", args: { count: 2 * octets, given: 2 * (octets + 1) } });
  });
  it("answers empty for blank text and type for a type it does not edit", () => {
    expect(parseRecord("A", "   ", ZONE)).toEqual({ ok: false, code: "empty" });
    expect(parseRecord("SOA", "x", ZONE)).toEqual({ ok: false, code: "type" });
    expect(parseRecord("NAPTR", "x", ZONE)).toEqual({ ok: false, code: "type" });
  });
  it("answers the first bad field, in the order of the line, for a record with fields of its own", () => {
    expect(parseRecord("DS", "x 13 y abcd", ZONE)).toEqual({ ok: false, field: "key_tag", code: "range", args: { max: 65535 } });
    expect(parseRecord("TLSA", "3 1 1 abcd", ZONE)).toEqual({ ok: false, field: "data", code: "hex_length", args: { count: 64, given: 4 } });
    expect(parseRecord("SVCB", "1", ZONE)).toEqual({ ok: false, field: "target", code: "svc_target" });
    expect(parseRecord("HTTPS", "1 . color=blue", ZONE)).toEqual({ ok: false, field: "params", code: "svc_key", args: { param: "color" } });
  });
});

describe("round trip of recordText and parseRecord", () => {
  const samples: RecordData[] = [
    { type: "A", address: "192.0.2.1" },
    { type: "AAAA", address: "2001:db8::1" },
    { type: "CNAME", target: "www.example.test" },
    { type: "MX", preference: 10, exchange: "mail.example.test" },
    { type: "NS", host: "ns1.example.test" },
    { type: "PTR", target: "nas.example.test" },
    { type: "SRV", priority: 1, weight: 2, port: 3, target: "nas.example.test" },
    { type: "TXT", strings: ["v=spf1 mx -all"] },
    { type: "TXT", strings: ["one", 'two "quoted"', "back\\slash"] },
    { type: "CAA", flags: 128, tag: "issuewild", value: "ca.example.test" },
    { type: "DNAME", target: "other.example.test" },
    { type: "DS", key_tag: 12345, algorithm: 13, digest_type: 2, digest: "ab".repeat(32) },
    { type: "TLSA", usage: 3, selector: 1, matching_type: 1, data: "ab".repeat(32) },
    { type: "SVCB", priority: 0, target: "svc.example.test", params: [] },
    { type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "026832026833" }, { key: 3, value: "20fb" }] },
  ];
  it("covers every editable type", () => {
    expect(new Set(samples.map((s) => s.type))).toEqual(new Set(EDITABLE_TYPES));
  });
  it.each(samples.map((s, i) => [`${s.type} #${i}`, s] as const))("gives %s back", (_name, record) => {
    expect(parseRecord(record.type, recordText(record), ZONE)).toEqual({ ok: true, data: record });
  });
});

describe("what an editor opens with, saved as it is", () => {
  const texts = ["", "two  spaces", ' "quoted" ', "back\\\\slash", "\\195\\165\\010", "a;b", "\u00e5"];
  const names = ["lan", ".", "www.example.test", "_ldap._tcp.other.test", "*", "*.example.test"];
  const records: RecordData[] = [
    { type: "A", address: "192.0.2.1" },
    { type: "AAAA", address: "2001:db8::1" },
    { type: "AAAA", address: "::ffff:192.0.2.1" },
    { type: "DS", key_tag: 12345, algorithm: 13, digest_type: 2, digest: "ab".repeat(32) },
    { type: "DS", key_tag: 0, algorithm: 0, digest_type: 9, digest: "ab" },
    { type: "TLSA", usage: 255, selector: 0, matching_type: 0, data: "ab".repeat(700) },
    // Each key with a value of its own form, one that does not fit it, and a key without a name.
    { type: "SVCB", priority: 1, target: "lan", params: [{ key: 0, value: "00010003" }, { key: 1, value: "03612c620463205c64" }, { key: 2, value: "" }, { key: 3, value: "01bb" }] },
    { type: "SVCB", priority: 1, target: "lan", params: [{ key: 4, value: "c000020ac000020b" }, { key: 5, value: "000102" }, { key: 6, value: "20010db8000000000000000000000001" }, { key: 7, value: "2f647b3f646e737d" }, { key: 8, value: "" }] },
    { type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "0568" }, { key: 2, value: "00" }, { key: 3, value: "01" }, { key: 8, value: "22" }, { key: 65280, value: "005c22203b2c28e5" }, { key: 65535, value: "" }] },
    { type: "TXT", strings: texts },
    { type: "TXT", strings: ["k".repeat(255), "k".repeat(45)] },
    ...texts.map((text): RecordData => ({ type: "TXT", strings: [text] })),
    ...texts.map((value): RecordData => ({ type: "CAA", flags: 128, tag: "issue", value })),
    { type: "CAA", flags: 0, tag: "Issue", value: "ca.example.test" },
    ...names.flatMap((name): RecordData[] => [
      { type: "CNAME", target: name },
      { type: "DNAME", target: name },
      { type: "PTR", target: name },
      { type: "NS", host: name },
      { type: "MX", preference: 10, exchange: name },
      { type: "SRV", priority: 1, weight: 2, port: 3, target: name },
      { type: "SVCB", priority: 0, target: name, params: [] },
      { type: "HTTPS", priority: 1, target: name, params: [{ key: 1, value: "026832" }] },
    ]),
  ];

  it("covers every editable type", () => {
    expect(new Set(records.map((r) => r.type))).toEqual(new Set(EDITABLE_TYPES));
  });
  it.each(records.map((r, i) => [`${r.type} #${i}`, r] as const))("is the same record in every zone: %s", (_name, record) => {
    for (const zone of ["lan", "example.test", "."]) {
      expect(parseRecord(record.type, editText(record).trim(), zone, record)).toEqual({ ok: true, data: record });
    }
  });
  it("shows a target of one label without the dot", () => {
    expect(recordText({ type: "MX", preference: 10, exchange: "lan" })).toBe("10 lan");
  });
  it("takes another CAA tag in lower case", () => {
    const from: RecordData = { type: "CAA", flags: 0, tag: "Issue", value: "x" };
    expect(parseRecord("CAA", '0 IssueWild "x"', ZONE, from)).toEqual({ ok: true, data: { ...from, tag: "issuewild" } });
  });
});

describe("parseFields", () => {
  const params = (text: string) => {
    const parsed = parseFields("HTTPS", ["1", ".", text], ZONE);
    return parsed.ok ? (parsed.data as Extract<RecordData, { type: "HTTPS" }>).params : parsed.problems;
  };

  it("names every bad field at once", () => {
    expect(parseFields("DS", ["65536", "x", "", "abc"], ZONE)).toEqual({
      ok: false,
      problems: { key_tag: { code: "range", args: { max: 65535 } }, algorithm: { code: "range", args: { max: 255 } }, digest_type: { code: "range", args: { max: 255 } }, digest: { code: "hex" } },
    });
    expect(parseFields("SVCB", ["", "", "port"], ZONE)).toEqual({
      ok: false,
      problems: { priority: { code: "range", args: { max: 65535 } }, target: { code: "svc_target" }, params: { code: "svc_value", args: { param: "port" } } },
    });
  });

  // RFC 6698 section 2.1.3: 0 is the data itself, 1 is SHA-256 and 2 is SHA-512.
  it.each([
    ["1", 32],
    ["2", 64],
  ])("asks for the whole digest of matching type %s: %i octets", (type, octets) => {
    const parse = (length: number) => parseFields("TLSA", ["3", "1", type, "ab".repeat(length)], ZONE);
    expect(parse(octets).ok).toBe(true);
    for (const wrong of [octets - 1, octets + 1]) {
      expect(parse(wrong)).toEqual({ ok: false, problems: { data: { code: "hex_length", args: { count: 2 * octets, given: 2 * wrong } } } });
    }
  });
  it("takes a whole certificate of any length for matching type 0", () => {
    expect(parseFields("TLSA", ["3", "0", "0", "AB CD\nef"], ZONE)).toEqual({ ok: true, data: { type: "TLSA", usage: 3, selector: 0, matching_type: 0, data: "abcdef" } });
  });

  // The cases of `values_fit_their_keys` and `list_items_split_at_unescaped_commas` in
  // crates/tenko-dns/src/zone/zonefile/svcb.rs, and those of its reader of keys.
  it.each<[string, [number, string][]]>([
    ["", []],
    ["port=443 alpn=h2,h3", [[1, "026832026833"], [3, "01bb"]]],
    ['alpn="h2,h3"  ipv4hint="192.0.2.1,192.0.2.2"', [[1, "026832026833"], [4, "c0000201c0000202"]]],
    ["ALPN=h2 No-Default-ALPN", [[1, "026832"], [2, ""]]],
    ["mandatory=port,alpn alpn=h2 port=1", [[0, "00010003"], [1, "026832"], [3, "0001"]]],
    ["mandatory=key65000", [[0, "fde8"]]],
    [String.raw`alpn=a\\,b`, [[1, "03612c62"]]],
    ["ech=AQID", [[5, "010203"]]],
    ["ech=AQ==", [[5, "01"]]],
    ["ipv6hint=2001:db8::1", [[6, "20010db8000000000000000000000001"]]],
    ["dohpath=/q{?dns} ohttp", [[7, "2f717b3f646e737d"], [8, ""]]],
    [String.raw`key65000=\000a key1=\002h2`, [[1, "026832"], [65000, "0061"]]],
    ["key7 key2=", [[2, ""], [7, ""]]],
    [String.raw`key9="a;b" key10=a\;b`, [[9, "613b62"], [10, "613b62"]]],
  ])("reads %s", (text, expected) => {
    expect(params(text)).toEqual(expected.map(([key, value]) => ({ key, value })));
  });

  it.each([
    ["color=blue", "svc_key", "color"],
    ["key07=x", "svc_key", "key07"],
    ["key65536=x", "svc_key", "key65536"],
    ["=h2", "svc_key", "=h2"],
    ['alpn="h2', "svc_key", '"'],
    // The server reads the rest as a comment, and what stands in parentheses as more fields.
    ["alpn=h2;port=443", "svc_key", ";"],
    ["alpn=h2 ; port=443", "svc_key", ";"],
    ["alpn=h2(3)", "svc_key", "()"],
    ["port=1 key3=\\000\\002", "svc_twice", "key3"],
    ["port=65536", "svc_value", "port"],
    ["alpn", "svc_value", "alpn"],
    ["alpn=h2,", "svc_value", "alpn"],
    [`alpn=${"a".repeat(256)}`, "svc_value", "alpn"],
    ["mandatory=alpn,alpn", "svc_value", "mandatory"],
    ["mandatory=bogus", "svc_value", "mandatory"],
    ["no-default-alpn=x", "svc_value", "no-default-alpn"],
    ["ohttp=x", "svc_value", "ohttp"],
    ["ipv4hint=2001:db8::1", "svc_value", "ipv4hint"],
    ["ipv6hint=192.0.2.1", "svc_value", "ipv6hint"],
    ["ech=AQI", "svc_value", "ech"],
    ["dohpath=", "svc_value", "dohpath"],
    [String.raw`key9=\256`, "svc_value", "key9"],
    [String.raw`key9=\12`, "svc_value", "key9"],
  ])("refuses %s", (text, code, param) => {
    expect(params(text)).toEqual({ params: { code, args: { param } } });
  });
});

describe("sameDiffs", () => {
  const a = (address: string): RecordData => ({ type: "A", address });
  const set = (more: Partial<RrSet> = {}) => ({ scope: "default", name: "www.example.test", type: "A", ttl: 300, origin: "manual", records: [a("192.0.2.1"), a("192.0.2.2")], ...more }) as RrSet;
  const diff = (before: RrSet | null, after: RrSet | null, name = "www.example.test"): RecordDiff => ({ scope: "default", name, type: "A", before, after });
  const seen = [diff(set(), null), diff(null, set(), "one.example.test")];

  it.each<[string, RecordDiff[], boolean]>([
    ["the same in another order", [diff(null, set({ records: [a("192.0.2.2"), a("192.0.2.1")] }), "one.example.test"), diff(set(), null)], true],
    ["another TTL", [diff(set({ ttl: 60 }), null), diff(null, set(), "one.example.test")], false],
    ["another record", [diff(set(), null), diff(null, set({ records: [a("192.0.2.1"), a("192.0.2.3")] }), "one.example.test")], false],
    ["another origin", [diff(set({ origin: "ipam" }), null), diff(null, set(), "one.example.test")], false],
    ["an RRset that is there now and was not", [diff(set(), null), diff(set(), set(), "one.example.test")], false],
    ["another owner", [diff(set(), null), diff(null, set(), "two.example.test")], false],
    ["one RRset less", [diff(set(), null)], false],
  ])("%s", (_name, written, same) => {
    expect(sameDiffs(seen, written)).toBe(same);
  });
});

describe("isEditableType", () => {
  it("knows the editor types", () => {
    expect(isEditableType("MX")).toBe(true);
    expect(isEditableType("SOA")).toBe(false);
    expect(isEditableType("mx")).toBe(false);
  });
});

describe("parseRecords", () => {
  it("parses one record per line and skips blank lines", () => {
    const parsed = parseRecords("A", "192.0.2.1\n\n  \n192.0.2.2\n", ZONE);
    expect(parsed).toEqual({
      ok: true,
      records: [
        { type: "A", address: "192.0.2.1" },
        { type: "A", address: "192.0.2.2" },
      ],
    });
  });
  it("answers the code and line number of the first bad line", () => {
    expect(parseRecords("A", "192.0.2.1\n\nnope\n192.0.2.x", ZONE)).toEqual({ ok: false, code: "ipv4", line: 3 });
  });
  it("answers empty for no input", () => {
    expect(parseRecords("A", "", ZONE)).toEqual({ ok: false, code: "empty", line: 1 });
    expect(parseRecords("A", "\n \n", ZONE)).toEqual({ ok: false, code: "empty", line: 1 });
  });
});

describe("parseTtl", () => {
  it("accepts whole seconds within the bounds", () => {
    expect(parseTtl("0")).toBe(0);
    expect(parseTtl(" 300 ")).toBe(300);
    expect(parseTtl("2147483647")).toBe(MAX_TTL);
  });
  it("refuses out of range, negative, decimal and non-numeric text", () => {
    expect(parseTtl("2147483648")).toBeNull();
    expect(parseTtl("-1")).toBeNull();
    expect(parseTtl("1.5")).toBeNull();
    expect(parseTtl("")).toBeNull();
    expect(parseTtl("1h")).toBeNull();
  });
});

describe("recordRows", () => {
  const stamp = { at: "2026-10-17T12:00:00.000Z", by: { kind: "system", component: "api" } };
  const set = (name: string, type: string, records: RecordData[]): RrSet =>
    ({ scope: "default", name, type, ttl: 300, records, origin: "manual", key: null, updated: stamp }) as unknown as RrSet;
  const a = (address: string): RecordData => ({ type: "A", address });

  it("makes one row per record and marks only the first of a set", () => {
    const rows = recordRows([
      set("www.example.test", "A", [a("192.0.2.1"), a("192.0.2.2")]),
      set("mail.example.test", "A", [a("192.0.2.3")]),
    ]);
    expect(rows.map((r) => [r.index, r.first])).toEqual([
      [0, true],
      [1, false],
      [0, true],
    ]);
    expect(rows[1]?.record).toEqual(a("192.0.2.2"));
  });
  it("gives unique ids, also for sets with the same owner", () => {
    const rows = recordRows([
      set("www.example.test", "A", [a("192.0.2.1"), a("192.0.2.2")]),
      set("www.example.test", "AAAA", [{ type: "AAAA", address: "2001:db8::1" }]),
    ]);
    expect(new Set(rows.map((r) => r.id)).size).toBe(3);
  });
  it("gives no row for an empty set", () => {
    expect(recordRows([set("www.example.test", "A", [])])).toEqual([]);
    expect(recordRows([])).toEqual([]);
  });
});

describe("zone predicates", () => {
  it("owns only manual sets", () => {
    expect(isOwned("manual")).toBe(true);
    expect(isOwned("ipam")).toBe(false);
    expect(isOwned("dhcp")).toBe(false);
  });
  it("tells a reverse zone by name or by its IPAM prefix", () => {
    expect(isReverse({ name: "2.0.192.in-addr.arpa", reverse_of: null })).toBe(true);
    expect(isReverse({ name: "8.b.d.0.1.0.0.2.ip6.arpa", reverse_of: null })).toBe(true);
    expect(isReverse({ name: "example.test", reverse_of: "0190d1c2-0000-7000-8000-0000000a0001" })).toBe(true);
    expect(isReverse({ name: "example.test", reverse_of: null })).toBe(false);
  });
});

describe("diffKind", () => {
  it("tells add, change and delete", () => {
    expect(diffKind({ before: null, after: {} })).toBe("add");
    expect(diffKind({ after: {} })).toBe("add");
    expect(diffKind({ before: {}, after: null })).toBe("delete");
    expect(diffKind({ before: {}, after: {} })).toBe("change");
  });
});

describe("splitList", () => {
  it("splits on commas, spaces and new lines and drops empties", () => {
    expect(splitList("a, b  c\nd,,\n e ")).toEqual(["a", "b", "c", "d", "e"]);
    expect(splitList("")).toEqual([]);
    expect(splitList(" , \n")).toEqual([]);
  });
});

describe("aclEntryText", () => {
  it("writes each kind and the deny mark", () => {
    expect(aclEntryText({ kind: "prefix", prefix: "192.0.2.0/24" })).toBe("192.0.2.0/24");
    expect(aclEntryText({ kind: "prefix", prefix: "198.51.100.0/24", deny: true })).toBe("!198.51.100.0/24");
    expect(aclEntryText({ kind: "key", name: "xfr.example.test" })).toBe("key xfr.example.test");
    expect(aclEntryText({ kind: "key", name: "xfr.example.test", deny: true })).toBe("!key xfr.example.test");
    expect(aclEntryText({ kind: "any" })).toBe("any");
    expect(aclEntryText({ kind: "any", deny: true })).toBe("!any");
    // WP13.0: the Kerberos entry of secure updates.
    expect(aclEntryText({ kind: "kerberos", realm: "CORP.EXAMPLE.TEST" })).toBe("kerberos CORP.EXAMPLE.TEST");
    expect(aclEntryText({ kind: "kerberos", realm: "CORP.EXAMPLE.TEST", principal: "*$", from: "192.0.2.0/24", deny: true })).toBe(
      "!kerberos CORP.EXAMPLE.TEST principal *$ from 192.0.2.0/24",
    );
  });
});

describe("parseAclEntries", () => {
  it("parses prefixes, denies, keys and any", () => {
    const text = "192.0.2.0/24\n! 198.51.100.0/24\nkey XFR.example.test\n!key lab.example.test\nANY\n!any\n2001:DB8::/32";
    const expected: AclEntry[] = [
      { kind: "prefix", prefix: "192.0.2.0/24" },
      { kind: "prefix", prefix: "198.51.100.0/24", deny: true },
      { kind: "key", name: "xfr.example.test" },
      { kind: "key", name: "lab.example.test", deny: true },
      { kind: "any" },
      { kind: "any", deny: true },
      { kind: "prefix", prefix: "2001:db8::/32" },
    ];
    expect(parseAclEntries(text)).toEqual({ ok: true, entries: expected });
  });
  it("round trips through aclEntryText", () => {
    const entries: AclEntry[] = [
      { kind: "prefix", prefix: "203.0.113.0/24", deny: true },
      { kind: "key", name: "xfr.example.test" },
      { kind: "any" },
      { kind: "kerberos", realm: "CORP.EXAMPLE.TEST" },
      { kind: "kerberos", realm: "CORP.EXAMPLE.TEST", principal: "dc*$", from: "192.0.2.0/24", deny: true },
    ];
    expect(parseAclEntries(entries.map(aclEntryText).join("\n"))).toEqual({ ok: true, entries });
  });
  // WP13.0: the Kerberos entry.
  it("parses a kerberos entry with its realm folded to upper case and refuses a bad one", () => {
    expect(parseAclEntries("kerberos corp.example.test")).toEqual({ ok: true, entries: [{ kind: "kerberos", realm: "CORP.EXAMPLE.TEST" }] });
    expect(parseAclEntries("!KERBEROS corp.example.test from 192.0.2.0/24 principal *$")).toEqual({
      ok: true,
      entries: [{ kind: "kerberos", realm: "CORP.EXAMPLE.TEST", principal: "*$", from: "192.0.2.0/24", deny: true }],
    });
    expect(parseAclEntries("kerberos")).toEqual({ ok: false, line: 1 });
    expect(parseAclEntries("kerberos a@b")).toEqual({ ok: false, line: 1 });
    expect(parseAclEntries("kerberos CORP.EXAMPLE.TEST from not-a-prefix")).toEqual({ ok: false, line: 1 });
    expect(parseAclEntries("kerberos CORP.EXAMPLE.TEST principal a@b")).toEqual({ ok: false, line: 1 });
    expect(parseAclEntries("kerberos CORP.EXAMPLE.TEST from 192.0.2.1")).toEqual({
      ok: true,
      entries: [{ kind: "kerberos", realm: "CORP.EXAMPLE.TEST", from: "192.0.2.1/32" }],
    });
  });
  it("skips blank lines and accepts empty input", () => {
    expect(parseAclEntries("")).toEqual({ ok: true, entries: [] });
    expect(parseAclEntries("\n\n192.0.2.1\n")).toEqual({ ok: true, entries: [{ kind: "prefix", prefix: "192.0.2.1/32" }] });
    expect(parseAclEntries("2001:DB8::1")).toEqual({ ok: true, entries: [{ kind: "prefix", prefix: "2001:db8::1/128" }] });
  });
  it("answers the number of the first bad line", () => {
    expect(parseAclEntries("192.0.2.0/24\n\nnot an entry\nalso bad")).toEqual({ ok: false, line: 3 });
    expect(parseAclEntries("key")).toEqual({ ok: false, line: 1 });
    expect(parseAclEntries("192.0.2.0/33")).toEqual({ ok: false, line: 1 });
  });
});

// The server compares the wire form (crates/tenko-core/src/dns/rdata.rs: `write_wire`, `split_txt`, `TextBytes`).
describe("sameRecord", () => {
  const txt = (...strings: string[]): RecordData => ({ type: "TXT", strings });
  const caa = (value: string): RecordData => ({ type: "CAA", flags: 0, tag: "issue", value });
  it.each<[string, RecordData, RecordData]>([
    ["an address in another spelling", { type: "AAAA", address: "2001:db8::10" }, { type: "AAAA", address: "2001:db8:0:0::10" }],
    ["a string of more than 255 octets and its parts", txt("k".repeat(300)), txt("k".repeat(255), "k".repeat(45))],
    ["a cut that does not divide a character", txt("\u00e5".repeat(200)), txt("\u00e5".repeat(127), "\u00e5".repeat(73))],
    ["an octet by its number", txt("a\\059b\\\\"), txt("a;b\\\\")],
    ["a control character", txt("a\tb"), txt("a\\009b")],
    ["the value of a CAA", caa("ca.example.test\\; x"), caa("ca.example.test; x")],
  ])("knows %s", (_, one, other) => {
    expect(sameRecord(one, other)).toBe(true);
    expect(sameRecord(other, one)).toBe(true);
  });
  it.each<[string, RecordData, RecordData]>([
    ["strings cut differently", txt("ab", "c"), txt("abc")],
    ["an empty string more", txt("ab", ""), txt("ab")],
    ["a long string cut elsewhere", txt("k".repeat(300)), txt("k".repeat(45), "k".repeat(255))],
    ["a backslash", txt("a\\\\b"), txt("ab")],
    ["the case of a text", txt("A"), txt("a")],
    ["another type", { type: "CNAME", target: "www.example.test" }, { type: "DNAME", target: "www.example.test" }],
  ])("tells apart %s", (_, one, other) => {
    expect(sameRecord(one, other)).toBe(false);
  });
});
