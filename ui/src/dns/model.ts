// Pure helpers of the DNS area: names relative to a zone, the zone of a name by the longest
// suffix, reverse names of addresses, the presentation form of record data and its parsing
// for the editors, and the local checks a form makes before the server decides. No DOM, no
// i18n: errors are short codes that the views translate (`dns.check.<code>`).
import { normalizeIp, parseCidr, parseIp } from "../ipam/ip";
import { svcbText, svcKey, type SvcRecord } from "./svcb";
import type { AclEntry, Origin, RecordData, RecordDiff, RrSet, Zone, ZoneKind } from "./types";

/** The largest TTL (RFC 2181: 2^31 - 1 seconds). */
export const MAX_TTL = 2_147_483_647;

/** The types the record editors write; others are shown and deleted but not edited as text. */
export const EDITABLE_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT", "CAA", "DNAME", "DS", "TLSA", "SVCB", "HTTPS"] as const;
export type EditableType = (typeof EDITABLE_TYPES)[number];

/** The types for which a Windows DNS server that copies a zone refuses the whole zone (docs/dns.md, section 10.3). */
export const WINDOWS_REFUSES: readonly string[] = ["SVCB", "HTTPS", "CAA"];

/** The types that a form takes field by field, in the order of their zone file form. The last field takes what is left of a line. */
export const DATA_FIELDS = {
  DS: ["key_tag", "algorithm", "digest_type", "digest"],
  TLSA: ["usage", "selector", "matching_type", "data"],
  SVCB: ["priority", "target", "params"],
  HTTPS: ["priority", "target", "params"],
} as const;
export type FieldType = keyof typeof DATA_FIELDS;
export type DataField = (typeof DATA_FIELDS)[FieldType][number];

export function hasFields(type: string): type is FieldType {
  return Object.hasOwn(DATA_FIELDS, type);
}

export function isEditableType(type: string): type is EditableType {
  return (EDITABLE_TYPES as readonly string[]).includes(type);
}

/** Codes of the local checks; the views show `dns.check.<code>`. */
export type CheckCode =
  | "name"
  | "outside"
  | "ttl"
  | "ipv4"
  | "ipv6"
  | "target"
  | "number"
  | "srv"
  | "mx"
  | "caa"
  | "txt"
  | "empty"
  | "type";

/** What is wrong with one field of `DATA_FIELDS`; the views show `dns.check.<code>` with the arguments. */
export interface FieldProblem {
  code: "range" | "hex" | "hex_length" | "svc_target" | "svc_key" | "svc_twice" | "svc_value";
  args?: Record<string, string | number>;
}

// ---------------------------------------------------------------------------------
// Names

const LABEL = /^(\*|[a-z0-9_](?:[a-z0-9_/-]{0,61}[a-z0-9_])?)$/;

/** Canonical form: lowercase, no trailing dot, `.` stays the root. */
export function canonical(name: string): string {
  const n = name.trim().toLowerCase();
  if (n === "." || n === "") return n;
  return n.endsWith(".") ? n.slice(0, -1) : n;
}

/** Whether a canonical name is well formed (labels of letters, digits, `-`, `_`, `/`, a leftmost `*`). */
export function validName(name: string): boolean {
  if (name === ".") return true;
  if (name === "" || name.length > 253) return false;
  const labels = name.split(".");
  return labels.every((label, i) => LABEL.test(label) && (label !== "*" || i === 0));
}

/** Whether `name` is the zone apex or below it. */
export function inZone(name: string, zone: string): boolean {
  return zone === "." || name === zone || name.endsWith(`.${zone}`);
}

/**
 * The owner name a person typed, made absolute: `@` or nothing is the apex, a trailing dot or
 * the zone's own suffix makes it absolute, anything else is relative to the zone.
 */
export function ownerName(typed: string, zone: string): string {
  const raw = typed.trim().toLowerCase();
  if (raw === "" || raw === "@") return zone;
  if (raw.endsWith(".")) return canonical(raw);
  if (inZone(raw, zone)) return raw;
  return zone === "." ? raw : `${raw}.${zone}`;
}

/**
 * A name in record data: a trailing dot or a dot inside makes it absolute; a single label is
 * relative to the zone (`mail` in `example.test` is `mail.example.test`), `@` the apex.
 */
export function targetName(typed: string, zone: string): string {
  const raw = typed.trim().toLowerCase();
  if (raw === "@") return zone;
  if (raw.endsWith(".") || raw.includes(".")) return canonical(raw);
  return zone === "." ? raw : `${raw}.${zone}`;
}

/** A name as `targetName` reads it back: a dot ends a single label, which is else relative to the zone. */
export function absoluteName(name: string): string {
  return name.includes(".") ? name : `${name}.`;
}

/** The owner relative to its zone: `@` for the apex. */
export function relativeName(name: string, zone: string): string {
  if (name === zone) return "@";
  if (zone !== "." && name.endsWith(`.${zone}`)) return name.slice(0, -zone.length - 1);
  return name;
}

/** The zone of a name: the one with the longest matching suffix, or undefined. */
export function zoneFor<T extends Pick<Zone, "name">>(name: string, zones: readonly T[]): T | undefined {
  let best: T | undefined;
  for (const zone of zones) {
    if (!inZone(name, zone.name)) continue;
    if (!best || zone.name.length > best.name.length) best = zone;
  }
  return best;
}

/** The PTR owner of an address (`11.2.0.192.in-addr.arpa`, the 32 nibbles of `ip6.arpa`). */
export function reverseName(ip: string): string | undefined {
  const parsed = parseIp(ip);
  if (!parsed) return undefined;
  if (parsed.version === 4) {
    const octets = [24n, 16n, 8n, 0n].map((shift) => String((parsed.value >> shift) & 0xffn));
    return `${octets.reverse().join(".")}.in-addr.arpa`;
  }
  const hex = parsed.value.toString(16).padStart(32, "0");
  return `${[...hex].reverse().join(".")}.ip6.arpa`;
}

// ---------------------------------------------------------------------------------
// Record data

function quote(text: string): string {
  return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** The data of one record in zone file form (`10 mail.example.test`, `"v=spf1 -all"`). */
export function recordText(r: RecordData): string {
  switch (r.type) {
    case "A":
    case "AAAA":
      return r.address;
    case "CNAME":
    case "DNAME":
    case "PTR":
      return r.target;
    case "NS":
      return r.host;
    case "MX":
      return `${r.preference} ${r.exchange}`;
    case "SRV":
      return `${r.priority} ${r.weight} ${r.port} ${r.target}`;
    case "TXT":
      return r.strings.map(quote).join(" ");
    case "CAA":
      return `${r.flags} ${r.tag} ${quote(r.value)}`;
    case "SOA":
      return `${r.mname} ${r.rname} ${r.serial} ${r.refresh} ${r.retry} ${r.expire} ${r.minimum}`;
    case "DS":
      return `${r.key_tag} ${r.algorithm} ${r.digest_type} ${r.digest}`;
    case "DNSKEY":
      return `${r.flags} ${r.protocol} ${r.algorithm} ${r.public_key}`;
    case "TLSA":
      return `${r.usage} ${r.selector} ${r.matching_type} ${r.data}`;
    case "SVCB":
    case "HTTPS":
      return svcbText(r);
    case "NSEC":
      return `${r.next} ${r.types.join(" ")}`;
    case "NSEC3":
      return `${r.hash_algorithm} ${r.flags} ${r.iterations} ${r.salt || "-"} ${r.next_hashed} ${r.types.join(" ")}`;
    case "NSEC3PARAM":
      return `${r.hash_algorithm} ${r.flags} ${r.iterations} ${r.salt || "-"}`;
    case "RRSIG":
      return `${r.type_covered} ${r.algorithm} ${r.labels} ${r.original_ttl} ${r.expiration} ${r.inception} ${r.key_tag} ${r.signer} ${r.signature}`;
    case "unknown":
      return `\\# ${r.data.length / 2} ${r.data}`;
  }
}

/** The data of a record as an editor opens with it: `parseRecord` reads the same record from it. */
export function editText(r: RecordData): string {
  if ("target" in r) return recordText({ ...r, target: absoluteName(r.target) });
  if ("exchange" in r) return recordText({ ...r, exchange: absoluteName(r.exchange) });
  if ("host" in r) return recordText({ ...r, host: absoluteName(r.host) });
  return recordText(r);
}

/** The quoted strings of TXT data; text without quotes is one string. */
function parseStrings(text: string): string[] | null {
  const t = text.trim();
  if (t === "") return null;
  if (!t.startsWith('"')) return [t];
  const out: string[] = [];
  let i = 0;
  while (i < t.length) {
    while (t[i] === " " || t[i] === "\t") i += 1;
    if (i >= t.length) break;
    if (t[i] !== '"') return null;
    i += 1;
    let s = "";
    for (;;) {
      if (i >= t.length) return null;
      const c = t[i] as string;
      if (c === "\\" && i + 1 < t.length) {
        s += t[i + 1];
        i += 2;
      } else if (c === '"') {
        i += 1;
        break;
      } else {
        s += c;
        i += 1;
      }
    }
    out.push(s);
  }
  return out;
}

function uint(text: string | undefined, max: number): number | null {
  if (text === undefined || !/^\d+$/.test(text)) return null;
  const n = Number(text);
  return n <= max ? n : null;
}

/**
 * The octets of a whole digest by its type: SHA-1, SHA-256 and SHA-384 of a DS (RFC 4034, 4509 and
 * 6605), SHA-256 and SHA-512 of a TLSA (RFC 6698). The server stores a cut one: the child zone of
 * such a DS then fails at every validating resolver, and such a TLSA matches no certificate.
 */
const DS_OCTETS: Record<number, number> = { 1: 20, 2: 32, 4: 48 };
const TLSA_OCTETS: Record<number, number> = { 1: 32, 2: 64 };

/** The record, or what is wrong: with the text as a whole, or with one field of `DATA_FIELDS`. */
export type Parsed = { ok: true; data: RecordData } | { ok: false; code: CheckCode } | ({ ok: false; field: DataField } & FieldProblem);

const bad = (code: CheckCode): Parsed => ({ ok: false, code });

function target(typed: string | undefined, zone: string): string | null {
  if (!typed) return null;
  const name = targetName(typed, zone);
  return validName(name) ? name : null;
}

/**
 * Parses the data of one record of `type` from its zone file form. `from` is the record that the
 * text was before the person changed it: a CAA tag, which is read in lower case, keeps its case there.
 */
export function parseRecord(type: string, text: string, zone: string, from?: RecordData): Parsed {
  const t = text.trim();
  if (t === "") return bad("empty");
  const parts = t.split(/\s+/);
  switch (type) {
    case "A": {
      const ip = parseIp(t);
      return ip?.version === 4 && !t.includes(":") ? { ok: true, data: { type: "A", address: t } } : bad("ipv4");
    }
    case "AAAA": {
      const ip = parseIp(t);
      return ip?.version === 6 ? { ok: true, data: { type: "AAAA", address: t.toLowerCase() } } : bad("ipv6");
    }
    case "CNAME":
    case "DNAME":
    case "PTR": {
      const name = parts.length === 1 ? target(parts[0], zone) : null;
      return name ? { ok: true, data: { type, target: name } } : bad("target");
    }
    case "NS": {
      const name = parts.length === 1 ? target(parts[0], zone) : null;
      return name ? { ok: true, data: { type: "NS", host: name } } : bad("target");
    }
    case "MX": {
      const preference = uint(parts[0], 65535);
      const exchange = parts.length === 2 ? target(parts[1], zone) : null;
      return preference !== null && exchange ? { ok: true, data: { type: "MX", preference, exchange } } : bad("mx");
    }
    case "SRV": {
      const [p, w, port] = [uint(parts[0], 65535), uint(parts[1], 65535), uint(parts[2], 65535)];
      const name = parts.length === 4 ? target(parts[3], zone) : null;
      return p !== null && w !== null && port !== null && name
        ? { ok: true, data: { type: "SRV", priority: p, weight: w, port, target: name } }
        : bad("srv");
    }
    case "TXT": {
      const strings = parseStrings(t);
      return strings ? { ok: true, data: { type: "TXT", strings } } : bad("txt");
    }
    case "CAA": {
      const flags = uint(parts[0], 255);
      const tag = parts[1]?.toLowerCase();
      const value = parseStrings(t.replace(/^\S+\s+\S+/, ""));
      return flags !== null && tag && /^[a-z0-9]+$/.test(tag) && value?.length === 1
        ? { ok: true, data: { type: "CAA", flags, tag: from?.type === "CAA" && from.tag.toLowerCase() === tag ? from.tag : tag, value: value[0] ?? "" } }
        : bad("caa");
    }
    case "DS":
    case "TLSA":
    case "SVCB":
    case "HTTPS": {
      const parsed = parseFields(type, splitFields(type, t), zone);
      if (parsed.ok) return parsed;
      const [[field, problem]] = Object.entries(parsed.problems) as [[DataField, FieldProblem]];
      return { ok: false, field, ...problem };
    }
    default:
      return bad("type");
  }
}

/** A record of `type` in its zone file form as the texts of its fields, "" for each one that is missing. */
export function splitFields(type: FieldType, text: string): string[] {
  const { length } = DATA_FIELDS[type];
  return (new RegExp(`^${"(\\S*)\\s*".repeat(length - 1)}(.*)$`, "s").exec(text.trim()) ?? []).slice(1);
}

/** The record of the texts of its fields (`DATA_FIELDS`), or what is wrong with each bad one, in their order. */
export function parseFields(
  type: FieldType,
  texts: readonly string[],
  zone: string,
): { ok: true; data: RecordData } | { ok: false; problems: Partial<Record<DataField, FieldProblem>> } {
  const problems: Partial<Record<DataField, FieldProblem>> = {};
  const [a = "", b = "", c = "", d = ""] = texts.map((text) => text.trim());
  const number = (field: DataField, text: string, max: number): number => {
    const n = uint(text, max);
    if (n === null) problems[field] = { code: "range", args: { max } };
    return n ?? 0;
  };
  const hex = (field: DataField, text: string, octets: number | undefined): string => {
    const digits = text.replace(/\s+/g, "").toLowerCase();
    if (!/^([0-9a-f]{2})+$/.test(digits)) problems[field] = { code: "hex" };
    else if (octets !== undefined && digits.length !== 2 * octets) problems[field] = { code: "hex_length", args: { count: 2 * octets, given: digits.length } };
    return digits;
  };
  let data: RecordData;
  if (type === "DS") {
    data = {
      type,
      key_tag: number("key_tag", a, 65535),
      algorithm: number("algorithm", b, 255),
      digest_type: number("digest_type", c, 255),
      digest: hex("digest", d, DS_OCTETS[Number(c)]),
    };
  } else if (type === "TLSA") {
    data = {
      type,
      usage: number("usage", a, 255),
      selector: number("selector", b, 255),
      matching_type: number("matching_type", c, 255),
      data: hex("data", d, TLSA_OCTETS[Number(c)]),
    };
  } else {
    const priority = number("priority", a, 65535);
    const name = target(b, zone);
    if (name === null) problems.target = { code: "svc_target" };
    const params = parseSvcParams(c);
    if (!Array.isArray(params)) problems.params = params;
    data = { type, priority, target: name ?? "", params: Array.isArray(params) ? params : [] };
  }
  return Object.keys(problems).length > 0 ? { ok: false, problems } : { ok: true, data };
}

// The parameters of an SVCB or HTTPS record, read by the rules of the server's zone file reader
// (crates/tenko-dns/src/zone/zonefile/svcb.rs). `svcbText` writes them. A value is worked on as a
// string with one character for each octet, and is hexadecimal in the record.

const octetHex = (octets: string): string => [...octets].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
const u16Hex = (n: number): string => n.toString(16).padStart(4, "0");

/** The items of a comma-separated list, where a backslash keeps the next character in its item; null when one is empty. */
function listItems(text: string): string[] | null {
  if (!/^(?:[^\\,]|\\.)+(?:,(?:[^\\,]|\\.)+)*$/s.test(text)) return null;
  return (text.match(/(?:[^\\,]|\\.)+/gs) ?? []).map((item) => item.replace(/\\(.)/gs, "$1"));
}

/** The value of a key with a name in wire form (RFC 9460 section 7, RFC 9461, RFC 9540); null when it does not fit the key. */
function svcValue(key: number, value: string): string | null {
  const each = (wire: (item: string) => string | null): string | null => {
    const items = listItems(value)?.map(wire);
    return items && !items.includes(null) ? items.join("") : null;
  };
  switch (key) {
    case 0: {
      const keys = (listItems(value) ?? [""]).map((name) => svcKey(name) ?? -1).sort((x, y) => x - y);
      return keys[0] === -1 || new Set(keys).size < keys.length ? null : keys.map(u16Hex).join("");
    }
    case 1:
      return each((id) => (id.length <= 255 ? octetHex(String.fromCharCode(id.length) + id) : null));
    case 3: {
      const port = uint(value, 65535);
      return port === null ? null : u16Hex(port);
    }
    case 4:
    case 6:
      return each((item) => {
        const ip = parseIp(item);
        return ip?.version === key ? ip.value.toString(16).padStart(key === 4 ? 8 : 32, "0") : null;
      });
    case 5:
      return /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}(?:==|[A-Za-z0-9+/][A-Za-z0-9+/=]))$/.test(value) ? octetHex(atob(value)) : null;
    case 7:
      return value === "" ? null : octetHex(value);
    default:
      return value === "" ? "" : null;
  }
}

/**
 * The parameters in key order, or what is wrong with the first bad one. A semicolon and a parenthesis stand
 * in quotes or after a backslash: a zone file has them for a comment and for a record of several lines.
 */
function parseSvcParams(text: string): SvcRecord["params"] | FieldProblem {
  const word = /(?:[^\s"\\;()]|\\.|"(?:[^"\\]|\\.)*")+/gs;
  const open = text.replace(word, "").trim();
  if (open !== "") return { code: "svc_key", args: { param: open } };
  const params: SvcRecord["params"] = [];
  for (const typed of text.match(word) ?? []) {
    const [, name = typed, quoted, plain] = /^([^="]+)(?:=(?:"((?:[^"\\]|\\.)*)"|((?:[^"\\]|\\.)*)))?$/s.exec(typed) ?? [];
    const key = svcKey(name);
    if (key === null) return { code: "svc_key", args: { param: name } };
    if (params.some((p) => p.key === key)) return { code: "svc_twice", args: { param: name } };
    const written = quoted ?? plain ?? "";
    const bytes = /^(?:[^\\]|\\\d{3}|\\\D)*$/s.test(written) ? octets(written) : [256];
    const value = bytes.every((byte) => byte < 256) ? bytes.map((byte) => String.fromCharCode(byte)).join("") : null;
    const wire = value === null ? null : /^key/i.test(name) ? octetHex(value) : svcValue(key, value);
    if (wire === null) return { code: "svc_value", args: { param: name } };
    params.push({ key, value: wire });
  }
  return params.sort((x, y) => x.key - y.key);
}

/** Parses one record per line; the first bad line answers its code and line number (from 1). */
export function parseRecords(
  type: string,
  text: string,
  zone: string,
): { ok: true; records: RecordData[] } | (Exclude<Parsed, { ok: true }> & { line: number }) {
  const lines = text.split("\n").map((l) => l.trim());
  const records: RecordData[] = [];
  for (const [i, line] of lines.entries()) {
    if (line === "") continue;
    const parsed = parseRecord(type, line, zone);
    if (!parsed.ok) return { ...parsed, line: i + 1 };
    records.push(parsed.data);
  }
  if (records.length === 0) return { ok: false, code: "empty", line: 1 };
  return { ok: true, records };
}

/** Parses a TTL in seconds; null when it is not a whole number in range. */
export function parseTtl(text: string): number | null {
  return uint(text.trim(), MAX_TTL);
}

/** The octets of a text as the server reads it: `\DDD` is one octet, a backslash stands before a character. */
export function octets(text: string): number[] {
  return [...text.matchAll(/\\(\d{3})|\\?([^\\]+|\\)/gu)].flatMap(([, number, chars]) => (number ? [Number(number)] : [...new TextEncoder().encode(chars)]));
}

/** The strings the server makes of one: at most 255 octets each, no character divided (DNS-24). */
export function cutString(bytes: number[]): number[][] {
  if (bytes.length <= 255) return [bytes];
  let end = 255;
  while (end > 0 && ((bytes[end] ?? 0) & 0xc0) === 0x80) end -= 1;
  end ||= 255;
  return [bytes.slice(0, end), ...cutString(bytes.slice(end))];
}

/** One form for all spellings of a record, as the server compares records by their wire form. */
function wireForm(r: RecordData): unknown {
  if (r.type === "AAAA") return { ...r, address: normalizeIp(r.address) };
  if (r.type === "TXT") return { ...r, strings: r.strings.flatMap((s) => cutString(octets(s))) };
  if (r.type === "CAA") return { ...r, value: octets(r.value) };
  return r;
}

/** Whether two record data are the same record, whatever their spelling. */
export function sameRecord(a: RecordData, b: RecordData): boolean {
  return JSON.stringify(wireForm(a)) === JSON.stringify(wireForm(b));
}

// ---------------------------------------------------------------------------------
// RRsets and rows

/** The identity of an RRset in a zone: scope, owner and type. */
export function rrsetKey(r: Pick<RrSet, "scope" | "name" | "type">): string {
  return `${r.scope}/${r.name}/${r.type}`;
}

/** The identity of a record in a zone, whatever its spelling: an RRset holds no record twice. */
export function recordId(rrset: Pick<RrSet, "scope" | "name" | "type">, record: RecordData): string {
  return `${rrsetKey(rrset)}#${JSON.stringify(wireForm(record))}`;
}

/** One record of an RRset as a grid row; `first` marks the row that carries the RRset's columns. */
export interface RecordRow {
  id: string;
  rrset: RrSet;
  index: number;
  record: RecordData;
  first: boolean;
}

/**
 * The records of the RRsets as rows, RRset after RRset (an empty RRset gives no row). A record keeps
 * the place it had in the rows before, one that an own write typed takes that of its old one (`became`,
 * id before to id after), and records new to the page come last: the server puts every added one there.
 */
export function recordRows(rrsets: readonly RrSet[], before: readonly RecordRow[] = [], became: ReadonlyMap<string, string> = new Map()): RecordRow[] {
  const was = new Map(before.map((row, i) => [row.id, i]));
  const typed = [...became].flatMap(([old, now]): [string, number][] => (was.has(old) ? [[now, was.get(old) as number]] : []));
  const places = new Map([...was, ...typed]);
  const place = (row: { id: string }): number => places.get(row.id) ?? before.length;
  return rrsets.flatMap((rrset) =>
    rrset.records
      .map((record) => ({ id: recordId(rrset, record), rrset, record }))
      .sort((a, b) => place(a) - place(b))
      .map((row, index) => ({ ...row, index, first: index === 0 })),
  );
}

/** Whether the person may change an RRset without taking it over: only manual ones. */
export function isOwned(origin: Origin): boolean {
  return origin === "manual";
}

// ---------------------------------------------------------------------------------
// Zones

/** Whether a zone kind takes the servers to ask in `source` (transfers, stub zones, forward zones). */
export function hasSource(kind: ZoneKind): boolean {
  return kind === "secondary" || kind === "stub" || kind === "forward";
}

/** Whether a zone is a reverse zone (by its name or its IPAM prefix). */
export function isReverse(zone: Pick<Zone, "name" | "reverse_of">): boolean {
  return !!zone.reverse_of || zone.name.endsWith("in-addr.arpa") || zone.name.endsWith("ip6.arpa");
}

/** The default SOA names of a new zone: `ns1.<zone>` and `hostmaster.<zone>`. */
export function defaultSoa(zone: string): { mname: string; rname: string } {
  return { mname: `ns1.${zone}`, rname: `hostmaster.${zone}` };
}

/** The kind of a diff line: added, changed or removed RRset. */
export function diffKind(diff: { before?: unknown; after?: unknown }): "add" | "change" | "delete" {
  if (!diff.before) return "add";
  if (!diff.after) return "delete";
  return "change";
}

/** Whether two answers of a batch say the same of every RRset: its TTL, origin and records, in any order. */
export function sameDiffs(a: readonly RecordDiff[], b: readonly RecordDiff[]): boolean {
  const form = (set: RrSet | null | undefined) => set && [set.ttl, set.origin, set.records.map((r) => recordId(set, r)).sort()];
  const forms = (diffs: readonly RecordDiff[]) => JSON.stringify(diffs.map((d) => JSON.stringify([rrsetKey(d), form(d.before), form(d.after)])).sort());
  return forms(a) === forms(b);
}

/** Splits a list typed with commas, spaces or new lines. */
export function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// ---------------------------------------------------------------------------------
// Access lists

/**
 * One entry in its typed form: `192.0.2.0/24`, `key xfr.example.test`, `any`, `kerberos CORP.EXAMPLE.TEST [principal *$] [from 192.0.2.0/24]`
 * (WP13.0); `!` in front denies; an address alone is its host prefix.
 */
export function aclEntryText(entry: AclEntry): string {
  const not = entry.deny ? "!" : "";
  switch (entry.kind) {
    case "prefix":
      return `${not}${entry.prefix}`;
    case "key":
      return `${not}key ${entry.name}`;
    case "any":
      return `${not}any`;
    case "kerberos": {
      const principal = entry.principal ? ` principal ${entry.principal}` : "";
      const from = entry.from ? ` from ${entry.from}` : "";
      return `${not}kerberos ${entry.realm}${principal}${from}`;
    }
  }
}

/** The `kerberos REALM [principal PATTERN] [from PREFIX]` line of an access list (WP13.0). */
function parseKerberosEntry(line: string): AclEntry | undefined {
  const match = /^kerberos\s+(\S+)((?:\s+(?:principal|from)\s+\S+)*)$/i.exec(line);
  if (!match) return undefined;
  const realm = match[1] ?? "";
  if (realm === "" || /[@/\\]/.test(realm)) return undefined;
  const entry: AclEntry = { kind: "kerberos", realm: realm.toUpperCase() };
  const rest = (match[2] ?? "").trim();
  if (rest !== "") {
    const parts = rest.split(/\s+/);
    for (let i = 0; i + 1 < parts.length; i += 2) {
      const word = (parts[i] ?? "").toLowerCase();
      const value = parts[i + 1] ?? "";
      if (word === "principal" && entry.principal === undefined && !value.includes("@")) entry.principal = value;
      else if (word === "from" && entry.from === undefined && parseCidr(value)) {
        const ip = parseIp(value);
        entry.from = value.includes("/") || !ip ? value.toLowerCase() : `${value.toLowerCase()}/${ip.version === 4 ? 32 : 128}`;
      }
      else return undefined;
    }
  }
  return entry;
}

/** Parses one entry per line; the first bad line answers its number (from 1). */
export function parseAclEntries(text: string): { ok: true; entries: AclEntry[] } | { ok: false; line: number } {
  const entries: AclEntry[] = [];
  for (const [i, raw] of text.split("\n").entries()) {
    let line = raw.trim();
    if (line === "") continue;
    const deny = line.startsWith("!");
    if (deny) line = line.slice(1).trim();
    const flag = deny ? { deny: true } : {};
    const key = /^key\s+(\S+)$/i.exec(line);
    const kerberos = parseKerberosEntry(line);
    if (line.toLowerCase() === "any") entries.push({ kind: "any", ...flag });
    else if (kerberos) entries.push({ ...kerberos, ...flag });
    else if (key && validName(canonical(key[1] ?? ""))) entries.push({ kind: "key", name: canonical(key[1] ?? ""), ...flag });
    else if (line.includes("/") && parseCidr(line)) entries.push({ kind: "prefix", prefix: line.toLowerCase(), ...flag });
    else if (parseIp(line)) entries.push({ kind: "prefix", prefix: `${line.toLowerCase()}/${parseIp(line)?.version === 4 ? 32 : 128}`, ...flag });
    else return { ok: false, line: i + 1 };
  }
  return { ok: true, entries };
}
