// Pure helpers of the DHCP area: lease times in human units, option values to and from the
// typed `OptionData` of the API, MAC patterns, hexadecimal values, the drafts of matches and
// policy terms, the local checks of exclusions and the order of policies. No DOM, no i18n:
// problems are short codes that the views translate (`dhcp.check.<code>`); the words for a
// match, a condition and an action are in words.ts.
import { canonical, validName } from "../dns/model";
import { compareIp, containsIp, formatCidr, formatIp, parseCidr, parseIp, rangeSize, type Cidr } from "../ipam/ip";
import type {
  LeaseTimes,
  Match,
  OptionData,
  OptionKind,
  OptionValueInput,
  OptionValueItem,
  Policy,
  Term,
} from "./types";
import { MAX_LEASE_SECS } from "./types";

// ---------------------------------------------------------------------------------
// Lease times

export type LeaseUnit = "minutes" | "hours" | "days";
export const LEASE_UNITS: readonly LeaseUnit[] = ["minutes", "hours", "days"];
const UNIT_SECS: Readonly<Record<LeaseUnit, number>> = { minutes: 60, hours: 3600, days: 86_400 };

/** A time as typed: a number and its unit. */
export interface Span {
  value: string;
  unit: LeaseUnit;
  /** The seconds the form filled the field in from: they are its time for as long as it shows them. */
  filled?: number;
}

/** Seconds in the largest unit that divides them; a time that is not a whole minute shows as minutes with decimals. */
export function spanOf(secs: number): Span {
  if (secs > 0 && secs % 86_400 === 0) return { value: String(secs / 86_400), unit: "days" };
  if (secs > 0 && secs % 3600 === 0) return { value: String(secs / 3600), unit: "hours" };
  if (secs % 60 === 0) return { value: String(secs / 60), unit: "minutes" };
  return { value: String(Math.round((secs / 60) * 1000) / 1000), unit: "minutes" };
}

/** A number that can be read in two ways: 1,440 and 1.440 are 1440 in one language and 1.44 in another. */
const TWO_WAYS = /^0*[1-9]\d{0,2}[.,]\d{3}$/;

/** The seconds a typed number and its unit say, or why the number cannot be read. */
export function readSpan(span: Span): number | "number" | "separator" {
  const typed = span.value.trim();
  if (TWO_WAYS.test(typed)) return "separator";
  const text = typed.replace(",", ".");
  return /^\d+(\.\d+)?$/.test(text) ? Math.round(Number(text) * UNIT_SECS[span.unit]) : "number";
}

/** The seconds of a span; null when the number is not positive, or can be read in two ways. */
export function secsOf(span: Span): number | null {
  if (span.filled) {
    const own = spanOf(span.filled);
    if (span.value === own.value && span.unit === own.unit) return span.filled;
  }
  const secs = readSpan(span);
  return typeof secs === "number" && Number.isSafeInteger(secs) && secs > 0 ? secs : null;
}

/** The three times the forms edit; T1 and T2 have no field (`leaseOfDraft` keeps them). */
export interface LeaseDraft {
  default: Span;
  min: Span;
  max: Span;
}

export type LeaseField = keyof LeaseDraft;
export type LeaseProblem = "number" | "separator" | "order" | "year";

export function draftOfLease(lease: LeaseTimes): LeaseDraft {
  const fill = (secs: number): Span => ({ ...spanOf(secs), filled: secs });
  return { default: fill(lease.default_secs), min: fill(lease.min_secs), max: fill(lease.max_secs) };
}

/**
 * `0 < min <= default <= max <= one year`, checked before anything is sent. The stored times
 * (`keep`) go back as they are while the three are the same; else T1 and T2 each stay while they
 * fit by the server's rule (`LeaseTimes::validate`), and `droppedTimes` names the one that does not.
 */
export function leaseOfDraft(
  draft: LeaseDraft,
  keep?: LeaseTimes | null,
): { ok: true; lease: LeaseTimes } | { ok: false; field: LeaseField; problem: LeaseProblem } {
  const def = secsOf(draft.default);
  const min = secsOf(draft.min);
  const max = secsOf(draft.max);
  const unread = (span: Span): LeaseProblem => (readSpan(span) === "separator" ? "separator" : "number");
  if (min === null) return { ok: false, field: "min", problem: unread(draft.min) };
  if (def === null) return { ok: false, field: "default", problem: unread(draft.default) };
  if (max === null) return { ok: false, field: "max", problem: unread(draft.max) };
  if (keep && min === keep.min_secs && def === keep.default_secs && max === keep.max_secs) return { ok: true, lease: keep };
  if (min > def) return { ok: false, field: "min", problem: "order" };
  if (def > max) return { ok: false, field: "default", problem: "order" };
  if (max > MAX_LEASE_SECS) return { ok: false, field: "max", problem: "year" };
  const lease: LeaseTimes = { default_secs: def, min_secs: min, max_secs: max };
  const t1 = keep?.t1_secs ?? undefined;
  const t2 = keep?.t2_secs ?? undefined;
  if (t2 !== undefined && t2 < def) lease.t2_secs = t2;
  if (t1 !== undefined && t1 < (lease.t2_secs ?? Math.floor(def / 8) * 7)) lease.t1_secs = t1;
  return { ok: true, lease };
}

/** The stored T1 and T2 that a save of the draft removes, since they do not fit its times. */
export function droppedTimes(draft: LeaseDraft, keep: LeaseTimes | null | undefined): ("t1" | "t2")[] {
  const parsed = leaseOfDraft(draft, keep);
  return (["t1", "t2"] as const).filter((time) => parsed.ok && typeof keep?.[`${time}_secs`] === "number" && parsed.lease[`${time}_secs`] === undefined);
}

export function sameLease(a: LeaseTimes | null | undefined, b: LeaseTimes | null | undefined): boolean {
  if (!a || !b) return !a && !b;
  return a.default_secs === b.default_secs && a.min_secs === b.min_secs && a.max_secs === b.max_secs && (a.t1_secs ?? null) === (b.t1_secs ?? null) && (a.t2_secs ?? null) === (b.t2_secs ?? null);
}

// ---------------------------------------------------------------------------------
// Names, hexadecimal values and MAC patterns

/** A class, policy or shared network name: 1 to 64 characters of a-z, 0-9 and `-`. */
export function validDhcpName(name: string): boolean {
  return /^[a-z0-9-]{1,64}$/.test(name);
}

/** The octets of a text in UTF-8, which is what the server's length limits count. */
export function octets(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** Whether a text holds something a field does not show: an outer space, other white space than the plain space, a control or format character, a character that draws nothing (a variation selector, a filler, an empty braille cell). */
export function unseen(text: string): boolean {
  return /^ | $|[^\S ]|[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]/u.test(text);
}

/**
 * Octets as the user typed them (`c0ff`, `c0:ff`, `0xc0ff`) to lowercase hexadecimal; null unless
 * 1 to `max` octets in groups of whole ones: `1 2` is not 12, and `fe80::` leaves octets out. An IP
 * address is not octets, alone or in a list, also when its groups could be read as some:
 * `10.20.30.40` is not 10203040.
 */
export function parseHex(text: string, max = 255): string | null {
  const body = text.trim().replace(/[:.-]$/, "");
  const address = (part: string) => {
    const ip = parseIp(part);
    // Eight groups of two digits, or of four, are an IPv6 address too, but they say every octet they are read as.
    return ip !== null && (ip.version === 4 || part.split(":").some((g, _, all) => g.length !== all[0]?.length));
  };
  if (body.split(/\s+/).some(address)) return null;
  const groups = body.replace(/^0x/i, "").split(/\s+|[:.-]/);
  const s = groups.join("").toLowerCase();
  return s.length <= max * 2 && groups.every((g) => /^([0-9a-f]{2})+$/i.test(g)) ? s : null;
}

/** A MAC pattern in its stored form (lowercase, colons, six positions), or null: six hexadecimal octets, `*` for any octet, or a prefix ending in `*`. */
export function checkMacPattern(text: string): string | null {
  const parts = text.trim().split(/[:-]/);
  if (parts.length === 0 || parts.length > 6) return null;
  if (parts.length < 6 && parts[parts.length - 1] !== "*") return null;
  const out: string[] = [];
  for (const part of parts) {
    if (part === "*") out.push("*");
    else if (/^[0-9a-f]{2}$/i.test(part)) out.push(part.toLowerCase());
    else return null;
  }
  while (out.length < 6) out.push("*");
  return out.join(":");
}

/** A plain MAC address (no wildcard) in its stored form, or null. */
export function checkMac(text: string): string | null {
  const pattern = checkMacPattern(text);
  return pattern !== null && !pattern.includes("*") ? pattern : null;
}

// ---------------------------------------------------------------------------------
// Option values

/** The type of an option as the catalog or its definition gives it. */
export interface OptionShape {
  kind: OptionKind;
  array: boolean;
}

export type ValueProblem = "empty" | "ipv4" | "ipv6" | "prefix" | "number" | "range" | "bool" | "name" | "route" | "hex" | "count" | "unseen";

const LIST_SEPARATORS = /[\s,;]+/;

/** The entries of a list typed with commas, spaces or lines. */
export function splitValues(text: string): string[] {
  return text.split(LIST_SEPARATORS).filter((s) => s !== "");
}

const UNSIGNED_MAX: Readonly<Partial<Record<OptionKind, number>>> = { u8: 255, u16: 65_535, u32: 4_294_967_295 };

type Parsed<T> = { ok: true; value: T } | { ok: false; problem: ValueProblem };

function each<T>(items: readonly string[], parse: (item: string) => Parsed<T>): Parsed<T[]> {
  const out: T[] = [];
  for (const item of items) {
    const parsed = parse(item);
    if (!parsed.ok) return parsed;
    out.push(parsed.value);
  }
  return { ok: true, value: out };
}

/** The typed data a text stands for under `shape`, or what is wrong with it. Addresses, numbers and names are checked as the server checks them. */
export function parseOptionText(shape: OptionShape, text: string): { ok: true; data: OptionData } | { ok: false; problem: ValueProblem } {
  const { kind, array } = shape;
  const done = (data: OptionData) => ({ ok: true as const, data });
  const fail = (problem: ValueProblem) => ({ ok: false as const, problem });
  if (kind === "empty") return done("empty");
  if (kind === "string") {
    if (text.trim() === "") return fail("empty");
    return unseen(text) ? fail("unseen") : done({ text });
  }
  if (kind === "binary") {
    const hex = parseHex(text, 4096);
    return hex === null ? fail("hex") : done({ binary: hex });
  }
  if (kind === "classless_routes") {
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "");
    if (lines.length === 0) return fail("empty");
    const routes = each(lines, (line) => {
      const m = /^(\S+)\s+via\s+(\S+)$/i.exec(line);
      const destination = m && (m[1] ?? "").includes("/") ? parseCidr(m[1] ?? "", { strict: true }) : null;
      const router = m ? parseIp(m[2] ?? "") : null;
      if (!destination || destination.version !== 4 || !router || router.version !== 4) return { ok: false, problem: "route" } as const;
      return { ok: true, value: { destination: formatCidr(destination), router: formatIp(router) } } as const;
    });
    return routes.ok ? done({ routes: routes.value }) : fail(routes.problem);
  }
  if (kind === "i32") {
    const s = text.trim();
    if (!/^-?\d+$/.test(s)) return fail("number");
    const n = Number(s);
    return n >= -2_147_483_648 && n <= 2_147_483_647 ? done({ signed: n }) : fail("range");
  }
  const items = splitValues(text);
  if (items.length === 0) return fail("empty");
  if (!array && items.length > 1) return fail("count");
  switch (kind) {
    case "ipv4_address":
    case "ipv6_address": {
      const version = kind === "ipv4_address" ? 4 : 6;
      const values = each(items, (item) => {
        const ip = parseIp(item);
        return ip && ip.version === version ? ({ ok: true, value: formatIp(ip) } as const) : ({ ok: false, problem: version === 4 ? "ipv4" : "ipv6" } as const);
      });
      if (!values.ok) return fail(values.problem);
      return done(version === 4 ? { ipv4: { values: values.value } } : { ipv6: { values: values.value } });
    }
    case "ipv6_prefix": {
      const values = each(items, (item) => {
        const cidr = item.includes("/") ? parseCidr(item, { strict: true }) : null;
        return cidr && cidr.version === 6 ? ({ ok: true, value: formatCidr(cidr) } as const) : ({ ok: false, problem: "prefix" } as const);
      });
      return values.ok ? done({ ipv6_prefix: { values: values.value } }) : fail(values.problem);
    }
    case "u8":
    case "u16":
    case "u32": {
      const limit = UNSIGNED_MAX[kind] ?? 0;
      const values = each(items, (item) => {
        if (!/^\d+$/.test(item)) return { ok: false, problem: "number" } as const;
        const n = Number(item);
        return n <= limit ? ({ ok: true, value: n } as const) : ({ ok: false, problem: "range" } as const);
      });
      return values.ok ? done({ unsigned: values.value }) : fail(values.problem);
    }
    case "bool": {
      const values = each(items, (item) => {
        const s = item.toLowerCase();
        return s === "true" || s === "false" ? ({ ok: true, value: s === "true" } as const) : ({ ok: false, problem: "bool" } as const);
      });
      return values.ok ? done({ bool: values.value }) : fail(values.problem);
    }
    case "fqdn": {
      const values = each(items, (item) => {
        const name = canonical(item);
        return validName(name) && name !== "." && !name.includes("*") ? ({ ok: true, value: name } as const) : ({ ok: false, problem: "name" } as const);
      });
      return values.ok ? done({ names: values.value }) : fail(values.problem);
    }
    default:
      return fail("empty");
  }
}

/** The text of typed option data for display: lists with commas, routes one per line. */
export function dataText(data: OptionData): string {
  if (data === "empty") return "";
  if ("ipv4" in data) return data.ipv4.values.join(", ");
  if ("ipv6" in data) return data.ipv6.values.join(", ");
  if ("ipv6_prefix" in data) return data.ipv6_prefix.values.join(", ");
  if ("unsigned" in data) return data.unsigned.join(", ");
  if ("signed" in data) return String(data.signed);
  if ("bool" in data) return data.bool.map(String).join(", ");
  if ("text" in data) return data.text;
  if ("names" in data) return data.names.join(", ");
  if ("routes" in data) return data.routes.map((r) => `${r.destination} via ${r.router}`).join("\n");
  return data.binary;
}

/** The kind of option data a typed value holds, for a value whose definition is not at hand. */
export function kindOfData(data: OptionData): OptionKind {
  if (data === "empty") return "empty";
  if ("ipv4" in data) return "ipv4_address";
  if ("ipv6" in data) return "ipv6_address";
  if ("ipv6_prefix" in data) return "ipv6_prefix";
  if ("unsigned" in data) return "u32";
  if ("signed" in data) return "i32";
  if ("bool" in data) return "bool";
  if ("text" in data) return "string";
  if ("names" in data) return "fqdn";
  if ("routes" in data) return "classless_routes";
  return "binary";
}

// The rule of every field of an option value: it sends the stored octets while its text is the one
// they were shown as, else exactly what the text says, else nothing.
declare const sent: unique symbol;
/** One value of an option set in a request. Only `valueOf` and `keptValue` make one, so that no page sends what its field does not show. */
export type SentValue = OptionValueInput & { readonly [sent]: true };

/** The field of one option value. */
export interface OptionField {
  space: string;
  code: number;
  /** The type its text is read by; undefined for octets in hexadecimal. */
  shape?: OptionShape | undefined;
  /** The octets the server holds, and the text the field shows for them. */
  data?: string;
  shown?: string;
}

const input = ({ space, code }: { space: string; code: number }, value: Pick<OptionValueInput, "data" | "typed">) =>
  ({ ...(space === "dhcp4" ? {} : { space }), code, ...value }) as SentValue;

/** The field of a stored value: by its type when the type takes the text back, else its octets. They show what the text would hide, such as an outer space or a line break. */
export function fieldOf(item: OptionValueItem, shape: OptionShape | undefined): OptionField {
  const { space, code, data, typed } = item;
  const shown = typed === undefined || typed === null ? undefined : dataText(typed);
  if (!shape || shown === undefined || !parseOptionText(shape, shown).ok) return { space, code, data, shown: data };
  return { space, code, shape, data, shown };
}

/** What a field sends for its text: the stored octets while the text is the one it showed for them, else what the text says, else what is wrong with it. */
export function valueOf(field: OptionField, text: string): { ok: true; value: SentValue } | { ok: false; problem: ValueProblem } {
  if (field.data !== undefined && text === field.shown) return { ok: true, value: input(field, { data: field.data }) };
  if (!field.shape) {
    const data = parseHex(text, 4096);
    return data === null ? { ok: false, problem: "hex" } : { ok: true, value: input(field, { data }) };
  }
  const read = parseOptionText(field.shape, text);
  return read.ok ? { ok: true, value: input(field, { typed: read.data }) } : read;
}

/** A stored value as the server has it. */
export function keptValue(item: OptionValueItem): SentValue {
  return input(item, { data: item.data });
}

// ---------------------------------------------------------------------------------
// Matches and terms

export type MatchKind = "vendor_class" | "user_class" | "mac" | "client_id" | "circuit_id" | "remote_id" | "architecture" | "host_name";
export const MATCH_KINDS: readonly MatchKind[] = ["vendor_class", "user_class", "mac", "client_id", "circuit_id", "remote_id", "architecture", "host_name"];

/** The client system architectures the pickers name (RFC 4578 and the IANA registry); any other number can still be typed. */
export const ARCHITECTURES = [0, 6, 7, 9, 10, 11, 15, 16, 19] as const;
export type Architecture = (typeof ARCHITECTURES)[number];

export function isKnownArchitecture(code: number): code is Architecture {
  return (ARCHITECTURES as readonly number[]).includes(code);
}

/** An architecture type as typed: a whole number from 0 to 65535, or null. */
export function architectureOfText(text: string): number | null {
  const s = text.trim();
  return /^\d{1,5}$/.test(s) && Number(s) <= 65_535 ? Number(s) : null;
}

/** Kinds whose value can be an exact text or a prefix. */
export function hasPrefix(kind: MatchKind): boolean {
  return kind === "vendor_class" || kind === "host_name";
}

/** Kinds whose value is a text, which is stored exactly as typed; the others ignore outer spaces. */
export function isTextMatch(kind: MatchKind): boolean {
  return hasPrefix(kind) || kind === "user_class";
}

/** A match as the editor holds it: its kind, the value as typed and the prefix flag. */
export interface MatchDraft {
  kind: MatchKind;
  value: string;
  prefix: boolean;
}

export function emptyMatch(kind: MatchKind = "vendor_class"): MatchDraft {
  return { kind, value: "", prefix: false };
}

export function matchKind(match: Match): MatchKind {
  if ("vendor_class" in match) return "vendor_class";
  if ("user_class" in match) return "user_class";
  if ("mac" in match) return "mac";
  if ("client_id" in match) return "client_id";
  if ("circuit_id" in match) return "circuit_id";
  if ("remote_id" in match) return "remote_id";
  if ("architecture" in match) return "architecture";
  return "host_name";
}

export function draftOfMatch(match: Match): MatchDraft {
  if ("vendor_class" in match) return { kind: "vendor_class", value: match.vendor_class.value, prefix: match.vendor_class.prefix ?? false };
  if ("user_class" in match) return { kind: "user_class", value: match.user_class.value, prefix: false };
  if ("mac" in match) return { kind: "mac", value: match.mac.pattern, prefix: false };
  if ("client_id" in match) return { kind: "client_id", value: match.client_id.value, prefix: false };
  if ("circuit_id" in match) return { kind: "circuit_id", value: match.circuit_id.value, prefix: false };
  if ("remote_id" in match) return { kind: "remote_id", value: match.remote_id.value, prefix: false };
  if ("architecture" in match) return { kind: "architecture", value: String(match.architecture.code), prefix: false };
  return { kind: "host_name", value: match.host_name.value, prefix: match.host_name.prefix ?? false };
}

export type MatchProblem = "empty" | "long" | "mac" | "hex" | "number";

/** The match a draft stands for, or what is wrong with it. */
export function matchOfDraft(draft: MatchDraft): { ok: true; match: Match } | { ok: false; problem: MatchProblem } {
  const text = isTextMatch(draft.kind) ? draft.value : draft.value.trim();
  const done = (match: Match) => ({ ok: true as const, match });
  if (text === "") return { ok: false, problem: "empty" };
  switch (draft.kind) {
    case "vendor_class":
      return text.length > 255 ? { ok: false, problem: "long" } : done({ vendor_class: { value: text, prefix: draft.prefix } });
    case "host_name":
      return text.length > 255 ? { ok: false, problem: "long" } : done({ host_name: { value: text, prefix: draft.prefix } });
    case "user_class":
      return text.length > 255 ? { ok: false, problem: "long" } : done({ user_class: { value: text } });
    case "mac": {
      const pattern = checkMacPattern(text);
      return pattern === null ? { ok: false, problem: "mac" } : done({ mac: { pattern } });
    }
    case "client_id":
    case "circuit_id":
    case "remote_id": {
      const hex = parseHex(text);
      if (hex === null) return { ok: false, problem: "hex" };
      return done(draft.kind === "client_id" ? { client_id: { value: hex } } : draft.kind === "circuit_id" ? { circuit_id: { value: hex } } : { remote_id: { value: hex } });
    }
    case "architecture": {
      if (!/^\d+$/.test(text) || Number(text) > 65_535) return { ok: false, problem: "number" };
      return done({ architecture: { code: Number(text) } });
    }
  }
}

export type TermKind = "class" | "not_class" | "match" | "not_match";
export const TERM_KINDS: readonly TermKind[] = ["class", "not_class", "match", "not_match"];

/** One term as the policy editor holds it: a class (by identifier) or a match, each possibly negated. */
export interface TermDraft {
  kind: TermKind;
  class_id: string;
  match: MatchDraft;
}

export function emptyTerm(): TermDraft {
  return { kind: "class", class_id: "", match: emptyMatch() };
}

export function draftOfTerm(term: Term): TermDraft {
  if ("class" in term) return { kind: "class", class_id: term.class, match: emptyMatch() };
  if ("not_class" in term) return { kind: "not_class", class_id: term.not_class, match: emptyMatch() };
  if ("match" in term) return { kind: "match", class_id: "", match: draftOfMatch(term.match) };
  return { kind: "not_match", class_id: "", match: draftOfMatch(term.not_match) };
}

export type TermProblem = "class" | MatchProblem;

export function termOfDraft(draft: TermDraft): { ok: true; term: Term } | { ok: false; problem: TermProblem } {
  if (draft.kind === "class" || draft.kind === "not_class") {
    if (draft.class_id === "") return { ok: false, problem: "class" };
    return { ok: true, term: draft.kind === "class" ? { class: draft.class_id } : { not_class: draft.class_id } };
  }
  const match = matchOfDraft(draft.match);
  if (!match.ok) return match;
  return { ok: true, term: draft.kind === "match" ? { match: match.match } : { not_match: match.match } };
}

// ---------------------------------------------------------------------------------
// Policies

/**
 * The policies in the order they are evaluated: those of each scope (the scopes by network),
 * lowest order first, then the policies of the server, which apply after the scope's own.
 */
export function policyOrder(policies: readonly Policy[], networkOf: (scope: string) => string): Policy[] {
  const key = (p: Policy) => (p.scope ? networkOf(p.scope) : "￿");
  return [...policies].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    if (ka !== kb) return ka < kb ? -1 : 1;
    return a.order - b.order || a.name.localeCompare(b.name);
  });
}

// ---------------------------------------------------------------------------------
// Exclusions

export type ExclusionProblem = "first" | "last" | "order" | "outside";

/** The local check of an exclusion: two addresses of the family of the network (IPv4 without one), the first not after the last, both inside the network. */
export function checkExclusion(first: string, last: string, network: Cidr | null): ExclusionProblem | null {
  const a = parseIp(first);
  const b = parseIp(last);
  const version = network?.version ?? 4;
  if (!a || a.version !== version) return "first";
  if (!b || b.version !== version) return "last";
  if (compareIp(a, b) > 0) return "order";
  if (network && (!containsIp(network, a) || !containsIp(network, b))) return "outside";
  return null;
}

/** The network of a scope as a parsed prefix. */
export function networkOf(cidr: string): Cidr | null {
  return parseCidr(cidr);
}

/** Whether a prefix is an IPv4 network. */
export function isIpv4(cidr: string): boolean {
  return !cidr.includes(":");
}

// ---------------------------------------------------------------------------------
// Utilization

/** The used share of a scope as a whole percent. */
export function percentOf(share: number): number {
  return Math.max(0, Math.min(100, Math.round(share * 100)));
}

// ---------------------------------------------------------------------------------
// DHCPv6 (WP9.4)

/** The family of a scope as the API says it; anything but `v6` is DHCPv4. */
export function isV6(scope: { family?: string | undefined } | null | undefined): boolean {
  return scope?.family === "v6";
}

/** The preferred lifetime a scope uses when it sets none: five eighths of the valid lifetime, in whole seconds (docs/dhcp.md 19.2). */
export function defaultPreferred(validSecs: number): number {
  return Math.floor((validSecs * 5) / 8);
}

export type PreferredProblem = "number" | "above";

/** The preferred lifetime as typed: empty is none (`null`, the default applies), else whole seconds from 1 up to the valid lifetime. */
export function preferredOfText(text: string, validSecs: number): { ok: true; secs: number | null } | { ok: false; problem: PreferredProblem } {
  const s = text.trim();
  if (s === "") return { ok: true, secs: null };
  if (!/^\d{1,9}$/.test(s) || Number(s) < 1) return { ok: false, problem: "number" };
  const secs = Number(s);
  return secs > validSecs ? { ok: false, problem: "above" } : { ok: true, secs };
}

/** The longest relay Interface-Id the server takes, in octets (`Scope6Settings::validate`). */
export const MAX_INTERFACE_ID = 128;

/** The size of an address range as a power of two, rounded down, from 2^32 up; null below. */
export function bitsOfSize(size: bigint): number | null {
  return size >= 1n << 32n ? size.toString(2).length - 1 : null;
}

/** The size of the range `first` to `last` as a power of two (see `bitsOfSize`); null for a small or unreadable range. */
export function rangeBits(first: string, last: string): number | null {
  const a = parseIp(first);
  const b = parseIp(last);
  return a && b ? bitsOfSize(rangeSize(a, b)) : null;
}
