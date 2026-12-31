// The file `tenko-prepare.json`, in which a script on a Windows DHCP server says how a network is
// served there. It comes from another machine, so every field is checked, and an unknown one refuses
// the file: nothing is left out without a word. Pure functions of the bytes.
import { compareIp, containsIp, formatCidr, formatIp, parseCidr, parseIp } from "../../ipam/ip";
import { MAX_LEASE_SECS } from "../types";

const MAX_FILE_BYTES = 256 * 1024;
const LEVELS = ["server", "scope", "reservation"] as const;
const REASONS = ["class", "reservation", "unreadable", "binary"] as const;

/** An option that Windows gives and the script did not take along. */
export interface LeftOption {
  code: number;
  level: (typeof LEVELS)[number];
  reason: (typeof REASONS)[number];
}

export interface MoveFile {
  /** When the script wrote it, UTC to the second. */
  made: string;
  network: string;
  /** The name of the scope in Windows. */
  name: string;
  /** The addresses that only Tenko gives. */
  pool: { first: string; last: string };
  lease_secs: number;
  /** The octets of each option in hexadecimal. */
  options: { code: number; data: string }[];
  left: LeftOption[];
}

/** What was chosen: the file, or why it is not read: a list for the import page, not this file or a part of it, or a field. */
export interface Chosen {
  file?: MoveFile;
  problem?: { kind: "list" | "unread" | "field"; field?: string };
}

/** A check, the fields of an object, or a list of at most so many. */
type Shape = ((value: unknown) => boolean) | { readonly [field: string]: Shape } | { readonly max: number; readonly each: Shape };

const whole = (min: number, max: number) => (v: unknown) => Number.isInteger(v) && (v as number) >= min && (v as number) <= max;
const text = (good: (value: string) => boolean) => (v: unknown) => typeof v === "string" && good(v);
const address = text((v) => /^[\d.]+$/.test(v) && parseIp(v) !== null);

const FILE: Shape = {
  format: (v) => v === "tenko-dhcp-move/1",
  made: text((v) => /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(v) && !Number.isNaN(Date.parse(v))),
  network: text((v) => {
    const cidr = parseCidr(v);
    return cidr?.version === 4 && cidr.length >= 8 && cidr.length <= 30 && formatCidr(cidr) === v;
  }),
  // No control, format or unassigned character, and no line break of any kind.
  name: text((v) => /^[^\p{C}\p{Zl}\p{Zp}]{0,64}$/u.test(v)),
  pool: { first: address, last: address },
  lease_secs: whole(60, MAX_LEASE_SECS),
  options: { max: 64, each: { code: whole(1, 254), data: text((v) => /^([0-9a-f]{2}){1,255}$/i.test(v)) } },
  left: { max: 256, each: { code: whole(0, 255), level: (v) => LEVELS.includes(v as never), reason: (v) => REASONS.includes(v as never) } },
};

/** The path of the first field that is missing, wrong or unknown; empty when the value is no object at all. */
function fault(shape: Shape, value: unknown, path = ""): string | undefined {
  if (typeof shape === "function") return shape(value) ? undefined : path;
  const inside = (of: Shape, name: string, field: unknown) => fault(of, field, path === "" ? name : `${path}${name.startsWith("[") ? "" : "."}${name}`);
  if (typeof shape.max === "number") {
    if (!Array.isArray(value) || value.length > shape.max) return path;
    return value.map((entry, i) => inside(shape.each as Shape, `[${i}]`, entry)).find((wrong) => wrong !== undefined);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return path;
  const own = new Map(Object.entries(value));
  const known = Object.entries(shape as Record<string, Shape>).map(([name, field]) => inside(field, name, own.get(name)));
  const unknown = [...own.keys()].filter((name) => !Object.hasOwn(shape, name)).map((name) => inside(() => false, name.slice(0, 64), null));
  return [...known, ...unknown].find((wrong) => wrong !== undefined);
}

/** The IPv4 addresses of an option's octets; none when they are not whole addresses. */
export const addressesOf = (data: string): string[] =>
  data.length % 8 === 0 ? (data.match(/.{8}/g) ?? []).map((four) => formatIp({ version: 4, value: BigInt(`0x${four}`) })) : [];

/** What the fields say together: the pool lies in the network, a code stands once, routers and DNS servers are addresses. */
function together({ network, pool, options }: MoveFile): string | undefined {
  const [cidr, first, last] = [parseCidr(network)!, parseIp(pool.first)!, parseIp(pool.last)!];
  if (!containsIp(cidr, first) || !containsIp(cidr, last) || compareIp(first, last) > 0) return "pool";
  if (new Set(options.map((o) => o.code)).size < options.length) return "options";
  const bad = options.findIndex((o) => (o.code === 3 || o.code === 6) && addressesOf(o.data).length === 0);
  return bad < 0 ? undefined : `options[${bad}].data`;
}

/** Reads a chosen file; its size is looked at before its content. */
export async function readMoveFile(chosen: File): Promise<Chosen> {
  if (/\.csv$/i.test(chosen.name)) return { problem: { kind: "list" } };
  try {
    if (chosen.size > MAX_FILE_BYTES) throw new Error("too large");
    // The decoder takes the byte order mark that Windows PowerShell writes.
    const file = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await chosen.arrayBuffer())) as MoveFile;
    const field = fault(FILE, file) ?? together(file);
    if (field) return { problem: { kind: "field", field } };
    if (field === undefined) return { file: { ...file, options: file.options.map((o) => ({ ...o, data: o.data.toLowerCase() })) } };
  } catch {
    // No JSON, or cut.
  }
  return { problem: { kind: "unread" } };
}
