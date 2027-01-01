// Client-side checks of the wizard's text fields. They only spare the operator a round trip;
// the server checks everything again (`auth.setup.invalid_host_name`, `auth.invalid_request`,
// `dns.forwarder.invalid` for the upstreams of the DNS step).
import type { PasswordPolicy } from "../api/types";
import { checkRule, needsTlsName, splitUpstreams, validTlsName, type ForwardTransport } from "../dns/forwarders/model";

const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);

/** A dotted-quad IPv4 address; octets have no leading zeros. */
export function isIPv4(text: string): boolean {
  return IPV4.test(text);
}

export type HostNameProblem = "empty" | "address" | "chars" | "length";

export type HostNameCheck = { ok: true; name: string } | { ok: false; problem: HostNameProblem };

const LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

/**
 * The host name is the name in the TLS certificate and the WebAuthn relying-party id
 * (plan Q5), so it must be a DNS name and never an address. Returns the normalized name
 * (lower case, no trailing dot).
 */
export function validateHostName(raw: string): HostNameCheck {
  const trimmed = raw.trim();
  if (trimmed === "") return { ok: false, problem: "empty" };
  const bare = trimmed.replace(/^\[/, "").replace(/\]$/, "");
  if (bare.includes(":") || isIPv4(bare)) return { ok: false, problem: "address" };
  const name = trimmed.toLowerCase().replace(/\.$/, "");
  if (name === "") return { ok: false, problem: "empty" };
  if (name.length > 253) return { ok: false, problem: "length" };
  const labels = name.split(".");
  if (labels.some((l) => l.length > 63)) return { ok: false, problem: "length" };
  if (!labels.every((l) => LABEL.test(l))) return { ok: false, problem: "chars" };
  // Digits and dots only is read as an address by browsers.
  if (labels.every((l) => /^\d+$/.test(l))) return { ok: false, problem: "address" };
  return { ok: true, name };
}

/** Lower-case letter first, then letters, digits, dot, dash or underscore: 3 to 31 characters. */
export const USER_NAME_PATTERN = /^[a-z][a-z0-9._-]{2,30}$/;

export function isValidUserName(raw: string): boolean {
  return USER_NAME_PATTERN.test(raw.trim());
}

// ---------------------------------------------------------------------------------
// The DNS step (P2-Q5)

export type DnsStepProblem = "upstreams" | "tls_name" | "entries";

/** The upstreams of the DNS step and the cache bound as typed. */
export interface DnsStepInput {
  /** WP10.4: recursion needs no upstream; forwarding needs one at least. */
  resolve?: "recurse" | "forward";
  upstreams: string;
  transport: ForwardTransport;
  tlsName: string;
  cache: boolean;
  cacheEntries: string;
}

/** The most entries the cache takes (`[dns.cache] entries`, 1 to 10,000,000). */
export const MAX_CACHE_ENTRIES = 10_000_000;

/**
 * What keeps the DNS step from being left: an upstream that is no address (with an optional
 * port, and a path for DoH), DoT or DoH without a valid TLS name, or a cache bound out of range.
 * No upstream at all is allowed: names outside the zones are then refused until a rule exists.
 */
export function dnsStepProblem(input: DnsStepInput): DnsStepProblem | null {
  // WP10.4: forwarding everything needs a resolver to forward to; recursion ignores the list.
  if (input.resolve === "forward" && splitUpstreams(input.upstreams).length === 0) return "upstreams";
  if (input.resolve === "recurse") return entriesProblem(input);
  // WP10.4: end.
  if (splitUpstreams(input.upstreams).length > 0) {
    const checked = checkRule({ suffix: ".", upstreams: input.upstreams, transport: input.transport, tlsName: input.tlsName });
    if (!checked.ok) return checked.problems.some((p) => p.field === "upstreams") ? "upstreams" : "tls_name";
  } else if (needsTlsName(input.transport) && input.tlsName.trim() !== "" && !validTlsName(input.tlsName)) {
    return "tls_name";
  }
  return entriesProblem(input);
}

/** A cache bound out of range. */
function entriesProblem(input: DnsStepInput): DnsStepProblem | null {
  if (input.cache && input.cacheEntries.trim() !== "") {
    const n = Number(input.cacheEntries.trim());
    if (!/^\d+$/.test(input.cacheEntries.trim()) || n < 1 || n > MAX_CACHE_ENTRIES) return "entries";
  }
  return null;
}

// ---------------------------------------------------------------------------------
// The administrator's secret

/** The shortest password of an administrator, in every profile. */
export const ADMIN_MIN_LENGTH = 12;

/**
 * The preset the first administrator's password is checked against: the profile's preset, or
 * Standard when that is the PIN preset or a Custom preset with a shorter minimum. The server
 * adds that a password of digits only is refused (`auth.password.digits_only`).
 */
export function forAdministrator(policy: PasswordPolicy): PasswordPolicy {
  if (policy.preset === "pin" || (policy.preset === "custom" && policy.min_length < ADMIN_MIN_LENGTH)) {
    return { preset: "standard" };
  }
  return policy;
}

/** Whether a password is digits only, which an administrator never signs in with (a PIN in substance). */
export function isDigitsOnly(password: string): boolean {
  return password !== "" && /^[0-9]+$/.test(password.normalize("NFKC"));
}
