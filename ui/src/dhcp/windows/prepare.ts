// What Tenko has of the network that a file from Windows describes, and the making of what is
// missing, by the function that the first-run wizard uses (setup/dhcp.ts). What Tenko has and the
// file does not say is named and never written over.
import { api } from "../../api/client";
import type { components } from "../../api/generated/schema";
import { fetchAll } from "../../api/paginate";
import type { Range } from "../../api/types";
import { paths } from "../../app/paths";
import { formatDuration, t, type MessageKey } from "../../i18n";
import { compareIp, overlaps, parseCidr, parseIp } from "../../ipam/ip";
import { makeDhcpScope, type MadeParts } from "../../setup/dhcp";
import { getOptionSet, listCatalog, listExclusions, listNetworks, listOptionDefs, listPolicies, listPools, listScopes, type Scope } from "../api";
import { sameLease, valueOf } from "../model";
import { dhcpPaths } from "../paths";
import { wordsOf, type LeftOption, type MoveFile } from "./file";

/** The file's lease for all three times: Tenko grants what a device asks for, up to the longest. */
const leaseOf = ({ lease_secs }: MoveFile) => ({ default_secs: lease_secs, min_secs: lease_secs, max_secs: lease_secs });

/** An option of Windows that Tenko will not give: the script left it out, or Tenko does not know its code or sets it itself. */
interface NotCarried {
  code: number;
  level?: LeftOption["level"];
  reason: LeftOption["reason"] | "unknown" | "managed";
}

/** Something that Tenko has and the file does not say; nothing is made while one that `stops` is there. */
interface Difference {
  kind: "reverse" | "reverse_off" | "ranges" | "scope" | "options" | "server_options" | "policies";
  stops: boolean;
  /** Ranges, or the names of options, settings or policies. */
  values: () => string[];
  href: string;
}

export interface Found {
  revision: number;
  /** A scope serves the network, something is in the way, parts are missing, or Tenko has all that the file says. */
  state: "serving" | "stops" | "open" | "done";
  has: MadeParts;
  /** The scope that serves the network. */
  serving: Scope | undefined;
  differences: Difference[];
  /** With their values in words. */
  carried: (MoveFile["options"][number] & { words: string })[];
  notCarried: NotCarried[];
  /** The name of an option, with its code. */
  nameOf: (option: { code: number; name?: string | null }) => string;
}

/** Reads what Tenko has of the file's network. */
export async function look(file: MoveFile, signal?: AbortSignal): Promise<Found> {
  // The tree is that of the VRF in which a new network is made and a list is imported.
  const tree = await api.get("/api/v1/prefixes/tree", { query: { depth: 0 }, signal });
  const [networks, scopes, server, catalog, defs, policies] = await Promise.all([
    listNetworks(signal),
    listScopes(signal),
    getOptionSet("server", signal),
    listCatalog(signal, "dhcp4"),
    listOptionDefs(signal),
    listPolicies(signal),
  ]);
  const prefix = networks.find((p) => p.cidr === file.network && p.vrf === tree.vrf);
  const scope = prefix && scopes.items.find((s) => s.prefix === prefix.id);
  const ranges = prefix ? (await fetchAll<components["schemas"]["Range"]>("/api/v1/prefixes/{id}/ranges", { path: { id: prefix.id }, signal })).items : [];
  const { first, last } = file.pool;
  // The server takes a lease time of the range before the scope's.
  const isPool = (r: Pick<Range, "role" | "first" | "last" | "lease_secs">) => r.role === "dhcp_pool" && r.first === first && r.last === last && (r.lease_secs ?? file.lease_secs) === file.lease_secs;
  const before = (a: string, b: string) => compareIp(parseIp(a)!, parseIp(b)!) < 0;
  const meets = (r: { first: string; last: string }) => !(before(r.last, first) || before(last, r.first));
  const others = ranges.filter((r) => !isPool(r));
  // What the scope's page sets of the pool wins over the scope, and exclusions are taken out of the pool.
  const pool = scope && (await listPools(scope.prefix, signal)).items.find(isPool);
  const excluded = scope ? (await listExclusions(scope.prefix, signal)).items : [];
  const set = scope ? (await getOptionSet(`scope:${scope.prefix}`, signal)).values : [];
  const poolSet = pool ? (await getOptionSet(`pool:${pool.range}`, signal)).values : [];

  const known = new Map([...defs.items.filter((d) => d.space === "dhcp4"), ...catalog].map((o) => [o.code, o]));
  const nameOf: Found["nameOf"] = ({ code, name = known.get(code)?.name }) => (name ? `${name} (${code})` : String(code));
  const managed = new Set(catalog.filter((o) => o.server_managed).map((o) => o.code));
  const carried = file.options.filter(({ code }) => known.has(code) && !managed.has(code)).map((o) => ({ ...o, words: wordsOf(o.data, known.get(o.code)?.kind) }));
  const refused = file.options.filter(({ code }) => !carried.some((o) => o.code === code)).map(({ code }) => ({ code, reason: managed.has(code) ? ("managed" as const) : ("unknown" as const) }));

  const same = (a: { space?: string; code: number }, b: { space?: string; code: number }) => (a.space ?? "dhcp4") === (b.space ?? "dhcp4") && a.code === b.code;
  const missing = carried.filter((o) => !set.some((v) => same(v, o) && v.data === o.data));
  // More options than the file's are the person's own.
  const more = [...set, ...poolSet].filter((v) => !carried.some((o) => same(v, o)));
  // Whether the scope is restricted is the person's choice, which the page shows.
  const settings: [boolean, MessageKey][] = scope
    ? [
        [!sameLease(scope.lease, leaseOf(file)), "dhcp.lease.legend"],
        [scope.authoritative !== false, "dhcp.scope.field.authoritative"],
        [scope.ddns?.enabled === true, "dhcp.scope.tab.ddns"],
        [!!scope.server_id, "dhcp.scope.field.server_id"],
        [!!scope.shared_network, "dhcp.scope.field.shared_network"],
        [(scope.classes ?? []).length > 0, "dhcp.scope.field.classes"],
        [
          !sameLease(pool?.settings?.lease ?? leaseOf(file), leaseOf(file)) || (pool?.settings?.classes ?? []).length > 0 || carried.some((o) => poolSet.some((v) => same(v, o) && v.data !== o.data)),
          "dhcp.scope.tab.pools",
        ],
        [excluded.some(meets), "dhcp.scope.tab.exclusions"],
      ]
    : [];
  const inIpam = paths.prefix(file.network);
  const inScope = (tab?: "options") => dhcpPaths.scope(scope?.prefix ?? "", tab);
  const all: Difference[] = [
    { kind: "reverse", stops: true, values: () => (prefix?.dns_reverse === "managed" ? [file.network] : []), href: inIpam },
    // Without a setting Tenko keeps the reverse zones as soon as it has a forward zone.
    { kind: "reverse_off", stops: false, values: () => (prefix && !prefix.dns_reverse ? [file.network] : []), href: inIpam },
    // A range that is no pool, beside the pool, takes nothing from it.
    {
      kind: "ranges",
      stops: others.some((r) => r.role === "dhcp_pool" || meets(r)),
      values: () => others.map((r) => `${r.first}\u2013${r.last}${r.lease_secs ? ` (${t("dhcp.windows.says.lease")}: ${formatDuration(r.lease_secs)})` : ""}`),
      href: inIpam,
    },
    { kind: "scope", stops: true, values: () => settings.filter(([is]) => is).map(([, label]) => t(label)), href: inScope() },
    // A set without one of the file's options is not completed.
    { kind: "options", stops: set.length > 0 && missing.length > 0, values: () => [...new Set([...(set.length > 0 ? missing : []), ...more].map(nameOf))], href: inScope("options") },
    { kind: "server_options", stops: false, values: () => server.values.filter((v) => v.space !== "dhcp6" && ![...carried, ...set].some((o) => same(v, o))).map(nameOf), href: dhcpPaths.options() },
    { kind: "policies", stops: false, values: () => policies.items.filter((p) => p.enabled !== false && (!p.scope || p.scope === prefix?.id)).map((p) => p.name), href: dhcpPaths.policies() },
  ];
  const differences = all.filter((d) => d.values().length > 0);
  const has: MadeParts = { prefix, pool: ranges.some(isPool), scope, options: scope !== undefined && missing.length === 0 };
  const done = prefix?.dns_reverse === "off" && has.pool && has.options;
  // The server chooses a scope by the address alone, in every VRF (docs/dhcp.md, section 9.1).
  const serving = scopes.items.find((s) => s.enabled !== false && overlaps(parseCidr(s.cidr)!, parseCidr(file.network)!));
  const state = serving ? "serving" : differences.some((d) => d.stops) ? "stops" : done ? "done" : "open";
  // What the script could not take along and somebody has set by hand, Tenko gives.
  const left = file.left.filter((l) => !((l.reason === "binary" || l.reason === "unreadable") && [...set, ...server.values].some((v) => same(v, l))));
  return { revision: tree.revision, state, has, serving, differences, carried, notCarried: [...refused, ...left], nameOf };
}

/** Makes what is missing, unless something is in the way. `restricted` undefined: as the server's profile has it. */
export async function prepare(file: MoveFile, restricted: boolean | undefined): Promise<void> {
  const found = await look(file);
  if (found.state !== "open") return;
  const options = found.carried.map(({ code, data }) => {
    const octets = valueOf({ space: "dhcp4", code }, data);
    if (!octets.ok) throw new Error(`option ${code}: ${octets.problem}`);
    return octets.value;
  });
  const scope = { lease: leaseOf(file), authoritative: false, ddns: { enabled: false }, ...(restricted === undefined ? {} : { restricted }) };
  await makeDhcpScope({ network: file.network, description: file.name, reverseOff: true, pool: file.pool, scope, options }, found.has);
}
