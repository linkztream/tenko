// The requests of the lease and history views (WP7.5) that are not list reads (the lists go
// through the grid's list source): the release of a lease, this server's node and the state of
// its `dhcp` role.
import { api } from "../../api/client";
import { isApiError } from "../../api/problem";
import { clientMac, type Lease, type NodeStatus } from "./model";
import { newQuery } from "./overview";

/** Releases an active lease; the reason is for the audit record. Answers the released lease. */
export function releaseLease(lease: Pick<Lease, "addr" | "vrf">, reason: string): Promise<Lease> {
  const text = reason.trim();
  return api.post("/api/v1/dhcp/leases/{addr}/release", {
    path: { addr: lease.addr },
    body: { vrf: lease.vrf, ...(text !== "" ? { reason: text } : {}) },
  });
}

/** The lease of the address; null when it has none, undefined when it is not known or the person may not read leases. */
export function leaseAt(addr: string, vrf: string): Promise<Lease | null | undefined> {
  return api.get("/api/v1/dhcp/leases/{addr}", { path: { addr }, query: { vrf } }).catch((err: unknown) => (isApiError(err, "dhcp.lease.not_found") ? null : undefined));
}

/** The device that has the address on lease, by its name and MAC address; undefined when it is not known. */
export function deviceOf(lease: Lease | null | undefined): string | undefined {
  // A DHCPv6 row that is abandoned names the client that declined, not the device.
  if (!lease || (lease.family === "v6" && lease.state !== "active")) return undefined;
  return [lease.hostname, clientMac(lease)].filter(Boolean).join(" ") || undefined;
}

/** The device that has the address on lease now. */
export const leaseHolder = async (addr: string, vrf: string) => deviceOf(await leaseAt(addr, vrf));

/** The id of this server's node, or undefined when it has none. */
export async function thisNode(signal?: AbortSignal): Promise<number | undefined> {
  const status = await api.get("/api/v1/system/status", { signal });
  const id = status.node.id;
  return id === null || id === undefined ? undefined : Number(id);
}

/** The state of the `dhcp` role of a node. */
export function nodeDhcp(id: number, signal?: AbortSignal): Promise<NodeStatus> {
  return api.get("/api/v1/nodes/{id}/dhcp", { path: { id }, signal });
}

/** One page of the grants since `since` (the "new since you opened the page" counter, WP8.6). */
export function grantedSince(since: string, scope: string, signal?: AbortSignal) {
  return api.get("/api/v1/dhcp/history", { query: newQuery(since, scope), signal });
}

/** The state of the `dhcp` role of this server's node; undefined when the server has no node. */
export async function thisNodeDhcp(signal?: AbortSignal): Promise<NodeStatus | undefined> {
  const id = await thisNode(signal);
  return id === undefined ? undefined : nodeDhcp(id, signal);
}
