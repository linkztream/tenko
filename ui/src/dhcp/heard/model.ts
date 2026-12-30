// What a node's report says about the requests of one network (docs/dhcp.md section 9.9): why this
// server would not hear them whatever the network does, and whether it refused a relay agent of
// the network after the last request it counted. Pure.
import type { components } from "../../api/generated/schema";
import { containsIp, parseCidr, parseIp } from "../../ipam/ip";
import type { NodeStatus } from "../leases/model";

export type HeardScope = components["schemas"]["DhcpHeardScope"];

/** Why the silence is this server's own: then "no request" says nothing about the network. */
export type Deaf = "not_serving" | "worker_ended" | "no_listener";

/** Why this server hears no request of a family now; undefined while it listens. */
export function deafTo(node: NodeStatus, v6: boolean): Deaf | undefined {
  if (!node.serving) return "not_serving";
  if (node.unready === "dhcp_worker_ended") return "worker_ended";
  // A proxy DHCP listener answers boot clients and counts nothing.
  const listeners = v6 ? (node.listeners6 ?? []) : node.listeners.filter((l) => l.mode !== "proxy");
  return listeners.length > 0 ? undefined : "no_listener";
}

export const isV6Network = (row: HeardScope): boolean => row.network.includes(":");

/** Whether the server refused, after the last request counted, a relay agent that named an address of the network or the network as its link, or, while nothing was counted, one that may have named it. */
export function refusedSince(node: NodeStatus, row: HeardScope): boolean {
  const network = parseCidr(row.network);
  return (node.relays?.refused ?? []).some((refused) => {
    const relay = parseIp(refused.relay);
    const after = (last: string) => Date.parse(refused.last) > Date.parse(last);
    if (refused.link === row.network || (network !== null && relay !== null && containsIp(network, relay))) return !row.last || after(row.last);
    // The log keeps the last address a sender named: a gateway of several networks hides the others
    // there. Once a request it relays is counted it is trusted, and the refusal is history.
    const trustedNow = () => (node.heard ?? []).some((heard) => heard.relay === refused.source && heard.last && !after(heard.last));
    return !row.last && !refused.link && refused.count > 1 && refused.relay.includes(":") === isV6Network(row) && !trustedNow();
  });
}
