// What a node's report says about the requests of one network (docs/dhcp.md section 9.9): why this
// server would not hear them whatever the network does, and whether it refused a relay agent of
// the network after the last request it counted. Pure.
import type { components } from "../../api/generated/schema";
import { containsIp, parseCidr, parseIp } from "../../ipam/ip";
import type { NodeStatus } from "../leases/model";

export type HeardScope = components["schemas"]["DhcpHeardScope"];

/** Why the silence is this server's own: then "no request" says nothing about the network. */
export type Deaf = "not_serving" | "worker_ended" | "no_listener";

/** Why this server's role answers nobody at all; undefined while it runs. */
function down(node: NodeStatus): Deaf | undefined {
  if (!node.serving) return "not_serving";
  return node.unready === "dhcp_worker_ended" ? "worker_ended" : undefined;
}

/**
 * What this server's role does for the devices: a role that runs answers nobody while every scope it could answer for is
 * inactive, and is "limited" while the server gives another reason why it could not answer a new device, or while it
 * does not hear one of the families: the server gives no reason as soon as one family is served.
 */
export function roleState(node: NodeStatus): "serving" | "limited" | "inactive" | "not_serving" {
  if (down(node)) return "not_serving";
  if (node.unready !== "dhcp_no_scope") return node.unready || deafOf(node, activeFamilies(node)).length > 0 ? "limited" : "serving";
  // The server says the same of a scope that is active in a family without a listener.
  return activeFamilies(node).length > 0 ? "not_serving" : "inactive";
}

/** The families with an active scope, each as whether it is DHCPv6. */
export const activeFamilies = (node: NodeStatus): boolean[] => [false, true].filter((v6) => ((v6 ? node.scopes6 : node.scopes) ?? 0) > 0);

/** Why this server hears no request of a family now; undefined while it listens. */
export function deafTo(node: NodeStatus, v6: boolean): Deaf | undefined {
  const why = down(node);
  if (why) return why;
  // A proxy DHCP listener answers boot clients and counts nothing.
  const listeners = v6 ? (node.listeners6 ?? []) : node.listeners.filter((l) => l.mode !== "proxy");
  return listeners.length > 0 ? undefined : "no_listener";
}

/** Why this server does not hear these families: once for a role that answers nobody, or once per family without a listener. */
export function deafOf(node: NodeStatus, families: boolean[]): { v6: boolean; why: Deaf }[] {
  const why = down(node);
  if (why) return [{ v6: false, why }];
  return families.flatMap((v6) => (deafTo(node, v6) ? [{ v6, why: "no_listener" as const }] : []));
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
