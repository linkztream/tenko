// The addresses a plan takes, against the DHCP leases: the rules of
// crates/tenko-ipam/src/plan/planner/leases.rs. An address that becomes fixed (given to nobody by
// DHCP) is refused while another device has it on lease; a new reservation is saved and warns, also
// when its device has another one in the network.
import { clientMac, type Lease } from "../../../dhcp/leases/model";
import type { Address } from "../../types";
import { sameAddr } from "../dhcp-leases-model";
import { fieldError, Problem } from "../reply";
import { dhcpLeaseState } from "../routes-dhcp-leases";
import { digits, interfaceIdentity, reserves, scopeServes } from "../routes-reserve";
import { store, type IpamData } from "./state";
import type { Workspace } from "./workspace";

/** The unended lease rows of a VRF that hold an address. */
export function heldRows(vrf: string): Lease[] {
  return dhcpLeaseState().leases.filter((l) => l.vrf === vrf && (l.state === "active" || l.state === "abandoned") && Date.parse(l.ends) > Date.now());
}

/** What DHCP makes of a live address: `dynamic`, the client identity it is reserved for, or `fixed`. */
function useOf(data: IpamData, address: Address): string {
  const iface = address.interface ? data.interface.get(address.interface) : undefined;
  const mode = iface ? data.host.get(iface.host)?.mode : undefined;
  if (mode === "dynamic") return mode;
  const key = iface && (address.ip.includes(":") ? (iface.duid ?? iface.mac) : interfaceIdentity(iface));
  return (mode === "reserved" && reserves(address.status) && key) || "fixed";
}

/** The row that keeps the address from its device, and whether it names another device. */
export function heldBy(data: IpamData, address: Address): { lease: Lease; named: boolean } | undefined {
  const lease = heldRows(address.vrf).find((l) => sameAddr(l.addr, address.ip));
  if (!lease) return undefined;
  const named = lease.state === "active" || (lease.family === "v4" && clientMac(lease) !== "");
  const iface = address.interface ? data.interface.get(address.interface) : undefined;
  const same = (a: string | null | undefined, b: string | null | undefined) => digits(a) !== "" && digits(a) === digits(b);
  // DHCP keys a reservation by the client identifier or the DUID when there is one, not by the MAC address.
  const byMac = useOf(data, address) === "fixed" || !(lease.family === "v6" ? iface?.duid : iface?.client_id);
  const own = (byMac && same(iface?.mac, clientMac(lease))) || same(iface?.client_id, lease.client?.client_id) || same(iface?.duid, lease.duid);
  return named && own ? undefined : { lease, named };
}

/** The addresses of a network that are reserved for the client of `address` on its host, the one that DHCP gives it first. */
function sameDevice(ws: Workspace, address: Address): Address[] {
  const hostOf = (a: Address) => ws.data.interface.get(a.interface ?? "")?.host;
  const same = ws.live("address").filter((a) => a.prefix === address.prefix && hostOf(a) === hostOf(address) && useOf(ws.data, a) === useOf(ws.data, address));
  return same.sort((a, b) => (`${a.interface} ${a.id}` < `${b.interface} ${b.id}` ? -1 : 1));
}

export function checkLeases(ws: Workspace): void {
  const refused: Lease[] = [];
  const duplicates = new Map<string, () => void>();
  for (const address of ws.live("address")) {
    const now = useOf(ws.data, address);
    const before = store.data.address.get(address.id);
    const stood = before && !before.meta.deleted && before.ip === address.ip;
    if (now === "dynamic" || (stood && (!address.interface || (useOf(store.data, before) === now && (now !== "fixed" || before.interface === address.interface))))) continue;
    if (now !== "fixed" && scopeServes(address.prefix)) {
      const [first, ...others] = sameDevice(ws, address);
      const host = ws.data.host.get(ws.data.interface.get(address.interface ?? "")?.host ?? "")?.name ?? "";
      for (const { id, ip } of others) {
        duplicates.set(id, () => ws.warn("dhcp.reservation.duplicate", `DHCP gives ${host} ${first!.ip}, and never ${ip}`, { kind: "address", id }, { ip, gets: first!.ip, host }));
      }
    }
    const held = heldBy(ws.data, address);
    if (!held) continue;
    const { ends, state } = held.lease;
    if (now === "fixed" && held.named) refused.push(held.lease);
    else ws.warn(state === "active" ? "dhcp.reservation.leased" : "ipam.address.abandoned", `${address.ip} is held until ${ends}`, { kind: "address", id: address.id }, { ip: address.ip, until: ends });
  }
  for (const warn of duplicates.values()) warn();
  if (refused.length === 0) return;
  const params = { ip: refused.map((l) => l.addr).join(", "), until: refused.map((l) => l.ends).sort().at(-1) ?? "" };
  throw new Problem("ipam.address.leased", { status: 409, detail: `Taken by another device: ${params.ip}`, params, errors: [fieldError("ip", "ipam.address.leased")] });
}
