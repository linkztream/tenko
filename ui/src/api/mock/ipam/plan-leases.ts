// The addresses a plan takes, against the DHCP leases: the rules of
// crates/tenko-ipam/src/plan/planner/leases.rs. An address that becomes fixed (given to nobody by
// DHCP) is refused while another device has it on lease; a new reservation is saved and warns.
import { clientMac, type Lease } from "../../../dhcp/leases/model";
import type { Address } from "../../types";
import { sameAddr } from "../dhcp-leases-model";
import { fieldError, Problem } from "../reply";
import { dhcpLeaseState } from "../routes-dhcp-leases";
import { digits, interfaceIdentity, reserves } from "../routes-reserve";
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

export function checkLeases(ws: Workspace): void {
  const refused: Lease[] = [];
  for (const address of ws.live("address")) {
    const now = useOf(ws.data, address);
    const before = store.data.address.get(address.id);
    const stood = before && !before.meta.deleted && before.ip === address.ip;
    if (now === "dynamic" || (stood && (!address.interface || (useOf(store.data, before) === now && (now !== "fixed" || before.interface === address.interface))))) continue;
    const held = heldBy(ws.data, address);
    if (!held) continue;
    const { ends, state } = held.lease;
    if (now === "fixed" && held.named) refused.push(held.lease);
    else ws.warn(state === "active" ? "dhcp.reservation.leased" : "ipam.address.abandoned", `${address.ip} is held until ${ends}`, { kind: "address", id: address.id }, { ip: address.ip, until: ends });
  }
  if (refused.length === 0) return;
  const params = { ip: refused.map((l) => l.addr).join(", "), until: refused.map((l) => l.ends).sort().at(-1) ?? "" };
  throw new Problem("ipam.address.leased", { status: 409, detail: `Taken by another device: ${params.ip}`, params, errors: [fieldError("ip", "ipam.address.leased")] });
}
