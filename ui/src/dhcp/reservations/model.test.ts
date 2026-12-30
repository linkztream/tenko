import { describe, expect, it } from "vitest";
import type { Address, Interface } from "../../api/types";
import type { Scope } from "../types";
import { hasLeaseToRead, heldByReserved, hexDigits, identity6Of, identityOf, ofOneTakeover, optionSpaceOf, reservationRows, sameClient, sameClient6, scopeFor, stateOf } from "./model";

const VRF = "0190d1c2-0000-7000-8000-000000000001";
const OTHER_VRF = "0190d1c2-0000-7000-8000-000000000002";
const META = { revision: 1, tags: [], custom: {} };

const iface = (id: string, extra: Partial<Interface> = {}, deleted = false): Interface =>
  ({ id, host: "h", name: id, meta: { ...META, ...(deleted ? { deleted: { at: "2025-01-01T00:00:00Z" } } : {}) }, ...extra }) as unknown as Interface;
const address = (ip: string, interfaceId: string | null, extra: Partial<Address> = {}, deleted = false): Address =>
  ({ id: `a-${ip}`, ip, vrf: VRF, status: "active", interface: interfaceId, prefix: "p", meta: { ...META, ...(deleted ? { deleted: { at: "2025-01-01T00:00:00Z" } } : {}) }, ...extra }) as unknown as Address;
const scope = (prefix: string, cidr: string, extra: Partial<Scope> = {}): Scope => ({ prefix, cidr, vrf: VRF, enabled: true, ...extra }) as unknown as Scope;

const LAN = scope("lan", "192.0.2.0/24");
const MAC = "00:00:5e:00:53:29";

describe("the identity of an interface", () => {
  it("prefers the client identifier to the MAC address", () => {
    expect(identityOf({ client_id: "01:00:00:5e:00:53:29", mac: MAC })).toEqual({ kind: "client_id", value: "01:00:00:5e:00:53:29" });
    expect(identityOf({ mac: MAC })).toEqual({ kind: "mac", value: MAC });
    expect(identityOf({ client_id: null, mac: MAC })).toEqual({ kind: "mac", value: MAC });
    expect(identityOf({ client_id: "", mac: "" })).toBeUndefined();
    expect(identityOf({})).toBeUndefined();
  });

  it("keys an interface without a client identifier and a MAC address by its Windows key", () => {
    expect(identityOf({ windows_key: "0100005e005329" })).toEqual({ kind: "windows", value: "0100005e005329" });
    expect(identityOf({ mac: MAC, windows_key: "0100005e005329" })).toEqual({ kind: "mac", value: MAC });
    expect(identityOf({ windows_key: "" })).toBeUndefined();
  });

  it("reads hexadecimal with or without separators", () => {
    expect(hexDigits("00:00:5E:00:53:29")).toBe("00005e005329");
    expect(hexDigits("00005e005329")).toBe("00005e005329");
  });
});

describe("the scope of an address", () => {
  it("takes the most specific network of the same VRF that contains the address", () => {
    const wide = scope("wide", "192.0.0.0/16");
    expect(scopeFor({ ip: "192.0.2.41", vrf: VRF }, [wide, LAN])?.prefix).toBe("lan");
    expect(scopeFor({ ip: "192.0.9.1", vrf: VRF }, [wide, LAN])?.prefix).toBe("wide");
    expect(scopeFor({ ip: "198.51.100.5", vrf: VRF }, [wide, LAN])).toBeUndefined();
    expect(scopeFor({ ip: "192.0.2.41", vrf: OTHER_VRF }, [LAN])).toBeUndefined();
    expect(scopeFor({ ip: "not an address", vrf: VRF }, [LAN])).toBeUndefined();
  });
});

describe("the state of a reservation", () => {
  const identity = { kind: "mac", value: MAC } as const;
  it("asks for the identity first, then the scope, then the scope's switch, then the role", () => {
    expect(stateOf(undefined, undefined, false)).toBe("no_identity");
    expect(stateOf(undefined, LAN, true)).toBe("no_identity");
    expect(stateOf(identity, undefined, true)).toBe("no_scope");
    expect(stateOf(identity, scope("lan", "192.0.2.0/24", { enabled: false }), true)).toBe("scope_disabled");
    expect(stateOf(identity, LAN, false)).toBe("not_serving");
    expect(stateOf(identity, LAN, true)).toBe("served");
  });

  it("reads leases only where a reservation is made", () => {
    expect(["served", "scope_disabled", "not_serving"].every((s) => hasLeaseToRead(s as never))).toBe(true);
    expect(hasLeaseToRead("no_scope")).toBe(false);
    expect(hasLeaseToRead("no_identity")).toBe(false);
  });
});

describe("the rows of a host", () => {
  const eth0 = iface("eth0", { mac: MAC });
  it("has one row per live address of status active or planned on a live interface, the IPv4 ones first, by address", () => {
    const { rows } = reservationRows(
      [eth0, iface("eth1", { mac: "00:00:5e:00:53:2a" }, true), iface("eth2")],
      [
        address("192.0.2.50", "eth0", { status: "planned" }),
        address("192.0.2.41", "eth0"),
        address("192.0.2.42", "eth0", { status: "deprecated" }),
        address("192.0.2.43", "eth0", { status: "reserved" }),
        address("192.0.2.44", "eth0", {}, true),
        address("192.0.2.45", "eth1"),
        address("192.0.2.46", null),
        address("192.0.2.47", "eth2"),
        address("2001:db8:0:10::41", "eth0"),
        address("2001:db8:0:10::42", "eth0"),
      ],
      [LAN],
      true,
    );
    expect(rows.map((r) => [r.address.ip, r.family, r.state])).toEqual([
      ["192.0.2.41", "v4", "served"],
      ["192.0.2.47", "v4", "no_identity"],
      ["192.0.2.50", "v4", "duplicate"],
      ["2001:db8:0:10::41", "v6", "no_scope"],
      ["2001:db8:0:10::42", "v6", "no_scope"],
    ]);
  });

  it("keys an IPv6 address by the DUID of the interface, else its MAC address, inside a DHCPv6 scope", () => {
    const lan6 = scope("lan6", "2001:db8:0:10::/64");
    const { rows } = reservationRows(
      [iface("eth0", { mac: MAC, duid: "00:03:00:01:00:00:5e:00:53:29" }), iface("eth1", { mac: "00:00:5e:00:53:2a" }), iface("eth2")],
      [address("2001:db8:0:10::1", "eth0"), address("2001:db8:0:10::2", "eth1"), address("2001:db8:0:10::3", "eth2"), address("2001:db8:0:10::4", "eth0", { status: "deprecated" })],
      [LAN, lan6],
      true,
    );
    expect(rows.map((r) => [r.address.ip, r.identity?.kind, r.state, r.scope?.prefix])).toEqual([
      ["2001:db8:0:10::1", "duid", "served", "lan6"],
      ["2001:db8:0:10::2", "mac", "served", "lan6"],
      ["2001:db8:0:10::3", undefined, "no_identity", "lan6"],
    ]);
  });

  it("keys the reservation by the client identifier when the interface has one", () => {
    const { rows } = reservationRows([iface("eth0", { mac: MAC, client_id: "010203" })], [address("192.0.2.41", "eth0")], [LAN], true);
    expect(rows[0]?.identity).toEqual({ kind: "client_id", value: "010203" });
  });

  it("says which address a device gets when it has several reserved in one network: the first by interface and id", () => {
    const off = scope("off", "198.51.100.0/24", { enabled: false });
    const lan6 = scope("lan6", "2001:db8:0:10::/64");
    const { rows } = reservationRows(
      [eth0, iface("eth1", { mac: "00-00-5E-00-53-29" }), iface("eth2", { mac: "00:00:5e:00:53:2a" }), iface("eth3", { mac: MAC, client_id: "ff00aa" })],
      [
        address("192.0.2.41", "eth0", { id: "b" }),
        address("192.0.2.50", "eth0", { id: "a" }),
        address("192.0.2.51", "eth1", { id: "0" }),
        address("192.0.2.52", "eth2"),
        address("192.0.2.53", "eth3"),
        address("198.51.100.7", "eth0", { id: "c" }),
        address("198.51.100.8", "eth0", { id: "d" }),
        address("203.0.113.9", "eth0"),
        address("203.0.113.10", "eth0"),
        address("2001:db8:0:10::1", "eth0", { id: "e" }),
        address("2001:db8:0:10::2", "eth0", { id: "f" }),
      ],
      [LAN, off, lan6],
      true,
    );
    expect(rows.map((r) => [r.address.ip, r.state, r.gets])).toEqual([
      ["192.0.2.41", "duplicate", "192.0.2.50"],
      ["192.0.2.50", "served", undefined],
      ["192.0.2.51", "duplicate", "192.0.2.50"],
      ["192.0.2.52", "served", undefined],
      ["192.0.2.53", "served", undefined],
      ["198.51.100.7", "scope_disabled", undefined],
      ["198.51.100.8", "scope_disabled", undefined],
      ["203.0.113.9", "no_scope", undefined],
      ["203.0.113.10", "no_scope", undefined],
      ["2001:db8:0:10::1", "served", undefined],
      ["2001:db8:0:10::2", "duplicate", "2001:db8:0:10::1"],
    ]);
    // A server without the role gives out neither.
    const idle = reservationRows([eth0], [address("192.0.2.41", "eth0"), address("192.0.2.50", "eth0")], [LAN], false);
    expect(idle.rows.map((r) => [r.state, r.gets])).toEqual([["not_serving", undefined], ["not_serving", undefined]]);
  });

  it("marks an address outside every scope and a disabled scope", () => {
    const off = scope("off", "198.51.100.0/24", { enabled: false });
    const { rows } = reservationRows([eth0], [address("192.0.2.41", "eth0"), address("198.51.100.7", "eth0"), address("203.0.113.9", "eth0")], [LAN, off], false);
    expect(rows.map((r) => [r.address.ip, r.state])).toEqual([
      ["192.0.2.41", "not_serving"],
      ["198.51.100.7", "scope_disabled"],
      ["203.0.113.9", "no_scope"],
    ]);
  });
});

describe("the options of an interface", () => {
  const eth0 = iface("eth0");
  const V4 = address("192.0.2.41", "eth0");
  const V6 = address("2001:db8:0:10::41", "eth0");

  it("takes the codes of the family its reservations have, and of both when they have both or none is known", () => {
    expect(optionSpaceOf(eth0, [V4])).toBe("dhcp4");
    expect(optionSpaceOf(eth0, [V6])).toBe("dhcp6");
    expect(optionSpaceOf(eth0, [V4, V6])).toBe("both");
    expect(optionSpaceOf(eth0, [])).toBe("both");
  });

  it("does not count an address that is deleted, reserves nothing or belongs to another interface", () => {
    expect(optionSpaceOf(eth0, [V4, address("2001:db8:0:10::42", "eth0", {}, true)])).toBe("dhcp4");
    expect(optionSpaceOf(eth0, [V4, address("2001:db8:0:10::43", "eth0", { status: "deprecated" })])).toBe("dhcp4");
    expect(optionSpaceOf(eth0, [V4, address("2001:db8:0:10::44", "eth1")])).toBe("dhcp4");
  });

  it("is a takeover's when the same run made and last changed the interface", () => {
    const by = (delegation?: string | null) => ({ at: "2025-01-01T00:00:00Z", by: { kind: "user", id: "u", session: "s", strength: "password", delegation } });
    const made = (created: unknown, updated: unknown) => ofOneTakeover({ meta: { ...META, created, updated } } as unknown as Interface);
    expect(made(by("run-1"), by("run-1"))).toBe(true);
    expect(made(by("run-1"), by("run-2"))).toBe(false);
    expect(made(by("run-1"), by())).toBe(false);
    expect(made(by(), by("run-1"))).toBe(false);
    expect(made(by(), by())).toBe(false);
    expect(made(by(null), by(null))).toBe(false);
    const system = { at: "2025-01-01T00:00:00Z", by: { kind: "system", component: "api" } };
    expect(made(system, system)).toBe(false);
  });
});

describe("the identity of an interface for DHCPv6", () => {
  it("prefers the DUID to the MAC address and ignores the client identifier", () => {
    expect(identity6Of({ duid: "00:03:00:01:00:00:5e:00:53:29", mac: MAC })).toEqual({ kind: "duid", value: "00:03:00:01:00:00:5e:00:53:29" });
    expect(identity6Of({ mac: MAC })).toEqual({ kind: "mac", value: MAC });
    expect(identity6Of({ duid: null, mac: "" })).toBeUndefined();
    expect(identity6Of({})).toBeUndefined();
  });
});

describe("whether a DHCPv6 lease is held by the client of the reservation", () => {
  const duid = { kind: "duid", value: "00:03:00:01:00:00:5e:00:53:29" } as const;
  const mac = { kind: "mac", value: MAC } as const;
  it("compares the DUIDs when the reservation is keyed by one", () => {
    expect(sameClient6(duid, {}, { duid: "00030001" + "00005e005329" })).toBe(true);
    expect(sameClient6(duid, {}, { duid: "00030001" + "00005e00532b" })).toBe(false);
  });

  it("compares the MAC address with the lease's otherwise, and trusts a lease that has none", () => {
    expect(sameClient6(mac, { mac: MAC }, { mac: "00:00:5E:00:53:29" })).toBe(true);
    expect(sameClient6(mac, { mac: MAC }, { mac: "00:00:5e:00:53:2b" })).toBe(false);
    expect(sameClient6(mac, { mac: MAC }, { duid: "0002000000090c0c0c0c01" })).toBe(true);
  });

  it("picks the rule by the family of the lease, and a lease without a client key counts as the same", () => {
    expect(heldByReserved(mac, { mac: MAC }, { family: "v6", mac: "00:00:5e:00:53:2b" })).toBe(false);
    expect(heldByReserved(mac, { mac: MAC }, { family: "v4", client: { htype: 1, chaddr: "00005e00532b" } })).toBe(false);
    expect(heldByReserved(mac, { mac: MAC }, { family: "v4" })).toBe(true);
    expect(sameClient(mac, { mac: MAC }, undefined)).toBe(true);
    expect(sameClient(mac, { mac: MAC }, null)).toBe(true);
  });
});

describe("whether the lease is held by the client of the reservation", () => {
  const client = (chaddr: string, client_id?: string) => ({ htype: 1, chaddr, ...(client_id ? { client_id } : {}) });
  it("compares the MAC address of a reservation with the hardware address of the lease", () => {
    const identity = { kind: "mac", value: MAC } as const;
    expect(sameClient(identity, { mac: MAC }, client("00005e005329"))).toBe(true);
    expect(sameClient(identity, { mac: MAC }, client("00005e00532b"))).toBe(false);
  });

  it("compares the client identifier when both sides have one", () => {
    const identity = { kind: "client_id", value: "01:00:00:5e:00:53:29" } as const;
    expect(sameClient(identity, { mac: MAC, client_id: identity.value }, client("00005e00532b", "0100005e005329"))).toBe(true);
    expect(sameClient(identity, { mac: MAC, client_id: identity.value }, client("00005e005329", "0100005e00532b"))).toBe(false);
    // A lease without a client identifier is compared by the interface's MAC address.
    expect(sameClient(identity, { mac: MAC, client_id: identity.value }, client("00005e005329"))).toBe(true);
    expect(sameClient(identity, { mac: MAC, client_id: identity.value }, client("00005e00532b"))).toBe(false);
  });

  it("compares a Windows key with the client identifier without its type octet, else with the hardware address", () => {
    const key = { kind: "windows", value: "00005e005329" } as const;
    for (const type of ["00", "01", "ff"]) expect(sameClient(key, {}, client("00005e00532b", `${type}00005e005329`))).toBe(true);
    expect(sameClient(key, {}, client("00005e005329"))).toBe(true);
    expect(sameClient(key, {}, client("00005e005329", "0100005e00532b"))).toBe(false);
    expect(sameClient(key, {}, client("00005e00532b"))).toBe(false);
  });

  it("reads a 7-octet Windows key that starts with 01 as one key, not as a type and a MAC address", () => {
    const key = { kind: "windows", value: "0100005e005329" } as const;
    expect(sameClient(key, {}, client("00005e005329", "ff0100005e005329"))).toBe(true);
    expect(sameClient(key, {}, client("00005e005329", "0100005e005329"))).toBe(false);
    expect(sameClient(key, {}, client("00005e005329"))).toBe(false);
  });

  it("does not warn when there is nothing to compare", () => {
    expect(sameClient({ kind: "client_id", value: "0102" }, {}, client("00005e00532b"))).toBe(true);
  });
});
