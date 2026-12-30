// The pure part of the reserve dialog: the prefill, the checks, the request and the sentences.
import { describe, expect, it } from "vitest";
import { CUT_OCTETS } from "../testkit";
import {
  draftProblems,
  identity,
  identityFields,
  type InterfaceChoice,
  macPrefill,
  namePrefill,
  preview,
  reserveRequest,
  statusChoices,
  statusPrefill,
  type ReserveContext,
  type ReserveDraft,
  windowsSame,
} from "./reserve";

const ctx = (extra: Partial<ReserveContext> = {}): ReserveContext => ({
  address: { id: "a1", ip: "192.0.2.30", vrf: "v1", status: "active", interface: "i1" },
  vrf: "v1",
  hosts: [{ id: "h1", name: "printer-1", mode: "static" }],
  interfaces: [{ id: "i1", name: "eth0", mac: "02:00:5e:10:00:01", client_id: null }],
  scope: { cidr: "192.0.2.0/24", enabled: true },
  serving: true,
  ...extra,
});

const draft = (extra: Partial<ReserveDraft> = {}): ReserveDraft => ({
  ip: "192.0.2.30",
  host: "h1",
  newHost: "",
  iface: "i1",
  newInterface: "eth0",
  mac: "02:00:5e:10:00:01",
  clientId: "",
  status: "active",
  ...extra,
});

const keys = (d: ReserveDraft, c: ReserveContext) => preview(d, c).map((s) => s.key);

describe("the prefill", () => {
  // The device that has the address, and an interface with the identities given.
  const device = { mac: "02:00:5e:10:00:02", clientId: "01:02:00:5e:10:00:02" };
  const nic = (own: Partial<InterfaceChoice>): InterfaceChoice => ({ id: "i1", name: "eth0", mac: null, client_id: null, ...own });
  const OTHER = "02:00:5e:10:00:01";
  it.each<[string, { mac?: string; clientId?: string }, InterfaceChoice | undefined, { mac: string; clientId: string }]>([
    ["a new interface is the device's", {}, undefined, device],
    ["so is one that nothing names a device of", {}, nic({}), device],
    ["the device's own, by its MAC address", {}, nic({ mac: device.mac }), device],
    ["by its client identifier", {}, nic({ mac: OTHER, client_id: "0102005e100002" }), device],
    ["by its Windows key", {}, nic({ windows_key: "02005e100002" }), device],
    ["another device's keeps its MAC address", {}, nic({ mac: OTHER }), { mac: OTHER, clientId: "" }],
    ["its client identifier", {}, nic({ client_id: "ff00aa" }), { mac: "", clientId: "ff00aa" }],
    ["and its Windows key", {}, nic({ windows_key: "02005e100001" }), { mac: "", clientId: "" }],
    ["another MAC address typed leaves the device's identifier behind", { mac: OTHER }, undefined, { mac: OTHER, clientId: "" }],
    ["the device's own typed in another form does not", { mac: "02-00-5E-10-00-02" }, undefined, { mac: "02-00-5E-10-00-02", clientId: device.clientId }],
    ["nor does an empty field", { mac: "" }, undefined, { mac: "", clientId: device.clientId }],
    ["what is typed counts", { mac: OTHER, clientId: "ff" }, nic({ mac: device.mac }), { mac: OTHER, clientId: "ff" }],
    ["an emptied field stays empty", { clientId: "" }, nic({ mac: device.mac }), { mac: device.mac, clientId: "" }],
  ])("fills in one device's identity: %s", (_what, typed, iface, expected) => {
    expect(identityFields(typed, iface, device, true)).toEqual(expected);
  });

  it("fills in the device where nothing names one only when it is free to be there", () => {
    const none = { mac: "", clientId: "" };
    expect(identityFields({}, undefined, device, false)).toEqual(none);
    expect(identityFields({}, nic({}), device, false)).toEqual(none);
    expect(identityFields({}, nic({ mac: device.mac }), device, false)).toEqual(device);
    expect(identityFields({ mac: OTHER }, nic({}), device, false)).toEqual({ mac: OTHER, clientId: "" });
  });

  it("takes the MAC address of the lease, else the observed one", () => {
    expect(macPrefill({ leaseMac: "02-00-5e-10-00-02", observedMac: "02:00:5e:10:00:03" })).toBe("02:00:5e:10:00:02");
    expect(macPrefill({ observedMac: "02:00:5e:10:00:03" })).toBe("02:00:5e:10:00:03");
    expect(macPrefill({})).toBe("");
  });

  it("names a new host after the first label of the DNS name, else the lease's host name, else the observed name", () => {
    expect(namePrefill({ dnsName: "Scanner.example.test", leaseHostname: "other" })).toBe("scanner");
    expect(namePrefill({ leaseHostname: "Living Room TV" })).toBe("living-room-tv");
    expect(namePrefill({ observedName: "cam_door.example.test" })).toBe("cam-door");
    expect(namePrefill({})).toBe("");
  });

  it("keeps an active or planned status and offers planned only where IPAM allows it", () => {
    expect(statusPrefill("planned")).toBe("planned");
    expect(statusPrefill("reserved")).toBe("active");
    expect(statusPrefill(undefined)).toBe("active");
    expect(statusChoices("active")).toEqual(["active"]);
    expect(statusChoices("planned")).toEqual(["active", "planned"]);
    expect(statusChoices(undefined)).toEqual(["active", "planned"]);
  });
});

describe("the checks", () => {
  it("needs a MAC address or a client identifier", () => {
    const c = ctx({ interfaces: [{ id: "i1", name: "eth0", mac: null, client_id: null }] });
    expect(draftProblems(draft({ mac: "" }), c)).toEqual({ identity: "dhcp.reserve.check.identity" });
    expect(draftProblems(draft({ mac: "", clientId: "01:02" }), c)).toEqual({});
  });

  it("refuses a malformed MAC address, client identifier, host name and address", () => {
    expect(draftProblems(draft({ mac: "02:00" }), ctx()).mac).toBe("dhcp.reserve.check.mac");
    expect(draftProblems(draft({ clientId: "xyz" }), ctx()).client_id).toBe("dhcp.reserve.check.client_id");
    expect(draftProblems(draft({ host: "new", newHost: "living room" }), ctx()).host_name).toBe("dhcp.reserve.check.host_name");
    expect(draftProblems(draft({ ip: "nope" }), ctx({ address: undefined })).ip).toBe("dhcp.reserve.check.ip");
  });

  it.each(CUT_OCTETS)("refuses the client identifier %j, an address or cut octets", (clientId) => {
    expect(draftProblems(draft({ clientId }), ctx())).toEqual({ client_id: "dhcp.reserve.check.client_id" });
  });

  it("keys the reservation by the client identifier when there is one", () => {
    expect(identity(draft(), ctx())).toEqual({ kind: "mac", value: "02:00:5e:10:00:01" });
    expect(identity(draft({ clientId: "0102005e100001" }), ctx())).toEqual({ kind: "client_id", value: "01:02:00:5e:10:00:01" });
  });
});

describe("the request", () => {
  it("names the existing host and interface of an IPAM address", () => {
    expect(reserveRequest(draft(), ctx())).toEqual({
      address: "a1",
      body: { host: "h1", interface: "i1", mac: "02:00:5e:10:00:01", status: "active" },
    });
  });

  it("names the address by value when IPAM does not hold it, with a new host and interface", () => {
    const d = draft({ ip: "192.0.2.21", host: "new", newHost: "laptop", iface: "new", newInterface: "wlan0", clientId: "01:02" });
    expect(reserveRequest(d, ctx({ address: undefined, interfaces: [] }))).toEqual({
      body: { ip: "192.0.2.21", vrf: "v1", new_host: "laptop", new_interface: "wlan0", mac: "02:00:5e:10:00:01", client_id: "0102", status: "active" },
    });
  });

  it("clears the interface's client identifier when the field is emptied", () => {
    const c = ctx({ interfaces: [{ id: "i1", name: "eth0", mac: "02:00:5e:10:00:01", client_id: "0102" }] });
    expect(reserveRequest(draft(), c).body.client_id).toBeNull();
  });
});

describe("the sentences", () => {
  it("say that a static host becomes reserved and what stays", () => {
    expect(keys(draft(), ctx())).toEqual([
      "dhcp.reserve.will.host_mode",
      "dhcp.reserve.will.interface_mac_kept",
      "dhcp.reserve.will.address_kept",
      "dhcp.reserve.will.keyed_mac",
      "dhcp.reserve.will.scope_served",
    ]);
  });

  it("say that nothing changes when the reservation is in place", () => {
    const c = ctx({ hosts: [{ id: "h1", name: "printer-1", mode: "reserved" }] });
    expect(keys(draft(), c)[0]).toBe("dhcp.reserve.will.nothing");
  });

  it("say that a MAC address is replaced, the address moves and the scope is disabled", () => {
    const c = ctx({ address: { id: "a1", ip: "192.0.2.30", vrf: "v1", status: "planned", interface: null }, scope: { cidr: "192.0.2.0/24", enabled: false } });
    const sentences = preview(draft({ mac: "02:00:5e:10:00:09", status: "active" }), c);
    expect(sentences.map((s) => s.key)).toEqual([
      "dhcp.reserve.will.host_mode",
      "dhcp.reserve.will.interface_mac_replaced",
      "dhcp.reserve.will.address_bound",
      "dhcp.reserve.will.address_status",
      "dhcp.reserve.will.keyed_mac",
      "dhcp.reserve.will.scope_disabled",
    ]);
    expect(sentences[1]?.args).toEqual({ name: "eth0", mac: "02:00:5e:10:00:09", old: "02:00:5e:10:00:01" });
  });

  it("say that the server does not serve the scope now", () => {
    expect(keys(draft(), ctx({ serving: false }))).toContain("dhcp.reserve.will.not_serving");
  });
});

describe("the Windows key typed again", () => {
  const windows = ctx({ interfaces: [{ id: "i1", name: "eth0", mac: null, client_id: null, windows_key: "0100005e100001" }] });
  it("is the bare key as the client identifier of the interface that holds it", () => {
    expect(windowsSame(draft({ mac: "", clientId: "01:00:00:5E:10:00:01" }), windows)).toBe(true);
    expect(windowsSame(draft({ mac: "", clientId: "ff:01:00:00:5e:10:00:01" }), windows)).toBe(false);
    expect(windowsSame(draft({ mac: "", clientId: "" }), windows)).toBe(false);
    expect(windowsSame(draft({ clientId: "01:00:00:5e:10:00:01" }), ctx())).toBe(false);
  });

  it("says in the preview that the key goes, and sends no key and no cleared client identifier", () => {
    const d = draft({ mac: "02:00:5e:10:00:01", clientId: "01:02:00:5e:10:00:01" });
    expect(keys(d, windows)).toContain("dhcp.reserve.will.windows_key_replaced");
    expect(keys(d, ctx())).not.toContain("dhcp.reserve.will.windows_key_replaced");
    // Without a MAC address or a client identifier the save changes nothing, and the key stays.
    expect(keys(draft({ mac: "", clientId: "" }), windows)).not.toContain("dhcp.reserve.will.windows_key_replaced");
    expect(reserveRequest(d, windows).body).toEqual({ host: "h1", interface: "i1", mac: "02:00:5e:10:00:01", client_id: "0102005e100001", status: "active" });
    expect(reserveRequest(draft({ clientId: "" }), windows).body).not.toHaveProperty("client_id");
  });
});
