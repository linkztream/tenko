// The reserve routes of the mock API: the rows written together with one audit record, the
// refusals that write nothing (no scope, no identity, another reserved host), the dry run, the
// value route, who may write, and the lease that becomes its client's reservation.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { api } from "../client";
import { ApiError } from "../problem";
import { signInAlex } from "../../auth/account/testkit";
import { signInWithRoles } from "../../auth/scope-testkit";
import { setSessionForTest } from "../../auth/session";
import { audit } from "./audit-store";
import { ADDRESS_IDS, HOST_IDS, ipamState } from "./ipam/api";
import { dhcpLeaseState, grantMockLease } from "./routes-dhcp-leases";

beforeEach(async () => {
  await signInAlex();
});

afterEach(() => {
  setSessionForTest(null);
});

async function refusal(run: () => Promise<unknown>): Promise<ApiError> {
  try {
    await run();
  } catch (err) {
    if (err instanceof ApiError) return err;
    throw err;
  }
  throw new Error("the request was not refused");
}

const reserve = (id: string, body: Record<string, unknown>, dryRun = false) =>
  api.post("/api/v1/addresses/{id}/reserve", { path: { id }, query: dryRun ? { dry_run: true } : undefined, body: body as never });

describe("reserving an address", () => {
  it("writes the host, the interface and the address with one audit record", async () => {
    const before = audit.records.length;
    const result = await reserve(ADDRESS_IDS["192.0.2.30"] as string, { mac: "02:00:5e:10:00:30" });
    expect(result.host?.mode).toBe("reserved");
    expect(result.interface?.mac).toBe("02:00:5e:10:00:30");
    expect(result.unchanged).toBe(false);
    expect(audit.records.slice(before).map((r) => r.draft.action)).toEqual(["ipam.address.reserve"]);
    const again = await reserve(ADDRESS_IDS["192.0.2.30"] as string, { mac: "02:00:5e:10:00:30" });
    expect(again.unchanged).toBe(true);
  });

  it("writes nothing on a dry run", async () => {
    const result = await reserve(ADDRESS_IDS["192.0.2.30"] as string, { mac: "02:00:5e:10:00:30" }, true);
    expect(result.dry_run).toBe(true);
    expect(result.host?.mode).toBe("reserved");
    expect(ipamState().data.host.get(HOST_IDS["printer-1"] as string)?.mode).toBe("static");
  });

  it("refuses a network without a scope, an interface without identity and another host's client", async () => {
    expect((await refusal(() => reserve(ADDRESS_IDS["198.51.100.44"] as string, {}))).code).toBe("dhcp.scope.not_found");
    const created = await api.post("/api/v1/addresses", { body: { ip: "192.0.2.78" } as never });
    const id = created.item?.id as string;
    expect((await refusal(() => reserve(id, { new_host: "nomac" }))).code).toBe("dhcp.reservation.no_identity");
    expect((await refusal(() => reserve(id, { new_host: "twin", mac: "00:00:5e:00:53:29" }))).code).toBe("dhcp.reservation.conflict");
    expect([...ipamState().data.host.values()].some((h) => h.name === "nomac" || h.name === "twin")).toBe(false);
  });

  it("refuses an address another reserved host holds", async () => {
    const err = await refusal(() => reserve(ADDRESS_IDS["192.0.2.41"] as string, { new_host: "other", mac: "02:00:5e:10:00:41" }));
    expect(err.code).toBe("dhcp.reservation.conflict");
    expect(err.params.address).toBe("192.0.2.41");
  });

  it("gives a reserved address to another host when the request names the one that has it, on both routes", async () => {
    const id = ADDRESS_IDS["192.0.2.41"] as string;
    const old = HOST_IDS["thermostat-1"] as string;
    const body = { new_host: "thermostat-2", mac: "02:00:5e:10:00:41" };
    const before = audit.records.length;
    const send = [
      (expect: object, dryRun: boolean) => reserve(id, { ...body, expect }, dryRun),
      (expect: object, dryRun: boolean) => api.post("/api/v1/addresses/reserve", { query: dryRun ? { dry_run: true } : undefined, body: { ...body, ip: "192.0.2.41", expect } as never }),
    ];
    for (const post of send) {
      for (const dryRun of [true, false]) {
        expect((await refusal(() => post({ address: "192.0.2.41" }, dryRun))).code).toBe("dhcp.reservation.conflict");
        for (const wrong of [null, HOST_IDS["printer-1"]]) expect((await refusal(() => post({ reserved_for: wrong }, dryRun))).code).toBe("ipam.plan.stale");
      }
      const { warnings } = await post({ reserved_for: old }, true);
      expect(warnings.map((w) => [w.code, w.params, w.requires_ack])).toEqual([["dhcp.reservation.other_host", { ip: "192.0.2.41", host: "thermostat-1" }, false]]);
    }
    expect(audit.records).toHaveLength(before);
    const row = ipamState().data.address.get(id)!;
    const given = await reserve(id, { ...body, expect: { reserved_for: old } });
    expect(given.address).toMatchObject({ id, interface: given.interface?.id, dns_name: row.dns_name });
    expect(ipamState().data.host.get(old)?.mode).toBe("reserved");
    // The same yes a second time: the address is the new host's.
    expect((await refusal(() => reserve(id, { ...body, expect: { reserved_for: old } }))).code).toBe("ipam.plan.stale");
  });

  it("warns that it takes the address from another host, and of none when no other host has it", async () => {
    const id = ADDRESS_IDS["192.0.2.30"] as string;
    const body = { new_host: "scanner-1", mac: "02:00:5e:10:00:30" };
    for (const dryRun of [true, false]) {
      const { warnings } = await reserve(id, body, dryRun);
      expect(warnings.map((w) => [w.code, w.object?.id, w.params, w.requires_ack])).toEqual([["dhcp.reservation.other_host", id, { ip: "192.0.2.30", host: "printer-1" }, false]]);
    }
    // It is the new host's own now.
    expect((await reserve(id, { mac: "02:00:5e:10:00:30" })).warnings).toEqual([]);
    const created = await api.post("/api/v1/addresses", { body: { ip: "192.0.2.78" } as never });
    expect((await reserve(created.item?.id as string, { new_host: "scanner-2", mac: "02:00:5e:10:00:78" })).warnings).toEqual([]);
  });

  it("refuses, on both routes and in the dry run, what the caller saw of the address when it is no longer so", async () => {
    const id = ADDRESS_IDS["192.0.2.30"] as string;
    grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.30" });
    const on = ipamState().data.address.get(id)?.interface ?? null;
    const now = { address: "192.0.2.30", interface: on, leased_to: "0100005e005377", reserved_for: null };
    const body = { new_host: "scanner-1", mac: "02:00:5e:10:00:30" };
    const send = [
      (expect: object, dryRun: boolean) => reserve(id, { ...body, expect }, dryRun),
      (expect: object, dryRun: boolean) => api.post("/api/v1/addresses/reserve", { query: dryRun ? { dry_run: true } : undefined, body: { ...body, ip: "192.0.2.30", expect } as never }),
    ];
    for (const post of send) {
      for (const dryRun of [true, false]) {
        for (const wrong of [{ address: null }, { address: "192.0.2.50" }, { interface: null }, { leased_to: null }, { leased_to: "" }, { leased_to: "0100005e005378" }, { reserved_for: HOST_IDS["printer-1"] }]) {
          const err = await refusal(() => post({ ...now, ...wrong }, dryRun));
          expect([err.status, err.code], JSON.stringify(wrong)).toEqual([409, "ipam.plan.stale"]);
        }
      }
      expect((await refusal(() => post({ lease: null }, true))).code).toBe("sys.invalid_request");
      for (const right of [now, {}, { interface: on }]) expect((await post(right, true)).dry_run).toBe(true);
    }
    // A device answered at the address: no client has it.
    Object.assign(dhcpLeaseState().leases.find((l) => l.addr === "192.0.2.30")!, { state: "abandoned" });
    expect((await refusal(() => reserve(id, { ...body, expect: now }))).code).toBe("ipam.plan.stale");
    expect((await reserve(id, { ...body, expect: { ...now, leased_to: "" } })).host?.name).toBe("scanner-1");
  });

  it("creates the address of the value route and refuses a viewer", async () => {
    const result = await api.post("/api/v1/addresses/reserve", { body: { ip: "192.0.2.79", new_host: "laptop2", mac: "02:00:5e:10:00:79" } as never });
    expect(result.address?.ip).toBe("192.0.2.79");
    expect(result.address?.interface).toBe(result.interface?.id);
    await signInWithRoles(["viewer"]);
    expect((await refusal(() => reserve(ADDRESS_IDS["192.0.2.30"] as string, { mac: "02:00:5e:10:00:30" }))).status).toBe(403);
  });

  /** A DHCPv6 lease of the client with the DUID-LL of docMac(0x10) outside the pool, where a reservation may be. */
  function leaseAt(addr: string) {
    const template = dhcpLeaseState().leases.find((l) => l.addr === "2001:db8:0:10::100")!;
    const lease = { ...template, addr };
    dhcpLeaseState().leases.push(lease);
    return lease;
  }

  it("marks a DHCPv6 lease as its client's reservation when the reserved interface has the client's MAC address (WP9.4)", async () => {
    leaseAt("2001:db8:0:10::41");
    const result = await api.post("/api/v1/addresses/reserve", { body: { ip: "2001:db8:0:10::41", new_host: "pc-1", mac: "00:00:5e:00:53:10" } as never });
    expect(result.address?.ip).toBe("2001:db8:0:10::41");
    const page = await api.get("/api/v1/dhcp/leases", { query: { family: "v6", addr: "2001:db8:0:10::41" } });
    expect(page.items[0]?.reserved).toBe(true);
    expect(page.items[0]?.host).toBe(result.host?.id);
    expect(dhcpLeaseState().leases.find((l) => l.addr === "2001:db8:0:10::41")?.reserved).toBe(false);
  });

  it("does not mark a DHCPv6 lease whose client has another MAC address than the reserved interface", async () => {
    leaseAt("2001:db8:0:10::42");
    const result = await api.post("/api/v1/addresses/reserve", { body: { ip: "2001:db8:0:10::42", new_host: "pc-9", mac: "02:00:5e:10:00:09" } as never });
    const page = await api.get("/api/v1/dhcp/leases", { query: { family: "v6", addr: "2001:db8:0:10::42" } });
    expect(page.items[0]?.reserved).toBe(false);
    expect(page.items[0]?.host).toBeUndefined();
    expect(result.host?.mode).toBe("reserved");
  });

  it("marks the lease of a reserved client as its reservation, with the host", async () => {
    grantMockLease({ mac: "00:00:5e:00:53:29", addr: "192.0.2.41" });
    const page = await api.get("/api/v1/dhcp/leases", { query: { addr: "192.0.2.41" } });
    expect(page.items[0]?.reserved).toBe(true);
    expect(page.items[0]?.host).toBe(HOST_IDS["thermostat-1"]);
    expect(dhcpLeaseState().leases.find((l) => l.addr === "192.0.2.41")?.reserved).toBe(false);
  });

  it("names a host on another lease of its client only when the host has a reservation in the scope", async () => {
    // The lease of laptop-ak at an address of the pool; its host has 192.0.2.20.
    const read = async () => (await api.get("/api/v1/dhcp/leases", { query: { addr: "192.0.2.104" } })).items[0]!;
    expect(await read()).toMatchObject({ reserved: false });
    expect((await read()).host).toBeUndefined();
    const hosts = ipamState().data.host;
    const id = HOST_IDS["laptop-ak"] as string;
    hosts.set(id, { ...hosts.get(id)!, mode: "reserved" });
    expect(await read()).toMatchObject({ reserved: false, host: id });
  });
});
