// The DHCP reservations block of a reserved host: a host with a MAC address in a served scope with
// an active lease, a lease held by another client, an address in no scope, an interface without
// identity, a disabled scope, a server where the dhcp role does not run, the block hiding itself
// where DHCP is off or not readable, and a lease that arrives while the page is open. DHCPv6 (WP9.4):
// a reservation keyed by the interface's DUID, one keyed by its MAC address, an address without
// either, and a lease held by another DUID or another MAC address. A Windows key: the hint, and the
// replace by the lease's identifier offered, held while a mirror covers the scope or the mirrors
// cannot be read, or absent where the principal may not reserve or the lease is not the client's.
// The options of the interface in a dialog: its families, who may save, the word on a takeover.
import { cleanup, fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { events, type ApiEvent } from "../../api/events";
import { db } from "../../api/mock/db";
import { DHCP_IDS } from "../../api/mock/dhcp-model";
import { IPAM_IDS } from "../../api/mock/ipam/api";
import { server } from "../../api/mock/node";
import { dhcpState } from "../../api/mock/routes-dhcp";
import { seedMirror } from "../../api/mock/routes-migrate";
import { docMac, grantMockLease } from "../../api/mock/routes-dhcp-leases";
import type { Address, Host, Interface } from "../../api/types";
import type { MirrorItem } from "../../migrate/api";
import { axeViolations } from "../../app/testing/axe";
import { renderRoute } from "../../app/testing/render";
import { signInAlex } from "../../auth/account/testkit";
import { may } from "../../auth/gate";
import { signInWithRoles } from "../../auth/scope-testkit";
import { setSessionForTest } from "../../auth/session";
import { setLocale } from "../../i18n";
import { dhcpNoService, dhcpSwitchedOff, recordIfMatch } from "../testkit";
import HostReservations from "./HostReservations";

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  setSessionForTest(null);
  await setLocale("en");
});

const VRF = IPAM_IDS.vrf.default;
const STAMPED = { at: "2025-01-01T00:00:00Z", by: { kind: "system", component: "api" } };
const META = { revision: 1, tags: [], custom: {}, created: STAMPED, updated: STAMPED };
const MAC = "00:00:5e:00:53:29";
const OTHER_MAC = "00:00:5e:00:53:7f";

const host = { id: "host-1", name: "thermostat-1", mode: "reserved", lock: false, meta: META } as unknown as Host;
const eth0 = (extra: Partial<Interface> = {}) => ({ id: "if-1", host: "host-1", name: "eth0", mac: MAC, meta: META, ...extra }) as unknown as Interface;
const addr = (ip: string, extra: Partial<Address> = {}) => ({ id: `ad-${ip}`, ip, vrf: VRF, status: "active", interface: "if-1", prefix: "p", meta: META, ...extra }) as unknown as Address;

const page = (items: unknown[]) => HttpResponse.json({ items, next_cursor: null, revision: 1 });
/** Shows the block; `known` is what IPAM answers for the host: its interfaces and its addresses (left out: the read fails). */
function show(interfaces: Interface[], addresses: Address[], known: { interfaces?: Interface[]; addresses?: Address[] } = { interfaces, addresses }) {
  server.use(
    http.get("/api/v1/hosts/host-1/interfaces", () => (known.interfaces ? page(known.interfaces) : problem(500, "sys.internal"))),
    http.get("/api/v1/addresses", ({ request }) => (known.addresses && new URL(request.url).searchParams.get("host") === host.id ? page(known.addresses) : problem(500, "sys.internal"))),
  );
  return renderRoute(() => <HostReservations host={host} interfaces={interfaces} addresses={addresses} />, { url: "/ipam/hosts/thermostat-1", path: "/ipam/hosts/:fqdn" });
}
const rows = () => screen.queryAllByTestId("host-reservation");
const rowOf = (ip: string) => rows().find((r) => r.dataset.key === ip) as HTMLElement;
/** Waits until the block has its rows (it shows nothing before the DHCP data is there). */
const loaded = async (count = 1) => {
  await screen.findByTestId("host-reservations");
  await waitFor(() => expect(rows()).toHaveLength(count));
};
const settled = async (ip: string) => waitFor(() => expect(rowOf(ip).dataset.lease).not.toBe("loading"));

function problem(status: number, code: string): Response {
  return HttpResponse.json({ type: "about:blank", status, code, title: "Problem", detail: code, params: {} }, { status, headers: { "content-type": "application/problem+json" } });
}

describe("a reserved host with a MAC address in a served scope", () => {
  it("shows the identity, the scope, that it is served, and the active lease with its end", async () => {
    grantMockLease({ mac: MAC, addr: "192.0.2.41", hostname: "thermostat-1" });
    const view = show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(row.dataset.state).toBe("served");
    expect(row.dataset.lease).toBe("active");
    expect(row.dataset.mismatch).toBeUndefined();
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("mac");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe(`MAC address ${MAC}`);
    const scope = within(row).getByTestId("host-reservation-scope");
    expect(scope.getAttribute("href")).toBe(`/dhcp/scopes/${DHCP_IDS.lan}`);
    expect(scope.textContent).toBe("192.0.2.0/24");
    expect(within(row).getByTestId("host-reservation-state-tag").textContent).toBe("Served");
    expect(within(row).getByTestId("host-reservation-lease-state").textContent).toBe("Active");
    expect(row.textContent).toMatch(/Ends in (59|60) minutes|Ends in 1 hour/);
    expect(within(row).getByTestId("host-reservation-history").getAttribute("href")).toBe("/dhcp/history?addr=192.0.2.41");
    expect(screen.getByTestId("host-reservations").dataset.count).toBe("1");
    expect(within(row).queryByTestId("host-reservation-mismatch")).toBeNull();
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("says there is no lease yet when the client has not asked", async () => {
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(row.dataset.state).toBe("served");
    expect(row.dataset.lease).toBe("none");
    expect(within(row).getByTestId("host-reservation-no-lease").textContent).toBe("No lease yet: the client has not asked since the reservation exists");
  });

  it("warns when the lease on the address is held by another client", async () => {
    grantMockLease({ mac: OTHER_MAC, addr: "192.0.2.41" });
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(row.dataset.mismatch).toBe("true");
    expect(row.dataset.lease).toBe("active");
    expect(within(row).getByTestId("host-reservation-mismatch").textContent).toBe(`Held by another client: ${OTHER_MAC}`);
  });

  it("compares the client identifier when the reservation is keyed by one", async () => {
    // The lease of the client with this identifier is the right one even from another hardware address.
    const lease = grantMockLease({ mac: OTHER_MAC, addr: "192.0.2.41" });
    lease.client!.client_id = "0100005e005329";
    show([eth0({ client_id: "01:00:00:5e:00:53:29" })], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("client_id");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe("Client identifier 01:00:00:5e:00:53:29");
    expect(row.dataset.mismatch).toBeUndefined();
  });

  it("shows a lease that is not active by its state, without an end and without a warning", async () => {
    const lease = grantMockLease({ mac: OTHER_MAC, addr: "192.0.2.41" });
    lease.state = "expired";
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(row.dataset.lease).toBe("expired");
    expect(row.dataset.mismatch).toBeUndefined();
    expect(within(row).getByTestId("host-reservation-lease-state").textContent).toBe("Expired");
    expect(row.textContent).not.toMatch(/Ends/);
  });

  it("follows a lease that is granted while the page is open", async () => {
    const subscribe = vi.spyOn(events, "subscribe");
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    expect(rowOf("192.0.2.41").dataset.lease).toBe("none");
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    // The server announces the change on the dhcp topic; the block reads the lease again.
    const handler = subscribe.mock.calls.find(([topic]) => topic === "dhcp")?.[1];
    if (!handler) throw new Error("the block did not subscribe to the dhcp topic");
    const revision = db.revision + 100_000;
    const event: ApiEvent = { topic: "dhcp", type: "dhcp", objects: [], deleted: [], revision, data: { tables: ["dhcp.leases"], revision } };
    handler(event);
    await waitFor(() => expect(rowOf("192.0.2.41").dataset.lease).toBe("active"));
  });

  it("lists the IPv4 address before the IPv6 one, each with its family, and no longer says IPv6 gets no reservation", async () => {
    show([eth0()], [addr("2001:db8:0:10::41"), addr("192.0.2.41")]);
    await loaded(2);
    expect(rows().map((r) => r.dataset.key)).toEqual(["192.0.2.41", "2001:db8:0:10::41"]);
    expect(within(rowOf("192.0.2.41")).getByTestId("host-reservation-family").textContent).toBe("DHCPv4");
    expect(within(rowOf("2001:db8:0:10::41")).getByTestId("host-reservation-family").dataset.key).toBe("v6");
    expect(screen.queryByTestId("host-reservations-ipv6")).toBeNull();
  });

  it("links the address to its page", async () => {
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    const link = within(rowOf("192.0.2.41")).getAllByRole("link")[0] as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe(`/ipam/addresses/192.0.2.41?vrf=${VRF}`);
  });
});

const DUID_LL = "00:03:00:01:00:00:5e:00:53:10";
const DUID_EN = "00:02:00:00:00:09:0c:0c:0c:0c:01";

describe("a DHCPv6 reservation", () => {
  it("is keyed by the DUID of the interface, with the scope, that it is served and the lease on the address", async () => {
    show([eth0({ duid: DUID_LL, mac: null })], [addr("2001:db8:0:10::100")]);
    await loaded();
    await settled("2001:db8:0:10::100");
    const row = rowOf("2001:db8:0:10::100");
    expect(row.dataset.state).toBe("served");
    expect(row.dataset.lease).toBe("active");
    expect(row.dataset.mismatch).toBeUndefined();
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("duid");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe(`DUID ${DUID_LL}`);
    const scope = within(row).getByTestId("host-reservation-scope");
    expect(scope.textContent).toBe("2001:db8:0:10::/64");
    expect(scope.getAttribute("href")).toBe(`/dhcp/scopes/${DHCP_IDS.lanV6}`);
    expect(within(row).getByTestId("host-reservation-state-tag").textContent).toBe("Served");
    expect(within(row).getByTestId("host-reservation-lease-state").textContent).toBe("Active");
    expect(within(row).getByTestId("host-reservation-history").getAttribute("href")).toBe("/dhcp/history?addr=2001%3Adb8%3A0%3A10%3A%3A100");
  });

  it("prefers the DUID to the MAC address when the interface has both", async () => {
    show([eth0({ duid: DUID_LL, mac: OTHER_MAC })], [addr("2001:db8:0:10::100")]);
    await loaded();
    await settled("2001:db8:0:10::100");
    const row = rowOf("2001:db8:0:10::100");
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("duid");
    expect(row.dataset.mismatch).toBeUndefined();
  });

  it("is keyed by the MAC address when the interface has no DUID, and compares it with the link-layer address of the lease", async () => {
    show([eth0({ mac: docMac(0x12) })], [addr("2001:db8:0:10::102")]);
    await loaded();
    await settled("2001:db8:0:10::102");
    const row = rowOf("2001:db8:0:10::102");
    expect(row.dataset.state).toBe("served");
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("mac");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe("MAC address 00:00:5e:00:53:12");
    expect(row.dataset.lease).toBe("active");
    expect(row.dataset.mismatch).toBeUndefined();
  });

  it("says an address on an interface with neither a DUID nor a MAC address has no reservation", async () => {
    show([eth0({ mac: null, duid: null })], [addr("2001:db8:0:10::100")]);
    await loaded();
    const row = rowOf("2001:db8:0:10::100");
    expect(row.dataset.state).toBe("no_identity");
    expect(row.dataset.lease).toBe("none");
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("none");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe("No DUID or MAC address: no reservation");
  });

  it("warns when the lease is held by another DUID, and names it", async () => {
    // The lease at ::100 belongs to the client with the DUID-LL; the interface has another DUID.
    show([eth0({ duid: DUID_EN })], [addr("2001:db8:0:10::100")]);
    await loaded();
    await settled("2001:db8:0:10::100");
    const row = rowOf("2001:db8:0:10::100");
    expect(row.dataset.mismatch).toBe("true");
    expect(row.dataset.lease).toBe("active");
    expect(within(row).getByTestId("host-reservation-mismatch").textContent).toBe(`Held by another client: ${DUID_LL}`);
  });

  it("warns when a MAC-keyed reservation sits on a lease of another MAC address", async () => {
    show([eth0({ mac: OTHER_MAC })], [addr("2001:db8:0:10::100")]);
    await loaded();
    await settled("2001:db8:0:10::100");
    const row = rowOf("2001:db8:0:10::100");
    expect(row.dataset.mismatch).toBe("true");
    expect(within(row).getByTestId("host-reservation-mismatch").textContent).toBe("Held by another client: 00:00:5e:00:53:10");
  });

  it("does not warn about a lease whose client has no MAC address when the reservation is keyed by one", async () => {
    // The lease at ::101 has a DUID-EN: there is no link-layer address to compare.
    show([eth0({ mac: OTHER_MAC })], [addr("2001:db8:0:10::101")]);
    await loaded();
    await settled("2001:db8:0:10::101");
    expect(rowOf("2001:db8:0:10::101").dataset.lease).toBe("active");
    expect(rowOf("2001:db8:0:10::101").dataset.mismatch).toBeUndefined();
  });

  it("shows a lease that is not active by its state, without a warning", async () => {
    show([eth0({ duid: DUID_LL })], [addr("2001:db8:0:10::103")]);
    await loaded();
    await settled("2001:db8:0:10::103");
    const row = rowOf("2001:db8:0:10::103");
    expect(row.dataset.lease).toBe("expired");
    expect(row.dataset.mismatch).toBeUndefined();
  });

  it("says there is no lease yet at an address nobody holds", async () => {
    show([eth0({ duid: DUID_LL })], [addr("2001:db8:0:10::150")]);
    await loaded();
    await settled("2001:db8:0:10::150");
    expect(rowOf("2001:db8:0:10::150").dataset.lease).toBe("none");
  });

  it("says an IPv6 address outside every scope has none", async () => {
    show([eth0({ duid: DUID_LL })], [addr("2001:db8:0:99::5")]);
    await loaded();
    expect(rowOf("2001:db8:0:99::5").dataset.state).toBe("no_scope");
  });
});

describe("a reservation that is not served", () => {
  it("says an address in no scope has none, and offers the scopes to a writer", async () => {
    show([eth0()], [addr("198.51.100.7")]);
    await loaded();
    const row = rowOf("198.51.100.7");
    expect(row.dataset.state).toBe("no_scope");
    expect(row.dataset.lease).toBe("none");
    expect(row.textContent).toContain("No DHCP scope serves this network");
    expect(within(row).queryByTestId("host-reservation-scope")).toBeNull();
    expect(within(row).getByTestId("host-reservation-scopes").getAttribute("href")).toBe("/dhcp");
    expect(within(row).queryByTestId("host-reservation-history")).toBeNull();
  });

  it("offers a viewer no way to set up a scope", async () => {
    await signInWithRoles(["viewer"]);
    show([eth0()], [addr("198.51.100.7")]);
    await loaded();
    expect(rowOf("198.51.100.7").dataset.state).toBe("no_scope");
    expect(screen.queryByTestId("host-reservation-scopes")).toBeNull();
  });

  it("says an interface without MAC address or client identifier gets no reservation", async () => {
    show([eth0({ mac: null })], [addr("192.0.2.41")]);
    await loaded();
    const row = rowOf("192.0.2.41");
    expect(row.dataset.state).toBe("no_identity");
    expect(row.dataset.lease).toBe("none");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe("No MAC address or client identifier: no reservation");
    expect(within(row).queryByTestId("host-reservation-scope")).not.toBeNull();
  });

  it("says a disabled scope does not serve the reservation, and still shows its lease", async () => {
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    const scope = dhcpState().scopes.find((s) => s.prefix === DHCP_IDS.lan);
    if (scope) scope.enabled = false;
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(row.dataset.state).toBe("scope_disabled");
    expect(within(row).getByTestId("host-reservation-state-tag").textContent).toBe("The scope is disabled");
    expect(row.dataset.lease).toBe("active");
  });

  it("says of two addresses of one device in a network which one it gets, also on the page of one of them", async () => {
    const both = [addr("192.0.2.41"), addr("192.0.2.42")];
    show([eth0()], both);
    await loaded(2);
    expect(rowOf("192.0.2.41").dataset.state).toBe("served");
    expect(rowOf("192.0.2.42").dataset.state).toBe("duplicate");
    const said = "Not given out. The device gets 192.0.2.41.";
    expect(within(rowOf("192.0.2.42")).getByTestId("host-reservation-state-tag").textContent).toBe(said);
    cleanup();
    // The page of one address hands over that address and its interface alone.
    const subscribe = vi.spyOn(events, "subscribe");
    const known = { interfaces: [eth0()], addresses: both };
    show([eth0()], [both[1]!], known);
    await loaded(1);
    expect(within(rowOf("192.0.2.42")).getByTestId("host-reservation-state-tag").textContent).toBe(said);
    // It follows the other address and its interface, which only IPAM tells of.
    let revision = db.revision + 100_000;
    const tell = (kind: string) => {
      const event: ApiEvent = { topic: "ipam", type: "ipam", objects: [{ kind, id: "other" }], deleted: [], revision: ++revision, data: {} };
      subscribe.mock.calls.filter(([topic]) => topic === "ipam").forEach(([, handler]) => handler(event));
    };
    known.addresses = [both[1]!];
    tell("address");
    await waitFor(() => expect(rowOf("192.0.2.42").dataset.state).toBe("served"));
    known.addresses = both;
    tell("interface");
    await waitFor(() => expect(rowOf("192.0.2.42").dataset.state).toBe("duplicate"));
  });

  it.each([
    ["addresses", { interfaces: [eth0()] }],
    ["interfaces", { addresses: [addr("192.0.2.41"), addr("192.0.2.42")] }],
  ])("does not say what the device gets when the %s of its host cannot be read", async (_, known) => {
    show([eth0()], [addr("192.0.2.42")], known);
    await loaded();
    await settled("192.0.2.42");
    expect(rowOf("192.0.2.42").dataset.state).toBe("unknown");
    expect(within(rowOf("192.0.2.42")).getByTestId("host-reservation-state-tag").textContent).toBe("Unknown: the other addresses of the device could not be read. Reload the page.");
    expect(within(rowOf("192.0.2.42")).getByTestId("host-reservation-no-lease")).toBeTruthy();
  });

  it("says so when the dhcp role does not run on this server", async () => {
    server.use(http.get("/api/v1/nodes/:id/dhcp", () => problem(409, "dhcp.node.not_dhcp")));
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    const row = rowOf("192.0.2.41");
    expect(row.dataset.state).toBe("not_serving");
    expect(within(row).getByTestId("host-reservation-state-tag").textContent).toBe("The dhcp role does not run on this server");
  });

  it("counts a role that does not serve like one that does not run", async () => {
    server.use(http.get("/api/v1/nodes/:id/dhcp", () => HttpResponse.json({ accepting: true, leases: [], listeners: [], node: 1, probe: false, revision: 1, scopes: 0, serving: false })));
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    expect(rowOf("192.0.2.41").dataset.state).toBe("not_serving");
  });

  it("keeps the lease out of sight of a row that has no reservation", async () => {
    // The address has a lease, but without an identity there is no reservation to compare it with.
    grantMockLease({ mac: docMac(1), addr: "192.0.2.41" });
    show([eth0({ mac: null })], [addr("192.0.2.41")]);
    await loaded();
    expect(rowOf("192.0.2.41").dataset.lease).toBe("none");
  });

  it("says a host without addresses has nothing to reserve", async () => {
    show([eth0()], []);
    await screen.findByTestId("host-reservations");
    expect(await screen.findByTestId("host-reservations-empty")).toBeTruthy();
    expect(screen.getByTestId("host-reservations").dataset.count).toBe("0");
  });
});

describe("where DHCP is not there", () => {
  it("hides itself when the module is switched off", async () => {
    dhcpSwitchedOff();
    show([eth0()], [addr("192.0.2.41")]);
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(screen.queryByTestId("host-reservations")).toBeNull();
  });

  it("hides itself when the server runs no configuration service", async () => {
    dhcpNoService();
    show([eth0()], [addr("192.0.2.41")]);
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(screen.queryByTestId("host-reservations")).toBeNull();
  });

  it("shows nothing to a principal who may not read DHCP", async () => {
    server.use(http.get("/api/v1/dhcp/*", () => problem(403, "auth.forbidden")), http.get("/api/v1/nodes/:id/dhcp", () => problem(403, "auth.forbidden")));
    show([eth0()], [addr("192.0.2.41")]);
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(screen.queryByTestId("host-reservations")).toBeNull();
  });

  it("hides itself when a lease read is refused", async () => {
    server.use(http.get("/api/v1/dhcp/leases/:addr", () => problem(403, "auth.forbidden")));
    show([eth0()], [addr("192.0.2.41")]);
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(screen.queryByTestId("host-reservations")).toBeNull();
  });

  it("says a lease that cannot be read, row by row, and keeps the block", async () => {
    server.use(http.get("/api/v1/dhcp/leases/:addr", () => problem(500, "sys.internal")));
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    expect(rowOf("192.0.2.41").dataset.lease).toBe("unknown");
    expect(screen.getByTestId("host-reservation-lease-failed").textContent).toBe("The lease could not be read.");
  });
});

describe("a reservation keyed by a Windows key", () => {
  // An imported reservation: the interface holds the key and neither a MAC address nor a client identifier.
  const windows = () => eth0({ mac: null, windows_key: "00005e005329" });
  const served = () => addr("192.0.2.41", { prefix: DHCP_IDS.lan });
  const replace = (row: HTMLElement) => within(row).queryByTestId("host-reservation-windows-replace");
  const wait = (row: HTMLElement) => within(row).queryByTestId("host-reservation-windows-wait");
  const STAMP = { at: "2026-11-01T08:00:00Z", by: { kind: "system", component: "api" } } as unknown as MirrorItem["created"];
  const mirror: MirrorItem = {
    id: "0190d1c2-0000-7000-8000-00000000a001",
    name: "dc1",
    kind: "windows-dhcp",
    token: "0190d1c2-0000-7000-8000-00000000a002",
    account: "0190d1c2-0000-7000-8000-00000000a003",
    created: STAMP,
    updated: STAMP,
    stale: false,
    losses_open: 0,
    scopes: [{ cidr: "192.0.2.0/24", active: true }],
  };
  /** Counts the requests for the mirrors from here on. */
  const mirrorReads = () => {
    let count = 0;
    server.events.on("request:start", ({ request }) => {
      if (new URL(request.url).pathname === "/api/v1/migrate/mirrors") count += 1;
    });
    return () => count;
  };
  const shown = async (interfaces = [windows()], addresses = [served()]) => {
    cleanup();
    const view = show(interfaces, addresses);
    await loaded();
    await settled(addresses[0]!.ip);
    return { view, row: rowOf(addresses[0]!.ip) };
  };

  afterEach(() => server.events.removeAllListeners());

  it("shows the key in hex with what it matches, and offers the lease's identifier for its client's lease", async () => {
    // The mock lease's client identifier is 01 and the MAC address: without its first octet it is the key.
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    const reads = mirrorReads();
    const { view, row } = await shown();
    expect(reads()).toBeGreaterThan(0);
    expect(within(row).getByTestId("host-reservation-identity").dataset.kind).toBe("windows");
    expect(within(row).getByTestId("host-reservation-identity").textContent).toBe(`Windows key ${MAC}`);
    expect(within(row).getByTestId("host-reservation-windows-hint").textContent).toContain("without its first octet");
    expect(row.dataset.mismatch).toBeUndefined();
    expect(replace(row)?.textContent).toBe("Use the lease's identifier");
    expect(wait(row)).toBeNull();
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("waits for the mirror's deletion while a mirror covers the scope", async () => {
    seedMirror({ item: mirror });
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    const { row } = await shown();
    expect(replace(row)).toBeNull();
    expect(wait(row)?.dataset.key).toBe("dhcp.reservations.windows_mirrored");
    expect(wait(row)?.textContent).toBe("A mirror of a Windows DHCP server covers this scope. Replace the key once the mirror is deleted (the takeover's last step).");
  });

  for (const [status, code] of [
    [403, "auth.forbidden"],
    [500, "sys.internal"],
  ] as const) {
    it(`says it cannot check when the mirrors answer ${status}, and offers nothing`, async () => {
      server.use(http.get("/api/v1/migrate/mirrors", () => problem(status, code)));
      grantMockLease({ mac: MAC, addr: "192.0.2.41" });
      const { row } = await shown();
      expect(replace(row)).toBeNull();
      expect(wait(row)?.dataset.key).toBe("dhcp.reservations.windows_mirrors_unreadable");
      expect(wait(row)?.textContent).toBe("The mirrors could not be read, so it cannot be checked whether a takeover still compares this reservation.");
    });
  }

  it("offers nothing without a lease, for an expired lease, or for another client's lease", async () => {
    let { row } = await shown();
    expect(replace(row)).toBeNull();
    expect(wait(row)).toBeNull();
    grantMockLease({ mac: MAC, addr: "192.0.2.42" }).state = "expired";
    ({ row } = await shown([windows()], [addr("192.0.2.42", { prefix: DHCP_IDS.lan })]));
    expect(row.dataset.lease).toBe("expired");
    expect(replace(row)).toBeNull();
    grantMockLease({ mac: OTHER_MAC, addr: "192.0.2.43" });
    ({ row } = await shown([windows()], [addr("192.0.2.43", { prefix: DHCP_IDS.lan })]));
    expect(row.dataset.mismatch).toBe("true");
    expect(replace(row)).toBeNull();
  });

  it("offers nothing where the principal may not reserve, and then does not read the mirrors", async () => {
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    // An address whose IPAM prefix has no scope: the views do not offer to reserve it.
    let { row } = await shown([windows()], [addr("192.0.2.41", { prefix: "p" })]);
    expect(replace(row)).toBeNull();
    expect(wait(row)).toBeNull();
    await signInWithRoles(["viewer"]);
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    const reads = mirrorReads();
    ({ row } = await shown());
    expect(replace(row)).toBeNull();
    expect(wait(row)).toBeNull();
    expect(reads()).toBe(0);
  });

  it("does not read the mirrors for a host without a Windows key", async () => {
    const reads = mirrorReads();
    await shown([eth0()], [served()]);
    expect(reads()).toBe(0);
  });

  it("offers the options of the interface while a mirror covers the scope, and reads no mirror for them", async () => {
    const reads = mirrorReads();
    seedMirror({ item: mirror });
    const { row } = await shown([eth0()], [served()]);
    fireEvent.click(within(row).getByTestId("host-reservation-options"));
    expect(await within(await screen.findByTestId("dialog-options")).findByTestId("optset-save")).toBeTruthy();
    expect(reads()).toBe(0);
  });

  it("offers nothing for a key that appears until the mirrors are read", async () => {
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    server.use(http.get("/api/v1/migrate/mirrors", async () => (await held, HttpResponse.json({ items: [], next_cursor: null, revision: 1 }))));
    grantMockLease({ mac: MAC, addr: "192.0.2.41" });
    const [interfaces, setInterfaces] = createSignal([eth0({ mac: MAC })]);
    cleanup();
    renderRoute(() => <HostReservations host={host} interfaces={interfaces()} addresses={[served()]} />, { url: "/ipam/hosts/thermostat-1", path: "/ipam/hosts/:fqdn" });
    await loaded();
    await settled("192.0.2.41");
    // The interface turns into an imported one while the page is open: its mirrors are not read yet.
    setInterfaces([windows()]);
    await waitFor(() => expect(within(rowOf("192.0.2.41")).getByTestId("host-reservation-identity").dataset.kind).toBe("windows"));
    expect(replace(rowOf("192.0.2.41"))).toBeNull();
    expect(wait(rowOf("192.0.2.41"))).toBeNull();
    release();
    await waitFor(() => expect(replace(rowOf("192.0.2.41"))).not.toBeNull());
  });
});

describe("the options of a reservation", () => {
  const V4 = "192.0.2.41";
  const V6 = "2001:db8:0:10::41";
  const RUN = "0190d1c2-0000-7000-8000-00000000f001";
  const OTHER_RUN = "0190d1c2-0000-7000-8000-00000000f002";
  const TAKEOVER =
    "A takeover created this interface. As long as that takeover is open, options set here stop it from rebuilding or removing a scope where the interface has an address, and from deleting the reservation.";
  /** An interface whose stamps carry the runs of a takeover (none: a person's own session). */
  const stamped = (created?: string, updated?: string) => {
    const stamp = (delegation?: string) => ({ at: STAMPED.at, by: { kind: "user", id: "u", session: "s", strength: "password", ...(delegation ? { delegation } : {}) } });
    return eth0({ meta: { ...META, created: stamp(created), updated: stamp(updated) } as unknown as Interface["meta"] });
  };
  /** Opens the options from the row of `ip`; `known` is what IPAM answers for the addresses of the host (null: the read fails). */
  const openOptions = async (interfaces: Interface[], addresses: Address[], ip = V4, known: Address[] | null = addresses) => {
    show(interfaces, addresses, { interfaces, ...(known && { addresses: known }) });
    await loaded(addresses.length);
    fireEvent.click(within(rowOf(ip)).getByTestId("host-reservation-options"));
    const dialog = await screen.findByTestId("dialog-options");
    await within(dialog).findByTestId("optset-empty");
    return dialog;
  };
  const spaces = (dialog: HTMLElement) => [...new Set([...(within(dialog).getByTestId("optset-add") as HTMLSelectElement).options].map((o) => o.value.split("|")[0]).filter((s) => s !== ""))].sort();

  it("edits the set of the interface and says that its reservations share it", async () => {
    const writes = recordIfMatch();
    const dialog = await openOptions([stamped()], [addr(V4)]);
    expect(within(dialog).getByRole("heading").textContent).toBe("Options of thermostat-1 (eth0)");
    expect(within(dialog).getByTestId("optset-editor").dataset.owner).toBe("host:if-1");
    expect(within(dialog).getByTestId("reservation-options-help").textContent).toBe(
      "All reservations of this interface share these options. The options stay with the interface when a reservation ends.",
    );
    expect(await axeViolations(dialog)).toEqual([]);
    fireEvent.change(within(dialog).getByTestId("optset-add"), { target: { value: "dhcp4|3" } });
    fireEvent.input(within(dialog).getByTestId("optset-value"), { target: { value: "192.0.2.1" } });
    fireEvent.click(within(dialog).getByTestId("optset-save"));
    await waitFor(() => expect(dhcpState().optionSets.get("host:if-1")?.values.map((v) => v.code)).toEqual([3]));
    expect(writes()).toHaveLength(1);
  });

  it("offers the codes of the one family the interface has addresses of", async () => {
    expect(spaces(await openOptions([stamped()], [addr(V4)]))).toEqual(["dhcp4"]);
    cleanup();
    expect(spaces(await openOptions([stamped()], [addr(V6)], V6))).toEqual(["dhcp6"]);
  });

  it("offers both families when the interface has addresses of both", async () => {
    expect(spaces(await openOptions([stamped()], [addr(V4), addr(V6)]))).toEqual(["dhcp4", "dhcp6"]);
  });

  it("offers both families on the page of one address, which shows only its own row", async () => {
    const dialog = await openOptions([stamped()], [addr(V4)], V4, [addr(V4), addr(V6)]);
    await waitFor(() => expect(spaces(dialog)).toEqual(["dhcp4", "dhcp6"]));
  });

  it("offers both families when the addresses of the host cannot be read", async () => {
    const dialog = await openOptions([stamped()], [addr(V4)], V4, null);
    await waitFor(() => expect(spaces(dialog)).toEqual(["dhcp4", "dhcp6"]));
  });

  it("does not count the addresses of another interface", async () => {
    const dialog = await openOptions([stamped(), eth0({ id: "if-2", name: "eth1" })], [addr(V4), addr(V6, { interface: "if-2" })]);
    expect(spaces(dialog)).toEqual(["dhcp4"]);
  });

  it("gives a viewer the values to read and no save", async () => {
    await signInWithRoles(["viewer"]);
    dhcpState().optionSets.set("host:if-1", { ...dhcpState().optionSets.get("server")!, path: "host:if-1" });
    show([stamped()], [addr(V4)]);
    await loaded();
    fireEvent.click(within(rowOf(V4)).getByTestId("host-reservation-options"));
    const dialog = await screen.findByTestId("dialog-options");
    await waitFor(() => expect(within(dialog).getAllByTestId("optset-row").map((r) => r.dataset.key)).toEqual(["dhcp4:6", "dhcp4:15"]));
    expect(within(dialog).queryByTestId("optset-save")).toBeNull();
  });

  it("offers no save to a DHCP writer who may not write the host in IPAM", async () => {
    const mayHost = vi.spyOn(may, "host").mockReturnValue(false);
    const dialog = await openOptions([stamped()], [addr(V4)]);
    expect(mayHost).toHaveBeenCalledWith(host);
    expect(within(dialog).queryByTestId("optset-save")).toBeNull();
  });

  it("shows a refused save in the dialog", async () => {
    server.use(http.put("/api/v1/dhcp/option-sets/:owner", () => problem(403, "auth.out_of_scope")));
    const dialog = await openOptions([stamped()], [addr(V4)]);
    fireEvent.click(within(dialog).getByTestId("optset-save"));
    expect((await within(dialog).findByTestId("error-notice")).dataset.code).toBe("auth.out_of_scope");
  });

  it("writes nothing when the dialog closes without a save", async () => {
    const writes = recordIfMatch();
    const dialog = await openOptions([stamped()], [addr(V4)]);
    fireEvent.change(within(dialog).getByTestId("optset-add"), { target: { value: "dhcp4|3" } });
    fireEvent.input(within(dialog).getByTestId("optset-value"), { target: { value: "192.0.2.1" } });
    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => expect(screen.queryByTestId("dialog-options")).toBeNull());
    expect(writes()).toHaveLength(0);
  });

  it("warns when one run of a takeover made the interface and was the last to change it", async () => {
    const dialog = await openOptions([stamped(RUN, RUN)], [addr(V4)]);
    expect(within(dialog).getByTestId("reservation-options-takeover").textContent).toBe(TAKEOVER);
    // The dialog is offered all the same.
    expect(within(dialog).getByTestId("optset-save")).toBeTruthy();
  });

  it.each([
    ["a person made it", undefined, undefined],
    ["a run made it and a person changed it", RUN, undefined],
    ["a person made it and a run changed it", undefined, RUN],
    ["two runs made and changed it", RUN, OTHER_RUN],
  ])("says nothing about a takeover when %s", async (_, created, updated) => {
    const dialog = await openOptions([stamped(created, updated)], [addr(V4)]);
    expect(within(dialog).queryByTestId("reservation-options-takeover")).toBeNull();
  });
});

describe("the words", () => {
  it("speaks Swedish", async () => {
    await setLocale("sv");
    show([eth0()], [addr("192.0.2.41")]);
    await loaded();
    await settled("192.0.2.41");
    expect(screen.getByRole("heading", { name: "DHCP-reservationer" })).toBeTruthy();
    expect(within(rowOf("192.0.2.41")).getByTestId("host-reservation-state-tag").textContent).toBe("Betjänas");
    expect(within(rowOf("192.0.2.41")).getByTestId("host-reservation-no-lease").textContent).toBe("Inget lån ännu: klienten har inte frågat sedan reservationen fanns");
  });
});
