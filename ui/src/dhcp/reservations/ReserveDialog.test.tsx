// Reserving an address in DHCP (DHCP-01, IPAM-18, IPAM-23): from the IPAM address page and the
// address list's row menu, and from the lease list; the prefill (host, interface, MAC address,
// client identifier, name), the sentences before the save, the save in one request with one audit
// record, the reservation shown afterwards, the address inside a pool, the box that asks when
// another device or another host has the address, a host that is registered already (found by its name, offered by
// its MAC address), the lease that already is a reservation, and who is offered the action.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { audit } from "../../api/mock/audit-store";
import { ADDRESS_IDS, HOST_IDS, INTERFACE_IDS, IPAM_IDS, ipamState } from "../../api/mock/ipam/api";
import { failing, hold, server } from "../../api/mock/node";
import { dhcpLeaseState, grantMockLease } from "../../api/mock/routes-dhcp-leases";
import { paths } from "../../app/paths";
import { axeViolations } from "../../app/testing/axe";
import { renderRoute } from "../../app/testing/render";
import { signInAlex } from "../../auth/account/testkit";
import { signInWithRoles } from "../../auth/scope-testkit";
import { setSessionForTest } from "../../auth/session";
import { formatDateTime, loadPacks, setLocale } from "../../i18n";
import AddressesView from "../../ipam/address/AddressesView";
import AddressView from "../../ipam/address/AddressView";
import { chooseVrf } from "../../ipam/scope";
import LeasesPage from "../leases/LeasesPage";
import { applied, confirmPlan, recordWrites } from "../../ipam/testkit";
import { row, rowAction, rowActions, rows } from "../testkit";

// The address page loads the dialog and the reservations of a host lazily, with the words of the
// `dhcp` pack, and the first test to open one pays for transforming their modules: about a quarter
// of a second on an idle machine and most of the 1,000 ms limit of `findBy*` on a loaded one. Load
// them once here, outside of that limit, so each test waits for the dialog to read its data and
// not for a cold module graph.
beforeAll(async () => {
  await Promise.all([import("./ReserveDialog"), import("./HostReservations"), loadPacks(["dhcp"])]);
}, 60_000);

beforeEach(async () => {
  chooseVrf(null);
  await signInAlex();
});

afterEach(async () => {
  vi.restoreAllMocks();
  chooseVrf(null);
  setSessionForTest(null);
  await setLocale("en");
});

const LEASES = "dhcp-leases";
/** What a read of the mock API may take on a machine under load, in milliseconds. */
const READ_TIMEOUT = 5000;

function openAddress(ip: string) {
  return renderRoute(AddressView, {
    url: paths.address(ip),
    path: "/ipam/addresses/:ip",
    routes: { "/ipam/hosts/:fqdn": () => <div data-testid="host-route" />, "/dhcp/scopes/:prefix": () => <div data-testid="scope-route" /> },
  });
}

async function addressPage(ip: string) {
  const page = await screen.findByTestId("page-ipam-address", {}, { timeout: READ_TIMEOUT });
  await waitFor(() => expect(within(page).getByRole("heading", { level: 1 }).textContent).toContain(ip), { timeout: READ_TIMEOUT });
  return page;
}

function openLeases() {
  return renderRoute(LeasesPage, { url: "/dhcp/leases", path: "/dhcp/leases", routes: { "/ipam/hosts/:fqdn": () => <div data-testid="host-route" /> } });
}

/** The dialog once it has read what it needs (the host, the interface and the scope, from the mock API). */
async function dialog(): Promise<HTMLElement> {
  const found = await screen.findByTestId("dialog-reserve", {}, { timeout: READ_TIMEOUT });
  await within(found).findByTestId("reserve-form", {}, { timeout: READ_TIMEOUT });
  return found;
}

/** The message keys of the sentences of the preview. */
function sentences(d: HTMLElement): string[] {
  return within(d)
    .getAllByTestId("reserve-sentence")
    .map((s) => s.dataset.key ?? "");
}

function sentence(d: HTMLElement, key: string): string {
  const found = within(d)
    .getAllByTestId("reserve-sentence")
    .find((s) => s.dataset.key === key);
  if (!found) throw new Error(`no sentence ${key}: ${sentences(d).join(", ")}`);
  return found.textContent ?? "";
}

const field = (d: HTMLElement, id: string) => within(d).getByTestId(`field-${id}`) as HTMLInputElement & HTMLSelectElement;

/** The dialog opened from the row menu of a lease. */
async function reserveLease(addr: string): Promise<HTMLElement> {
  openLeases();
  await waitFor(async () => expect(await rowActions(row(LEASES, addr))).toContain("reserve"));
  await rowAction(row(LEASES, addr), "reserve");
  return dialog();
}

/** Makes the host a reserved one, by its address in the network: only then does the server name it for its client's leases there. */
function reserved(name: string) {
  const hosts = ipamState().data.host;
  const id = HOST_IDS[name] as string;
  hosts.set(id, { ...hosts.get(id)!, mode: "reserved" });
}

const unavailable = () => HttpResponse.json({ type: "about:blank", status: 503, code: "ipam.unavailable", title: "Unavailable", detail: "", params: {} }, { status: 503, headers: { "content-type": "application/problem+json" } });

describe("from the address page", () => {
  it("prefills the address's host, interface and MAC address and says what the save changes", async () => {
    openAddress("192.0.2.30");
    const page = await addressPage("192.0.2.30");
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    expect(within(d).getByTestId("reserve-address").textContent).toBe("192.0.2.30");
    expect(within(d).getByTestId("reserve-scope").textContent).toContain("192.0.2.0/24");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    expect(field(d, "reserve-host").value).toBe(HOST_IDS["printer-1"]);
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:1e");
    expect(field(d, "reserve-client-id").value).toBe("");
    expect(sentence(d, "dhcp.reserve.will.host_mode")).toBe("Host printer-1 becomes reserved (it is static now).");
    expect(sentence(d, "dhcp.reserve.will.interface_mac_kept")).toBe("Interface eth0 keeps the MAC address 00:00:5e:00:53:1e.");
    expect(sentence(d, "dhcp.reserve.will.address_kept")).toBe("The address 192.0.2.30 stays active.");
    expect(sentence(d, "dhcp.reserve.will.keyed_mac")).toBe("The reservation is keyed by the MAC address 00:00:5e:00:53:1e.");
    // An active address does not go back to planned (IPAM-05).
    expect(within(field(d, "reserve-status")).getAllByRole("radio")).toHaveLength(1);
    expect(await axeViolations(d)).toEqual([]);
  });

  it("writes the rows in one request with one audit record and shows the reservation", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    openAddress("192.0.2.30");
    const page = await addressPage("192.0.2.30");
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    fireEvent.input(field(d, "reserve-client-id"), { target: { value: "01:00:00:5e:00:53:1e" } });
    expect(sentence(d, "dhcp.reserve.will.interface_client_id")).toBe("Interface eth0 gets the client identifier 01:00:00:5e:00:53:1e.");
    expect(sentence(d, "dhcp.reserve.will.keyed_client_id")).toContain("01:00:00:5e:00:53:1e");
    const before = audit.records.length;
    fireEvent.click(within(d).getByTestId("form-submit"));
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getByTestId("reserve-saved").textContent).toBe("192.0.2.30 is reserved for printer-1.");
    // The reservation as the host page shows it, with the scope.
    const block = await within(done).findByTestId("host-reservations");
    await waitFor(() => expect(within(block).getAllByTestId("host-reservation")).toHaveLength(1));
    expect(within(block).getByTestId("host-reservation-identity").dataset.kind).toBe("client_id");
    expect(within(block).getByTestId("host-reservation-scope").textContent).toBe("192.0.2.0/24");
    expect(within(done).getByTestId("reserve-open-host").getAttribute("href")).toBe(paths.host("printer-1"));

    const writes = spy.mock.calls
      .map(([input, init]) => ({ url: new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, "http://localhost"), method: (init?.method ?? "GET").toUpperCase(), body: init?.body }))
      .filter((c) => c.method !== "GET");
    // The save is tried as a dry run first; nobody else has the address, so nothing is asked.
    const path = "POST /api/v1/addresses/reserve";
    expect(writes.map((w) => `${w.method} ${w.url.pathname}${w.url.search}`)).toEqual([`${path}?dry_run=true`, path]);
    expect(JSON.parse(String(writes[1]?.body))).toEqual({
      ip: "192.0.2.30",
      vrf: IPAM_IDS.vrf.default,
      host: HOST_IDS["printer-1"],
      interface: INTERFACE_IDS["printer-1"],
      mac: "00:00:5e:00:53:1e",
      client_id: "0100005e00531e",
      status: "active",
      // What the preview was made of.
      expect: { address: "192.0.2.30", interface: INTERFACE_IDS["printer-1"], leased_to: null, reserved_for: null },
    });
    const data = ipamState().data;
    expect(data.host.get(HOST_IDS["printer-1"] as string)?.mode).toBe("reserved");
    expect(data.interface.get(INTERFACE_IDS["printer-1"] as string)?.client_id).toBe("0100005e00531e");
    const added = audit.records.slice(before).map((r) => r.draft.action);
    expect(added).toEqual(["ipam.address.reserve"]);
  });

  it("offers a new host named after the address for an address without a host", async () => {
    await api.post("/api/v1/addresses", { body: { ip: "192.0.2.77", dns_name: "Scanner.example.test" } as never });
    openAddress("192.0.2.77");
    const page = await addressPage("192.0.2.77");
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    expect(field(d, "reserve-host").value).toBe("new");
    expect(field(d, "reserve-new-host").value).toBe("scanner");
    expect(field(d, "reserve-new-iface").value).toBe("eth0");
    // No MAC address is known: the save needs one.
    fireEvent.click(within(d).getByTestId("form-submit"));
    expect((await within(d).findByTestId("field-error")).textContent).toBe("A reservation needs a MAC address or a client identifier.");
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02-00-5E-10-00-77" } });
    expect(sentence(d, "dhcp.reserve.will.host_new")).toBe("A new host scanner is created, of mode reserved.");
    expect(sentence(d, "dhcp.reserve.will.interface_new_mac")).toBe("A new interface eth0 is created with the MAC address 02:00:5e:10:00:77.");
    expect(sentence(d, "dhcp.reserve.will.address_bound")).toBe("The address 192.0.2.77 is bound to interface eth0.");
    fireEvent.click(within(d).getByTestId("form-submit"));
    await within(d).findByTestId("reserve-done");
    const host = [...ipamState().data.host.values()].find((h) => h.name === "scanner");
    expect(host?.mode).toBe("reserved");
  });

  it("shows the reservation of the address of a reserved host", async () => {
    openAddress("192.0.2.41");
    const page = await addressPage("192.0.2.41");
    const block = await within(page).findByTestId("host-reservations");
    await waitFor(() => expect(within(block).getAllByTestId("host-reservation")).toHaveLength(1));
    expect(within(block).getByTestId("host-reservation-identity").textContent).toContain("00:00:5e:00:53:29");
  });

  it("says why the save is refused and keeps the dialog open", async () => {
    // Another reserved host presents the same MAC address in the scope (IPAM-23).
    openAddress("192.0.2.30");
    const page = await addressPage("192.0.2.30");
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "00:00:5e:00:53:29" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    const refusal = await within(d).findByTestId("error-notice");
    expect(refusal.dataset.code).toBe("dhcp.reservation.conflict");
    expect(ipamState().data.host.get(HOST_IDS["printer-1"] as string)?.mode).toBe("static");
  });

  it("is offered only where the prefix has a scope and to those who may write IPAM and DHCP", async () => {
    // 198.51.100.0/24 has no scope.
    openAddress("198.51.100.44");
    const iot = await addressPage("198.51.100.44");
    await within(iot).findByTestId("address-edit");
    expect(within(iot).queryByTestId("address-reserve")).toBeNull();
  });

  it("is not offered to a viewer", async () => {
    await signInWithRoles(["viewer"]);
    openAddress("192.0.2.30");
    const page = await addressPage("192.0.2.30");
    await waitFor(() => expect(within(page).getByRole("heading", { level: 2, name: "Address" })).toBeTruthy());
    expect(within(page).queryByTestId("address-reserve")).toBeNull();
  });
});

describe("a host that is registered already", () => {
  const TV = "tv-living";
  const TV_MAC = "00:00:5e:00:53:39";
  const found = (d: HTMLElement) => within(d).queryAllByTestId("reserve-found").map((b) => b.dataset.key);
  const find = (d: HTMLElement, text: string) => fireEvent.change(within(d).getByTestId("filter-reserve-find"), { target: { value: text } });
  /** The reads of the host list, by their query. */
  const hostReads = (spy: { mock: { calls: unknown[][] } }) =>
    spy.mock.calls.map(([url]) => new URL(String(url), "http://localhost")).filter((u) => u.pathname === "/api/v1/hosts").map((u) => u.search);

  async function open(ip: string): Promise<HTMLElement> {
    openAddress(ip);
    const page = await addressPage(ip);
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    return dialog();
  }

  it("is found by a part of its name with one search, and the old device's MAC address does not go along", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    const writes = recordWrites();
    const d = await open("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:1e");
    find(d, "tv");
    await waitFor(() => expect(found(d)).toEqual([TV]));
    // The search of the host list, a few rows of it: never the whole list.
    expect(hostReads(spy)).toEqual(["?q=tv&limit=8"]);
    // Found is not chosen.
    expect(field(d, "reserve-host").value).toBe(HOST_IDS["printer-1"]);
    expect(await axeViolations(d)).toEqual([]);
    fireEvent.click(within(d).getByTestId("reserve-found"));
    expect(field(d, "reserve-host").value).toBe(HOST_IDS[TV]);
    expect(document.activeElement).toBe(field(d, "reserve-host"));
    expect(found(d)).toEqual([]);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS[TV]));
    expect(field(d, "reserve-mac").value).toBe(TV_MAC);
    expect(sentences(d)).toContain("dhcp.reserve.will.interface_mac_kept");
    fireEvent.click(within(d).getByTestId("form-submit"));
    // The host has a reserved address in the network already.
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    expect(applied(writes()).map((w) => w.body)).toMatchObject([{ host: HOST_IDS[TV], interface: INTERFACE_IDS[TV], mac: TV_MAC }]);
  });

  it("is offered first when the MAC address typed stands on it, and chosen only by the person", async () => {
    await api.post("/api/v1/addresses", { body: { ip: "192.0.2.77", dns_name: "box.example.test" } as never });
    const hosts = ipamState().data.host.size;
    const writes = recordWrites();
    const d = await open("192.0.2.77");
    expect(within(d).queryByTestId("reserve-mac-host")).toBeNull();
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "00-00-5E-00-53-39" } });
    const offer = await within(d).findByTestId("reserve-mac-host");
    expect(offer.textContent).toContain("tv-living has this MAC address already.");
    expect(field(d, "reserve-host").value).toBe("new");
    expect([...field(d, "reserve-host").options].map((o) => o.value)).toEqual([HOST_IDS[TV], "new"]);
    expect(await axeViolations(d)).toEqual([]);
    // Another MAC address, which no host has: no offer stays behind.
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:77" } });
    expect(within(d).queryByTestId("reserve-mac-host")).toBeNull();
    fireEvent.input(field(d, "reserve-mac"), { target: { value: TV_MAC } });
    fireEvent.click(within(await within(d).findByTestId("reserve-mac-host")).getByRole("button", { name: "Use tv-living" }));
    expect(field(d, "reserve-host").value).toBe(HOST_IDS[TV]);
    expect(field(d, "reserve-mac").value).toBe(TV_MAC);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS[TV]));
    expect(within(d).queryByTestId("reserve-mac-host")).toBeNull();
    fireEvent.click(within(d).getByTestId("form-submit"));
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    expect(applied(writes()).map((w) => w.body)).toMatchObject([{ host: HOST_IDS[TV], interface: INTERFACE_IDS[TV] }]);
    expect(ipamState().data.host.size).toBe(hosts);
  });

  it("is found by its MAC address too, on the interface that has it", async () => {
    await api.post("/api/v1/hosts/{id}/interfaces", { path: { id: HOST_IDS[TV] as string }, body: { name: "eth9", mac: "02:00:5e:10:00:09" } as never });
    const d = await open("192.0.2.30");
    find(d, "02-00-5e-10-00-09");
    await waitFor(() => expect(found(d)).toEqual([TV]));
    fireEvent.click(within(d).getByTestId("reserve-found"));
    expect(field(d, "reserve-mac").value).toBe("02:00:5e:10:00:09");
    await waitFor(() => expect(field(d, "reserve-iface").selectedOptions[0]?.textContent).toBe("eth9 (02:00:5e:10:00:09)"));
  });

  it("keeps the dialog and does not save when the interfaces of the host cannot be read", async () => {
    const d = await open("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    server.use(http.get("/api/v1/hosts/:id/interfaces", unavailable));
    find(d, "tv");
    fireEvent.click(await within(d).findByTestId("reserve-found"));
    expect((await within(d).findByTestId("error-notice")).dataset.code).toBe("ipam.unavailable");
    expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(true);
    // The host chosen before can be chosen again.
    server.resetHandlers();
    fireEvent.change(field(d, "reserve-host"), { target: { value: HOST_IDS["printer-1"] } });
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    expect(within(d).queryByTestId("error-notice")).toBeNull();
    expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false);
    // Or the interfaces of the same host are read again.
    server.use(http.get("/api/v1/hosts/:id/interfaces", unavailable));
    fireEvent.change(field(d, "reserve-host"), { target: { value: HOST_IDS[TV] } });
    const again = await within(d).findByTestId("reserve-iface-retry");
    server.resetHandlers();
    fireEvent.click(again);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS[TV]));
    expect(within(d).queryByTestId("error-notice")).toBeNull();
    expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false);
  });

  it("says when nothing matches, when there are more, and when the search failed", async () => {
    const d = await open("192.0.2.30");
    find(d, "no-such-host");
    expect((await within(d).findByTestId("reserve-find-none")).textContent).toBe("No host matches. Check the spelling, or choose a new host.");
    for (let i = 0; i < 9; i += 1) await api.post("/api/v1/hosts", { body: { name: `lamp-${i}`, mode: "dynamic" } as never });
    find(d, "lamp");
    expect((await within(d).findByTestId("reserve-find-more")).textContent).toBe("More hosts match. Type more of the name.");
    expect(found(d)).toHaveLength(8);
    server.use(http.get("/api/v1/hosts", unavailable));
    find(d, "printer");
    expect((await within(d).findByTestId("error-notice")).dataset.code).toBe("ipam.unavailable");
    expect(within(d).queryByTestId("reserve-find-none")).toBeNull();
  });

  const LAPTOP_MAC = "00:00:5e:00:53:14";
  const LAPTOP_ID = "01:00:00:5e:00:53:14";
  const identity = (d: HTMLElement) => [field(d, "reserve-mac").value, field(d, "reserve-client-id").value];
  const useOffer = async (d: HTMLElement) => fireEvent.click(within(await within(d).findByTestId("reserve-mac-host")).getByRole("button"));
  const chooseHost = (d: HTMLElement, value: string) => fireEvent.change(field(d, "reserve-host"), { target: { value } });

  it.each([
    [
      "offered by its MAC address",
      async (d: HTMLElement) => {
        fireEvent.input(field(d, "reserve-mac"), { target: { value: TV_MAC } });
        await useOffer(d);
      },
    ],
    [
      "found by its name",
      async (d: HTMLElement) => {
        find(d, "tv");
        fireEvent.click(await within(d).findByTestId("reserve-found"));
      },
    ],
  ])("gets the address that another device leases under its own identity, after the box asked: %s", async (_way, choose) => {
    reserved("laptop-ak");
    const writes = recordWrites();
    // The lease of laptop-ak, which sends a client identifier.
    const d = await reserveLease("192.0.2.104");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    expect(field(d, "reserve-client-id").value).toBe(LAPTOP_ID);
    await choose(d);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS[TV]));
    expect(field(d, "reserve-mac").value).toBe(TV_MAC);
    expect(field(d, "reserve-client-id").value).toBe("");
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect(within(box).getByTestId("reserve-holder").textContent).toContain(LAPTOP_MAC);
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    const seen = { address: null, interface: null, leased_to: LAPTOP_ID.replaceAll(":", ""), reserved_for: null };
    expect(applied(writes()).map((w) => w.body)).toEqual([{ ip: "192.0.2.104", vrf: expect.any(String), host: HOST_IDS[TV], interface: INTERFACE_IDS[TV], mac: TV_MAC, status: "active", expect: seen }]);
    expect(ipamState().data.interface.get(INTERFACE_IDS[TV] as string)).toMatchObject({ mac: TV_MAC, client_id: null });
  });

  it("leaves the lease's identifier with the lease's MAC address, and gives both back with its host", async () => {
    reserved("laptop-ak");
    const d = await reserveLease("192.0.2.104");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    chooseHost(d, "new");
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual([LAPTOP_MAC, LAPTOP_ID]);
    // Another device for the new host.
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:99" } });
    expect(field(d, "reserve-client-id").value).toBe("");
    fireEvent.input(field(d, "reserve-mac"), { target: { value: LAPTOP_MAC } });
    expect(field(d, "reserve-client-id").value).toBe(LAPTOP_ID);
    // The TV and back again. Nothing is filled in, and nobody offered, before the interfaces of the TV are read.
    find(d, "tv");
    fireEvent.click(await within(d).findByTestId("reserve-found"));
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual(["", ""]);
    expect(within(d).queryByTestId("reserve-mac-host")).toBeNull();
    await waitFor(() => expect(field(d, "reserve-mac").value).toBe(TV_MAC));
    chooseHost(d, HOST_IDS["laptop-ak"] as string);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual([LAPTOP_MAC, LAPTOP_ID]);
  });

  it("gets the lease's address on the interface that has the lease's MAC address, when it is chosen in the list", async () => {
    // The client of 192.0.2.108 has no reservation, so the dialog opens with a new host and offers this one.
    await api.post("/api/v1/hosts/{id}/interfaces", { path: { id: HOST_IDS[TV] as string }, body: { name: "wlan0", mac: "00:00:5e:00:53:18" } as never });
    const lease = dhcpLeaseState().leases.find((l) => l.addr === "192.0.2.108")!;
    server.use(http.get("/api/v1/dhcp/leases", () => HttpResponse.json({ items: [{ ...lease, reserved: false }], next_cursor: null, revision: 1 })));
    const d = await reserveLease("192.0.2.108");
    expect(field(d, "reserve-host").value).toBe("new");
    await within(d).findByTestId("reserve-mac-host");
    chooseHost(d, HOST_IDS[TV] as string);
    await waitFor(() => expect(field(d, "reserve-iface").selectedOptions[0]?.textContent).toBe("wlan0 (00:00:5e:00:53:18)"));
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual(["00:00:5e:00:53:18", "01:00:00:5e:00:53:18"]);
  });

  it("does not get the device of the lease as a new interface when it has several of its own", async () => {
    reserved("laptop-ak");
    await api.post("/api/v1/hosts/{id}/interfaces", { path: { id: HOST_IDS[TV] as string }, body: { name: "eth9", mac: "02:00:5e:10:00:09" } as never });
    const d = await reserveLease("192.0.2.104");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    find(d, "tv");
    fireEvent.click(await within(d).findByTestId("reserve-found"));
    // Its two interfaces and "A new interface", which is chosen.
    await waitFor(() => expect(field(d, "reserve-iface").options).toHaveLength(3));
    expect(field(d, "reserve-iface").value).toBe("new");
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual(["", ""]);
    fireEvent.click(within(d).getByTestId("form-submit"));
    expect((await within(d).findByTestId("field-error")).textContent).toBe("A reservation needs a MAC address or a client identifier.");
    // The person says which interface: it comes with its own MAC address.
    fireEvent.change(field(d, "reserve-iface"), { target: { value: INTERFACE_IDS[TV] } });
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual([TV_MAC, ""]);
    chooseHost(d, "new");
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual([LAPTOP_MAC, LAPTOP_ID]);
  });

  it("does not get the device of the lease as a new interface that is chosen by hand, but keeps what is typed", async () => {
    reserved("laptop-ak");
    const d = await reserveLease("192.0.2.104");
    find(d, "tv");
    fireEvent.click(await within(d).findByTestId("reserve-found"));
    await waitFor(() => expect(field(d, "reserve-mac").value).toBe(TV_MAC));
    const pick = (value: string | undefined) => fireEvent.change(field(d, "reserve-iface"), { target: { value } });
    const identity = () => [field(d, "reserve-mac").value, field(d, "reserve-client-id").value];
    pick("new");
    expect(identity()).toEqual(["", ""]);
    pick(INTERFACE_IDS[TV]);
    expect(identity()).toEqual([TV_MAC, ""]);
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:99" } });
    pick("new");
    expect(identity()).toEqual(["02:00:5e:10:00:99", ""]);
    // A new interface of the device's own host is the device's.
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "" } });
    chooseHost(d, HOST_IDS["laptop-ak"] as string);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    pick("new");
    expect(identity()).toEqual([LAPTOP_MAC, LAPTOP_ID]);
  });

  const UNKNOWN_MAC = "00:00:5e:00:53:77";
  const reservedById = () => {
    reserved("laptop-ak");
    const nics = ipamState().data.interface;
    const id = INTERFACE_IDS["laptop-ak"] as string;
    nics.set(id, { ...nics.get(id)!, mac: null, client_id: LAPTOP_ID.replaceAll(":", "") });
  };
  it.each<[string, string, () => unknown, string[]]>([
    ["gets the device of the lease, which IPAM knows no host of", UNKNOWN_MAC, () => undefined, [UNKNOWN_MAC, `01:${UNKNOWN_MAC}`]],
    ["does not get it when IPAM knows it as another host, which the lease does not name", LAPTOP_MAC, () => undefined, ["", ""]],
    ["does not get it when the lease names another host, which has the client's identifier and no MAC address", LAPTOP_MAC, reservedById, ["", ""]],
    ["does not get it when IPAM did not answer whose it is", UNKNOWN_MAC, () => server.use(http.get("/api/v1/search", unavailable)), ["", ""]],
  ])("where nothing names a device: %s", async (_what, mac, given, expected) => {
    // One host without interfaces, and one whose interface has no MAC address.
    await api.post("/api/v1/hosts", { body: { name: "bare-box", mode: "dynamic" } as never });
    await api.post("/api/v1/hosts", { body: { name: "blank-box", mode: "dynamic", interfaces: [{ name: "eth0", mac: null }] } as never });
    given();
    grantMockLease({ mac, addr: "192.0.2.88" });
    const d = await reserveLease("192.0.2.88");
    for (const [name, iface] of [["bare-box", "A new interface"], ["blank-box", "eth0"]] as const) {
      find(d, name);
      await waitFor(() => expect(found(d)).toEqual([name]));
      fireEvent.click(within(d).getByTestId("reserve-found"));
      // Nothing is filled in before the interfaces of the host are read.
      expect(identity(d)).toEqual(["", ""]);
      await waitFor(() => expect(field(d, "reserve-iface").selectedOptions[0]?.textContent).toBe(iface));
      await waitFor(() => expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false));
      expect(identity(d)).toEqual(expected);
    }
    // A new host is the device's, whatever IPAM knows.
    chooseHost(d, "new");
    expect(identity(d)).toEqual([mac, `01:${mac}`]);
  });

  it("does not get a device that discovery saw at the address when IPAM knows it as another host", async () => {
    await api.post("/api/v1/hosts", { body: { name: "bare-box", mode: "dynamic" } as never });
    await api.post("/api/v1/addresses", { body: { ip: "192.0.2.49" } as never });
    await api.post("/api/v1/hosts/{id}/interfaces", { path: { id: HOST_IDS[TV] as string }, body: { name: "wlan0", mac: "00:00:5e:00:53:29" } as never });
    const d = await open("192.0.2.49");
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:29");
    find(d, "bare-box");
    fireEvent.click(await within(d).findByTestId("reserve-found"));
    // The save waits for the interfaces of the host.
    await waitFor(() => expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false));
    expect([field(d, "reserve-iface").value, field(d, "reserve-mac").value]).toEqual(["new", ""]);
  });

  it.each([
    ["a device that IPAM does not know", "00:00:5e:00:53:77"],
    ["the device of another host", TV_MAC],
  ])("does not get the lease of %s at its own address on a new interface", async (_whose, mac) => {
    reserved(TV);
    grantMockLease({ mac, addr: "192.0.2.30" });
    const d = await reserveLease("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    const newInterface = () => {
      fireEvent.change(field(d, "reserve-iface"), { target: { value: "new" } });
      return [field(d, "reserve-mac").value, field(d, "reserve-client-id").value];
    };
    expect(newInterface()).toEqual(["", ""]);
    if (mac !== TV_MAC) return;
    // The lease's own host does.
    chooseHost(d, HOST_IDS[TV] as string);
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS[TV]));
    expect(newInterface()).toEqual([TV_MAC, `01:${TV_MAC}`]);
  });

  it("keeps its own client identifier, and does not get the one of the host chosen before", async () => {
    const data = ipamState().data;
    const [printer, tv] = [INTERFACE_IDS["printer-1"] as string, INTERFACE_IDS[TV] as string];
    data.interface.set(printer, { ...data.interface.get(printer)!, client_id: "ff00aa" });
    data.interface.set(tv, { ...data.interface.get(tv)!, client_id: "ff00bb" });
    const d = await open("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-client-id").value).toBe("ff00aa"));
    find(d, "tv");
    fireEvent.click(await within(d).findByTestId("reserve-found"));
    await waitFor(() => expect(field(d, "reserve-client-id").value).toBe("ff00bb"));
    chooseHost(d, "new");
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual(["", ""]);
  });

  it.each([
    ["name", "printer", "eth0 (00:00:5e:00:53:1e)", "00:00:5e:00:53:1e"],
    ["MAC address", "00:00:5e:00:53:1e", "eth0 (00:00:5e:00:53:1e)", "00:00:5e:00:53:1e"],
    ["MAC address of its other interface", "02:00:5e:10:00:09", "eth9 (02:00:5e:10:00:09)", "02:00:5e:10:00:09"],
  ])("stays as it is when the person finds the host that is chosen already, by its %s", async (_what, text, iface, mac) => {
    await api.post("/api/v1/hosts/{id}/interfaces", { path: { id: HOST_IDS["printer-1"] as string }, body: { name: "eth9", mac: "02:00:5e:10:00:09" } as never });
    const writes = recordWrites();
    const d = await open("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    find(d, text);
    await waitFor(() => expect(found(d)).toEqual(["printer-1"]));
    fireEvent.click(within(d).getByTestId("reserve-found"));
    expect(found(d)).toEqual([]);
    const chosen = field(d, "reserve-iface").selectedOptions[0];
    expect(chosen?.textContent).toBe(iface);
    expect(field(d, "reserve-mac").value).toBe(mac);
    expect(sentences(d)).toContain("dhcp.reserve.will.interface_mac_kept");
    fireEvent.click(within(d).getByTestId("form-submit"));
    await within(d).findByTestId("reserve-done");
    expect(applied(writes()).map((w) => w.body)).toMatchObject([{ host: HOST_IDS["printer-1"], interface: chosen?.value, mac }]);
  });

  it("is chosen with Enter, which in the search field only searches", async () => {
    const d = await open("192.0.2.30");
    find(d, "tv");
    // fireEvent answers false when the page stopped what the key does by itself.
    expect(fireEvent.keyDown(await within(d).findByTestId("reserve-found"), { key: "Enter" })).toBe(true);
    expect(fireEvent.keyDown(within(d).getByTestId("filter-reserve-find"), { key: "Enter" })).toBe(false);
  });

  it("is neither offered nor found when it is decommissioned, and the search says so", async () => {
    await api.post("/api/v1/hosts/{id}/decommission", { path: { id: HOST_IDS[TV] as string }, body: {} as never });
    const d = await open("192.0.2.30");
    find(d, TV_MAC);
    expect((await within(d).findByTestId("reserve-find-retired")).textContent).toBe("tv-living has this MAC address, but it is decommissioned. Reinstate that host first, or choose a new host.");
    expect(found(d)).toEqual([]);
    expect(within(d).queryByTestId("reserve-find-none")).toBeNull();
    // Its successor has the same MAC address: the two are found together, and one is offered.
    await api.post("/api/v1/hosts", { body: { name: "tv-new", mode: "dynamic", interfaces: [{ name: "eth0", mac: TV_MAC }] } as never });
    find(d, "00-00-5e-00-53-39");
    await waitFor(() => expect(found(d)).toEqual(["tv-new"]));
    expect(within(d).queryByTestId("reserve-find-retired")).toBeNull();
    fireEvent.input(field(d, "reserve-mac"), { target: { value: TV_MAC } });
    expect((await within(d).findByTestId("reserve-mac-host")).textContent).toContain("tv-new");
    expect(within(d).getAllByTestId("reserve-mac-host")).toHaveLength(1);
  });

  it("says when it could not check who has the MAC address, and still saves", async () => {
    const d = await open("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    expect(within(d).queryByTestId("reserve-mac-unread")).toBeNull();
    server.use(http.get("/api/v1/search", unavailable));
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:99" } });
    expect((await within(d).findByTestId("reserve-mac-unread")).textContent).toBe("Tenko could not check if a host has this MAC address already. Search for the device by name before you create a new host.");
    expect(await axeViolations(d)).toEqual([]);
    fireEvent.click(within(d).getByTestId("form-submit"));
    await within(d).findByTestId("reserve-done");
  });
});

describe("from a reservation keyed by a Windows key", () => {
  it("prefills the lease's own identifier, never the key, and warns when the key is typed again", async () => {
    // The host of 192.0.2.41 as an import left it: the key on the interface, no MAC address.
    const data = ipamState().data;
    const id = data.address.get(ADDRESS_IDS["192.0.2.41"] as string)?.interface as string;
    data.interface.set(id, { ...data.interface.get(id)!, mac: null, client_id: null, windows_key: "00005e005329" });
    grantMockLease({ mac: "00:00:5e:00:53:29", addr: "192.0.2.41" });
    openAddress("192.0.2.41");
    const page = await addressPage("192.0.2.41");
    const block = await within(page).findByTestId("host-reservations");
    fireEvent.click(await within(block).findByTestId("host-reservation-windows-replace", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(id));
    expect(field(d, "reserve-client-id").value).toBe("01:00:00:5e:00:53:29");
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:29");
    expect(within(d).queryByTestId("reserve-windows-same")).toBeNull();
    expect(sentence(d, "dhcp.reserve.will.windows_key_replaced")).toBe(`Interface ${field(d, "reserve-iface").selectedOptions[0]?.textContent} no longer keeps its Windows key.`);
    fireEvent.input(field(d, "reserve-client-id"), { target: { value: "00:00:5e:00:53:29" } });
    expect((await within(d).findByTestId("reserve-windows-same")).textContent).toContain("This is the Windows key itself.");
  });
});

it.each(["/api/v1/dhcp/scopes", "/api/v1/nodes/:id/dhcp"])("says what could not be read when the dialog opens: %s", async (path) => {
  openAddress("192.0.2.30");
  const page = await addressPage("192.0.2.30");
  const reserve = await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT });
  const read = failing(path);
  fireEvent.click(reserve);
  const opened = within(await screen.findByTestId("dialog-reserve"));
  expect((await opened.findByTestId("error-notice")).dataset.code).toBe("sys.store.storage");
  read.over();
  fireEvent.click(opened.getByTestId("reserve-retry"));
  expect(sentences(await dialog())).toContain("dhcp.reserve.will.scope_served");
  expect(opened.queryByTestId("error-notice")).toBeNull();
});

it("opens for an account that may not read whether this server serves DHCP", async () => {
  openAddress("192.0.2.30");
  const page = await addressPage("192.0.2.30");
  const reserve = await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT });
  server.use(http.get("/api/v1/nodes/:id/dhcp", () => HttpResponse.json({ type: "about:blank", status: 403, code: "auth.forbidden", title: "", detail: "", params: {} }, { status: 403 })));
  fireEvent.click(reserve);
  const d = await dialog();
  await waitFor(() => expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false));
});

describe("from the address list", () => {
  it("opens the dialog from the row menu", async () => {
    renderRoute(AddressesView, { url: "/ipam/addresses", path: "/ipam/addresses" });
    await waitFor(() => expect(rows("addresses").length).toBeGreaterThan(0));
    const target = rows("addresses").find((r) => r.dataset.key === "192.0.2.30") as HTMLElement;
    await waitFor(async () => expect(await rowActions(target)).toContain("reserve"));
    await rowAction(target, "reserve");
    const d = await dialog();
    expect(within(d).getByTestId("reserve-address").textContent).toBe("192.0.2.30");
  });

  it("offers no reservation for an address in a prefix without a scope", async () => {
    renderRoute(AddressesView, { url: "/ipam/addresses", path: "/ipam/addresses" });
    await waitFor(() => expect(rows("addresses").length).toBeGreaterThan(0));
    const lan = rows("addresses").find((r) => r.dataset.key === "192.0.2.30") as HTMLElement;
    await waitFor(async () => expect(await rowActions(lan)).toContain("reserve"));
    const iot = rows("addresses").find((r) => r.dataset.key === "198.51.100.44") as HTMLElement;
    expect(await rowActions(iot)).not.toContain("reserve");
  });
});

describe("from the lease list", () => {
  it("prefills the lease's client and reserves its address inside the pool", async () => {
    openLeases();
    await waitFor(() => expect(rows(LEASES).length).toBeGreaterThan(0));
    // The lease of laptop-ak's MAC address. The host has no reservation, so the lease does not name it, but IPAM finds it.
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.104"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.104"), "reserve");
    const d = await dialog();
    expect(field(d, "reserve-ip").value).toBe("192.0.2.104");
    expect(field(d, "reserve-host").value).toBe("new");
    fireEvent.click(within(await within(d).findByTestId("reserve-mac-host")).getByRole("button", { name: "Use laptop-ak" }));
    expect(field(d, "reserve-host").value).toBe(HOST_IDS["laptop-ak"]);
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:14");
    expect(field(d, "reserve-client-id").value).toBe("01:00:00:5e:00:53:14");
    // The address lies in the pool .100 to .199, which keeps it for its client (IPAM-23); the
    // save waits only for the host's interfaces.
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    expect(sentence(d, "dhcp.reserve.will.host_mode")).toBe("Host laptop-ak becomes reserved (it is dynamic now).");
    expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(within(d).getByTestId("form-submit"));
    // The lease is the client's own: nothing to warn of but the other address of the host, 192.0.2.20.
    await confirmPlan();
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getAllByTestId("reserve-warning").map((w) => w.textContent)).toEqual([expect.stringContaining("reserved in this network, but DHCP gives a device only one of them")]);
    const created = [...ipamState().data.address.values()].find((a) => a.ip === "192.0.2.104" && !a.meta.deleted);
    expect(created?.interface).toBe(INTERFACE_IDS["laptop-ak"]);
  });

  /** The dialog of 192.0.2.30, whose host is printer-1, once it knows the interface. */
  async function printerDialog(): Promise<HTMLElement> {
    openAddress("192.0.2.30");
    const page = await addressPage("192.0.2.30");
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    return d;
  }
  const printerMode = () => ipamState().data.host.get(HOST_IDS["printer-1"] as string)?.mode;

  it("asks before the save when another device has the address, and writes nothing without a yes", async () => {
    const lease = grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    const writes = recordWrites();
    const d = await printerDialog();
    // The old sentence said that the device keeps the address until its lease ends.
    expect(sentences(d)).toEqual(["host_mode", "interface_mac_kept", "address_kept", "keyed_mac", "scope_served"].map((k) => `dhcp.reserve.will.${k}`));
    const said = `192.0.2.30 is in use by another device, until ${formatDateTime(lease.ends)} at the latest. Once it is reserved, the other device cannot renew it. The new device keeps or gets another address meanwhile. It moves to 192.0.2.30 at its next renewal after the other device has left. In a scope that is not authoritative both devices keep what they have until their own leases end, so it can take one more lease time.`;

    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect((await within(box).findByTestId("plan-warnings")).textContent).toBe(said);
    expect(within(box).getByTestId("reserve-holder").textContent).toBe("The other device: old-box 00:00:5e:00:53:77.");
    expect(within(box).getByTestId("plan-confirm").textContent).toBe("Reserve anyway");
    expect(await axeViolations(box.closest("[role='dialog']") as HTMLElement)).toEqual([]);
    fireEvent.click(within(box).getByTestId("plan-cancel"));
    await waitFor(() => expect(screen.queryByTestId("dialog-plan")).toBeNull());
    expect(applied(writes())).toEqual([]);
    expect(printerMode()).toBe("static");
    // The form is as it was.
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:1e");

    fireEvent.click(within(d).getByTestId("form-submit"));
    await confirmPlan();
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getByTestId("reserve-warning").textContent).toBe(said);
    expect(applied(writes())).toHaveLength(1);
    expect(printerMode()).toBe("reserved");
  });

  const taken = "192.0.2.30 is taken from printer-1. If the address is set on the device itself, change it there too: until then two devices can have the same address.";

  /** The box that asks when the address of printer-1 is reserved for a new host. */
  async function takeFromPrinter(d: HTMLElement): Promise<HTMLElement> {
    fireEvent.change(field(d, "reserve-host"), { target: { value: "new" } });
    fireEvent.input(field(d, "reserve-new-host"), { target: { value: "scanner-1" } });
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:99" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    return screen.findByTestId("dialog-plan");
  }

  it("asks before the save when another host has the address, names it, and writes nothing without a yes", async () => {
    const writes = recordWrites();
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    expect((await within(box).findByTestId("plan-warnings")).textContent).toBe(taken);
    // Nobody has the address on lease.
    expect(within(box).queryByTestId("reserve-holder")).toBeNull();
    fireEvent.click(within(box).getByTestId("plan-cancel"));
    await waitFor(() => expect(screen.queryByTestId("dialog-plan")).toBeNull());
    expect(applied(writes())).toEqual([]);
    const { address, host } = ipamState().data;
    expect(address.get(ADDRESS_IDS["192.0.2.30"] as string)?.interface).toBe(INTERFACE_IDS["printer-1"]);
    expect([...host.values()].some((h) => h.name === "scanner-1")).toBe(false);

    fireEvent.click(within(d).getByTestId("form-submit"));
    await confirmPlan();
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getByTestId("reserve-warning").textContent).toBe(taken);
    expect(applied(writes())).toHaveLength(1);
    await setLocale("sv");
    expect(within(done).getByTestId("reserve-warning").textContent).toBe("192.0.2.30 tas från printer-1. Om adressen är inställd i själva enheten måste den ändras där också. Till dess kan två enheter ha samma adress.");
  });

  it("says in one box that another host has the address and another device has it on lease", async () => {
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    const box = await takeFromPrinter(await printerDialog());
    const said = (await within(box).findByTestId("plan-warnings")).textContent;
    expect(said).toContain(taken);
    expect(said).toContain("192.0.2.30 is in use by another device");
    expect(within(box).getByTestId("reserve-holder").textContent).toBe("The other device: old-box 00:00:5e:00:53:77.");
    expect(screen.getAllByTestId("dialog-plan")).toHaveLength(1);
  });

  /** Moves the address of printer-1 to the interface of another host, or off every one, as another person does. */
  function movePrinterAddress(to: string | null) {
    const { address } = ipamState().data;
    const id = ADDRESS_IDS["192.0.2.30"] as string;
    address.set(id, { ...address.get(id)!, interface: to && (INTERFACE_IDS[to] as string) });
  }
  const text = (box: HTMLElement, id: string) => within(box).queryByTestId(id)?.textContent;

  it("does not take a yes for what the box did not show, but asks again with the plan as it is now", async () => {
    const writes = recordWrites();
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    await within(box).findByTestId("plan-preview");
    // The address goes to another host, and a device gets it on lease, while the box is open.
    movePrinterAddress("laptop-ak");
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    await confirmPlan();
    await within(box).findByText("The data changed since the preview. This is a new preview.");
    await waitFor(() => expect(text(box, "plan-warnings")).toContain("192.0.2.30 is taken from laptop-ak."));
    expect(text(box, "plan-warnings")).toContain("192.0.2.30 is in use by another device");
    expect(text(box, "reserve-holder")).toBe("The other device: old-box 00:00:5e:00:53:77.");
    // Another client gets the lease: the interface is the same, and the yes is refused again.
    grantMockLease({ mac: "00:00:5e:00:53:78", hostname: "new-box", addr: "192.0.2.30" });
    await confirmPlan();
    await waitFor(() => expect(text(box, "reserve-holder")).toBe("The other device: new-box 00:00:5e:00:53:78."));
    expect([...ipamState().data.host.values()].some((h) => h.name === "scanner-1")).toBe(false);
    // What the person typed stays.
    expect([field(d, "reserve-new-host").value, field(d, "reserve-mac").value]).toEqual(["scanner-1", "02:00:5e:10:00:99"]);

    // The same client's renewal is no change.
    grantMockLease({ mac: "00:00:5e:00:53:78", hostname: "new-box", addr: "192.0.2.30" });
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    const sent = applied(writes()).map((call) => call.body?.expect);
    const address = "192.0.2.30";
    expect(sent).toEqual([
      { address, interface: INTERFACE_IDS["printer-1"], leased_to: null, reserved_for: null },
      { address, interface: INTERFACE_IDS["laptop-ak"], leased_to: "0100005e005377", reserved_for: null },
      { address, interface: INTERFACE_IDS["laptop-ak"], leased_to: "0100005e005378", reserved_for: null },
    ]);
  });

  /** Holds the next preview, or the next save, of a reservation. */
  const holdReserve = (dryRun: boolean) => hold("post", "/api/v1/addresses/reserve", { once: true, when: (url) => url.searchParams.has("dry_run") === dryRun });

  it("saves without a question when what changed between the preview and the save leaves none", async () => {
    const d = await printerDialog();
    const save = holdReserve(false);
    fireEvent.click(within(d).getByTestId("form-submit"));
    await waitFor(() => expect(save.held()).toBe(1));
    // The device gets its own address.
    grantMockLease({ mac: "00:00:5e:00:53:1e", addr: "192.0.2.30" });
    save.release();
    await within(d).findByTestId("reserve-done");
    expect(screen.queryByTestId("dialog-plan")).toBeNull();
    expect(printerMode()).toBe("reserved");
  });

  it("previews again by itself when the address changes under a preview", async () => {
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    await within(box).findByTestId("plan-preview");
    movePrinterAddress("laptop-ak");
    // The yes is refused, and a device gets the address while the new preview is on its way.
    const preview = holdReserve(true);
    await confirmPlan();
    await waitFor(() => expect(preview.held()).toBe(1));
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    preview.release();
    await waitFor(() => expect(text(box, "reserve-holder")).toBe("The other device: old-box 00:00:5e:00:53:77."));
    expect(within(box).queryByTestId("error-notice")).toBeNull();
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
  });

  it("does not take a yes for one address for the address that its row has now", async () => {
    const writes = recordWrites();
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    await within(box).findByTestId("plan-preview");
    // The printer was set to another address by hand, and somebody says so in IPAM.
    const { address } = ipamState().data;
    const id = ADDRESS_IDS["192.0.2.30"] as string;
    address.set(id, { ...address.get(id)!, ip: "192.0.2.50" });
    await confirmPlan();
    await within(box).findByText("The data changed since the preview. This is a new preview.");
    // Nobody has the address any longer.
    await waitFor(() => expect(within(box).getByTestId("plan-preview")).toBeTruthy());
    expect(text(box, "plan-warnings")).toBeUndefined();
    await confirmPlan();
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getByTestId("reserve-saved").textContent).toBe("192.0.2.30 is reserved for scanner-1.");
    expect(address.get(id)).toMatchObject({ ip: "192.0.2.50", interface: INTERFACE_IDS["printer-1"] });
    expect(applied(writes()).map((call) => (call.body?.expect as { address: string | null }).address)).toEqual(["192.0.2.30", null]);
  });

  it("asks again when a device answered at the address while the box was open", async () => {
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    await within(box).findByTestId("plan-preview");
    grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.30" });
    Object.assign(dhcpLeaseState().leases.find((l) => l.addr === "192.0.2.30")!, { state: "abandoned", client: { htype: 0, chaddr: "" }, mac: undefined });
    await confirmPlan();
    await waitFor(() => expect(text(box, "plan-warnings")).toContain("A device answered at 192.0.2.30"));
    expect(printerMode()).toBe("static");
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
  });

  it("does not save when it could not read whether a device has the address", async () => {
    const writes = recordWrites();
    const d = await printerDialog();
    const leases = failing("/api/v1/dhcp/leases/:addr");
    fireEvent.click(within(d).getByTestId("form-submit"));
    expect((await within(d).findByTestId("error-notice")).dataset.code).toBe("sys.store.storage");
    expect(writes()).toEqual([]);
    leases.over();
    fireEvent.click(within(d).getByTestId("form-submit"));
    await within(d).findByTestId("reserve-done");
    expect(applied(writes())).toHaveLength(1);
  });

  it("asks after all when the address gets a device between the preview and the save", async () => {
    const d = await printerDialog();
    const save = holdReserve(false);
    fireEvent.click(within(d).getByTestId("form-submit"));
    await waitFor(() => expect(save.held()).toBe(1));
    expect(screen.queryByTestId("dialog-plan")).toBeNull();
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    save.release();
    const box = await screen.findByTestId("dialog-plan");
    await waitFor(() => expect(text(box, "reserve-holder")).toBe("The other device: old-box 00:00:5e:00:53:77."));
    expect(printerMode()).toBe("static");
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    expect(printerMode()).toBe("reserved");
  });

  it("takes no address that IPAM got while the box was open for the new one of the box", async () => {
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.88" });
    const writes = recordWrites();
    const d = await reserveLease("192.0.2.88");
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:88" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    await within(box).findByTestId("plan-preview");
    const { address } = ipamState().data;
    const row = address.get(ADDRESS_IDS["192.0.2.30"] as string)!;
    const id = "00000000-0000-7000-8000-000000000088";
    address.set(id, { ...row, id, ip: "192.0.2.88", interface: null });
    await confirmPlan();
    await within(box).findByText("The data changed since the preview. This is a new preview.");
    expect(address.get(id)?.interface).toBeNull();
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    expect(applied(writes()).map((call) => (call.body?.expect as { address: string | null }).address)).toEqual([null, "192.0.2.88"]);
  });

  it.each([
    [403, "auth.out_of_scope"],
    [409, "dhcp.node.not_dhcp"],
  ])("leaves the lease out where leases cannot be read (%i %s), and still saves", async (status, code) => {
    grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.30" });
    const writes = recordWrites();
    server.use(http.get("/api/v1/dhcp/leases/:addr", () => HttpResponse.json({ type: "about:blank", status, code, title: "", detail: "", params: {} }, { status })));
    const d = await printerDialog();
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await confirmPlan();
    expect(text(box, "reserve-holder")).toBeUndefined();
    await within(d).findByTestId("reserve-done");
    expect(applied(writes())[0]?.body?.expect).toEqual({ address: "192.0.2.30", interface: INTERFACE_IDS["printer-1"], reserved_for: null });
  });

  /** The dialog of an address that is to go to the new host thermostat-2, sent for its first preview. */
  async function giveOver(ip: string): Promise<HTMLElement> {
    openAddress(ip);
    const page = await addressPage(ip);
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    fireEvent.change(field(d, "reserve-host"), { target: { value: "new" } });
    fireEvent.input(field(d, "reserve-new-host"), { target: { value: "thermostat-2" } });
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:41" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    return d;
  }
  const isReserved = (ip: string, host: string) =>
    `${ip} is reserved for ${host} now. ${host} stays registered, without ${ip}. If ${host} still has a device of its own, that device needs another address: from the pool, or by another reservation.`;
  const nameStays = (ip: string, name: string) => `The DNS name ${name} stays with ${ip}, so it names the device that gets the address. Change it in IPAM if that is wrong.`;

  it("says before it takes a reserved address whose it is, who has it on lease, what the old host is left with and what its DNS name does", async () => {
    const lease = grantMockLease({ mac: "00:00:5e:00:53:29", hostname: "thermostat-1", addr: "192.0.2.41" });
    await giveOver("192.0.2.41");
    const box = await screen.findByTestId("dialog-plan");
    const warned = (await within(box).findByTestId("plan-warnings")).textContent;
    expect(warned).toContain("192.0.2.41 is taken from thermostat-1.");
    expect(warned).toContain(`192.0.2.41 is in use by another device, until ${formatDateTime(lease.ends)} at the latest.`);
    expect(text(box, "reserve-holder")).toBe("The other device: thermostat-1 00:00:5e:00:53:29.");
    expect(box.textContent).toContain(isReserved("192.0.2.41", "thermostat-1"));
    expect(box.textContent).toContain(nameStays("192.0.2.41", "thermostat-1.example.test"));
    expect(await axeViolations(box.closest("[role='dialog']") as HTMLElement)).toEqual([]);
  });

  it("says of a host of another mode only that the DNS name stays, and nothing of a name that is not there", async () => {
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    await within(box).findByTestId("plan-preview");
    expect(box.textContent).toContain(nameStays("192.0.2.30", "printer-1.example.test"));
    expect(box.textContent).not.toContain("is reserved for printer-1 now");
    fireEvent.click(within(box).getByTestId("plan-cancel"));
    await waitFor(() => expect(screen.queryByTestId("dialog-plan")).toBeNull());

    const { address } = ipamState().data;
    const id = ADDRESS_IDS["192.0.2.30"] as string;
    address.set(id, { ...address.get(id)!, dns_name: null });
    fireEvent.click(within(d).getByTestId("form-submit"));
    const nameless = await screen.findByTestId("dialog-plan");
    expect((await within(nameless).findByTestId("plan-warnings")).textContent).toBe(taken);
    expect(nameless.textContent).not.toContain("The DNS name");
  });

  it("says nothing of a reservation or a DNS name when the address stays with its host", async () => {
    // Its own reservation, which gets another device.
    reserved("printer-1");
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    const d = await printerDialog();
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:30" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect((await within(box).findByTestId("plan-warnings")).textContent).toContain("192.0.2.30 is in use by another device");
    expect(box.textContent).not.toContain("is reserved for printer-1 now");
    expect(box.textContent).not.toContain("The DNS name");
  });

  it("gives a reserved address over only after a yes, and sends what the box showed", async () => {
    const writes = recordWrites();
    const d = await giveOver("192.0.2.41");
    const { address, host } = ipamState().data;
    const id = ADDRESS_IDS["192.0.2.41"] as string;
    const old = HOST_IDS["thermostat-1"] as string;
    fireEvent.click(within(await screen.findByTestId("dialog-plan")).getByTestId("plan-cancel"));
    await waitFor(() => expect(screen.queryByTestId("dialog-plan")).toBeNull());
    expect(applied(writes())).toEqual([]);
    expect(address.get(id)?.interface).toBe(INTERFACE_IDS["thermostat-1"]);

    fireEvent.click(within(d).getByTestId("form-submit"));
    await confirmPlan();
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getByTestId("reserve-saved").textContent).toBe("192.0.2.41 is reserved for thermostat-2.");
    const shown = { address: "192.0.2.41", interface: INTERFACE_IDS["thermostat-1"], leased_to: null, reserved_for: old };
    expect(applied(writes()).map((call) => call.body?.expect)).toEqual([shown]);
    expect(address.get(id)?.dns_name).toBe("thermostat-1.example.test");
    expect(host.get(old)?.mode).toBe("reserved");
  });

  it("previews again when the address became a reservation while the box was open, and says whose", async () => {
    const writes = recordWrites();
    const d = await printerDialog();
    const box = await takeFromPrinter(d);
    await within(box).findByTestId("plan-preview");
    reserved("printer-1");
    await confirmPlan();
    await within(box).findByText("The data changed since the preview. This is a new preview.");
    await waitFor(() => expect(box.textContent).toContain(isReserved("192.0.2.30", "printer-1")));
    expect([...ipamState().data.host.values()].some((h) => h.name === "scanner-1")).toBe(false);
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    const sent = applied(writes()).map((call) => (call.body?.expect as { reserved_for?: string | null }).reserved_for);
    expect(sent).toEqual([null, HOST_IDS["printer-1"]]);
  });

  it.each([
    ["is refused", "ipam.name_taken"],
    ["cannot read the address", "sys.store.storage"],
  ])("says nothing more of the reservation when the new preview %s", async (_what, code) => {
    grantMockLease({ mac: "00:00:5e:00:53:29", hostname: "thermostat-1", addr: "192.0.2.41" });
    await giveOver("192.0.2.41");
    const box = await screen.findByTestId("dialog-plan");
    await within(box).findByTestId("plan-preview");
    expect(text(box, "reserve-holder")).toBe("The other device: thermostat-1 00:00:5e:00:53:29.");
    expect(box.textContent).toContain(isReserved("192.0.2.41", "thermostat-1"));
    const { address, host } = ipamState().data;
    // Another administrator gives the address to a new host of the same name.
    const id = ADDRESS_IDS["192.0.2.41"] as string;
    address.set(id, { ...address.get(id)!, interface: INTERFACE_IDS["printer-1"] as string });
    const printer = host.get(HOST_IDS["printer-1"] as string)!;
    host.set(printer.id, { ...printer, name: "thermostat-2" });
    if (code === "sys.store.storage") failing("/api/v1/addresses");
    await confirmPlan();
    await within(box).findByText("The data changed since the preview. This is a new preview.");
    expect((await within(box).findByTestId("error-notice")).dataset.code).toBe(code);
    expect(box.textContent).not.toContain("is reserved for");
    expect(box.textContent).not.toContain("The DNS name");
    expect(text(box, "reserve-holder")).toBeUndefined();
  });

  describe("tells the server which reserved host the row showed", () => {
    /** What the first preview said of the address. */
    async function previewed(writes: ReturnType<typeof recordWrites>) {
      await waitFor(() => expect(writes()).not.toHaveLength(0));
      return writes()[0]?.body?.expect;
    }

    it("the host of a reserved address", async () => {
      const writes = recordWrites();
      await giveOver("192.0.2.41");
      expect(await previewed(writes)).toMatchObject({ reserved_for: HOST_IDS["thermostat-1"] });
    });

    it("none for a host of another mode", async () => {
      const writes = recordWrites();
      await giveOver("192.0.2.30");
      expect(await previewed(writes)).toMatchObject({ interface: INTERFACE_IDS["printer-1"], reserved_for: null });
    });

    it("none for an address on no interface", async () => {
      await api.post("/api/v1/addresses", { body: { ip: "192.0.2.77" } as never });
      const writes = recordWrites();
      await giveOver("192.0.2.77");
      expect(await previewed(writes)).toMatchObject({ address: "192.0.2.77", interface: null, reserved_for: null });
    });

    it("none for an address that IPAM does not hold", async () => {
      grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.88" });
      const writes = recordWrites();
      const d = await reserveLease("192.0.2.88");
      fireEvent.click(within(d).getByTestId("form-submit"));
      expect(await previewed(writes)).toMatchObject({ address: null, interface: null, reserved_for: null });
    });

    it("nothing when the row has an interface and shows no host", async () => {
      const { address, host } = ipamState().data;
      const id = HOST_IDS["thermostat-1"] as string;
      const old = host.get(id)!;
      // A row with `host: null`.
      host.set(id, { ...old, meta: { ...old.meta, deleted: old.meta.updated } });
      const writes = recordWrites();
      await giveOver("192.0.2.41");
      const on = address.get(ADDRESS_IDS["192.0.2.41"] as string)?.interface;
      const said = await previewed(writes);
      expect(said).toMatchObject({ address: "192.0.2.41", interface: on });
      expect(said).not.toHaveProperty("reserved_for");
    });
  });

  it("asks when a leased address is reserved for another device than the lease's", async () => {
    // The client of 192.0.2.108 sends a client identifier, which does not go along to the other device.
    const d = await reserveLease("192.0.2.108");
    expect(field(d, "reserve-client-id").value).toBe("01:00:00:5e:00:53:18");
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:99" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect(within(box).getByTestId("reserve-holder").textContent).toContain("00:00:5e:00:53:18");
  });

  it("fills in the host of the address without the client identifier of another device that leases it", async () => {
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.30" });
    const d = await reserveLease("192.0.2.30");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    expect([field(d, "reserve-mac").value, field(d, "reserve-client-id").value]).toEqual(["00:00:5e:00:53:1e", ""]);
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect(within(box).getByTestId("reserve-holder").textContent).toBe("The other device: old-box 00:00:5e:00:53:77.");
  });

  it("names the device that has the address typed instead of the lease's", async () => {
    grantMockLease({ mac: "00:00:5e:00:53:77", hostname: "old-box", addr: "192.0.2.88" });
    openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.101"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.101"), "reserve");
    const d = await dialog();
    fireEvent.input(field(d, "reserve-ip"), { target: { value: "192.0.2.88" } });
    fireEvent.change(field(d, "reserve-ip"));
    await waitFor(() => expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect(within(box).getByTestId("reserve-holder").textContent).toBe("The other device: old-box 00:00:5e:00:53:77.");
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    expect(within(d).getByRole("heading", { name: "Reserve 192.0.2.88 in DHCP" })).toBeTruthy();
  });

  // The server finds the address by its value, so a save that says "new" moves it from the host that has it.
  it.each([
    ["the address", "/api/v1/addresses", "192.0.2.30", "printer-1"],
    ["the host that the lease names", "/api/v1/hosts/:id", "192.0.2.104", "laptop-ak"],
  ])("does not open as if IPAM had not got %s when that could not be read, and reads it again", async (_what, path, addr, host) => {
    reserved(host);
    if (addr === "192.0.2.30") grantMockLease({ mac: "00:00:5e:00:53:77", addr });
    openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, addr))).toContain("reserve"));
    const read = failing(path);
    await rowAction(row(LEASES, addr), "reserve");
    const opened = within(await screen.findByTestId("dialog-reserve", {}, { timeout: READ_TIMEOUT }));
    expect((await opened.findByTestId("error-notice")).dataset.code).toBe("sys.store.storage");
    expect(opened.queryByTestId("reserve-form")).toBeNull();
    read.over();
    fireEvent.click(opened.getByTestId("reserve-retry"));
    expect(field(await dialog(), "reserve-host").value).toBe(HOST_IDS[host]);
  });

  it.each([
    [403, "auth.out_of_scope"],
    [404, "ipam.not_found"],
  ])("opens without the host that the lease names when the answer is %i %s", async (status, code) => {
    reserved("laptop-ak");
    openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.104"))).toContain("reserve"));
    server.use(http.get("/api/v1/hosts/:id", () => HttpResponse.json({ type: "about:blank", status, code, title: "", detail: "", params: {} }, { status })));
    await rowAction(row(LEASES, "192.0.2.104"), "reserve");
    expect(field(await dialog(), "reserve-host").value).toBe("new");
  });

  it("does not take an address typed for a new one when it could not be read, and reads it again", async () => {
    const writes = recordWrites();
    const d = await reserveLease("192.0.2.104");
    const save = () => within(d).getByTestId("form-submit") as HTMLButtonElement;
    const addresses = failing("/api/v1/addresses");
    // The address of printer-1.
    fireEvent.input(field(d, "reserve-ip"), { target: { value: "192.0.2.30" } });
    fireEvent.change(field(d, "reserve-ip"));
    expect((await within(d).findByTestId("error-notice")).dataset.code).toBe("sys.store.storage");
    expect(sentences(d).filter((key) => key.startsWith("dhcp.reserve.will.address"))).toEqual([]);
    expect(save().disabled).toBe(true);
    expect(await axeViolations(d)).toEqual([]);
    fireEvent.submit(within(d).getByTestId("reserve-form"));
    addresses.over();
    fireEvent.click(within(d).getByTestId("reserve-ip-retry"));
    await waitFor(() => expect(sentence(d, "dhcp.reserve.will.address_bound")).toContain("192.0.2.30"));
    expect(within(d).queryByTestId("error-notice")).toBeNull();
    expect(writes()).toEqual([]);
    expect(save().disabled).toBe(false);
    fireEvent.click(save());
    // It is taken from printer-1, so the box asks.
    await confirmPlan();
    await within(d).findByTestId("reserve-done");
    expect(writes()[0]?.body).toMatchObject({ ip: "192.0.2.30", expect: { address: "192.0.2.30" } });
  });

  it("knows the address typed also when more addresses than a page name it in their description", async () => {
    const { address } = ipamState().data;
    const ups = [...address.values()].find((row) => row.ip === "192.0.2.250")!;
    // In front of it in the list, which is by address.
    for (let i = 0; i < 60; i += 1) address.set(`behind-${i}`, { ...ups, id: `behind-${i}`, ip: `192.0.2.${180 + i}`, meta: { ...ups.meta, description: "behind 192.0.2.250" } });
    const d = await reserveLease("192.0.2.104");
    fireEvent.input(field(d, "reserve-ip"), { target: { value: "192.0.2.250" } });
    fireEvent.change(field(d, "reserve-ip"));
    await waitFor(() => expect(sentences(d).filter((key) => key.startsWith("dhcp.reserve.will.address"))).toEqual(["address_bound", "address_kept"].map((k) => `dhcp.reserve.will.${k}`)));
  });

  it("reserves the address that is typed last, and waits until IPAM has answered for it", async () => {
    reserved("laptop-ak");
    const writes = recordWrites();
    const d = await reserveLease("192.0.2.104");
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    const type = (value: string) => {
      fireEvent.input(field(d, "reserve-ip"), { target: { value } });
      fireEvent.change(field(d, "reserve-ip"));
    };
    // An address that IPAM holds, then one that it does not.
    type("192.0.2.30");
    await waitFor(() => expect(sentence(d, "dhcp.reserve.will.address_bound")).toContain("192.0.2.30"));
    const late = hold("get", "/api/v1/addresses", { when: (url) => url.searchParams.get("within") === "192.0.2.88" && url.searchParams.get("vrf") === IPAM_IDS.vrf.default });
    type("192.0.2.88");
    await waitFor(() => expect(late.held()).toBe(1));
    // Nobody knows yet whether the save creates it.
    expect(sentences(d).filter((key) => key.startsWith("dhcp.reserve.will.address"))).toEqual([]);
    const save = within(d).getByTestId("form-submit") as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.submit(within(d).getByTestId("reserve-form"));
    late.release();
    await waitFor(() => expect(sentence(d, "dhcp.reserve.will.address_new")).toContain("192.0.2.88"));
    expect(writes()).toEqual([]);
    fireEvent.click(save);
    await waitFor(() => expect(writes()).not.toHaveLength(0));
    expect(writes()[0]).toMatchObject({ url: expect.stringContaining("/api/v1/addresses/reserve"), body: { ip: "192.0.2.88" } });
  });

  it("asks when the lease is of the same MAC address and the reservation by another client identifier", async () => {
    // The machine was installed again and sends a new identifier; its interface keeps the old one.
    const data = ipamState().data;
    const id = INTERFACE_IDS["printer-1"] as string;
    data.interface.set(id, { ...data.interface.get(id)!, client_id: "ff00aa" });
    grantMockLease({ mac: "00:00:5e:00:53:1e", addr: "192.0.2.30" });
    const writes = recordWrites();
    const d = await printerDialog();
    expect(field(d, "reserve-client-id").value).toBe("ff00aa");
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect((await within(box).findByTestId("plan-warnings")).textContent).toContain("192.0.2.30 is in use by another device");
    expect(applied(writes())).toEqual([]);
    expect(printerMode()).toBe("static");
  });

  it("asks when a device answered at the address", async () => {
    const lease = grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.30" });
    Object.assign(dhcpLeaseState().leases.find((l) => l.addr === "192.0.2.30")!, { state: "abandoned", client: { htype: 0, chaddr: "" }, mac: undefined });
    const d = await printerDialog();
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect((await within(box).findByTestId("plan-warnings")).textContent).toBe(
      `A device answered at 192.0.2.30, or reported it as taken. Tenko gives it to nobody until ${formatDateTime(lease.ends)}. Find that device first: if its address is typed by hand, it does not leave.`,
    );
    expect(within(box).queryByTestId("reserve-holder")).toBeNull();
    expect(printerMode()).toBe("static");
  });

  it("asks when the device has a reserved address in the network already, and shows which one it gets", async () => {
    const reserve = (o: object, ip: string) => api.post("/api/v1/addresses/reserve", { query: o as never, body: { ip, host: HOST_IDS["printer-1"] } as never });
    await reserve({}, "192.0.2.30");
    await api.post("/api/v1/addresses", { body: { ip: "192.0.2.77", interface: null } as never });
    // Its own lease: the box names no other device.
    grantMockLease({ mac: "00:00:5e:00:53:1e", addr: "192.0.2.77" });
    const writes = recordWrites();
    openAddress("192.0.2.77");
    const page = await addressPage("192.0.2.77");
    fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
    const d = await dialog();
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "00:00:5e:00:53:1e" } });
    fireEvent.click(await within(d).findByRole("button", { name: "Use printer-1" }));
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["printer-1"]));
    fireEvent.click(within(d).getByTestId("form-submit"));

    const ids = new Map([...ipamState().data.address.values()].filter((a) => ["192.0.2.30", "192.0.2.77"].includes(a.ip)).map((a) => [a.id, a.ip]));
    const [gets, never] = [...ids.keys()].sort().map((id) => ids.get(id)!);
    const said = `printer-1 has both ${gets} and ${never} reserved in this network, but DHCP gives a device only one of them. It gets ${gets}, never ${never}. Remove the address that you do not want.`;
    const box = await screen.findByTestId("dialog-plan");
    expect((await within(box).findByTestId("plan-warnings")).textContent).toBe(said);
    expect(within(box).queryByTestId("reserve-holder")).toBeNull();
    expect(applied(writes())).toEqual([]);
    await confirmPlan();
    const done = await within(d).findByTestId("reserve-done");
    expect(within(done).getByTestId("reserve-warning").textContent).toBe(said);
    const shown = await within(done).findByTestId("host-reservation");
    expect(shown.dataset.key).toBe("192.0.2.77");
    expect(shown.dataset.state).toBe(never === "192.0.2.77" ? "duplicate" : "served");
  });

  it("fills in no device that has the address now", async () => {
    // 192.0.2.49 has no lease: what discovery saw there is offered, as before.
    const open = async (ip: string) => {
      const view = openAddress(ip);
      const page = await addressPage(ip);
      fireEvent.click(await within(page).findByTestId("address-reserve", {}, { timeout: READ_TIMEOUT }));
      return { view, d: await dialog() };
    };
    await api.post("/api/v1/addresses", { body: { ip: "192.0.2.49" } as never });
    const free = await open("192.0.2.49");
    expect(field(free.d, "reserve-mac").value).toBe("00:00:5e:00:53:29");
    free.view.unmount();
    // A stored lease that has ended holds nothing: the help of the field promises the same.
    const ended = grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.49" });
    Object.assign(dhcpLeaseState().leases.find((l) => l.addr === ended.addr)!, { state: "expired", ends: "2026-01-01T00:00:00Z" });
    const after = await open("192.0.2.49");
    expect(field(after.d, "reserve-mac").value).toBe("00:00:5e:00:53:29");
    after.view.unmount();
    // The server says whether a lease has ended, not the clock of the browser, which can run ahead.
    Object.assign(dhcpLeaseState().leases.find((l) => l.addr === ended.addr)!, { state: "active" });
    const ahead = await open("192.0.2.49");
    expect(field(ahead.d, "reserve-mac").value).toBe("");
    ahead.view.unmount();
    // The same address on lease, and one on a host whose interface has no MAC address.
    grantMockLease({ mac: "00:00:5e:00:53:29", hostname: "old-box", addr: "192.0.2.49" });
    const leased = await open("192.0.2.49");
    expect(field(leased.d, "reserve-mac").value).toBe("");
    expect(field(leased.d, "reserve-new-host").value).toBe("");
    leased.view.unmount();
    const data = ipamState().data;
    const id = INTERFACE_IDS["printer-1"] as string;
    data.interface.set(id, { ...data.interface.get(id)!, mac: null });
    grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.30" });
    expect(field(await printerDialog(), "reserve-mac").value).toBe("");
  });

  it("fills in no client identifier that Tenko guessed: the MAC address reserves the address for the device", async () => {
    const lease = dhcpLeaseState().leases.find((l) => l.addr === "192.0.2.106")!;
    expect(lease).toMatchObject({ adopted: { guessed: true }, client: { client_id: "0100005e005316" } });
    openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.106"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.106"), "reserve");
    const d = await dialog();
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:16");
    expect(field(d, "reserve-client-id").value).toBe("");
    expect(within(d).getByTestId("reserve-guessed").textContent).toBe("Tenko took this lease over and guessed how the device identifies itself. Check the MAC address, and leave the client identifier empty.");
    expect(await axeViolations(d)).toEqual([]);
  });

  it("fills in the identifier of a client that a takeover knows, and no MAC address that is none", async () => {
    const leases = dhcpLeaseState().leases;
    const mark = leases.find((l) => l.addr === "192.0.2.106")!.adopted!;
    Object.assign(leases.find((l) => l.addr === "192.0.2.104")!, { adopted: { ...mark, guessed: false } });
    Object.assign(leases.find((l) => l.addr === "192.0.2.106")!, { client: { htype: 1, chaddr: "", client_id: "01000102030405060708" } });
    const view = openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.104"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.104"), "reserve");
    const known = await dialog();
    expect(field(known, "reserve-client-id").value).toBe("01:00:00:5e:00:53:14");
    expect(within(known).queryByTestId("reserve-guessed")).toBeNull();
    view.unmount();
    openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.106"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.106"), "reserve");
    const longer = await dialog();
    expect(field(longer, "reserve-mac").value).toBe("");
    expect(field(longer, "reserve-client-id").value).toBe("");
  });

  it("names a new host after the lease's host name", async () => {
    openLeases();
    await waitFor(() => expect(rows(LEASES).length).toBeGreaterThan(0));
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.101"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.101"), "reserve");
    const d = await dialog();
    expect(field(d, "reserve-host").value).toBe("new");
    expect(field(d, "reserve-new-host").value).toBe("host-2");
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:11");
  });

  it("shows a lease that is its client's reservation as reserved, with its host", async () => {
    grantMockLease({ mac: "00:00:5e:00:53:29", hostname: "thermostat-1", addr: "192.0.2.41" });
    const view = openLeases();
    await waitFor(() => expect(rows(LEASES).length).toBeGreaterThan(0));
    const reserved = row(LEASES, "192.0.2.41");
    expect(within(reserved).getByTestId("lease-reserved")).toBeTruthy();
    const link = await within(reserved).findByTestId("lease-reserved-host");
    expect(link.getAttribute("href")).toBe(paths.host("thermostat-1"));
    const actions = await rowActions(reserved);
    expect(actions).toContain("open_host");
    expect(actions).not.toContain("reserve");
    await rowAction(reserved, "open_host");
    await screen.findByTestId("host-route");
    expect(view.location()).toBe(paths.host("thermostat-1"));
  });

  it("offers a viewer neither", async () => {
    await signInWithRoles(["viewer"]);
    openLeases();
    await waitFor(() => expect(rows(LEASES).length).toBeGreaterThan(0));
    expect(await rowActions(row(LEASES, "192.0.2.104"))).toEqual(["history"]);
  });
});
