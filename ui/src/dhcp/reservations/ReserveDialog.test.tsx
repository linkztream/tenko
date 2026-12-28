// Reserving an address in DHCP (DHCP-01, IPAM-18, IPAM-23): from the IPAM address page and the
// address list's row menu, and from the lease list; the prefill (host, interface, MAC address,
// client identifier, name), the sentences before the save, the save in one request with one audit
// record, the reservation shown afterwards, the address inside a pool, the box that asks when
// another device has the address, the lease that already is a reservation, and who is offered the
// action.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { audit } from "../../api/mock/audit-store";
import { ADDRESS_IDS, HOST_IDS, INTERFACE_IDS, ipamState } from "../../api/mock/ipam/api";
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
    const path = `POST /api/v1/addresses/${ADDRESS_IDS["192.0.2.30"]}/reserve`;
    expect(writes.map((w) => `${w.method} ${w.url.pathname}${w.url.search}`)).toEqual([`${path}?dry_run=true`, path]);
    expect(JSON.parse(String(writes[1]?.body))).toEqual({
      host: HOST_IDS["printer-1"],
      interface: INTERFACE_IDS["printer-1"],
      mac: "00:00:5e:00:53:1e",
      client_id: "0100005e00531e",
      status: "active",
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
    // The lease of laptop-ak's MAC address: IPAM knows its host.
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.104"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.104"), "reserve");
    const d = await dialog();
    expect(field(d, "reserve-ip").value).toBe("192.0.2.104");
    expect(field(d, "reserve-host").value).toBe(HOST_IDS["laptop-ak"]);
    expect(field(d, "reserve-mac").value).toBe("00:00:5e:00:53:14");
    expect(field(d, "reserve-client-id").value).toBe("01:00:00:5e:00:53:14");
    // The address lies in the pool .100 to .199, which keeps it for its client (IPAM-23); the
    // save waits only for the host's interfaces.
    await waitFor(() => expect(field(d, "reserve-iface").value).toBe(INTERFACE_IDS["laptop-ak"]));
    expect(sentence(d, "dhcp.reserve.will.host_mode")).toBe("Host laptop-ak becomes reserved (it is dynamic now).");
    expect((within(d).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(within(d).getByTestId("form-submit"));
    const done = await within(d).findByTestId("reserve-done");
    // The lease is the client's own: nothing to warn of.
    expect(within(done).queryByTestId("reserve-warning")).toBeNull();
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
    const said = `192.0.2.30 is in use by another device, until ${formatDateTime(lease.ends)} at the latest. If you reserve it anyway, the other device cannot renew it. The new device keeps or gets another address meanwhile. It moves to 192.0.2.30 at its next renewal after the other device has left. In a scope that is not authoritative both devices keep what they have until their own leases end, so it can take one more lease time.`;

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

  it("asks when a leased address is reserved for another device than the lease's", async () => {
    openLeases();
    await waitFor(async () => expect(await rowActions(row(LEASES, "192.0.2.101"))).toContain("reserve"));
    await rowAction(row(LEASES, "192.0.2.101"), "reserve");
    const d = await dialog();
    fireEvent.input(field(d, "reserve-mac"), { target: { value: "02:00:5e:10:00:99" } });
    fireEvent.input(field(d, "reserve-client-id"), { target: { value: "" } });
    fireEvent.click(within(d).getByTestId("form-submit"));
    const box = await screen.findByTestId("dialog-plan");
    expect(within(box).getByTestId("reserve-holder").textContent).toContain("00:00:5e:00:53:11");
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
