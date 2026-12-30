// The page of one object follows its address. The router keeps a page when only a parameter of its
// address changes, as when a person goes two steps back in one act, so each test here goes from the
// address of one object straight to the address of another: the page shows that one, and what was
// typed, previewed or opened for the first is gone, so no write of the first reaches the second.
import { createMemoryHistory, MemoryRouter } from "@solidjs/router";
import { fireEvent, render, screen, waitFor, within } from "@solidjs/testing-library";
import { getResponse, http, HttpResponse } from "msw";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { buildRoutes } from "../App";
import { ANY_REVISION, api } from "../api/client";
import type { components } from "../api/generated/schema";
import { CONNECTOR_IDS } from "../api/mock/connectors-store";
import { DHCP_IDS } from "../api/mock/dhcp-model";
import { DNS_IDS } from "../api/mock/dns-model";
import { HOST_IDS, IPAM_IDS, ipamState } from "../api/mock/ipam/api";
import { ipamRoutes } from "../api/mock/ipam/routes";
import { server } from "../api/mock/node";
import { seedMirror } from "../api/mock/routes-migrate";
import { bridgeMockEvents } from "../audit/testkit";
import { resetToasts } from "../auth/account/testkit";
import { setSessionForTest } from "../auth/session";
import { chooseVrf } from "../ipam/scope";
import { applied, confirmPlan, recordWrites, submitForm, typeInto } from "../ipam/testkit";
import { paths } from "./paths";
import { collectRoutes, objectParams, type AppRoute } from "./router";
import { renderApp } from "./testing/app";
import { preloadPages } from "./testing/preload";

type S = components["schemas"];
type App = Awaited<ReturnType<typeof renderApp>>;

const importOf = (zone: string) => `/dns/import/${zone}`;
const scopeOf = (prefix: string) => `/dhcp/scopes/${prefix}`;
const mirrorOf = (id: string) => `/connectors/mirrors/${id}/settings`;
const move = (host: string) => paths.move(IPAM_IDS.prefix.iot, [{ kind: "host", id: HOST_IDS[host]! }]);

const goTo = (app: App, url: string) => app.history.set({ value: url });
const heading = () => screen.getByRole("heading", { level: 1 }).textContent;
const input = (testid: string) => screen.getByTestId<HTMLInputElement>(testid);
const pane = (cidr: string) => waitFor(() => expect(screen.getByTestId("prefix-pane").dataset.key).toBe(cidr));

/** A mirror of a Windows DHCP server, as the list answers it. */
function mirror(id: string, name: string): S["MirrorItem"] {
  const stamp = { at: "2026-11-01T08:00:00Z", by: { kind: "system", component: "api" } } as unknown as S["Stamp"];
  return {
    id,
    name,
    kind: "windows-dhcp",
    enabled: true,
    token: id.replace(/1$/, "2"),
    account: id.replace(/1$/, "3"),
    interval_secs: 60,
    last_sequence: 42,
    created: stamp,
    updated: stamp,
    age_secs: 30,
    stale: false,
    counts: { scopes: 0, reservations: 0, leases: 0, losses: 0 },
    losses_open: 0,
    scopes: [],
    ca_fingerprint: "ab".repeat(32),
  };
}

beforeAll(async () => {
  await preloadPages([
    importOf("z"), "/dns", scopeOf("p"), mirrorOf("m"), paths.connector("c"), paths.observation("s"), paths.host("h"), paths.address("a"), paths.prefix("192.0.2.0/24"), "/ipam/move",
  ]);
}, 60_000);

let stopBridge: (() => void) | undefined;

afterEach(() => {
  stopBridge?.();
  stopBridge = undefined;
  resetToasts();
  setSessionForTest(null, "loading");
  chooseVrf(null);
});

describe("another object in the address", () => {
  it("starts the import of a zone file over: the file and its preview are not for the other zone", async () => {
    const writes = recordWrites();
    const app = await renderApp(importOf(DNS_IDS.zone.reverse));
    await screen.findByText("2.0.192.in-addr.arpa", { selector: ".sub" });
    goTo(app, "/dns");
    await screen.findByTestId("page-dns");
    goTo(app, importOf(DNS_IDS.zone.example));
    await screen.findByText("example.test", { selector: ".sub" });
    typeInto("field-zone_file", "$ORIGIN example.test.\nprinter IN A 192.0.2.30\n");
    fireEvent.click(screen.getByTestId("import-preview"));
    await screen.findByTestId("import-preview-report");
    // Two steps back in one act: the address goes from zone to zone.
    app.history.go(-2);
    await screen.findByText("2.0.192.in-addr.arpa", { selector: ".sub" });
    expect(screen.queryByTestId("import-apply")).toBeNull();
    expect(input("field-zone_file").value).toBe("");
    expect(writes().map((w) => w.url)).toEqual([expect.stringContaining(`${DNS_IDS.zone.example}/records/import?dry_run=true`)]);
  });

  it("shows the other DHCP scope, and nothing typed for the first", async () => {
    const app = await renderApp(scopeOf(DHCP_IDS.lan));
    await screen.findByTestId("scope-settings");
    typeInto("field-description", "typed for the first");
    goTo(app, scopeOf(DHCP_IDS.lanV6));
    await waitFor(() => expect(screen.getByTestId("scope-name").textContent).toBe("2001:db8:0:10::/64"));
    expect((await screen.findByTestId<HTMLInputElement>("field-description")).value).not.toBe("typed for the first");
  });

  it("shows the other connector, and closes the question about the first", async () => {
    const app = await renderApp(paths.connector(CONNECTOR_IDS.inventory));
    fireEvent.click(await screen.findByTestId("connector-delete"));
    await screen.findByTestId("confirm-ok");
    goTo(app, paths.connector(CONNECTOR_IDS.controller));
    await waitFor(() => expect(heading()).toContain("Home network"));
    expect(screen.queryByTestId("confirm-ok")).toBeNull();
  });

  it("shows the picture of the other subject", async () => {
    const app = await renderApp(paths.observation("00:00:5e:00:53:d1"));
    await waitFor(() => expect(screen.getByTestId("subject-macs").textContent).toBe("00:00:5e:00:53:d1"));
    goTo(app, paths.observation("00:00:5e:00:53:29"));
    await waitFor(() => expect(screen.getByTestId("subject-macs").textContent).toBe("00:00:5e:00:53:29"));
  });

  it("closes the delete of the first host", async () => {
    const app = await renderApp(paths.host("printer-1"));
    fireEvent.click(await screen.findByTestId("host-delete"));
    await screen.findByTestId("dialog-delete");
    goTo(app, paths.host("thermostat-1"));
    await waitFor(() => expect(heading()).toContain("thermostat-1"));
    expect(screen.queryByTestId("dialog-delete")).toBeNull();
  });

  it.each([
    ["another address", paths.address("192.0.2.10"), paths.address("192.0.2.41"), "thermostat-1.example.test"],
    ["the same address in another VRF", paths.address("192.0.2.10", IPAM_IDS.vrf.default), paths.address("192.0.2.10", IPAM_IDS.vrf.isolated), "bench-1.example.test"],
  ])("closes the delete of the first address: %s", async (_name, first, second, name) => {
    const app = await renderApp(first);
    fireEvent.click(await screen.findByTestId("address-delete"));
    await screen.findByTestId("dialog-delete");
    goTo(app, second);
    await waitFor(() => expect(heading()).toContain(name));
    expect(screen.queryByTestId("dialog-delete")).toBeNull();
  });

  it("shows the settings of the other mirror, and nothing typed for the first", async () => {
    const ids = ["0190d1c2-0000-7000-8000-00000000a001", "0190d1c2-0000-7000-8000-00000000b001"] as const;
    const app = await renderApp(mirrorOf(ids[0]), { prepare: () => ids.forEach((id, i) => seedMirror({ item: mirror(id, `dc${i + 1}`) })) });
    const name = () => screen.getByLabelText<HTMLInputElement>("Name");
    await waitFor(() => expect(name().value).toBe("dc1"));
    fireEvent.input(name(), { target: { value: "typed for the first" } });
    goTo(app, mirrorOf(ids[1]));
    await waitFor(() => expect(name().value).toBe("dc2"));
  });

  it("asks again for the acknowledgment when the address names another move", async () => {
    const writes = recordWrites();
    const app = await renderApp(move("printer-1"));
    const tick = async (label: string) => {
      await waitFor(() => expect(screen.getByTestId("move-warnings").textContent).toContain(label));
      return within(screen.getByTestId("move-warnings")).getByRole<HTMLInputElement>("checkbox");
    };
    fireEvent.click(await tick("printer-1"));
    await waitFor(() => expect(writes().at(-1)?.body?.acknowledge).toEqual(["ipam.move.l2_refused"]));
    goTo(app, move("tenko1"));
    expect((await tick("tenko1")).checked).toBe(false);
    expect(writes().filter((w) => JSON.stringify(w.body).includes(HOST_IDS.tenko1!)).map((w) => w.body?.acknowledge)).toEqual([[]]);
  });

  it("keeps the tree of the networks, and shows the other prefix with nothing opened for the first", async () => {
    const app = await renderApp(paths.prefix("198.51.100.0/24"));
    const adoption = async () => {
      fireEvent.click(screen.getByTestId("prefix-tab-adoption"));
      return (await screen.findByTestId("adoption-effective")).dataset.mode;
    };
    await pane("198.51.100.0/24");
    const tree = screen.getByTestId("tree-filter");
    expect(await adoption()).toBe("adopt_hosts");
    fireEvent.click(await screen.findByTestId("prefix-delete"));
    await screen.findByTestId("dialog-delete");
    goTo(app, paths.prefix("192.0.2.0/24"));
    await pane("192.0.2.0/24");
    expect(screen.queryByTestId("dialog-delete")).toBeNull();
    expect(await adoption()).toBe("manual");
    expect(screen.getByTestId("tree-filter")).toBe(tree);
  });

  it("is not a prefix that is read again: what is typed in its pane stays", async () => {
    stopBridge = bridgeMockEvents();
    await renderApp(paths.prefix("198.51.100.0/24"));
    fireEvent.click(await screen.findByTestId("prefix-tab-adoption"));
    fireEvent.click(await screen.findByTestId("adoption-edit"));
    typeInto("field-min_sightings", "7");
    await api.patch("/api/v1/prefixes/{id}", { path: { id: IPAM_IDS.prefix.iot }, body: { description: "read again" }, ifMatch: ANY_REVISION });
    await waitFor(() => expect(screen.getByTestId("prefix-facts").textContent).toContain("read again"));
    expect(input("field-min_sightings").value).toBe("7");
  });
});

// The one page that stays for another object: the tree of the networks. What belongs to a network
// has that network's own value, taken when it was opened, and the pane shows the network that the
// address names, or that it is being read, or that it could not be read.
describe("the tree of the networks, whose page stays", () => {
  const LAN = "192.0.2.0/24";
  const IOT = "198.51.100.0/24";
  const LAB = "203.0.113.0/25"; // holds nothing, so it can be deleted
  const problem = (code: string) => () =>
    HttpResponse.json({ type: "about:blank", status: 503, code, title: "Unavailable", detail: "no", params: {} }, { status: 503, headers: { "content-type": "application/problem+json" } });
  const unavailable = problem("sys.store.no_quorum");
  /** Answers the page's reads of one network with `answer`; undefined leaves them to the mock API. */
  const readsOf = (cidr: string, answer: () => Response | Promise<undefined>) =>
    server.use(http.get("/api/v1/prefixes", ({ request }) => (new URL(request.url).searchParams.get("within") === cidr ? (answer() as Response) : undefined)));
  const gate = () => {
    let open!: () => void;
    const passed = new Promise<undefined>((resolve) => (open = () => resolve(undefined)));
    return { passed, open };
  };
  /** The title of the one toast there is, as soon as it shows. */
  const toastTitle = async () => (await screen.findByTestId("toast")).querySelector(".t")?.textContent;
  const adopt = async (sightings: string) => {
    fireEvent.click(await screen.findByTestId("prefix-tab-adoption"));
    fireEvent.click(await screen.findByTestId("adoption-edit"));
    fireEvent.click(screen.getByTestId("field-mode-adopt_all"));
    typeInto("field-min_sightings", sightings);
  };
  const deleteOpen = async () => {
    fireEvent.click(await screen.findByTestId("prefix-delete"));
    await confirmPlan({ dialog: "dialog-delete" });
  };

  it("says that the next network is being read, and shows neither the one before nor the overview", async () => {
    const app = await renderApp(paths.prefix(IOT));
    await pane(IOT);
    const held = gate();
    readsOf(LAN, () => held.passed);
    goTo(app, paths.prefix(LAN));
    await waitFor(() => expect(screen.queryByTestId("prefix-pane")).toBeNull());
    const main = within(screen.getByRole("region", { name: LAN }));
    expect(main.getByRole("status").textContent).toBe("Loading…");
    expect(screen.queryByTestId("vrf-overview")).toBeNull();
    held.open();
    await pane(LAN);
  });

  it("says that a network could not be read, and shows the next one with nothing of the first", async () => {
    const writes = recordWrites();
    const app = await renderApp(paths.prefix("203.0.113.128/26"));
    await pane("203.0.113.128/26");
    await adopt("7");
    readsOf(LAN, unavailable);
    goTo(app, paths.prefix(LAN));
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.no_quorum");
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
    expect(screen.queryByTestId("vrf-overview")).toBeNull();
    goTo(app, paths.prefix("203.0.113.192/28"));
    await pane("203.0.113.192/28");
    expect(screen.queryByTestId("error-notice")).toBeNull();
    expect(screen.queryByTestId("field-min_sightings")).toBeNull();
    fireEvent.click(screen.getByTestId("prefix-delete"));
    await screen.findByTestId("dialog-delete");
    await waitFor(() => expect(writes().map((w) => w.url)).toEqual([expect.stringContaining(`/prefixes/${IPAM_IDS.prefix.cameras}?dry_run=true`)]));
  });

  it("keeps the pane and what is typed when a later read fails, and follows the network again after it", async () => {
    stopBridge = bridgeMockEvents();
    await renderApp(paths.prefix(IOT));
    await pane(IOT);
    await adopt("7");
    const describe = (description: string) => api.patch("/api/v1/prefixes/{id}", { path: { id: IPAM_IDS.prefix.iot }, body: { description }, ifMatch: ANY_REVISION });
    readsOf(IOT, unavailable);
    server.use(http.get("/api/v1/prefixes/:id/adoption", unavailable));
    await describe("read again");
    await waitFor(() => expect(screen.getAllByTestId("error-notice").length).toBe(2));
    expect(input("field-min_sightings").value).toBe("7");
    expect(screen.getByTestId("prefix-facts").textContent).not.toContain("read again");
    server.resetHandlers();
    await describe("and once more");
    await waitFor(() => expect(screen.getByTestId("prefix-facts").textContent).toContain("and once more"));
    await waitFor(() => expect(screen.queryByTestId("error-notice")).toBeNull());
    expect(input("field-min_sightings").value).toBe("7");
  });

  it("keeps the pane and what is typed when the VRFs cannot be read again", async () => {
    stopBridge = bridgeMockEvents();
    await renderApp(paths.prefix(IOT));
    await pane(IOT);
    await adopt("7");
    let refused = 0;
    server.use(http.get("/api/v1/vrfs", () => (++refused, unavailable())));
    await api.patch("/api/v1/vrfs/{id}", { path: { id: IPAM_IDS.vrf.isolated }, body: { name: "bench" }, ifMatch: ANY_REVISION });
    // The error stands on the page, and the VRFs that were read before stay.
    await screen.findByTestId("error-notice");
    expect(screen.queryByTestId("ipam-scope")).not.toBeNull();
    expect(refused).toBeGreaterThan(0);
    expect(input("field-min_sightings").value).toBe("7");
    fireEvent.click(screen.getByTestId("prefix-edit"));
    expect(within(await screen.findByTestId("dialog-prefix-form")).getByTestId<HTMLInputElement>("field-cidr").value).toBe(IOT);
  });

  it("keeps the form for a new network when the VRFs cannot be read again", async () => {
    stopBridge = bridgeMockEvents();
    await renderApp(paths.ipam());
    await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>("ipam-add-prefix").disabled).toBe(false));
    fireEvent.click(screen.getByTestId("ipam-add-prefix"));
    await screen.findByTestId("dialog-prefix-form");
    typeInto("field-cidr", "203.0.113.224/28");
    server.use(http.get("/api/v1/vrfs", unavailable));
    await api.patch("/api/v1/vrfs/{id}", { path: { id: IPAM_IDS.vrf.isolated }, body: { name: "bench" }, ifMatch: ANY_REVISION });
    // The error stands on the page, and the VRFs that were read before stay.
    await screen.findByTestId("error-notice");
    expect(screen.queryByTestId("ipam-scope")).not.toBeNull();
    expect(input("field-cidr").value).toBe("203.0.113.224/28");
  });

  it("says that the network could not be read when the VRFs cannot", async () => {
    server.use(http.get("/api/v1/vrfs", unavailable));
    await renderApp(paths.prefix(IOT));
    const main = within(await screen.findByRole("region", { name: IOT }));
    expect((await main.findByTestId("error-notice")).dataset.code).toBe("sys.store.no_quorum");
    expect(main.queryByRole("status")).toBeNull();
  });

  // Links of the dashboard and of an address name the VRF.
  it("shows no network of another VRF under an address that names one", async () => {
    const app = await renderApp(paths.prefix(IOT));
    await pane(IOT);
    goTo(app, paths.prefix(IOT, IPAM_IDS.vrf.isolated));
    await screen.findByText(`No prefix ${IOT} in this VRF.`);
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
    const vrf = screen.getByTestId<HTMLSelectElement>("ipam-scope");
    expect(vrf.value).toBe(IPAM_IDS.vrf.isolated);
    fireEvent.change(vrf, { target: { value: IPAM_IDS.vrf.default } });
    await screen.findByTestId("vrf-overview");
    expect([app.location(), (await screen.findByTestId<HTMLSelectElement>("ipam-scope")).value]).toEqual([paths.ipam(), IPAM_IDS.vrf.default]);
  });

  const noVrf = (cidr: string) => `No prefix ${cidr} here: the address names a VRF that does not exist.`;

  it("says that the VRF of the address is not there, and shows no network of the VRF in view", async () => {
    await renderApp(paths.prefix(IOT, "0190d1c2-0000-7000-8000-0000e2ffffff"));
    await screen.findByText(noVrf(IOT));
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
  });

  // The VRF default has a network of this range too, with a page of its own.
  const isolatedLan = paths.prefix(LAN, IPAM_IDS.vrf.isolated);
  const vrfOf = () => ipamState().data.prefix.get(screen.getByTestId("prefix-pane").dataset.id ?? "")?.vrf;

  it("asks which network is meant when the address names a VRF that is not there", async () => {
    const app = await renderApp(paths.prefix(LAN, "0190d1c2-0000-7000-8000-0000e2ffffff"));
    await screen.findByText(`${LAN} exists in several VRFs. Choose one:`);
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /isolated/ }));
    await pane(LAN);
    expect([vrfOf(), app.location()]).toEqual([IPAM_IDS.vrf.isolated, isolatedLan]);
  });

  it("does not call the VRF of the network by the name of the VRF in view when the page does not know it yet", async () => {
    server.use(
      http.get("/api/v1/vrfs", async ({ request }) => {
        const page = (await (await getResponse(ipamRoutes, request.clone()))?.json()) as S["Page_Vrf"];
        return HttpResponse.json({ ...page, items: page.items.filter((v) => v.id !== IPAM_IDS.vrf.isolated) });
      }),
    );
    await renderApp(isolatedLan);
    await pane(LAN);
    await screen.findByTestId("ipam-scope");
    expect(vrfOf()).toBe(IPAM_IDS.vrf.isolated);
    expect(screen.getByTestId("prefix-facts").textContent).not.toContain("default");
  });

  it("does not go over to the network of another VRF when the VRF of the address goes away", async () => {
    stopBridge = bridgeMockEvents();
    await renderApp(isolatedLan);
    await pane(LAN);
    expect(vrfOf()).toBe(IPAM_IDS.vrf.isolated);
    await api.delete("/api/v1/prefixes/{id}", { path: { id: IPAM_IDS.prefix.workshop }, query: { cascade: true }, ifMatch: ANY_REVISION });
    await screen.findByText(`No prefix ${LAN} in this VRF.`);
    const asked: (string | null)[] = [];
    server.use(
      http.get("/api/v1/prefixes", ({ request }) => {
        const query = new URL(request.url).searchParams;
        if (query.has("vrf") && query.has("within")) asked.push(query.get("vrf"));
      }),
    );
    await api.delete("/api/v1/vrfs/{id}", { path: { id: IPAM_IDS.vrf.isolated }, ifMatch: ANY_REVISION });
    await waitFor(() => expect(screen.getByTestId<HTMLSelectElement>("ipam-scope").value).toBe(IPAM_IDS.vrf.default));
    await waitFor(() => expect(asked).toEqual([IPAM_IDS.vrf.isolated]));
    await screen.findByText(noVrf(LAN));
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
  });

  it("shows the network of the VRF that the address names, also when the VRFs cannot be read again", async () => {
    stopBridge = bridgeMockEvents();
    const writes = recordWrites();
    const app = await renderApp(paths.prefix(LAN, IPAM_IDS.vrf.default));
    await pane(LAN);
    server.use(http.get("/api/v1/vrfs", unavailable));
    await api.patch("/api/v1/vrfs/{id}", { path: { id: IPAM_IDS.vrf.isolated }, body: { name: "bench" }, ifMatch: ANY_REVISION });
    // The error stands on the page, and the VRFs that were read before stay.
    await screen.findByTestId("error-notice");
    expect(screen.queryByTestId("ipam-scope")).not.toBeNull();
    goTo(app, isolatedLan);
    await waitFor(() => expect(vrfOf()).toBe(IPAM_IDS.vrf.isolated));
    fireEvent.click(screen.getByTestId("prefix-delete"));
    await screen.findByTestId("dialog-delete");
    const shown = screen.getByTestId("prefix-pane").dataset.id ?? "";
    await waitFor(() => expect(writes().map((w) => w.url)).toContainEqual(expect.stringContaining(`/prefixes/${shown}?dry_run=true`)));
  });

  it.each([
    ["on the page of the deleted network", undefined],
    ["after another network was opened", LAN],
  ])("restores the network it was offered for: Undo %s", async (_name, next) => {
    const writes = recordWrites();
    const app = await renderApp(paths.prefix(LAB));
    await pane(LAB);
    await deleteOpen();
    expect(await toastTitle()).toBe(`Deleted prefix ${LAB}`);
    if (next) {
      goTo(app, paths.prefix(next));
      await pane(next);
    } else await waitFor(() => expect(screen.queryByTestId("prefix-pane")).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    await waitFor(() => expect(applied(writes())).toHaveLength(2));
    expect(applied(writes()).map((w) => `${w.method} ${new URL(w.url, "http://localhost").pathname}`)).toEqual([
      `DELETE /api/v1/prefixes/${IPAM_IDS.prefix.lab}`,
      `POST /api/v1/prefixes/${IPAM_IDS.prefix.lab}/restore`,
    ]);
    expect(await toastTitle()).toBe(`Restored prefix ${LAB}`);
    await pane(next ?? LAB);
  });

  it("names the network it deleted when another one is open by then", async () => {
    const held = gate();
    server.use(http.delete("/api/v1/prefixes/:id", ({ request }) => (new URL(request.url).searchParams.has("dry_run") ? undefined : (held.passed as never))));
    const app = await renderApp(paths.prefix(LAB));
    await pane(LAB);
    await deleteOpen();
    goTo(app, paths.prefix(LAN));
    await pane(LAN);
    held.open();
    expect(await toastTitle()).toBe(`Deleted prefix ${LAB}`);
    expect(ipamState().data.prefix.get(IPAM_IDS.prefix.lab)?.meta.deleted).toBeTruthy();
    expect(screen.getByTestId("prefix-pane").dataset.key).toBe(LAN);
  });

  it("names the network whose adoption policy it saved when another one is open by then", async () => {
    const held = gate();
    server.use(http.put("/api/v1/prefixes/:id/adoption", () => held.passed as never));
    const writes = recordWrites();
    const app = await renderApp(paths.prefix(IOT));
    await pane(IOT);
    await adopt("7");
    submitForm();
    await waitFor(() => expect(writes()).toHaveLength(1));
    goTo(app, paths.prefix(LAN));
    await pane(LAN);
    held.open();
    expect(await toastTitle()).toBe(`Saved the adoption policy of ${IOT}`);
    expect(writes().map((w) => w.url)).toEqual([expect.stringContaining(`/prefixes/${IPAM_IDS.prefix.iot}/adoption`)]);
  });

  it.each<[string, () => Response, () => Promise<void>, string]>([
    ["a save that was refused", problem("sys.store.unavailable"), async () => (await adopt("7"), submitForm()), `The adoption policy of ${IOT} was not changed`],
    ["a save that got no answer", () => HttpResponse.error(), async () => (await adopt("7"), submitForm()), `It is not known whether the adoption policy of ${IOT} was changed`],
    [
      "a clear that was refused",
      problem("sys.store.unavailable"),
      async () => {
        fireEvent.click(await screen.findByTestId("prefix-tab-adoption"));
        fireEvent.click(await screen.findByTestId("adoption-clear"));
      },
      `The adoption policy of ${IOT} was not changed`,
    ],
  ])("names the network of %s when another one is open by then", async (_name, answer, act, title) => {
    const held = gate();
    const late = async () => (await held.passed, answer());
    server.use(http.put("/api/v1/prefixes/:id/adoption", late), http.delete("/api/v1/prefixes/:id/adoption", late));
    const writes = recordWrites();
    const app = await renderApp(paths.prefix(IOT));
    await pane(IOT);
    await act();
    await waitFor(() => expect(writes()).toHaveLength(1));
    goTo(app, paths.prefix(LAN));
    await pane(LAN);
    held.open();
    expect(await toastTitle()).toBe(title);
    expect(screen.queryByTestId("error-notice")).toBeNull();
  });

  it("creates a new network in the VRF it was opened and previewed in, and shows that one", async () => {
    const writes = recordWrites();
    const app = await renderApp(paths.prefix(LAN, IPAM_IDS.vrf.isolated));
    await pane(LAN);
    fireEvent.click(screen.getByTestId("ipam-add-prefix"));
    await screen.findByTestId("dialog-prefix-form");
    // The other VRF has a network of this name.
    typeInto("field-cidr", IOT);
    submitForm();
    await screen.findByTestId("plan-preview");
    goTo(app, paths.prefix(LAB, IPAM_IDS.vrf.default));
    await pane(LAB);
    await confirmPlan();
    expect(await toastTitle()).toBe(`Created prefix ${IOT}`);
    expect(writes().map((w) => w.body?.vrf)).toEqual([IPAM_IDS.vrf.isolated, IPAM_IDS.vrf.isolated]);
    await pane(IOT);
    expect(screen.getByTestId("prefix-pane").dataset.id).not.toBe(IPAM_IDS.prefix.iot);
    expect(screen.getByTestId<HTMLSelectElement>("ipam-scope").value).toBe(IPAM_IDS.vrf.isolated);
  });
});

// Every route of the application, so a new one is held to the rule without a line here. A route
// that keeps its page for another object says so with `object` and has to be named below, beside
// the test above of what its page does. What this cannot see: the object of a list with a panel
// (`:id?`), whose page stays on purpose; which part of it is the object only the page knows.
describe("a route that cannot do without a parameter", () => {
  const required = (route: AppRoute) => objectParams({ path: route.path, component: route.component });
  const routes = collectRoutes().filter((route) => required(route).length > 0);

  it("names every such parameter as its object, but for the tree of the networks", () => {
    const keeps = routes.filter((route) => !required(route).every((name) => objectParams(route).includes(name)));
    expect(keeps.map((route) => route.path)).toEqual(["/ipam/prefixes/:network/:length"]);
  });

  it.each(routes.filter((route) => objectParams(route).length > 0).map((route) => [route.path, route] as const))(
    "%s starts the page over for another object, and for nothing else",
    async (path, route) => {
      let started = 0;
      const Page = () => <output data-testid="started">{++started}</output>;
      const { access: _access, layout: _layout, ...open } = route;
      const history = createMemoryHistory();
      const go = (object: string, rest: string) =>
        history.set({ value: path.replace(/:\w+(\??)/g, (_param, optional: string) => (optional ? rest : object)) });
      const shown = (count: number, address: string) =>
        waitFor(() => expect([screen.getByTestId("started").textContent, screen.getByTestId("address").textContent]).toEqual([String(count), address]));
      go("first", "one");
      render(() => (
        <MemoryRouter history={history} root={(props) => [<i data-testid="address">{props.location.pathname}</i>, props.children]}>
          {buildRoutes([{ ...open, component: Page }]).at(-1)!.children}
        </MemoryRouter>
      ));
      await shown(1, history.get());
      go("first", "two");
      await shown(1, history.get());
      go("second", "two");
      await shown(2, history.get());
    },
  );
});
