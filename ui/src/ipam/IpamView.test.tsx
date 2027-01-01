import { cleanup, fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getResponse, http, HttpResponse } from "msw";
import { api } from "../api/client";
import { ADDRESS_IDS, IPAM_IDS, ipamState } from "../api/mock/ipam/api";
import { ipamRoutes } from "../api/mock/ipam/routes";
import { recordEvent } from "../api/mock/db";
import { failing, hold, server } from "../api/mock/node";
import { Problem } from "../api/mock/reply";
import { listScopes } from "../dhcp/api";
import type { Vrf } from "../api/types";
import { paths } from "../app/paths";
import { axeViolations } from "../app/testing/axe";
import { renderRoute } from "../app/testing/render";
import { bridgeMockEvents } from "../audit/testkit";
import { signInAlex } from "../auth/account/testkit";
import { session, setSessionForTest } from "../auth/session";
import IpamView from "./IpamView";
import { t } from "../i18n";
import { chooseVrf } from "./scope";
import { confirmPlan, recordWrites, submitForm } from "./testkit";
import { resetTreeStateForTest } from "./tree/PrefixTree";

// ---------------------------------------------------------------------------------
// Helpers

/** The prefixes of the VRF default, in the order of the tree. */
const DEFAULT_TREE = [
  "192.0.2.0/24",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "203.0.113.0/25",
  "203.0.113.128/26",
  "203.0.113.192/28",
  "2001:db8::/32",
  "2001:db8:0:10::/64",
  "2001:db8:0:30::/64",
  "2001:db8:1::/48",
];

/** The prefixes the tree shows before any node is opened: supernets and top-level networks. */
const TOP_LEVEL = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"];

beforeEach(async () => {
  // The VRF in view is remembered per browser; every test starts from the default.
  chooseVrf(null);
  // The open nodes of the tree are kept for the session; every test starts with them closed.
  resetTreeStateForTest();
  await signInAlex();
});

afterEach(() => {
  chooseVrf(null);
});

function renderIpam(url = paths.ipam()) {
  return renderRoute(IpamView, {
    url,
    path: "/ipam",
    routes: {
      "/ipam/prefixes/:network/:length": IpamView,
      "/ipam/addresses/:ip": () => <div data-testid="address-route" />,
      "/ipam/move": () => <div data-testid="move-route" />,
    },
  });
}

function treeNodes(): HTMLElement[] {
  return screen.queryAllByTestId("tree-node");
}

function treeKeys(): (string | undefined)[] {
  return treeNodes().map((n) => n.dataset.key);
}

function treeNode(cidr: string): HTMLElement {
  const node = treeNodes().find((n) => n.dataset.key === cidr);
  if (!node) throw new Error(`no tree node ${cidr}`);
  return node;
}

/** The tree with the top-level prefixes of the VRF default (children stay closed until opened). */
async function treeLoaded(count = TOP_LEVEL.length) {
  await waitFor(() => expect(treeNodes()).toHaveLength(count));
}

/** Opens a node of the tree with its chevron. */
function openNode(cidr: string) {
  fireEvent.click(treeNode(cidr).querySelector(".tw") as HTMLElement);
}

/** The prefix pane of a prefix, once it shows that prefix. */
async function paneOf(cidr: string): Promise<HTMLElement> {
  await screen.findByTestId("prefix-pane");
  await waitFor(() => expect(screen.getByTestId("prefix-pane").dataset.key).toBe(cidr));
  return screen.getByTestId("prefix-pane");
}

/** The pane of a network with its address grid loaded. */
async function openNetwork(cidr = "192.0.2.0/24") {
  const view = renderIpam(paths.prefix(cidr));
  const pane = await paneOf(cidr);
  await waitFor(() => expect(addressRows().length).toBeGreaterThan(0));
  return { ...view, pane };
}

function addressGrid(): HTMLElement {
  return screen.getByTestId("grid-prefix-addresses");
}

/** The rows of the address grid: addresses and free gaps. */
function gridRows(): HTMLElement[] {
  return within(addressGrid()).queryAllByTestId("row");
}

/** The address rows of the address grid (the free gaps left out). */
function addressRows(): HTMLElement[] {
  return gridRows().filter((r) => !r.classList.contains("free"));
}

function freeRows(): HTMLElement[] {
  return gridRows().filter((r) => r.classList.contains("free"));
}

function rowOf(ip: string): HTMLElement {
  const row = gridRows().find((r) => r.dataset.key === ip);
  if (!row) throw new Error(`no row for ${ip}`);
  return row;
}

function selectRows(...ips: string[]) {
  for (const ip of ips) fireEvent.click(within(rowOf(ip)).getByRole("checkbox"));
}

function tab(name: string): HTMLElement {
  return screen.getByRole("tab", { name });
}

const stored = (ip: string) => ipamState().data.address.get(ADDRESS_IDS[ip] as string)!;

/** Replaces the object URL functions jsdom lacks and records what `saveTextFile` hands to the browser. */
function captureDownloads() {
  const blobs: Blob[] = [];
  const saved: { createObjectURL?: PropertyDescriptor | undefined; revokeObjectURL?: PropertyDescriptor | undefined } = {};
  const define = (name: "createObjectURL" | "revokeObjectURL", value: unknown) => {
    saved[name] = Object.getOwnPropertyDescriptor(URL, name);
    Object.defineProperty(URL, name, { value, configurable: true, writable: true });
  };
  define("createObjectURL", (blob: Blob) => {
    blobs.push(blob);
    return `blob:https://tenko.example.test/${blobs.length}`;
  });
  define("revokeObjectURL", () => undefined);
  const downloads: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    downloads.push(this.download);
  });
  const restore = () => {
    for (const name of ["createObjectURL", "revokeObjectURL"] as const) {
      const original = saved[name];
      if (original) Object.defineProperty(URL, name, original);
      else Reflect.deleteProperty(URL, name);
    }
  };
  return { blobs, downloads, restore };
}

function bytesOf(blob: Blob): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(new Uint8Array(reader.result as ArrayBuffer));
    reader.onerror = () => reject(reader.error);
    reader.readAsArrayBuffer(blob);
  });
}

// ---------------------------------------------------------------------------------
// The tree and the overview

describe("the networks page", () => {
  it("shows the prefixes of the VRF in the tree with their utilization", async () => {
    renderIpam();
    await screen.findByTestId("page-ipam");
    await treeLoaded();
    // Supernets and top-level networks are shown, their children closed with a count.
    expect(treeKeys()).toEqual(TOP_LEVEL);
    expect(treeNode("203.0.113.0/24").getAttribute("aria-expanded")).toBe("false");
    expect(within(treeNode("203.0.113.0/24")).getByTestId("tree-child-count").textContent).toBe("3");
    expect(within(treeNode("2001:db8::/32")).getByTestId("tree-child-count").textContent).toBe("3");
    expect(within(treeNode("192.0.2.0/24")).queryByTestId("tree-child-count")).toBeNull();
    openNode("203.0.113.0/24");
    openNode("2001:db8::/32");
    await treeLoaded(DEFAULT_TREE.length);
    expect(treeKeys()).toEqual(DEFAULT_TREE);
    // The soft-deleted 2001:db8:0:99::/64 and the VRF isolated are not in the tree.
    expect(treeKeys()).not.toContain("2001:db8:0:99::/64");
    const value = (cidr: string) => treeNode(cidr).querySelector(".meter .val")?.textContent;
    expect(value("192.0.2.0/24")).toBe("50.4%");
    expect(value("198.51.100.0/24")).toBe("40.2%");
    expect(value("203.0.113.0/25")).toBe("0%");
    // The tooltip counts what the bar shows: 20 recorded plus 108 held by ranges is 50.4 %.
    expect(treeNode("192.0.2.0/24").querySelector(".meter")?.getAttribute("title")).toBe("128 of 254 usable addresses in use");
    // A supernet's meter sums its tree (the 13 camera addresses of 250 usable ones); its
    // allocation to the three networks is a second line of the tooltip, never the bar.
    expect(value("203.0.113.0/24")).toBe("5.2%");
    expect(treeNode("203.0.113.0/24").querySelector(".meter")?.getAttribute("title")).toBe(
      "13 of 250 usable addresses in use\n208 of 256 allocated to 3 prefixes",
    );
    // The depth follows the nesting; a critical network is flagged with a word.
    expect(treeNode("203.0.113.0/25").getAttribute("aria-level")).toBe("2");
    const cameras = treeNode("203.0.113.192/28");
    expect(cameras.querySelector(".meter.crit")).toBeTruthy();
    expect(within(cameras).getAllByText("Critical").length).toBeGreaterThan(0);
    // The description and, once the VLANs have loaded, the VLAN chip.
    expect(treeNode("192.0.2.0/24").textContent).toContain("LAN");
    await waitFor(() => expect(treeNode("192.0.2.0/24").querySelector(".vlan")?.textContent).toBe("10"));
    expect(treeNode("198.51.100.0/24").querySelector(".vlan")?.textContent).toBe("30");
    expect(treeNode("203.0.113.0/24").querySelector(".vlan")).toBeNull();
  });

  it("shows the overview of the VRF until a prefix is chosen", async () => {
    renderIpam();
    const overview = await screen.findByTestId("vrf-overview");
    await waitFor(() => expect(within(overview).getByRole("heading", { level: 1 }).textContent).toBe("defaultdefault, 10 prefixes, 1 alarm"));
    const grid = within(overview).getByTestId("grid-vrf-prefixes");
    await waitFor(() => expect(within(grid).getAllByTestId("row").map((r) => r.dataset.key)).toEqual(DEFAULT_TREE));
    const lan = within(grid).getAllByTestId("row").find((r) => r.dataset.key === "192.0.2.0/24") as HTMLElement;
    expect(lan.textContent).toContain("LAN");
    expect(lan.textContent).toContain("Network");
    expect(lan.textContent).toContain("50.4%");
    const cameras = within(grid).getAllByTestId("row").find((r) => r.dataset.key === "203.0.113.192/28") as HTMLElement;
    expect(within(cameras).getAllByText("Critical").length).toBeGreaterThan(0);
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
    // The supernet's meter and its allocation are two figures, labeled apart: 5.2 % in use,
    // while 208 of its 256 addresses are allocated to networks. A network has no allocation.
    const documentation = within(grid).getAllByTestId("row").find((r) => r.dataset.key === "203.0.113.0/24") as HTMLElement;
    expect(documentation.querySelector(".meter .val")?.textContent).toBe("5.2%");
    expect(documentation.querySelector(".meter")?.getAttribute("data-level")).toBe("normal");
    expect(within(documentation).getByTestId("allocation").textContent).toBe("208 of 256 allocated to 3 prefixes");
    expect(within(lan).queryByTestId("allocation")).toBeNull();
    const header = within(grid).getAllByRole("columnheader").map((h) => h.textContent);
    expect(header).toContain("Allocated to prefixes");
  });

  it("opens a prefix from the overview", async () => {
    const view = renderIpam();
    const grid = await screen.findByTestId("grid-vrf-prefixes");
    await waitFor(() => expect(within(grid).getAllByTestId("row")).toHaveLength(DEFAULT_TREE.length));
    const row = within(grid).getAllByTestId("row").find((r) => r.dataset.key === "198.51.100.0/24") as HTMLElement;
    fireEvent.dblClick(within(row).getByText("IoT"));
    await paneOf("198.51.100.0/24");
    expect(view.location()).toBe(paths.prefix("198.51.100.0/24"));
  });

  it("selects a prefix by clicking it in the tree", async () => {
    const view = renderIpam();
    await treeLoaded();
    fireEvent.click(treeNode("198.51.100.0/24").querySelector(".tnode") as HTMLElement);
    await paneOf("198.51.100.0/24");
    expect(view.location()).toBe(paths.prefix("198.51.100.0/24"));
    await waitFor(() => expect(treeNode("198.51.100.0/24").getAttribute("aria-selected")).toBe("true"));
    expect(treeNode("192.0.2.0/24").getAttribute("aria-selected")).toBe("false");
    expect(screen.queryByTestId("vrf-overview")).toBeNull();
  });

  it("narrows the tree with its filter and keeps the parents of a match", async () => {
    renderIpam();
    await treeLoaded();
    fireEvent.input(screen.getByTestId("tree-filter"), { target: { value: "cameras" } });
    await waitFor(() => expect(treeKeys()).toEqual(["203.0.113.0/24", "203.0.113.192/28"]));
  });

  it("moves the focus to the tree with [ and to the grid with ]", async () => {
    await openNetwork();
    fireEvent.keyDown(document.body, { key: "[" });
    expect(document.activeElement).toBe(screen.getByRole("tree", { name: "Networks" }));
    fireEvent.keyDown(document.body, { key: "]" });
    expect(document.activeElement).toBe(within(addressGrid()).getByRole("grid"));
    // Typing in a field is not a command.
    fireEvent.keyDown(screen.getByTestId("tree-filter"), { key: "[" });
    expect(document.activeElement).toBe(within(addressGrid()).getByRole("grid"));
  });
});

// ---------------------------------------------------------------------------------
// Switching VRF and prefixes of other VRFs

describe("the VRF in view", () => {
  it("changes the tree when another VRF is chosen with the scope switcher", async () => {
    const view = renderIpam();
    const scope = (await screen.findByTestId("ipam-scope")) as HTMLSelectElement;
    await treeLoaded();
    expect([...scope.options].map((o) => o.textContent)).toEqual(["default / default", "Workshop / isolated"]);
    expect(scope.value).toBe(IPAM_IDS.vrf.default);
    fireEvent.change(scope, { target: { value: IPAM_IDS.vrf.isolated } });
    await waitFor(() => expect(treeKeys()).toEqual(["192.0.2.0/24"]));
    expect(treeNode("192.0.2.0/24").textContent).toContain("Workshop LAN");
    expect(view.location()).toBe(paths.ipam());
    // The overview names the VRF and its tenant.
    const overview = await screen.findByTestId("vrf-overview");
    await waitFor(() => expect(within(overview).getByRole("heading", { level: 1 }).textContent).toBe("isolatedWorkshop, 1 prefix, no alarms"));
    // And back.
    fireEvent.change(screen.getByTestId("ipam-scope"), { target: { value: IPAM_IDS.vrf.default } });
    await treeLoaded();
  });

  it("shows the prefix of the VRF the link names", async () => {
    renderIpam(paths.prefix("192.0.2.0/24", IPAM_IDS.vrf.isolated));
    await waitFor(() => expect(screen.getByTestId("prefix-pane").dataset.id).toBe(IPAM_IDS.prefix.workshop));
    const pane = screen.getByTestId("prefix-pane");
    expect(within(pane).getByRole("heading", { level: 1 }).textContent).toBe("192.0.2.0/24");
    expect(within(pane).getByTestId("prefix-facts").textContent).toContain("Workshop LAN");
    await waitFor(() => expect((screen.getByTestId("ipam-scope") as HTMLSelectElement).value).toBe(IPAM_IDS.vrf.isolated));
  });

  // A link with `?vrf=` changes the VRF twice in one tick (none to the default, the default to
  // the VRF of the link); the tree must follow the second change.
  it("shows the tree of the VRF the link names", async () => {
    renderIpam(paths.prefix("192.0.2.0/24", IPAM_IDS.vrf.isolated));
    await waitFor(() => expect((screen.getByTestId("ipam-scope") as HTMLSelectElement).value).toBe(IPAM_IDS.vrf.isolated));
    await waitFor(() => expect(treeKeys()).toEqual(["192.0.2.0/24"]));
    expect(treeNode("192.0.2.0/24").textContent).toContain("Workshop LAN");
  });

  it("shows the prefix of the VRF in view when several VRFs have it", async () => {
    renderIpam(paths.prefix("192.0.2.0/24"));
    const pane = await paneOf("192.0.2.0/24");
    expect(pane.dataset.id).toBe(IPAM_IDS.prefix.lan);
  });

  it("switches to the other VRF when only that one has the prefix", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    chooseVrf(IPAM_IDS.vrf.isolated);
    renderIpam(paths.prefix("198.51.100.0/24"));
    const pane = await paneOf("198.51.100.0/24");
    expect(pane.dataset.id).toBe(IPAM_IDS.prefix.iot);
    await waitFor(() => expect((screen.getByTestId("ipam-scope") as HTMLSelectElement).value).toBe(IPAM_IDS.vrf.default));
    // The last tree the page asked for is the tree of the VRF it switched to.
    await waitFor(() => {
      const trees = spy.mock.calls.map(([input]) => new URL(String(input), "http://localhost")).filter((u) => u.pathname === "/api/v1/prefixes/tree");
      expect(trees.at(-1)?.searchParams.get("vrf")).toBe(IPAM_IDS.vrf.default);
    });
    await treeLoaded();
  });

  it("asks which VRF when several have the prefix and none is in view", async () => {
    // A third VRF without prefixes is the one in view.
    const spare: Vrf = {
      ...structuredClone(ipamState().data.vrf.get(IPAM_IDS.vrf.isolated) as Vrf),
      id: "0190d1c2-0000-7000-8000-0000000200a3",
      name: "spare",
    };
    ipamState().data.vrf.set(spare.id, spare);
    chooseVrf(spare.id);
    const view = renderIpam(paths.prefix("192.0.2.0/24"));
    expect(await screen.findByText("192.0.2.0/24 exists in several VRFs. Choose one:")).toBeTruthy();
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
    const choices = () => within(screen.getByRole("list")).getAllByRole("button");
    await waitFor(() => expect(choices().map((b) => b.textContent)).toEqual(["default / default", "Workshop / isolated"]));
    fireEvent.click(choices()[1] as HTMLElement);
    const pane = await paneOf("192.0.2.0/24");
    expect(pane.dataset.id).toBe(IPAM_IDS.prefix.workshop);
    expect(view.location()).toContain(`vrf=${IPAM_IDS.vrf.isolated}`);
  });

  it("says that there is no prefix when there is no VRF at all", async () => {
    server.use(
      http.get("/api/v1/vrfs", () => HttpResponse.json({ items: [], next_cursor: null, revision: 1 })),
      http.get("/api/v1/prefixes/tree", () => HttpResponse.json({ vrf: null, nodes: [], context: [], revision: 1 })),
    );
    renderIpam();
    const tree = await screen.findByTestId("ipam-tree");
    await waitFor(() => expect(tree.textContent).toContain("No prefixes in this VRF yet."));
  });

  it("says so when no VRF has the prefix", async () => {
    renderIpam(paths.prefix("192.0.2.128/25"));
    expect(await screen.findByText("No prefix 192.0.2.128/25 in this VRF.")).toBeTruthy();
    expect(screen.queryByTestId("prefix-pane")).toBeNull();
    expect(screen.queryByTestId("vrf-overview")).toBeNull();
  });
});

// ---------------------------------------------------------------------------------
// The prefix pane

describe("the prefix pane", () => {
  it("shows the summary of a network", async () => {
    const { pane } = await openNetwork("192.0.2.0/24");
    // The header is the shared page header: the prefix is the title, the facts are its subtitle.
    const header = within(pane).getByTestId("page-header");
    expect(within(header).getByRole("heading", { level: 1 }).textContent).toBe("192.0.2.0/24");
    const crumbs = within(pane).getByRole("navigation", { name: "Where this prefix lies" });
    expect(crumbs.textContent).toBe("default");
    // Description, role, VLAN, site and "tenant / VRF"; the status only when it is not active.
    const prefixFacts = within(header).getByTestId("prefix-facts");
    await waitFor(() => expect([...prefixFacts.querySelectorAll(".fact")].map((f) => f.textContent)).toEqual(["LAN", "Network", "10LAN", "Home", "default / default"]));
    expect(prefixFacts.querySelector(".vlan")?.getAttribute("data-vid")).toBe("10");
    const summary = within(pane).getByTestId("prefix-summary");
    const meter = within(summary).getByTestId("usage-meter");
    expect(meter.getAttribute("data-level")).toBe("normal");
    expect(within(meter).getByTestId("usage-value").textContent).toBe("50%");
    expect(within(meter).getByRole("meter").getAttribute("aria-valuenow")).toBe("50.4");
    expect(within(meter).getByTestId("prefix-usage").textContent).toBe("128 of 254 usable addresses in use");
    expect(within(summary).getByTestId("prefix-usage").getAttribute("title")).toContain("Network and broadcast addresses are not usable");
    expect(within(meter).getByTestId("usage-scale").textContent).toBe("0 to 100 % of the usable addresses · Alarm line at 80 % (critical at 95 %)");
    // What "in use" is made of: the recorded addresses (the Addresses tab) and those the ranges hold.
    expect(within(summary).getByTestId("prefix-usage-parts").textContent).toBe("Recorded 20 · held by ranges 108");
    expect(within(summary).queryByTestId("prefix-allocation")).toBeNull();
    expect([...summary.querySelectorAll(".legend > span")].map((s) => s.textContent)).toEqual(["DHCP pool 100", "Infrastructure 19"]);
    const facts = [...summary.querySelectorAll("dt")].map((dt) => dt.textContent);
    expect(facts).toEqual(["Allocation", "Alarm at"]);
    const values = [...summary.querySelectorAll("dd")].map((dd) => dd.textContent);
    expect(values).toEqual(["From the lowest address", "warning 80%, critical 95%"]);
    expect([...summary.querySelectorAll(".tags .tag")].map((t) => t.textContent)).toEqual(["home"]);
    // The small panels beside the meter.
    await waitFor(() => expect(within(summary).getByTestId("panel-dhcp").textContent).toContain("1 pool"));
    await waitFor(() => expect(within(summary).getByTestId("panel-findings")).toBeTruthy());
    await waitFor(() => expect(within(summary).getByTestId("panel-changes").querySelectorAll("li")).toHaveLength(2));
  });

  it("flags a critical network in the summary", async () => {
    const { pane } = await openNetwork("203.0.113.192/28");
    const summary = within(pane).getByTestId("prefix-summary");
    const meter = within(summary).getByTestId("usage-meter");
    await waitFor(() => expect(meter.getAttribute("data-level")).toBe("critical"));
    expect(within(meter).getAllByText("Critical").length).toBeGreaterThan(0);
    expect(within(meter).getByTestId("usage-value").textContent).toContain("93%");
  });

  it("sums a supernet's addresses in use over its tree and labels its allocation apart (IPAM-10)", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    const pane = await paneOf("203.0.113.0/24");
    const summary = within(pane).getByTestId("prefix-summary");
    await waitFor(() => expect(within(summary).getByTestId("usage-value").textContent).toBe("5.2%"));
    expect(within(summary).getByTestId("prefix-usage").textContent).toBe("13 of 250 usable addresses in use");
    expect(within(summary).getByTestId("prefix-usage-parts").textContent).toBe("Recorded 13 · held by ranges 0");
    const allocation = within(summary).getByTestId("prefix-allocation");
    expect(allocation.textContent).toBe("208 of 256 allocated to 3 prefixes");
    expect(allocation.getAttribute("title")).toContain("not how full the networks are");
    // The child prefixes: each with its own meter; the allocation column is hidden by default.
    const children = within(pane).getByTestId("grid-prefix-children");
    const lab = within(children).getAllByTestId("row").find((r) => r.dataset.key === "203.0.113.0/25") as HTMLElement;
    expect(lab.querySelector(".meter .val")?.textContent).toBe("0%");
    expect(within(children).getAllByRole("columnheader").map((h) => h.textContent)).not.toContain("Allocated to prefixes");
    // The Addresses tab counts the recorded addresses, the same 13, and not the free gaps.
    fireEvent.click(tab("Addresses"));
    await waitFor(() => expect(addressRows()).toHaveLength(13));
    expect(freeRows().length).toBeGreaterThan(0);
    const count = within(addressGrid()).getByTestId("grid-count");
    expect(count.textContent).toBe("13 addresses");
    expect(count.getAttribute("title")).toContain("the free ranges not counted");
  });

  it("counts the addresses of a network's list without its free gaps", async () => {
    await openNetwork("192.0.2.0/24");
    await waitFor(() => expect(freeRows().length).toBeGreaterThan(0));
    expect(within(addressGrid()).getByTestId("grid-count").textContent).toBe(`${addressRows().length} addresses`);
    expect(addressRows()).toHaveLength(20);
  });

  it("shows the address tab first for a network and the prefixes tab first for a supernet", async () => {
    await openNetwork("192.0.2.0/24");
    expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["Addresses", "Ranges", "Adoption", "History"]);
    expect(tab("Addresses").getAttribute("aria-selected")).toBe("true");
  });

  it("lists the addresses of a network with their host, mode and MAC", async () => {
    await openNetwork("192.0.2.0/24");
    const grid = within(addressGrid()).getByRole("grid", { name: "Addresses in 192.0.2.0/24" });
    expect(within(grid).getAllByRole("columnheader").map((h) => h.textContent?.trim())).toEqual([
      "",
      "Address",
      "DNS name",
      "Host",
      "Mode",
      "MAC",
      "Status",
      "Actions",
    ]);
    const row = rowOf("192.0.2.41");
    const text = (column: string) => row.querySelector(`td[data-col="${column}"]`)?.textContent?.trim();
    expect(text("dns_name")).toBe("thermostat-1.example.test");
    expect(text("host")).toBe("thermostat-1");
    expect(text("mode")).toBe("reserved");
    expect(text("mac")).toBe("00:00:5e:00:53:29");
    expect(text("status")).toBe("Active");
    expect(addressRows()).toHaveLength(20);
  });

  it("shows the free gaps between the addresses and hides them with the toggle", async () => {
    await openNetwork("192.0.2.0/24");
    const toggle = screen.getByTestId("toggle-free");
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    expect(freeRows().map((r) => r.dataset.key)).toEqual([
      "192.0.2.6",
      "192.0.2.16",
      "192.0.2.21",
      "192.0.2.31",
      "192.0.2.45",
      "192.0.2.58",
      "192.0.2.61",
      "192.0.2.100",
      "192.0.2.200",
      "192.0.2.251",
    ]);
    expect(rowOf("192.0.2.6").textContent).toContain("192.0.2.6 – 192.0.2.9");
    expect(rowOf("192.0.2.21").textContent).toContain("9 free");
    expect(rowOf("192.0.2.6").textContent).toContain("Claim 192.0.2.6");
    // The gap after the last address ends at the last usable address of the network.
    expect(rowOf("192.0.2.251").textContent).toContain("192.0.2.251 – 192.0.2.254");
    // Gaps sit between the addresses in address order.
    const order = gridRows().map((r) => r.dataset.key);
    expect(order.indexOf("192.0.2.5")).toBeLessThan(order.indexOf("192.0.2.6"));
    expect(order.indexOf("192.0.2.6")).toBeLessThan(order.indexOf("192.0.2.10"));

    fireEvent.click(toggle);
    await waitFor(() => expect(freeRows()).toEqual([]));
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    expect(addressRows()).toHaveLength(20);
    fireEvent.click(toggle);
    await waitFor(() => expect(freeRows()).toHaveLength(10));
  });

  /** What the rows without an address say, without the button. */
  const gapWords = (): Record<string, string | undefined> => Object.fromEntries(freeRows().map((r) => [r.dataset.key ?? "", r.querySelector(".free-cell > .muted:last-of-type")?.textContent?.trim()]));

  it("calls no address of a range free, and counts as free what next free can give", async () => {
    await openNetwork("192.0.2.0/24");
    // Nothing is recorded from .61 to .249: the DHCP pool from .100 to .199 lies in the middle of that.
    expect(gapWords()).toEqual({
      "192.0.2.6": "4 in the infrastructure range",
      "192.0.2.16": "4 in the infrastructure range",
      "192.0.2.21": "9 free",
      "192.0.2.31": "10 free",
      "192.0.2.45": "12 free",
      "192.0.2.58": "2 free",
      "192.0.2.61": "39 free",
      "192.0.2.100": "100 in the DHCP pool",
      "192.0.2.200": "50 free",
      "192.0.2.251": "4 free",
    });
    expect(rowOf("192.0.2.100").textContent).toContain("192.0.2.100 – 192.0.2.199");
    expect(freeRows().filter((r) => !within(r).queryByTestId("claim-gap")).map((r) => r.dataset.key)).toEqual(["192.0.2.100"]);
    // The same number as in the network's utilization, which next free goes by.
    const tree = await api.get("/api/v1/prefixes/tree", { query: { vrf: IPAM_IDS.vrf.default } });
    const free = Object.values(gapWords()).reduce((sum, words) => sum + Number(/^(\d+) free$/.exec(words ?? "")?.[1] ?? 0), 0);
    expect(String(free)).toBe(tree.nodes.find((n) => n.id === IPAM_IDS.prefix.lan)?.utilization.free);
  });

  it("says that a pool can hold the addresses when the ranges could not be read, until they are", async () => {
    const ranges = failing("/api/v1/prefixes/:id/ranges");
    const { pane } = await openNetwork("192.0.2.0/24");
    expect(gapWords()["192.0.2.61"]).toBe("189 not recorded; a DHCP pool can hold them");
    expect(Object.values(gapWords()).filter((words) => words?.includes("free"))).toEqual([]);
    expect(within(pane).getByTestId("error-notice")).toBeTruthy();
    expect(within(pane).queryByTestId("address-map")).toBeNull();
    ranges.over();
    fireEvent.click(within(pane).getByTestId("ranges-retry"));
    await waitFor(() => expect(gapWords()["192.0.2.100"]).toBe("100 in the DHCP pool"));
    expect(gapWords()["192.0.2.61"]).toBe("39 free");
    expect(within(pane).queryByTestId("error-notice")).toBeNull();
    expect(await within(pane).findByTestId("address-map")).toBeTruthy();
  });

  it("calls nothing free any more when a later read of the ranges fails", async () => {
    const stop = bridgeMockEvents();
    try {
      await openNetwork("192.0.2.0/24");
      expect(gapWords()["192.0.2.200"]).toBe("50 free");
      failing("/api/v1/prefixes/:id/ranges");
      await api.post("/api/v1/prefixes/{id}/ranges", { path: { id: IPAM_IDS.prefix.lan }, body: { first: "192.0.2.200", last: "192.0.2.209", role: "dhcp_pool" } });
      await waitFor(() => expect(gapWords()["192.0.2.200"]).toBe("50 not recorded; a DHCP pool can hold them"));
      expect(Object.values(gapWords()).filter((words) => words?.includes("free"))).toEqual([]);
      // What the last good read said of the pool stays.
      expect(gapWords()["192.0.2.100"]).toBe("100 in the DHCP pool");
    } finally {
      stop();
    }
  });

  it("calls nothing free in the list of a supernet, which does not read the ranges of its networks", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    await paneOf("203.0.113.0/24");
    fireEvent.click(tab("Addresses"));
    await waitFor(() => expect(freeRows().length).toBeGreaterThan(0));
    for (const words of Object.values(gapWords())) expect(words).toMatch(/^\d+ not recorded; a DHCP pool can hold (it|them)$/);
  });

  it("shows a pool that somebody else makes while the page is open", async () => {
    const stop = bridgeMockEvents();
    try {
      await openNetwork("192.0.2.0/24");
      expect(gapWords()["192.0.2.200"]).toBe("50 free");
      await api.post("/api/v1/prefixes/{id}/ranges", { path: { id: IPAM_IDS.prefix.lan }, body: { first: "192.0.2.200", last: "192.0.2.209", role: "dhcp_pool" } });
      await waitFor(() => expect(gapWords()["192.0.2.200"]).toBe("10 in the DHCP pool"));
      expect(gapWords()["192.0.2.210"]).toBe("40 free");
    } finally {
      stop();
    }
  });

  it("asks the server for the free gaps and the hosts only while the toggle is on", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    await openNetwork("192.0.2.0/24");
    const lists = () =>
      spy.mock.calls
        .map(([input]) => new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, "http://localhost"))
        .filter((u) => u.pathname === `/api/v1/prefixes/${IPAM_IDS.prefix.lan}/addresses`);
    // The address map above the grid reads the same path itself, without the gaps and the hosts.
    const gridLists = () => lists().filter((u) => u.searchParams.has("expand"));
    expect(gridLists().at(-1)?.searchParams.get("include_free")).toBe("true");
    expect(gridLists().at(-1)?.searchParams.get("expand")).toBe("host");
    await waitFor(() => expect(lists().some((u) => !u.searchParams.has("expand"))).toBe(true));
    for (const u of lists().filter((l) => !l.searchParams.has("expand"))) {
      expect(u.searchParams.has("include_free")).toBe(false);
      expect(u.searchParams.get("limit")).toBe("1000");
    }
    fireEvent.click(screen.getByTestId("toggle-free"));
    await waitFor(() => expect(freeRows()).toEqual([]));
    expect(gridLists().at(-1)?.searchParams.has("include_free")).toBe(false);
    expect(gridLists().at(-1)?.searchParams.get("expand")).toBe("host");
    // No read of a host for any row.
    const perHost = spy.mock.calls.filter(([input]) => String(input).includes("/api/v1/hosts"));
    expect(perHost).toEqual([]);
  });

  it("claims the first address of a free gap through the claim dialog", async () => {
    await openNetwork("192.0.2.0/24");
    expect(
      [...ipamState().data.address.values()].some((a) => a.ip === "192.0.2.6" && a.vrf === IPAM_IDS.vrf.default),
    ).toBe(false);
    fireEvent.click(within(rowOf("192.0.2.6")).getByTestId("claim-gap"));
    // The same questions as every other way to claim, with the gap's first address filled in.
    const dialog = await screen.findByTestId("dialog-next-free-address");
    expect((within(dialog).getByTestId("field-ip") as HTMLInputElement).value).toBe("192.0.2.6");
    expect([...ipamState().data.address.values()].some((a) => a.ip === "192.0.2.6")).toBe(false);
    fireEvent.input(within(dialog).getByTestId("field-dns_name"), { target: { value: "gap.example.test" } });
    submitForm();
    await confirmPlan();
    expect(await screen.findByText("Claimed 192.0.2.6")).toBeTruthy();
    expect(
      [...ipamState().data.address.values()].some((a) => a.ip === "192.0.2.6" && a.vrf === IPAM_IDS.vrf.default),
    ).toBe(true);
    // The row is an address now, and the gap that remains starts after it.
    await waitFor(() => expect(addressRows().map((r) => r.dataset.key)).toContain("192.0.2.6"));
    expect(freeRows().map((r) => r.dataset.key)).toContain("192.0.2.7");
    expect(freeRows().map((r) => r.dataset.key)).not.toContain("192.0.2.6");
  });

  it("narrows the addresses with the filter and leaves the gaps out while filtering", async () => {
    await openNetwork("192.0.2.0/24");
    const filter = within(screen.getByTestId("filterbar-prefix-addresses")).getByTestId("filter-input");
    fireEvent.input(filter, { target: { value: "thermostat" } });
    await waitFor(() => expect(gridRows().map((r) => r.dataset.key)).toEqual(["192.0.2.41"]));
    fireEvent.input(filter, { target: { value: "192.0.2.4" } });
    await waitFor(() => expect(gridRows().map((r) => r.dataset.key)).toEqual(["192.0.2.4", "192.0.2.41", "192.0.2.42", "192.0.2.43", "192.0.2.44"]));
    fireEvent.input(filter, { target: { value: "no such host" } });
    expect(await screen.findByText("No rows match the filter.")).toBeTruthy();
    fireEvent.input(filter, { target: { value: "" } });
    await waitFor(() => expect(gridRows()).toHaveLength(30));
  });

  it("opens an address with a double click", async () => {
    const { location } = await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(within(rowOf("192.0.2.41")).getByText("41"));
    await screen.findByTestId("address-route");
    expect(location()).toBe(paths.address("192.0.2.41"));
  });

  it("shows the ranges of a network", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(tab("Ranges"));
    const grid = await screen.findByTestId("grid-prefix-ranges");
    await waitFor(() => expect(within(grid).getAllByTestId("row").map((r) => r.dataset.key)).toEqual(["192.0.2.1-192.0.2.19", "192.0.2.100-192.0.2.199"]));
    const [infrastructure, pool] = within(grid).getAllByTestId("row");
    expect(infrastructure?.querySelector('td[data-col="role"]')?.textContent).toBe("Infrastructure");
    expect(infrastructure?.querySelector('td[data-col="lease"]')?.textContent).toBe("");
    expect(pool?.querySelector('td[data-col="role"]')?.textContent).toBe("DHCP pool");
    expect(pool?.querySelector('td[data-col="lease"]')?.textContent).toBe("1 day");
    // An address pool has nothing in the column of the delegation pools.
    expect(pool?.querySelector('td[data-col="delegation"]')?.textContent).toBe("");
    expect(tab("Ranges").getAttribute("aria-selected")).toBe("true");
    expect(screen.queryByTestId("grid-prefix-addresses")).toBeNull();
  });

  // WP9.2: the ranges tab says what a delegation pool hands out.
  it("shows the delegated length and the number of prefixes of a delegation pool", async () => {
    renderIpam(paths.prefix("2001:db8:1::/48"));
    await paneOf("2001:db8:1::/48");
    fireEvent.click(tab("Ranges"));
    const grid = await screen.findByTestId("grid-prefix-ranges");
    await waitFor(() => expect(within(grid).getAllByTestId("row").map((r) => r.dataset.key)).toEqual(["2001:db8:1:100::-2001:db8:1:1ff:ffff:ffff:ffff:ffff"]));
    const [pool] = within(grid).getAllByTestId("row");
    expect(pool?.querySelector('td[data-col="role"]')?.textContent).toBe("Delegation pool");
    expect(pool?.querySelector('td[data-col="delegation"]')?.textContent).toBe("/60, 16 prefixes");
  });

  it("opens the form for a new range", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(tab("Ranges"));
    fireEvent.click(await screen.findByTestId("range-add"));
    const form = await screen.findByTestId("dialog-range-form");
    expect(within(form).getByTestId("field-first")).toBeTruthy();
  });

  it("shows the prefixes inside a supernet", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    const pane = await paneOf("203.0.113.0/24");
    expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["Prefixes", "Addresses", "Adoption", "History"]);
    expect(tab("Prefixes").getAttribute("aria-selected")).toBe("true");
    const grid = await screen.findByTestId("grid-prefix-children");
    await waitFor(() => expect(within(grid).getAllByTestId("row")).toHaveLength(3));
    expect(within(grid).getAllByTestId("row").map((r) => r.dataset.key).sort()).toEqual(["203.0.113.0/25", "203.0.113.128/26", "203.0.113.192/28"]);
    const cameras = within(grid).getAllByTestId("row").find((r) => r.dataset.key === "203.0.113.192/28") as HTMLElement;
    expect(cameras.textContent).toContain("Cameras");
    expect(cameras.textContent).toContain("92.9%");
    expect(within(pane).getByRole("heading", { level: 1 }).textContent).toBe("203.0.113.0/24");
    const supernetFacts = [...within(pane).getByTestId("prefix-facts").querySelectorAll(".fact")].map((f) => f.textContent);
    expect(supernetFacts.slice(0, 2)).toEqual(["Documentation supernet", "Supernet"]);
    // The addresses of the supernet are those of its networks.
    fireEvent.click(tab("Addresses"));
    await waitFor(() => expect(addressRows()).toHaveLength(13));
    expect(addressRows()[0]?.dataset.key).toBe("203.0.113.193");
    expect(addressRows().at(-1)?.dataset.key).toBe("203.0.113.205");
    expect(rowOf("203.0.113.193").querySelector('td[data-col="host"]')?.textContent).toBe("cam-01");
  });

  it("opens a child prefix from the prefixes tab and shows the parent in the crumbs", async () => {
    const view = renderIpam(paths.prefix("203.0.113.0/24"));
    const grid = await screen.findByTestId("grid-prefix-children");
    await waitFor(() => expect(within(grid).getAllByTestId("row")).toHaveLength(3));
    const row = within(grid).getAllByTestId("row").find((r) => r.dataset.key === "203.0.113.128/26") as HTMLElement;
    fireEvent.dblClick(row.querySelector('td[data-col="cidr"]') as HTMLElement);
    const pane = await paneOf("203.0.113.128/26");
    expect(view.location()).toBe(paths.prefix("203.0.113.128/26"));
    const crumbs = within(pane).getByRole("navigation", { name: "Where this prefix lies" });
    await waitFor(() => expect(within(crumbs).getByRole("link", { name: "203.0.113.0/24" })).toBeTruthy());
    fireEvent.click(within(crumbs).getByRole("link", { name: "203.0.113.0/24" }));
    await paneOf("203.0.113.0/24");
    expect(view.location()).toBe(paths.prefix("203.0.113.0/24"));
  });

  it("shows only the direct children of a supernet in the prefixes tab", async () => {
    renderIpam(paths.prefix("2001:db8::/32"));
    await paneOf("2001:db8::/32");
    const grid = await screen.findByTestId("grid-prefix-children");
    await waitFor(() => expect(within(grid).getAllByTestId("row")).toHaveLength(3));
    expect(within(grid).getAllByTestId("row").map((r) => r.dataset.key).sort()).toEqual(["2001:db8:0:10::/64", "2001:db8:0:30::/64", "2001:db8:1::/48"]);
  });

  it("shows the history of a prefix, the newest change first", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(tab("History"));
    const panel = await screen.findByTestId("history-panel");
    await waitFor(() => expect(within(panel).getAllByTestId("history-entry")).toHaveLength(2));
    const entries = within(panel).getAllByTestId("history-entry");
    expect(entries.map((e) => e.dataset.action)).toEqual(["update", "create"]);
    expect(entries[0]?.querySelector("li[data-field='meta.description']")?.textContent).toBe("meta.description: Home LAN → LAN");
    expect(screen.queryByTestId("grid-prefix-addresses")).toBeNull();
  });

  it("goes back to the addresses from another tab", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(tab("History"));
    await screen.findByTestId("history-panel");
    fireEvent.click(tab("Addresses"));
    await waitFor(() => expect(addressRows()).toHaveLength(20));
  });
});

// ---------------------------------------------------------------------------------
// The selection in the tree (UI-Q7)

describe("the selected node of the tree", () => {
  it("is kept in the URL: a link selects the node and a click on another node changes the URL", async () => {
    const view = renderIpam(paths.prefix("198.51.100.0/24"));
    await paneOf("198.51.100.0/24");
    await treeLoaded();
    expect(view.location()).toBe(paths.prefix("198.51.100.0/24"));
    await waitFor(() => expect(treeNode("198.51.100.0/24").getAttribute("aria-selected")).toBe("true"));
    expect(treeNode("198.51.100.0/24").querySelector(".tnode")?.classList.contains("selected")).toBe(true);
    fireEvent.click(treeNode("192.0.2.0/24").querySelector(".tnode") as HTMLElement);
    await paneOf("192.0.2.0/24");
    expect(view.location()).toBe(paths.prefix("192.0.2.0/24"));
    await waitFor(() => expect(treeNode("192.0.2.0/24").getAttribute("aria-selected")).toBe("true"));
    expect(treeNode("198.51.100.0/24").getAttribute("aria-selected")).toBe("false");
    // A supernet is selected the same way and stays closed.
    fireEvent.click(treeNode("203.0.113.0/24").querySelector(".tnode") as HTMLElement);
    await paneOf("203.0.113.0/24");
    expect(view.location()).toBe(paths.prefix("203.0.113.0/24"));
    expect(treeNode("203.0.113.0/24").getAttribute("aria-expanded")).toBe("false");
    expect(treeKeys()).toEqual(TOP_LEVEL);
  });

  it("unfolds nothing for a prefix inside a closed supernet: the supernet holds the selection", async () => {
    const view = renderIpam(paths.prefix("203.0.113.128/26"));
    await paneOf("203.0.113.128/26");
    await treeLoaded();
    expect(view.location()).toBe(paths.prefix("203.0.113.128/26"));
    expect(treeKeys()).toEqual(TOP_LEVEL);
    const supernet = treeNode("203.0.113.0/24");
    expect(supernet.getAttribute("aria-expanded")).toBe("false");
    expect(supernet.querySelector(".tnode")?.classList.contains("holds-selection")).toBe(true);
    // The closed ancestor is the active item of the tree; no visible item is selected.
    expect(screen.getByRole("tree").getAttribute("aria-activedescendant")).toBe(`tree-${supernet.dataset.id}`);
    expect(treeNodes().filter((n) => n.getAttribute("aria-selected") === "true")).toEqual([]);
    // Opened by the person, the supernet shows the selected network.
    openNode("203.0.113.0/24");
    await waitFor(() => expect(treeNode("203.0.113.128/26").getAttribute("aria-selected")).toBe("true"));
    expect(supernet.querySelector(".tnode")?.classList.contains("holds-selection")).toBe(false);
  });
});

// ---------------------------------------------------------------------------------
// The utilization meter (docs/ipam.md section 1)

describe("the utilization meter of a prefix", () => {
  it("shows the utilization of the tree node: in use of the usable addresses, not the space the networks cover", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    const pane = await paneOf("203.0.113.0/24");
    // 13 addresses in use of 250 usable are 5.2 %; the three networks cover 208 of the 256
    // addresses (81 %), which is an allocation, not a utilization.
    await treeLoaded();
    const meter = within(pane).getByTestId("usage-meter");
    await waitFor(() => expect(within(meter).getByTestId("usage-value").textContent).toBe("5.2%"));
    expect(treeNode("203.0.113.0/24").querySelector(".meter .val")?.textContent).toBe("5.2%");
    expect(within(meter).getByRole("meter").getAttribute("aria-valuenow")).toBe("5.2");
    expect(within(meter).getByTestId("prefix-usage").textContent).toBe("13 of 250 usable addresses in use");
    expect(within(meter).getByTestId("usage-value").textContent).not.toContain("81");
    expect(within(pane).getByTestId("prefix-allocation").textContent).toBe("208 of 256 allocated to 3 prefixes");
    expect(meter.getAttribute("data-level")).toBe("normal");
  });

  it("writes one decimal under 10 % and whole numbers from 10 %", async () => {
    await openNetwork("192.0.2.0/24");
    expect(screen.getByTestId("usage-value").textContent).toBe("50%");
    expect(screen.getByRole("meter").getAttribute("aria-valuenow")).toBe("50.4");
    cleanup();
    renderIpam(paths.prefix("203.0.113.0/24"));
    await paneOf("203.0.113.0/24");
    await waitFor(() => expect(screen.getByTestId("usage-value").textContent).toBe("5.2%"));
  });

  it("draws the alarm line at the warning threshold of a prefix that has thresholds", async () => {
    await openNetwork("192.0.2.0/24");
    const meter = screen.getByTestId("usage-meter");
    const line = within(meter).getByTestId("alarm-line");
    expect(line.style.insetInlineStart).toBe("80%");
    expect(within(meter).getByTestId("usage-scale").textContent).toContain("Alarm line at 80 % (critical at 95 %)");
  });

  it("draws no alarm line for a prefix without thresholds and says so", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    const pane = await paneOf("203.0.113.0/24");
    const meter = within(pane).getByTestId("usage-meter");
    expect(within(meter).queryByTestId("alarm-line")).toBeNull();
    expect(within(meter).getByTestId("usage-scale").textContent).toBe("0 to 100 % of the usable addresses · No alarm thresholds");
  });

  it("follows the level of the prefix", async () => {
    const { pane } = await openNetwork("203.0.113.192/28");
    const meter = within(pane).getByTestId("usage-meter");
    await waitFor(() => expect(meter.getAttribute("data-level")).toBe("critical"));
    expect(within(meter).getByTestId("alarm-line").style.insetInlineStart).toBe("70%");
  });
});

// ---------------------------------------------------------------------------------
// The table of a supernet's networks

describe("the networks table of a supernet", () => {
  async function openSupernet(cidr = "203.0.113.0/24") {
    renderIpam(paths.prefix(cidr));
    await paneOf(cidr);
    const table = await screen.findByTestId("children-table");
    await waitFor(() => expect(within(table).getAllByTestId("row").length).toBeGreaterThan(0));
    return table;
  }
  const keysIn = (table: HTMLElement) => within(table).getAllByTestId("row").map((r) => r.dataset.key);

  it("shows the columns of the table and sorts by utilization, fullest first", async () => {
    const table = await openSupernet();
    expect(within(table).getAllByRole("columnheader").map((h) => h.textContent?.trim())).toEqual([
      "Prefix",
      "Description",
      "Role",
      "VLAN",
      "Utilization",
      "Status · Active",
    ]);
    // 92.9 % first; the two empty networks follow in address order.
    expect(keysIn(table)).toEqual(["203.0.113.192/28", "203.0.113.0/25", "203.0.113.128/26"]);
    const utilization = within(table).getByRole("columnheader", { name: /^Utilization/ });
    expect(utilization.getAttribute("aria-sort")).toBe("descending");
  });

  it("sorts the other way round when the utilization header is clicked", async () => {
    const table = await openSupernet();
    fireEvent.click(within(within(table).getByRole("columnheader", { name: /^Utilization/ })).getByRole("button"));
    await waitFor(() => expect(keysIn(table)).toEqual(["203.0.113.0/25", "203.0.113.128/26", "203.0.113.192/28"]));
    expect(within(table).getByRole("columnheader", { name: /^Utilization/ }).getAttribute("aria-sort")).toBe("ascending");
  });

  it("filters the networks without a VLAN and those without a description with two chips", async () => {
    // One network has an empty description.
    const dmz = ipamState().data.prefix.get(IPAM_IDS.prefix.dmz) as { meta: { description?: string | null } };
    dmz.meta.description = "";
    const table = await openSupernet();
    const noVlan = within(table).getByTestId("chip-no-vlan");
    const noDescription = within(table).getByTestId("chip-no-description");
    expect(noVlan.getAttribute("aria-pressed")).toBe("false");
    expect(noVlan.textContent).toContain("No VLAN");
    expect(noDescription.textContent).toContain("No description");
    // The chips count the rows they would keep: cameras have no VLAN, the DMZ no description.
    expect(noVlan.textContent).toContain("1");
    expect(noDescription.textContent).toContain("1");
    fireEvent.click(noVlan);
    await waitFor(() => expect(keysIn(table)).toEqual(["203.0.113.192/28"]));
    expect(noVlan.getAttribute("aria-pressed")).toBe("true");
    // Both chips narrow together: no network lacks both.
    fireEvent.click(noDescription);
    expect(await within(table).findByText("No network matches the filter.")).toBeTruthy();
    fireEvent.click(noVlan);
    await waitFor(() => expect(keysIn(table)).toEqual(["203.0.113.128/26"]));
    fireEvent.click(noDescription);
    await waitFor(() => expect(keysIn(table)).toHaveLength(3));
    // The text filter works on the prefix and the description.
    fireEvent.input(within(table).getByTestId("filter-input"), { target: { value: "lab" } });
    await waitFor(() => expect(keysIn(table)).toEqual(["203.0.113.0/25"]));
  });

  it("says the status once in its header when every row shares it and badges the row that differs", async () => {
    const table = await openSupernet();
    const header = within(table).getByRole("columnheader", { name: /^Status/ });
    expect(within(header).getByTestId("th-majority").textContent?.trim()).toBe("· Active");
    for (const row of within(table).getAllByTestId("row")) {
      expect(row.querySelector('td[data-col="status"]')?.textContent).toBe("");
    }
  });

  it("drops the status from the header and badges each row when the rows differ", async () => {
    (ipamState().data.prefix.get(IPAM_IDS.prefix.dmz) as { status: string }).status = "deprecated";
    const table = await openSupernet();
    const header = within(table).getByRole("columnheader", { name: /^Status/ });
    expect(within(header).queryByTestId("th-majority")).toBeNull();
    const dmz = within(table).getAllByTestId("row").find((r) => r.dataset.key === "203.0.113.128/26") as HTMLElement;
    expect(dmz.querySelector('td[data-col="status"]')?.textContent).toBe("Deprecated");
  });
});

// ---------------------------------------------------------------------------------
// The address map above the addresses of a network

describe("the address map of a network", () => {
  it("draws one cell for each of the 256 addresses of a /24 and colors only the cells with a finding", async () => {
    await openNetwork("192.0.2.0/24");
    const panel = await screen.findByTestId("address-map-panel");
    await waitFor(() => expect(within(panel).queryAllByTestId("amap-cell")).toHaveLength(256));
    const cells = within(panel).getAllByTestId("amap-cell");
    // The findings the map is colored by are those the findings panel counts.
    const res = await fetch(`/api/v1/findings?prefix=${IPAM_IDS.prefix.lan}&limit=1000`);
    const body = (await res.json()) as { items: { source: string; subject: { ip?: string | null }; severity: string }[] };
    const withIp = body.items.filter((f) => f.subject.ip);
    // Whatever other sources the mock serves for the prefix (the topology adds one on a host), the
    // map colors exactly the distinct addresses its findings sit on.
    const colored = new Set(withIp.map((f) => f.subject.ip));
    expect(colored.size).toBeGreaterThanOrEqual(4);
    const ipOf = (c: HTMLElement) => c.getAttribute("aria-label")?.split(",")[0];
    const severityByIp = () => Object.fromEntries(cells.filter((c) => c.dataset.severity).map((c) => [ipOf(c), c.dataset.severity]));
    // The findings arrive in a request of their own, after the cells are drawn.
    await waitFor(() => expect(Object.keys(severityByIp())).toHaveLength(colored.size));
    expect(Object.fromEntries(withIp.map((f) => [f.subject.ip, f.severity]))).toEqual(severityByIp());
    expect(Object.fromEntries(withIp.filter((f) => f.source === "proposal").map((f) => [f.subject.ip, f.severity]))).toEqual({
      "192.0.2.16": "review",
      "192.0.2.30": "act",
      "192.0.2.49": "review",
      "192.0.2.150": "review",
    });
    // The other cells are not colored, whatever their state; a finding colors a free cell too.
    expect(cells.filter((c) => !c.dataset.severity)).toHaveLength(256 - colored.size);
    expect(cells.find((c) => ipOf(c) === "192.0.2.49")?.dataset.state).toBe("free");
    expect(new Set(cells.map((c) => c.dataset.state))).toEqual(new Set(["edge", "used", "held", "free"]));
  });

  /** The map cell of an address, once the map is drawn. */
  async function mapCell(ip: string): Promise<HTMLElement> {
    const panel = await screen.findByTestId("address-map-panel");
    await waitFor(() => expect(within(panel).queryAllByTestId("amap-cell").length).toBeGreaterThan(0));
    const cell = within(panel)
      .getAllByTestId("amap-cell")
      .find((c) => c.getAttribute("aria-label")?.startsWith(`${ip},`));
    if (!cell) throw new Error(`no map cell ${ip}`);
    return cell;
  }

  it("claims a free address clicked in the map, and the cell has the focus again with its new state", async () => {
    await openNetwork("192.0.2.0/24");
    // The map is drawn after the address grid: wait for its cells before reading its hint.
    const cell = await mapCell("192.0.2.77");
    expect(screen.getByTestId("address-map-readout").textContent).toBe(
      "Hover or focus a cell for its address; Enter opens it, or claims it when it is free.",
    );
    expect(cell.dataset.state).toBe("free");
    cell.focus();
    fireEvent.click(cell);
    const dialog = await screen.findByTestId("dialog-next-free-address");
    expect(within(dialog).getByRole("heading", { name: "Claim an address in 192.0.2.0/24" })).toBeTruthy();
    expect((within(dialog).getByTestId("field-ip") as HTMLInputElement).value).toBe("192.0.2.77");
    expect(screen.queryByTestId("address-route")).toBeNull();
    submitForm();
    await confirmPlan();
    expect(await screen.findByText("Claimed 192.0.2.77")).toBeTruthy();
    await waitFor(() => expect(cell.dataset.state).toBe("used"));
    expect(document.activeElement).toBe(cell);
  });

  it("opens the claim dialog with Enter on a free cell and gives the focus back to it on cancel", async () => {
    await openNetwork("192.0.2.0/24");
    const cell = await mapCell("192.0.2.78");
    cell.focus();
    fireEvent.keyDown(cell, { key: "Enter" });
    const dialog = await screen.findByTestId("dialog-next-free-address");
    expect((within(dialog).getByTestId("field-ip") as HTMLInputElement).value).toBe("192.0.2.78");
    fireEvent.click(within(dialog).getByTestId("form-cancel"));
    await waitFor(() => expect(screen.queryByTestId("dialog-next-free-address")).toBeNull());
    expect(document.activeElement).toBe(cell);
  });

  it("opens the page of an address in use", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(await mapCell("192.0.2.41"));
    expect(await screen.findByTestId("address-route")).toBeTruthy();
    expect(screen.queryByTestId("dialog-next-free-address")).toBeNull();
  });

  it("draws the 16 cells of a /28 uncolored when no finding sits on an address, above the address grid", async () => {
    await openNetwork("203.0.113.192/28");
    const panel = await screen.findByTestId("address-map-panel");
    await waitFor(() => expect(within(panel).queryAllByTestId("amap-cell")).toHaveLength(16));
    expect(within(panel).getAllByTestId("amap-cell").filter((c) => c.dataset.severity)).toEqual([]);
    expect(panel.compareDocumentPosition(addressGrid()) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});

// ---------------------------------------------------------------------------------
// Actions that open a dialog

describe("the actions of the prefix pane", () => {
  it("opens the next free address dialog with the button", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(screen.getByTestId("prefix-next-free-address"));
    const dialog = await screen.findByTestId("dialog-next-free-address");
    expect(within(dialog).getByRole("heading", { name: "Next free address in 192.0.2.0/24" })).toBeTruthy();
    // The ranges of the network are offered to allocate from.
    await waitFor(() => expect([...(within(dialog).getByTestId("field-range") as HTMLSelectElement).options]).toHaveLength(3));
  });

  it("opens the next free address dialog with the N key", async () => {
    await openNetwork("198.51.100.0/24");
    fireEvent.keyDown(document.body, { key: "n" });
    const dialog = await screen.findByTestId("dialog-next-free-address");
    expect(within(dialog).getByRole("heading", { name: "Next free address in 198.51.100.0/24" })).toBeTruthy();
  });

  it("does not open the dialog with N while typing in a field", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.keyDown(screen.getByTestId("tree-filter"), { key: "n" });
    fireEvent.keyDown(within(screen.getByTestId("filterbar-prefix-addresses")).getByTestId("filter-input"), { key: "n" });
    expect(screen.queryByTestId("dialog-next-free-address")).toBeNull();
  });

  it("offers the next free prefix, not the next free address, for a supernet", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    await paneOf("203.0.113.0/24");
    expect(screen.queryByTestId("prefix-next-free-address")).toBeNull();
    // N claims an address, so it does nothing on a supernet.
    fireEvent.keyDown(document.body, { key: "n" });
    expect(screen.queryByTestId("dialog-next-free-address")).toBeNull();
    fireEvent.click(screen.getByTestId("prefix-next-free-prefix"));
    const dialog = await screen.findByTestId("dialog-next-free-prefix");
    expect(within(dialog).getByRole("heading", { name: "Next free prefix in 203.0.113.0/24" })).toBeTruthy();
  });

  it("opens the prefix form with the supernet's network typed in when a prefix is added to a supernet", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    await paneOf("203.0.113.0/24");
    fireEvent.click(screen.getByTestId("ipam-add-prefix"));
    const form = await screen.findByTestId("dialog-prefix-form");
    expect((within(form).getByTestId("field-cidr") as HTMLInputElement).value).toBe("203.0.113.");
  });

  it("opens the prefix form empty when a prefix is added next to a network", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(screen.getByTestId("ipam-add-prefix"));
    const form = await screen.findByTestId("dialog-prefix-form");
    expect((within(form).getByTestId("field-cidr") as HTMLInputElement).value).toBe("");
  });

  it("opens the prefix form from the overview too", async () => {
    renderIpam();
    await treeLoaded();
    // The button waits for the VRF in view.
    await waitFor(() => expect((screen.getByTestId("ipam-add-prefix") as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByTestId("ipam-add-prefix"));
    expect(await screen.findByTestId("dialog-prefix-form")).toBeTruthy();
  });

  it("opens the prefix form with the prefix to edit", async () => {
    const { pane } = await openNetwork("192.0.2.0/24");
    fireEvent.click(within(pane).getByTestId("prefix-edit"));
    const form = await screen.findByTestId("dialog-prefix-form");
    expect(within(form).getByRole("heading").textContent).toContain("192.0.2.0/24");
    expect((within(form).getByTestId("field-cidr") as HTMLInputElement).value).toBe("192.0.2.0/24");
    expect((within(form).getByTestId("field-description") as HTMLInputElement).value).toBe("LAN");
  });

  it("opens the delete dialog for the prefix", async () => {
    const { pane } = await openNetwork("192.0.2.0/24");
    fireEvent.click(within(pane).getByTestId("prefix-delete"));
    const dialog = await screen.findByTestId("dialog-delete");
    expect(within(dialog).getByRole("heading", { name: "Delete prefix 192.0.2.0/24" })).toBeTruthy();
    expect(within(dialog).getByTestId("delete-cascade")).toBeTruthy();
  });
});

// ---------------------------------------------------------------------------------
// Editing in the grid

describe("editing an address in the grid", () => {
  const dnsCell = (ip: string) => rowOf(ip).querySelector('td[data-col="dns_name"]') as HTMLElement;

  it("saves a new DNS name through the API when Enter is pressed", async () => {
    const writes = recordWrites();
    await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(dnsCell("192.0.2.41"));
    const editor = (await within(dnsCell("192.0.2.41")).findByTestId("cell-editor")) as HTMLInputElement;
    expect(editor.value).toBe("thermostat-1.example.test");
    fireEvent.input(editor, { target: { value: "hall-thermostat.example.test" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(stored("192.0.2.41").dns_name).toBe("hall-thermostat.example.test"));
    // One write: a PATCH of the address with the revision the row had.
    const sent = writes().filter((w) => w.method === "PATCH");
    expect(sent).toHaveLength(1);
    expect(sent[0]?.url).toBe(`/api/v1/addresses/${ADDRESS_IDS["192.0.2.41"]}`);
    expect(sent[0]?.body).toEqual({ dns_name: "hall-thermostat.example.test" });
    expect(await screen.findByText("192.0.2.41 is now hall-thermostat.example.test")).toBeTruthy();
    // The editor closes and the grid shows the new name.
    await waitFor(() => expect(within(dnsCell("192.0.2.41")).queryByTestId("cell-editor")).toBeNull());
    await waitFor(() => expect(dnsCell("192.0.2.41").textContent).toBe("hall-thermostat.example.test"));
  });

  it("clears the DNS name when the field is emptied", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(dnsCell("192.0.2.42"));
    const editor = (await within(dnsCell("192.0.2.42")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(stored("192.0.2.42").dns_name ?? null).toBeNull());
    expect(await screen.findByText("192.0.2.42 is now –")).toBeTruthy();
  });

  it("writes nothing when the edit is canceled with Escape", async () => {
    const writes = recordWrites();
    await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(dnsCell("192.0.2.43"));
    const editor = (await within(dnsCell("192.0.2.43")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "other.example.test" } });
    fireEvent.keyDown(editor, { key: "Escape" });
    await waitFor(() => expect(within(dnsCell("192.0.2.43")).queryByTestId("cell-editor")).toBeNull());
    expect(stored("192.0.2.43").dns_name).toBe("cam-door.example.test");
    expect(writes()).toEqual([]);
  });

  it("writes nothing when the name is not changed", async () => {
    const writes = recordWrites();
    await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(dnsCell("192.0.2.44"));
    const editor = (await within(dnsCell("192.0.2.44")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(within(dnsCell("192.0.2.44")).queryByTestId("cell-editor")).toBeNull());
    expect(writes()).toEqual([]);
  });

  it("keeps the editor open and shows the message when the server refuses the name", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(dnsCell("192.0.2.41"));
    const editor = (await within(dnsCell("192.0.2.41")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "not a name" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    const alert = await within(dnsCell("192.0.2.41")).findByRole("alert");
    expect(alert.textContent).not.toBe("");
    expect(within(dnsCell("192.0.2.41")).getByTestId("cell-editor")).toBeTruthy();
    expect(stored("192.0.2.41").dns_name).toBe("thermostat-1.example.test");
  });

  /** Types a name over the one of an address; with Enter unless told otherwise. */
  function rename(ip: string, name: string, enter = true): HTMLInputElement {
    fireEvent.dblClick(dnsCell(ip));
    const editor = within(dnsCell(ip)).getByTestId("cell-editor") as HTMLInputElement;
    fireEvent.input(editor, { target: { value: name } });
    if (enter) fireEvent.keyDown(editor, { key: "Enter" });
    return editor;
  }

  /** Holds the reads of the address list; the map above it reads the same path without the hosts. */
  const holdList = (answer?: () => Response) =>
    hold("get", "/api/v1/prefixes/:id/addresses", { when: (url) => url.searchParams.get("expand") === "host", answer });

  it("writes nothing and says nothing when the name is typed as it was", async () => {
    const writes = recordWrites();
    await openNetwork("192.0.2.0/24");
    rename("192.0.2.43", "cam-door.example.test");
    await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
    expect(writes()).toEqual([]);
    expect(screen.queryByTestId("toast")).toBeNull();
  });

  it("names the address in the message of a refused name, for the field can be gone by then", async () => {
    await openNetwork("192.0.2.0/24");
    const field = rename("192.0.2.41", "not a name");
    expect((await screen.findByTestId("toast")).textContent).toContain("DNS name of 192.0.2.41 was not saved");
    expect(field.getAttribute("aria-label")).toBe("DNS name of 192.0.2.41");
  });

  it("opens with the name that a save gave while the grid still draws the old one, and saves the next", async () => {
    await openNetwork("192.0.2.0/24");
    const list = holdList();
    rename("192.0.2.41", "hall-thermostat.example.test");
    await screen.findByText("192.0.2.41 is now hall-thermostat.example.test");
    // The second editor opens before the list is read again, and its save is slow: the rows of its start stay.
    const slow = hold("patch", "/api/v1/addresses/:id", { once: true });
    rename("192.0.2.42", "cellar-thermostat.example.test");
    await waitFor(() => expect(slow.held()).toBe(1));
    list.release();
    await waitFor(() => expect(within(dnsCell("192.0.2.41")).queryByTestId("cell-editor")).toBeNull());
    expect(dnsCell("192.0.2.41").textContent).toBe("thermostat-1.example.test");
    fireEvent.dblClick(dnsCell("192.0.2.41"));
    const again = within(dnsCell("192.0.2.41")).getByTestId("cell-editor") as HTMLInputElement;
    expect(again.value).toBe("hall-thermostat.example.test");
    fireEvent.input(again, { target: { value: "attic-thermostat.example.test" } });
    fireEvent.keyDown(again, { key: "Enter" });
    slow.release();
    await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
    expect([stored("192.0.2.41").dns_name, stored("192.0.2.42").dns_name]).toEqual(["attic-thermostat.example.test", "cellar-thermostat.example.test"]);
    expect(screen.getAllByTestId("toast").filter((el) => el.dataset.key === "bad")).toEqual([]);
  });

  it("ends when the new name is in, also when the event of the save reads the list again, and the next name is saved too", async () => {
    const stop = bridgeMockEvents();
    await openNetwork("192.0.2.0/24");
    const list = holdList();
    const editor = rename("192.0.2.41", "hall-thermostat.example.test");
    await waitFor(() => expect(list.held()).toBe(1));
    expect(editor.isConnected).toBe(true);
    list.release();
    await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
    // The read after the save, and the one for its event.
    await waitFor(() => expect(list.held()).toBe(2));
    expect(dnsCell("192.0.2.41").textContent).toBe("hall-thermostat.example.test");
    rename("192.0.2.41", "attic-thermostat.example.test");
    await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
    expect(stored("192.0.2.41").dns_name).toBe("attic-thermostat.example.test");
    expect(dnsCell("192.0.2.41").textContent).toBe("attic-thermostat.example.test");
    stop();
  });

  const IP = "192.0.2.41";
  const OLD = "thermostat-1.example.test";
  const NEW = "hall-thermostat.example.test";
  const UNKNOWN = `DNS name of ${IP}: it is not known whether this was saved`;
  const REFUSED = `DNS name of ${IP} was not saved`;
  const already = (name: string) => `The DNS name of ${IP} is already ${name}`;

  /** The next rename gets no answer; it is made all the same, unless `made` is false. */
  const loseAnswer = (made = true) =>
    server.use(
      http.patch(
        "/api/v1/addresses/:id",
        async ({ request }) => {
          if (made) await getResponse(ipamRoutes, request.clone());
          return HttpResponse.error();
        },
        { once: true },
      ),
    );
  const refusal = () => new Problem("sys.store.unavailable", { status: 503 }).reply.toResponse();
  /** The reads of the address list get this answer; undefined: that of the server. */
  function listAnswers() {
    const list: { answer?: (() => Response) | undefined } = {};
    server.use(http.get("/api/v1/prefixes/:id/addresses", ({ request }) => (new URL(request.url).searchParams.get("expand") === "host" ? list.answer?.() : undefined)));
    return list;
  }
  /** What another person makes of the name. */
  const another = (name: string) => api.patch("/api/v1/addresses/{id}", { path: { id: ADDRESS_IDS[IP] as string }, body: { dns_name: name } });
  const field = () => within(dnsCell(IP)).queryByTestId("cell-editor") as HTMLInputElement | null;
  const enter = (name?: string) => {
    const editor = field() as HTMLInputElement;
    if (name !== undefined) fireEvent.input(editor, { target: { value: name } });
    fireEvent.keyDown(editor, { key: "Enter" });
  };
  const titles = () => screen.queryAllByTestId("toast").map((el) => el.querySelector(".t")?.textContent);
  const told = (...expected: string[]) => waitFor(() => expect(titles()).toEqual(expected));
  const revisions = (writes: ReturnType<typeof recordWrites>) => writes().filter((w) => w.method === "PATCH").map((w) => w.headers["If-Match"]);

  describe("and the answer to a new name does not come", () => {
    it("says that the address has the name when the list shows it", async () => {
      await openNetwork("192.0.2.0/24");
      loseAnswer();
      rename(IP, NEW);
      await told(already(NEW));
      await waitFor(() => expect(field()).toBeNull());
      expect(dnsCell(IP).textContent).toBe(NEW);
    });

    it.each([
      ["as it was", NEW, NEW],
      ["in capitals and with a dot at the end", "Hall-Thermostat.Example.Test.", NEW],
      ["as nothing", "", ""],
    ])("does not say that it was not saved when it is sent again: typed %s", async (_, typed, name) => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      loseAnswer();
      rename(IP, typed);
      await told(UNKNOWN);
      expect(stored(IP).dns_name ?? "").toBe(name);
      list.answer = undefined;
      enter();
      await told(UNKNOWN, already(name || "–"));
      await waitFor(() => expect(field()).toBeNull());
      expect(dnsCell(IP).textContent).toBe(name);
      // The second request named the revision that the person saw, so the server refused it.
      const [first, second, ...more] = revisions(writes);
      expect([second, more]).toEqual([first, []]);
    });

    it.each<[string, () => Response]>([
      ["cannot be read", refusal],
      ["lacks the address", () => HttpResponse.json({ items: [], next_cursor: null, revision: 1 })],
    ])("says that it is not known, also when it is sent again and the list %s", async (_, answer) => {
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = answer;
      loseAnswer();
      rename(IP, NEW);
      await told(UNKNOWN);
      enter();
      await told(UNKNOWN, UNKNOWN);
      expect(field()?.value).toBe(NEW);
    });

    it.each([
      ["the list cannot be read", false, true, UNKNOWN],
      ["the list shows the old name, which the first request can still replace", true, false, UNKNOWN],
      ["the list shows the name", true, true, already(NEW)],
    ])("and the second request is refused for another reason: %s", async (_, readable, made, last) => {
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      loseAnswer(made);
      rename(IP, NEW);
      await told(UNKNOWN);
      if (readable) list.answer = undefined;
      hold("patch", "/api/v1/addresses/:id", { answer: refusal }).release();
      enter();
      await told(UNKNOWN, last);
    });

    it("says that it was not saved when the address has the name of another person since", async () => {
      await openNetwork("192.0.2.0/24");
      loseAnswer(false);
      rename(IP, NEW);
      await told(UNKNOWN);
      await another("lobby-thermostat.example.test");
      enter();
      await told(UNKNOWN, REFUSED);
      expect(field()?.value).toBe(NEW);
      expect(stored(IP).dns_name).toBe("lobby-thermostat.example.test");
    });

    // The first request was made, and the page could not read that: its rows have the old name.
    it.each([
      ["the old name", OLD],
      ["a third name", "attic-thermostat.example.test"],
    ])("writes %s over the name that the lost request gave", async (_, name) => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      loseAnswer();
      rename(IP, NEW);
      await told(UNKNOWN);
      const own = stored(IP).meta.revision;
      list.answer = undefined;
      enter(name);
      await told(UNKNOWN, `${IP} is now ${name}`);
      expect(stored(IP).dns_name).toBe(name);
      expect(revisions(writes).at(-1)).toBe(`"${own}"`);
      await waitFor(() => expect(field()).toBeNull());
      expect(dnsCell(IP).textContent).toBe(name);
    });

    it.each([
      ["in the field that is still open", false],
      ["in a field that is opened again", true],
    ])("says that the lost request can still be made when the old name is typed back %s", async (_, again) => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      loseAnswer(false);
      const editor = rename(IP, NEW);
      await told(UNKNOWN);
      if (again) {
        fireEvent.keyDown(editor, { key: "Escape" });
        await waitFor(() => expect(field()).toBeNull());
        fireEvent.dblClick(dnsCell(IP));
      }
      enter(OLD);
      await told(UNKNOWN, already(OLD));
      expect(screen.getAllByTestId("toast").at(-1)?.textContent).toContain("An earlier change of this address got no answer and can still be made. Look at the list again.");
      expect(stored(IP).dns_name).toBe(OLD);
      expect(revisions(writes)).toHaveLength(2);
      await waitFor(() => expect(field()).toBeNull());
    });

    it("writes nothing over the name of another person when the old name is typed back", async () => {
      await openNetwork("192.0.2.0/24");
      loseAnswer(false);
      rename(IP, NEW);
      await told(UNKNOWN);
      await another("lobby-thermostat.example.test");
      enter(OLD);
      await told(UNKNOWN, REFUSED);
      expect(stored(IP).dns_name).toBe("lobby-thermostat.example.test");
    });

    it("does not send a name again and again when the list is older than the refusal", async () => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      loseAnswer(false);
      rename(IP, NEW);
      await told(UNKNOWN);
      loseAnswer(false);
      enter(OLD);
      await told(UNKNOWN, already(OLD));
      await waitFor(() => expect(field()).toBeNull());
      hold("patch", "/api/v1/addresses/:id", { answer: () => new Problem("ipam.revision_mismatch", { status: 412, params: { kind: "address" } }).reply.toResponse() }).release();
      rename(IP, "attic-thermostat.example.test");
      await told(UNKNOWN, already(OLD), REFUSED);
      expect(revisions(writes)).toHaveLength(3);
    });

    // The list is read by the event of the request while the field is still open.
    it("writes the old name in the field that stood there before the list had the name of the lost request", async () => {
      const stop = bridgeMockEvents();
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      loseAnswer();
      rename(IP, NEW);
      await told(UNKNOWN);
      list.answer = undefined;
      const read = holdList();
      await api.patch("/api/v1/addresses/{id}", { path: { id: ADDRESS_IDS["192.0.2.42"] as string }, body: { dns_name: "plug.example.test" } });
      await waitFor(() => expect(read.held()).toBe(1));
      read.release();
      await waitFor(() => expect(addressGrid().textContent).toContain(t("grid.newer")));
      enter(OLD);
      await told(UNKNOWN, `${IP} is now ${OLD}`);
      expect(stored(IP).dns_name).toBe(OLD);
      stop();
    });

    it("says nothing when a name is typed as it was after the lost request is known", async () => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      loseAnswer();
      rename(IP, NEW);
      await told(already(NEW));
      await waitFor(() => expect(field()).toBeNull());
      rename(IP, NEW);
      await waitFor(() => expect(field()).toBeNull());
      expect(revisions(writes)).toHaveLength(1);
      expect(titles()).toEqual([already(NEW)]);
    });

    it("says that it is not known when somebody deleted the prefix meanwhile", async () => {
      const stop = bridgeMockEvents();
      await openNetwork("192.0.2.0/24");
      const write = hold("patch", "/api/v1/addresses/:id", { answer: () => HttpResponse.error() });
      rename(IP, NEW);
      await waitFor(() => expect(write.held()).toBe(1));
      server.use(http.get("/api/v1/prefixes", () => HttpResponse.json({ items: [], next_cursor: null, revision: 1 })));
      recordEvent("ipam", { objects: [{ kind: "prefix", id: screen.getByTestId("prefix-pane").dataset.id as string }] });
      await waitFor(() => expect(screen.queryByTestId("prefix-pane")).toBeNull());
      write.release();
      await told(UNKNOWN);
      stop();
    });
  });

  // The page shows the old name, and the person has sent another one for the address at that revision.
  describe("and an earlier name was sent for the address", () => {
    const THIRD = "attic-thermostat.example.test";
    const now = (name: string) => `${IP} is now ${name}`;
    /** Goes to another page and back: the page is made anew and reads its list. */
    async function reopen(history: Awaited<ReturnType<typeof openNetwork>>["history"], leave = () => undefined as void) {
      history.set({ value: "/ipam/move" });
      await screen.findByTestId("move-route");
      leave();
      history.back();
      await paneOf("192.0.2.0/24");
      await waitFor(() => expect(addressRows().length).toBeGreaterThan(0));
    }
    /** Goes to another tab of the page and back: the rows stay as they were read. */
    function otherTab() {
      fireEvent.click(tab("History"));
      fireEvent.click(tab("Addresses"));
    }
    /** The next rename is made when `land` is called, long after the page was told that no answer came. */
    function late() {
      let request: Request | undefined;
      server.use(
        http.patch(
          "/api/v1/addresses/:id",
          (info) => {
            request = info.request.clone();
            return HttpResponse.error();
          },
          { once: true },
        ),
      );
      return async () => void (await getResponse(ipamRoutes, request as Request));
    }

    it.each([
      ["the old name", OLD],
      ["a third name", THIRD],
    ])("%s is written over a saved one that the list could not show", async (_, name) => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      rename(IP, NEW);
      await told(now(NEW));
      await waitFor(() => expect(field()).toBeNull());
      const own = stored(IP).meta.revision;
      expect(dnsCell(IP).textContent).toBe(OLD);
      list.answer = undefined;
      rename(IP, name);
      await told(now(NEW), now(name));
      expect(stored(IP).dns_name).toBe(name);
      expect(revisions(writes).at(-1)).toBe(`"${own}"`);
    });

    it("the name of another person over it is not written over", async () => {
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      rename(IP, NEW);
      await told(now(NEW));
      await waitFor(() => expect(field()).toBeNull());
      await another("lobby-thermostat.example.test");
      list.answer = undefined;
      rename(IP, OLD);
      await told(now(NEW), REFUSED);
      expect(stored(IP).dns_name).toBe("lobby-thermostat.example.test");
    });

    it.each([
      ["the old name", OLD, true],
      ["a third name", THIRD, true],
      ["the old name, and the first gets no answer,", OLD, false],
    ])("%s waits for the answer to the first, and is written after it", async (_, name, good) => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      const slow = hold("patch", "/api/v1/addresses/:id", { once: true, answer: good ? undefined : () => HttpResponse.error() });
      rename(IP, NEW);
      await waitFor(() => expect(slow.held()).toBe(1));
      otherTab();
      rename(IP, name);
      await screen.findByText("Saving…");
      // Another request goes to the server and back: a write that did not wait would be sent by then.
      await fetch(`/api/v1/addresses/${ADDRESS_IDS[IP]}`);
      expect([revisions(writes).length, titles()]).toEqual([1, []]);
      slow.release();
      await told(...(good ? [now(NEW), now(name)] : [UNKNOWN, already(name)]));
      expect(stored(IP).dns_name).toBe(name);
      await waitFor(() => expect(field()).toBeNull());
    });

    it("a third name typed over one that is saved, whose answer is late, is told last", async () => {
      const { history } = await openNetwork("192.0.2.0/24");
      let answer = () => undefined as void;
      const late = new Promise<void>((go) => (answer = go));
      server.use(
        http.patch(
          "/api/v1/addresses/:id",
          async ({ request }) => {
            const made = await getResponse(ipamRoutes, request.clone());
            await late;
            return made;
          },
          { once: true },
        ),
      );
      rename(IP, NEW);
      await waitFor(() => expect(stored(IP).dns_name).toBe(NEW));
      await reopen(history);
      expect(dnsCell(IP).textContent).toBe(NEW);
      rename(IP, THIRD);
      await screen.findByText("Saving…");
      answer();
      await told(now(NEW), now(THIRD));
      expect(stored(IP).dns_name).toBe(THIRD);
    });

    it("the old name is sent when the page was left after a lost answer, and the person is told what can come", async () => {
      const { history } = await openNetwork("192.0.2.0/24");
      const land = late();
      rename(IP, NEW);
      await told(UNKNOWN);
      await reopen(history);
      expect(dnsCell(IP).textContent).toBe(OLD);
      rename(IP, OLD);
      await told(UNKNOWN, already(OLD));
      expect(screen.getAllByTestId("toast").at(-1)?.textContent).toContain("An earlier change of this address got no answer and can still be made.");
      await land();
      expect(stored(IP).dns_name).toBe(NEW);
    });

    it.each<[string, string, (() => Response) | undefined]>([
      ["that is no name", "not a name", undefined],
      ["that the server could not take", NEW, refusal],
    ])("the old name is not sent after one %s: nothing was changed", async (_, name, answer) => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      if (answer) hold("patch", "/api/v1/addresses/:id", { answer }).release();
      rename(IP, name);
      await told(REFUSED);
      enter(OLD);
      await waitFor(() => expect(field()).toBeNull());
      expect([revisions(writes).length, titles()]).toEqual([1, [REFUSED]]);
    });

    it("the old name is sent when a name was refused for the revision once, also when it is refused for another reason after that", async () => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      await another("lobby-thermostat.example.test");
      rename(IP, NEW);
      await told(UNKNOWN);
      hold("patch", "/api/v1/addresses/:id", { once: true, answer: refusal }).release();
      enter();
      await told(UNKNOWN, REFUSED);
      list.answer = undefined;
      const sent = revisions(writes).length;
      enter(OLD);
      await told(UNKNOWN, REFUSED, REFUSED);
      expect(revisions(writes)).toHaveLength(sent + 1);
      expect(stored(IP).dns_name).toBe("lobby-thermostat.example.test");
    });

    it("it is known also after the session of the same person was read again", async () => {
      await openNetwork("192.0.2.0/24");
      const list = listAnswers();
      list.answer = refusal;
      rename(IP, NEW);
      await told(now(NEW));
      await waitFor(() => expect(field()).toBeNull());
      setSessionForTest({ ...(session() as NonNullable<ReturnType<typeof session>>) });
      list.answer = undefined;
      rename(IP, OLD);
      await told(now(NEW), now(OLD));
      expect(stored(IP).dns_name).toBe(OLD);
    });

    /** The browser is another person's now. */
    const anotherPerson = () => {
      const s = session() as NonNullable<ReturnType<typeof session>>;
      setSessionForTest({ ...s, user: { ...s.user, id: "0190d1c2-0000-7000-8000-0000000000ff" } });
    };
    it.each([
      [
        "signs out and in again",
        () => {
          const s = session();
          setSessionForTest(null);
          setSessionForTest(s);
        },
      ],
      ["leaves the page to another person", anotherPerson],
    ])("nothing of it is known after the person %s", async (_, change) => {
      const writes = recordWrites();
      const { history } = await openNetwork("192.0.2.0/24");
      late();
      rename(IP, NEW);
      await told(UNKNOWN);
      await reopen(history, change);
      rename(IP, OLD);
      await waitFor(() => expect(field()).toBeNull());
      expect([revisions(writes).length, titles()]).toEqual([1, [UNKNOWN]]);
    });

    it("an edit that waits is not sent in the name of another person", async () => {
      const writes = recordWrites();
      await openNetwork("192.0.2.0/24");
      const slow = hold("patch", "/api/v1/addresses/:id", { once: true });
      rename(IP, NEW);
      await waitFor(() => expect(slow.held()).toBe(1));
      otherTab();
      rename(IP, THIRD);
      await screen.findByText("Saving…");
      anotherPerson();
      slow.release();
      await told(now(NEW), REFUSED);
      expect([revisions(writes).length, stored(IP).dns_name]).toEqual([1, NEW]);
    });
  });

  it.each([
    ["the same name", "hall-thermostat.example.test", true, "The DNS name of 192.0.2.41 is already hall-thermostat.example.test"],
    ["another name", "lobby-thermostat.example.test", true, "DNS name of 192.0.2.41 was not saved"],
    ["a name that the page cannot read", "hall-thermostat.example.test", false, "DNS name of 192.0.2.41: it is not known whether this was saved"],
  ])("tells what the address has when another person gave it %s after the field was opened", async (_, name, readable, title) => {
    await openNetwork("192.0.2.0/24");
    const editor = rename("192.0.2.41", "hall-thermostat.example.test", false);
    await api.patch("/api/v1/addresses/{id}", { path: { id: ADDRESS_IDS["192.0.2.41"] as string }, body: { dns_name: name } });
    if (!readable) holdList(() => new Problem("sys.store.unavailable", { status: 503 }).reply.toResponse()).release();
    fireEvent.keyDown(editor, { key: "Enter" });
    expect((await screen.findByTestId("toast")).querySelector(".t")?.textContent).toBe(title);
    expect(stored("192.0.2.41").dns_name).toBe(name);
  });

  describe.each([
    ["is open", false],
    ["saves", true],
  ])("and the prefix changes while the editor %s", (_, saves) => {
    it.each([
      ["the new list is read", true],
      ["the read fails", false],
    ])("the old rows are gone at once, also when %s", async (_, good) => {
      await openNetwork("192.0.2.0/24");
      const write = hold("patch", "/api/v1/addresses/:id");
      rename("192.0.2.41", "hall-thermostat.example.test", saves);
      if (saves) await waitFor(() => expect(write.held()).toBe(1));
      const list = holdList(good ? undefined : () => new Problem("sys.store.unavailable", { status: 503 }).reply.toResponse());
      fireEvent.click(treeNode("198.51.100.0/24").querySelector(".tnode") as HTMLElement);
      await paneOf("198.51.100.0/24");
      expect(gridRows()).toEqual([]);
      expect(screen.queryByTestId("cell-editor")).toBeNull();
      await waitFor(() => expect(list.held()).toBe(1));
      list.release();
      if (good) await waitFor(() => expect(addressRows().length).toBeGreaterThan(0));
      else await within(addressGrid()).findByTestId("error-notice");
      expect(addressRows().filter((r) => !r.dataset.key?.startsWith("198.51.100."))).toEqual([]);
      expect(addressRows().length > 0).toBe(good);
      // A save goes on without its page; a text that was not saved is dropped.
      write.release();
      if (saves) await screen.findByText("192.0.2.41 is now hall-thermostat.example.test");
      expect(stored("192.0.2.41").dns_name).toBe(saves ? "hall-thermostat.example.test" : "thermostat-1.example.test");
    });
  });

  // The grid of the addresses is made anew for each prefix.
  it.each<[string, () => HTMLElement, (() => HTMLElement) | undefined]>([
    ["the address grid", () => within(addressGrid()).getByRole("grid"), undefined],
    ["a cell editor", () => within(dnsCell("198.51.100.1")).getByTestId("cell-editor"), undefined],
    ["the filter", () => within(screen.getByTestId("filterbar-prefix-addresses")).getByTestId("filter-input"), () => within(screen.getByTestId("filterbar-prefix-addresses")).getByTestId("filter-input")],
  ])("Back to the prefix before leaves the keys to the person whose focus was in %s", async (from, focused, stays) => {
    const { history } = await openNetwork("192.0.2.0/24");
    // A grid that takes no other's place does not ask for the focus.
    expect(document.activeElement).toBe(document.body);
    history.set({ value: paths.prefix("198.51.100.0/24") });
    await paneOf("198.51.100.0/24");
    await waitFor(() => expect(addressRows()[0]?.dataset.key).toBe("198.51.100.1"));
    if (from === "a cell editor") fireEvent.dblClick(dnsCell("198.51.100.1"));
    focused().focus();
    expect(document.activeElement).toBe(focused());
    history.back();
    await paneOf("192.0.2.0/24");
    await waitFor(() => expect(addressRows().length).toBeGreaterThan(0));
    const grid = within(addressGrid()).getByRole("grid");
    expect(document.activeElement).toBe(stays?.() ?? grid);
    if (stays) return;
    fireEvent.keyDown(document.activeElement as Element, { key: "ArrowDown" });
    expect(document.getElementById(grid.getAttribute("aria-activedescendant") ?? "")?.closest("tr")).toBe(gridRows()[1]);
  });

  it("does not edit a free gap", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.dblClick(rowOf("192.0.2.6"));
    expect(screen.queryByTestId("cell-editor")).toBeNull();
  });
});

// ---------------------------------------------------------------------------------
// Selecting addresses

describe("acting on selected addresses of the prefix", () => {
  it("shows the action bar with the number of selected addresses and not for free gaps", async () => {
    await openNetwork("192.0.2.0/24");
    expect(within(rowOf("192.0.2.6")).queryByRole("checkbox")).toBeNull();
    expect(screen.queryByTestId("action-move")).toBeNull();
    selectRows("192.0.2.41", "192.0.2.42", "192.0.2.43");
    const bar = await screen.findByRole("toolbar", { name: "Selection actions" });
    expect(bar.textContent).toContain("3");
    expect(rowOf("192.0.2.41").getAttribute("aria-selected")).toBe("true");
    expect(rowOf("192.0.2.44").getAttribute("aria-selected")).toBe("false");
  });

  it("opens the move target dialog for the selected addresses", async () => {
    await openNetwork("192.0.2.0/24");
    selectRows("192.0.2.41", "192.0.2.42");
    fireEvent.click(await screen.findByTestId("action-move"));
    const dialog = await screen.findByTestId("dialog-move-target");
    expect(within(dialog).getByRole("heading", { name: "Move 2 objects to a network" })).toBeTruthy();
    // Only networks are targets, and the dialog filters them.
    await waitFor(() => expect(within(dialog).getAllByRole("option").map((o) => (o as HTMLElement).dataset.key)).toEqual([
      "192.0.2.0/24",
      "198.51.100.0/24",
      "203.0.113.0/25",
      "203.0.113.128/26",
      "203.0.113.192/28",
      "2001:db8:0:10::/64",
      "2001:db8:0:30::/64",
      "2001:db8:1::/48",
    ]));
  });

  // Choosing a target closes the dialog, which drops the selection it was opened with.
  it("goes to the move preview with the addresses when a target is chosen", async () => {
    const { location } = await openNetwork("192.0.2.0/24");
    selectRows("192.0.2.41", "192.0.2.42");
    fireEvent.click(await screen.findByTestId("action-move"));
    const dialog = await screen.findByTestId("dialog-move-target");
    await waitFor(() => expect(within(dialog).getAllByRole("option").length).toBeGreaterThan(0));
    fireEvent.click(within(dialog).getAllByRole("option").find((o) => (o as HTMLElement).dataset.key === "198.51.100.0/24") as HTMLElement);
    await screen.findByTestId("move-route");
    expect(location()).toBe(
      paths.move(IPAM_IDS.prefix.iot, [
        { kind: "address", id: ADDRESS_IDS["192.0.2.41"] as string },
        { kind: "address", id: ADDRESS_IDS["192.0.2.42"] as string },
      ]),
    );
  });

  it("opens the move target dialog with the M key, and not without a selection", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.keyDown(document.body, { key: "m" });
    expect(screen.queryByTestId("dialog-move-target")).toBeNull();
    selectRows("192.0.2.43");
    fireEvent.keyDown(document.body, { key: "m" });
    const dialog = await screen.findByTestId("dialog-move-target");
    expect(within(dialog).getByRole("heading", { name: "Move 1 object to a network" })).toBeTruthy();
  });

  it("opens the move target dialog for one address from its row menu", async () => {
    await openNetwork("192.0.2.0/24");
    fireEvent.click(within(rowOf("192.0.2.30")).getByRole("button", { name: "Actions for 192.0.2.30" }));
    fireEvent.click(await within(await screen.findByTestId("row-menu")).findByRole("menuitem", { name: "Move to network" }));
    const dialog = await screen.findByTestId("dialog-move-target");
    expect(within(dialog).getByRole("heading", { name: "Move 1 object to a network" })).toBeTruthy();
  });

  it("offers open, move, reserve in DHCP and delete for an address, and none of them for a free gap", async () => {
    await openNetwork("192.0.2.0/24");
    expect(within(rowOf("192.0.2.30")).getByRole("button", { name: "Actions for 192.0.2.30" })).toBeTruthy();
    expect(within(rowOf("192.0.2.6")).queryByRole("button", { name: /^Actions for/ })).toBeNull();
    fireEvent.click(within(rowOf("192.0.2.30")).getByRole("button", { name: "Actions for 192.0.2.30" }));
    const menu = await screen.findByTestId("row-menu");
    // The DHCP scopes the item depends on arrive in a request of their own; the grid shows its rows
    // only once they are in (see the next tests), and the assertion does not rely on that alone.
    await waitFor(() => expect(within(menu).getAllByRole("menuitem").map((m) => m.dataset.item)).toEqual(["open", "move", "reserve", "delete"]));
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Delete" }));
    const dialog = await screen.findByTestId("dialog-delete");
    expect(within(dialog).getByRole("heading", { name: "Delete address 192.0.2.30" })).toBeTruthy();
  });

  it("shows the addresses once the DHCP scopes are read, so the row menu is complete the first time it opens", async () => {
    const scopes = await listScopes();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    server.use(
      http.get("/api/v1/dhcp/scopes", async () => {
        await gate;
        return HttpResponse.json(scopes);
      }),
    );
    renderIpam(paths.prefix("192.0.2.0/24"));
    await paneOf("192.0.2.0/24");
    // The addresses are on their way too, and wait for the scopes the row menu is judged by.
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(addressRows()).toHaveLength(0);
    release();
    await waitFor(() => expect(addressRows().length).toBeGreaterThan(0));
    fireEvent.click(within(rowOf("192.0.2.30")).getByRole("button", { name: "Actions for 192.0.2.30" }));
    const menu = await screen.findByTestId("row-menu");
    expect(within(menu).getAllByRole("menuitem").map((m) => m.dataset.item)).toEqual(["open", "move", "reserve", "delete"]);
  });

  it("shows the addresses without the reserve item when the DHCP scopes cannot be read", async () => {
    server.use(http.get("/api/v1/dhcp/scopes", () => HttpResponse.json({ type: "about:blank", status: 500, code: "sys.internal", title: "Internal Server Error", params: {} }, { status: 500 })));
    await openNetwork("192.0.2.0/24");
    fireEvent.click(within(rowOf("192.0.2.30")).getByRole("button", { name: "Actions for 192.0.2.30" }));
    const menu = await screen.findByTestId("row-menu");
    expect(within(menu).getAllByRole("menuitem").map((m) => m.dataset.item)).toEqual(["open", "move", "delete"]);
  });

  describe("exporting the selection as CSV", () => {
    let capture: ReturnType<typeof captureDownloads>;

    beforeEach(() => {
      capture = captureDownloads();
    });

    afterEach(() => {
      capture.restore();
    });

    it("saves the selected addresses in a file named after the prefix", async () => {
      await openNetwork("192.0.2.0/24");
      selectRows("192.0.2.41", "192.0.2.1");
      fireEvent.click(await screen.findByTestId("action-export"));
      expect(capture.downloads).toEqual(["addresses-192.0.2.0_24.csv"]);
      const blob = capture.blobs[0] as Blob;
      expect(blob.type).toBe("text/csv;charset=utf-8");
      const bytes = await bytesOf(blob);
      expect([...bytes.slice(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
      expect(new TextDecoder().decode(bytes.slice(3)).split("\r\n")).toEqual([
        "address,vrf,status,dns_name,host,interface,mac,duid,description,tags",
        "192.0.2.1,default,active,gw.example.test,gw,eth0,00:00:5e:00:53:01,,,",
        "192.0.2.41,default,active,thermostat-1.example.test,thermostat-1,eth0,00:00:5e:00:53:29,,,",
        "",
      ]);
    });

    it("names an IPv6 prefix without colons and slashes in the file name", async () => {
      await openNetwork("2001:db8:0:10::/64");
      await waitFor(() => expect(addressRows().map((r) => r.dataset.key)).toEqual(["2001:db8:0:10::1"]));
      selectRows("2001:db8:0:10::1");
      fireEvent.click(await screen.findByTestId("action-export"));
      expect(capture.downloads).toEqual(["addresses-2001_db8_0_10___64.csv"]);
    });
  });
});

// ---------------------------------------------------------------------------------
// Accessibility

describe("accessibility of the networks page", () => {
  it("passes axe with a network selected", async () => {
    const { pane } = await openNetwork("192.0.2.0/24");
    await treeLoaded();
    await waitFor(() => expect(within(pane).getByTestId("usage-meter")).toBeTruthy());
    expect(await axeViolations(screen.getByTestId("page-ipam"))).toEqual([]);
  });

  it("passes axe with rows selected", async () => {
    await openNetwork("192.0.2.0/24");
    await treeLoaded();
    selectRows("192.0.2.41");
    await screen.findByTestId("action-move");
    expect(await axeViolations(screen.getByTestId("page-ipam"))).toEqual([]);
  });

  it("passes axe with a supernet selected", async () => {
    renderIpam(paths.prefix("203.0.113.0/24"));
    await paneOf("203.0.113.0/24");
    await treeLoaded();
    const grid = await screen.findByTestId("grid-prefix-children");
    await waitFor(() => expect(within(grid).getAllByTestId("row")).toHaveLength(3));
    expect(await axeViolations(screen.getByTestId("page-ipam"))).toEqual([]);
  });

  it("passes axe on the overview", async () => {
    renderIpam();
    await treeLoaded();
    const grid = await screen.findByTestId("grid-vrf-prefixes");
    await waitFor(() => expect(within(grid).getAllByTestId("row")).toHaveLength(DEFAULT_TREE.length));
    expect(await axeViolations(screen.getByTestId("page-ipam"))).toEqual([]);
  });
});
