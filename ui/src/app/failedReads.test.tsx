// One failed read on each page that takes names from a list beside its own: the error stands there with "Try again",
// the page says no zero and nothing calm that no answer gave, and it is whole after one good read.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { http, HttpResponse } from "msw";
import type { JSX } from "solid-js";
import { DNS_IDS } from "../api/mock/dns-model";
import { recordEvent } from "../api/mock/db";
import { IPAM_IDS } from "../api/mock/ipam/api";
import { failing, server } from "../api/mock/node";
import { dnsState, dnsViewsState } from "../api/mock/routes-dns";
import AuditPage from "../audit/AuditPage";
import { bridgeMockEvents } from "../audit/testkit";
import { signInAlex } from "../auth/account/testkit";
import { setSessionForTest } from "../auth/session";
import ClassesPage from "../dhcp/classes/ClassesPage";
import FiltersPage from "../dhcp/filters/FiltersPage";
import PoliciesPage from "../dhcp/policies/PoliciesPage";
import ScopesPage from "../dhcp/ScopesPage";
import SharedNetworksPage from "../dhcp/SharedNetworksPage";
import CachePage from "../dns/cache/CachePage";
import LogPage from "../dns/log/LogPage";
import ViewsPage from "../dns/views/ViewsPage";
import ZonePage from "../dns/ZonePage";
import { ReleaseZoneDialog } from "../dns/ZoneFlip";
import ZonesPage from "../dns/ZonesPage";
import { DecisionPanel } from "../discovery/FindingPanel";
import { HostForm } from "../hosts/HostForm";
import IpamView from "../ipam/IpamView";
import ReconcileView from "../ipam/reconcile/ReconcileView";
import { chooseVrf } from "../ipam/scope";
import SitesView from "../ipam/tenancy/SitesView";
import TenancyView from "../ipam/tenancy/TenancyView";
import VlansView from "../ipam/tenancy/VlansView";
import { applied, recordWrites } from "../ipam/testkit";
import { NameAuthority } from "../settings/reconciler/NameAuthority";
import { BugReportDialog } from "../shell/BugReport";
import { paths } from "./paths";
import { renderRoute } from "./testing/render";

let stopBridge: (() => void) | undefined;

beforeEach(async () => {
  chooseVrf(null);
  await signInAlex();
});

afterEach(() => {
  stopBridge?.();
  stopBridge = undefined;
  chooseVrf(null);
  setSessionForTest(null);
});

const grid = (id: string) => screen.findByTestId(`grid-${id}`);
const rows = (within_: HTMLElement) => within(within_).queryAllByTestId("row");
const tryAgain = (where: HTMLElement) => fireEvent.click(within(where).getByRole("button", { name: "Try again" }));
/** The one error of the page, which leaves with the good read. */
const error = () => screen.findByTestId("error-notice");
const recovered = () => waitFor(() => expect(screen.queryByTestId("error-notice")).toBeNull());

describe("the networks, when the VLANs cannot be read", () => {
  const LAN = "192.0.2.0/24";
  const ipam = (url: string) => renderRoute(IpamView, { url, path: "/ipam", routes: { "/ipam/prefixes/:network/:length": IpamView } });

  /** The chip of VLAN 10 with its name; the network has the same word as its description. */
  const vlan10 = (where: HTMLElement) => where.querySelector("[data-vid='10']")?.textContent;

  it.each([
    ["the overview", paths.ipam(), "vrf-overview"],
    ["the page of a network", paths.prefix(LAN), "prefix-pane"],
  ])("%s stays, also while they are read again, and shows them after Try again", async (_, url, part) => {
    stopBridge = bridgeMockEvents();
    const vlans = failing("/api/v1/vlans");
    ipam(url);
    await screen.findByTestId(part);
    await error();
    // An event has them read once more, and that fails too.
    recordEvent("ipam", { objects: [{ kind: "vlan", id: IPAM_IDS.vlan.v10 }] });
    await waitFor(() => expect(vlans.asked()).toBe(2));
    await error();
    const shown = screen.getByTestId(part);
    expect(shown.textContent).not.toContain("No VLAN");
    vlans.over();
    tryAgain(screen.getByTestId("ipam-tree"));
    await recovered();
    expect(screen.getByTestId(part)).toBe(shown);
    await waitFor(() => expect(vlan10(shown)).toBe("10LAN"));
    expect(vlans.asked()).toBe(3);
  });

  it("the overview counts no prefix while the tree has no answer, and keeps the tree when a later read fails", async () => {
    stopBridge = bridgeMockEvents();
    const tree = failing("/api/v1/prefixes/tree");
    ipam(paths.ipam());
    await error();
    const overview = screen.getByTestId("vrf-overview");
    expect(overview.textContent).not.toMatch(/(?<!\d)0 (prefixes|rows|alarms)/);
    tree.over();
    tryAgain(screen.getByTestId("ipam-tree"));
    await waitFor(() => expect(screen.getAllByTestId("tree-node").length).toBeGreaterThan(0));
    const nodes = screen.getAllByTestId("tree-node").length;
    failing("/api/v1/prefixes/tree");
    recordEvent("ipam", { objects: [{ kind: "prefix", id: IPAM_IDS.prefix.lan }] });
    await error();
    expect(screen.getAllByTestId("tree-node")).toHaveLength(nodes);
  });

  it("names that were read stay when a later read of the VLANs fails", async () => {
    stopBridge = bridgeMockEvents();
    ipam(paths.prefix(LAN));
    const facts = await screen.findByTestId("prefix-facts");
    await waitFor(() => expect(vlan10(facts)).toBe("10LAN"));
    failing("/api/v1/vlans");
    recordEvent("ipam", { objects: [{ kind: "vlan", id: IPAM_IDS.vlan.v10 }] });
    await error();
    expect(vlan10(facts)).toBe("10LAN");
  });

  it("the page of a supernet counts nothing of a tree that was never read, and Try again gives the counts", async () => {
    const tree = failing("/api/v1/prefixes/tree");
    ipam(paths.prefix("203.0.113.0/24"));
    const table = await screen.findByTestId("children-table");
    await error();
    const counts = () => ["chip-no-vlan", "chip-no-description"].map((id) => within(screen.getByTestId(id)).queryByTestId("chip-count")?.textContent);
    expect(counts()).toEqual([undefined, undefined]);
    expect(table.textContent).not.toMatch(/(?<!\d)0 /);
    tree.over();
    tryAgain(screen.getByTestId("ipam-tree"));
    await waitFor(() => expect(rows(table)).toHaveLength(3));
    expect(counts()).toEqual(["1", "0"]);
  });

  it("the ranges of a network that cannot be read are not none", async () => {
    const ranges = failing("/api/v1/prefixes/:id/ranges");
    ipam(paths.prefix(LAN));
    fireEvent.click(await screen.findByRole("tab", { name: "Ranges" }));
    const list = await grid("prefix-ranges");
    await error();
    expect(list.textContent).not.toMatch(/No ranges|0 rows/);
    ranges.over();
    tryAgain(list);
    await recovered();
    await waitFor(() => expect(rows(list).length).toBeGreaterThan(0));
  });
});

describe("the collections of IPAM", () => {
  it("sites: the first read fails, and Try again gives the rows with their paths", async () => {
    const sites = failing("/api/v1/sites");
    renderRoute(SitesView, { url: paths.sites() });
    await error();
    const list = await grid("sites");
    expect(list.textContent).not.toMatch(/No sites|0 rows/);
    sites.over();
    tryAgain(list);
    await waitFor(() => expect(list.textContent).toContain("Home / Garage"));
    expect(screen.queryByTestId("error-notice")).toBeNull();
  });

  it("VLANs: the sites cannot be read, the form of a VLAN keeps the site that is stored, and Try again gives the names", async () => {
    const sites = failing("/api/v1/sites");
    renderRoute(VlansView, { url: "/ipam/vlans" });
    await error();
    const list = await grid("vlans");
    await waitFor(() => expect(rows(list)).toHaveLength(6));
    expect(list.textContent).not.toContain("Home");
    fireEvent.dblClick(rows(list)[0]!);
    const form = await screen.findByTestId("dialog-vlan-form");
    const site = within(form).getByLabelText<HTMLSelectElement>("Site");
    expect(site.value).toBe(IPAM_IDS.site.home);
    fireEvent.input(within(form).getByTestId("field-name"), { target: { value: "Changed" } });
    sites.over();
    tryAgain(list);
    await waitFor(() => expect(list.textContent).toContain("Home"));
    expect([site.value, site.selectedOptions[0]?.textContent]).toEqual([IPAM_IDS.site.home, "Home"]);
    expect(within(form).getByTestId<HTMLInputElement>("field-name").value).toBe("Changed");
  });

  it("tenants and VRFs: the first read of the tenants fails, and Try again gives both lists their names", async () => {
    const tenants = failing("/api/v1/tenants");
    renderRoute(TenancyView, { url: "/ipam/tenants" });
    const vrfs = await grid("vrfs");
    await waitFor(() => expect(rows(vrfs)).toHaveLength(2));
    await waitFor(() => expect(screen.getAllByTestId("error-notice")).toHaveLength(2));
    const list = await grid("tenants");
    expect(list.textContent).not.toMatch(/No tenants|0 rows/);
    tenants.over();
    tryAgain(vrfs);
    await waitFor(() => expect(vrfs.textContent).toContain("Workshop"));
    tryAgain(list);
    await waitFor(() => expect(rows(list)).toHaveLength(2));
    expect(screen.queryByTestId("error-notice")).toBeNull();
  });
});

describe("the counts of a header", () => {
  it("the audit log does not say 0 records beside the error", async () => {
    const audit = failing("/api/v1/audit");
    renderRoute(AuditPage, { url: "/audit" });
    const list = await grid("audit");
    await within(list).findByTestId("error-notice");
    expect(screen.getByTestId("page-audit").textContent).not.toMatch(/(?<!\d)0 (records|rows)/);
    audit.over();
    tryAgain(list);
    await waitFor(() => expect(screen.getByTestId("page-sub").textContent).toMatch(/^[1-9]\d* records/));
  });

  it("the reconciliation view says no 0 and not that nothing was found while a kind or the findings cannot be read", async () => {
    let down: "orphan" | "findings" | "" = "orphan";
    const refuse = () => HttpResponse.json({ status: 500, code: "sys.store.storage", title: "", detail: "" }, { status: 500 });
    server.use(
      http.get("/api/v1/ipam/reconcile", ({ request }) =>
        down && new URL(request.url).searchParams.get("kind") === down ? refuse() : HttpResponse.json({ items: [], next_cursor: null, revision: 1 }),
      ),
      http.get("/api/v1/findings", () => (down === "findings" ? refuse() : undefined)),
    );
    const view = renderRoute(ReconcileView, { url: "/ipam/reconcile" });
    const facts = () => screen.getByTestId("reconcile-facts").textContent;
    await screen.findByTestId("reconcile-error-orphan");
    expect(facts()).toBe("All networks");
    expect(view.container.textContent).not.toMatch(/Nothing found|0 rows/);
    down = "findings";
    fireEvent.click(screen.getByTestId("reconcile-retry"));
    expect((await screen.findByTestId("reconcile-empty")).textContent).toBe("Nothing found.");
    view.unmount();
    renderRoute(ReconcileView, { url: "/ipam/reconcile" });
    const findings = await screen.findByTestId("reconcile-error-findings");
    expect(facts()).toBe("All networks");
    down = "";
    tryAgain(findings);
    await waitFor(() => expect(facts()).toBe("All networks · 0 to act on · 0 to review · 0 info"));
  });
});

describe("the DNS pages", () => {
  it.each(["/api/v1/dns/acls", "/api/v1/dns/zones"])("views: %s cannot be read, and Try again gives the names", async (path) => {
    dnsViewsState().views[0]!.recursion = DNS_IDS.acl.internal;
    const names = failing(path);
    renderRoute(ViewsPage, { url: "/dns/views" });
    const page = await screen.findByTestId("page-dns-views");
    const list = await grid("dns-views");
    await waitFor(() => expect(rows(list)).toHaveLength(2));
    await error();
    // A list whose name was not read is not a missing one.
    const lists = () => within(list).queryAllByTestId("view-recursion").map((e) => e.dataset.state);
    expect(lists()).toEqual(["unread", "default"]);
    names.over();
    tryAgain(page);
    await recovered();
    await waitFor(() => expect(list.textContent).toContain("example.test: internal"));
    expect(lists()).toEqual(["list", "default"]);
    expect(names.asked()).toBe(2);
  });

  it("views: those that were read stay under the error of a later read", async () => {
    stopBridge = bridgeMockEvents();
    renderRoute(ViewsPage, { url: "/dns/views" });
    const list = await grid("dns-views");
    await waitFor(() => expect(rows(list)).toHaveLength(2));
    failing("/api/v1/dns/views");
    recordEvent("dns", { objects: [] });
    await within(list).findByTestId("error-notice");
    expect(rows(list)).toHaveLength(2);
  });

  it("views: the dialog of a view shows the zones and the list that are stored while their names cannot be read", async () => {
    failing("/api/v1/dns/zones");
    renderRoute(ViewsPage, { url: "/dns/views" });
    const list = await grid("dns-views");
    await waitFor(() => expect(rows(list)).toHaveLength(2));
    await error();
    fireEvent.dblClick(rows(list)[0]!);
    const dialog = await screen.findByTestId("dialog-view-form");
    expect(dialog.textContent).not.toContain("There are no zones yet.");
    expect(within(dialog).getByTestId<HTMLSelectElement>("field-scope-zone").value).toBe(DNS_IDS.zone.example);
    expect(within(dialog).getByTestId<HTMLSelectElement>("field-scope-scope").value).toBe("internal");
  });

  const settings = async () => {
    renderRoute(ZonePage, { url: `/dns/zones/${DNS_IDS.zone.example}/settings`, path: "/dns/zones/:id/:tab?" });
    return screen.findByTestId("zone-settings");
  };

  it("the settings of a zone: the access lists cannot be read, and Try again gives the names and keeps what is typed", async () => {
    const zone = dnsState().zones.find((z) => z.id === DNS_IDS.zone.example)!;
    zone.transfer = { ...zone.transfer, allow: [DNS_IDS.acl.peers] } as typeof zone.transfer;
    const lists = failing("/api/v1/dns/acls");
    const form = await settings();
    const section = await within(form).findByTestId("transfer-allow-list");
    await within(section).findByTestId("error-notice");
    fireEvent.input(within(form).getByTestId("field-description"), { target: { value: "typed" } });
    lists.over();
    tryAgain(section);
    await waitFor(() => expect(within(section).getByTestId("transfer-allow").textContent).toBe("transfer-peers"));
    expect(within(section).queryByTestId("error-notice")).toBeNull();
    expect(within(form).getByTestId<HTMLInputElement>("field-description").value).toBe("typed");
  });

  it("the settings of a zone: the name servers cannot be read, the rest can be saved without them, and Try again gives them", async () => {
    const records = failing("/api/v1/dns/zones/:id/records");
    const form = await settings();
    await within(form).findByTestId("zone-ns-retry");
    const writes = recordWrites();
    fireEvent.input(within(form).getByTestId("field-description"), { target: { value: "typed" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    expect(await screen.findByText("Settings of example.test saved")).toBeTruthy();
    expect(applied(writes()).map((w) => w.method)).toEqual(["PATCH"]);
    records.over();
    fireEvent.click(within(form).getByTestId("zone-ns-retry"));
    await waitFor(() => expect(within(form).getByTestId<HTMLInputElement>("field-name_servers").value).not.toBe(""));
  });
});

describe("the node of the query log and of the cache", () => {
  it.each([
    ["the query log", LogPage, "/dns/log", "dns-log-no-node"],
    ["the cache", CachePage, "/dns/cache", "dns-cache-no-node"],
  ])("%s: the page says that the nodes could not be read, and not that there is none", async (_, page, url, none) => {
    failing("/api/v1/system/status");
    renderRoute(page, { url });
    await error();
    expect(screen.queryByTestId(none)).toBeNull();
  });
});

describe("a dialog that takes its choices from a list", () => {
  it("a new DHCP scope: the networks cannot be read, which is not that each has a scope, and Try again gives them", async () => {
    renderRoute(ScopesPage, { url: "/dhcp", path: "/dhcp" });
    await waitFor(async () => expect(rows(await grid("dhcp-scopes")).length).toBeGreaterThan(0));
    const networks = failing("/api/v1/prefixes");
    fireEvent.click(screen.getByTestId("dhcp-scope-create"));
    const dialog = await screen.findByTestId("dialog-scope-form");
    await within(dialog).findByTestId("error-notice");
    expect(within(dialog).queryByTestId("scope-no-networks")).toBeNull();
    fireEvent.input(within(dialog).getByTestId("field-description"), { target: { value: "typed" } });
    networks.over();
    tryAgain(dialog);
    const prefix = within(dialog).getByTestId<HTMLSelectElement>("field-prefix");
    await waitFor(() => expect(prefix.options.length).toBeGreaterThan(2));
    expect(within(dialog).queryByTestId("error-notice")).toBeNull();
    expect(within(dialog).getByTestId<HTMLInputElement>("field-description").value).toBe("typed");
  });
});

describe("a dialog or a block that reads by itself", () => {
  const done = () => undefined;
  const zone = () => dnsState().zones.find((z) => z.kind === "primary")!;
  it.each<[string, string, "get" | "post", string, () => JSX.Element]>([
    ["the diagnostics of a bug report", "/api/v1/system/diagnostics", "get", "report-failed", () => <BugReportDialog onClose={done} />],
    ["a finding that is opened by its address", "/api/v1/findings/:id", "get", "error-notice", () => <DecisionPanel target={{ findingId: "reconcile:abc" }} names={new Map() as never} onClose={done} />],
    ["the names that a zone releases", "/api/v1/dns/zones/:id/release", "post", "error-notice", () => <ReleaseZoneDialog zone={zone()} onClose={done} onDone={done} />],
    ["the sites of the host form", "/api/v1/sites", "get", "error-notice", () => <HostForm onClose={done} onDone={done} />],
  ])("says that %s could not be read", async (_, path, method, notice, view) => {
    failing(path, method);
    renderRoute(view);
    expect(await screen.findByTestId(notice)).toBeTruthy();
  });

  it("the rules for names stay, with the error, when the sites cannot be read", async () => {
    failing("/api/v1/sites");
    renderRoute(NameAuthority);
    await error();
    expect(await screen.findByTestId("name-sites")).toBeTruthy();
  });
});

describe("a list whose later read fails", () => {
  it.each([
    ["dhcp-scopes", ScopesPage, "/dhcp/scopes", "dhcp"],
    ["dhcp-networks", SharedNetworksPage, "/dhcp/shared-networks", "dhcp"],
    ["dhcp-classes", ClassesPage, "/dhcp/classes", "dhcp"],
    ["dhcp-filters", FiltersPage, "/dhcp/filters", "dhcp"],
    ["dhcp-policies", PoliciesPage, "/dhcp/policies", "dhcp"],
    ["dns-zones", ZonesPage, "/dns/zones", "dns"],
  ] as const)("%s: keeps its rows beside the error, and Try again reads it", async (id, page, route, topic) => {
    stopBridge = bridgeMockEvents();
    renderRoute(page, { url: route, path: route });
    const list = await grid(id);
    await waitFor(() => expect(rows(list).length).toBeGreaterThan(0));
    const before = rows(list).map((r) => r.dataset.key);
    const read = failing(`/api/v1${route}`);
    recordEvent(topic, {});
    await within(list).findByTestId("error-notice");
    expect(rows(list).map((r) => r.dataset.key)).toEqual(before);
    read.over();
    tryAgain(list);
    await waitFor(() => expect(within(list).queryByTestId("error-notice")).toBeNull());
    expect(rows(list).map((r) => r.dataset.key)).toEqual(before);
  });
});
