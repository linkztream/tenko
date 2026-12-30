// What a list says of rows that cannot be read, and of rows whose events have stopped coming: an empty one is not
// said to be empty, it says that it may be old, and it is read once more when the stream is back. One list reads
// its rows page by page (grid/source.ts), the other all at once (api/live.ts). The pages of the networks and of a
// host show one read in several places, and say it once.
import { allWell, answer, hold, jobs, networks, openStart, ownThePage, pass, problem, reads, ROUTE, sent, stream } from "../app/testing/live";
import { fireEvent, screen, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { events } from "../api/events";
import { db } from "../api/mock/db";
import { IPAM_IDS, ipamState } from "../api/mock/ipam/api";
import { seedRows } from "../api/mock/ipam-reconcile-model";
import { server } from "../api/mock/node";
import { paths } from "../app/paths";
import { renderRoute } from "../app/testing/render";
import { scrollGridTo } from "../audit/testkit";
import { signInAlex } from "../auth/account/testkit";
import HostView from "../hosts/HostView";
import AddressesView from "../ipam/address/AddressesView";
import IpamView from "../ipam/IpamView";
import ReconcileView from "../ipam/reconcile/ReconcileView";
import { chooseVrf } from "../ipam/scope";
import SitesView from "../ipam/tenancy/SitesView";
import TagsView from "../ipam/tenancy/TagsView";

const OLD = "This list may be out of date: the page has had no live updates for over a minute.";

/** No site and no tag. */
function nothing() {
  // An hour passes in these tests.
  db.settings.session.idle_secs = 12 * 3600;
  ipamState().data.site.clear();
}
const noTags = () => server.use(http.get("*/api/v1/tags", () => HttpResponse.json({ items: [], next_cursor: null, revision: db.revision })));

describe("a list without rows", () => {
  ownThePage();

  const said = () => screen.queryByTestId("grid-empty")?.textContent ?? "";
  const count = () => screen.getByTestId("grid-count").textContent?.trim();

  it.each([
    // The page of the sites reads them twice: the rows, and all of them for the names of the parents.
    ["the sites", SitesView, ROUTE.sites, "No sites yet.", 2],
    ["the tags", TagsView, ROUTE.tags, "No object carries a tag yet.", 1],
  ] as const)("%s: a failed read says no zero and nothing calm, and Try again reads once", async (_, page, route, empty, asked) => {
    let over!: () => void;
    await openStart({ page, site: nothing, wire: () => (noTags(), (over = answer([route], problem(500, "sys.store.storage")))) });
    expect(screen.getByTestId("error-notice").textContent).not.toBe("");
    expect([said(), count()]).toEqual(["", ""]);
    over();
    const before = reads(route);
    fireEvent.click(within(screen.getByTestId("page-ipam-" + route.slice(1))).getByRole("button", { name: "Try again" }));
    await pass(1);
    expect(reads(route)).toBe(before + asked);
    expect(screen.queryByTestId("error-notice")).toBeNull();
    expect(said()).toContain(empty);
    expect(count()).toBe("0 rows");
  });

  it.each([
    ["the sites", SitesView, ROUTE.sites, "No sites yet."],
    ["the tags", TagsView, ROUTE.tags, "No object carries a tag yet."],
  ] as const)("%s: the event stream is away for an hour: the list says that it may be old, asks for nothing, and is read once when the stream is back", async (_, page, route, empty) => {
    await openStart({ page, site: nothing, wire: noTags });
    await pass(300);
    expect(said()).toContain(empty);
    const before = reads(route);
    stream.opensByItself(false);
    stream.drop();
    await pass(30);
    expect(said()).toContain(empty);
    await pass(35);
    expect([said(), count()]).toEqual(["", ""]);
    expect(screen.getByTestId("grid-old").textContent).toContain(OLD);
    vi.setSystemTime(Date.now() + 3600_000);
    await pass(60);
    expect(reads(route)).toBe(before);
    stream.opensByItself(true);
    stream.open();
    await pass(5);
    expect(reads(route)).toBe(before + 1);
    expect(screen.queryByTestId("grid-old")).toBeNull();
    expect(said()).toContain(empty);
    await pass(120);
    expect(reads(route)).toBe(before + 1);
  });

  it("Try again is believed for a minute while the stream is still away", async () => {
    await openStart({ page: SitesView, site: nothing });
    stream.opensByItself(false);
    stream.drop();
    await pass(65);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await pass(1);
    expect(said()).toContain("No sites yet.");
    await pass(65);
    expect(said()).toBe("");
    expect(screen.getByTestId("grid-old")).toBeTruthy();
  });
});

describe("a list with rows", () => {
  ownThePage();

  it("keeps them when they may be old, and says so", async () => {
    await openStart({ page: SitesView });
    const rows = () => screen.getAllByTestId("row").length;
    expect(rows()).toBe(3);
    stream.opensByItself(false);
    stream.drop();
    await pass(65);
    expect(rows()).toBe(3);
    expect(screen.getByTestId("grid-old")).toBeTruthy();
  });

  it("its next page makes them no younger: the list still says that it may be old, and is read when the stream is back", async () => {
    await openStart({
      page: AddressesView,
      site: () => {
        const { address } = ipamState().data;
        const [first] = [...address.values()].filter((a) => a.vrf === IPAM_IDS.vrf.default && !a.meta.deleted);
        address.clear();
        for (let i = 0; i < 450; i += 1) {
          const id = `0190d1c2-0000-7000-8000-${String(i).padStart(12, "0")}`;
          address.set(id, { ...first!, id, ip: `198.51.100.${i % 250}`, meta: { ...first!.meta } });
        }
      },
    });
    const list = screen.getByTestId("grid-addresses");
    const loaded = () => Number(within(list).getByRole("grid").getAttribute("aria-rowcount"));
    const count = () => screen.getByTestId("grid-count").textContent;
    expect(count()).toContain("200+");
    stream.opensByItself(false);
    stream.drop();
    await pass(65);
    expect(screen.getByTestId("grid-old")).toBeTruthy();
    scrollGridTo(list, 190 * 28);
    await pass(2);
    expect(count()).toContain("400+");
    expect(screen.getByTestId("grid-old")).toBeTruthy();
    const before = sent.filter((r) => r.path === "/addresses").length;
    stream.opensByItself(true);
    stream.open();
    await pass(5);
    expect(screen.queryByTestId("grid-old")).toBeNull();
    // One read, of the rows that were loaded.
    expect(sent.filter((r) => r.path === "/addresses").length).toBe(before + 1);
    expect(loaded()).not.toBe(0);
  });
});

describe("a list of several sources", () => {
  ownThePage();

  it("more rows of one of them make the others no younger", async () => {
    const [ghost] = seedRows({ vrf: IPAM_IDS.vrf.default, prefix: IPAM_IDS.prefix.lan, host: (name) => name, proposal: "" });
    const row = (n: number) => ({ ...ghost!, key: `192.0.2.${n}|ghost`, address: `192.0.2.${n}` });
    await openStart({
      page: ReconcileView,
      wire: () =>
        server.use(
          http.get("*/api/v1/ipam/reconcile", ({ request }) => {
            const { searchParams } = new URL(request.url);
            if (searchParams.get("kind") !== "ghost") return HttpResponse.json({ items: [], next_cursor: null, revision: db.revision });
            const next = searchParams.get("cursor");
            return HttpResponse.json({ items: [row(next ? 2 : 1)], next_cursor: next ? null : "next", revision: db.revision });
          }),
        ),
    });
    stream.opensByItself(false);
    stream.drop();
    await pass(65);
    expect(screen.getByTestId("grid-old")).toBeTruthy();
    fireEvent.click(screen.getByTestId("reconcile-more"));
    await pass(2);
    expect(screen.queryByTestId("reconcile-more")).toBeNull();
    expect(screen.getByTestId("grid-old")).toBeTruthy();
  });
});

/** The stream goes, and an hour passes. */
async function anHourWithoutEvents(): Promise<void> {
  stream.opensByItself(false);
  stream.drop();
  await pass(65);
  vi.setSystemTime(Date.now() + 3600_000);
  await pass(30);
}
const streamIsBack = async () => {
  stream.opensByItself(true);
  stream.open();
  await pass(5);
};
const pageOld = () => screen.queryByTestId("page-old");

describe("the networks page", () => {
  ownThePage();

  /** The zeros and the calm words that rest on the tree. */
  const calm = () => (screen.getByTestId("page-ipam").textContent ?? "").match(/no alarms|No prefixes in this VRF yet|Add a prefix|(?<!\d)0 (prefixes|rows)/g) ?? [];
  const facts = () => screen.getByTestId("vrf-overview").querySelector("h1 .sub")?.textContent;
  const empty = () => server.use(http.get("*/api/v1/prefixes/tree", () => HttpResponse.json({ nodes: [], revision: db.revision, vrf: IPAM_IDS.vrf.default })));

  it("the event stream is away for an hour: it does not say that there is no alarm, says that it may be old, and is read once when the stream is back", async () => {
    await openStart({ page: IpamView, site: () => void (db.settings.session.idle_secs = 12 * 3600) });
    expect(facts()).toBe("default, 1 prefix, no alarms");
    const before = reads(ROUTE.tree);
    await anHourWithoutEvents();
    expect(calm()).toEqual([]);
    expect(facts()).toBe("default");
    expect(pageOld()?.textContent).toBe("This page may be out of date: it has had no live updates for over a minute.");
    // What was read stays: the row of the tree and the one of the table.
    expect([screen.getAllByTestId("tree-node").length, screen.getAllByTestId("row").length]).toEqual([1, 1]);
    expect(reads(ROUTE.tree)).toBe(before);
    networks(250, "critical");
    await streamIsBack();
    expect(facts()).toBe("default, 1 prefix, 1 alarm");
    expect(pageOld()).toBeNull();
    expect(reads(ROUTE.tree)).toBe(before + 1);
    await pass(120);
    expect(reads(ROUTE.tree)).toBe(before + 1);
  });

  it("the page of a network: after an hour without events nothing says that there is nothing to look at, and the network is read again with the tree", async () => {
    await signInAlex({ prepare: () => (allWell(), void (db.settings.session.idle_secs = 12 * 3600)) });
    // The tree of the mock server, with every figure of a network.
    server.resetHandlers();
    events.start();
    renderRoute(IpamView, { url: paths.prefix("192.0.2.0/24"), path: "/ipam", routes: { "/ipam/prefixes/:network/:length": IpamView } });
    await pass(6);
    const page = () => screen.getByTestId("prefix-pane").textContent;
    expect(page()).toContain("Nothing to look at in this prefix.");
    const lan = ipamState().data.prefix.get(IPAM_IDS.prefix.lan)!;
    ipamState().data.prefix.set(lan.id, { ...lan, meta: { ...lan.meta, description: "changed unseen" } });
    const asked = () => sent.filter((r) => r.path === "/prefixes").length;
    const before = asked();
    await anHourWithoutEvents();
    expect(page()).not.toContain("Nothing to look at in this prefix.");
    expect(pageOld()).not.toBeNull();
    expect(asked()).toBe(before);
    await streamIsBack();
    expect(page()).toContain("Nothing to look at in this prefix.");
    expect(page()).toContain("changed unseen");
    expect(pageOld()).toBeNull();
    expect(asked()).toBe(before + 1);
  });

  it("Try again reads the tree while the stream is still away, and is believed for a minute", async () => {
    await openStart({ page: IpamView, wire: empty });
    stream.opensByItself(false);
    stream.drop();
    await pass(65);
    expect(calm()).toEqual([]);
    fireEvent.click(within(screen.getByTestId("ipam-tree")).getByRole("button", { name: "Try again" }));
    await pass(1);
    expect(calm()).toContain("no alarms");
    expect(pageOld()).toBeNull();
    await pass(65);
    expect(calm()).toEqual([]);
    expect(pageOld()).not.toBeNull();
  });

  it("another VRF is chosen: the figures of the one before are not said of it", async () => {
    await openStart({ page: IpamView });
    expect(facts()).toBe("default, 1 prefix, no alarms");
    const through = hold([ROUTE.tree]);
    chooseVrf(IPAM_IDS.vrf.isolated);
    await pass(1);
    expect(calm()).toEqual([]);
    expect(facts()).not.toMatch(/prefix/);
    through();
    await pass(1);
    expect(facts()).toMatch(/0 prefixes, no alarms$/);
    chooseVrf(null);
  });

  it("a later read of a tree without a network fails: the error stands alone, and Try again brings the words back", async () => {
    await openStart({ page: IpamView, wire: empty });
    expect(calm()).toHaveLength(6);
    const over = answer([ROUTE.tree], problem(500, "sys.store.storage"));
    stream.reset();
    await pass(1);
    expect(screen.getAllByTestId("error-notice")).toHaveLength(1);
    expect(calm()).toEqual([]);
    over();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await pass(1);
    expect(calm()).toHaveLength(6);
  });
});

describe("the page of a host", () => {
  ownThePage();

  /** What the page says when the host has nothing. */
  const NOTHING = [
    "No interfaces yet.",
    "0 rows",
    "No address is assigned to this host.",
    "No port scan has reached this host yet.",
    "No credentials are bound to this host.",
    "No jobs have changed this host yet.",
  ];
  const said = () => NOTHING.filter((words) => screen.getByTestId("page-host").textContent?.includes(words));

  it("the event stream is away for an hour: it says no none, says that it may be old, and is read once when the stream is back", async () => {
    await signInAlex({ prepare: () => (allWell(), void (db.settings.session.idle_secs = 12 * 3600)) });
    const made = await api.post("/api/v1/hosts", { body: { name: "bare.example.test", mode: "static" } });
    jobs();
    events.start();
    renderRoute(HostView, { url: paths.host("bare.example.test"), path: "/ipam/hosts/:fqdn" });
    await pass(6);
    expect(said()).toEqual(NOTHING);
    const interfaces = `/hosts/${made.item!.id}/interfaces`;
    const asked = () => ["/hosts", interfaces].map((path) => sent.filter((r) => r.path === path).length);
    const before = asked();
    await anHourWithoutEvents();
    expect(said()).toEqual([]);
    expect(pageOld()).not.toBeNull();
    expect(asked()).toEqual(before);
    await streamIsBack();
    expect(said()).toEqual(NOTHING);
    expect(pageOld()).toBeNull();
    expect(asked()).toEqual(before.map((n) => n + 1));
  });

  it("no host has the name: that is not said either after an hour without events, and Try again says it again", async () => {
    await signInAlex({ prepare: () => (allWell(), void (db.settings.session.idle_secs = 12 * 3600)) });
    events.start();
    renderRoute(HostView, { url: paths.host("no-such-host"), path: "/ipam/hosts/:fqdn" });
    await pass(6);
    const none = () => screen.queryByText("No host named no-such-host.");
    expect(none()).not.toBeNull();
    await anHourWithoutEvents();
    expect(none()).toBeNull();
    fireEvent.click(screen.getByTestId("host-retry"));
    await pass(1);
    expect(none()).not.toBeNull();
    expect(pageOld()).toBeNull();
  });
});
