// What the panels of the start page say when their answer failed, is missing or is old: the security events, the
// recent changes, the nodes, the figures of DNS and DHCP, and the networks right after IPAM was switched on.
import { answer, calm, hold, metric, openStart, ownThePage, pass, problem, reads, ROUTE, says, stream } from "../app/testing/live";
import { fireEvent, screen, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { appendAudit } from "../api/mock/audit-store";
import { db } from "../api/mock/db";
import { server } from "../api/mock/node";
import { alex } from "../auth/account/testkit";
import { setModulesForTest } from "../updates/modules";

const FAILS = problem(500, "sys.store.storage");
const NO_EVENT = "No sign-in or access was denied or failed in the last 24 hours.";
const NO_CHANGE = "No change by a person among the recent ones.";
const HOUR_MS = 3600_000;

const panel = (name: string) => screen.queryByTestId(`dashboard-${name}`);
const line = (name: string) => screen.queryByTestId(`dashboard-unread-${name}`);
const tryAgain = (name: string) => fireEvent.click(within(line(name)!).getByRole("button", { name: "Try again" }));

/** The start page under Hardened, over an audit log without a record. */
const hardened = (site?: () => void, wire?: () => void) =>
  openStart({
    site: () => {
      db.settings.profile = "hardened";
      site?.();
    },
    wire: () => {
      server.use(http.get("*/api/v1/audit", () => HttpResponse.json({ items: [], next_cursor: null, revision: db.revision })));
      wire?.();
    },
  });

describe("the security events and the recent changes", () => {
  ownThePage();

  it("a read that fails is said in one line with Try again, which reads once more", async () => {
    let over!: () => void;
    await hardened(undefined, () => (over = answer([ROUTE.audit], FAILS)));
    expect(line("security")?.textContent).toContain("The latest could not be read");
    expect(line("changes")).not.toBeNull();
    expect([says(NO_EVENT), says(NO_CHANGE)]).toEqual([false, false]);
    expect(panel("security")!.querySelector("[data-value]")).toBeNull();
    over();
    const before = reads(ROUTE.audit);
    tryAgain("security");
    tryAgain("changes");
    await pass(1);
    expect(reads(ROUTE.audit)).toBe(before + 3 + 1);
    expect([line("security"), line("changes")]).toEqual([null, null]);
    expect([says(NO_EVENT), says(NO_CHANGE)]).toEqual([true, true]);
  });

  it("an account without the right to the audit log has no security panel", async () => {
    await hardened(undefined, () => answer([ROUTE.audit], problem(403, "auth.forbidden")));
    expect(panel("security")).toBeNull();
    expect([line("security"), line("changes")]).toEqual([null, null]);
    expect(says(NO_CHANGE)).toBe(false);
  });

  it("a later read that fails keeps the changes that were read, under the line", async () => {
    await openStart({ site: () => (db.settings.profile = "lab") });
    const shown = () => within(panel("audit")!).getAllByTestId("dashboard-change").length;
    const before = shown();
    expect(before).toBeGreaterThan(0);
    answer([ROUTE.audit], FAILS);
    stream.reset();
    await pass(1);
    expect(line("changes")).not.toBeNull();
    expect(shown()).toBe(before);
  });

  it("an account that reads a part of the log is not told that nothing happened", async () => {
    await hardened(() => (alex().roles = ["auditor"]));
    expect(panel("security")).not.toBeNull();
    expect([says(NO_EVENT), says(NO_CHANGE), says("0 by people")]).toEqual([false, false, false]);
    expect(panel("security")!.querySelector("[data-value='0']")).toBeNull();
  });

  it("the event stream is away for an hour: no calm text a minute later, no read of its own, and one read when it is back", async () => {
    await hardened(() => (db.settings.session.idle_secs = 12 * 3600));
    await pass(300);
    // Three requests of the security panel and one of the changes: the stream was up all the time.
    expect(reads(ROUTE.audit)).toBe(3 + 1);
    expect([says(NO_EVENT), says(NO_CHANGE)]).toEqual([true, true]);
    stream.opensByItself(false);
    stream.drop();
    await pass(30);
    expect([says(NO_EVENT), says(NO_CHANGE)]).toEqual([true, true]);
    await pass(35);
    expect([says(NO_EVENT), says(NO_CHANGE)]).toEqual([false, false]);
    expect(line("security")).not.toBeNull();
    expect(line("changes")).not.toBeNull();
    vi.setSystemTime(Date.now() + HOUR_MS);
    await pass(60);
    expect(reads(ROUTE.audit)).toBe(3 + 1);
    stream.opensByItself(true);
    stream.open();
    await pass(5);
    expect(reads(ROUTE.audit)).toBe(2 * (3 + 1));
    expect([says(NO_EVENT), says(NO_CHANGE)]).toEqual([true, true]);
    expect([line("security"), line("changes")]).toEqual([null, null]);
    // The page goes on with its events.
    await pass(120);
    expect(reads(ROUTE.audit)).toBe(2 * (3 + 1));
  });

  it("an event has each read once, and a short break of the stream none", async () => {
    await openStart({ site: () => (db.settings.profile = "hardened") });
    const before = reads(ROUTE.audit);
    stream.drop();
    await pass(10);
    expect(reads(ROUTE.audit)).toBe(before);
    appendAudit({ action: "auth.login", outcome: { kind: "denied" } } as never);
    stream.event("audit");
    await pass(3);
    expect(reads(ROUTE.audit)).toBe(before + 3 + 1);
  });
});

describe("the nodes of the system panel", () => {
  ownThePage();

  const nodes = () => screen.queryByTestId("dashboard-nodes");
  let connected = 0;
  /** The start page of a cluster with two nodes, `now` of them connected. */
  async function openCluster(now: number) {
    connected = now;
    await openStart();
    const own = await api.get("/api/v1/system/status");
    server.use(http.get("*/api/v1/system/status", () => HttpResponse.json({ ...own, cluster: { connected, listening: [], majors: [1], mismatched: 0, nodes: 2, versions: {} } })));
    stream.event("system");
    await pass(1);
    expect(nodes()?.dataset.value).toBe(String(now));
  }

  it("a status that cannot be read is not \"No cluster port\", and Try again reads it", async () => {
    await openCluster(1);
    const over = answer([ROUTE.status], FAILS);
    await pass(45);
    expect(nodes()?.dataset.value).toBeUndefined();
    expect(nodes()?.textContent).not.toContain("No cluster port");
    expect(nodes()?.textContent).not.toContain("every node shares a protocol");
    over();
    tryAgain("system");
    await pass(1);
    expect(nodes()?.dataset.value).toBe("1");
    expect(line("system")).toBeNull();
  });

  it("a node that left while the event stream was away shows at the next sweep", async () => {
    await openCluster(2);
    stream.opensByItself(false);
    stream.drop();
    connected = 1;
    await pass(45);
    expect(nodes()?.dataset.value).toBe("1");
  });

  it("an event of the cluster has the status read once", async () => {
    await openCluster(1);
    connected = 2;
    const before = reads(ROUTE.status);
    stream.event("cluster");
    stream.event("cluster");
    await pass(2);
    expect(nodes()?.dataset.value).toBe("2");
    expect(reads(ROUTE.status)).toBe(before + 1);
  });
});

describe("the figures of the metrics stream", () => {
  ownThePage();

  it("without a sample for over a minute the panels say so and no figure, and the figures come back with the next one", async () => {
    await openStart({ site: () => (db.settings.profile = "lab") });
    // The nodes come with the status, not with the samples.
    const figures = () => document.querySelectorAll(":is([data-testid='dashboard-dns'], [data-testid='dashboard-dhcp'], [data-testid='dashboard-system']) [data-value]:not([data-testid='dashboard-nodes'])").length;
    expect(figures()).toBeGreaterThan(8);
    expect(says("SERVFAIL")).toBe(true);
    await pass(65);
    expect(figures()).toBe(0);
    expect(says("SERVFAIL")).toBe(false);
    for (const id of ["dashboard-dns-silent", "dashboard-dhcp-silent"]) expect(screen.getByTestId(id).textContent).toBe("No new figures for over a minute. They return by themselves.");
    // The panels are still there: the roles run as far as anybody knows.
    expect(screen.getByTestId("hidden-line").textContent).not.toContain("DNS");
    stream.sample();
    await pass(1);
    expect(figures()).toBeGreaterThan(8);
    expect(screen.queryByTestId("dashboard-dns-silent")).toBeNull();
  });
});

describe("the networks right after the IPAM module was switched on", () => {
  ownThePage();

  it("no zero is said before the prefix trees have answered, and nobody is asked while the module is off", async () => {
    setModulesForTest(["dns"]);
    server.use(http.get("*/api/v1/system/modules", () => HttpResponse.json({ running: ["dns"], configured: ["dns"], pinned: false, restart: "none" })));
    try {
      await openStart();
      expect(metric("v4")).toBeNull();
      await pass(60);
      expect(reads(ROUTE.tree)).toBe(0);
      const release = hold([ROUTE.tree]);
      setModulesForTest(["ipam", "dns"]);
      await pass(2);
      expect(screen.queryByTestId("dashboard-health-v4")).not.toBeNull();
      expect(calm()).not.toContain("No prefix over its threshold");
      expect([metric("v4"), metric("v6"), metric("alarms")]).toEqual([null, null, null]);
      expect(says("All 0 prefixes")).toBe(false);
      release();
      await pass(1);
      // Two VRFs, read once.
      expect(reads(ROUTE.tree)).toBe(2);
      expect(metric("v4")).toBe("120");
    } finally {
      setModulesForTest(null);
    }
  });
});
