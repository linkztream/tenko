// When an answer of the server may be believed (shell/known.ts), seen on the start page in the
// shell. One test per case of the design note, with its number; the time that passes in a test is
// the longest one that something false may stand. The beat of the sweep is drawn anew each time,
// so a test lets the longest one pass: 30 s to the next sweep and 15 s for its answer.
import { alarms, answer, calm, hold, jobs, metric, openStart, ownThePage, pass, problem, rail, reads, ROUTE, says, sent, statusBar, stream, strip } from "../app/testing/live";
import { HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { db } from "../api/mock/db";
import { mockFindingCounts } from "../api/mock/findings-store";
import { events } from "../api/events";
import { session } from "../auth/session";

/** The areas of the rail that count findings. */
const COUNTED = ["ipam", "dns", "dhcp", "discovery", "topology", "jobs", "connectors", "nodes", "settings"];
const unknown = (...but: string[]) => Object.fromEntries(COUNTED.filter((area) => !but.includes(area)).map((area) => [area, "–"]));

/** The one alarm of `alarms(1)`, on every surface that shows it. */
function theAlarmShows() {
  expect(strip()).toEqual(["dashboard-finding"]);
  expect(metric("findings")).toBe("1");
  expect(rail()).toEqual({ ipam: "1" });
  expect(statusBar()).toContain("1 act now");
}

describe("what is known", () => {
  ownThePage();

  it("K1: an alarm whose event is lost shows at the next sweep", async () => {
    await openStart();
    expect(calm()).toContain("All clear");
    alarms(1);
    await pass(45);
    theAlarmShows();
  });

  it("K2: an alarm between the first read and the first opening of the stream shows by the opening", async () => {
    stream.opensByItself(false);
    await openStart();
    expect(events.state()).toBe("connecting");
    expect(calm()).toContain("All clear");
    alarms(1);
    stream.open();
    // Before the first beat, which is 25 s after the page opened at the earliest.
    await pass(6);
    theAlarmShows();
  });

  it("K7: a page whose requests are never answered says nothing, and after 15 s that it does not know", async () => {
    await openStart({ wire: () => hold("all") });
    await pass(8);
    expect(calm()).toEqual([]);
    expect(rail()).toEqual({});
    expect(strip()).toEqual([]);
    expect(statusBar()).not.toContain("Findings unknown");
    await pass(3);
    expect(calm()).toEqual([]);
    expect(rail()).toEqual(unknown());
    expect(strip()).toEqual(["dashboard-unread"]);
    expect(statusBar()).toContain("Findings unknown");
  });

  it("K10: after a reset of the stream whose read of the jobs hangs, \"0 running\" goes", async () => {
    await openStart();
    expect(says("0 running")).toBe(true);
    hold([ROUTE.jobs]);
    stream.reset();
    await pass(30);
    expect(says("0 running")).toBe(false);
  });

  it.each([
    ["no event", 45],
    ["an event every 10 s", 60],
  ])("K13: a server restored from revision 500 to 450 with an alarm, %s: the alarm shows within %i s", async (events, seconds) => {
    await openStart({ site: () => (db.revision = 500) });
    db.revision = 450;
    alarms(1);
    const told = events === "no event" ? undefined : setInterval(() => stream.event("findings", { revision: "450" }), 10_000);
    await pass(seconds);
    clearInterval(told);
    theAlarmShows();
  });

  it("K15: two asks while a read runs become one more read, and no event ends the one that runs", async () => {
    await openStart();
    const before = reads(ROUTE.counts);
    const release = hold([ROUTE.counts]);
    for (const _ of [1, 2, 3]) {
      stream.event("findings", { revision: String(db.revision) });
      await pass(1);
      expect(reads(ROUTE.counts)).toBe(before + 1);
    }
    release();
    await pass(1);
    expect(reads(ROUTE.counts)).toBe(before + 2);
  });

  it("K16a: ten events in 200 ms become one read", async () => {
    await openStart();
    const before = [reads(ROUTE.counts), reads(ROUTE.rows)] as const;
    for (let i = 0; i < 10; i += 1) {
      stream.event("findings", { revision: String(db.revision) });
      await vi.advanceTimersByTimeAsync(20);
    }
    await pass(5);
    expect([reads(ROUTE.counts), reads(ROUTE.rows)]).toEqual([before[0] + 1, before[1] + 1]);
  });

  it("K16b: a job event every 100 ms does not keep the jobs from being read at each sweep", async () => {
    await openStart();
    expect(statusBar()).toContain("0 running");
    jobs("running");
    const storm = setInterval(() => stream.event("jobs"), 100);
    await pass(45);
    clearInterval(storm);
    expect(statusBar()).toContain("1 running");
  });

  it.each([
    ["503 of a server that is not ready", problem(503, "sys.not_ready")],
    ["no network", () => HttpResponse.error()],
  ])("K22a: %s: the zeros are unknown and the alarms stay", async (_, make) => {
    await openStart({ site: () => alarms(1) });
    theAlarmShows();
    answer("all", make);
    await pass(45);
    expect(calm()).toEqual([]);
    expect(strip()).toEqual(["dashboard-finding", "dashboard-unread"]);
    expect(rail()).toEqual({ ...unknown("ipam"), ipam: "1" });
    expect(statusBar()).toContain("1 act now");
    expect(statusBar()).toContain("Findings unknown");
  });

  it("K22b: counts with revision 0, of an index that has not loaded, are unknown", async () => {
    answer([ROUTE.counts], () => HttpResponse.json({ ...mockFindingCounts(), revision: 0 }));
    await openStart();
    expect(strip()).toEqual(["dashboard-unread"]);
    expect(metric("findings")).toBeNull();
    expect(rail()).toEqual(unknown());
    expect(says("Healthy")).toBe(false);
  });

  it("K22b: no rows with revision 0 are not \"All clear\"", async () => {
    answer([ROUTE.rows], () => HttpResponse.json({ items: [], next_cursor: null, revision: 0 }));
    await openStart();
    expect(strip()).toEqual(["dashboard-unread"]);
  });

  // Known, not solved: the page cannot tell a proxy's refusal with a code from Tenko's own.
  it("K24: a proxy's JSON refusal with a code takes a known alarm away, as Tenko's own does", async () => {
    await openStart({ site: () => alarms(1) });
    theAlarmShows();
    answer([ROUTE.counts, ROUTE.rows], problem(403, "access_denied"));
    stream.event("findings", { revision: String(db.revision) });
    await pass(1);
    expect(strip()).toEqual(["dashboard-not-shown"]);
    expect(rail()).toEqual({});
  });

  it("K27: a session that never compares equal costs one extra read a sweep, and no loop", async () => {
    let asked = 0;
    await openStart({
      wire: () => {
        const own = session()!;
        answer([ROUTE.session], () => HttpResponse.json({ ...own, absolute_expires_at: new Date(Date.parse(own.absolute_expires_at) + (asked += 1)).toISOString() }));
      },
    });
    const before = { session: reads(ROUTE.session), counts: reads(ROUTE.counts) };
    await pass(90);
    const sweeps = reads(ROUTE.session) - before.session;
    expect(sweeps).toBeGreaterThanOrEqual(3);
    expect(sweeps).toBeLessThanOrEqual(4);
    expect(reads(ROUTE.counts) - before.counts).toBe(2 * sweeps);
  });

  it.each([
    ["after hours of sleep", 3 * 3600, 1],
    ["after the clock was set back by hand", -3600, 45],
  ])("K29: %s nothing is known, and a sweep asks", async (_, jump, seconds) => {
    await openStart({ site: () => (db.settings.session.idle_secs = 12 * 3600) });
    expect(calm()).toContain("All clear");
    const before = { session: reads(ROUTE.session), counts: reads(ROUTE.counts), jobs: reads(ROUTE.jobs) };
    const release = hold("all");
    vi.setSystemTime(Date.now() + jump * 1000);
    await pass(seconds);
    expect(calm()).toEqual([]);
    expect(reads(ROUTE.session)).toBeGreaterThan(before.session);
    expect(reads(ROUTE.counts)).toBeGreaterThan(before.counts);
    expect(reads(ROUTE.jobs)).toBeGreaterThan(before.jobs);
    release();
    await pass(45);
    expect(calm()).toContain("All clear");
    expect(calm()).toContain("0 running");
  });

  // What the cases above do not tell apart: a rule of the module that no numbered case holds alone.

  it("a clock set back by hand counts as time: at the next tick nothing is known and a sweep has asked", async () => {
    await openStart();
    const before = reads(ROUTE.counts);
    hold("all");
    vi.setSystemTime(Date.now() - 3600_000);
    await pass(1);
    expect(calm()).toEqual([]);
    expect(reads(ROUTE.counts)).toBe(before + 1);
  });

  it("the late answer of a read that is over says nothing while the next read runs", async () => {
    await openStart();
    const release = hold([ROUTE.counts], { deaf: true });
    const before = reads(ROUTE.counts);
    stream.event("findings", { revision: String(db.revision) });
    await pass(1);
    expect(reads(ROUTE.counts)).toBe(before + 1);
    // Who asks now shares the next read, and that one gets an error.
    answer([ROUTE.counts], problem(500, "sys.store.storage"));
    stream.event("findings", { revision: String(db.revision) });
    await pass(15);
    expect(reads(ROUTE.counts)).toBe(before + 2);
    expect(statusBar()).toContain("Findings unknown");
    // The good answer of the first read arrives before the error of the second.
    release();
    await pass(0);
    expect(statusBar()).toContain("Findings unknown");
  });

  it("a reset of the stream has everything that follows it read at once", async () => {
    await openStart();
    const followed = [ROUTE.counts, ROUTE.rows, ROUTE.jobs, ROUTE.connectors, ROUTE.tree];
    const before = followed.map(reads);
    stream.reset();
    await pass(1);
    // Two VRFs, so two trees.
    expect(followed.map(reads)).toEqual(before.map((n, i) => n + (followed[i] === ROUTE.tree ? 2 : 1)));
  });

  it("the beat is 25 to 30 s and drawn anew for each sweep, so that two pages in step drift apart (KR20)", async () => {
    await openStart();
    await pass(30);
    const from = sent.length;
    await pass(240);
    const times = sent.slice(from).filter((r) => r.path === ROUTE.session).map((r) => r.at);
    const beats = times.slice(1).map((at, i) => at - times[i]!);
    expect(beats.length).toBeGreaterThanOrEqual(6);
    for (const beat of beats) {
      expect(beat).toBeGreaterThanOrEqual(25_000);
      expect(beat).toBeLessThanOrEqual(30_000);
    }
    expect(new Set(beats).size).toBeGreaterThan(1);
  });
});
