// The whole application over minutes: what the page says when the session, the rights of the
// account or the server change behind it (shell/known.ts). One test per case of the design note,
// with its number, as in known.test.tsx.
import { alarms, allWell, answer, calm, dot, hold, jobs, metric, networks, ownThePage, pass, passUntil, problem, rail, reads, ROUTE, says, sent, statusBar, stream, strip, webPage } from "../app/testing/live";
import { fireEvent, screen } from "@solidjs/testing-library";
import { HttpResponse } from "msw";
import { createEffect, createRoot } from "solid-js";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { events } from "../api/events";
import { db, findUserByName } from "../api/mock/db";
import { jobStore, summarizeJob } from "../api/mock/job-store";
import { banner } from "../api/mock/profiles";
import { renderApp } from "../app/testing/app";
import { preloadPages } from "../app/testing/preload";
import { alex } from "../auth/account/testkit";
import { authState, establish, session, updateBanner, updateUserLanguage } from "../auth/session";
import { t } from "../i18n";
import { pageActions } from "../updates/restart";

beforeAll(async () => {
  await preloadPages(["/", "/signin"]);
}, 60_000);

/** The start page of the whole application, six seconds after it opened; `site` changes the state of the server before that. */
async function openApp(site?: () => void) {
  const app = await renderApp("/", {
    prepare: () => {
      allWell();
      site?.();
    },
  });
  await pass(6);
  return app;
}

/** Lets time pass to the next sweep: the status is read in it, and only the sweep reads it. */
async function nextSweep() {
  const before = reads(ROUTE.status);
  await passUntil(() => reads(ROUTE.status) > before, 30, "a sweep reads the status");
}

/** The session as the server has it now. */
const theSession = () => api.get("/api/v1/auth/session");
const ownSession = () => db.sessions.find((s) => s.id === db.currentSessionId)!;

describe("the session of an open page", () => {
  ownThePage();

  it("S5: another user id loads the page again, once, and is not stored", async () => {
    const reload = vi.spyOn(pageActions, "reload").mockImplementation(() => undefined);
    await openApp();
    ownSession().user_id = findUserByName("sam")!.id;
    await passUntil(() => reload.mock.calls.length > 0, 45, "the page loads again");
    await pass(1);
    expect(reload).toHaveBeenCalledTimes(1);
    expect(session()?.user.id).toBe(alex().id);
  });

  it("S6b: only the session fails: no zero is known, a number above zero stays, and the dot of the node is not red (KR18)", async () => {
    await openApp(() => jobs("running", "running"));
    const well = answer([ROUTE.session], problem(429, "sys.rate_limited"));
    await pass(45);
    expect(calm()).toEqual([]);
    expect(statusBar()).toContain("2 running");
    expect(metric("jobs")).toBe("2");
    expect(dot()).toBe("live");
    expect(new Set(Object.values(rail()))).toEqual(new Set(["–"]));
    expect(statusBar()).toContain("Findings unknown");
    // "Try again" reads the session too: it is what failed. The next beat is 25 s away then.
    await nextSweep();
    well();
    const before = reads(ROUTE.session);
    fireEvent.click(screen.getByTestId("status-findings-unknown").querySelector("button")!);
    await pass(1);
    expect(reads(ROUTE.session)).toBe(before + 1);
    expect(statusBar()).not.toContain("Findings unknown");
  });

  it("S12: an account that reads a part has no jobs item, and \"0 running\" with the full account and its second factor", async () => {
    await openApp(() => (alex().roles = ["auditor"]));
    expect(statusBar()).not.toMatch(/\d+ (running|waiting)/);
    alex().roles = ["admin"];
    ownSession().strength = "password";
    await establish(await theSession());
    expect(session()?.flags.mfa_enrollment_required).toBe(true);
    await pass(1);
    expect(statusBar()).not.toMatch(/\d+ (running|waiting)/);
    ownSession().strength = "passkey";
    await establish(await theSession());
    await pass(1);
    expect(statusBar()).toContain("0 running");
  });

  it("S25a: a sign-out while the session is read stays a sign-out", async () => {
    const app = await openApp();
    const states: string[] = [];
    const over = createRoot((dispose) => {
      createEffect(() => void states.push(authState()));
      return dispose;
    });
    const release = hold([ROUTE.session], { deaf: true });
    const before = reads(ROUTE.session);
    await passUntil(() => reads(ROUTE.session) > before, 30, "a sweep asks for the session");
    fireEvent.click(screen.getByTestId("account-menu"));
    await pass(0);
    fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
    await pass(1);
    expect(authState()).toBe("signed-out");
    release();
    await pass(1);
    over();
    // Not for a moment either: the server's next 401 would end it again.
    expect(states).toEqual(["signed-in", "signed-out"]);
    expect(session()).toBeNull();
    expect(app.location()).toMatch(/^\/signin/);
  });

  it("S25b: a banner that changed while the session is read stays", async () => {
    await openApp();
    const weak = t("shell.banner.weak_title");
    const release = hold([ROUTE.session], { deaf: true });
    const before = reads(ROUTE.session);
    await passUntil(() => reads(ROUTE.session) > before, 30, "a sweep asks for the session");
    db.settings.lockout = "off";
    updateBanner(banner(db.settings));
    expect(says(weak)).toBe(true);
    release();
    await pass(1);
    expect(says(weak)).toBe(true);
  });

  it("an answer about the session says nothing when the stored one was written since it was asked, though it brings something new (KR12)", async () => {
    await openApp();
    // Changed elsewhere before the page asks, and in the page while the answer is on its way.
    db.settings.lockout = "off";
    const release = hold([ROUTE.session], { deaf: true });
    const before = reads(ROUTE.session);
    await passUntil(() => reads(ROUTE.session) > before, 30, "a sweep asks for the session");
    updateUserLanguage("sv");
    release();
    await pass(1);
    expect(session()?.user.language).toBe("sv");
    expect(session()?.banner.weaker_than_home).toBe(false);
  });

  it("S28: a setting that is weakened elsewhere brings the banner", async () => {
    await openApp();
    const weak = t("shell.banner.weak_title");
    expect(says(weak)).toBe(false);
    db.settings.lockout = "off";
    await pass(45);
    expect(says(weak)).toBe(true);
  });

  it("does not say of a first password, or one an administrator set, that it stopped meeting the rules", async () => {
    await openApp(() => (alex().password_change_required = true));
    expect(says("An administrator set the one you have, or it no longer meets the rules.")).toBe(true);
    expect(says("Your password no longer meets the policy.")).toBe(false);
  });

  it("a password that is changed elsewhere starts the stopped stream again (KR22)", async () => {
    stream.opensByItself(false);
    await openApp(() => (alex().password_change_required = true));
    // A session that must change its password has no stream: refused before it opens, the page stops asking.
    stream.drop();
    await pass(1);
    expect(events.state()).toBe("idle");
    alex().password_change_required = false;
    stream.opensByItself(true);
    await pass(45);
    expect(events.state()).toBe("live");
  });
});

describe("a server that stops answering", () => {
  ownThePage();

  it("S6a: all requests hang: the zeros go, the dot of the node is red and the alarms stay", async () => {
    await openApp(() => alarms(1));
    expect(dot()).toBe("live");
    hold("all");
    await pass(45);
    expect(calm()).toEqual([]);
    expect(dot()).toBe("bad");
    expect(strip()).toEqual(["dashboard-finding", "dashboard-unread"]);
    expect(rail().ipam).toBe("1");
    expect(statusBar()).toContain("1 act now");
  });

  it("the facts of the node stay beside the red dot when only the status cannot be read", async () => {
    await openApp();
    const facts = () => screen.getByTestId("dashboard-facts").textContent;
    expect(facts()).toContain("store");
    const before = facts();
    answer([ROUTE.status], problem(500, "sys.store.storage"));
    await pass(45);
    expect(dot()).toBe("bad");
    expect(facts()).toBe(before);
  });

  it("S6c: a read of the counts that hangs and does not hear its abort is over after 15 s, and its late answer counts for nothing", async () => {
    await openApp();
    const release = hold([ROUTE.counts], { deaf: true });
    await passUntil(() => statusBar().includes("Findings unknown"), 45, "the counts are unknown");
    expect(says("All clear")).toBe(false);
    alarms(1);
    // The answers of before the alarm arrive now.
    release();
    await pass(0);
    expect(statusBar()).toContain("Findings unknown");
    await pass(45);
    expect(statusBar()).not.toContain("Findings unknown");
    expect(rail()).toEqual({ ipam: "1" });
  });

  it("S18b: only the jobs cannot be read: \"3 running\" goes, in the health row too", async () => {
    await openApp(() => jobs("running", "running", "running"));
    expect(statusBar()).toContain("3 running");
    expect(metric("jobs")).toBe("3");
    answer([ROUTE.jobs], problem(500, "sys.store.storage"));
    await pass(45);
    expect(statusBar()).not.toMatch(/\d+ (running|waiting)/);
    expect(metric("jobs")).toBeNull();
    expect(says("All clear")).toBe(true);
  });

  it.each([
    ["queued jobs", ["queued", "queued", "queued"]],
    ["one job that runs, one that waits, a queued one", ["queued", "running", "waiting"]],
  ] as const)("S21c: %s, and a further page: no number of the jobs that run or wait is said, a zero or another", async (_, states) => {
    answer([ROUTE.jobs], () => HttpResponse.json({ items: jobStore.jobs.map(summarizeJob), next_cursor: "more", revision: db.revision }));
    await openApp(() => jobs(...states));
    expect(statusBar()).not.toMatch(/\d+ (running|waiting)/);
    expect(says("\\d+ running")).toBe(false);
    expect(metric("jobs")).toBeNull();
  });

  const OF_COUNTS = ["Healthy", "0 waiting for you", "0 to act on", "0 to review", "0 info", "dashboard-health-findings"];

  it.each([
    ["the session", ROUTE.session, "every one"],
    ["the status", ROUTE.status, []],
    ["the counts", ROUTE.counts, ["All clear", ...OF_COUNTS]],
    ["the rows of the strip", ROUTE.rows, ["All clear"]],
    ["the jobs", ROUTE.jobs, ["0 running", "0 waiting(?! for you)", "dashboard-health-jobs"]],
    ["the connectors", ROUTE.connectors, ["2/2 healthy"]],
    ["the prefix trees", ROUTE.tree, ["No prefix over its threshold", "dashboard-health-v6", "dashboard-health-alarms"]],
  ] as const)("S22c: a web page with 200 in place of %s: its zeros go, the others and the stored session stay", async (_, route, gone) => {
    const app = await openApp();
    const [before, stored] = [calm(), session()];
    expect(before).toEqual(expect.arrayContaining(gone === "every one" ? OF_COUNTS : [...gone]));
    answer([route], webPage);
    await pass(45);
    expect(calm()).toEqual(gone === "every one" ? [] : before.filter((words) => !(gone as readonly string[]).includes(words)));
    expect(dot()).toBe(route === ROUTE.status ? "bad" : "live");
    expect(authState()).toBe("signed-in");
    expect(session()).toEqual(stored);
    expect(app.location()).toBe("/");
  });
});

describe("the sweep and the openings of the stream", () => {
  ownThePage();

  /** The connection breaks and opens again, within a second. */
  async function reopen() {
    const before = stream.connections();
    stream.drop();
    await pass(1);
    expect(stream.connections()).toBe(before + 1);
    expect(events.state()).toBe("live");
  }

  it("S26: three openings within 5 s of a sweep are one sweep, after the 5 s", async () => {
    await openApp();
    await nextSweep();
    const before = { counts: reads(ROUTE.counts), status: reads(ROUTE.status) };
    // Three seconds in all.
    for (const _ of [1, 2, 3]) await reopen();
    expect(reads(ROUTE.counts)).toBe(before.counts);
    // The next beat is 25 s after the sweep at the earliest.
    await pass(17);
    expect(reads(ROUTE.counts)).toBe(before.counts + 1);
    expect(reads(ROUTE.status)).toBe(before.status + 1);
  });

  it("S31: one opening is one read of the counts and no read of a prefix tree", async () => {
    await openApp();
    await nextSweep();
    await pass(6);
    const before = { counts: reads(ROUTE.counts), tree: reads(ROUTE.tree) };
    await reopen();
    await pass(6);
    expect(reads(ROUTE.counts)).toBe(before.counts + 1);
    expect(reads(ROUTE.tree)).toBe(before.tree);
  });

  it("S32: a sweep asks for the session, the status, the counts and the jobs before the utilization", async () => {
    await openApp();
    const from = sent.length;
    const trees = reads(ROUTE.tree);
    await passUntil(() => reads(ROUTE.tree) > trees, 30, "a sweep reads the prefix trees");
    const sweep = sent.slice(from).map((r) => r.path);
    const utilization = Math.min(...["/tenants", "/vrfs", ROUTE.tree].map((path) => sweep.indexOf(path)));
    expect(utilization).toBeGreaterThan(0);
    expect(sweep.slice(0, utilization)).toEqual(expect.arrayContaining([ROUTE.session, ROUTE.status, ROUTE.counts, ROUTE.jobs]));
  });

  it("a sweep asks for the utilization last, after the rows of the strip and the connectors too", async () => {
    await openApp();
    const from = sent.length;
    const trees = reads(ROUTE.tree);
    await passUntil(() => reads(ROUTE.tree) > trees, 30, "a sweep reads the prefix trees");
    const sweep = sent.slice(from).map((r) => r.path);
    expect(sweep.indexOf("/tenants")).toBeGreaterThan(Math.max(sweep.indexOf(ROUTE.rows), sweep.indexOf(ROUTE.connectors)));
  });

  it("a stream that opens again and again does not put the next sweep off", async () => {
    await openApp();
    await nextSweep();
    const trees = reads(ROUTE.tree);
    for (const _ of [1, 2, 3]) {
      await reopen();
      await pass(9);
    }
    expect(reads(ROUTE.tree)).toBeGreaterThan(trees);
  });

  it("S33: a prefix that changes before the first opening of the stream shows at the next sweep", async () => {
    stream.opensByItself(false);
    await openApp();
    expect(metric("v4")).toBe("120");
    networks(150);
    stream.opensByItself(true);
    stream.open();
    await pass(45);
    expect(metric("v4")).toBe("150");
  });
});
