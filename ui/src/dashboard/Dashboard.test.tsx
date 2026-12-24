// OPS-20, OPS-05: the start page of U3 (docs/plans/ui-plan.md section 5.1): every block in both of
// its states, the profiles, one node and several, the Hidden line and Show all; and what the page
// says of an answer that is missing, old or partial.
import { alarms, answer, axeNow, calm, hold, metric, networks, openStart, ownThePage, pass, passUntil, problem, rail, reads, ROUTE, says, statusBar, stream, strip, webPage } from "../app/testing/live";
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { createSignal, Show } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import type { components } from "../api/generated/schema";
import { access } from "../api/mock/access-store";
import { connectorsState, instanceList } from "../api/mock/connectors-store";
import { mockFindingCounts, setMockFindingsExtra, setMockHealthFindings } from "../api/mock/findings-store";
import { IPAM_IDS } from "../api/mock/ipam/api";
import { mockMetricsSnapshot, type MockMetricsOptions, type MockMetricsSnapshot } from "../api/mock/metrics-model";
import { server } from "../api/mock/node";
import { mockUpdates } from "../api/mock/routes-updates";
import type { AuditRecord, SystemStatus } from "../api/types";
import { si } from "../app/format/si";
import { paths } from "../app/paths";
import { axeViolations } from "../app/testing/axe";
import { renderRoute } from "../app/testing/render";
import { bridgeMockEvents } from "../audit/testkit";
import { alex, db, signInAlex } from "../auth/account/testkit";
import { authState, establish } from "../auth/session";
import { setLocale } from "../i18n";
import { writeQuery } from "../ipam/plan/describe";
import Dashboard, { humanDuration } from "./Dashboard";

type FindingCounts = components["schemas"]["FindingCounts"];

let stopBridge: (() => void) | undefined;

/** Signs alex in under `profile` (the mock's default is Standard). */
async function signIn(profile?: "lab" | "home" | "standard" | "hardened", roles?: string[]) {
  await signInAlex({
    prepare: (user) => {
      if (profile) db.settings.profile = profile;
      if (roles) user.roles = roles as never;
    },
  });
}

beforeEach(async () => {
  sessionStorage.clear();
  await signIn();
});

afterEach(() => {
  stopBridge?.();
  stopBridge = undefined;
  vi.unstubAllGlobals();
});

/**
 * A stand-in for EventSource whose `metrics` stream sends `snapshots` (one each 10 ms) and nothing
 * else; the page's other streams stay quiet.
 */
function fakeMetrics(snapshots: MockMetricsSnapshot[]) {
  class Samples {
    onopen: ((e: Event) => void) | null = null;
    onerror: ((e: Event) => void) | null = null;
    private listeners = new Map<string, ((e: Event) => void)[]>();
    constructor(readonly url: string) {
      setTimeout(() => {
        this.onopen?.(new Event("open"));
        if (!url.includes("topics=metrics")) return;
        snapshots.forEach((snapshot, i) =>
          setTimeout(() => {
            const event = new MessageEvent("metrics", { data: JSON.stringify({ topic: "metrics", kind: "metrics.snapshot", metrics: snapshot }) });
            for (const fn of this.listeners.get("metrics") ?? []) fn(event);
          }, i * 10),
        );
      }, 10);
    }
    addEventListener(type: string, fn: (e: Event) => void) {
      this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
    }
    close() {}
  }
  vi.stubGlobal("EventSource", Samples);
}

/** `count` snapshots one second apart ending now, with `change` applied to each. */
function snapshots(count: number, options: MockMetricsOptions, change?: (s: MockMetricsSnapshot) => void): MockMetricsSnapshot[] {
  const now = Date.now();
  return Array.from({ length: count }, (_, i) => {
    const s = mockMetricsSnapshot(1000 + i, options, new Date(now - (count - 1 - i) * 1000));
    change?.(s);
    return s;
  });
}

/** Answers the findings and their counts with nothing at all: the all-clear state. */
function noFindings() {
  const empty: FindingCounts = {
    areas: Object.fromEntries(["ipam", "dns", "dhcp", "discovery", "topology", "jobs", "connectors", "nodes", "settings"].map((a) => [a, { act: 0, review: 0, info: 0 }])) as FindingCounts["areas"],
    problems: 0,
    revision: 1,
    sources: { alarm: 0, health: 0, job: 0, proposal: 0, reconcile: 0 },
    total: { act: 0, review: 0, info: 0 },
  };
  server.use(
    http.get("/api/v1/findings/counts", () => HttpResponse.json(empty)),
    http.get("/api/v1/findings", () => HttpResponse.json({ items: [], next_cursor: null, revision: 1 })),
  );
}

/** The status with `change` applied. */
async function status(change: (s: SystemStatus) => void) {
  const base = await api.get("/api/v1/system/status");
  change(base);
  server.use(http.get("/api/v1/system/status", () => HttpResponse.json(base)));
}

/** Fills the cameras network (203.0.113.192/28, thresholds 70 and 90 percent) to critical. */
async function fillCameras() {
  const used = new Set((await api.get("/api/v1/addresses", { query: { vrf: IPAM_IDS.vrf.default, limit: 500 } })).items.map((a) => a.ip));
  for (let i = 193; i <= 206; i++) {
    const ip = `203.0.113.${i}`;
    if (used.has(ip)) continue;
    await api.post("/api/v1/addresses", { query: writeQuery(false, ["*"]), body: { ip, vrf: IPAM_IDS.vrf.default, status: "active" } as never });
  }
}

/** The order of the page's blocks, by their test ids. */
function blockOrder(): string[] {
  const ids = ["dashboard-attention", "dashboard-health", "dashboard-dns", "dashboard-dhcp", "dashboard-system", "dashboard-utilization", "dashboard-audit", "hidden-line"];
  return [...screen.getByTestId("page-dashboard").querySelectorAll("[data-testid]")]
    .map((e) => (e as HTMLElement).dataset.testid!)
    .filter((id) => ids.includes(id));
}

describe("the header", () => {
  it("says the node, its uptime as people say it, the free disk of its total, the store and the version", async () => {
    renderRoute(Dashboard, { url: "/" });
    const facts = await screen.findByTestId("dashboard-facts");
    await waitFor(() => expect(facts.textContent).toMatch(/^tenko1 · up 3 h \d+ min · 180 of 512 GiB free · store 12\.6 MB · \d/));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Dashboard");
  });

  it("names durations as people say them", () => {
    expect(humanDuration(40)).toBe("40 s");
    expect(humanDuration(5 * 60 + 9)).toBe("5 min");
    expect(humanDuration(17 * 3600 + 17 * 60)).toBe("17 h 17 min");
    expect(humanDuration(3 * 86400 + 4 * 3600 + 59)).toBe("3 d 4 h");
  });

  it("starts the quick actions: claim an address asks for the network first, N does the same, new prefix opens the form, import links to the wizard", async () => {
    renderRoute(Dashboard, { url: "/" });
    const claim = (await screen.findByTestId("dashboard-claim")) as HTMLButtonElement;
    await waitFor(() => expect(claim.disabled).toBe(false));
    expect(claim.classList.contains("primary")).toBe(true);
    expect(screen.getByTestId("dashboard-import").getAttribute("href")).toBe(paths.imports());
    fireEvent.click(claim);
    const picker = await screen.findByRole("dialog");
    await waitFor(() => expect(picker.textContent).toContain("192.0.2.0/24"));
    fireEvent.keyDown(picker, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.keyDown(document.body, { key: "n" });
    expect(await screen.findByRole("dialog")).toBeTruthy();
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(screen.getByTestId("dashboard-new-prefix"));
    expect(await screen.findByRole("dialog")).toBeTruthy();
  });
});

describe("the needs-attention strip", () => {
  it("is the first block, with a row per finding to act on, the conflict with its MACs and its action, and one line for those to review", async () => {
    renderRoute(Dashboard, { url: "/" });
    const strip = await screen.findByTestId("dashboard-attention");
    await waitFor(() => expect(strip.dataset.state).toBe("attention"));
    expect(blockOrder()[0]).toBe("dashboard-attention");
    const counts = await api.get("/api/v1/findings/counts");
    const acts = (await api.get("/api/v1/findings", { query: { severity: "act", limit: 50 } })).items;
    const rows = within(strip).getAllByTestId("dashboard-finding");
    expect(rows.length).toBe(Math.min(5, acts.length));
    const conflict = rows.find((r) => r.dataset.kind === "conflict")!;
    expect(conflict).toBeTruthy();
    const finding = acts.find((f) => f.id === conflict.dataset.id)!;
    expect(conflict.textContent).toContain("Conflict");
    expect(conflict.textContent).toContain(finding.subject.label);
    expect(within(conflict).getByTestId("dashboard-finding-action").textContent).toBe("Resolve conflict");
    expect(within(conflict).getByTestId("dashboard-finding-action").getAttribute("href")).toBe(paths.proposal(finding.evidence.id));
    if (finding.params?.macs) expect(conflict.textContent).toContain(finding.params.macs.split(/,\s*/).join(" · "));
    const review = within(strip).getByTestId("dashboard-proposals");
    expect(review.dataset.count).toBe(String(counts.total.review));
    expect(within(review).getByTestId("dashboard-proposals-link").getAttribute("href")).toBe(paths.discovery({ severity: "review" }));
    expect(within(strip).queryByTestId("dashboard-clear")).toBeNull();
    expect(await axeViolations(screen.getByTestId("page-dashboard"))).toEqual([]);
  });

  it("is one All clear line when nothing is to act on, never two empty cards", async () => {
    noFindings();
    renderRoute(Dashboard, { url: "/" });
    const strip = await screen.findByTestId("dashboard-attention");
    await waitFor(() => expect(strip.dataset.state).toBe("clear"));
    expect(within(strip).getByTestId("dashboard-clear").textContent).toContain("All clear");
    expect(within(strip).getByTestId("dashboard-clear").textContent).toContain("no job waits for a person");
    expect(within(strip).queryAllByTestId("dashboard-finding")).toHaveLength(0);
    expect(within(strip).queryByTestId("dashboard-proposals")).toBeNull();
  });

  it("shows low disk as a finding to act on with the time left and what to free, and no page to open", async () => {
    setMockHealthFindings([
      {
        code: "node.disk.low",
        severity: "act",
        area: "nodes",
        summary: "the store's disk: about 5 h left",
        params: { severity: "act", cause: "hour", seconds_left: "18000", bytes: "2100000000", free: "14600000000" },
      },
    ]);
    renderRoute(Dashboard, { url: "/" });
    const strip = await screen.findByTestId("dashboard-attention");
    const row = await waitFor(() => {
      const found = within(strip).getAllByTestId("dashboard-finding").find((r) => r.dataset.kind === "health");
      expect(found).toBeTruthy();
      return found!;
    });
    expect(row.textContent).toContain("At the last hour's rate, 2.1 GB an hour, changes are refused in about 5 hr. 14.6 GB free.");
    expect(row.textContent).toContain("Never delete anything under store/.");
    expect(within(row).queryByTestId("dashboard-finding-action")).toBeNull();
  });

  it("lists a network that crosses its critical threshold as soon as the alarm event arrives", async () => {
    stopBridge = bridgeMockEvents();
    renderRoute(Dashboard, { url: "/" });
    const strip = await screen.findByTestId("dashboard-attention");
    await waitFor(() => expect(strip.dataset.state).toBe("attention"));
    await fillCameras();
    await waitFor(
      async () => {
        const acts = (await api.get("/api/v1/findings", { query: { severity: "act", limit: 50 } })).items;
        expect(acts.some((f) => f.subject.label === "203.0.113.192/28")).toBe(true);
        expect(screen.getByTestId("dashboard-health-alarms").dataset.value).not.toBe("0");
      },
      { timeout: 3000 },
    );
  });
});

/** An account with a grant on the first VRF alone, and no global role. */
function grantOnly() {
  alex().roles = [];
  access.grants.push({
    id: "0190d1c2-0000-7000-8000-00000000ee01",
    subject: alex().id,
    role: "operator",
    scope: { kind: "vrf", value: IPAM_IDS.vrf.default },
    delegable: false,
    granted_by: null,
    granted_at: new Date().toISOString(),
    parent: null,
  });
}

/** Grants alone, and the one network that they reach lies under a supernet that the account may not read. */
function belowASupernet() {
  grantOnly();
  const supernet = "0190d1c2-0000-7000-8000-00000000ee02";
  const node = {
    id: IPAM_IDS.prefix.lan,
    parent: supernet,
    cidr: "198.51.100.0/25",
    role: "network",
    status: "active",
    level: "normal",
    children: 0,
    depth: 1,
    utilization: { percent: 95.2, in_use: "120", capacity: "126" },
  };
  server.use(
    http.get("*/api/v1/prefixes/tree", ({ request }) => {
      const vrf = new URL(request.url).searchParams.get("vrf");
      const here = vrf === IPAM_IDS.vrf.default;
      const context = [{ id: supernet, parent: null, cidr: "198.51.100.0/24", children: 1, depth: 0 }];
      return HttpResponse.json({ nodes: here ? [node] : [], context: here ? context : [], revision: 1, vrf });
    }),
  );
}

/** The session of the browser at the server gets the strength of a password alone, or of a passkey again. */
function secondFactor(given: boolean) {
  db.sessions.find((s) => s.id === db.currentSessionId)!.strength = given ? "passkey" : "password";
}

describe("what cannot be read is shown as unknown", () => {
  ownThePage();

  /** What a request gets: the server's own answer, none yet, that of an index that has not loaded, or another one. */
  type Answer = "good" | "never" | "unloaded" | (() => Response);

  const COUNTED = ["ipam", "dns", "dhcp", "discovery", "topology", "jobs", "connectors", "nodes", "settings"];
  const BROKEN = problem(500, "sys.store.storage");
  const STOPPED = problem(503, "sys.store.stopped");
  const bare = (status: number) => () => new HttpResponse(null, { status });

  let undo: (() => void)[] = [];
  /** What the list and the counts of the findings get from now on; an answer that was on its way arrives. */
  function give(list: Answer, counts: Answer) {
    for (const over of undo) over();
    undo = ([[ROUTE.rows, list], [ROUTE.counts, counts]] as const).flatMap(([route, reply]) => {
      if (reply === "good") return [];
      if (reply === "never") return [hold([route])];
      if (reply === "unloaded") return [answer([route], () => HttpResponse.json({ ...mockFindingCounts(), items: [], next_cursor: null, revision: 0 }))];
      return [answer([route], reply)];
    });
  }

  /** The start page, or another one, in the shell. */
  const [onStart, setOnStart] = createSignal(true);
  const Page = () => (
    <Show when={onStart()}>
      <Dashboard />
    </Show>
  );
  beforeEach(() => {
    undo = [];
    setOnStart(true);
  });

  const open = (list: Answer, counts: Answer, site?: () => void) => openStart({ page: Page, site, wire: () => give(list, counts) });

  /** Changes what the server has and answers, and lets a change of the findings reach the page. */
  async function change(list: Answer, counts: Answer, act: number) {
    alarms(act);
    give(list, counts);
    stream.event("findings", { revision: String(db.revision) });
    await pass(1);
  }

  /** What every place that draws from the two requests says now; null where it is not drawn. */
  function places() {
    const at = (id: string) => screen.queryByTestId(id);
    return {
      strip: strip(),
      findings: metric("findings"),
      review: /(\d+) to review/.exec(at("dashboard-health-findings")?.textContent ?? "")?.[1] ?? null,
      jobs: /(\d+|–) waiting for you/.exec(at("dashboard-health-jobs")?.textContent ?? "")?.[1] ?? null,
      dns: at("dashboard-dns")?.dataset.status ?? null,
      dhcp: at("dashboard-dhcp")?.dataset.status ?? null,
      rail: Object.entries(rail()).filter(([, mark]) => mark === "–").map(([area]) => area),
      status: ["status-findings-act", "status-findings-review", "status-findings-info", "status-findings-unknown"].filter(at),
    };
  }

  const WELL = { strip: ["dashboard-clear"], findings: "0", review: "0", jobs: "0", dns: "healthy", dhcp: "healthy", rail: [], status: [] };
  const UNKNOWN = { ...WELL, findings: null, review: null, jobs: "–", dns: "unknown", dhcp: "unknown" };
  // Not read, and it can be: said at the top of the page and in the shell, each with "Try again".
  const FAILED = { ...UNKNOWN, strip: ["dashboard-unread"], rail: COUNTED, status: ["status-findings-unknown"] };
  // Not for this account, or not on this server: one quiet line, and no mark that something broke.
  const NOT_GIVEN = { ...UNKNOWN, strip: ["dashboard-not-shown"] };
  const WAITING = { ...UNKNOWN, strip: [] };

  /** Every place says what `want` says, and no other text says that all is well. */
  function shows(want: ReturnType<typeof places>) {
    expect(places()).toEqual(want);
    expect(says("All clear")).toBe(want.strip.includes("dashboard-clear"));
    expect(says("Healthy")).toBe(want.dns === "healthy");
  }

  /** As `shows`, and the sweeps of a minute change nothing. */
  async function keepsShowing(want: ReturnType<typeof places>) {
    shows(want);
    await pass(60);
    shows(want);
  }

  /** The longest time to the next sweep. */
  const nextSweep = () => pass(30);

  it.each<[string, Answer, ReturnType<typeof places>]>([
    ["a good answer", "good", WELL],
    ["403", problem(403, "auth.forbidden"), NOT_GIVEN],
    ["404", problem(404, "sys.not_found"), NOT_GIVEN],
    ["501", problem(501, "sys.not_implemented"), NOT_GIVEN],
    ["503 without the index", problem(503, "findings.unavailable"), NOT_GIVEN],
    ["503 of a stopped store", STOPPED, FAILED],
    ["503 at the session check", problem(503, "auth.unavailable"), FAILED],
    ["503 before the first load of the index", problem(503, "sys.not_ready"), FAILED],
    ["503 without a body", bare(503), FAILED],
    ["500", BROKEN, FAILED],
    // Without Tenko's own code it is no refusal: a proxy says it in Tenko's place.
    ["401 of a proxy", bare(401), FAILED],
    ["403 of a proxy", bare(403), FAILED],
    ["404 of a proxy", bare(404), FAILED],
    ["a page of a proxy with 200", webPage, FAILED],
    ["an index that has not loaded", "unloaded", FAILED],
    ["no network", () => HttpResponse.error(), FAILED],
  ])("both requests: %s", async (_, reply, want) => {
    await open(reply, reply);
    await keepsShowing(want);
  });

  it.each<[string, Answer, Answer, ReturnType<typeof places>]>([
    ["the list fails", BROKEN, "good", { ...WELL, strip: ["dashboard-unread"] }],
    ["the counts fail", "good", BROKEN, FAILED],
    ["the list is a page of a proxy", webPage, "good", { ...WELL, strip: ["dashboard-unread"] }],
  ])("one of the two requests: %s", async (_, list, counts, want) => {
    await open(list, counts);
    await keepsShowing(want);
  });

  // The first seconds: after 15 s without an answer the read has failed (K7).
  it.each<[string, Answer, Answer, ReturnType<typeof places>]>([
    ["no answer to either yet", "never", "never", WAITING],
    ["no list yet", "never", "good", { ...WELL, strip: [] }],
    ["no counts yet", "good", "never", WAITING],
  ])("at first: %s", async (_, list, counts, want) => {
    await open(list, counts);
    shows(want);
  });

  it("both requests: 401 of Tenko, which ends the session: nothing calm is said, and nothing is marked as broken", async () => {
    await open(problem(401, "auth.unauthenticated"), problem(401, "auth.unauthenticated"));
    expect(authState()).toBe("signed-out");
    expect(calm()).toEqual([]);
    expect(places()).toMatchObject({ findings: null, rail: [], status: [] });
    expect(strip()).not.toContain("dashboard-unread");
  });

  it("a good answer and then a failure: a zero is unknown, and a known alarm stays", async () => {
    await open("good", "good");
    shows(WELL);
    await change(BROKEN, BROKEN, 0);
    await keepsShowing(FAILED);
    await change("good", "good", 1);
    const known = { ...WELL, strip: ["dashboard-finding"], findings: "1", status: ["status-findings-act"] };
    shows(known);
    const stays = { ...FAILED, strip: ["dashboard-finding", "dashboard-unread"], findings: "1", rail: COUNTED.filter((a) => a !== "ipam"), status: ["status-findings-act", "status-findings-unknown"] };
    for (const reply of [BROKEN, bare(403), webPage]) {
      await change("good", "good", 1);
      shows(known);
      await change(reply, reply, 1);
      await keepsShowing(stays);
    }
    // A refusal says nothing about the findings: what was known is not the account's any more.
    await change(problem(403, "auth.forbidden"), problem(403, "auth.forbidden"), 1);
    await keepsShowing(NOT_GIVEN);
  });

  it.each(["dashboard-unread", "status-findings-unknown"])("a failure and then a good answer: Try again in %s reads again", async (place) => {
    await open(BROKEN, BROKEN);
    shows(FAILED);
    expect(screen.getByTestId("dashboard-unread").textContent).toContain("The findings could not be read");
    expect(screen.getByTestId("dashboard-unread").textContent).toContain("Findings to act on may be missing here.");
    expect(await axeNow()).toEqual([]);
    give("good", "good");
    fireEvent.click(within(screen.getByTestId(place)).getByRole("button", { name: "Try again" }));
    await pass(1);
    // The strip reads both; the status bar, which stands on every page, reads the counts.
    shows(place === "dashboard-unread" ? WELL : { ...WELL, strip: ["dashboard-unread"] });
    await nextSweep();
    shows(WELL);
  });

  it("an account that reads no network and no job is not told that all is well", async () => {
    // The server refuses the auditor nothing: it counts what the account may read, the system alone.
    await open("good", "good", () => (alex().roles = ["auditor"]));
    expect(screen.getByTestId("dashboard-not-shown").textContent).toContain("Your account may not read all of them");
    expect(await axeNow(screen.getByTestId("page-dashboard"))).toEqual([]);
    await keepsShowing({ ...NOT_GIVEN, dns: null, dhcp: null });
  });

  it.each<[string, () => Response]>([
    ["503 of a stopped store", STOPPED],
    ["no network", () => HttpResponse.error()],
    ["a page of a proxy with 200", webPage],
  ])("an outage that no event tells of, and its end: %s", async (_, reply) => {
    await open("good", "good");
    shows(WELL);
    const over = answer("all", reply);
    await nextSweep();
    await keepsShowing(FAILED);
    over();
    await nextSweep();
    shows(WELL);
  });

  it("an outage that began on another page: the start page does not say that all is clear, and at the next sweep that nothing is known", async () => {
    setOnStart(false);
    await open("good", "good");
    answer("all", STOPPED);
    setOnStart(true);
    await pass(1);
    expect(strip()).toEqual(["dashboard-unread"]);
    await nextSweep();
    shows(FAILED);
  });

  it("a page opened in an outage: it says so, and is right again after the outage", async () => {
    let over = () => {};
    await openStart({ wire: () => (over = answer("all", STOPPED)) });
    await keepsShowing(FAILED);
    over();
    await nextSweep();
    shows(WELL);
  });

  it("the status fails first and the counts later: a zero read in between is checked again", async () => {
    await open("good", "good");
    answer([ROUTE.status], BROKEN);
    await nextSweep();
    shows(WELL);
    answer("all", BROKEN);
    await nextSweep();
    shows(FAILED);
  });

  it("an account with grants only is told that a part is missing, and sees what it may", async () => {
    // The system is not in the reach of a grant: a refused status is no outage.
    answer([ROUTE.status], problem(403, "auth.forbidden"));
    await open("good", "good", grantOnly);
    await keepsShowing({ ...NOT_GIVEN, dns: null, dhcp: null });
    await change("good", "good", 1);
    shows({ ...NOT_GIVEN, strip: ["dashboard-finding", "dashboard-not-shown"], findings: "1", status: ["status-findings-act"], dns: null, dhcp: null });
  });

  it("a session too weak to read is told so, and the zeros it got are none after the second factor", async () => {
    await open("good", "good", () => secondFactor(false));
    shows(NOT_GIVEN);
    give("good", "never");
    secondFactor(true);
    await establish(await api.get("/api/v1/auth/session"));
    await pass(1);
    expect(places()).toEqual({ ...NOT_GIVEN, strip: expect.any(Array) as string[] });
    expect(says("All clear")).toBe(false);
    give("good", "good");
    await pass(1);
    shows(WELL);
  });

  /** The numbers of the health row that are not findings, and its words that say that all is well. */
  const row = () => ({
    v4: metric("v4"),
    v6: metric("v6"),
    alarms: metric("alarms"),
    jobs: metric("jobs"),
    connectors: metric("connectors"),
    words: ["No prefix over its threshold", "healthy", "None enabled"].filter((words) => screen.getByTestId("dashboard-health").textContent?.includes(words)),
  });

  it("utilization alarms without a critical one: how many are critical is unknown for a session too weak to read", async () => {
    await openStart({ site: () => networks(120, "warning") });
    const context = () => screen.getByTestId("dashboard-health-alarms").textContent;
    expect(context()).toContain("0 critical");
    secondFactor(false);
    await pass(45);
    expect(context()).toContain("– critical");
    expect(metric("alarms")).toBe("1");
  });

  it.each<[string, () => void]>([
    ["in an outage", () => void answer("all", STOPPED)],
    ["for the auditor", () => (alex().roles = ["auditor"])],
    ["for an account with grants only", grantOnly],
    ["for a session too weak to read", () => secondFactor(false)],
  ])("the other zeros of the health row, and healthy, are unknown %s", async (_, become) => {
    await openStart({
      site: () => {
        networks(0);
        connectorsState().instances.clear();
      },
    });
    expect(row()).toEqual({ v4: "0", v6: "0", alarms: "0", jobs: "0", connectors: "0", words: ["No prefix over its threshold", "healthy", "None enabled"] });
    become();
    await pass(45);
    expect(row()).toEqual({ v4: null, v6: null, alarms: null, jobs: null, connectors: null, words: [] });
  });
});

// One test per case of the design note, with its number, as in shell/known.test.tsx.
describe("what the start page says when the rights, the network or the server change behind it", () => {
  ownThePage();

  it.each([
    ["D3", "and its stream ends with it", () => stream.accessChanged(), 7],
    ["D4", "and no event tells of it", () => undefined, 45],
  ])("%s: a viewer becomes an auditor %s: not every finding is shown", async (_case, _how, tell, seconds) => {
    await openStart({ site: () => (alex().roles = ["viewer"]) });
    expect(strip()).toEqual(["dashboard-clear"]);
    alex().roles = ["auditor"];
    tell();
    // D3: a second to connect again and the 5 s between two sweeps, which is before the first beat.
    await pass(seconds);
    expect(strip()).toEqual(["dashboard-not-shown"]);
    expect(says("All clear")).toBe(false);
  });

  it("a viewer becomes an auditor: \"All clear\" goes with the answer about the session, before the findings have answered again", async () => {
    await openStart({ site: () => (alex().roles = ["viewer"]) });
    expect(strip()).toEqual(["dashboard-clear"]);
    alex().roles = ["auditor"];
    hold([ROUTE.rows, ROUTE.counts]);
    const before = reads(ROUTE.session);
    await passUntil(() => reads(ROUTE.session) > before, 30, "a sweep asks for the session");
    await pass(0);
    expect(strip()).toEqual(["dashboard-not-shown"]);
    expect(calm()).toEqual([]);
  });

  it("D9: an outage ends and one connector is gone: a dash until the connectors have answered", async () => {
    await openStart();
    expect(metric("connectors")).toBe("2");
    const over = answer("all", problem(503, "sys.store.stopped"));
    await pass(45);
    expect(metric("connectors")).toBeNull();
    connectorsState().instances.delete(instanceList()[0]!.id);
    const release = hold([ROUTE.connectors]);
    over();
    await passUntil(() => says("All clear"), 45, "the findings are known again");
    expect(metric("connectors")).toBeNull();
    release();
    await pass(0);
    expect(says("1/1 healthy")).toBe(true);
  });

  it("D11: no finding, and then neither the rows nor the counts can be read: the strip says so", async () => {
    await openStart();
    expect(strip()).toEqual(["dashboard-clear"]);
    answer([ROUTE.rows, ROUTE.counts], problem(500, "sys.store.storage"));
    await pass(45);
    expect(strip()).toEqual(["dashboard-unread"]);
  });

  it("D17: a scoped operator with one alarm sees it and that not every finding is shown", async () => {
    await openStart({
      site: () => {
        grantOnly();
        alarms(1);
      },
    });
    expect(strip()).toEqual(["dashboard-finding", "dashboard-not-shown"]);
  });

  it("D18a: two findings to act on, and then neither the rows nor the counts can be read: both stay, and the strip says that it could not read (KR21)", async () => {
    await openStart({ site: () => setMockFindingsExtra({ ipam: { act: 1 }, dns: { act: 1 } }) });
    answer([ROUTE.rows, ROUTE.counts], problem(500, "sys.store.storage"));
    for (const seconds of [45, 120]) {
      await pass(seconds);
      expect(strip()).toEqual(["dashboard-finding", "dashboard-finding", "dashboard-unread"]);
      expect(says("2 to act on")).toBe(true);
      expect(metric("findings")).toBe("2");
      expect(screen.getByTestId("dashboard-dns").dataset.status).toBe("attention");
      expect(screen.getByTestId("dashboard-dhcp").dataset.status).toBe("unknown");
    }
  });

  it("D18c: only the prefix trees cannot be read: the addresses in use are a dash and the prefix list goes", async () => {
    await openStart();
    expect(metric("v4")).toBe("120");
    expect(screen.queryByTestId("dashboard-utilization")).not.toBeNull();
    answer([ROUTE.tree], problem(500, "sys.store.storage"));
    await pass(45);
    expect(metric("v4")).toBeNull();
    expect(screen.queryByTestId("dashboard-utilization")).toBeNull();
    expect(says("All clear")).toBe(true);
  });

  it("the claim dialog says \"No network matches.\" of the networks it has, and not when the prefix trees cannot be read, nor while it is open", async () => {
    // Without the notes of a new version, which are a dialog too.
    await openStart({ site: () => (mockUpdates.lastSeen = mockUpdates.running) });
    const press = () => fireEvent.keyDown(document.body, { key: "n" });
    const dialog = () => screen.getByTestId("dialog-move-target");
    press();
    await pass(0);
    expect(dialog().textContent).toContain("192.0.2.0/24");
    expect(dialog().textContent).not.toContain("No network matches.");
    fireEvent.input(within(dialog()).getByRole("combobox"), { target: { value: "no such network" } });
    expect(dialog().textContent).toContain("No network matches.");
    fireEvent.input(within(dialog()).getByRole("combobox"), { target: { value: "" } });
    answer([ROUTE.tree], problem(500, "sys.store.storage"));
    await pass(45);
    expect(dialog().textContent).not.toContain("192.0.2.0/24");
    expect(dialog().textContent).not.toContain("No network matches.");
    fireEvent.keyDown(dialog(), { key: "Escape" });
    expect(screen.queryByTestId("dialog-move-target")).toBeNull();
    press();
    await pass(0);
    expect(dialog().textContent).not.toContain("No network matches.");
  });

  it("D18d: only the connectors cannot be read: \"2/2 healthy\" is a dash", async () => {
    await openStart();
    expect(says("2/2 healthy")).toBe(true);
    answer([ROUTE.connectors], problem(500, "sys.store.storage"));
    await pass(45);
    expect(metric("connectors")).toBeNull();
    expect(says("2/2 healthy")).toBe(false);
  });

  it("the connectors are read only while their block is drawn: not under Home, and from \"Show all metrics\" until it is off again", async () => {
    await openStart({ site: () => (db.settings.profile = "home") });
    const toggle = () => fireEvent.click(screen.getByTestId("hidden-line-toggle"));
    await pass(35);
    expect(reads(ROUTE.counts)).toBeGreaterThan(1);
    expect(reads(ROUTE.connectors)).toBe(0);
    toggle();
    await pass(0);
    expect(reads(ROUTE.connectors)).toBe(1);
    expect(says("2/2 healthy")).toBe(true);
    await pass(35);
    const shown = reads(ROUTE.connectors);
    expect(shown).toBeGreaterThan(1);
    toggle();
    await pass(35);
    expect(reads(ROUTE.connectors)).toBe(shown);
  });

  /** The totals line of each VRF in the prefix list. */
  const totals = () =>
    Object.fromEntries(screen.getAllByTestId("dashboard-vrf").map((v) => [v.dataset.vrf, v.querySelector(".dash-vrf-totals")?.textContent]));
  const WHOLE = {
    [IPAM_IDS.vrf.default]: "IPv4 120 in use · 1 prefix · IPv6 0 in use · 0 prefixes",
    [IPAM_IDS.vrf.isolated]: "IPv4 0 in use · 0 prefixes · IPv6 0 in use · 0 prefixes",
  };

  it.each<[string, () => void, Record<string, string>, string | null]>([
    ["that reads everything sees a VRF without a network, and every zero", () => undefined, WHOLE, "120"],
    ["with grants on one of two VRFs does not see the other, nor a zero", grantOnly, { [IPAM_IDS.vrf.default]: "IPv4 120 in use · 1 prefix" }, "120"],
    ["whose one network lies under a supernet that it may not read gets the addresses of that network", belowASupernet, { [IPAM_IDS.vrf.default]: "IPv4 120 in use · 1 prefix" }, "120"],
    [
      "with grants on a network without an address in use gets the network and no zero",
      () => {
        grantOnly();
        networks(0);
      },
      { [IPAM_IDS.vrf.default]: "IPv4 1 prefix" },
      null,
    ],
  ])("D19c: the prefix list of an account %s", async (_, become, vrfs, used) => {
    await openStart({ site: become });
    expect(totals()).toEqual(vrfs);
    expect(says("No network in this VRF yet")).toBe(vrfs === WHOLE);
    expect(screen.getByTestId("dashboard-prefixes-all").textContent).toBe("The 1 prefix");
    expect(metric("v4")).toBe(used);
  });

  it("the zeros of the totals go while the session cannot be read, and the numbers above zero stay", async () => {
    await openStart();
    expect(totals()).toEqual(WHOLE);
    const over = answer([ROUTE.session], problem(500, "sys.store.storage"));
    await pass(45);
    expect(totals()).toEqual({ [IPAM_IDS.vrf.default]: "IPv4 120 in use · 1 prefix" });
    over();
    await pass(45);
    expect(totals()).toEqual(WHOLE);
  });

  /** What the VRF selector says, and the VRFs that the list draws. */
  const selector = () => screen.queryByTestId<HTMLSelectElement>("dashboard-vrf-select");
  const drawn = () => screen.getAllByTestId("dashboard-vrf").map((v) => v.dataset.vrf);

  it("the VRF selector says what the list shows, also when an address in use has changed", async () => {
    await openStart();
    fireEvent.change(selector()!, { target: { value: IPAM_IDS.vrf.default } });
    expect(drawn()).toEqual([IPAM_IDS.vrf.default]);
    networks(121);
    await pass(45);
    expect(metric("v4")).toBe("121");
    expect(selector()!.value).toBe(IPAM_IDS.vrf.default);
    expect(drawn()).toEqual([IPAM_IDS.vrf.default]);
    fireEvent.change(selector()!, { target: { value: "" } });
    networks(122);
    await pass(45);
    expect(selector()!.value).toBe("");
    expect(drawn()).toHaveLength(2);
  });

  it("the prefix list shows every VRF while the chosen one, without a network, is left out, and then the chosen one again", async () => {
    await openStart();
    fireEvent.change(selector()!, { target: { value: IPAM_IDS.vrf.isolated } });
    expect(drawn()).toEqual([IPAM_IDS.vrf.isolated]);
    const over = answer([ROUTE.session], problem(500, "sys.store.storage"));
    await pass(45);
    expect(selector()).toBeNull();
    expect(drawn()).toEqual([IPAM_IDS.vrf.default]);
    over();
    await pass(45);
    expect(selector()!.value).toBe(IPAM_IDS.vrf.isolated);
    expect(drawn()).toEqual([IPAM_IDS.vrf.isolated]);
  });

  it("D23: two alarms, and then Tenko refuses the account the findings: they go, and the rail is quiet", async () => {
    await openStart({ site: () => alarms(2) });
    expect(rail()).toEqual({ ipam: "2" });
    answer([ROUTE.rows, ROUTE.counts], problem(403, "auth.forbidden"));
    stream.event("findings", { revision: String(db.revision) });
    await pass(1);
    expect(strip()).toEqual(["dashboard-not-shown"]);
    expect(metric("findings")).toBeNull();
    expect(rail()).toEqual({});
    expect(statusBar()).not.toMatch(/act now|Findings unknown/);
  });

  it.each([
    ["the strip", "dashboard-finding-action", ROUTE.rows],
    ["the prefix list", "dashboard-prefix", ROUTE.tree],
  ] as const)("D34: a focused link in %s keeps the focus through a sweep that finds the same under a new revision", async (_, testid, route) => {
    await openStart({ site: () => alarms(1) });
    const link = screen.getByTestId(testid);
    link.focus();
    expect(document.activeElement).toBe(link);
    const before = reads(route);
    // Any write moves the revision that every list carries, also one that touches nothing of it.
    db.revision += 1;
    await passUntil(() => reads(route) > before, 30, "a sweep reads it again");
    await pass(1);
    expect(document.activeElement).toBe(link);
  });

  it("findings to review do not take \"All clear\" away, and its text says no more than that, in both languages (KR17)", async () => {
    await openStart({ site: () => alarms(0, 2) });
    expect(strip()).toEqual(["dashboard-clear", "dashboard-proposals"]);
    const text = () => screen.getByTestId("dashboard-clear").textContent;
    expect(text()).toContain("No network is over its critical threshold and no job waits for a person.");
    await setLocale("sv");
    await pass(0);
    expect(text()).toMatch(/kritisk\S* tröskel.*inget jobb väntar på en person/);
  });
});


describe("the health row", () => {
  it("has a metric block per figure, each a link, with the counts of the one findings store", async () => {
    renderRoute(Dashboard, { url: "/" });
    const row = await screen.findByTestId("dashboard-health");
    const counts = await api.get("/api/v1/findings/counts");
    await waitFor(() => expect(within(row).getByTestId("dashboard-health-findings").dataset.value).toBe(String(counts.total.act)));
    await waitFor(() => expect(within(row).getByTestId("dashboard-health-findings").textContent).toContain(`${counts.total.review} to review · ${counts.total.info} info`));
    await waitFor(() => expect(within(row).getByTestId("dashboard-health-v4").dataset.value).toMatch(/^[1-9]/));
    expect(within(row).getByTestId("dashboard-health-v4").textContent).toMatch(/prefixes · fullest [\d.]+ %/);
    expect(within(row).getByTestId("dashboard-health-v6").textContent).toMatch(/prefix/);
    await waitFor(() => expect(within(row).getByTestId("dashboard-connectors-hint").dataset.total).toBeDefined());
    expect(within(row).getByTestId("dashboard-health-jobs")).toBeTruthy();
    for (const block of within(row).getAllByRole("link")) expect(block.classList.contains("metric")).toBe(true);
    expect(within(row).getAllByRole("link").length).toBe(6);
  });

  it("leaves the jobs and connectors out under Home and names them in the Hidden line", async () => {
    await signIn("home");
    renderRoute(Dashboard, { url: "/" });
    const row = await screen.findByTestId("dashboard-health");
    await waitFor(() => expect(within(row).getByTestId("dashboard-health-findings")).toBeTruthy());
    expect(within(row).queryByTestId("dashboard-health-jobs")).toBeNull();
    expect(within(row).queryByTestId("dashboard-connectors")).toBeNull();
    const line = await screen.findByTestId("hidden-line");
    expect(within(line).getAllByTestId("hidden-line-item").map((i) => i.dataset.item)).toContain("operations");
    expect(line.textContent).toContain("jobs and connectors (not in the Home set)");
  });
});

describe("the service panels", () => {
  it("draw DNS with the rate, the five-minute chart with its window and scale, the response codes and the figures", async () => {
    fakeMetrics(snapshots(12, { dns: true, dhcp: true, host: true }));
    renderRoute(Dashboard, { url: "/" });
    const dns = await screen.findByTestId("dashboard-dns", undefined, { timeout: 3000 });
    await waitFor(() => expect(dns.dataset.status).toBe("healthy"));
    expect(dns.textContent).toContain("Healthy");
    expect(within(dns).getByTestId("dashboard-dns-open").getAttribute("href")).toBe(paths.dns());
    const chart = within(dns).getByTestId("dashboard-dns-chart");
    await waitFor(() => expect(Number(chart.dataset.bars)).toBeGreaterThan(0));
    const max = Number(chart.dataset.max);
    expect(within(dns).getByTestId("dashboard-dns-scale").textContent).toBe(`${max >= 1000 ? si(max, "en") : String(max)}/s`);
    expect(chart.getAttribute("aria-label")).toBe(`DNS queries per second over the last 5 minutes in 5-second bars, from 0 to ${max >= 1000 ? si(max, "en") : String(max)}`);
    expect(chart.textContent).toContain("−5 min");
    expect(chart.textContent).toContain("now");
    expect(within(dns).getAllByTestId("dashboard-dns-rcode").map((r) => r.dataset.rcode)).toEqual(["noerror", "nxdomain", "servfail", "refused"]);
    expect(within(dns).getByTestId("dashboard-dns-encrypted").textContent).not.toContain("Not served");
    expect(within(dns).getByTestId("dashboard-dns-validation")).toBeTruthy();
  });

  it("draw DHCP's figures while a scope has a pool", async () => {
    fakeMetrics(snapshots(4, { dns: true, dhcp: true, host: true }));
    renderRoute(Dashboard, { url: "/" });
    const dhcp = await screen.findByTestId("dashboard-dhcp", undefined, { timeout: 3000 });
    await waitFor(() => expect(within(dhcp).getByTestId("dashboard-dhcp-active").dataset.value).toMatch(/^\d+$/));
    expect(within(dhcp).getByTestId("dashboard-dhcp-leases")).toBeTruthy();
    expect(within(dhcp).getByTestId("dashboard-dhcp-naks")).toBeTruthy();
    expect(within(dhcp).getByTestId("dashboard-dhcp-ddns")).toBeTruthy();
    expect(within(dhcp).queryByTestId("dashboard-dhcp-empty")).toBeNull();
  });

  it("draw DHCP as one empty state while no scope has a pool, instead of zeros", async () => {
    fakeMetrics(
      snapshots(3, { dns: true, dhcp: true, host: true }, (s) => {
        s.cluster.dhcp!.scopes = 0;
        s.cluster.dhcp!.fullest = [];
      }),
    );
    renderRoute(Dashboard, { url: "/" });
    const dhcp = await screen.findByTestId("dashboard-dhcp", undefined, { timeout: 3000 });
    const empty = within(dhcp).getByTestId("dashboard-dhcp-empty");
    expect(empty.textContent).toContain("No scope has a pool yet, so Tenko answers no DHCP requests.");
    expect(within(empty).getByTestId("dashboard-dhcp-create").getAttribute("href")).toBe(paths.dhcp());
    expect(within(dhcp).queryByTestId("dashboard-dhcp-leases")).toBeNull();
  });

  it("say Not served without DoT and DoH, and leave a role that does not run to the Hidden line", async () => {
    fakeMetrics(
      snapshots(3, { dns: true, dhcp: false, host: true }, (s) => {
        s.cluster.dns!.connections = null;
      }),
    );
    renderRoute(Dashboard, { url: "/" });
    const dns = await screen.findByTestId("dashboard-dns", undefined, { timeout: 3000 });
    expect(within(dns).getByTestId("dashboard-dns-encrypted").textContent).toContain("Not served");
    expect(screen.queryByTestId("dashboard-dhcp")).toBeNull();
    await waitFor(() => expect(within(screen.getByTestId("hidden-line")).getAllByTestId("hidden-line-item").map((i) => i.dataset.item)).toContain("dhcp"));
  });

  it("are not drawn for a viewer, and the Hidden line says the metrics are for administrators", async () => {
    await signIn(undefined, ["viewer"]);
    renderRoute(Dashboard, { url: "/" });
    const line = await screen.findByTestId("hidden-line");
    expect(within(line).getAllByTestId("hidden-line-item").map((i) => i.dataset.item)).toContain("admin");
    expect(screen.queryByTestId("dashboard-dns")).toBeNull();
    expect(screen.queryByTestId("dashboard-dhcp")).toBeNull();
    expect(screen.queryByTestId("dashboard-system")).toBeNull();
  });
});

describe("one node and several", () => {
  it("with one node leaves the controller's metrics to the Cluster page and names them in the Hidden line", async () => {
    fakeMetrics(
      snapshots(3, { dns: true, dhcp: true, host: true }, (s) => {
        s.cluster.host = { ...s.cluster.host!, cpu_percent: null, memory_total: null, memory_available: null };
      }),
    );
    await status((s) => {
      s.cluster = { connected: 0, listening: [], majors: [1], mismatched: 0, nodes: 0, versions: {} };
    });
    renderRoute(Dashboard, { url: "/" });
    await screen.findByTestId("dashboard-dns", undefined, { timeout: 3000 });
    const line = screen.getByTestId("hidden-line");
    await waitFor(() => expect(within(line).getAllByTestId("hidden-line-item").map((i) => i.dataset.item)).toEqual(["host", "controller"]));
    expect(line.textContent).toContain("host CPU and memory (not read on this host)");
    expect(line.textContent).toContain("(1 node, see Cluster)");
    expect(screen.queryByTestId("dashboard-system")).toBeNull();
    expect(screen.queryByTestId("dashboard-commit")).toBeNull();
  });

  it("with an enrolled node draws the nodes connected and the controller's metrics, and the Hidden line no longer names them", async () => {
    fakeMetrics(snapshots(3, { dns: true, dhcp: true, host: true }));
    await status((s) => {
      s.cluster = { connected: 1, listening: ["198.51.100.10:7443"], majors: [1], mismatched: 0, nodes: 2, versions: {} };
    });
    renderRoute(Dashboard, { url: "/" });
    const system = await screen.findByTestId("dashboard-system", undefined, { timeout: 3000 });
    await waitFor(() => expect(within(system).getByTestId("dashboard-commit")).toBeTruthy());
    expect(within(system).getByTestId("dashboard-replication")).toBeTruthy();
    expect(within(system).getByTestId("dashboard-buffers")).toBeTruthy();
    expect(within(system).getByTestId("dashboard-clients")).toBeTruthy();
    expect(within(system).getByTestId("dashboard-host-cpu")).toBeTruthy();
    const nodes = within(system).getByTestId("dashboard-nodes");
    await waitFor(() => expect(nodes.dataset.value).toBeDefined());
    expect(nodes.getAttribute("href")).toBe(paths.nodes());
    expect(within(nodes).getByTestId("dashboard-nodes-hint").dataset.total).toBeDefined();
    expect(screen.queryAllByTestId("hidden-line-item").map((i) => i.dataset.item)).not.toContain("controller");
  });
});

describe("the profiles", () => {
  it("Lab draws the controller's metrics with one node", async () => {
    await signIn("lab");
    fakeMetrics(snapshots(3, { dns: true, dhcp: true, host: true }));
    await status((s) => {
      s.cluster = { connected: 0, listening: [], majors: [1], mismatched: 0, nodes: 0, versions: {} };
    });
    renderRoute(Dashboard, { url: "/" });
    const system = await screen.findByTestId("dashboard-system", undefined, { timeout: 3000 });
    await waitFor(() => expect(within(system).getByTestId("dashboard-commit")).toBeTruthy());
    expect(within(system).queryByTestId("dashboard-nodes")).toBeNull();
  });

  it("Hardened adds the security events and the audit summary", async () => {
    await signIn("hardened");
    renderRoute(Dashboard, { url: "/" });
    const security = await screen.findByTestId("dashboard-security", undefined, { timeout: 3000 });
    expect(Number(security.dataset.records)).toBeGreaterThan(0);
    expect(within(security).getByTestId("dashboard-security-records").textContent).toMatch(/by people · \d+ by Tenko/);
    expect(within(security).getByTestId("dashboard-security-audit").getAttribute("href")).toBe(paths.audit());
  });

  it("Standard has no security panel and shows people's changes by default", async () => {
    renderRoute(Dashboard, { url: "/" });
    await screen.findByTestId("dashboard-audit");
    expect(screen.queryByTestId("dashboard-security")).toBeNull();
    expect((screen.getByTestId("dashboard-system-activity") as HTMLInputElement).checked).toBe(false);
  });

  it("Home shows Tenko's own activity by default", async () => {
    await signIn("home");
    renderRoute(Dashboard, { url: "/" });
    await screen.findByTestId("dashboard-audit");
    expect((screen.getByTestId("dashboard-system-activity") as HTMLInputElement).checked).toBe(true);
  });
});

describe("the Hidden line", () => {
  it("Show all metrics draws every block and the tiles of every metric for the session, and Show fewer hides them again", async () => {
    await signIn("home");
    fakeMetrics(snapshots(3, { dns: true, dhcp: true, host: true }));
    const view = renderRoute(Dashboard, { url: "/" });
    const toggle = await screen.findByTestId("hidden-line-toggle");
    expect(toggle.textContent).toBe("Show all metrics");
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    expect(toggle.textContent).toBe("Show fewer metrics");
    await waitFor(() => expect(screen.getByTestId("dashboard-health-jobs")).toBeTruthy());
    expect(await screen.findByTestId("metrics-tiles", undefined, { timeout: 3000 })).toBeTruthy();
    await waitFor(() => expect(screen.getByTestId("dashboard-commit")).toBeTruthy());
    expect(sessionStorage.getItem("tenko.dashboard.show-all")).toBe("1");
    // The session keeps the choice across a new mount of the page.
    view.unmount();
    renderRoute(Dashboard, { url: "/" });
    expect((await screen.findByTestId("hidden-line-toggle")).getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(screen.getByTestId("hidden-line-toggle"));
    await waitFor(() => expect(screen.queryByTestId("metrics-tiles")).toBeNull());
    expect(screen.queryByTestId("dashboard-health-jobs")).toBeNull();
  });
});

describe("the fullest prefixes", () => {
  it("show per tenant and VRF the totals and the fullest networks as links with their alarm line, and narrow to one VRF", async () => {
    renderRoute(Dashboard, { url: "/" });
    const panel = await screen.findByTestId("dashboard-utilization");
    await waitFor(() => expect(within(panel).getAllByTestId("dashboard-vrf").length).toBe(2));
    const vrf = within(panel).getAllByTestId("dashboard-vrf").find((v) => v.dataset.vrf === IPAM_IDS.vrf.default)!;
    expect(vrf.textContent).toMatch(/IPv4 .+ in use · \d+ prefix(es)? · IPv6 .+ in use/);
    const rows = within(vrf).getAllByTestId("dashboard-prefix");
    expect(rows.length).toBeLessThanOrEqual(6);
    const percents = rows.map((r) => Number(r.dataset.percent));
    expect([...percents].sort((a, b) => b - a)).toEqual(percents);
    expect(rows[0]!.getAttribute("href")).toBe(paths.prefix(rows[0]!.dataset.key!, IPAM_IDS.vrf.default));
    expect(within(panel).getByTestId("dashboard-prefixes-all").getAttribute("href")).toBe(paths.ipam());
    fireEvent.change(within(panel).getByTestId("dashboard-vrf-select"), { target: { value: IPAM_IDS.vrf.default } });
    await waitFor(() => expect(within(panel).getAllByTestId("dashboard-vrf").map((v) => v.dataset.vrf)).toEqual([IPAM_IDS.vrf.default]));
  });
});

describe("recent changes", () => {
  /** Audit records built from the mock's newest one: `spec` is the action and principal of each, newest first. */
  async function records(spec: [string, AuditRecord["principal"]][]) {
    const base = (await api.get("/api/v1/audit", { query: { order: "desc", limit: 1 } })).items[0]!;
    const items: AuditRecord[] = spec.map(([action, principal], i) => ({
      ...base,
      seq: 500 - i,
      at: new Date(Date.now() - i * 1000).toISOString(),
      principal,
      draft: { ...base.draft, action },
    }));
    server.use(http.get("/api/v1/audit", () => HttpResponse.json({ items, next_cursor: null, revision: 1 })));
  }

  const reconciler = { kind: "system", component: "reconciler" } as AuditRecord["principal"];

  it("group repeats with a count, read through the catalog with the code below, and the switch leaves out Tenko's own activity", async () => {
    await signIn("home");
    const me = { kind: "user", id: "0190d1c2-0000-7000-8000-000000000001", session: "0190d1c2-0000-7000-8000-000000000002", strength: "passkey" } as AuditRecord["principal"];
    await records([
      ["ipam.reconcile.run", reconciler],
      ["ipam.observation.ingest", reconciler],
      ["ipam.observation.ingest", reconciler],
      ["ipam.prefix.create", me],
      ["ipam.reconcile.run", reconciler],
    ]);
    renderRoute(Dashboard, { url: "/" });
    const panel = await screen.findByTestId("dashboard-audit");
    await waitFor(() => expect(within(panel).getAllByTestId("dashboard-change").length).toBe(4));
    const rows = within(panel).getAllByTestId("dashboard-change");
    expect(rows.map((r) => r.dataset.count)).toEqual(["1", "2", "1", "1"]);
    expect(rows[1]!.textContent).toContain("×2");
    expect(rows[1]!.querySelector(".audit-action-code")?.textContent).toBe("ipam.observation.ingest");
    expect(rows[1]!.textContent).toContain("Tenko (reconciler)");
    expect(rows[0]!.getAttribute("href")).toBe(paths.auditRecord(500));
    const system = within(panel).getByTestId("dashboard-system-activity") as HTMLInputElement;
    expect(system.closest("label")?.textContent).toContain("System activity");
    fireEvent.click(system);
    await waitFor(() => expect(within(panel).getAllByTestId("dashboard-change").length).toBe(1));
    expect(within(panel).getByTestId("dashboard-change").dataset.seq).toBe("497");
    expect(within(panel).getByTestId("dashboard-audit-all").getAttribute("href")).toBe(paths.audit());
  });

  it("say so when the recent changes are all Tenko's own and the switch is off", async () => {
    await records([["ipam.reconcile.run", reconciler]]);
    renderRoute(Dashboard, { url: "/" });
    const panel = await screen.findByTestId("dashboard-audit");
    await waitFor(() => expect(panel.textContent).toContain("No change by a person among the recent ones."));
  });
});

describe("the page's layout", () => {
  it("draws the blocks in reading order and passes axe", async () => {
    fakeMetrics(snapshots(3, { dns: true, dhcp: true, host: true }));
    await status((s) => {
      s.cluster = { connected: 1, listening: [], majors: [1], mismatched: 0, nodes: 1, versions: {} };
    });
    renderRoute(Dashboard, { url: "/" });
    await screen.findByTestId("dashboard-system", undefined, { timeout: 3000 });
    await screen.findByTestId("dashboard-dhcp", undefined, { timeout: 3000 });
    await screen.findByTestId("dashboard-utilization");
    expect(blockOrder()).toEqual([
      "dashboard-attention",
      "dashboard-health",
      "dashboard-dns",
      "dashboard-dhcp",
      "dashboard-system",
      "dashboard-utilization",
      "dashboard-audit",
    ]);
    expect(await axeViolations(screen.getByTestId("page-dashboard"))).toEqual([]);
  });
});
