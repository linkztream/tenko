// An open page over minutes, for the tests of what a page may believe (shell/known.ts): the clock,
// the event stream and the wire belong to the test, and the answers come from the mock server.
//
// A test file imports this module before every other one. The page's tick (`now` of
// shell/status.ts) starts as its module loads, before a test has a clock of its own: `pass` gives
// the ticks that started during the imports each second too.
import { cleanup } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import type { Component } from "solid-js";
import { afterEach, beforeAll, beforeEach, vi } from "vitest";
import { events, type Topic } from "../../api/events";
import { instanceList, runningProcess } from "../../api/mock/connectors-store";
import { db } from "../../api/mock/db";
import { setMockFindingsExtra } from "../../api/mock/findings-store";
import { IPAM_IDS, ipamState } from "../../api/mock/ipam/api";
import { findJob, jobStore, MOCK_JOB_IDS, type MockJobRecord } from "../../api/mock/job-store";
import { mockMetricsSnapshot } from "../../api/mock/metrics-model";
import { server } from "../../api/mock/node";
import { reconcileState } from "../../api/mock/reconcile-store";
import { chooseRoot, mockTopologyDecisions, rootDecision } from "../../api/mock/topology-decisions";
import type { JobState, TreeNode } from "../../api/types";
import { signInAlex } from "../../auth/account/testkit";
import { lazyPartsSettled } from "../../shell/lazyParts";
import { axeViolations } from "./axe";
import { renderRoute } from "./render";

const ticks: (() => void)[] = [];
const start = globalThis.setInterval;
globalThis.setInterval = ((run: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) => {
  ticks.push(() => run(...args));
  return start(run, ms, ...args);
}) as typeof setInterval;
// Loaded here so that their ticks are known as well, the lazy parts too: these load in no time then,
// and not at a moment of the test that the machine chooses.
const { Shell } = await import("../../shell/Shell");
const { default: Dashboard } = await import("../../dashboard/Dashboard");
await import("../../shell/findingsShell");
await import("../../updates/UpdateStatusItem");
beforeAll(() => {
  globalThis.setInterval = start;
});

// ---------------------------------------------------------------------------------------------
// The wire

/** The routes that a page reads again and again. */
export const ROUTE = {
  session: "/auth/session",
  status: "/system/status",
  counts: "/findings/counts",
  rows: "/findings",
  jobs: "/jobs",
  connectors: "/connectors",
  tree: "/prefixes/tree",
  proposals: "/proposals",
  audit: "/audit",
  sites: "/sites",
  tags: "/tags",
} as const;
type Route = (typeof ROUTE)[keyof typeof ROUTE];
type Routes = readonly Route[] | "all";

/** Every request of the page since it opened, in order, with the clock's time. */
export const sent: { path: string; at: number }[] = [];
export const reads = (route: Route): number => sent.filter((r) => r.path === route).length;

interface Held {
  routes: Routes;
  /** The request does not hear its own abort. */
  deaf: boolean;
  through: Promise<void>;
}
let held: Held[] = [];
let onTheWay = 0;

const pathOf = (url: string) => new URL(url, window.location.href).pathname.replace("/api/v1", "");
const covers = (routes: Routes, path: string) => routes === "all" || (routes as readonly string[]).includes(path);

/**
 * From now on the server answers a request to `routes` at once, and the answer stays on the wire
 * until the returned function is called; never called, the request hangs.
 */
export function hold(routes: Routes, options: { deaf?: boolean } = {}): () => void {
  let release!: () => void;
  const entry: Held = { routes, deaf: options.deaf ?? false, through: new Promise((resolve) => (release = resolve)) };
  held.push(entry);
  return () => {
    held = held.filter((h) => h !== entry);
    release();
  };
}

/** From now on the server gives `make()` for `routes` in place of its own answer, until the returned function is called. */
export function answer(routes: Routes, make: () => Response): () => void {
  let on = true;
  server.use(http.all("*/api/v1/*", ({ request }) => (on && covers(routes, pathOf(request.url)) ? make() : undefined)));
  return () => {
    on = false;
  };
}

/** An error of Tenko itself, with its code. */
export const problem = (status: number, code: string) => (): Response => HttpResponse.json({ status, code, title: "", detail: "" }, { status });
/** The page of a proxy in Tenko's place. */
export const webPage = (): Response => HttpResponse.html("<!doctype html><title>Sign in</title>");

function wire(fetch: typeof globalThis.fetch): typeof globalThis.fetch {
  return async (input, init) => {
    const path = pathOf(input instanceof Request ? input.url : String(input));
    sent.push({ path, at: Date.now() });
    // A page that asks without end gets no more answers: its test ends then, and fails.
    if (sent.length > 2000) return new Promise(() => undefined);
    const gate = held.find((h) => covers(h.routes, path));
    onTheWay += 1;
    try {
      const response = await fetch(input, gate ? { ...init, signal: null } : init);
      if (!gate) return response;
      onTheWay -= 1;
      try {
        await new Promise<void>((resolve, reject) => {
          void gate.through.then(resolve);
          const abort = () => reject(new DOMException("The operation was aborted.", "AbortError"));
          if (gate.deaf) return;
          if (init?.signal?.aborted) abort();
          init?.signal?.addEventListener("abort", abort);
        });
      } finally {
        onTheWay += 1;
      }
      return response;
    } finally {
      onTheWay -= 1;
    }
  };
}

// ---------------------------------------------------------------------------------------------
// The clock

const turn = () => new Promise<void>((resolve) => setImmediate(resolve));

/** Every answer that is not held has reached the page, and what the page asked for because of it. */
async function settled(): Promise<void> {
  await lazyPartsSettled();
  for (let quiet = 0; quiet < 10; quiet = onTheWay > 0 ? 0 : quiet + 1) await turn();
}

/** Lets `seconds` pass on the page, each answer in before the next second; 0 lets the answers in. */
export async function pass(seconds: number): Promise<void> {
  await vi.advanceTimersByTimeAsync(0);
  await settled();
  for (let second = 0; second < seconds; second += 1) {
    await vi.advanceTimersByTimeAsync(1000);
    for (const tick of ticks) tick();
    await settled();
  }
}

/** Lets time pass until `condition` holds; fails when it does not within `seconds`. */
export async function passUntil(condition: () => boolean, seconds: number, what: string): Promise<void> {
  await pass(0);
  for (let second = 0; !condition(); second += 1) {
    if (second === seconds) throw new Error(`${what}: not within ${seconds} s`);
    await pass(1);
  }
}

/** `axeViolations` on this clock: axe waits on timers, which nothing else moves here. */
export async function axeNow(root: Element = document.body): Promise<string[]> {
  let found: string[] | undefined;
  const run = axeViolations(root).then((violations) => (found = violations));
  while (found === undefined) await Promise.race([run, vi.advanceTimersByTimeAsync(1).then(turn)]);
  return found;
}

// ---------------------------------------------------------------------------------------------
// The stream

class Source {
  static all: Source[] = [];
  /** Whether a connection opens by itself. */
  static opens = true;
  onopen: ((e: Event) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  closed = false;
  private readonly listeners = new Map<string, ((e: Event) => void)[]>();
  readonly metrics: boolean;

  constructor(url: string) {
    this.metrics = url.includes("topics=metrics");
    Source.all.push(this);
    queueMicrotask(() => {
      if (this.metrics || Source.opens) this.open();
    });
  }
  addEventListener(type: string, listener: (e: Event) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  close() {
    this.closed = true;
  }
  open() {
    if (this.closed) return;
    this.onopen?.(new Event("open"));
    if (!this.metrics) return;
    for (const i of [0, 1, 2]) this.sample(i);
  }
  sample(i: number) {
    const metrics = mockMetricsSnapshot(1000 + i, { dns: true, dhcp: true, host: true }, new Date(Date.now() - (2 - i) * 1000));
    this.send("metrics", { topic: "metrics", kind: "metrics.snapshot", metrics });
  }
  send(type: string, data: object) {
    for (const listener of this.listeners.get(type) ?? []) listener(new MessageEvent(type, { data: JSON.stringify(data) }));
  }
}

function tab(): Source {
  const source = Source.all.filter((s) => !s.metrics && !s.closed).at(-1);
  if (!source) throw new Error("the tab has no open connection");
  return source;
}

/** The event stream of the tab, as the server drives it. */
export const stream = {
  /** Whether a connection opens by itself, the next ones too (it does unless a test says no). */
  opensByItself(value: boolean) {
    Source.opens = value;
  },
  open: () => tab().open(),
  /** The connection breaks; the page connects again within a second. */
  drop: () => tab().onerror?.(new Event("error")),
  /** An event of `topic`, without a store revision, as the server sends the changes of the findings. */
  event: (topic: Topic, params: Record<string, string> = {}) => tab().send(topic, { topic, kind: `${topic}.changed`, objects: [], deleted: [], params }),
  reset: () => tab().send("reset", { reason: "gap" }),
  /** What the session may read changed: the server ends the stream, and the page connects again. */
  accessChanged: () => tab().send("end", { reason: "access_changed" }),
  connections: () => Source.all.filter((s) => !s.metrics).length,
  /** One more snapshot of the metrics, on the stream that the start page has of its own for them. */
  sample: () => Source.all.filter((s) => s.metrics && !s.closed).forEach((s) => s.sample(2)),
};

/** The page's clock takes the time that a test has set: the jump to it is no time that passes on its page. */
export function tickNow(): void {
  for (const tick of ticks) tick();
}

/** The tests of the calling `describe` own the clock, the stream and the wire. */
export function ownThePage(): void {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date", "performance"], now: Date.now() });
    // The page's clock starts here too: the minutes of the test before are no time of this page, and
    // would bring its first beat forward.
    tickNow();
    sent.length = 0;
    held = [];
    onTheWay = 0;
    Source.all = [];
    Source.opens = true;
    vi.stubGlobal("fetch", wire(globalThis.fetch));
    vi.stubGlobal("EventSource", Source);
    // jsdom has no EventSource, and the tab's stream looked for one when its module loaded.
    Reflect.set(events, "supported", true);
  });
  afterEach(() => {
    cleanup();
    events.stop();
    Reflect.set(events, "supported", false);
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });
}

// ---------------------------------------------------------------------------------------------
// The state of the mock server. None of these tells the page: a change without an event is one
// whose event was lost.

let someJob: MockJobRecord | undefined;

/** One network with `inUse` addresses in use in the first VRF of the mock; the second VRF has none. */
export function networks(inUse: number, level: TreeNode["level"] = "normal"): void {
  const node: TreeNode = {
    id: IPAM_IDS.prefix.lan,
    cidr: "192.0.2.0/24",
    role: "network",
    status: "active",
    level,
    children: 0,
    depth: 0,
    utilization: { percent: inUse / 2.54, in_use: String(inUse), capacity: "254" } as TreeNode["utilization"],
  };
  server.use(
    http.get("*/api/v1/prefixes/tree", ({ request }) => {
      const vrf = new URL(request.url).searchParams.get("vrf");
      return HttpResponse.json({ nodes: vrf === IPAM_IDS.vrf.default ? [node] : [], revision: db.revision, vrf });
    }),
  );
}

/** The jobs of the server: one in each of `states`. */
export function jobs(...states: JobState[]): void {
  const seed = someJob;
  if (!seed) throw new Error("allWell has not run");
  jobStore.jobs = states.map((state, i) => {
    const rec = structuredClone(seed);
    rec.job.id = `0190d1c2-0000-7000-8000-${String(i).padStart(12, "0")}`;
    rec.job.state = state;
    return rec;
  });
}

/** Findings to act on, in IPAM, both in the list and in the counts; `review` ones as well. */
export function alarms(act: number, review = 0): void {
  setMockFindingsExtra({ ipam: { act, review } });
}

/** Nothing is wrong: no finding, no job, 120 addresses in use in one network, two connectors that are healthy. */
export function allWell(): void {
  reconcileState().proposals.clear();
  ipamState().levels.clear();
  chooseRoot(rootDecision().candidates[0]!.source, "*");
  mockTopologyDecisions.iotHosts.clear();
  someJob = structuredClone(findJob(MOCK_JOB_IDS.importRunning));
  jobs();
  for (const connector of instanceList()) {
    connector.enabled = true;
    connector.last_run = null;
    connector.health = { ...connector.health, process: runningProcess("1.0.0"), remote: null, remote_error: null };
  }
  networks(120);
}

// ---------------------------------------------------------------------------------------------
// What the page says

/**
 * The start page in the shell, with the tab's stream, six seconds after it opened: the first
 * answers and the first opening are over, and the next beat is at least 19 s away. `site` changes
 * the state of the server before the sign-in, `wire` the wire after it; `page` stands in for the
 * start page.
 */
export async function openStart(options: { site?: (() => void) | undefined; wire?: () => void; page?: Component } = {}): Promise<void> {
  await signInAlex({
    prepare: () => {
      allWell();
      options.site?.();
    },
  });
  options.wire?.();
  const Page = options.page ?? Dashboard;
  renderRoute(() => <Shell><Page /></Shell>, { url: "/" });
  events.start();
  await pass(6);
}

const text = () => document.body.textContent ?? "";
const element = (testid: string) => document.querySelector<HTMLElement>(`[data-testid="${testid}"]`);

/** The number of a block of the health row; null for a dash. */
export const metric = (name: "v4" | "v6" | "findings" | "jobs" | "alarms" | "connectors"): string | null =>
  element(name === "connectors" ? "dashboard-connectors" : `dashboard-health-${name}`)?.dataset.value ?? null;

/** Whether the page says `words`; a number at their start is the whole number. */
export const says = (words: string): boolean => new RegExp((/^\d/.test(words) ? "(?<!\\d)" : "") + words).test(text());

/** What the status bar says. */
export const statusBar = (): string => document.querySelector(".statusbar")?.textContent ?? "";

/** The zeros and the calm words of the start page, of Jobs and of Discovery, as patterns for `says`. */
const CALM = [
  "All clear",
  "Healthy",
  "0 running",
  "0 waiting(?! for you)",
  "0 waiting for you",
  "0 to act on",
  "0 to review",
  "0 info",
  "No prefix over its threshold",
  "None enabled",
  "Nothing is running",
  "Nothing needs a decision",
  "No proposal matches the filter",
  "No jobs yet",
];

/** Every zero and every calm word that the page says. */
export function calm(): string[] {
  const zeros = [...document.querySelectorAll<HTMLElement>("[data-testid='dashboard-health'] [data-value='0']")].map((e) => e.dataset.testid ?? "");
  const healthy = /\d+\/\d+ healthy/.exec(text())?.[0];
  return [...CALM.filter(says), ...zeros, ...(healthy ? [healthy] : [])];
}

/** The lines of the strip on the start page, by their test ids. */
export const strip = (): (string | null)[] =>
  [...(element("dashboard-attention")?.children ?? [])].map((line) => (line.matches("[data-testid]") ? line : line.querySelector("[data-testid]"))?.getAttribute("data-testid") ?? null);

/** The rail: the count of each area that has one, and "–" for an area whose findings are unknown. */
export function rail(): Record<string, string> {
  const marks = [...document.querySelectorAll<HTMLElement>(".rail a")].flatMap((a) => {
    const mark = a.querySelector("[data-testid='rail-badge'], [data-testid='rail-unknown']");
    return mark ? [[a.dataset.area ?? "", mark.textContent?.trim() ?? ""]] : [];
  });
  return Object.fromEntries(marks) as Record<string, string>;
}

/** The class of the dot of the node in the top bar: `live`, `warn` or `bad`. */
export const dot = (): string => element("node-chip")?.querySelector(".dot")?.className.replace("dot ", "") ?? "";
