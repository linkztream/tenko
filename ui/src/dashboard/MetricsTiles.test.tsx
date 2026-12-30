import { render, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { axeViolations } from "../app/testing/axe";
import { setLocale } from "../i18n";
import { mockMetricsSnapshot } from "../api/mock/metrics-model";
import { emptyHistory, GIB, pushSnapshot, type MetricsDhcp, type MetricsDns, type MetricsHost, type MetricsSample, type MetricsSnapshot } from "./metrics";
import goldenMetrics from "../../../docs/api/examples/metrics-stream.jsonl?raw";
import MetricsTiles from "./MetricsTiles";

/** A stand-in for EventSource that the tests feed. */
class FakeSource {
  static all: FakeSource[] = [];
  readonly url: string;
  onopen: ((e: Event) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  closed = false;
  private listeners = new Map<string, ((e: Event) => void)[]>();

  constructor(url: string) {
    this.url = url;
    FakeSource.all.push(this);
  }
  addEventListener(type: string, fn: (e: Event) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.closed = true;
  }
  open() {
    this.onopen?.(new Event("open"));
  }
  emit(type: string, data: unknown) {
    const event = new MessageEvent(type, { data: JSON.stringify(data) });
    for (const fn of this.listeners.get(type) ?? []) fn(event);
  }
  static last(): FakeSource {
    const source = FakeSource.all[FakeSource.all.length - 1];
    if (!source) throw new Error("no stream");
    return source;
  }
}

function sample(node: number | null, patch: Partial<MetricsSample> = {}): MetricsSample {
  return {
    node,
    at: "2026-10-14T12:00:00Z",
    interval_ms: 1000,
    api: { requests_per_second: 12.5, p50_ms: 0.8, p99_ms: 24 },
    store: { data_bytes: 4_096, file_bytes: 1_500_000, commit_p99_ms: 3.2 },
    raft: { role: node === null ? null : "leader", term: 3, lag: [{ node: node ?? 1, entries: 0 }] },
    jobs: { running: 2, waiting: 1 },
    ingest: { batches_per_second: 0.5, facts_per_second: 40 },
    sse: { subscribers: 4 },
    nodes: [{ node: 1001, buffer_batches: 7, drops: 2 }],
    ...patch,
  };
}

function snapshot(nodes: MetricsSample[], cluster: MetricsSample): MetricsSnapshot {
  return { nodes, cluster };
}

function send(source: FakeSource, value: MetricsSnapshot) {
  source.emit("metrics", { topic: "metrics", kind: "metrics.snapshot", metrics: value });
}

function mount(props: { diskLow?: boolean } = {}) {
  return render(() => <MetricsTiles diskLow={props.diskLow} streamOptions={{ createEventSource: (url) => new FakeSource(url) as unknown as EventSource }} />);
}

const tile = (name: string) => screen.getByTestId(`metrics-tile-${name}`);

/** The parts of a tile, in order: every tile has the same four. */
const SHAPE = ["H4", "tile-value", "metrics-chart", "metrics-foot"];
const parts = (el: HTMLElement) => [...el.children].map((child) => (child.tagName === "H4" ? "H4" : child.className));

beforeEach(async () => {
  FakeSource.all = [];
  await setLocale("en");
});

afterEach(async () => {
  await setLocale("en");
});

describe("metrics tiles", () => {
  it("open a stream of their own on the metrics topic and close it when the page goes", async () => {
    const { unmount } = mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    const url = new URL(source.url, "http://localhost");
    expect(url.pathname).toBe("/api/v1/events");
    expect(url.searchParams.get("topics")).toBe("metrics");
    expect(screen.getByTestId("metrics-tiles").dataset.state).toBe("connecting");
    source.open();
    await waitFor(() => expect(screen.getByTestId("metrics-tiles").dataset.state).toBe("live"));
    expect(screen.getByTestId("metrics-waiting")).toBeTruthy();
    expect(tile("requests").dataset.value).toBeUndefined();
    // Before the first sample every tile is there, in its full shape, with an empty chart.
    expect(screen.getAllByTestId(/^metrics-tile-/)).toHaveLength(8);
    for (const el of screen.getAllByTestId(/^metrics-tile-/)) {
      expect(parts(el)).toEqual(SHAPE);
      expect(within(el).getByRole("slider").querySelector("canvas")).not.toBeNull();
      expect(within(el).getByRole("slider").dataset.buckets).toBe("0");
    }
    expect(screen.getByTestId("metrics-group-controller").textContent).toBe("Controller");
    expect(screen.queryByTestId("metrics-group-dns")).toBeNull();
    unmount();
    expect(source.closed).toBe(true);
  });

  it("show the numbers of the newest sample", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    source.open();
    for (const rate of [10, 20, 30]) {
      const own = sample(1, { api: { requests_per_second: rate, p50_ms: 0.8, p99_ms: 24 } });
      send(source, snapshot([own], { ...own, node: null, raft: { ...own.raft, role: null } }));
    }
    await waitFor(() => expect(tile("requests").dataset.value).toBe("30"));
    expect(screen.queryByTestId("metrics-waiting")).toBeNull();
    expect(screen.getByTestId("metrics-tiles").dataset.controllers).toBe("1");
    expect(tile("requests").textContent).toContain("p50 0.8 ms, p99 24 ms");
    expect(tile("commit").dataset.value).toBe("3.2");
    expect(tile("store").dataset.value).toBe("1500000");
    expect(tile("store").textContent).toContain("1.5M");
    expect(tile("store").textContent).toContain("4.1KB of live data in memory");
    expect(tile("raft").dataset.value).toBe("0");
    expect(tile("jobs").dataset.value).toBe("2");
    expect(tile("jobs").textContent).toContain("1 job waiting");
    expect(tile("ingest").dataset.value).toBe("40");
    expect(tile("ingest").textContent).toContain("0.5 batches per second");
    expect(tile("sse").dataset.value).toBe("4");
    expect(tile("nodes").dataset.value).toBe("7");
    expect(tile("nodes").textContent).toContain("1 node connected, 2 batches dropped");
    const rows = within(tile("raft")).getAllByTestId("metrics-raft-node");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.dataset).toMatchObject({ node: "1", role: "leader", lag: "0", state: "current" });
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("show the cluster's sum and one Raft row per controller, marking silent and older ones", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    const leader = sample(1, {
      raft: {
        role: "leader",
        term: 5,
        lag: [
          { node: 1, entries: 0 },
          { node: 2, entries: 12 },
          { node: 3, entries: 3 },
        ],
      },
    });
    const silent = { ...sample(2, { raft: { role: "follower", term: 5, lag: [{ node: 2, entries: 9 }] } }), stale: true };
    const older = { ...sample(3, { raft: { role: null, term: 0, lag: [] } }), unsupported: true };
    const cluster = sample(null, {
      api: { requests_per_second: 99, p50_ms: 1, p99_ms: 40 },
      raft: { role: null, term: 5, lag: leader.raft.lag },
    });
    send(source, snapshot([leader, silent, older], cluster));
    await waitFor(() => expect(tile("requests").dataset.value).toBe("99"));
    expect(screen.getByTestId("metrics-tiles").dataset.controllers).toBe("3");
    expect(tile("raft").dataset.value).toBe("12");
    const rows = within(tile("raft")).getAllByTestId("metrics-raft-node");
    expect(rows.map((row) => ({ ...row.dataset }))).toEqual([
      { testid: "metrics-raft-node", node: "1", role: "leader", lag: "0", state: "current" },
      { testid: "metrics-raft-node", node: "2", role: "follower", lag: "12", state: "stale" },
      { testid: "metrics-raft-node", node: "3", lag: "3", state: "unsupported" },
    ]);
    expect(rows[1]!.textContent).toContain("No answer");
    expect(rows[2]!.textContent).toContain("Older version");
    expect(rows[1]!.textContent).toContain("12 entries behind");
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("ignore other events and show an idle API and an in-memory store in words", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    source.emit("metrics", { topic: "metrics", kind: "something.else", metrics: {} });
    source.emit("metrics", { topic: "metrics", kind: "metrics.snapshot" });
    expect(screen.getByTestId("metrics-waiting")).toBeTruthy();
    const idle = sample(1, {
      api: { requests_per_second: 0 },
      store: { data_bytes: 2_048 },
      nodes: [{ node: 1001, buffer_batches: 0 }],
    });
    send(source, snapshot([idle], idle));
    await waitFor(() => expect(tile("requests").dataset.value).toBe("0"));
    expect(tile("requests").textContent).toContain("No requests in the last second");
    expect(tile("commit").dataset.value).toBeUndefined();
    expect(tile("commit").textContent).toContain("No writes in the last second");
    expect(tile("store").dataset.value).toBe("2048");
    expect(tile("store").textContent).toContain("In memory only, nothing on disk");
    expect(tile("nodes").textContent).toContain("1 node connected");
    expect(tile("nodes").textContent).not.toContain("dropped");
  });

  it("speak Swedish", async () => {
    await setLocale("sv");
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1);
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("jobs").dataset.value).toBe("2"));
    const root = screen.getByTestId("metrics-tiles");
    expect(root.textContent).toContain("Mätvärden i realtid");
    expect(tile("jobs").textContent).toContain("1 jobb väntar");
    expect(tile("nodes").textContent).toContain("1 nod ansluten, 2 omgångar kastade");
    expect(within(tile("raft")).getByTestId("metrics-raft-node").textContent).toContain("ledare");
  });
});

function dnsPart(patch: Partial<MetricsDns> = {}): MetricsDns {
  return {
    queries_per_second: 1_250,
    transports: { udp: 1_000, tcp: 50, dot: 150, doh: 50 },
    p50_ms: 0.3,
    p99_ms: 18,
    rcodes: { noerror: 1_000, nxdomain: 150, servfail: 50, refused: 25, other: 25 },
    cache: { hit_ratio: 0.82, hits_per_second: 410, misses_per_second: 90, stale_per_second: 1.5, entries: 8_400 },
    upstreams: { queries_per_second: 90, p99_ms: 42 },
    blocked: [
      { list: "ads", per_second: 30 },
      { list: "malware", per_second: 2 },
      { list: "trackers", per_second: 12 },
      { list: "telemetry", per_second: 5 },
      { list: "quiet", per_second: 0 },
    ],
    connections: { dot: 6, doh: 3 },
    log_dropped_per_second: 0,
    ...patch,
  };
}

const DNS_TILES = ["dns-queries", "dns-cache", "dns-answers", "dns-blocked", "dns-upstreams", "dns-encrypted"];

describe("DNS tiles", () => {
  it("are not shown while no controller runs the dns role", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1);
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("requests").dataset.value).toBe("12.5"));
    for (const name of DNS_TILES) expect(screen.queryByTestId(`metrics-tile-${name}`)).toBeNull();
  });

  it("follow the other tiles with the queries, the cache, the answers, the lists, the upstreams and the connections", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    for (const qps of [900, 1_100, 1_250]) {
      const own = sample(1, { dns: dnsPart({ queries_per_second: qps }) });
      send(source, snapshot([own], own));
    }
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("1250"));
    expect([...screen.getByTestId("metrics-tiles").querySelectorAll("[data-testid^='metrics-tile-']")].map((el) => el.getAttribute("data-testid"))).toEqual(
      ["requests", "commit", "store", "raft", "jobs", "ingest", "sse", "nodes", ...DNS_TILES].map((name) => `metrics-tile-${name}`),
    );
    expect(tile("dns-queries").textContent).toContain("1.3K");
    expect(tile("dns-queries").textContent).toContain("p50 0.3 ms, p99 18 ms");
    expect(screen.getByTestId("metrics-dns-log-dropped").dataset.state).toBe("idle");
    expect(screen.getByTestId("metrics-dns-log-dropped").textContent).toBe("");
    expect(tile("dns-cache").dataset.value).toBe("82");
    expect(tile("dns-cache").textContent).toContain("8.4K entries, 1.5 stale/s");
    expect(within(tile("dns-cache")).getByTestId("metrics-window").textContent).toBe("Last 30 s");
    expect(tile("dns-answers").textContent).toContain("NOERROR share and rates, last 30 s");
    // Every tile draws the same history chart, the ratio tiles included.
    for (const name of DNS_TILES) expect(within(tile(name)).getByTestId(`metrics-history-${name}`).getAttribute("role")).toBe("slider");
    expect(tile("dns-answers").dataset.value).toBe("80");
    const rcodes = within(tile("dns-answers")).getAllByTestId("metrics-dns-rcode");
    expect(rcodes.map((row) => [row.dataset.rcode, row.dataset.rate])).toEqual([
      ["noerror", "1000"],
      ["nxdomain", "150"],
      ["servfail", "50"],
      ["refused", "25"],
      ["other", "25"],
    ]);
    expect(rcodes[0]!.textContent).toBe("NOERROR1,000/s");
    expect(rcodes[4]!.textContent).toContain("Other");
    expect(tile("dns-blocked").dataset.value).toBe("49");
    expect(tile("dns-blocked").textContent).toContain("5 lists have blocked queries");
    const lists = within(tile("dns-blocked")).getAllByTestId("metrics-dns-list");
    expect(lists.map((row) => [row.dataset.list, row.dataset.rate])).toEqual([
      ["ads", "30"],
      ["trackers", "12"],
      ["telemetry", "5"],
    ]);
    expect(tile("dns-upstreams").dataset.value).toBe("90");
    expect(tile("dns-upstreams").textContent).toContain("Round trip p99 42 ms");
    expect(tile("dns-encrypted").dataset.value).toBe("9");
    expect(tile("dns-encrypted").textContent).toContain("DoT 6, DoH 3");
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("have the shape of the other tiles, their lists inside the chart area, in a group of their own", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dns: dnsPart({ log_dropped_per_second: 1 }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("1250"));
    for (const el of screen.getAllByTestId(/^metrics-tile-/)) expect(parts(el), el.dataset.testid).toEqual(SHAPE);
    const chart = (name: string) => tile(name).querySelector<HTMLElement>(".metrics-chart")!;
    expect(within(chart("raft")).getAllByTestId("metrics-raft-node")).toHaveLength(1);
    expect(within(chart("dns-answers")).getAllByTestId("metrics-dns-rcode")).toHaveLength(5);
    expect(within(chart("dns-answers")).getByRole("slider")).toBeTruthy();
    expect(chart("dns-answers").querySelector(".metrics-rows-pairs")).not.toBeNull();
    expect(within(chart("dns-blocked")).getAllByTestId("metrics-dns-list")).toHaveLength(3);
    // The warning is the second line of the footer, the window the first line of the ratio tiles.
    const foot = (name: string) => tile(name).querySelector<HTMLElement>(".metrics-foot")!;
    expect(within(foot("dns-queries")).getByTestId("metrics-dns-log-dropped").dataset.state).toBe("dropping");
    expect(foot("dns-cache").firstElementChild?.getAttribute("data-testid")).toBe("metrics-window");
    // The answers tile says only its window, which may take both lines.
    expect(foot("dns-answers").children).toHaveLength(1);
    // The DNS tiles follow their own heading, after the controller's tiles.
    const grid = screen.getByTestId("metrics-tiles").querySelector(".metrics-grid")!;
    expect([...grid.children].map((el) => el.getAttribute("data-testid")!.replace(/^metrics-(tile|group)-/, ""))).toEqual([
      "controller",
      "requests",
      "commit",
      "store",
      "raft",
      "jobs",
      "ingest",
      "sse",
      "nodes",
      "dns",
      ...DNS_TILES,
    ]);
  });

  it("say when the role is idle, has no lists, serves no encrypted transport and drops log entries", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const idle = sample(1, {
      dns: dnsPart({
        queries_per_second: 0,
        transports: { udp: 0, tcp: 0, dot: 0, doh: 0 },
        p50_ms: null,
        p99_ms: null,
        rcodes: { noerror: 0, nxdomain: 0, servfail: 0, refused: 0, other: 0 },
        cache: { hit_ratio: null, hits_per_second: 0, misses_per_second: 0, stale_per_second: 0, entries: 0 },
        upstreams: { queries_per_second: 0 },
        blocked: [],
        connections: null,
        log_dropped_per_second: 3.5,
      }),
    });
    send(FakeSource.last(), snapshot([idle], idle));
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("0"));
    expect(tile("dns-queries").textContent).toContain("No queries in the last second");
    expect(screen.getByTestId("metrics-dns-log-dropped").dataset.state).toBe("dropping");
    expect(screen.getByTestId("metrics-dns-log-dropped").textContent).toBe("3.5 query log entries dropped per second");
    expect(tile("dns-cache").dataset.value).toBeUndefined();
    expect(tile("dns-answers").dataset.value).toBeUndefined();
    expect(tile("dns-blocked").dataset.value).toBe("0");
    expect(tile("dns-blocked").textContent).toContain("No list has blocked a query");
    expect(within(tile("dns-blocked")).queryAllByTestId("metrics-dns-list")).toHaveLength(0);
    expect(tile("dns-upstreams").textContent).toContain("No upstream answered in the last second");
    // The encrypted connections keep their tile, without a number.
    expect(tile("dns-encrypted").dataset.value).toBeUndefined();
    expect(tile("dns-encrypted").textContent).toContain("Neither DoT nor DoH is served");
    expect(parts(tile("dns-encrypted"))).toEqual(SHAPE);
  });

  it("show the share of the last 30 seconds, not of the newest second, and keep it through quiet seconds", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    const cache = (hits: number, misses: number) => ({ hit_ratio: hits + misses > 0 ? hits / (hits + misses) : null, hits_per_second: hits, misses_per_second: misses, stale_per_second: 0, entries: 10 });
    const rcodes = (noerror: number, nxdomain: number) => ({ noerror, nxdomain, servfail: 0, refused: 0, other: 0 });
    for (const [hits, misses, ok, nx] of [[1, 0, 1, 0], [0, 3, 1, 2], [0, 0, 0, 0]] as const) {
      const own = sample(1, { dns: dnsPart({ cache: cache(hits, misses), rcodes: rcodes(ok, nx) }) });
      send(source, snapshot([own], own));
    }
    // The newest second is quiet, so its own ratio is absent, yet the window has queries: 1 hit of 4.
    await waitFor(() => expect(tile("dns-cache").dataset.value).toBe("25"));
    expect(tile("dns-answers").dataset.value).toBe("50");
  });

  it("show the answer rates over the 30 seconds of the headline, so a quiet tile does not read zero beside its share", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    const t0 = Date.parse("2026-10-14T12:00:00Z");
    const none = { noerror: 0, nxdomain: 0, servfail: 0, refused: 0, other: 0 };
    // One NOERROR answer in 12 seconds, in the first completed bucket; the newest second is quiet.
    for (let s = 0; s < 12; s++) {
      const own = sample(1, { at: new Date(t0 + s * 1000).toISOString(), dns: dnsPart({ rcodes: s === 2 ? { ...none, noerror: 1 } : none }) });
      send(source, snapshot([own], own));
    }
    await waitFor(() => expect(tile("dns-answers").dataset.value).toBe("100"));
    const noerror = within(tile("dns-answers")).getAllByTestId("metrics-dns-rcode")[0]!;
    expect(noerror.dataset.rate).toBe("0.1");
    expect(noerror.textContent).toBe("NOERROR0.1/s");
    expect(tile("dns-answers").textContent).toContain("NOERROR share and rates, last 30 s");
  });

  it("speak Swedish", async () => {
    await setLocale("sv");
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dns: dnsPart({ log_dropped_per_second: 2 }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("1250"));
    expect(tile("dns-queries").textContent).toContain("DNS-frågor");
    expect(screen.getByTestId("metrics-dns-log-dropped").textContent).toContain("poster i frågeloggen kastade per sekund");
    expect(tile("dns-cache").textContent).toContain("Träffandel i cachen");
    expect(tile("dns-cache").textContent).toContain("Senaste 30 s");
    expect(tile("dns-answers").textContent).toContain("Andel NOERROR och frekvens, senaste 30 s");
    expect(tile("dns-answers").textContent).toContain("Övriga");
    expect(tile("dns-blocked").textContent).toContain("5 listor har blockerat frågor");
    expect(tile("dns-upstreams").textContent).toContain("Svarstid p99 42 ms");
    expect(tile("dns-encrypted").textContent).toContain("Krypterade anslutningar");
    expect(screen.getByTestId("metrics-group-dns").textContent).toBe("DNS");
  });
});

// WP10.4: the tiles of the recursive resolver, beside the upstream tile while the sample's DNS
// part carries `recursion`. A sample without it keeps the six DNS tiles above.
const RECURSION_TILES = ["dns-subqueries", "dns-validation"];
/** The DNS tiles of a sample that carries `recursion`: the two new ones follow the upstreams. */
const DNS_TILES_WITH_RECURSION = ["dns-queries", "dns-cache", "dns-answers", "dns-blocked", "dns-upstreams", ...RECURSION_TILES, "dns-encrypted"];

function recursionPart(patch: Partial<NonNullable<MetricsDns["recursion"]>> = {}): NonNullable<MetricsDns["recursion"]> {
  return {
    subqueries_per_second: 320,
    validation: { secure: 48, insecure: 31, bogus: 0.5, indeterminate: 1.25 },
    ...patch,
  };
}

describe("recursion tiles", () => {
  it("are not shown while the sample's DNS part has no recursion, whether it is absent or null", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    const without = sample(1, { dns: dnsPart() });
    send(source, snapshot([without], without));
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("1250"));
    for (const name of RECURSION_TILES) expect(screen.queryByTestId(`metrics-tile-${name}`)).toBeNull();
    expect(screen.queryAllByTestId("metrics-dns-validation")).toHaveLength(0);
    const nulled = sample(1, { dns: dnsPart({ recursion: null }) });
    send(source, snapshot([nulled], nulled));
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("1250"));
    for (const name of RECURSION_TILES) expect(screen.queryByTestId(`metrics-tile-${name}`)).toBeNull();
    expect([...screen.getByTestId("metrics-tiles").querySelectorAll("[data-testid^='metrics-tile-dns']")].map((el) => el.getAttribute("data-testid"))).toEqual(
      DNS_TILES.map((name) => `metrics-tile-${name}`),
    );
  });

  it("follow the upstream tile with the sub-queries and the validation outcomes, before the encrypted connections", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    for (const rate of [200, 260, 320]) {
      const own = sample(1, { dns: dnsPart({ recursion: recursionPart({ subqueries_per_second: rate }) }) });
      send(source, snapshot([own], own));
    }
    await waitFor(() => expect(tile("dns-subqueries").dataset.value).toBe("320"));
    expect([...screen.getByTestId("metrics-tiles").querySelectorAll("[data-testid^='metrics-tile-']")].map((el) => el.getAttribute("data-testid"))).toEqual(
      ["requests", "commit", "store", "raft", "jobs", "ingest", "sse", "nodes", ...DNS_TILES_WITH_RECURSION].map((name) => `metrics-tile-${name}`),
    );
    expect(tile("dns-subqueries").querySelector("h4")?.textContent).toBe("Sub-queries");
    expect(tile("dns-subqueries").textContent).toContain("320");
    expect(tile("dns-subqueries").textContent).toContain("/s");
    expect(tile("dns-subqueries").textContent).toContain("Queries to authorities, validation included");
  });

  it("show the outcomes validated per second in total, a row each for secure, insecure and bogus, and the indeterminate rate in the footer", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dns: dnsPart({ recursion: recursionPart() }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-validation").dataset.value).toBe("80.75"));
    expect(tile("dns-validation").querySelector("h4")?.textContent).toBe("Validation");
    const rows = within(tile("dns-validation")).getAllByTestId("metrics-dns-validation");
    expect(rows.map((row) => [row.dataset.state, row.dataset.rate])).toEqual([
      ["secure", "48"],
      ["insecure", "31"],
      ["bogus", "0.5"],
    ]);
    expect(rows[0]?.textContent).toBe("Secure48/s");
    expect(rows[1]?.textContent).toBe("Insecure31/s");
    expect(rows[2]?.textContent).toBe("Bogus0.5/s");
    expect(tile("dns-validation").textContent).toContain("Indeterminate 1.3/s");
    // The list sits inside the chart area, as the lists of the other DNS tiles do.
    expect(within(tile("dns-validation").querySelector<HTMLElement>(".metrics-chart")!).getAllByTestId("metrics-dns-validation")).toHaveLength(3);
  });

  it("show a resolver that has validated nothing as zero, not as missing", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, {
      dns: dnsPart({ recursion: recursionPart({ subqueries_per_second: 0, validation: { secure: 0, insecure: 0, bogus: 0, indeterminate: 0 } }) }),
    });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-validation").dataset.value).toBe("0"));
    expect(tile("dns-subqueries").dataset.value).toBe("0");
    expect(within(tile("dns-validation")).getAllByTestId("metrics-dns-validation").map((row) => row.dataset.rate)).toEqual(["0", "0", "0"]);
    expect(tile("dns-validation").textContent).toContain("Indeterminate 0/s");
  });

  it("have the shape of the other tiles", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dns: dnsPart({ recursion: recursionPart() }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-validation").dataset.value).toBe("80.75"));
    for (const el of screen.getAllByTestId(/^metrics-tile-/)) expect(parts(el), el.dataset.testid).toEqual(SHAPE);
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("go when the resolver stops reporting", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    const running = sample(1, { dns: dnsPart({ recursion: recursionPart() }) });
    send(source, snapshot([running], running));
    await waitFor(() => expect(tile("dns-subqueries").dataset.value).toBe("320"));
    const stopped = sample(1, { dns: dnsPart() });
    send(source, snapshot([stopped], stopped));
    await waitFor(() => expect(screen.queryByTestId("metrics-tile-dns-subqueries")).toBeNull());
    expect(screen.queryByTestId("metrics-tile-dns-validation")).toBeNull();
    expect(tile("dns-upstreams")).toBeTruthy();
  });

  it("speak Swedish", async () => {
    await setLocale("sv");
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dns: dnsPart({ recursion: recursionPart() }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-subqueries").dataset.value).toBe("320"));
    expect(tile("dns-subqueries").querySelector("h4")?.textContent).toBe("Delfrågor");
    expect(tile("dns-subqueries").textContent).toContain("Frågor till auktoritativa servrar, validering inräknad");
    expect(tile("dns-validation").querySelector("h4")?.textContent).toBe("Validering");
    expect(within(tile("dns-validation")).getAllByTestId("metrics-dns-validation").map((row) => row.querySelector("span")?.textContent)).toEqual([
      "Säker",
      "Osäker",
      "Ogiltig",
    ]);
    expect(tile("dns-validation").textContent).toContain("Obestämd 1,3/s");
  });
});

// WP8.7: the DHCP tiles.
function dhcpPart(patch: Partial<MetricsDhcp> = {}): MetricsDhcp {
  return {
    leases_per_second: 40,
    ack_p99_ms: 8.5,
    naks_per_second: 0.5,
    declines_per_second: 0.25,
    active_leases: 1_200,
    abandoned_leases: 2,
    scopes: 4,
    fullest: [
      { scope: "192.0.2.0/26", utilization: 0.9 },
      { scope: "198.51.100.0/24", utilization: 0.6 },
      { scope: "203.0.113.0/25", utilization: 0.3 },
    ],
    ddns: { written: 6, removed: 2, refused: 1, failed: 0, skipped: 1, dropped: 0, queue: 3 },
    ...patch,
  };
}

const DHCP_TILES = ["dhcp-leases", "dhcp-ack", "dhcp-active", "dhcp-pools", "dhcp-naks", "dhcp-ddns"];

describe("DHCP tiles", () => {
  it("are not shown while no controller runs the dhcp role", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dns: dnsPart() });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("1250"));
    for (const name of DHCP_TILES) expect(screen.queryByTestId(`metrics-tile-${name}`)).toBeNull();
    expect(screen.queryByTestId("metrics-group-dhcp")).toBeNull();
  });

  it("follow the DNS tiles with the leases, the ACK time, the pools, the NAKs and DECLINEs and DDNS", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    for (const leases of [10, 25, 40]) {
      const own = sample(1, { dns: dnsPart(), dhcp: dhcpPart({ leases_per_second: leases }) });
      send(source, snapshot([own], own));
    }
    await waitFor(() => expect(tile("dhcp-leases").dataset.value).toBe("40"));
    expect([...screen.getByTestId("metrics-tiles").querySelectorAll("[data-testid^='metrics-tile-']")].map((el) => el.getAttribute("data-testid"))).toEqual(
      ["requests", "commit", "store", "raft", "jobs", "ingest", "sse", "nodes", ...DNS_TILES, ...DHCP_TILES].map((name) => `metrics-tile-${name}`),
    );
    expect(tile("dhcp-ack").dataset.value).toBe("8.5");
    expect(tile("dhcp-ack").textContent).toContain("Includes the commit");
    expect(tile("dhcp-active").dataset.value).toBe("1200");
    expect(tile("dhcp-active").textContent).toContain("2 addresses held back after a conflict or DECLINE");
    expect(tile("dhcp-pools").dataset.value).toBe("90");
    expect(tile("dhcp-pools").textContent).toContain("4 scopes with a pool");
    const pools = within(tile("dhcp-pools")).getAllByTestId("metrics-dhcp-pool");
    expect(pools.map((row) => [row.dataset.scope, row.dataset.value])).toEqual([
      ["192.0.2.0/26", "0.9"],
      ["198.51.100.0/24", "0.6"],
      ["203.0.113.0/25", "0.3"],
    ]);
    expect(pools[0]!.textContent).toContain("90%");
    expect(tile("dhcp-naks").dataset.value).toBe("0.75");
    expect(within(tile("dhcp-naks")).getByTestId("metrics-dhcp-nak").dataset.rate).toBe("0.5");
    expect(within(tile("dhcp-naks")).getByTestId("metrics-dhcp-decline").dataset.rate).toBe("0.25");
    expect(tile("dhcp-ddns").dataset.value).toBe("6");
    const outcomes = within(tile("dhcp-ddns")).getAllByTestId("metrics-dhcp-ddns");
    expect(outcomes.map((row) => [row.dataset.outcome, row.dataset.rate])).toEqual([
      ["written", "6"],
      ["removed", "2"],
      ["refused", "1"],
      ["failed", "0"],
    ]);
    expect(tile("dhcp-ddns").textContent).toContain("3 waiting");
    for (const name of DHCP_TILES) expect(parts(tile(name))).toEqual(SHAPE);
    expect(screen.getByTestId("metrics-group-dhcp").textContent).toBe("DHCP");
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("show the DHCP tiles without the DNS tiles, and say when there is no ACK and no pool", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dhcp: dhcpPart({ leases_per_second: 0, ack_p99_ms: null, scopes: 0, fullest: [] }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dhcp-leases").dataset.value).toBe("0"));
    expect(screen.queryByTestId("metrics-group-dns")).toBeNull();
    expect(tile("dhcp-ack").dataset.value).toBeUndefined();
    expect(tile("dhcp-ack").textContent).toContain("No ACK in the last second");
    expect(tile("dhcp-pools").dataset.value).toBeUndefined();
    expect(tile("dhcp-pools").textContent).toContain("No scope with a pool serves clients");
    expect(within(tile("dhcp-pools")).queryAllByTestId("metrics-dhcp-pool")).toHaveLength(0);
  });

  it("speak Swedish", async () => {
    await setLocale("sv");
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { dhcp: dhcpPart() });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("dhcp-leases").dataset.value).toBe("40"));
    expect(tile("dhcp-leases").textContent).toContain("Beviljade lån");
    expect(tile("dhcp-pools").textContent).toContain("Fullaste poolen");
    expect(tile("dhcp-ddns").textContent).toContain("Skrivna DDNS-namn");
  });
});

// OPS-20: the host tiles.
function hostPart(patch: Partial<MetricsHost> = {}): MetricsHost {
  return {
    cpu_percent: 25,
    memory_total: 16 * GIB,
    memory_available: 4 * GIB,
    disk_total: 100 * GIB,
    disk_available: 62.5 * GIB,
    ...patch,
  };
}

const HOST_TILES = ["host-cpu", "host-memory", "host-disk"];

describe("host tiles", () => {
  it("are not shown while the samples carry no host part", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1);
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("requests").dataset.value).toBe("12.5"));
    for (const name of HOST_TILES) expect(screen.queryByTestId(`metrics-tile-${name}`)).toBeNull();
    expect(screen.queryByTestId("metrics-group-host")).toBeNull();
  });

  it("follow the controller's tiles with the CPU share, the memory in use and the disk space available", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    for (const cpu of [10, 40, 25]) {
      const own = sample(1, { dns: dnsPart(), host: hostPart({ cpu_percent: cpu }) });
      send(source, snapshot([own], own));
    }
    await waitFor(() => expect(tile("host-cpu").dataset.value).toBe("25"));
    expect([...screen.getByTestId("metrics-tiles").querySelectorAll("[data-testid^='metrics-tile-']")].map((el) => el.getAttribute("data-testid"))).toEqual(
      ["requests", "commit", "store", "raft", "jobs", "ingest", "sse", "nodes", ...HOST_TILES, ...DNS_TILES].map((name) => `metrics-tile-${name}`),
    );
    expect(screen.getByTestId("metrics-group-host").textContent).toBe("Host");
    expect(tile("host-memory").dataset.value).toBe("75");
    expect(tile("host-memory").textContent).toContain("12 of 16 GiB in use");
    expect(tile("host-disk").dataset.value).toBe("62.5");
    expect(tile("host-disk").textContent).toContain("Available of 100 GiB on the data directory's file system");
    expect(tile("host-disk").dataset.state).toBeUndefined();
    expect(screen.queryByTestId("metrics-host-disk-low")).toBeNull();
    for (const name of HOST_TILES) expect(parts(tile(name))).toEqual(SHAPE);
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("show no number for a figure the node did not read, as on Windows, and say so", async () => {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { host: { disk_total: 100 * GIB, disk_available: 40 * GIB } });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("host-disk").dataset.value).toBe("40"));
    expect(tile("host-cpu").dataset.value).toBeUndefined();
    expect(tile("host-cpu").textContent).toContain("Not read yet, or not read on this host");
    expect(tile("host-memory").dataset.value).toBeUndefined();
    expect(tile("host-memory").textContent).toContain("Not read on this host");
  });

  it("turn the disk tile to the warning style while the status warns that the disk is low", async () => {
    mount({ diskLow: true });
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { host: hostPart({ disk_available: 4 * GIB }) });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("host-disk").dataset.value).toBe("4"));
    expect(tile("host-disk").dataset.state).toBe("low");
    expect(tile("host-disk").classList.contains("metrics-low")).toBe(true);
    expect(screen.getByTestId("metrics-host-disk-low").textContent).toBe("Low on space: free some room");
    expect(tile("host-cpu").dataset.state).toBeUndefined();
    expect(await axeViolations(screen.getByTestId("metrics-tiles"))).toEqual([]);
  });

  it("speak Swedish", async () => {
    await setLocale("sv");
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const own = sample(1, { host: hostPart() });
    send(FakeSource.last(), snapshot([own], own));
    await waitFor(() => expect(tile("host-cpu").dataset.value).toBe("25"));
    expect(screen.getByTestId("metrics-group-host").textContent).toBe("Värd");
    expect(tile("host-cpu").textContent).toContain("Värdens CPU");
    expect(tile("host-memory").textContent).toContain("12 av 16 GiB används");
    expect(tile("host-disk").textContent).toContain("Ledigt diskutrymme");
  });
});

// U3: the start page shares its one stream with the tiles; the cluster page draws the controller's alone.
describe("the tiles' stream and groups", () => {
  it("draw a stream they are given without opening one of their own", async () => {
    const shared = pushSnapshot(emptyHistory(), mockMetricsSnapshot(1, { dns: true }));
    render(() => <MetricsTiles live={{ history: () => shared, silent: () => false, state: () => "live", tiers: () => null, clock: () => null }} />);
    await screen.findByTestId("metrics-tile-dns-queries");
    expect(FakeSource.all).toHaveLength(0);
    expect(screen.getByTestId("metrics-tiles").dataset.state).toBe("live");
  });

  it("draw the controller's tiles alone with only=controller, whatever roles the sample has", async () => {
    const shared = pushSnapshot(emptyHistory(), mockMetricsSnapshot(1, { dns: true, dhcp: true, host: true }));
    render(() => <MetricsTiles only="controller" live={{ history: () => shared, silent: () => false, state: () => "live", tiers: () => null, clock: () => null }} />);
    await screen.findByTestId("metrics-group-controller");
    expect(screen.getAllByTestId(/^metrics-tile-/)).toHaveLength(8);
    expect(screen.queryByTestId("metrics-group-dns")).toBeNull();
    expect(screen.queryByTestId("metrics-group-dhcp")).toBeNull();
    expect(screen.queryByTestId("metrics-group-host")).toBeNull();
  });
});

// OPS-20: the tiles' two days of history, from the stream's first event and the snapshots' `closed`
// (the golden example of the stream, docs/api/examples/metrics-stream.jsonl).
describe("the tiles' history", () => {
  const [historyEvent, snapshotEvent] = goldenMetrics
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as { metrics?: MetricsSnapshot });
  const closedAfter = (seconds: number): MetricsSnapshot => {
    const metrics = structuredClone(snapshotEvent!.metrics!);
    for (const tier of metrics.closed![0]!.tiers) tier.start = new Date(Date.parse(tier.start) + seconds * 1000).toISOString();
    return metrics;
  };

  async function streamWithHistory() {
    mount();
    await waitFor(() => expect(FakeSource.all).toHaveLength(1));
    const source = FakeSource.last();
    source.open();
    source.emit("metrics", historyEvent);
    source.emit("metrics", snapshotEvent);
    await waitFor(() => expect(tile("dns-queries").dataset.value).toBe("750"));
    return source;
  }

  it("take the first history, append the closed buckets, and open the stream again on a hole or a reset, the second time after a wait", async () => {
    const source = await streamWithHistory();
    expect(FakeSource.all).toHaveLength(1);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      // The next closed buckets follow on: still the same stream.
      send(source, closedAfter(2));
      vi.advanceTimersByTime(0);
      expect(FakeSource.all).toHaveLength(1);
      // Closed buckets ten seconds on leave a hole: the stream is opened again at once for a fresh history.
      send(source, closedAfter(12));
      vi.advanceTimersByTime(0);
      expect(FakeSource.all).toHaveLength(2);
      expect(source.closed).toBe(true);
      // The stream's reset does the same, but a second time within a minute only after 5 s.
      FakeSource.last().emit("reset", { reason: "lagged", revision: 1 });
      vi.advanceTimersByTime(4999);
      expect(FakeSource.all).toHaveLength(2);
      vi.advanceTimersByTime(1);
      expect(FakeSource.all).toHaveLength(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("read each bucket by keyboard as the slider's value text, and name the keys and the text alternative", async () => {
    await streamWithHistory();
    const chart = screen.getByTestId("metrics-history-dns-queries");
    expect(chart.getAttribute("aria-label")).toBe(
      "DNS queries history. Left and Right step one bucket, with Shift ten; Page Up and Page Down change the resolution; Home and End go to the oldest and the newest; Escape closes the readout.",
    );
    expect(document.getElementById(chart.getAttribute("aria-describedby")!)?.dataset.testid).toBe("metrics-history-alt");
    chart.focus();
    // The newest bucket first: a second of the golden figures, at most a few seconds old.
    await waitFor(() => expect(chart.getAttribute("aria-valuetext")).toMatch(/^DNS queries, 12:00:0[23] PM · 1 sec · (now|\d+ seconds? ago): 75\d\/s\. 2 of 3 controllers reported\. Sum of the controllers/));
    expect(screen.getByTestId("metrics-history-readout").textContent).toContain("/s");
    // The oldest bucket, two days back, is before either controller started: no data, and why.
    chart.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
    await waitFor(() => expect(chart.getAttribute("aria-valuenow")).toBe("0"));
    expect(chart.getAttribute("aria-valuetext")).toContain(": No data.");
    expect(chart.getAttribute("aria-valuetext")).toContain("Controller 1 started at 05:00 AM; its history before that is missing.");
    // A share's scale is 0 to 100.
    const cache = screen.getByTestId("metrics-history-dns-cache");
    cache.focus();
    await waitFor(() => expect(cache.dataset.top).toBe("100"));
    chart.focus();
    // Escape closes the readout and keeps the focus.
    chart.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await waitFor(() => expect(screen.queryByTestId("metrics-history-readout")).toBeNull());
    expect(document.activeElement).toBe(chart);
  });

  it("pause and resume the motion of every chart for this browser, the numbers going on", async () => {
    await streamWithHistory();
    const button = screen.getByTestId("metrics-pause-motion");
    expect([button.textContent, button.getAttribute("aria-pressed")]).toEqual(["Pause motion", "false"]);
    button.click();
    await waitFor(() => expect(button.getAttribute("aria-pressed")).toBe("true"));
    expect(button.textContent).toBe("Pause motion");
    expect(localStorage.getItem("tenko-motion")).toBe("paused");
    button.click();
    await waitFor(() => expect(button.getAttribute("aria-pressed")).toBe("false"));
    expect(localStorage.getItem("tenko-motion")).toBeNull();
  });
});
