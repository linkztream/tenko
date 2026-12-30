// The list source against a paged list of the mock API: what a read again asks for, what a new
// path leaves on the page, and which read a waiting reread and the first load end with. Then, with
// requests that the test answers, what an event and an abort do to the read that runs.
import { waitFor } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { batch, createEffect, createRoot, createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import type { ApiEvent, EventStream } from "../api/events";
import { hold, server } from "../api/mock/node";
import { Problem } from "../api/mock/reply";
import { paginate } from "../api/mock/route";
import { createListSource, type ListSource, type ListSourceOptions } from "./source";

interface Item {
  id: string;
}

const LIST = "/api/v1/dns/zones/:id/records";
const unavailable = () => new Problem("sys.store.unavailable", { status: 503 }).reply.toResponse();

/** What the server holds, and the `limit` of every request that asked for it. */
let items: Item[];
let asked: number[];
let dispose: () => void;
/** What the event stream tells the source. */
let tell: { event: () => void; reset: () => void };

const some = (n: number): Item[] => Array.from({ length: n }, (_, i) => ({ id: `i${i}` }));

beforeEach(() => {
  asked = [];
  server.use(
    http.get(LIST, ({ request }) => {
      const url = new URL(request.url);
      asked.push(Number(url.searchParams.get("limit")));
      return HttpResponse.json(paginate(items, url, 1));
    }),
  );
});

afterEach(() => dispose());

/** A source over the list of zone `a`, which `setZone` changes; `setFilter` changes its query, `setEnabled` its flag. */
function open(options: Partial<ListSourceOptions<Item>> = {}) {
  const [zone, setZone] = createSignal("a");
  const [filter, setFilter] = createSignal("");
  const [enabled, setEnabled] = createSignal(true);
  const stream = {
    subscribe: (_: string, event: (e: ApiEvent) => void) => {
      tell = { ...tell, event: () => event({ topic: "dns", type: "dns", objects: [], deleted: [], revision: 2, data: {} }) };
      return () => undefined;
    },
    onReset: (_: string, reset: () => void) => {
      tell = { ...tell, reset };
      return () => undefined;
    },
    resumeFrom: () => undefined,
    state: () => "live",
  } as unknown as EventStream;
  const list = createRoot((end) => {
    dispose = end;
    return createListSource<Item>({
      path: "/api/v1/dns/zones/{id}/records",
      pathParams: () => ({ id: zone() }),
      query: () => ({ name: filter() || undefined }),
      rowId: (row) => row.id,
      enabled,
      topics: ["dns"],
      stream,
      ...options,
    });
  });
  return { list, setZone, setFilter, setEnabled };
}

/** Loads pages until the list shows `n` rows. */
async function shows(list: ListSource<Item>, n: number): Promise<void> {
  await waitFor(() => expect(list.initial()).toBe(false));
  while (list.rows().length < n) {
    const before = list.rows().length;
    list.loadMore();
    await waitFor(() => expect(list.rows().length).toBeGreaterThan(before));
  }
  expect(list.rows()).toHaveLength(n);
  asked = [];
}

const sum = (limits: number[]) => limits.reduce((a, b) => a + b, 0);

it("a first load asks once, also when the server does not fill its page", async () => {
  server.use(
    http.get(LIST, ({ request }) => {
      const url = new URL(request.url);
      asked.push(Number(url.searchParams.get("limit")));
      url.searchParams.set("limit", "10");
      return HttpResponse.json(paginate(items, url, 1));
    }),
  );
  items = some(30);
  const { list } = open();
  await waitFor(() => expect(list.initial()).toBe(false));
  expect([list.rows().length, asked.length]).toEqual([10, 1]);
});

describe("a read again of 1,200 rows", () => {
  it("takes two requests, finds the last row behind a new one, and asks for no more the next time", async () => {
    items = some(3000);
    const { list } = open({ maxLivePages: Infinity });
    await shows(list, 1200);
    items = [{ id: "new" }, ...items];
    await list.reread();
    expect(list.rows().slice(0, 2).map((r) => r.id)).toEqual(["new", "i0"]);
    expect(list.rows().map((r) => r.id)).toContain("i1199");
    expect(asked).toHaveLength(2);
    expect(Math.max(...asked)).toBeLessThanOrEqual(1000);
    const first = sum(asked);
    for (let i = 0; i < 3; i += 1) {
      asked = [];
      await list.reread();
      expect(asked).toHaveLength(2);
      expect(sum(asked)).toBeLessThanOrEqual(first);
    }
  });

  it("after a reset reads as many", async () => {
    items = some(3000);
    const { list } = open({ maxLivePages: Infinity });
    await shows(list, 1200);
    tell.reset();
    await waitFor(() => expect(list.loading()).toBe(false));
    expect(list.rows().length).toBeGreaterThanOrEqual(1200);
    expect(asked).toHaveLength(2);
  });

  it("after a reset of a list with the default limit takes five requests at most", async () => {
    items = some(9000);
    const { list } = open({ pageSize: 1000 });
    await shows(list, 7000);
    tell.reset();
    await waitFor(() => expect(list.loading()).toBe(false));
    expect(asked).toHaveLength(5);
    expect(list.rows()).toHaveLength(5000);
  });
});

describe("another list", () => {
  it.each([
    ["the read answers", true],
    ["the read fails", false],
  ])("a new path empties the rows at once, and they stay away when %s", async (_, good) => {
    items = some(3);
    const { list, setZone } = open();
    await shows(list, 3);
    const read = hold("get", LIST, { answer: good ? undefined : unavailable });
    items = [{ id: "of b" }];
    setZone("b");
    expect(list.rows()).toEqual([]);
    expect(list.initial()).toBe(true);
    read.release();
    await waitFor(() => expect(list.initial()).toBe(false));
    expect(list.rows()).toEqual(good ? items : []);
    expect(list.error() !== undefined).toBe(!good);
  });

  it("a new filter keeps them until its own rows are in", async () => {
    items = some(3);
    const { list, setFilter } = open();
    await shows(list, 3);
    const read = hold("get", LIST);
    items = [{ id: "of the filter" }];
    setFilter("i");
    expect(list.rows()).toEqual(some(3));
    read.release();
    await waitFor(() => expect(list.rows()).toEqual(items));
  });
});

describe("a read that takes the place of another", () => {
  it.each([
    ["answers", true],
    ["fails", false],
  ])("a waiting reread ends with the last read, when that %s", async (_, good) => {
    items = some(3);
    const { list } = open();
    await shows(list, 3);
    const read = hold("get", LIST, { answer: good ? undefined : unavailable });
    items = [{ id: "newest" }];
    let ended = 0;
    const reread = list.reread().then(() => (ended += 1));
    await waitFor(() => expect(read.held()).toBe(1));
    // Two reads, one after the other: the second takes the place of the first.
    for (const n of [2, 3]) {
      list.reload();
      await waitFor(() => expect(read.held()).toBe(n));
      expect(ended).toBe(0);
    }
    read.release();
    await reread;
    expect(list.loading()).toBe(false);
    expect(list.rows()).toEqual(good ? items : some(3));
  });

  it.each<[string, boolean]>([
    ["a reset", true],
    ["a reset whose read fails", false],
  ])("a first load that is interrupted by %s ends", async (_, good) => {
    items = some(3);
    const first = hold("get", LIST, { once: true });
    const { list } = open();
    await waitFor(() => expect(first.held()).toBe(1));
    if (!good) server.use(http.get(LIST, unavailable));
    tell.reset();
    await waitFor(() => expect(list.initial()).toBe(false));
    expect(list.loading()).toBe(false);
    expect(list.rows()).toEqual(good ? items : []);
    expect(list.error() !== undefined).toBe(!good);
    first.release();
  });
});

describe("while a read runs", () => {
  /** The requests of the list, in order: each waits for `answer`, and ends as a browser ends it when it is aborted. */
  let requests: { url: URL; aborted: () => boolean; answer: (response: Response) => Promise<void> }[];
  /** The timers run for a while, and everything that waited for no more than them is done. */
  const pass = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  const page = (...ids: string[]) => HttpResponse.json({ items: ids.map((id) => ({ id })), next_cursor: null, revision: 1 });
  const pageBefore = (next_cursor: string, ...ids: string[]) => HttpResponse.json({ items: ids.map((id) => ({ id })), next_cursor, revision: 1 });
  const ids = (list: ListSource<Item>) => list.rows().map((r) => r.id);
  const event = async () => {
    tell.event();
    await pass(200);
  };

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    requests = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(
      (url, init) =>
        new Promise((resolve, reject) => {
          const signal = init?.signal as AbortSignal;
          signal.addEventListener("abort", () => reject(new DOMException("The operation was aborted.", "AbortError")));
          requests.push({
            url: new URL(String(url), "http://localhost"),
            aborted: () => signal.aborted,
            answer: async (response) => {
              resolve(response);
              await vi.waitFor(() => expect(response.bodyUsed).toBe(true));
              await pass(0);
            },
          });
        }),
    );
  });
  afterEach(() => void vi.useRealTimers());

  it("events have one read after it, for all of them, and do not end it", async () => {
    const { list } = open();
    for (let i = 0; i < 3; i += 1) await event();
    expect(requests.map((r) => r.aborted())).toEqual([false]);
    await requests[0]?.answer(page("a"));
    expect([ids(list), list.initial(), list.error()]).toEqual([["a"], false, undefined]);
    expect(requests.map((r) => r.url.searchParams.get("at_least"))).toEqual([null, "2"]);
    expect(list.loading()).toBe(true);
    await requests[1]?.answer(page("a", "b"));
    expect([ids(list), list.loading(), requests.length]).toEqual([["a", "b"], false, 2]);
  });

  it("a reread ends with its own read, also when events come faster than the list is read", async () => {
    const { list } = open();
    await requests[0]?.answer(page("a"));
    let ended = false;
    void list.reread().then(() => (ended = true));
    for (let i = 0; i < 5; i += 1) await event();
    expect(ended).toBe(false);
    await requests[1]?.answer(page("saved"));
    expect([ended, ids(list)]).toEqual([true, ["saved"]]);
    expect(requests).toHaveLength(3);
  });

  it("a read that fails has the read for the event after it all the same", async () => {
    const { list } = open();
    await event();
    await requests[0]?.answer(unavailable());
    expect(list.error()).toBeDefined();
    await requests[1]?.answer(page("a"));
    expect([ids(list), list.error()]).toEqual([["a"], undefined]);
  });

  it.each([
    ["answers", true],
    ["fails", false],
  ])("events do not end the read of the next page, and have one read after it, when that %s", async (_, good) => {
    const { list } = open();
    await requests[0]?.answer(pageBefore("2", "a"));
    list.loadMore();
    for (let i = 0; i < 3; i += 1) await event();
    expect(requests.map((r) => r.aborted())).toEqual([false, false]);
    await requests[1]?.answer(good ? page("b") : unavailable());
    expect([ids(list), list.error() !== undefined]).toEqual([good ? ["a", "b"] : ["a"], !good]);
    expect(requests.map((r) => r.url.searchParams.get("at_least"))).toEqual([null, null, "2"]);
    await requests[2]?.answer(page("a", "b", "c"));
    expect([ids(list), list.loading(), list.error(), requests.length]).toEqual([["a", "b", "c"], false, undefined, 3]);
  });

  it("a grid that asks for the next page at the end of each read gets them all, also when events come faster than the list is read", async () => {
    const { list } = open();
    createRoot((end) => {
      onTestFinished(end);
      createEffect(() => list.hasMore() && !list.loading() && list.loadMore());
    });
    for (const [at, next] of ["2", "3", "4"].entries()) {
      await event();
      expect(requests[at]?.aborted()).toBe(false);
      await requests[at]?.answer(pageBefore(next, `of ${next}`));
    }
    expect(ids(list)).toEqual(["of 2", "of 3", "of 4"]);
    await requests[3]?.answer(page("last"));
    expect(ids(list)).toEqual(["of 2", "of 3", "of 4", "last"]);
    expect(requests.map((r) => r.url.searchParams.get("cursor"))).toEqual([null, "2", "3", "4", null]);
  });

  it("the next page is not read on when the list is switched off, and is asked for again when it is on", async () => {
    const { list, setEnabled } = open();
    await requests[0]?.answer(pageBefore("2", "a"));
    list.loadMore();
    setEnabled(false);
    await event();
    expect([requests[1]?.aborted(), list.loading(), requests.length]).toEqual([true, false, 2]);
    setEnabled(true);
    await requests[2]?.answer(pageBefore("2", "a"));
    expect([ids(list), list.error(), list.hasMore(), list.loading()]).toEqual([["a"], undefined, true, false]);
  });

  it.each<[string, (s: ReturnType<typeof open>) => void]>([
    ["the query", (s) => s.setFilter("i")],
    ["the path", (s) => s.setZone("b")],
    ["the enabled flag, off and on", (s) => (s.setEnabled(false), s.setEnabled(true))],
    ["a reload", (s) => s.list.reload()],
  ])("%s ends it, and the one read in its place is for an earlier event too", async (_, change) => {
    const source = open();
    await event();
    let ended = false;
    void source.list.reread().then(() => (ended = true));
    await event();
    const before = requests.length;
    change(source);
    await pass(0);
    expect(requests.map((r) => r.aborted())).toEqual([...Array<boolean>(before).fill(true), false]);
    expect(requests.at(-1)?.url.searchParams.get("at_least")).toBe("2");
    expect(ended).toBe(false);
    await requests.at(-1)?.answer(page("new"));
    expect([ended, ids(source.list), source.list.error()]).toEqual([true, ["new"], undefined]);
    expect(requests).toHaveLength(before + 1);
  });

  it.each<[string, (s: ReturnType<typeof open>) => void]>([
    ["its page is left", () => dispose()],
    ["the list is switched off", (s) => s.setEnabled(false)],
    ["the list is switched off and gets another path", (s) => batch(() => (s.setEnabled(false), s.setZone("b")))],
  ])("it ends without another in its place when %s, and the rows are not good then", async (_, leave) => {
    const source = open();
    await requests[0]?.answer(page("old"));
    let ended = false;
    void source.list.reread().then(() => (ended = true));
    await event();
    leave(source);
    await pass(200);
    expect(requests).toHaveLength(2);
    expect(requests[1]?.aborted()).toBe(true);
    expect(ended).toBe(true);
    expect(source.list.error()).toBeDefined();
  });
});
