// The live view of the DHCP lists against a page that states the revision its rows are complete
// at: an event newer than the page means read again, also when the read that the event caused
// comes back older than it (the role's table takes a commit after the store announced it). An
// event that comes while the list is read does not end that read.
import { HttpResponse } from "msw";
import { createEffect, createRoot, createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EventStream } from "../../api/events";
import { createListSource, type ListSource } from "../../grid/source";
import { createLiveRefresh, LEASE_TABLE } from "./live";

/** The real stream over a stand-in connection; `send` delivers a `dhcp` event at a revision, `reset` one that says to read anew. */
function fakeStream() {
  const listeners = new Map<string, (e: Event) => void>();
  const source = { addEventListener: (type: string, fn: (e: Event) => void) => listeners.set(type, fn), close: () => undefined };
  const stream = new EventStream({ createEventSource: () => source as unknown as EventSource, sessionActs: () => Promise.resolve(true) });
  const send = (revision: number) => {
    const data = JSON.stringify({ topic: "dhcp", revision, tables: [LEASE_TABLE] });
    listeners.get("dhcp")?.(new MessageEvent("dhcp", { data, lastEventId: String(revision) }));
  };
  const reset = () => listeners.get("reset")?.(new MessageEvent("reset", { data: "{}" }));
  return { stream, send, reset };
}

/** A view over a page at `start` whose reads answer the revisions of `answers`, then the last one again. */
function view(start: number, answers: number[]) {
  const { stream, send } = fakeStream();
  const [revision, setRevision] = createSignal(start);
  let reads = 0;
  const refresh = () => {
    const next = answers[Math.min(reads, answers.length - 1)] ?? start;
    reads += 1;
    return Promise.resolve().then(() => {
      setRevision(next);
    });
  };
  let done = () => undefined as void;
  createRoot((dispose) => {
    done = dispose;
    createLiveRefresh({ table: LEASE_TABLE, revision, loading: () => false, refresh, stream });
  });
  // Started after the view subscribed: the first connection carries its topic.
  stream.start();
  const dispose = () => {
    stream.stop();
    done();
  };
  return { send, reads: () => reads, dispose };
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("the live view of a DHCP list", () => {
  it("reads again while the page is older than the change it saw, and stops once it holds it", async () => {
    // The event of revision 10 arrives; the first two reads still answer 8, the third 10.
    const live = view(5, [8, 8, 10]);
    live.send(10);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(live.reads()).toBe(3);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(live.reads()).toBe(3);
    live.dispose();
  });

  it("takes an event at or below the page's revision as seen", async () => {
    const live = view(10, [10]);
    live.send(9);
    live.send(10);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(live.reads()).toBe(0);
    live.dispose();
  });

  it("reads once for a change the first read already holds", async () => {
    const live = view(5, [12]);
    live.send(11);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(live.reads()).toBe(1);
    live.dispose();
  });

  it("pauses longer each time a read is still behind, up to five seconds, and stops after eight", async () => {
    // Never catches up: the reads come at 0, 0.2, 0.6, 1.4, 3.0, 6.2, 11.2, 16.2 and 21.2 s.
    const live = view(5, [8]);
    live.send(10);
    await vi.advanceTimersByTimeAsync(16_300);
    expect(live.reads()).toBe(8);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(live.reads()).toBe(9);
    // The next change starts the reads again.
    live.send(11);
    await vi.advanceTimersByTimeAsync(300);
    expect(live.reads()).toBe(11);
    live.dispose();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(live.reads()).toBe(11);
  });

  /** A view over a page at revision 5; each read ends when the test says so, with the revision its page is at then, if it has one. */
  function slowView() {
    const { stream, send, reset } = fakeStream();
    const [revision, setRevision] = createSignal(5);
    const [loading, setLoading] = createSignal(false);
    const reads: ((revision?: number) => Promise<void>)[] = [];
    const refresh = () => {
      const id = reads.length + 1;
      setLoading(true);
      return new Promise<void>((done) => {
        reads.push(async (at) => {
          // A replaced read sets nothing, as the list source drops it.
          if (at !== undefined) setRevision(at);
          if (id === reads.length) setLoading(false);
          done();
          await vi.advanceTimersByTimeAsync(0);
        });
      });
    };
    const { dispose, control } = createRoot((end) => ({
      control: createLiveRefresh({ table: LEASE_TABLE, revision, loading, refresh, stream }),
      dispose: () => {
        stream.stop();
        end();
      },
    }));
    stream.start();
    return { send, reset, reads, control, dispose };
  }

  it("starts no read while one runs, and one follows it for all changes since", async () => {
    const { send, reads, dispose } = slowView();
    for (const revision of [10, 11, 12]) {
      send(revision);
      await vi.advanceTimersByTimeAsync(1_000);
    }
    expect(reads).toHaveLength(1);
    await reads[0]?.(10);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(reads).toHaveLength(2);
    await reads[1]?.(12);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads).toHaveLength(2);
    dispose();
  });

  it("the read that would follow does not when the view is paused meanwhile", async () => {
    const { send, reads, control, dispose } = slowView();
    send(10);
    await vi.advanceTimersByTimeAsync(0);
    send(11);
    await vi.advanceTimersByTimeAsync(1_000);
    control.setLive(false);
    await reads[0]?.(10);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads).toHaveLength(1);
    dispose();
  });

  it("checks only the page of the last read, when a newer read replaced an older one", async () => {
    const { send, reset, reads, dispose } = slowView();
    send(10);
    await vi.advanceTimersByTimeAsync(0);
    send(12);
    await vi.advanceTimersByTimeAsync(200);
    expect(reads).toHaveLength(1);
    reset();
    expect(reads).toHaveLength(2);
    // The replaced read comes back first, still at 5; then the last one, at 12.
    await reads[0]?.();
    await reads[1]?.(12);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads).toHaveLength(2);
    dispose();
  });

  it("a list shows its rows and gets its next pages while changes come faster than it is read", async () => {
    const { stream, send } = fakeStream();
    let revision = 1;
    let cut = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(
      (url, init) =>
        new Promise((resolve, reject) => {
          const at = Number(new URL(String(url), "http://localhost").searchParams.get("cursor") ?? 0);
          let answered = false;
          setTimeout(() => {
            answered = true;
            resolve(HttpResponse.json({ items: [{ id: `row ${at}` }], next_cursor: at < 3 ? String(at + 1) : null, revision }));
          }, 400);
          init?.signal?.addEventListener("abort", () => {
            if (!answered) cut += 1;
            reject(new DOMException("The operation was aborted.", "AbortError"));
          });
        }),
    );
    let list!: ListSource<{ id: string }>;
    const dispose = createRoot((end) => {
      list = createListSource<{ id: string }>({ path: "/api/v1/dhcp/leases", query: () => ({}), rowId: (row) => row.id, pageSize: 1, stream });
      createLiveRefresh({ table: LEASE_TABLE, revision: list.revision, loading: list.loading, refresh: () => list.reread(), stream });
      // As the grid does while the end of the rows is in view.
      createEffect(() => list.hasMore() && !list.loading() && list.loadMore());
      return end;
    });
    stream.start();
    for (let ms = 0; ms < 3_000; ms += 300) {
      send((revision += 1));
      await vi.advanceTimersByTimeAsync(300);
    }
    expect([list.rows().map((row) => row.id), cut]).toEqual([["row 0", "row 1", "row 2", "row 3"], 0]);
    stream.stop();
    dispose();
  });

  it("reads nothing while it is paused, and checks the read of the resume", async () => {
    const { stream, send } = fakeStream();
    const [revision] = createSignal(5);
    let reads = 0;
    const refresh = () => {
      reads += 1;
      return Promise.resolve();
    };
    let control: ReturnType<typeof createLiveRefresh> | undefined;
    let dispose = () => undefined as void;
    createRoot((done) => {
      dispose = done;
      control = createLiveRefresh({ table: LEASE_TABLE, revision, loading: () => false, refresh, stream });
    });
    control!.setLive(false);
    send(10);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads).toBe(0);
    control!.setLive(true);
    await vi.advanceTimersByTimeAsync(60_000);
    // One read on resume; the change of the pause is not followed, the resume's read shows it.
    expect(reads).toBe(1);
    dispose();
  });
});
