// Server-side rows for a grid: one list endpoint read page by page with its opaque cursor
// (`limit` and `cursor`, answered with `{ items, next_cursor, revision }`), filtered and
// sorted by the server through the query the view passes. The first page loads when the
// query changes; later pages load as the grid scrolls towards the end (`loadMore`).
//
// Live updates: the source subscribes to SSE topics. A relevant event newer than the rows, or a
// `reset`, reads the rows already loaded again (so a scrolled list keeps its length) and marks
// those whose content changed, which the grid flashes once. An event that comes while the rows or
// the next page are read does not end that read, but has one more after it: a reader is not held back by events.
import { batch, createEffect, createSignal, on, onCleanup, untrack, type Accessor } from "solid-js";
import type { PathsWith, Query } from "../api/client";
import { events as defaultStream, type ApiEvent, type EventStream, type Topic } from "../api/events";
import { fetchPage, MAX_LIMIT } from "../api/paginate";
import type { Page } from "../api/types";
import { clock, createOld } from "../shell/known";

export interface ListSourceOptions<T> {
  path: PathsWith<"get">;
  /** Path parameters for nested lists such as /prefixes/{id}/addresses. */
  pathParams?: Accessor<Record<string, string | number> | undefined>;
  /** Filters and sort; a change reloads from the first page. */
  query: Accessor<Query>;
  rowId: (row: T) => string;
  /** Rows per page (default 200, at most 1,000). */
  pageSize?: number;
  /** While false, nothing loads (a view waiting for its scope). */
  enabled?: Accessor<boolean>;
  topics?: readonly Topic[];
  /** Only events this accepts reload the rows (default: every event of the topics). */
  relevant?: (event: ApiEvent) => boolean;
  /** How the change of a row is detected for the flash (default: JSON of the row). */
  signature?: (row: T) => string;
  stream?: EventStream;
  /** Requests at most, of up to 1,000 rows each, when the rows are read again (default 5); rows beyond them load again as the grid scrolls. */
  maxLivePages?: number;
}

export interface ListSource<T> {
  rows: Accessor<readonly T[]>;
  /** A request is in flight (first page, next page or reload). */
  loading: Accessor<boolean>;
  /** The first page of the current query has not arrived yet. */
  initial: Accessor<boolean>;
  error: Accessor<unknown>;
  /**
   * Whether the rows can be believed: the last read of them was good, and events have told of every change since
   * (shell/known.ts). A count, a zero or a calm word about the list stands only then.
   */
  known: Accessor<boolean>;
  /** When the rows were asked for (`clock` of shell/known.ts); the next page makes them no younger. Endless before there is an answer. */
  asked: Accessor<number>;
  hasMore: Accessor<boolean>;
  loadMore: () => void;
  reload: () => void;
  /**
   * As `reload`, and resolves once the rows are in or the read failed; a read that is replaced ends with the one in its
   * place. One that nothing replaces (the page is left, the list is switched off) failed: `error` says so.
   */
  reread: () => Promise<void>;
  /** The store revision the rows were read at. */
  revision: Accessor<number | undefined>;
  /** Rows whose content changed in the last live update. */
  flashed: (id: string) => boolean;
}

const FLASH_MS = 1400;

/** Must be called inside a component or another reactive owner. */
export function createListSource<T>(options: ListSourceOptions<T>): ListSource<T> {
  const stream = options.stream ?? defaultStream;
  const pageSize = Math.min(MAX_LIMIT, Math.max(1, options.pageSize ?? 200));
  const signature = options.signature ?? ((row: T) => JSON.stringify(row));

  const [rows, setRows] = createSignal<readonly T[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [initial, setInitial] = createSignal(true);
  const [error, setError] = createSignal<unknown>(undefined);
  /** When the last read that ended was asked for, and whether it was good. */
  const [ended, setEnded] = createSignal<{ asked: number; good: boolean }>();
  // The grid reads an old list again when the stream is back.
  const asked = () => ended()?.asked ?? Infinity;
  const old = createOld(asked, stream);
  const [cursor, setCursor] = createSignal<string | null>(null);
  const [revision, setRevision] = createSignal<number | undefined>(undefined);
  const [flash, setFlash] = createSignal<ReadonlySet<string>>(new Set());

  let generation = 0;
  /** The rows the person loaded; the page that a read again adds behind them does not count. */
  let loaded = 0;
  let latest: Promise<void> | undefined;
  /** An event came while something was read: the read that begins next is for it. */
  let queued: { atLeast: number | undefined } | undefined;
  let controller: AbortController | undefined;
  let liveTimer: ReturnType<typeof setTimeout> | undefined;
  let flashTimer: ReturnType<typeof setTimeout> | undefined;

  const enabled = () => options.enabled?.() ?? true;
  const params = () => options.pathParams?.();

  const request = (cursorValue: string | null, signal: AbortSignal, limit = pageSize, atLeast?: number) =>
    fetchPage<T>(options.path, {
      limit,
      cursor: cursorValue,
      query: options.query(),
      path: params(),
      atLeast,
      signal,
    });

  const begin = () => {
    controller?.abort();
    controller = new AbortController();
    generation += 1;
    return { gen: generation, signal: controller.signal };
  };

  const loadMore = async () => {
    const next = cursor();
    if (!next || loading() || !enabled()) return;
    const gen = generation;
    const signal = controller?.signal ?? new AbortController().signal;
    setLoading(true);
    try {
      const page = await request(next, signal);
      if (gen !== generation) return;
      batch(() => {
        const seen = new Set(rows().map(options.rowId));
        loaded = setRows([...rows(), ...page.items.filter((r) => !seen.has(options.rowId(r)))]).length;
        setCursor(page.next_cursor ?? null);
        setLoading(false);
      });
    } catch (err) {
      if (gen !== generation) return;
      batch(() => {
        setError(err);
        setLoading(false);
      });
    }
    refreshQueued();
  };

  /**
   * Reads the loaded rows and one page more, at least as new as `atLeast`, and flashes changes: a
   * row that others were added before is still found. A list with no rows yet reads its first page.
   */
  const read = async (atLeast?: number): Promise<void> => {
    if (!enabled()) return;
    const wanted = loaded + pageSize;
    const { gen, signal } = begin();
    const asked = untrack(clock);
    setLoading(true);
    try {
      const items: T[] = [];
      let next: string | null = null;
      let pages = 0;
      let rev: number | undefined;
      do {
        const page: Page<T> = await request(next, signal, Math.min(MAX_LIMIT, wanted - items.length), atLeast);
        if (gen !== generation) return latest;
        if (rev === undefined && typeof page.revision === "number") rev = page.revision;
        items.push(...page.items);
        next = page.next_cursor ?? null;
        pages += 1;
      } while (next && loaded > 0 && items.length < wanted && pages < (options.maxLivePages ?? 5));
      loaded ||= items.length;
      // The first rows of a list change nothing.
      const before = new Map((initial() ? [] : rows()).map((r) => [options.rowId(r), signature(r)]));
      const changed = new Set<string>();
      for (const row of items) {
        const id = options.rowId(row);
        const old = before.get(id);
        if (old !== undefined && old !== signature(row)) changed.add(id);
      }
      batch(() => {
        setRows(items);
        setCursor(next);
        setRevision(rev);
        setInitial(false);
        setLoading(false);
        setError(undefined);
        setEnded({ asked, good: true });
        if (changed.size > 0) setFlash(changed);
      });
      if (changed.size > 0) {
        clearTimeout(flashTimer);
        flashTimer = setTimeout(() => setFlash(new Set<string>()), FLASH_MS);
      }
      if (rev !== undefined) stream.resumeFrom(rev);
    } catch (err) {
      if (gen !== generation) return latest;
      // An abort with no read in its place too: nobody knows whether the rows are still good.
      batch(() => {
        setError(err);
        setEnded({ asked, good: false });
        setInitial(false);
        setLoading(false);
      });
    } finally {
      if (gen === generation) refreshQueued();
    }
  };
  const refresh = (atLeast = queued?.atLeast): Promise<void> => {
    queued = undefined;
    return (latest = read(atLeast));
  };
  /** At the end of a read; the grid can have asked for the next page by then, which goes first. */
  const refreshQueued = () => {
    if (queued && !loading()) void refresh();
  };

  // The query, the path parameters and the enabled flag decide what the list is.
  createEffect(
    on(
      () => [enabled(), JSON.stringify(params() ?? null), JSON.stringify(options.query())] as const,
      ([on, path], before) => {
        // The rows of another path belong to another object; those of another query stay until its own are in.
        if (before && before[1] !== path) setRows([]);
        if (!on) return controller?.abort();
        loaded = 0;
        batch(() => {
          setInitial(true);
          setCursor(null);
          setError(undefined);
        });
        void refresh();
      },
    ),
  );

  const offs = (options.topics ?? []).flatMap((topic) => [
    // eslint-disable-next-line solid/reactivity -- an event callback, like an event handler
    stream.subscribe(
      topic,
      (event) => {
        if (options.relevant && !options.relevant(event)) return;
        clearTimeout(liveTimer);
        liveTimer = setTimeout(() => {
          if (loading()) queued = { atLeast: event.revision };
          else void refresh(event.revision);
        }, 150);
      },
      revision,
    ),
    // eslint-disable-next-line solid/reactivity -- an event callback, like an event handler
    stream.onReset(topic, () => {
      setError(undefined);
      void refresh();
    }),
  ]);

  onCleanup(() => {
    queued = undefined;
    controller?.abort();
    clearTimeout(liveTimer);
    clearTimeout(flashTimer);
    for (const off of offs) off();
  });

  return {
    rows,
    loading,
    initial,
    error,
    known: () => !initial() && !error() && !!ended()?.good && !old(),
    asked,
    hasMore: () => cursor() !== null,
    loadMore: () => void loadMore(),
    reload: () => void refresh(),
    // The options can be those of a page that is gone, and throw.
    reread: () => refresh().catch((err: unknown) => void setError(err)),
    revision,
    flashed: (id) => flash().has(id),
  };
}

/** Delays a true value by `ms` so a short request never flashes a loading state. */
export function delayed(value: Accessor<boolean>, ms = 300): Accessor<boolean> {
  const [late, setLate] = createSignal(false);
  let timer: ReturnType<typeof setTimeout> | undefined;
  createEffect(() => {
    clearTimeout(timer);
    if (value()) timer = setTimeout(() => setLate(true), ms);
    else setLate(false);
  });
  onCleanup(() => clearTimeout(timer));
  return late;
}
