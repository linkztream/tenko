// When an answer of the server may be believed: this module decides it for every surface that draws
// a zero, a calm word or a green mark.
//
// An answer is known when the last read that ended was good, the account read everything both when
// it was asked and now, and it was asked at most 60 s ago. The server refuses no account a list or a
// count, it leaves out what the account may not read (`Access` of
// crates/tenko-api/src/routes/findings.rs), and the page of a proxy in Tenko's place comes with 200
// too. What the account reads is taken from its session, which is read again as everything else is:
// without a good and young answer about it nothing is known. A number above zero needs a good
// answer only.
//
// No event is trusted to arrive. One sweep reads everything each 25 to 30 s, the session first; the
// time is drawn anew for each, so that pages in step drift apart. An opening of the event stream
// asks for a sweep too, without the slow readings, since what happened before it is not replayed.
// An event of a reading's own topics has it read after a pause.
//
// A list, and a reading that `follows` its events, is read when an event says so and by no sweep: it is
// too much to read again and again. The stream then has to be there to be trusted: such an answer is
// old, and not known, when it was asked for more than 60 s ago and the stream has been away as long.
import { batch, createEffect, createMemo, createRoot, createSignal, on, onCleanup, untrack, type Accessor } from "solid-js";
import { api } from "../api/client";
import { events, type ApiEvent, type EventStream, type Topic } from "../api/events";
import { isApiError, isRefusal } from "../api/problem";
import type { SessionInfo } from "../api/types";
import { readFilter } from "../auth/scope";
import { establish, session } from "../auth/session";
import { pageActions } from "../updates/restart";

/** How long after it was asked an answer may be known. */
const AGE_MS = 60_000;
/** The time a read has; it has failed then, whether or not the request hears its abort. */
export const DEADLINE_MS = 15_000;
/** The shortest time from one sweep to the next, and the part of it that is drawn. */
const SWEEP_MS = 25_000;
const SWEEP_DRAWN_MS = 5_000;
/** An opening of the stream sooner than this after a sweep waits until it has gone. */
const GAP_MS = 5_000;

/** A clock that ticks every second, for "last event 4 seconds ago". */
export const now = createRoot(() => {
  const [value, setValue] = createSignal(Date.now());
  if (typeof window !== "undefined") setInterval(() => setValue(Date.now()), 1000);
  return value;
});

/** The time that has passed on the page: a jump of the wall clock, either way, counts as time (a sleep, a clock set by hand). */
export const clock = createRoot(() => createMemo(on(now, (at, before, passed: number | undefined): number => (passed ?? 0) + Math.abs(at - (before ?? at)))));

/** Whether something that came, or was asked for, at `at` of `clock` is too old to be believed. */
export const aged = (at: number): boolean => clock() - at > AGE_MS;

/** When that which `loading` tells of was asked for; a read on its way does not count yet. */
export function createAsked(loading: Accessor<boolean>): Accessor<number> {
  let begun = untrack(clock);
  return createMemo<number>((last) => {
    if (!loading()) return begun;
    begun = untrack(clock);
    return last;
  }, begun);
}

/**
 * Whether an answer that only events keep current, asked for at `asked`, may be old: its stream has been away for
 * longer than an answer may be believed. It stays old until it is read again, since the server does not repeat every
 * event; `again` has it read once when the stream is back.
 */
export function createOld(asked: Accessor<number | undefined>, stream: EventStream = events, again?: () => void): Accessor<boolean> {
  /** Until when the stream told of every change: endless while it is up. */
  const told = createMemo<number>((last) => (stream.state() === "live" ? Infinity : last === Infinity ? untrack(clock) : last), untrack(clock));
  /** When the answer that is old was asked for. */
  const old = createMemo<number | undefined>((last) => {
    const at = asked();
    return at !== undefined && (at === last || aged(Math.max(at, told()))) ? at : undefined;
  });
  createEffect(
    on(
      stream.state,
      (state) => {
        if (state === "live" && old() !== undefined) again?.();
      },
      { defer: true },
    ),
  );
  return () => old() !== undefined;
}

/** `createOld` of a live query (api/live.ts), which is read once when its stream is back. */
export const createOldQuery = (query: { value: { loading: boolean }; refetch: () => void }): Accessor<boolean> =>
  createOld(createAsked(() => query.value.loading), undefined, () => query.refetch());

/**
 * What may be believed of a reading: "waiting" before a read has ended, "failed" when the last one
 * did or is too old, "part" for a good answer that was filtered or cut and for a refusal.
 */
export type Standing = "waiting" | "failed" | "part" | "known";
/** The worst first. */
const STANDINGS: readonly Standing[] = ["waiting", "failed", "part", "known"];

export interface Reading<T> {
  /** The worst of its parts: its own last read, the one of the session, and what the account reads. */
  standing: Accessor<Standing>;
  /** The whole answer, only while it is known. */
  known: Accessor<T | undefined>;
  /** A number or a list of the answer: above zero from any good answer, zero or empty only while it is known. */
  some: <V extends number | readonly unknown[]>(pick: (value: T) => V) => V | undefined;
  /** Reads it again, for "Try again". */
  again: () => void;
}

export interface ReadingOptions<T> {
  read: (signal: AbortSignal) => Promise<T>;
  /** Whether the answer is one of Tenko's: a check of its shape; one that throws says no. */
  good: (answer: T) => boolean;
  /** Whether a good answer lacks a part. */
  cut?: (answer: T) => boolean;
  /** Whether a good answer is taken; one that is not says nothing, as if it had not been asked for. */
  takes?: (answer: T, held: T | null, byEvent: boolean) => boolean;
  /** Its events have it read, `pause` ms after the last of a burst. */
  topics?: readonly Topic[];
  relevant?: (event: ApiEvent) => boolean;
  pause?: number;
  stream?: EventStream;
  /** Keeps its value when a read fails; any other reading has none until the next good answer. */
  keeps?: boolean;
  /** Slow to read: the last one of a sweep, and left out when the stream opens. */
  slow?: boolean;
  /** Does not depend on what the account reads: its standing is that of its own read. */
  alone?: boolean;
  /**
   * The revision an answer was read at. A reading that gives it is read when its events say so and by no sweep,
   * and is known for as long as its stream is up.
   */
  follows?: (answer: T) => number;
}

/**
 * Whether the server filters nothing for the session: a global reader, signed in with the strength
 * that a read needs.
 */
function readsEverything(): boolean {
  const s = session();
  return readFilter(s).kind === "all" && !s?.flags.mfa_enrollment_required;
}

/** Whether Tenko itself refused: not for this account, or not on this server (the 503 of one without the findings index). */
const refused = (err: unknown): boolean => isRefusal(err) || isApiError(err, "findings.unavailable");

/** An answer as text, to tell whether two are equal. */
const textOf = (value: unknown): string => JSON.stringify(value, (_key, v: unknown) => (typeof v === "bigint" ? String(v) : v));

/** One of `make` for all its users, from the first to the last of them, on the stream of the first. */
export function shared<T>(make: (stream: EventStream) => T): (stream?: EventStream) => T {
  let users = 0;
  let one: { value: T; dispose: () => void } | undefined;
  return (stream = events) => {
    users += 1;
    onCleanup(() => {
      users -= 1;
      if (users > 0) return;
      one?.dispose();
      one = undefined;
    });
    one ??= createRoot((dispose) => ({ value: make(stream), dispose }));
    return one.value;
  };
}

interface Own<T> {
  standing: Accessor<Standing>;
  last: Accessor<T | null>;
  ask: (byEvent?: boolean) => void;
  /** The sweeps that read it. */
  swept: "all" | "slow" | "none";
  /** The revision of the last answer of one that `follows`. */
  revision: () => number | undefined;
}

/** Every reading in use, in the order they are asked in; the session is the first. */
const readings = new Set<Pick<Own<unknown>, "ask" | "swept">>();

/** A reading by itself: one read at a time, and what the last one that ended said. */
function createOwn<T>(options: ReadingOptions<T>): Own<T> {
  const [held, setHeld] = createSignal<T | null>(null);
  const [ended, setEnded] = createSignal<{ asked: number; standing: Standing } | null>(null);
  let text = "";
  let running: AbortController | undefined;
  let deadline: ReturnType<typeof setTimeout> | undefined;
  /** Who asked while a read ran, and shares the next one. */
  let next: "event" | "other" | undefined;
  let revision: number | undefined;

  const old = options.follows && createOld(() => ended()?.asked, options.stream, () => ask());
  const standing = createMemo<Standing>(() => {
    const read = ended();
    if (!read) return "waiting";
    return (old ? old() : aged(read.asked)) ? "failed" : read.standing;
  });

  // An answer equal to the one held keeps that one: a list drawn anew loses its focus.
  const hold = (value: T | null) => {
    const said = textOf(value);
    if (said === text) return;
    text = said;
    setHeld(() => value);
  };

  const read = (byEvent: boolean) => {
    const mine = new AbortController();
    const asked = clock();
    const whole = options.alone || readsEverything();
    const end = (apply: () => void) => {
      // Past its deadline, or without a user: it says nothing.
      if (running !== mine) return;
      clearTimeout(deadline);
      running = undefined;
      batch(apply);
      if (next === undefined) return;
      const by = next;
      next = undefined;
      read(by === "event");
    };
    const fail = (err?: unknown) =>
      end(() => {
        if (refused(err)) hold(null);
        setEnded({ asked, standing: refused(err) ? "part" : "failed" });
      });
    running = mine;
    deadline = setTimeout(() => {
      fail();
      mine.abort();
    }, DEADLINE_MS);
    options
      .read(mine.signal)
      .then((answer) => {
        if (!options.good(answer)) return fail();
        end(() => {
          if (options.takes?.(answer, held(), byEvent) === false) return;
          hold(answer);
          setEnded({ asked, standing: whole && !options.cut?.(answer) ? "known" : "part" });
          if (!options.follows) return;
          revision = options.follows(answer);
          (options.stream ?? events).resumeFrom(revision);
        });
      })
      .catch(fail);
  };

  const ask = (byEvent = false) => {
    if (!running) read(byEvent);
    else next = byEvent && next !== "other" ? "event" : "other";
  };

  const own: Own<T> = { standing, last: () => (options.keeps || standing() !== "failed" ? held() : null), ask, swept: options.follows ? "none" : options.slow ? "slow" : "all", revision: () => revision };
  readings.add(own);
  onCleanup(() => {
    readings.delete(own);
    clearTimeout(deadline);
    const last = running;
    running = undefined;
    last?.abort();
  });
  ask();
  return own;
}

/** The session, and what it alone knows of the time: when to read everything again. */
const useSession = shared(() => {
  let before: SessionInfo | null = null;
  const own = createOwn<SessionInfo>({
    alone: true,
    read: (signal) => {
      before = session();
      return api.get("/api/v1/auth/session", { signal });
    },
    good: (s) => typeof s.user.id === "string" && Array.isArray(s.roles) && typeof s.flags.mfa_enrollment_required === "boolean",
    takes: (s) => {
      // The stored one was written since: a sign-out, a second factor, a changed banner.
      if (!before || session() !== before) return false;
      if (s.user.id !== before.user.id) {
        // Another account signed in, in another tab: nothing on the page is this one's.
        pageActions.reload();
        return false;
      }
      if (textOf({ ...s, expires_at: before.expires_at }) !== textOf(before)) void establish(s);
      return true;
    },
  });
  // The account may read more or less now, or something else.
  createEffect(
    on(
      session,
      (s) => {
        if (s) for (const reading of readings) if (reading !== own) reading.ask();
      },
      { defer: true },
    ),
  );

  let swept = -Infinity;
  const sweep = (slow: boolean) => {
    swept = clock();
    for (const reading of readings) if (reading.swept === "all") reading.ask();
    if (slow) for (const reading of readings) if (reading.swept === "slow") reading.ask();
  };
  const later = () => clock() + SWEEP_MS + Math.random() * SWEEP_DRAWN_MS;
  let due = later();
  createEffect(
    on(
      clock,
      (at) => {
        if (at < due) return;
        due = later();
        sweep(true);
      },
      { defer: true },
    ),
  );
  let opening: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => clearTimeout(opening));
  /** Every reading reports an opening of its stream; it is one sweep, which does not put the next one off. */
  const opened = () => {
    opening ??= setTimeout(() => {
      opening = undefined;
      sweep(false);
    }, Math.max(0, swept + GAP_MS - clock()));
  };
  return { standing: own.standing, ask: own.ask, opened };
});

/**
 * Reads something again and again while the calling component is mounted, and says what may be
 * believed of it. The second part is the last good answer, for what says nothing by being absent.
 */
export function createReading<T>(options: ReadingOptions<T>): readonly [Reading<T>, last: Accessor<T | null>] {
  const account = useSession();
  const { standing: own, last, ask, revision } = createOwn(options);
  const stream = options.stream ?? events;
  let pause: ReturnType<typeof setTimeout> | undefined;
  const offs = (options.topics ?? []).map((topic) =>
    stream.subscribe(
      topic,
      (event) => {
        if (options.relevant && !options.relevant(event)) return;
        clearTimeout(pause);
        pause = setTimeout(() => {
          // A read that ended meanwhile may have its change already.
          if ((event.revision ?? Infinity) > (revision() ?? -Infinity)) ask(true);
        }, options.pause);
      },
      revision,
    ),
  );
  // A reset is for every topic.
  const topic = options.topics?.[0];
  if (topic) offs.push(stream.onReset(topic, () => ask()));
  createEffect(
    on(
      stream.state,
      (state) => {
        if (state === "live" && !options.follows) account.opened();
      },
      { defer: true },
    ),
  );
  onCleanup(() => {
    clearTimeout(pause);
    for (const off of offs) off();
  });

  const standing = createMemo<Standing>(() => {
    if (options.alone) return own();
    const parts = [own(), account.standing(), readsEverything() ? "known" : "part"];
    return STANDINGS.find((s) => parts.includes(s))!;
  });
  const known = () => (standing() === "known" ? (last() ?? undefined) : undefined);
  const reading: Reading<T> = {
    standing,
    known,
    some: (pick) => {
      const value = last();
      if (value === null) return undefined;
      const count = pick(value);
      return (typeof count === "number" ? count : count.length) > 0 || known() !== undefined ? count : undefined;
    },
    again: () => {
      if (account.standing() !== "known") account.ask();
      ask();
    },
  };
  return [reading, last];
}
