// Two acts on the rows of one RRset, one after the other: what the zone holds, what the rows draw and
// what the second act is told, for every answer to the first and both ends of the list read after it.
// The tab, its queue and its memories are the real ones; the zone is that of the mock, in memory.
import { fireEvent, render, waitFor } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { changeRecords, DNS_IDS, DnsFailure, seedDns, type DnsContext } from "../api/mock/dns-model";
import { signInAlex } from "../auth/account/testkit";
import { setSessionForTest } from "../auth/session";
import { RecordsTab } from "./RecordsTab";
import type { BatchResult, Origin, RecordData, RrSet, Zone } from "./types";

/**
 * How the server ends a write. `written`: it is made and stored, and the answer is lost. `lost`: neither the write
 * nor an answer. `late`: no answer, and it is made when `land` is called. `timeout`: as `late`, but the answer
 * is a store timeout, which the server does not store.
 */
type Answer = "good" | "refused" | "written" | "lost" | "late" | "timeout";
interface Told {
  kind: "ok" | "info" | "bad";
  title: string;
  body?: string;
}

const { told } = vi.hoisted(() => ({ told: [] as Told[] }));
vi.mock("../components/toast", () => ({ toast: (options: Told) => told.push(options), dismissToast: () => undefined }));

beforeEach(() => signInAlex());
afterEach(() => {
  vi.unstubAllGlobals();
  setSessionForTest(null);
});

const ZONE = DNS_IDS.zone.example;
const DRAWN = [80, 81, 82];
const WWW = "www.example.test";
const a = (x: number) => ({ type: "A" as const, address: `192.0.2.${x}` });
const last = (r: RecordData) => Number((r.type === "A" ? r.address : "").split(".")[3]);

/**
 * The tab of a zone that holds www A `records` with the TTL 3600; `server` says how its requests end. As the real
 * one, it judges a request anew unless it has stored a good answer for its key, and a revision before all else.
 */
function page(records = DRAWN, origin: Origin = "manual") {
  let n = 0;
  const ctx: DnsContext = {
    now: () => Date.UTC(2026, 9, 17, 12),
    nextRevision: () => (n += 1),
    principal: () => ({ kind: "system", component: "api" }),
    newId: () => `id-${(n += 1)}`,
    newSecret: () => "secret",
  };
  const state = seedDns(ctx);
  const sets = (name: string) => state.rrsets.get(ZONE)?.filter((s) => s.name === name && s.type === "A") ?? [];
  const www = () => sets(WWW);
  state.rrsets.set(ZONE, www().map((s) => ({ ...s, records: records.map(a), origin })));
  let gate: Promise<void> | undefined;
  /** The good answers by key, and the writes that are still to be made. */
  const stored = new Map<string, unknown>();
  const late: { key: string; body: Record<string, unknown> }[] = [];
  const made: { key: string; before: RrSet; after: RrSet }[] = [];
  /** www A after each change of it, by its revision. */
  const history = structuredClone(www());
  const write = (key: string, body: Record<string, unknown>): BatchResult => {
    const result = changeRecords(state, ctx, ZONE, body, false);
    for (const { name, before, after } of result.changes) {
      if (name !== WWW || !before || !after) continue;
      made.push(structuredClone({ key, before, after }));
      history.push(structuredClone(after));
    }
    return result;
  };
  const server = {
    /** The ends of the next writes; a write past the last of them ends well. */
    answers: [] as Answer[],
    listFails: false,
    /** The list reads get no answer; one that is aborted ends as in a browser. */
    listWaits: false,
    lists: 0,
    /** The revision of www A in the last good answer to a list read. */
    listed: 0,
    /** The writes that came, those that changed www A, and those that are still under way, in their order. */
    posts: [] as { key: string; body: Record<string, unknown> }[],
    made,
    late,
    history,
    /** Holds the writes that come from now on until the function that it answers is called. */
    hold: (): (() => void) => {
      let release = (): void => undefined;
      gate = new Promise((open) => (release = open));
      return () => release();
    },
    /** Makes the writes that were still under way, unless a revision refuses them; answers how many changed something. */
    land: (): number => {
      const before = n;
      for (const { key, body } of late.splice(0)) {
        try {
          write(key, body);
        } catch (err) {
          expect(err).toMatchObject({ code: "dns.record.changed" });
        }
      }
      return n - before;
    },
    /** What another person, or IPAM, makes of www A. */
    other: (by: Origin, ...to: number[]): void => {
      state.rrsets.set(ZONE, [...(state.rrsets.get(ZONE) ?? []).filter((s) => s.name !== WWW), ...www().map((s) => ({ ...s, records: to.map(a), origin: by, revision: ctx.nextRevision() }))]);
      history.push(...structuredClone(www()));
    },
    make: (name: string, ...to: number[]): void =>
      void changeRecords(state, ctx, ZONE, { changes: [{ op: "set", name, type: "A", records: to.map(a) }] }, false),
    remove: (name: string): void => void changeRecords(state, ctx, ZONE, { changes: [{ op: "delete", name, type: "A" }] }, false),
  };
  const problem = (status: number, code: string) => Response.json({ status, code, title: "", detail: "", params: { name: WWW } }, { status });
  vi.stubGlobal("fetch", async (_url: string, init?: RequestInit): Promise<Response> => {
    if (init?.method === "POST") {
      const answer = server.answers.shift() ?? "good";
      const key = (init.headers as Record<string, string>)["Idempotency-Key"] ?? "";
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      server.posts.push({ key, body });
      await gate;
      if (answer === "refused") return problem(409, "dns.record.conflict");
      if (answer === "late" || answer === "timeout") late.push({ key, body });
      if (answer === "timeout") return problem(503, "sys.store.timeout");
      if (answer === "lost" || answer === "late") throw new TypeError("Failed to fetch");
      try {
        if (!stored.has(key)) stored.set(key, structuredClone(write(key, body)));
      } catch (err) {
        if (err instanceof DnsFailure) return problem(err.status, err.code);
        throw err;
      }
      if (answer === "written") throw new TypeError("Failed to fetch");
      return Response.json(stored.get(key));
    }
    server.lists += 1;
    if (server.listWaits) return new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(new DOMException("", "AbortError"))));
    if (server.listFails) return problem(503, "sys.store.unavailable");
    server.listed = www()[0]?.revision ?? 0;
    return Response.json({ items: [...sets("new.example.test"), ...www()], next_cursor: null, revision: n });
  });
  told.length = 0;
  const view = render(() => <RecordsTab zone={state.zones.find((z) => z.id === ZONE) as Zone} onWritten={() => undefined} />);

  const trs = (name = WWW) => [...view.container.querySelectorAll<HTMLElement>('[data-testid="row"]')].filter((tr) => tr.dataset.id?.includes(`/${name}/`));
  /** The record that a row draws, by the last part of its address. */
  const record = (tr: HTMLElement) => Number(/192\.0\.2\.(\d+)/.exec(tr.dataset.id ?? "")?.[1]);
  const drawn = () => trs().map(record);
  const rowOf = (x: number, name = WWW) => trs(name).find((tr) => record(tr) === x);
  const fields = () => view.container.querySelectorAll('[data-testid="cell-editor"]').length;
  const field = () => view.container.querySelector<HTMLInputElement>('[data-testid="cell-editor"]');
  /** What the open field is for: a record, or the TTL. */
  const openCell = (): number | "TTL" | undefined => {
    const td = field()?.closest("td");
    return td ? (td.dataset.col === "ttl" ? "TTL" : record(td.closest("tr") as HTMLElement)) : undefined;
  };
  const enter = (input: HTMLInputElement, value: string): void => {
    fireEvent.input(input, { target: { value } });
    fireEvent.keyDown(input, { key: "Enter" });
  };
  const type = (tr: HTMLElement | undefined, col: string, value: string): void => {
    const cell = tr?.querySelector(`td[data-col="${col}"]`) as HTMLElement;
    fireEvent.dblClick(cell);
    enter(cell.querySelector("input") as HTMLInputElement, value);
  };
  const menu = (tr: HTMLElement | undefined, item: string): void => {
    fireEvent.click(tr?.querySelector(".row-menu") as HTMLElement);
    fireEvent.click(document.querySelector(`[data-testid="menu-item"][data-key="${item}"]`) as HTMLElement);
  };
  const acts = {
    data: (from: number, to: number, name = WWW) => type(rowOf(from, name), "data", `192.0.2.${to}`),
    ttl: (seconds: number) => type(trs()[0], "ttl", String(seconds)),
    remove: (from: number, name = WWW) => menu(rowOf(from, name), "remove"),
    again: () => fireEvent.keyDown(field() as HTMLInputElement, { key: "Enter" }),
    /** Another value in the field that is still open. */
    retype: (text: string) => enter(field() as HTMLInputElement, text),
    takeOver: () => {
      menu(trs()[0], "takeover");
      fireEvent.click(document.querySelector('[data-testid="confirm-ok"]') as HTMLElement);
    },
    /** Adds a record to `new` A in a new dialog. */
    add: (to: number) => {
      fireEvent.click(view.container.querySelector('[data-testid="dns-rrset-add"]') as HTMLElement);
      const input = (id: string, value: string) => fireEvent.input(document.querySelector(`[data-testid="${id}"]`) as HTMLElement, { target: { value } });
      input("field-name", "new");
      input("field-data", `192.0.2.${to}`);
      fireEvent.click(document.querySelector('[data-testid="form-submit"]') as HTMLElement);
    },
  };
  /** Reads the list anew, with another filter that hides nothing. */
  const readAgain = (type = "A"): void => void fireEvent.change(view.container.querySelector('[data-testid="filter-type"]') as HTMLElement, { target: { value: type } });
  /** Every act so far is told, and the list read after the last one has ended. */
  const settled = async (count: number, lists = count + 1): Promise<void> => {
    await waitFor(
      () => {
        expect(told).toHaveLength(count);
        expect(server.lists).toBe(lists);
        expect(view.container.querySelector('[role="grid"]')?.getAttribute("aria-busy")).toBeNull();
        expect(field()?.getAttribute("aria-busy") ?? null).toBeNull();
      },
      { interval: 1 },
    );
  };
  const zone = (name = WWW) => {
    const [set] = sets(name);
    const held = set?.records.map(last).sort() ?? [];
    return `${held.join(" ") || "none"}${set && set.ttl !== 3600 ? ` @${set.ttl}` : ""}${set && set.origin !== "manual" ? ` ${set.origin}` : ""}`;
  };
  return { ...view, server, acts, drawn, field, fields, openCell, rowOf, readAgain, settled, zone, leave: () => field() && fireEvent.keyDown(field() as HTMLElement, { key: "Escape" }) };
}

type Page = ReturnType<typeof page>;
/** The first and the second act. `Enter` sends the value again in the field that is still open, `the same` begins anew. */
const ACTS: Record<string, (p: Page) => void> = {
  // The row that was edited draws what was typed once the list is read.
  "80 to 90": (p) => p.acts.data(p.rowOf(90) ? 90 : 80, 90),
  "Remove 80": (p) => p.acts.remove(80),
  "TTL 600": (p) => p.acts.ttl(600),
  "81 to 80": (p) => p.acts.data(81, 80),
  "81 to 90": (p) => p.acts.data(81, 90),
  "Remove 81": (p) => p.acts.remove(81),
  "TTL 900": (p) => p.acts.ttl(900),
  Enter: (p) => p.acts.again(),
};
const act = (name: string, p: Page): void => ACTS[name]?.(p);

/** What a message says, in a word or two of the tables. */
function word({ kind, title, body = "" }: Told): string {
  const texts = {
    "can come": "Nothing was written. An earlier change of this RRset got no answer and can still be made. Look at the list again.",
    done: "Nothing was written: the zone already had this change.",
    exists: "The RRset holds this record already, in the list or by your last change. The change was not made.",
    "changed, field": "The RRset has changed since the list was read. Press Esc if the field is still open. Look at the list, then make the change again.",
    changed: "The RRset has changed since the list was read. Look at the list, then try again.",
    "no answer": "No answer from the server.",
    timeout: "The store did not answer in time.",
  };
  const text = body.replace(/^(192\.0\.2\.)?\d+: /, "");
  const said = Object.entries(texts).find(([, full]) => (kind === "bad" ? text : title).startsWith(full))?.[0];
  if (kind !== "bad") return kind === "ok" ? "ok" : (said ?? title);
  return `${/not known/.test(title) ? "not known" : "not made"}: ${said ?? text}`;
}

/** Opens the tab, whose next write and list reads end as told. */
async function opened(answer: Answer, listFails: boolean): Promise<Page> {
  const p = page();
  await p.settled(0);
  Object.assign(p.server, { answers: [answer], listFails });
  return p;
}

// `written`: the write was made and its answer is lost; `lost`: neither the write nor an answer. Then what the zone
// holds after the second act (a TTL after @ when it is not 3600), what the rows draw, and what the second act is told;
// the last two columns are for a list that cannot be read after the first act: its rows stay 80 81 82.
const TABLE = `
  80 to 90  | good    | 81 to 80  | 80 82 90      | 90 80 82 | ok               | 80 82 90      | ok
  80 to 90  | good    | 81 to 90  | 81 82 90      | 90 81 82 | not made: exists | 81 82 90      | not made: exists
  80 to 90  | good    | Remove 81 | 82 90         | 90 82    | ok               | 82 90         | ok
  80 to 90  | good    | TTL 900   | 81 82 90 @900 | 90 81 82 | ok               | 81 82 90 @900 | ok
  80 to 90  | good    | the same  | 81 82 90      | 90 81 82 | done             | 81 82 90      | not known: changed, field
  80 to 90  | refused | 81 to 80  | 80 81 82      | 80 81 82 | not made: exists | 80 81 82      | not made: exists
  80 to 90  | refused | 81 to 90  | 80 82 90      | 80 90 82 | ok               | 80 82 90      | ok
  80 to 90  | refused | Remove 81 | 80 82         | 80 82    | ok               | 80 82         | ok
  80 to 90  | refused | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @900 | ok
  80 to 90  | refused | the same  | 81 82 90      | 90 81 82 | ok               | 81 82 90      | ok
  80 to 90  | refused | Enter     | 81 82 90      | 90 81 82 | ok               | 81 82 90      | ok
  80 to 90  | written | 81 to 80  | 80 82 90      | 80 82 90 | ok               | 81 82 90      | not made: exists
  80 to 90  | written | 81 to 90  | 81 82 90      | 81 82 90 | not made: exists | 81 82 90      | not known: changed, field
  80 to 90  | written | Remove 81 | 82 90         | 82 90    | ok               | 81 82 90      | not known: changed
  80 to 90  | written | TTL 900   | 81 82 90 @900 | 81 82 90 | ok               | 81 82 90      | not known: changed, field
  80 to 90  | written | the same  | 81 82 90      | 81 82 90 | done             | 81 82 90      | ok
  80 to 90  | written | Enter     | 81 82 90      | 81 82 90 | ok               | 81 82 90      | ok
  80 to 90  | lost    | 81 to 80  | 80 81 82      | 80 81 82 | not made: exists | 80 81 82      | not made: exists
  80 to 90  | lost    | 81 to 90  | 80 82 90      | 80 90 82 | ok               | 80 82 90      | ok
  80 to 90  | lost    | Remove 81 | 80 82         | 80 82    | ok               | 80 82         | ok
  80 to 90  | lost    | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @900 | ok
  80 to 90  | lost    | the same  | 81 82 90      | 90 81 82 | ok               | 81 82 90      | ok
  80 to 90  | lost    | Enter     | 81 82 90      | 90 81 82 | ok               | 81 82 90      | ok
  Remove 80 | good    | 81 to 80  | 80 82         | 80 82    | ok               | 80 82         | ok
  Remove 80 | good    | 81 to 90  | 82 90         | 90 82    | ok               | 82 90         | ok
  Remove 80 | good    | Remove 81 | 82            | 82       | ok               | 82            | ok
  Remove 80 | good    | TTL 900   | 81 82 @900    | 81 82    | ok               | 81 82 @900    | ok
  Remove 80 | good    | the same  | -             | -        | -                | 81 82         | not known: changed
  Remove 80 | refused | 81 to 80  | 80 81 82      | 80 81 82 | not made: exists | 80 81 82      | not made: exists
  Remove 80 | refused | 81 to 90  | 80 82 90      | 80 90 82 | ok               | 80 82 90      | ok
  Remove 80 | refused | Remove 81 | 80 82         | 80 82    | ok               | 80 82         | ok
  Remove 80 | refused | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @900 | ok
  Remove 80 | refused | the same  | 81 82         | 81 82    | ok               | 81 82         | ok
  Remove 80 | written | 81 to 80  | 80 82         | 80 82    | ok               | 81 82         | not made: exists
  Remove 80 | written | 81 to 90  | 82 90         | 90 82    | ok               | 81 82         | not known: changed, field
  Remove 80 | written | Remove 81 | 82            | 82       | ok               | 81 82         | not known: changed
  Remove 80 | written | TTL 900   | 81 82 @900    | 81 82    | ok               | 81 82         | not known: changed, field
  Remove 80 | written | the same  | -             | -        | -                | 81 82         | ok
  Remove 80 | lost    | 81 to 80  | 80 81 82      | 80 81 82 | not made: exists | 80 81 82      | not made: exists
  Remove 80 | lost    | 81 to 90  | 80 82 90      | 80 90 82 | ok               | 80 82 90      | ok
  Remove 80 | lost    | Remove 81 | 80 82         | 80 82    | ok               | 80 82         | ok
  Remove 80 | lost    | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @900 | ok
  Remove 80 | lost    | the same  | 81 82         | 81 82    | ok               | 81 82         | ok
  TTL 600   | good    | 81 to 80  | 80 81 82 @600 | 80 81 82 | not made: exists | 80 81 82 @600 | not made: exists
  TTL 600   | good    | 81 to 90  | 80 82 90 @600 | 80 90 82 | ok               | 80 82 90 @600 | ok
  TTL 600   | good    | 80 to 90  | 81 82 90 @600 | 90 81 82 | ok               | 81 82 90 @600 | ok
  TTL 600   | good    | Remove 81 | 80 82 @600    | 80 82    | ok               | 80 82 @600    | ok
  TTL 600   | good    | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @600 | not known: changed, field
  TTL 600   | good    | the same  | 80 81 82 @600 | 80 81 82 | done             | 80 81 82 @600 | not known: changed, field
  TTL 600   | refused | 81 to 80  | 80 81 82      | 80 81 82 | not made: exists | 80 81 82      | not made: exists
  TTL 600   | refused | 81 to 90  | 80 82 90      | 80 90 82 | ok               | 80 82 90      | ok
  TTL 600   | refused | 80 to 90  | 81 82 90      | 90 81 82 | ok               | 81 82 90      | ok
  TTL 600   | refused | Remove 81 | 80 82         | 80 82    | ok               | 80 82         | ok
  TTL 600   | refused | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @900 | ok
  TTL 600   | refused | the same  | 80 81 82 @600 | 80 81 82 | ok               | 80 81 82 @600 | ok
  TTL 600   | refused | Enter     | 80 81 82 @600 | 80 81 82 | ok               | 80 81 82 @600 | ok
  TTL 600   | written | 81 to 80  | 80 81 82 @600 | 80 81 82 | not made: exists | 80 81 82 @600 | not made: exists
  TTL 600   | written | 81 to 90  | 80 82 90 @600 | 80 90 82 | ok               | 80 81 82 @600 | not known: changed, field
  TTL 600   | written | 80 to 90  | 81 82 90 @600 | 90 81 82 | ok               | 80 81 82 @600 | not known: changed, field
  TTL 600   | written | Remove 81 | 80 82 @600    | 80 82    | ok               | 80 81 82 @600 | not known: changed
  TTL 600   | written | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @600 | not known: changed, field
  TTL 600   | written | the same  | 80 81 82 @600 | 80 81 82 | done             | 80 81 82 @600 | ok
  TTL 600   | written | Enter     | 80 81 82 @600 | 80 81 82 | ok               | 80 81 82 @600 | ok
  TTL 600   | lost    | 81 to 80  | 80 81 82      | 80 81 82 | not made: exists | 80 81 82      | not made: exists
  TTL 600   | lost    | 81 to 90  | 80 82 90      | 80 90 82 | ok               | 80 82 90      | ok
  TTL 600   | lost    | 80 to 90  | 81 82 90      | 90 81 82 | ok               | 81 82 90      | ok
  TTL 600   | lost    | Remove 81 | 80 82         | 80 82    | ok               | 80 82         | ok
  TTL 600   | lost    | TTL 900   | 80 81 82 @900 | 80 81 82 | ok               | 80 81 82 @900 | ok
  TTL 600   | lost    | the same  | 80 81 82 @600 | 80 81 82 | ok               | 80 81 82 @600 | ok
  TTL 600   | lost    | Enter     | 80 81 82 @600 | 80 81 82 | ok               | 80 81 82 @600 | ok
`;

describe("two acts on www A, which holds 80, 81 and 82", () => {
  const lines = TABLE.trim().split("\n").map((line) => line.split("|").map((part) => part.trim()));

  it.each(lines)("%s (%s), then %s", async (first, answer, second, ...expected) => {
    const seen: string[] = [];
    for (const listFails of [false, true]) {
      const p = await opened(answer as Answer, listFails);
      act(first as string, p);
      await p.settled(1);
      // The person leaves the field, unless the second act is in it.
      if (second !== "Enter") p.leave();
      const none = second === "the same" && first === "Remove 80" && !p.rowOf(80);
      if (!none) {
        act(second === "the same" ? (first as string) : (second as string), p);
        await p.settled(2);
        p.leave();
      }
      const [, then] = told;
      if (listFails) expect(p.drawn()).toEqual(DRAWN);
      if (none || !then) seen.push("-", ...(listFails ? [] : ["-"]), "-");
      else seen.push(p.zone(), ...(listFails ? [] : [p.drawn().join(" ")]), word(then));
      p.unmount();
    }
    expect(seen).toEqual(expected);
  });

  // The first row draws 80 until the list is read again and no editor holds the rows. The 80 of the zone is the one typed
  // over 81. After an answer that was lost that one is not made: the page cannot know that the first 80 is gone.
  it.each<[string, Answer, string, string, string, string]>([
    ["80 to 90", "good", "80 to 95", "80 82 90", "not known: changed, field", "not made: changed, field"],
    ["80 to 90", "good", "80 to 81", "80 82 90", "not made: exists", "not made: exists"],
    ["80 to 90", "good", "Remove 80", "80 82 90", "not known: changed", "not made: changed"],
    ["80 to 90", "written", "80 to 95", "81 82 90", "not known: changed, field", "not made: changed, field"],
    ["80 to 90", "written", "80 to 81", "81 82 90", "not made: exists", "not made: exists"],
    ["80 to 90", "written", "Remove 80", "81 82 90", "not known: changed", "done"],
    ["Remove 80", "good", "80 to 95", "80 82", "not known: changed, field", "not made: changed, field"],
    ["Remove 80", "good", "80 to 81", "80 82", "not made: exists", "not made: exists"],
    ["Remove 80", "good", "Remove 80", "80 82", "not known: changed", "not made: changed"],
    ["Remove 80", "written", "80 to 95", "81 82", "not known: changed, field", "not made: changed, field"],
    ["Remove 80", "written", "80 to 81", "81 82", "not made: exists", "not made: exists"],
    // The same request again: the server has stored its good answer.
    ["Remove 80", "written", "Remove 80", "81 82", "ok", "ok"],
  ])("%s (%s), then 81 to 80: %s on the first row does not take the 80 that was typed", async (first, answer, third, held, whenUnread, whenRead) => {
    const again = (p: Page) => (third === "Remove 80" ? p.acts.remove(80) : p.acts.data(80, Number(third.slice(-2))));
    const second = answer === "good" ? "ok" : "not made: exists";

    const unread = await opened(answer, true);
    act(first, unread);
    await unread.settled(1);
    unread.leave();
    act("81 to 80", unread);
    await unread.settled(2);
    unread.leave();
    again(unread);
    await unread.settled(3);
    // Without the list nobody knows whether an earlier request made what the server refused now.
    expect([unread.zone(), ...told.slice(1).map(word)]).toEqual([held, second, whenUnread]);
    unread.unmount();

    // Each act is made while the one before it waits for its answer.
    const ahead = await opened(answer, false);
    const one = ahead.server.hold();
    act(first, ahead);
    await waitFor(() => expect(ahead.server.posts).toHaveLength(1));
    act("81 to 80", ahead);
    const two = ahead.server.hold();
    one();
    // The field of the second act is open: it saves, or it was refused and keeps its text.
    await waitFor(() => expect([ahead.server.posts.length, told.length, ahead.fields()]).toEqual(answer === "good" ? [2, 1, 1] : [1, 2, 1]));
    again(ahead);
    two();
    await ahead.settled(3);
    // A refusal of the page itself does not wait for a list read, as the message of the save before it does.
    expect([ahead.zone(), ...told.slice(1).map(word).sort()]).toEqual([held, ...[second, whenRead].sort()]);
  });
});

// The sequences of the design: `www` A holds 80 and 81 with the TTL 3600. The zone at the end, and what the person is told.
describe("an RRset that changes behind the page", () => {
  const start = async (records = [80, 81], origin: Origin = "manual"): Promise<Page> => {
    const p = page(records, origin);
    await p.settled(0);
    return p;
  };
  const end = (p: Page, zone: string, ...says: string[]) => expect([p.zone(), told.map(word)]).toEqual([zone, says]);
  const PLAIN = "done";
  const CAN_COME = "can come";
  const LOST = "not known: no answer";
  const REFUSED = "not made: changed, field";

  it("S1: a TTL after a save whose list read failed takes a record that the RRset has now", async () => {
    const p = await start();
    p.server.listFails = true;
    p.acts.data(80, 90);
    await p.settled(1);
    expect(p.drawn()).toEqual([80, 81]);
    p.acts.ttl(600);
    await p.settled(2);
    end(p, "81 90 @600", "ok", "ok");
  });

  it("S2: a record typed as the one that a save made of its neighbor is refused", async () => {
    const p = await start();
    p.server.listFails = true;
    p.acts.data(80, 90);
    await p.settled(1);
    p.acts.data(81, 90);
    await p.settled(2);
    end(p, "81 90", "ok", "not made: exists");
    expect(p.server.posts).toHaveLength(1);
  });

  it("S3: a record typed as it was is refused when a colleague has changed it", async () => {
    const p = await start();
    p.server.other("manual", 95, 81);
    p.acts.data(80, 80);
    await p.settled(1);
    end(p, "81 95", REFUSED);
  });

  it.each<[string, (p: Page) => void, (p: Page) => void, string]>([
    ["S4: a record", (p) => p.acts.data(80, 90), (p) => p.acts.data(80, 80), "81 90"],
    ["S4b: a TTL", (p) => p.acts.ttl(600), (p) => p.acts.ttl(3600), "80 81 @600"],
  ])("%s typed as it was does not hide that an earlier change can still come", async (_, first, second, zone) => {
    const p = await start();
    p.server.answers = ["late"];
    first(p);
    await p.settled(1);
    p.leave();
    expect(p.drawn()).toEqual([80, 81]);
    second(p);
    await p.settled(2);
    expect(p.server.land()).toBe(1);
    end(p, zone, LOST, CAN_COME);
  });

  it("S5: an Add whose answer was lost and which a colleague has deleted since is written again from a new dialog", async () => {
    const p = await start();
    p.server.answers = ["written"];
    p.acts.add(85);
    // The dialog says that it got no answer; the list has the new RRset.
    await p.settled(0, 2);
    expect(document.querySelector('[data-testid="dialog-rrset-form"] [data-testid="error-notice"]')?.textContent).toContain("No answer from the server.");
    fireEvent.click(document.querySelector('[data-testid="form-cancel"]') as HTMLElement);
    p.server.remove("new.example.test");
    p.readAgain();
    await p.settled(0, 3);
    p.acts.add(85);
    await p.settled(1, 4);
    expect([p.zone("new.example.test"), told.map(word)]).toEqual(["85", ["ok"]]);
    expect(p.server.posts[1]?.body).toEqual(p.server.posts[0]?.body);
  });

  // It carries no revision, so it lands on any state: the list says when it is there.
  it("S5b: an Add that is still under way can come, also after a colleague has made the RRset", async () => {
    const p = await start();
    const name = "new.example.test";
    p.server.answers = ["late"];
    p.acts.add(85);
    await p.settled(0, 2);
    fireEvent.click(document.querySelector('[data-testid="form-cancel"]') as HTMLElement);
    p.server.make(name, 80, 81);
    p.readAgain();
    await p.settled(0, 3);
    // Nothing is written now, by the answer of the server and, after a colleague's change, by the list.
    p.acts.data(80, 80, name);
    await p.settled(1, 4);
    p.server.make(name, 80);
    p.acts.remove(81, name);
    await p.settled(2, 5);
    expect(told.map(word)).toEqual([CAN_COME, CAN_COME]);
    expect(p.server.land()).toBe(1);
    expect(p.zone(name)).toBe("80 85");
    p.readAgain("");
    await p.settled(2, 6);
    p.acts.data(80, 80, name);
    await p.settled(3, 7);
    expect(told.map(word)).toEqual([CAN_COME, CAN_COME, PLAIN]);
  });

  it("S6: in one open field, the value whose answer was lost, another one, and the first again", async () => {
    const p = await start();
    p.server.answers = ["written"];
    p.acts.data(80, 90);
    await p.settled(1);
    p.acts.retype("192.0.2.95");
    await p.settled(2);
    p.acts.retype("192.0.2.90");
    await p.settled(3);
    end(p, "81 90", LOST, REFUSED, PLAIN);
    expect(new Set(p.server.posts.map((post) => post.key)).size).toBe(3);
  });

  it("S7: in one open field, a value whose write ends in a store timeout and is made later", async () => {
    const p = await start();
    p.server.answers = ["timeout"];
    p.acts.data(80, 90);
    await p.settled(1);
    expect(p.server.land()).toBe(1);
    p.acts.again();
    await p.settled(2);
    end(p, "81 90", "not known: timeout", PLAIN);
    expect(p.server.posts[1]?.key).toBe(p.server.posts[0]?.key);
  });

  it("S7b: when the tab is left before the list tells what became of a refused value, that is not known", async () => {
    const p = await opened("timeout", false);
    p.acts.data(80, 90);
    await p.settled(1);
    p.server.land();
    p.server.listWaits = true;
    p.acts.again();
    await waitFor(() => expect(p.server.lists).toBe(3));
    p.unmount();
    await waitFor(() => expect(told).toHaveLength(2));
    expect([p.zone(), ...told.map(word)]).toEqual(["81 82 90", "not known: timeout", "not known: changed, field"]);
  });

  it("S8: a record typed as it was in an RRset that was taken over makes it manual", async () => {
    const p = await start([80, 81], "ipam");
    p.acts.takeOver();
    p.acts.data(80, 80);
    await p.settled(1);
    end(p, "80 81", "ok");
  });

  it("S8b: the typed record is not told as made when IPAM keeps it", async () => {
    const p = await start([80], "ipam");
    p.acts.takeOver();
    p.server.other("ipam", 90);
    p.acts.data(80, 90);
    await p.settled(1);
    end(p, "90 ipam", REFUSED);
  });

  it("S9: a change that got no answer is out of the way once the list has another revision", async () => {
    const p = await start();
    p.server.answers = ["lost"];
    p.acts.data(80, 90);
    p.server.other("manual", 80, 82);
    await p.settled(1);
    p.leave();
    expect(p.drawn()).toEqual([80, 82]);
    p.acts.data(80, 80);
    await p.settled(2);
    end(p, "80 82", LOST, PLAIN);
  });

  it("S10: the same value again in the open field is refused again, and saved in the new row", async () => {
    const p = await start();
    p.server.other("manual", 80, 82);
    p.acts.data(80, 90);
    await p.settled(1);
    expect([p.drawn(), p.field()?.value]).toEqual([[80, 81], "192.0.2.90"]);
    p.acts.again();
    await p.settled(2);
    p.leave();
    expect(p.drawn()).toEqual([80, 82]);
    p.acts.data(80, 90);
    await p.settled(3);
    end(p, "82 90", REFUSED, REFUSED, "ok");
  });

  // The server has stored that it changed nothing, and gives that answer again for the same key.
  it("S11: a stored answer without a change is not told as true when a colleague has changed the RRset since", async () => {
    const p = await start();
    p.server.answers = ["written"];
    p.acts.data(80, 80);
    await p.settled(1);
    p.server.other("manual", 95, 81);
    p.acts.again();
    await p.settled(2);
    expect(p.server.posts[1]?.key).toBe(p.server.posts[0]?.key);
    end(p, "81 95", LOST, REFUSED);
  });

  it("a request that lands after a later write is refused by its revision", async () => {
    const p = await start();
    p.server.answers = ["late"];
    p.acts.data(80, 90);
    await p.settled(1);
    p.acts.retype("192.0.2.91");
    await p.settled(2);
    p.acts.data(91, 80);
    await p.settled(3);
    expect(p.server.land()).toBe(0);
    end(p, "80 81", LOST, "ok", "ok");
  });
});

/** A generator of random choices with a seed (mulberry32): each run is the same every time. */
function dice(seed: number) {
  const next = (): number => {
    seed = (seed + 0x6d2b79f5) | 0;
    let x = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 2 ** 32;
  };
  return { of: <T,>(list: readonly T[]): T => list[Math.floor(next() * list.length)] as T, chance: (p: number) => next() < p };
}

/** The ends of a write in a random run, the usual one more often. */
const ENDS: Answer[] = ["good", "good", "good", "refused", "written", "lost", "late", "late", "timeout"];

// One person, a colleague, answers that are lost and requests that are made late, in any order. The page may refuse
// an act that could have been made. It may never take another record than the drawn one, nor tell what is not so.
describe("random acts on www A", () => {
  /** An act: the cell that it is typed in or `Remove`, its record or TTL, and the revision that its row was drawn at. */
  interface Act {
    from: number | "TTL";
    /** null: the record goes. */
    to: number | null;
    drawnAt: number;
  }
  const say = ({ from, to }: Act) => (to === null ? `Remove ${from}` : from === "TTL" ? `TTL ${to}` : `${from} to ${to}`);
  const numbers = (set: RrSet | undefined) => set?.records.map(last) ?? [];

  /** Plays one run of eight steps, and answers its faults. */
  async function run(seed: number): Promise<string[]> {
    const { of, chance } = dice(seed);
    const p = page([80, 81, 82]);
    await p.settled(0);
    const { server } = p;
    const faults: string[] = [];
    const acts: Act[] = [];
    /** The act of each request, by its key. */
    const actOf = new Map<string, Act>();
    /** The requests that could still be made when the person was told that the zone already had a later act. */
    const hidden = new Set<string>();
    const now = () => server.history.at(-1);
    /** The change after which www A holds a record without a break: one that went and came back is another record. -1: it has none. */
    const since = (revision: number, x: number): number => {
      let i = server.history.findIndex((set) => set.revision === revision);
      if (!numbers(server.history[i]).includes(x)) return -1;
      while (i > 0 && numbers(server.history[i - 1]).includes(x)) i -= 1;
      return i;
    };
    const sentBy = (body: Record<string, unknown>): string => {
      const [first, second] = body.changes as { op: string; ttl?: number; records: RecordData[] }[];
      const x = last(first?.records[0] as RecordData);
      if (first?.op === "remove") return `Remove ${x}`;
      if (first?.ttl !== undefined) return `TTL ${first.ttl}`;
      return `${second ? last(second.records[0] as RecordData) : x} to ${x}`;
    };
    const zoneHas = ({ from, to }: Act): boolean => {
      if (from === "TTL") return now()?.ttl === to;
      const held = numbers(now());
      return to === null ? !held.includes(from) : held.includes(to) && (from === to || !held.includes(from));
    };
    /** Each write took the record, or the TTL, that the person saw, and changed nothing else. */
    let checked = 0;
    const check = (): void => {
      for (const { key, before, after } of server.made.slice(checked)) {
        const act = actOf.get(key) as Act;
        const { from, to, drawnAt } = act;
        const [was, is] = [numbers(before), numbers(after)];
        const seen = from === "TTL" ? before.ttl === server.history.find((set) => set.revision === drawnAt)?.ttl : since(before.revision ?? 0, from) === since(drawnAt, from);
        if (!seen) faults.push(`${say(act)} was made for what the person did not see`);
        const rest = from === "TTL" || from === to ? was : [...was.filter((x) => x !== from), ...(to === null ? [] : [to])];
        if (String(is.toSorted()) !== String(rest.toSorted())) faults.push(`${say(act)} made ${is.join(" ")} of ${was.join(" ")}`);
      }
      checked = server.made.length;
    };
    let drawnAt = server.listed;
    for (let step = 0; step < 8; step += 1) {
      if (chance(0.25)) {
        const held = numbers(now());
        const fresh = of([83, 84, 85, 86].filter((x) => !held.includes(x)));
        server.other("manual", ...of([[...held, fresh], [fresh, ...held.slice(1)], held.length > 1 ? held.slice(1) : [...held, fresh]]));
      }
      if (chance(0.25)) {
        const before = server.made.length;
        server.land();
        for (const { key } of server.made.slice(before)) if (hidden.has(key)) faults.push(`${say(actOf.get(key) as Act)} came after a later act was told as there already`);
        check();
      }
      server.listFails = chance(0.25);
      server.answers = [of(ENDS), of(ENDS)];
      const [firstEnds] = server.answers;
      const [told0, posts0] = [told.length, server.posts.length];
      const still = server.late.map(({ key }) => key);
      const doing: Act[] = [];
      const value = (from: Act["from"]) => (from === "TTL" ? of([600, 900, 3600]) : of([80, 81, 82, 83, 84]));
      const open = p.openCell();
      if (open !== undefined && chance(0.5)) {
        // Another value, or the same one, in the field that a refusal left open: its row is still the one of its start.
        const act = { from: open, to: value(open), drawnAt };
        doing.push(act);
        p.acts.retype(act.from === "TTL" ? String(act.to) : `192.0.2.${act.to}`);
      } else {
        p.leave();
        drawnAt = server.listed;
        const drawn = p.drawn();
        const release = chance(0.3) ? server.hold() : undefined;
        while (doing.length < (release ? 2 : 1)) {
          const from = of<Act["from"]>([...drawn, ...drawn, "TTL"]);
          const act: Act = { from, to: from !== "TTL" && drawn.length > 1 && chance(0.25) ? null : value(from), drawnAt };
          // The cell that saves takes no second value.
          if (act.to !== null && doing.some((d) => d.from === from && d.to !== null)) continue;
          doing.push(act);
          if (act.from === "TTL") p.acts.ttl(act.to as number);
          else if (act.to === null) p.acts.remove(act.from);
          else p.acts.data(act.from, act.to);
        }
        release?.();
      }
      acts.push(...doing);
      await p.settled(acts.length);
      // Two removals can take the last record, and the RRset with it.
      if (p.zone() === "none") break;
      const sent = server.posts.slice(posts0);
      for (const { key, body } of sent) if (!actOf.has(key)) actOf.set(key, doing.find((act) => say(act) === sentBy(body)) as Act);
      check();
      const says = told.slice(told0).map(word);
      if (sent[0] && (firstEnds === "late" || firstEnds === "timeout")) still.push(sent[0].key);
      if (says.includes("done")) for (const key of still) hidden.add(key);
      const [act] = doing;
      if (!act || doing.length > 1) continue;
      const [says0 = ""] = says;
      if (says0.startsWith("not made: changed") && zoneHas(act)) faults.push(`${say(act)} was told as not made, and the zone has it`);
      if (says0 === "done" && !zoneHas(act)) faults.push(`${say(act)} was told as there already, and the zone does not have it`);
      if (says0 === "ok" && !server.made.some(({ key }) => key === sent[0]?.key)) faults.push(`${say(act)} was told as saved, and never made`);
    }
    p.unmount();
    return faults.map((fault) => `run ${seed}: ${fault}`);
  }

  it.each([1, 2, 3, 4])("no record is lost or doubled, and nothing is told that is not so (part %i)", async (part) => {
    const faults: string[] = [];
    for (let i = 0; i < 15; i += 1) faults.push(...(await run(part * 1000 + i)));
    expect(faults).toEqual([]);
  });
});
