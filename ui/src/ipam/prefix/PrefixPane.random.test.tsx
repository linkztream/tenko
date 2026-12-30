// A seeded random run of the address grid against the mock API. The person renames addresses while
// answers get lost, come late or time out, the server refuses, the list cannot be read and a
// colleague renames too, and leaves the tab or the page and comes back. After it, what the server
// has is what was told, no edit ended without a word, and no name of the colleague was written over
// that the person had not seen. A fault shows what happened to the address, in order.
import { fireEvent, screen } from "@solidjs/testing-library";
import { getResponse, HttpResponse } from "msw";
import { createSignal, Show } from "solid-js";
import { expect, it, vi } from "vitest";
import { IPAM_IDS, ipamState } from "../../api/mock/ipam/api";
import { ipamRoutes } from "../../api/mock/ipam/routes";
import { Problem } from "../../api/mock/reply";
import { renderRoute } from "../../app/testing/render";
import { signInAlex } from "../../auth/account/testkit";
import { setSessionForTest } from "../../auth/session";
import type { ToastOptions } from "../../components/toast";
import { t } from "../../i18n";
import { PrefixPane } from "./PrefixPane";

/** Those of 1 to 60 that found a fault in one of the rules before this one, or in one that was tried. */
const SEEDS = [12, 18, 26, 30, 31, 44, 45, 60];
const STEPS = 30;
const ADDRESSES = 2;
const PREFIX = IPAM_IDS.prefix.cameras;

let onToast: (toast: ToastOptions) => void;
vi.mock("../../components/toast", async (original) => ({ ...(await original<object>()), toast: (toast: ToastOptions) => onToast(toast) }));

/** Numbers from 0 to 1 that depend on the seed alone (mulberry32). */
function randomOf(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let x = Math.imul(a ^ (a >>> 15), 1 | a);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

/** A name that the person typed over the one `shown`, in a field that opened on the list at revision `base`. */
interface Edit {
  name: string;
  shown: string;
  base: number;
  ended: boolean;
}

/** When the server sees a rename, and what the page gets for it. */
const FATES = [
  ["now", "answer"],
  ["now", "answer"],
  ["now", "answer"],
  ["held", "answer"],
  ["now", "held"],
  ["now", "nothing"],
  ["later", "nothing"],
  ["never", "nothing"],
  ["now", "timeout"],
  ["later", "timeout"],
  ["never", "refusal"],
] as const;

const problem = (code: string) => new Problem(code, { status: 503 }).reply.toResponse();

class Run {
  readonly faults: string[] = [];
  /** The renames that the page sent. */
  sent = 0;
  private readonly random: () => number;
  private readonly subjects: Subject[];
  private names = 0;
  private listFails = false;
  /** Everything is answered at once from now on. */
  private ending = false;
  /** The work that is not held, and what waits to be let go. */
  private busy = 0;
  private readonly held: (() => void)[] = [];
  /** Whether the page is there. */
  private readonly show: (there: boolean) => void;

  constructor(seed: number) {
    this.random = randomOf(seed);
    const { address, prefix } = ipamState().data;
    const cameras = [...address.values()].filter((a) => a.prefix === PREFIX);
    this.subjects = cameras.splice(0, ADDRESSES).map((a) => new Subject(a.id, a.ip));
    for (const a of cameras) address.delete(a.id);
    onToast = (toast) => this.told(toast);
    vi.spyOn(globalThis, "fetch").mockImplementation(
      (url, init) =>
        new Promise((resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new DOMException("The operation was aborted.", "AbortError")));
          this.work(() => this.answer(new URL(String(url), location.href), init).then(resolve, reject));
        }),
    );
    const [there, show] = createSignal(true);
    this.show = show;
    renderRoute(() => (
      <Show when={there()}>
        <PrefixPane prefix={prefix.get(PREFIX)!} node={undefined} tree={undefined} treeKnown={false} vrf={undefined} vlanOf={() => undefined} onChanged={() => undefined} />
      </Show>
    ));
  }

  async all(): Promise<void> {
    await this.calm();
    for (let i = 0; i < STEPS; i += 1) {
      this.step(this.random());
      await this.calm();
    }
    this.ending = true;
    this.listFails = false;
    while (this.held.length > 0) {
      this.held.shift()?.();
      await this.calm();
    }
    for (const s of this.subjects) this.judge(s);
    if (screen.queryAllByText(t("grid.saving")).length > 0) this.faults.push("a field still saves");
  }

  private pick<T>(of: readonly T[]): T {
    return of[Math.floor(this.random() * of.length)] as T;
  }

  private step(what: number): void {
    const s = this.pick(this.subjects);
    if (what < 0.12 && this.held.length > 0) this.held.splice(Math.floor(this.random() * this.held.length), 1)[0]?.();
    else if (what < 0.7) this.edit(s);
    else if (what < 0.76) void this.work(() => this.colleague(s));
    else if (what < 0.86) this.listFails = !this.listFails;
    else if (what < 0.93) {
      fireEvent.click(screen.getByTestId("prefix-tab-history"));
      fireEvent.click(screen.getByTestId("prefix-tab-addresses"));
    } else {
      this.show(false);
      this.show(true);
    }
  }

  private edit(s: Subject): void {
    const cell = screen.queryAllByTestId("row").find((row) => row.dataset.key === s.ip)?.querySelector('td[data-col="dns_name"]');
    if (!cell) return this.again();
    if (!cell.querySelector("input")) {
      fireEvent.dblClick(cell);
      s.opened = { shown: cell.querySelector("input")?.value ?? "", base: s.listed };
    }
    const field = cell.querySelector("input") as HTMLInputElement;
    if (field.readOnly) return;
    const { shown, base } = s.opened;
    const fresh = `own-${(this.names += 1)}.example.test`;
    const again = this.pick([fresh, shown, shown, s.writes[0]?.name ?? "", this.pick(s.edits)?.name ?? ""]);
    // Two edits that wait have two names, so that each message is of one of them.
    const name = s.edits.some((e) => !e.ended && e.name === again) ? fresh : again;
    s.edits.push({ name, shown, base, ended: false });
    s.log.push(`typed "${name}" over "${shown}" of revision ${base}`);
    fireEvent.input(field, { target: { value: name } });
    fireEvent.keyDown(field, { key: "Enter" });
  }

  /** A page that was opened again while the list failed has no rows to edit until the person tries again and the list is read. */
  private again(): void {
    this.listFails = false;
    fireEvent.click(screen.getByText(t("common.action.retry")));
  }

  private async colleague(s: Subject): Promise<void> {
    await getResponse(ipamRoutes, new Request(new URL(`/api/v1/addresses/${s.id}`, location.href), { method: "PATCH", body: JSON.stringify({ dns_name: `colleague-${(this.names += 1)}.example.test` }), headers: { "Content-Type": "application/json" } }));
    s.wrote();
  }

  private async answer(url: URL, init: RequestInit | undefined): Promise<Response> {
    const request = new Request(url, { ...init, signal: null });
    const s = this.subjects.find((x) => url.pathname.endsWith(x.id));
    if (s && request.method === "PATCH") return this.rename(s, request);
    // The rest of the page is no part of the run.
    if (url.searchParams.get("expand") !== "host") return HttpResponse.json({ items: [], next_cursor: null, revision: 1 });
    if (this.listFails) return problem("sys.store.unavailable");
    const list = (await getResponse(ipamRoutes, request)) as Response;
    for (const x of this.subjects) x.listed = x.revision;
    return list;
  }

  private async rename(s: Subject, request: Request): Promise<Response> {
    const { dns_name } = (await request.clone().json()) as { dns_name: string | null };
    this.sent += 1;
    const by = s.edits.findIndex((e) => !e.ended && e.name === (dns_name ?? ""));
    const [when, gets] = this.ending ? FATES[0] : this.pick(FATES);
    const at = Number(request.headers.get("if-match")?.replaceAll('"', ""));
    s.log.push(`sent "${dns_name ?? ""}" for revision ${at}: seen ${when}, the page gets ${gets}`);
    if (when === "later" || when === "held") s.open.push({ at, by });
    const make = async () => {
      const answer = (await getResponse(ipamRoutes, request)) as Response;
      const over = s.wrote(by);
      if (over?.by === undefined && over && s.edits[by]?.shown !== over.name) this.fault(s, `"${over.name}" of the colleague was written over unseen`);
      return answer;
    };
    if (when === "held") await this.later(s);
    if (when === "later") void this.work(() => this.later().then(make));
    const answer = when === "now" || when === "held" ? await make() : undefined;
    if (gets === "held") await this.later(s);
    if (gets === "nothing") throw new TypeError("Failed to fetch");
    return answer && gets !== "timeout" ? answer : problem(gets === "timeout" ? "sys.store.timeout" : "sys.store.unavailable");
  }

  private told({ title, body }: ToastOptions): void {
    const s = this.subjects.find((x) => title.includes(x.ip)) as Subject;
    s.log.push(`told: ${title}${body ? ` (${body})` : ""}`);
    const label = t("ipam.address.edit_dns_name", { ip: s.ip });
    for (const e of s.edits) {
      const name = e.name || "–";
      const now = title === t("ipam.address.renamed", { ip: s.ip, name });
      const already = title === t("ipam.address.already_named", { ip: s.ip, name });
      if (e.ended || !(now || already || body?.startsWith(`${name}: `))) continue;
      e.ended = true;
      if ((now || already) && !s.writes.some((w) => w.name === e.name)) this.fault(s, `"${title}" was never true`);
      if (now || already) s.can = new Set([e.name, ...(already && body ? s.unknown : [])]);
      else if (title === t("grid.save_unknown", { label })) for (const names of [s.can, s.unknown]) names.add(e.name);
      return;
    }
    this.fault(s, `"${title}" is told of no edit`);
  }

  /** The edits of an address that have ended, for no request for it is held: those that were not told ended without a word. */
  private endOf(s: Subject): void {
    if (s.held > 0) return;
    s.edits.forEach((e, i) => {
      // They may when the name was typed as shown and no request of an earlier edit has changed the address since, or can.
      const silent = e.name === e.shown && !s.open.some((r) => r.at === e.base && r.by < i) && !s.writes.some((w) => w.revision > e.base && w.by !== undefined && w.by < i);
      if (!e.ended && !silent) this.fault(s, `the edit "${e.name}" ended without a word`);
      e.ended = true;
    });
  }

  private judge(s: Subject): void {
    const last = s.writes.at(-1);
    if (last?.by !== undefined && !s.can.has(last.name)) this.fault(s, `the server has "${last.name}", which was not told`);
  }

  private fault(s: Subject, what: string): void {
    this.faults.push([`${s.ip}: ${what}`, ...s.log].join("\n  "));
  }

  private async work(what: () => Promise<unknown>): Promise<void> {
    this.busy += 1;
    await what();
    this.busy -= 1;
  }
  /** Waits to be let go; with `s`, the page waits for an answer about that address meanwhile. */
  private later(s?: Subject): Promise<void> {
    this.busy -= 1;
    if (s) s.held += 1;
    return new Promise((go) =>
      this.held.push(() => {
        this.busy += 1;
        if (s) s.held -= 1;
        go();
      }),
    );
  }
  /** Everything that is not held is done, and the page has drawn it. */
  private async calm(): Promise<void> {
    for (let quiet = 0; quiet < 3; quiet = this.busy > 0 ? 0 : quiet + 1) await new Promise((resolve) => setImmediate(resolve));
    for (const s of this.subjects) this.endOf(s);
  }
}

/** An address of the run, and what happened to it. */
class Subject {
  readonly log: string[] = [];
  readonly edits: Edit[] = [];
  /** The names that the server had, and the number of the edit that gave each (none: the colleague). */
  readonly writes: { name: string; revision: number; by: number | undefined }[] = [];
  /** The revision in the last list that the page got. */
  listed = 0;
  opened = { shown: "", base: 0 };
  /** The answers that the page waits for. */
  held = 0;
  /** The requests that the server saw late: the revision that each names, and the number of its edit. */
  readonly open: { at: number; by: number }[] = [];
  /** The names that the server can have now, by what the person was told, and those of the edits whose end is not known. */
  can = new Set<string>();
  readonly unknown = new Set<string>();

  constructor(
    readonly id: string,
    readonly ip: string,
  ) {
    this.wrote();
  }
  private get stored() {
    return ipamState().data.address.get(this.id)!;
  }
  get revision(): number {
    return this.stored.meta.revision ?? 0;
  }
  /** Notes what a request made, if it made anything, and returns the write before it. */
  wrote(by?: number) {
    const before = this.writes.at(-1);
    if (before?.revision === this.revision) return undefined;
    this.writes.push({ name: this.stored.dns_name ?? "", revision: this.revision, by });
    if (before) this.log.push(`the server has "${this.stored.dns_name ?? ""}" of ${by === undefined ? "the colleague" : "the person"}, revision ${this.revision}`);
    return before;
  }
}

it.each(SEEDS)("what the server has is what was told, and every edit ends with a word: run %i", async (seed) => {
  setSessionForTest(null);
  await signInAlex();
  const run = new Run(seed);
  await run.all();
  expect(run.faults.join("\n\n")).toBe("");
  expect(run.sent).toBeGreaterThan(5);
});
