// The preview page of an import with more source rows than one page lists: the outcome of
// every sheet, the row list page by page (GET /imports/{id}/rows and its cursor) with its
// total, a fresh preview when the stored one is out of date, and every row loaded before
// apply so the result links to everything.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { importRecords } from "../api/mock/import-store";
import { filesForm, releaseNodeFormData, testFile, useNodeFormData } from "../api/mock/import-testkit";
import { ipamState } from "../api/mock/ipam/api";
import { renderRoute } from "../app/testing/render";
import { signInAlex } from "../auth/account/testkit";
import { MAX_ROWS_PAGE, PREVIEW_ROWS, type ImportPreview, type ImportRowsPage, type PreviewRow } from "./api";
import { allRowsListed, INITIAL, nextRows, READ_ON_ROWS, readsOn, reduce, rowsRequest, type WizardState } from "./model";
import { itemLabel, lossCounts, PreviewStep, rowPlace } from "./steps/PreviewStep";
import Wizard from "./Wizard";

/** A list of 450 IPv6 addresses with host names, in the seeded 2001:db8:0:10::/64. */
const ROWS = 450;
const nodesCsv = (rows: number) => ["IP,Name", ...Array.from({ length: rows }, (_, i) => `2001:db8:0:10::${(0x1000 + i).toString(16)},node${String(i + 1).padStart(3, "0")}`)].join("\r\n");
const BIG_CSV = nodesCsv(ROWS);

const SLOW = { timeout: 15_000 };

beforeAll(useNodeFormData);
afterAll(releaseNodeFormData);
beforeEach(async () => {
  await signInAlex();
});

function open() {
  return renderRoute(Wizard, { url: "/ipam/import", path: "/ipam/import" });
}

async function uploadAndPreview(name: string, content: string) {
  const input = await screen.findByTestId("import-file-input");
  fireEvent.change(input, { target: { files: [testFile(name, content)] } });
  const start = await screen.findByTestId("import-upload-start");
  await waitFor(() => expect((start as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(start);
  await screen.findByTestId("import-mapping");
  fireEvent.click(await screen.findByTestId("import-preview"));
  await screen.findByTestId("import-summary", {}, SLOW);
}

/** The preview the server gives for the one staged import, with every row it can list. */
async function serverPreview(): Promise<ImportPreview> {
  const [id] = [...importRecords().keys()];
  if (!id) throw new Error("no import");
  return api.get("/api/v1/imports/{id}/preview", { path: { id }, query: { rows: MAX_ROWS_PAGE } });
}

/** Every request to the rows endpoint so far: its limit and whether it carried a cursor. */
function rowsRequests(spy: { mock: { calls: unknown[][] } }): string[] {
  return spy.mock.calls
    .map(([url]) => new URL(String(url), "http://localhost"))
    .filter((u) => u.pathname.endsWith("/rows"))
    .map((u) => `${u.searchParams.get("limit")}${u.searchParams.has("cursor") ? "+cursor" : ""}`);
}

/** The `rows` of every preview request so far. */
function previewRequests(spy: { mock: { calls: unknown[][] } }): number[] {
  return spy.mock.calls
    .map(([url]) => new URL(String(url), "http://localhost"))
    .filter((u) => u.pathname.endsWith("/preview"))
    .map((u) => Number(u.searchParams.get("rows")));
}

describe("preview of a large import", () => {
  it("shows the outcome of every sheet above the changes, with its loss counts", async () => {
    const view = await api.post("/api/v1/imports", { body: filesForm([testFile("ip-plan.xlsx", "x")]), idempotencyKey: null });
    renderRoute(Wizard, { url: `/ipam/import?id=${view.id}`, path: "/ipam/import" });
    fireEvent.click(await screen.findByTestId("import-preview"));
    await screen.findByTestId("import-summary", {}, SLOW);
    const expected = await api.get("/api/v1/imports/{id}/preview", { path: { id: view.id }, query: { rows: 1 } });

    const section = await screen.findByTestId("import-outcomes");
    const rows = within(section).getAllByTestId("import-outcome");
    expect(rows.map((r) => r.dataset.key)).toEqual(expected.sheets.map((s) => s.sheet));
    for (const outcome of expected.sheets) {
      const row = rows.find((r) => r.dataset.key === outcome.sheet)!;
      const cell = (col: string) => row.querySelector(`[data-col="${col}"]`)?.textContent;
      expect(row.dataset.kind).toBe(outcome.kind);
      expect(cell("cidr")).toBe(outcome.cidr ?? "");
      expect([cell("rows"), cell("imported"), cell("free"), cell("skipped")]).toEqual(
        [outcome.rows, outcome.imported, outcome.free, outcome.skipped].map(String),
      );
      const loss = lossCounts(expected.loss, outcome.sheet);
      expect([cell("error"), cell("warning"), cell("info")]).toEqual([loss.error, loss.warning, loss.info].map(String));
    }
    // The unparsable address of the 203.0.113.0 sheet counts as one of its loss entries.
    const lab = rows.find((r) => r.dataset.key === "203.0.113.0")!;
    expect(Number(lab.querySelector('[data-col="error"]')?.textContent) + Number(lab.querySelector('[data-col="warning"]')?.textContent)).toBeGreaterThan(0);
    // Above the changes.
    expect(section.compareDocumentPosition(screen.getByTestId("import-changes")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("lists every source row page by page and shows the total", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    open();
    await uploadAndPreview("nodes.csv", BIG_CSV);
    const count = screen.getByTestId("import-rows-count");
    expect(count.textContent).toBe(`${PREVIEW_ROWS} of ${ROWS} rows listed`);
    const grid = screen.getByTestId("grid-import-rows");
    expect(within(grid).getByTestId("grid-foot").textContent).toContain(String(PREVIEW_ROWS));
    const first = within(grid).getAllByTestId("row")[0]!;
    expect(first.dataset.key).toBe("nodes!2");
    expect(first.textContent).toContain("2001:db8:0:10::1000");

    // The preview carries no cursor: the first page more reads from the first row, the next
    // one follows the cursor. The preview is not requested again.
    fireEvent.click(screen.getByTestId("import-rows-more"));
    await waitFor(() => expect(count.textContent).toBe(`${2 * PREVIEW_ROWS} of ${ROWS} rows listed`));
    const more = screen.getByTestId("import-rows-more");
    expect(more.textContent).toBe(`Show ${ROWS - 2 * PREVIEW_ROWS} more rows`);
    fireEvent.click(more);
    await waitFor(() => expect(count.textContent).toBe(`${ROWS} of ${ROWS} rows listed`));
    expect(screen.queryByTestId("import-rows-more")).toBeNull();
    expect(within(grid).getByTestId("grid-foot").textContent).toContain(String(ROWS));
    expect(previewRequests(spy)).toEqual([PREVIEW_ROWS]);
    expect(rowsRequests(spy)).toEqual([`${2 * PREVIEW_ROWS}`, `${PREVIEW_ROWS}+cursor`]);
    // The rows arrive in source order, once each.
    const all = await serverPreview();
    expect(within(grid).getAllByTestId("row")[0]?.dataset.key).toBe(rowPlace(all.rows[0]!));
    // The grouped changes cover every row now.
    const hosts = screen.getAllByTestId("import-group").find((g) => g.dataset.key === "host:create")!;
    expect(within(hosts).getAllByTestId("import-change")).toHaveLength(ROWS);
  });

  it("loads every row before apply, so the result links to everything the import creates", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    open();
    await uploadAndPreview("nodes.csv", BIG_CSV);
    const all = await serverPreview();
    expect(all.rows).toHaveLength(ROWS);
    const expected = new Set(
      all.rows.flatMap((r: PreviewRow) => r.items.filter((i) => i.action === "create" && i.key.kind !== "credential").map((i) => `${i.key.kind}:${itemLabel(i.key)}`)),
    );
    spy.mockClear();

    const apply = screen.getByTestId("import-apply") as HTMLButtonElement;
    await waitFor(() => expect(apply.disabled).toBe(false));
    fireEvent.click(apply);
    const result = await screen.findByTestId("import-result", {}, SLOW);
    await waitFor(() => expect(within(result).getByTestId("import-again")).toBeTruthy(), SLOW);

    // The full row list was read before the apply request went out, from the rows endpoint.
    const calls = spy.mock.calls.map(([url, init]) => `${String(init?.method ?? "GET")} ${new URL(String(url), "http://localhost").pathname}`);
    const read = calls.findIndex((c) => c.startsWith("GET") && c.endsWith("/rows"));
    const applied = calls.findIndex((c) => c.startsWith("POST") && c.endsWith("/apply"));
    expect(read).toBeGreaterThanOrEqual(0);
    expect(read).toBeLessThan(applied);
    expect(previewRequests(spy)).toEqual([]);
    expect(rowsRequests(spy)).toEqual([String(MAX_ROWS_PAGE)]);

    fireEvent.click(within(result).getByTestId("import-created-all"));
    const items = within(result).getAllByTestId("import-created-item").map((li) => li.dataset.key);
    expect(new Set(items)).toEqual(expected);
    expect(items).toContain("host:node260");
    expect([...ipamState().data.host.values()].some((h) => h.name === "node260")).toBe(true);
  });
});

/** Holds every request for a page of rows until it is let through; `fail` answers it with an error instead. */
function holdRows() {
  const real = globalThis.fetch;
  const held: { pass: () => void; fail: () => void }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
    if (!new URL(String(url), "http://localhost").pathname.endsWith("/rows")) return real(url, init);
    return new Promise((resolve, reject) => held.push({ pass: () => resolve(real(url, init)), fail: () => reject(new TypeError("no network")) }));
  });
  /** Waits for request number `n` (from 1) and returns it. */
  return async (n: number) => {
    await waitFor(() => expect(held).toHaveLength(n));
    return held[n - 1]!;
  };
}

describe("a changed row past the first page", () => {
  /** The file of an import that was applied, with another name on row 402. */
  const CHANGED_CSV = BIG_CSV.replace(",node401\r\n", ",printer\r\n");
  const group = (key: string) => screen.getAllByTestId("import-group").find((g) => g.dataset.key === key);
  const labels = (key: string) => within(group(key)!).getAllByTestId("import-change").map((li) => li.dataset.key);
  const shown = () => screen.getByTestId("import-changes-shown").textContent;

  beforeEach(async () => {
    const view = await api.post("/api/v1/imports", { body: filesForm([testFile("nodes.csv", BIG_CSV)]), idempotencyKey: null });
    await api.post("/api/v1/imports/{id}/apply", { path: { id: view.id }, body: { acknowledge: [] }, idempotencyKey: "first" });
    importRecords().clear();
  });

  it("is named without a press on a button, and the page says that it still reads", async () => {
    const request = holdRows();
    open();
    await uploadAndPreview("nodes.csv", CHANGED_CSV);
    const first = await request(1);
    expect(group("address:update")).toBeUndefined();
    expect(screen.queryByTestId("import-changes-unnamed")).toBeNull();
    expect(shown()).toBe("Reading every row to find the changes: 200 of 450.");
    // A group the person opens meanwhile stays open when the page of rows arrives.
    const unchanged = group("host:unchanged") as HTMLDetailsElement;
    expect(unchanged.open).toBe(false);
    unchanged.open = true;
    first.pass();
    await waitFor(() => expect(labels("address:update")).toEqual(["2001:db8:0:10::1190 (default)"]));
    expect(group("address:update")?.querySelector("summary")?.textContent).toBe("address: 1 to update");
    expect(labels("host:create")).toEqual(["printer"]);
    expect(group("host:unchanged")).toBe(unchanged);
    expect(unchanged.open).toBe(true);
    expect(labels("host:unchanged")).toHaveLength(ROWS - 1);
    expect(screen.queryByTestId("import-changes-shown")).toBeNull();
    // The file has no column for the interface, so no row names the one of the new host.
    expect(screen.getAllByTestId("import-changes-unnamed").map((line) => line.textContent)).toEqual([
      "interface: 1 to create, not named by the rows of the file",
    ]);
    expect(screen.queryByTestId("import-rows-more")).toBeNull();
  });

  it("says which rows it covers when a page cannot be read, and reads on after a new try", async () => {
    const request = holdRows();
    open();
    await uploadAndPreview("nodes.csv", CHANGED_CSV);
    (await request(1)).fail();
    await waitFor(() => expect(shown()).toBe("Showing the changes of the first 200 of 450 rows."));
    // A new preview starts without the error of the last one.
    fireEvent.click(screen.getByTestId("import-back"));
    fireEvent.click(await screen.findByTestId("import-preview"));
    (await request(2)).fail();
    fireEvent.click(await screen.findByRole("button", { name: "Try again" }));
    (await request(3)).pass();
    (await request(4)).pass();
    await waitFor(() => expect(labels("host:create")).toEqual(["printer"]));
  });
});

describe("paging after the preview changed", () => {
  it("loses no row when the person applies while a page is read", async () => {
    const request = holdRows();
    open();
    await uploadAndPreview("nodes.csv", nodesCsv(1500));
    const count = screen.getByTestId("import-rows-count");
    fireEvent.click(screen.getByTestId("import-rows-more"));
    (await request(1)).pass();
    await waitFor(() => expect(count.textContent).toBe("400 of 1,500 rows listed"));
    // Both ask for the rows after the 400th. The answer that comes last would list them twice, and 1,600 rows look like all 1,500.
    fireEvent.click(screen.getByTestId("import-rows-more"));
    const reading = await request(2);
    fireEvent.click(screen.getByTestId("import-apply"));
    const applying = await request(3);
    reading.pass();
    await waitFor(() => expect(count.textContent).toBe("600 of 1,500 rows listed"));
    applying.pass();
    (await request(4)).pass();
    expect((await screen.findByTestId("import-created-all")).textContent).toBe("Show all 3,000 links");
  });

  it("walks the cursor to the end before apply when a page past the preview was read", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    open();
    await uploadAndPreview("nodes.csv", BIG_CSV);
    fireEvent.click(screen.getByTestId("import-rows-more"));
    await waitFor(() => expect(screen.getByTestId("import-rows-count").textContent).toBe(`${2 * PREVIEW_ROWS} of ${ROWS} rows listed`));
    spy.mockClear();
    const apply = screen.getByTestId("import-apply") as HTMLButtonElement;
    await waitFor(() => expect(apply.disabled).toBe(false));
    fireEvent.click(apply);
    await screen.findByTestId("import-result", {}, SLOW);
    expect(rowsRequests(spy)).toEqual([`${MAX_ROWS_PAGE}+cursor`]);
    expect(previewRequests(spy)).toEqual([]);
  });

  it("previews again and starts over when the mapping changed since the preview", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    open();
    await uploadAndPreview("nodes.csv", BIG_CSV);
    const [id] = [...importRecords().keys()];
    const view = await api.get("/api/v1/imports/{id}", { path: { id: id! } });
    // Another tab changes the mapping: the stored rows belong to the old one (409 import.preview.stale).
    await api.put("/api/v1/imports/{id}/mapping", { path: { id: id! }, body: { ...view.mapping, options: { ...view.mapping.options, conflict: "skip" } } });
    fireEvent.click(screen.getByTestId("import-rows-more"));
    await waitFor(() => expect(previewRequests(spy)).toEqual([PREVIEW_ROWS, PREVIEW_ROWS]));
    const count = screen.getByTestId("import-rows-count");
    await waitFor(() => expect(count.textContent).toBe(`${PREVIEW_ROWS} of ${ROWS} rows listed`));
    expect(screen.queryByRole("alert")).toBeNull();
    // Paging works again on the new preview, from the first row.
    fireEvent.click(screen.getByTestId("import-rows-more"));
    await waitFor(() => expect(count.textContent).toBe(`${2 * PREVIEW_ROWS} of ${ROWS} rows listed`));
  });

  it("previews again when the stored preview was computed anew in between", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    open();
    await uploadAndPreview("nodes.csv", BIG_CSV);
    const [id] = [...importRecords().keys()];
    // The store changes and another tab previews: the stored rows have a new base revision.
    await api.post("/api/v1/prefixes", { body: { cidr: "203.0.113.240/29", vrf: ipamState().data.vrf.values().next().value!.id } as never });
    const fresh = await api.get("/api/v1/imports/{id}/preview", { path: { id: id! }, query: { rows: 1 } });
    fireEvent.click(screen.getByTestId("import-rows-more"));
    await waitFor(() => expect(previewRequests(spy).filter((n) => n === PREVIEW_ROWS)).toHaveLength(2));
    await waitFor(() => expect(screen.getByTestId("import-rows-count").textContent).toBe(`${PREVIEW_ROWS} of ${ROWS} rows listed`));
    expect(fresh.base_revision).toBeGreaterThan(0);
  });
});

describe("row list limits", () => {
  const row = (i: number): PreviewRow => ({ location: { sheet: "big", row: i + 2 }, status: "imported", items: [] });
  const state = (listed: number, total: number): WizardState => {
    const preview: ImportPreview = {
      id: "imp-1",
      base_revision: 7,
      summary: { counts: [], lines: [], rows: { total, free: 0, imported: total, skipped: 0 }, loss: { info: 0, warning: 0, error: 0 }, chunks: 1 },
      sheets: [{ sheet: "big", kind: "list", rows: total, imported: total, free: 0, skipped: 0 }],
      rows: Array.from({ length: listed }, (_, i) => row(i)),
      total_rows: total,
      loss: [],
      proposals: [],
      credentials: { hosts: 0, new: 0, changed: 0, unchanged: 0, statement: "", allowed: true },
      warnings: [],
      can_apply: true,
      blockers: [],
    };
    return { ...INITIAL, step: "preview", preview };
  };
  const show = (s: WizardState) =>
    renderRoute(() => <PreviewStep state={s} busy={false} onAcknowledge={() => {}} onMappingChange={() => {}} onBack={() => {}} onApply={() => {}} />);

  it("reaches every row, beyond the 1,000 one request lists", () => {
    show({ ...state(MAX_ROWS_PAGE, 1500), rowsCursor: "c1" });
    expect(screen.getByTestId("import-rows-count").textContent).toBe("1,000 of 1,500 rows listed");
    expect(screen.getByTestId("import-rows-more").textContent).toBe(`Show ${PREVIEW_ROWS} more rows`);
    expect(screen.queryByTestId("import-rows-limit")).toBeNull();
  });

  it("offers the next page while rows are missing and nothing when all are listed", () => {
    const view = show(state(PREVIEW_ROWS, 250));
    expect(screen.getByTestId("import-rows-more").textContent).toBe("Show 50 more rows");
    view.unmount();
    show(state(250, 250));
    expect(screen.queryByTestId("import-rows-more")).toBeNull();
  });

  it("writes the place of a row as sheet and row", () => {
    expect(rowPlace(row(0))).toBe("big!2");
    expect(rowPlace({ location: { sheet: "Index" }, status: "skipped", items: [] })).toBe("Index");
  });

  const page = (from: number, to: number, next: string | null, base = 7, total = 450): ImportRowsPage => ({
    items: Array.from({ length: to - from }, (_, i) => row(from + i)),
    next_cursor: next,
    total_rows: total,
    base_revision: base,
  });

  it("asks for the first page past the preview from the first row, then follows the cursor", () => {
    let s = state(PREVIEW_ROWS, 450);
    expect(rowsRequest(s)).toEqual({ limit: 2 * PREVIEW_ROWS });
    expect(nextRows(s)).toBe(2 * PREVIEW_ROWS);
    s = reduce(s, { type: "rows", page: page(0, 400, "c400"), fromStart: true });
    expect(s.preview?.rows).toHaveLength(400);
    expect(s.rowsCursor).toBe("c400");
    expect(rowsRequest(s)).toEqual({ limit: PREVIEW_ROWS, cursor: "c400" });
    expect(rowsRequest(s, MAX_ROWS_PAGE)).toEqual({ limit: MAX_ROWS_PAGE, cursor: "c400" });
    expect(nextRows(s)).toBe(450);
    s = reduce(s, { type: "rows", page: page(400, 450, null), fromStart: false });
    expect(s.preview?.rows.map((r) => r.location.row)).toEqual(Array.from({ length: 450 }, (_, i) => i + 2));
    expect(allRowsListed(s)).toBe(true);
    expect(rowsRequest(s)).toBeNull();
    expect(nextRows(s)).toBe(0);
  });

  it("reads on by itself only for a file that changes some of what is stored, up to its bound", () => {
    const does = (listed: number, total: number, ...actions: ("create" | "update" | "unchanged" | "kept")[]) => {
      const s = state(listed, total);
      s.preview!.summary.counts = actions.map((action) => ({ kind: "host", action, count: 1 }));
      return readsOn(s);
    };
    expect(does(200, 2046, "unchanged", "update")).toBe(true);
    expect(does(200, 2046, "create", "unchanged")).toBe(true);
    expect(does(200, 2046, "create", "update")).toBe(true);
    expect(does(200, 2046, "update")).toBe(true);
    expect(does(200, 2046, "unchanged", "kept")).toBe(true);
    // Only new objects, or nothing at all, hides no change among the rest.
    expect(does(200, 2046, "create")).toBe(false);
    expect(does(200, 2046, "unchanged")).toBe(false);
    expect(does(200, 200, "unchanged", "update")).toBe(false);
    expect(does(19_000, 20_000, "unchanged", "update")).toBe(true);
    expect(does(READ_ON_ROWS, READ_ON_ROWS + 1, "unchanged", "update")).toBe(false);
    expect(readsOn(INITIAL)).toBe(false);
  });

  it("ignores a page of another preview and starts over with a new preview", () => {
    const s = reduce(state(PREVIEW_ROWS, 450), { type: "rows", page: page(0, 400, "c400"), fromStart: true });
    expect(reduce(s, { type: "rows", page: page(400, 450, null, 8), fromStart: false })).toBe(s);
    const fresh = reduce(s, { type: "previewed", preview: state(PREVIEW_ROWS, 451).preview! });
    expect(fresh.rowsCursor).toBeNull();
    expect(rowsRequest(fresh)).toEqual({ limit: 2 * PREVIEW_ROWS });
    // A page from the first row never drops rows already listed.
    expect(reduce(s, { type: "rows", page: page(0, 100, "c100"), fromStart: true })).toBe(s);
  });
});

describe("steps and notices of the preview", () => {
  const preview = (over: Partial<ImportPreview>): WizardState => {
    const base: ImportPreview = {
      id: "imp-2",
      base_revision: 7,
      summary: { counts: [], lines: [], rows: { total: 0, free: 0, imported: 0, skipped: 0 }, loss: { info: 0, warning: 0, error: 0 }, chunks: 1 },
      sheets: [],
      rows: [],
      total_rows: 0,
      loss: [],
      proposals: [],
      credentials: { hosts: 0, new: 0, changed: 0, unchanged: 0, statement: "", allowed: true },
      warnings: [],
      can_apply: true,
      blockers: [],
    };
    return { ...INITIAL, step: "preview", preview: { ...base, ...over } };
  };
  const show = (s: WizardState, onAcknowledge: (code: string, on: boolean) => void = () => {}) =>
    renderRoute(() => <PreviewStep state={s} busy={false} onAcknowledge={onAcknowledge} onMappingChange={() => {}} onBack={() => {}} onApply={() => {}} />);
  const step = (cidr: string, networks: string | null) => ({
    code: "ipam.prefix.becomes_supernet",
    message: "english",
    params: { cidr, ...(networks !== null ? { networks } : {}) },
    requires_ack: true,
    acknowledged: false,
  });

  it("words a supernet step with the count of networks inside and passes the acknowledgment on", () => {
    const given: [string, boolean][] = [];
    show(preview({ warnings: [step("192.0.2.0/24", "1"), step("198.51.100.0/24", "3")] }), (code, on) => given.push([code, on]));
    const rows = screen.getAllByTestId("import-supernet-step");
    expect(rows.map((r) => r.dataset.cidr)).toEqual(["192.0.2.0/24", "198.51.100.0/24"]);
    expect(rows[0]?.textContent).toContain("Step: 192.0.2.0/24 becomes a supernet so that the 1 imported network inside it can be created; its addresses move to it.");
    expect(rows[1]?.textContent).toContain("so that the 3 imported networks inside it can be created; its addresses move to them.");
    fireEvent.click(within(rows[0] as HTMLElement).getByTestId("import-ack"));
    expect(given).toEqual([["ipam.prefix.becomes_supernet", true]]);
  });

  it("falls back to the generic words of the warning when the count is missing, and keeps the other warnings apart", () => {
    show(
      preview({
        warnings: [
          step("192.0.2.0/24", null),
          { code: "ipam.prefix.nibble_boundary", message: "english", params: {}, requires_ack: false, acknowledged: false },
        ],
      }),
    );
    expect(screen.getByTestId("import-supernet-step").textContent).toContain("192.0.2.0/24 is a network and becomes a supernet");
    const steps = screen.getByTestId("import-steps");
    expect(within(steps).queryByText(/nibble boundary/)).toBeNull();
    expect(screen.getByText(/nibble boundary/)).toBeTruthy();
  });

  it("offers a passkey when the credentials are held back by the PIN coupling rule", () => {
    const credentials = { hosts: 2, new: 2, changed: 0, unchanged: 0, statement: "", allowed: false, reason: "pin_coupling" } as const;
    show(preview({ credentials }));
    const link = screen.getByTestId("import-pin-coupling-enroll");
    expect(link.textContent).toBe("Enroll a passkey");
    expect(link.getAttribute("href")).toBe("/account/security");
  });

  it("offers no passkey for another reason", () => {
    show(preview({ credentials: { hosts: 2, new: 2, changed: 0, unchanged: 0, statement: "", allowed: false, reason: "forbidden" } }));
    expect(screen.queryByTestId("import-pin-coupling-enroll")).toBeNull();
  });
});
