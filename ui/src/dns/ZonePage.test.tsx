// The zone page: the record grid grouped by RRset, inline edits of TTL and data, the RRsets
// IPAM keeps (read-only until taken over), adding and deleting RRsets, the batch with its dry
// run and diff, the settings tab (SOA, apex NS, serial policy), the history tab, the export,
// and the notice of a server without the DNS service.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { getResponse, http, HttpResponse } from "msw";
import { createSignal, Show } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { api } from "../api/client";
import { DNS_IDS } from "../api/mock/dns-model";
import { commit, db } from "../api/mock/db";
import { hold, server } from "../api/mock/node";
import { Problem } from "../api/mock/reply";
import { paginate } from "../api/mock/route";
import { dnsRoutes, dnsState } from "../api/mock/routes-dns";
import { renderApp } from "../app/testing/app";
import { axeViolations } from "../app/testing/axe";
import { renderRoute } from "../app/testing/render";
import { bridgeMockEvents, scrollGridTo } from "../audit/testkit";
import { signInAlex } from "../auth/account/testkit";
import { signInWithRoles } from "../auth/scope-testkit";
import { setSessionForTest } from "../auth/session";
import { setLocale } from "../i18n";
import { cell, dnsNotBuilt, recordWrites, row, rowAction, rowActions, rows } from "./testkit";
import type { RecordData, RrSet } from "./types";
import { DeleteZoneDialog } from "./ZoneDialogs";
import ZonePage from "./ZonePage";

const ZONE = DNS_IDS.zone.example;

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  setSessionForTest(null);
  await setLocale("en");
});

function open(tab = "", zone: string = ZONE) {
  return renderRoute(ZonePage, { url: `/dns/zones/${zone}${tab ? `/${tab}` : ""}`, path: "/dns/zones/:id/:tab?", routes: { "/dns": () => <div data-testid="zones-page" /> } });
}

/** The zone in the whole application, whose route starts the page over for another zone. */
const openApp = () => renderApp(`/dns/zones/${ZONE}`);

async function loaded(count = 14) {
  await waitFor(() => expect(rows("dns-records").length).toBe(count));
}

const sets = () => dnsState().rrsets.get(ZONE) ?? [];
const setOf = (name: string, type: string) => sets().find((s) => s.name === name && s.type === type);
const batches = (writes: ReturnType<typeof recordWrites>) => writes().filter((w) => w.url.includes("/records/batch"));
const ds = (key_tag: number, octet: string) => ({ type: "DS" as const, key_tag, algorithm: 13, digest_type: 2, digest: octet.repeat(32) });

/** Types into the fields of the record dialog, by their names. */
function fillFields(dialog: HTMLElement, fields: Record<string, string>): void {
  for (const [field, value] of Object.entries(fields)) fireEvent.input(within(dialog).getByTestId(`field-${field}`), { target: { value } });
}

/** Opens the dialog of a new RRset and fills in the fields of its type. */
async function fillRecord(name: string, type: string, fields: Record<string, string>): Promise<HTMLElement> {
  fireEvent.click(screen.getByTestId("dns-rrset-add"));
  const dialog = await screen.findByTestId("dialog-rrset-form");
  fireEvent.change(within(dialog).getByTestId("field-type"), { target: { value: type } });
  fillFields(dialog, { name, ...fields });
  return dialog;
}

const DS_FIELDS = { key_tag: "12345", algorithm: "13", digest_type: "2", digest: "ab".repeat(32) };
/** What a dialog says is wrong, by field. */
const fieldErrorsOf = (dialog: HTMLElement) => Object.fromEntries(within(dialog).queryAllByTestId("field-error").map((e) => [e.dataset.field, e.textContent]));
const addRecord = (dialog: HTMLElement) => fireEvent.click(within(dialog).getByTestId("form-submit"));
const dialogGone = () => waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());

const www = () => setOf("www.example.test", "A");
const a = (address: string) => ({ type: "A" as const, address });
/** What another administrator makes of www: like every write, it gives the RRset a revision of its own. */
const another = (change: Partial<RrSet>): void => void Object.assign(www() ?? {}, change, { revision: (db.revision += 1) });

/** Types `value` into a cell of the record grid and presses Enter. */
async function editCell(key: string, col: string, value: string): Promise<void> {
  const target = cell(row("dns-records", key), col);
  fireEvent.dblClick(target);
  const editor = await within(target).findByTestId("cell-editor");
  fireEvent.input(editor, { target: { value } });
  fireEvent.keyDown(editor, { key: "Enter" });
  await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
}

const diffDialog = () => screen.queryByTestId("dialog-batch-diff");
const applyButton = () => screen.getByTestId("plan-confirm") as HTMLButtonElement;
/** Presses a button that is on; it has the focus then, as in a browser. */
function pressButton(button: HTMLButtonElement): void {
  expect(button.disabled).toBe(false);
  button.focus();
  fireEvent.click(button);
}
const pressReview = () => pressButton(screen.getByTestId("dns-batch-review"));
/** Opens the review of the batch and waits for the end of its dry run. */
async function review(): Promise<HTMLElement> {
  pressReview();
  const dialog = screen.getByTestId("dialog-batch-diff");
  await waitFor(() => expect(dialog.querySelector('[data-testid="plan-summary"][data-count], [data-testid="error-notice"]')).not.toBeNull());
  return dialog;
}

/** Reviews the batch and applies it. */
async function applyBatch(): Promise<void> {
  await review();
  pressButton(applyButton());
  await waitFor(() => expect(screen.queryByTestId("dialog-batch-diff")).toBeNull());
}

describe("the record grid", () => {
  it("shows the zone and its records grouped by RRset", async () => {
    const view = open();
    expect(await screen.findByTestId("zone-name")).toBeTruthy();
    expect(screen.getByTestId("zone-name").textContent).toBe("example.test");
    expect(screen.getByTestId("zone-header-serial").dataset.key).toBe("2026101701");
    await loaded();
    const first = row("dns-records", "www/A/0");
    const second = row("dns-records", "www/A/1");
    expect(cell(first, "name").textContent).toBe("www");
    expect(cell(second, "name").textContent).toBe("");
    expect(cell(second, "data").textContent).toBe("192.0.2.81");
    expect(within(row("dns-records", "nas/A/0")).getByTestId("rrset-origin").dataset.kind).toBe("ipam");
    expect(cell(row("dns-records", "@/MX/0"), "data").textContent).toBe("10 mail.example.test");
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("filters by the start of the name", async () => {
    open();
    await loaded();
    fireEvent.input(screen.getByTestId("filter-input"), { target: { value: "n" } });
    await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).toEqual(["nas/A/0", "ns1/A/0"]));
  });

  it.each(["DS", "DNAME"])("filters by the type %s", async (type) => {
    const mail = setOf("mail.example.test", "A");
    if (mail) {
      sets().push({ ...mail, name: "lab.example.test", type: "DS", records: [ds(12345, "ab")] });
      sets().push({ ...mail, name: "old.example.test", type: "DNAME", records: [{ type: "DNAME", target: "other.example.test" }] });
    }
    open();
    await waitFor(() => expect(rows("dns-records").length).toBe(16));
    fireEvent.change(screen.getByTestId("filter-type"), { target: { value: type } });
    await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).toEqual([type === "DS" ? "lab/DS/0" : "old/DNAME/0"]));
  });

  it("saves a new TTL of an RRset in place", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    const seen = www()?.revision;
    expect(seen).toBeGreaterThan(0);
    fireEvent.dblClick(cell(row("dns-records", "www/A/0"), "ttl"));
    const editor = (await within(cell(row("dns-records", "www/A/0"), "ttl")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "600" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(setOf("www.example.test", "A")?.ttl).toBe(600));
    const sent = batches(writes);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.url).not.toContain("dry_run");
    expect(sent[0]?.body).toEqual({
      changes: [{ op: "add", name: "www.example.test", type: "A", ttl: 600, records: [{ type: "A", address: "192.0.2.80" }], expect_revision: seen }],
    });
    expect(www()?.records).toEqual([a("192.0.2.80"), a("192.0.2.81")]);
    expect(await screen.findByText(/1 RRset changed, serial/)).toBeTruthy();
  });

  it("checks record data before it saves", async () => {
    open();
    await loaded();
    fireEvent.dblClick(cell(row("dns-records", "www/A/1"), "data"));
    const editor = (await within(cell(row("dns-records", "www/A/1"), "data")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "2001:db8::1" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    expect(await screen.findByText("Not an IPv4 address.")).toBeTruthy();
    fireEvent.input(editor, { target: { value: "192.0.2.82" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(setOf("www.example.test", "A")?.records).toEqual([{ type: "A", address: "192.0.2.80" }, { type: "A", address: "192.0.2.82" }]));
  });

  it.each<[string, RecordData, string, RecordData]>([
    ["an MX of one label", { type: "MX", preference: 10, exchange: "lan" }, "20", { type: "MX", preference: 20, exchange: "lan" }],
    ["a CAA", { type: "CAA", flags: 10, tag: "Issue", value: "a  b" }, "20", { type: "CAA", flags: 20, tag: "Issue", value: "a  b" }],
  ])("changes only the field that was typed of %s", async (_, before, number, after) => {
    sets().push({ ...(setOf("mail.example.test", "A") as NonNullable<ReturnType<typeof setOf>>), name: "one.example.test", type: before.type, records: [before] });
    open();
    await waitFor(() => expect(rows("dns-records").length).toBe(15));
    const target = cell(row("dns-records", `one/${before.type}/0`), "data");
    fireEvent.dblClick(target);
    const editor = (await within(target).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: editor.value.replace("10", number) } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
    expect(setOf("one.example.test", before.type)?.records).toEqual([after]);
  });

  it("keeps the RRsets of IPAM read-only until the person takes one over", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    const nas = () => row("dns-records", "nas/A/0");
    fireEvent.dblClick(cell(nas(), "data"));
    expect(within(cell(nas(), "data")).queryByTestId("cell-editor")).toBeNull();
    expect(await rowActions(nas())).toEqual(["takeover"]);
    await rowAction(nas(), "takeover");
    fireEvent.click(within(await screen.findByTestId("dialog-take-over")).getByTestId("confirm-ok"));
    expect(await within(nas()).findByTestId("rrset-taken-over")).toBeTruthy();
    fireEvent.dblClick(cell(nas(), "data"));
    const editor = (await within(cell(nas(), "data")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "192.0.2.111" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(setOf("nas.example.test", "A")?.origin).toBe("manual"));
    expect(batches(writes)[0]?.body).toMatchObject({
      changes: [
        { op: "add", name: "nas.example.test", take_over: true },
        { op: "remove", name: "nas.example.test", take_over: true },
      ],
    });
    expect(setOf("nas.example.test", "A")?.records).toEqual([a("192.0.2.111")]);
  });

  it("adds records to an RRset that was taken over", async () => {
    open();
    await loaded();
    await rowAction(row("dns-records", "nas/A/0"), "takeover");
    fireEvent.click(within(await screen.findByTestId("dialog-take-over")).getByTestId("confirm-ok"));
    await rowAction(row("dns-records", "nas/A/0"), "add");
    const dialog = await screen.findByTestId("dialog-rrset-form");
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.111" } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(setOf("nas.example.test", "A")).toMatchObject({ origin: "manual", records: [{ type: "A" }, a("192.0.2.111")] }));
  });

  it("shows the refusal of the server when an RRset of another origin is changed", async () => {
    open();
    await loaded();
    // Another writer took the RRset while the page was open.
    const www = setOf("www.example.test", "A");
    if (www) www.origin = "dynamic";
    fireEvent.dblClick(cell(row("dns-records", "www/A/0"), "ttl"));
    const editor = (await within(cell(row("dns-records", "www/A/0"), "ttl")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "60" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    expect(await screen.findByText("www.example.test A is kept by another writer. Take it over first to change it here.")).toBeTruthy();
  });

  it("adds an RRset through the dialog, line by line", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-rrset-add"));
    const dialog = await screen.findByTestId("dialog-rrset-form");
    fireEvent.input(within(dialog).getByTestId("field-name"), { target: { value: "printer" } });
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.30\nnot-an-address" } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    expect((await within(dialog).findByTestId("field-error")).textContent).toBe("Line 2: Not an IPv4 address.");
    expect(batches(writes)).toHaveLength(0);
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.30\n\n192.0.2.31" } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    expect(batches(writes)[0]?.body).toEqual({
      changes: [{ op: "add", name: "printer.example.test", type: "A", ttl: 3600, records: [{ type: "A", address: "192.0.2.30" }, { type: "A", address: "192.0.2.31" }] }],
    });
    await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).toContain("printer/A/1"));
  });

  it("adds a DS record through the dialog and refuses a cut digest at its field", async () => {
    const writes = recordWrites();
    const view = open();
    await loaded();
    const dialog = await fillRecord("lab", "DS", { ...DS_FIELDS, digest: "CD".repeat(31) });
    // The records go in the parent zone, which is the mistake the form invites.
    expect(within(dialog).getByText(/A DS goes in the parent zone, at the name of the child zone\./)).toBeTruthy();
    addRecord(dialog);
    await waitFor(() => expect(fieldErrorsOf(dialog)).toEqual({ digest: "This needs 64 characters and has 62. Copy the whole digest." }));
    expect(document.activeElement).toBe(within(dialog).getByTestId("field-digest"));
    expect(within(dialog).getByTestId("field-digest").getAttribute("aria-invalid")).toBe("true");
    expect(await axeViolations(view.container)).toEqual([]);
    expect(batches(writes)).toHaveLength(0);
    fillFields(dialog, { digest: `${"AB".repeat(28)}\n ${"AB".repeat(4)}` });
    addRecord(dialog);
    await dialogGone();
    expect(batches(writes)[0]?.body).toEqual({
      changes: [{ op: "add", name: "lab.example.test", type: "DS", ttl: 3600, records: [ds(12345, "ab")] }],
    });
    await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).toContain("lab/DS/0"));
  });

  it("says at SVCB, HTTPS and CAA what a Windows secondary does with the zone, while somebody may transfer it", async () => {
    const view = open();
    await loaded();
    const dialog = await fillRecord("www", "A", {});
    const hint = () => within(dialog).queryByTestId("rrset-windows-secondary");
    const choose = (type: string) => fireEvent.change(within(dialog).getByTestId("field-type"), { target: { value: type } });
    expect(hint()).toBeNull();
    for (const type of ["SVCB", "HTTPS", "CAA"]) {
      choose("A");
      expect(hint()).toBeNull();
      choose(type);
      expect(hint()?.textContent, type).toContain("A Windows DNS server cannot fetch a zone that holds SVCB, HTTPS or CAA records.");
    }
    expect(await axeViolations(view.container)).toEqual([]);
    choose("TLSA");
    expect(hint()).toBeNull();
  });

  it("says nothing of a Windows secondary while nobody may transfer the zone", async () => {
    const zone = dnsState().zones.find((z) => z.id === ZONE);
    if (zone?.transfer) zone.transfer.allow = [];
    open();
    await loaded();
    const dialog = await fillRecord("www", "HTTPS", {});
    expect(within(dialog).getByTestId("field-priority")).toBeTruthy();
    expect(within(dialog).queryByTestId("rrset-windows-secondary")).toBeNull();
  });

  it("fills the fields from a pasted line, also from the one that the DNSSEC tab copies", async () => {
    open();
    await loaded();
    const dialog = await fillRecord("lab", "DS", {});
    const value = (field: string) => (within(dialog).getByTestId(`field-${field}`) as HTMLInputElement).value;
    const paste = (text: string) => fireEvent.paste(within(dialog).getByTestId("field-key_tag"), { clipboardData: { getData: () => text } });
    const read = () => ["key_tag", "algorithm", "digest_type", "digest"].map(value);
    const empty = { key_tag: "", algorithm: "", digest_type: "", digest: "" };
    expect(within(dialog).getByText("One record at a time. A whole line that you paste into Key tag fills in all the fields.")).toBeTruthy();
    const line = `12345 13 2 ${"AB".repeat(32)}`;
    for (const text of [`${line}\n`, `lab.example.test. IN DS ${line}`, `LAB IN DS ${line}`, `IN DS ${line}`, `DS ${line}`]) {
      fillFields(dialog, empty);
      expect(paste(text)).toBe(false);
      expect(read()).toEqual(["12345", "13", "2", "AB".repeat(32)]);
      expect([value("name"), value("ttl")]).toEqual(["lab", "3600"]);
    }
    // A number alone: the browser pastes it into the field as it is.
    fillFields(dialog, empty);
    expect(paste("12345")).toBe(true);
    // Two records, as the DNSSEC tab copies them while a key is replaced: the browser would join the lines.
    expect(paste(`lab.example.test. IN DS ${line}\nlab.example.test. IN DS ${line}`)).toBe(false);
    expect(fieldErrorsOf(dialog)).toEqual({ key_tag: "Paste one line at a time." });
    expect(read()).toEqual(["", "", "", ""]);
    expect(paste(line)).toBe(false);
    expect(fieldErrorsOf(dialog)).toEqual({});
  });

  it("takes the name and the TTL of a pasted line, and never sends its record to another name", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    const dialog = await fillRecord("", "HTTPS", {});
    const paste = (text: string) => fireEvent.paste(within(dialog).getByTestId("field-priority"), { clipboardData: { getData: () => text } });
    fillFields(dialog, { name: "www" });
    expect(paste("shop.example.test. 300 IN HTTPS 1 . alpn=h2 port=8443")).toBe(false);
    expect(fieldErrorsOf(dialog)).toEqual({ name: "The line is for shop.example.test. Change the name, or paste a line for this one." });
    expect(document.activeElement).toBe(within(dialog).getByTestId("field-name"));
    addRecord(dialog);
    await waitFor(() => expect(Object.keys(fieldErrorsOf(dialog))).toEqual(["priority", "target"]));
    fillFields(dialog, { name: " " });
    paste("shop.example.test. 300 IN HTTPS 1 . alpn=h2 port=8443");
    addRecord(dialog);
    await dialogGone();
    expect(batches(writes).map((w) => w.body)).toEqual([
      {
        changes: [
          { op: "add", name: "shop.example.test", type: "HTTPS", ttl: 300, records: [{ type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "026832" }, { key: 3, value: "20fb" }] }] },
        ],
      },
    ]);
  });

  it("keeps the name and the TTL of a set that a pasted line adds to", async () => {
    sets().push({ ...setOf("mail.example.test", "A")!, name: "lab.example.test", type: "DS", ttl: 120, records: [ds(1, "ab")] });
    open();
    await loaded(15);
    await rowAction(row("dns-records", "lab/DS/0"), "add");
    const dialog = await screen.findByTestId("dialog-rrset-form");
    const paste = (text: string) => fireEvent.paste(within(dialog).getByTestId("field-key_tag"), { clipboardData: { getData: () => text } });
    paste(`branch IN DS 2 13 2 ${"cd".repeat(32)}`);
    expect(Object.keys(fieldErrorsOf(dialog))).toEqual(["name"]);
    paste(`lab 300 IN DS 2 13 2 ${"cd".repeat(32)}`);
    addRecord(dialog);
    await dialogGone();
    expect(setOf("lab.example.test", "DS")).toMatchObject({ ttl: 120, records: [ds(1, "ab"), ds(2, "cd")] });
  });

  it("keeps what was typed when the type changes to one with the same fields", async () => {
    open();
    await loaded();
    const typed = { priority: "1", target: ".", params: "alpn=h2" };
    const dialog = await fillRecord("shop", "SVCB", typed);
    const values = (fields: string[]) => Object.fromEntries(fields.map((f) => [f, (within(dialog).getByTestId(`field-${f}`) as HTMLInputElement).value]));
    const change = (type: string) => fireEvent.change(within(dialog).getByTestId("field-type"), { target: { value: type } });
    change("HTTPS");
    expect(values(["priority", "target", "params"])).toEqual(typed);
    change("TLSA");
    expect(values(["usage", "selector", "matching_type", "data"])).toEqual({ usage: "", selector: "", matching_type: "", data: "" });
  });

  it.each<[string, string, Record<string, string>, RecordData]>([
    [
      "TLSA",
      "_25._tcp.mail",
      { usage: "3", selector: "1", matching_type: "1", data: "AB".repeat(32) },
      { type: "TLSA", usage: 3, selector: 1, matching_type: 1, data: "ab".repeat(32) },
    ],
    [
      "HTTPS",
      "shop",
      { priority: "1", target: ".", params: "alpn=h2,h3 port=8443" },
      { type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "026832026833" }, { key: 3, value: "20fb" }] },
    ],
    ["SVCB", "_dns", { priority: "0", target: "www", params: "" }, { type: "SVCB", priority: 0, target: "www.example.test", params: [] }],
  ])("adds a %s record from its fields", async (type, name, fields, record) => {
    const writes = recordWrites();
    open();
    await loaded();
    const dialog = await fillRecord(name, type, {});
    addRecord(dialog);
    // Every field that is needed says so at once; the parameters may be missing.
    await waitFor(() => expect(Object.keys(fieldErrorsOf(dialog))).toEqual(Object.keys(fields).filter((field) => field !== "params")));
    expect(batches(writes)).toHaveLength(0);
    fillFields(dialog, fields);
    addRecord(dialog);
    await dialogGone();
    expect(batches(writes)[0]?.body).toEqual({ changes: [{ op: "add", name: `${name}.example.test`, type, ttl: 3600, records: [record] }] });
    await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).toContain(`${name}/${type}/0`));
  });

  it("says at the field which setting of a service record is wrong", async () => {
    open();
    await loaded();
    const dialog = await fillRecord("www", "HTTPS", { priority: "1", target: "." });
    const says = async (params: string, message: string) => {
      fillFields(dialog, { params });
      addRecord(dialog);
      await waitFor(() => expect(fieldErrorsOf(dialog)).toEqual({ params: message }));
    };
    await says("color=blue", "There is no setting color. Write for example alpn=h2,h3 or port=8443.");
    await says("alpn=h2;port=443", "There is no setting ;. Write for example alpn=h2,h3 or port=8443.");
    await says("port=1 port=2", "The setting port is there twice. Keep one of them.");
    await says("port=65536", "The value of port does not fit. Write for example alpn=h2,h3, port=8443 or ipv4hint=192.0.2.10.");
  });

  const twoOf: [string, string, RecordData, RecordData][] = [
    ["DS", `12345 13 2 ${"cd".repeat(32)}`, ds(1, "ab"), ds(12345, "cd")],
    [
      "TLSA",
      `3 1 1 ${"cd".repeat(32)}`,
      { type: "TLSA", usage: 3, selector: 1, matching_type: 1, data: "ab".repeat(32) },
      { type: "TLSA", usage: 3, selector: 1, matching_type: 1, data: "cd".repeat(32) },
    ],
    ["SVCB", "2 www port=853", { type: "SVCB", priority: 1, target: "a.test", params: [] }, { type: "SVCB", priority: 2, target: "www.example.test", params: [{ key: 3, value: "0355" }] }],
    ["HTTPS", "1 . alpn=h3", { type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "026832" }] }, { type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "026833" }] }],
  ];
  it.each(twoOf)("an edit of a %s keeps the TTL and the other record of its set", async (type, text, from, to) => {
    const other = { ...from, ...(from.type === "DS" ? { key_tag: 9 } : from.type === "TLSA" ? { usage: 1 } : { priority: 9 }) } as RecordData;
    sets().push({ ...setOf("mail.example.test", "A")!, name: "lab.example.test", type, ttl: 120, records: [from, other] });
    open();
    await loaded(16);
    fireEvent.change(screen.getByTestId("filter-type"), { target: { value: type } });
    await loaded(2);
    await editCell(`lab/${type}/0`, "data", text);
    await waitFor(() => expect(setOf("lab.example.test", type)).toMatchObject({ ttl: 120, records: [other, to] }));
  });

  it.each<[RecordData, string, string]>([
    [ds(1, "ab"), `x 13 2 ${"ab".repeat(32)}`, "Key tag: Give a whole number from 0 to 65535."],
    [ds(1, "ab"), "1 13 2 abcd", "Digest: This needs 64 characters and has 4. Copy the whole digest."],
    [{ type: "HTTPS", priority: 1, target: ".", params: [] }, "1 . port=x", "Settings: The value of port does not fit. Write for example alpn=h2,h3, port=8443 or ipv4hint=192.0.2.10."],
  ])("says in the cell which part of the data is wrong: %j", async (record, text, message) => {
    const writes = recordWrites();
    sets().push({ ...setOf("mail.example.test", "A")!, name: "lab.example.test", type: record.type, records: [record] });
    open();
    await loaded(15);
    const data = cell(row("dns-records", `lab/${record.type}/0`), "data");
    fireEvent.dblClick(data);
    const editor = await within(data).findByTestId("cell-editor");
    fireEvent.input(editor, { target: { value: text } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(data.textContent).toContain(message));
    expect(batches(writes)).toHaveLength(0);
  });

  it("edits a DS record in place and adds one to its set", async () => {
    const mail = setOf("mail.example.test", "A");
    if (mail) sets().push({ ...mail, name: "lab.example.test", type: "DS", records: [ds(12345, "ab")] });
    open();
    await waitFor(() => expect(rows("dns-records").length).toBe(15));
    const lab = () => row("dns-records", "lab/DS/0");
    fireEvent.dblClick(cell(lab(), "data"));
    const editor = (await within(cell(lab(), "data")).findByTestId("cell-editor")) as HTMLInputElement;
    expect(editor.value).toBe(`12345 13 2 ${"ab".repeat(32)}`);
    fireEvent.input(editor, { target: { value: `12346 13 2 ${"CD".repeat(32)}` } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(setOf("lab.example.test", "DS")?.records).toEqual([ds(12346, "cd")]));
    await waitFor(() => expect(cell(lab(), "data").textContent).toBe(`12346 13 2 ${"cd".repeat(32)}`));
    await rowAction(lab(), "add");
    const dialog = await screen.findByTestId("dialog-rrset-form");
    expect((within(dialog).getByTestId("field-type") as HTMLSelectElement).value).toBe("DS");
    expect(document.activeElement).toBe(within(dialog).getByTestId("field-key_tag"));
    fillFields(dialog, { ...DS_FIELDS, key_tag: "12347", digest: "ef".repeat(32) });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(setOf("lab.example.test", "DS")?.records).toEqual([ds(12346, "cd"), ds(12347, "ef")]));
  });

  it("refuses a name outside the zone before anything is sent", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    const dialog = await fillRecord("lab.other.test.", "DS", DS_FIELDS);
    addRecord(dialog);
    await waitFor(() => expect(fieldErrorsOf(dialog)).toEqual({ name: "The name is outside the zone." }));
    expect(batches(writes)).toHaveLength(0);
  });

  const DS_PLACE = "A DS record goes in the parent zone, at the name of the child zone. It cannot stand at the zone itself (@) or at a name with *. Change the name.";
  it.each(["@", "*"])("shows the refusal of the server at the name for a DS at %s, and where a DS goes", async (name) => {
    open();
    await loaded();
    const dialog = await fillRecord(name, "DS", DS_FIELDS);
    addRecord(dialog);
    await waitFor(() => expect(fieldErrorsOf(dialog)).toEqual({ name: DS_PLACE }));
    expect(document.activeElement).toBe(within(dialog).getByTestId("field-name"));
    expect(sets().some((s) => s.type === "DS")).toBe(false);
  });

  it("says where a DS goes when the review of a batch is refused", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    addRecord(await fillRecord("@", "DS", DS_FIELDS));
    await dialogGone();
    fireEvent.click(screen.getByTestId("dns-batch-review"));
    const diff = await screen.findByTestId("dialog-batch-diff");
    expect((await within(diff).findByTestId("error-notice")).textContent).toBe(DS_PLACE);
  });

  it.each(["ftp", "lab"])("shows at the name that a service record cannot stand beside an alias or a delegation: %s", async (name) => {
    sets().push({ ...setOf("mail.example.test", "A")!, name: "lab.example.test", type: "NS", records: [{ type: "NS", host: "ns1.lab.example.test" }] });
    open();
    await loaded(15);
    const dialog = await fillRecord(name, "HTTPS", { priority: "1", target: "." });
    addRecord(dialog);
    const why = `The records of ${name}.example.test conflict: a CNAME stands alone, the apex keeps its NS, and the name of a child zone holds only NS, DS, A and AAAA.`;
    await waitFor(() => expect(fieldErrorsOf(dialog)).toEqual({ name: why }));
    expect(setOf(`${name}.example.test`, "HTTPS")).toBeUndefined();
  });

  it("deletes an RRset after the confirmation", async () => {
    open();
    await loaded();
    await rowAction(row("dns-records", "ftp/CNAME/0"), "delete");
    fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
    await waitFor(() => expect(setOf("ftp.example.test", "CNAME")).toBeUndefined());
    await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).not.toContain("ftp/CNAME/0"));
  });

  it("finds a DNAME and a DS that an update wrote by type, and deletes the DS once it is taken over", async () => {
    const written = { ...sets()[0]!, origin: "dynamic" as const };
    sets().push(
      { ...written, name: "branch.example.test", type: "DNAME", records: [{ type: "DNAME", target: "other.test" }] },
      { ...written, name: "signed.example.test", type: "DS", records: [{ type: "DS", key_tag: 1, algorithm: 13, digest_type: 2, digest: "07".repeat(32) }] },
    );
    const writes = recordWrites();
    open();
    await waitFor(() => expect(rows("dns-records").length).toBe(16));
    const only = async (type: string, keys: string[]) => {
      fireEvent.change(screen.getByTestId("filter-type"), { target: { value: type } });
      await waitFor(() => expect(rows("dns-records").map((r) => r.dataset.key)).toEqual(keys));
    };
    await only("DNAME", ["branch/DNAME/0"]);
    await only("DS", ["signed/DS/0"]);
    const signed = () => row("dns-records", "signed/DS/0");
    expect(await rowActions(signed())).toEqual(["takeover"]);
    await rowAction(signed(), "takeover");
    fireEvent.click(within(await screen.findByTestId("dialog-take-over")).getByTestId("confirm-ok"));
    await within(signed()).findByTestId("rrset-taken-over");
    fireEvent.click(within(signed()).getByRole("button", { name: /^Actions for/ }));
    fireEvent.click(await screen.findByText("Delete the RRset"));
    fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
    await waitFor(() => expect(setOf("signed.example.test", "DS")).toBeUndefined());
    expect(batches(writes)[0]?.body).toEqual({
      changes: [{ op: "delete", name: "signed.example.test", type: "DS", take_over: true, expect_revision: written.revision }],
    });
  });

  it("offers a viewer no change at all", async () => {
    await signInWithRoles(["viewer"]);
    open();
    await loaded();
    expect(screen.queryByTestId("dns-rrset-add")).toBeNull();
    expect(screen.queryByTestId("dns-batch-toggle")).toBeNull();
    expect(screen.queryByTestId("dns-zone-delete")).toBeNull();
    fireEvent.dblClick(cell(row("dns-records", "www/A/0"), "ttl"));
    expect(within(cell(row("dns-records", "www/A/0"), "ttl")).queryByTestId("cell-editor")).toBeNull();
  });
});

describe("the batch", () => {
  it("collects changes, shows the diff of a dry run and applies them", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    const serial = dnsState().zones.find((z) => z.id === ZONE)?.soa_serial;
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    fireEvent.dblClick(cell(row("dns-records", "mail/A/0"), "ttl"));
    const editor = (await within(cell(row("dns-records", "mail/A/0"), "ttl")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "300" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await rowAction(row("dns-records", "ftp/CNAME/0"), "delete");
    fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.getByTestId("dns-batch").dataset.count).toBe("2"));
    expect(within(row("dns-records", "mail/A/0")).getByTestId("rrset-pending")).toBeTruthy();
    // Nothing is sent while the batch collects.
    expect(batches(writes)).toHaveLength(0);
    const diff = await review();
    expect(batches(writes)[0]?.url).toContain("dry_run=true");
    const changes = within(diff).getAllByTestId("plan-change");
    expect(changes.map((c) => [c.dataset.key, c.dataset.kind])).toEqual([
      ["ftp.example.test/CNAME", "delete"],
      ["mail.example.test/A", "change"],
    ]);
    expect(setOf("mail.example.test", "A")?.ttl).toBe(3600);
    fireEvent.click(within(diff).getByTestId("plan-confirm"));
    await waitFor(() => expect(screen.queryByTestId("dialog-batch-diff")).toBeNull());
    expect(setOf("mail.example.test", "A")?.ttl).toBe(300);
    expect(setOf("ftp.example.test", "CNAME")).toBeUndefined();
    expect(dnsState().zones.find((z) => z.id === ZONE)?.soa_serial).toBeGreaterThan(serial ?? 0);
    expect(screen.getByTestId("dns-batch").dataset.count).toBe("0");
    expect(await screen.findByText(/2 RRsets changed, serial/)).toBeTruthy();
  });

  it("drops a waiting change and keeps the dry run error in the diff dialog", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    fireEvent.click(screen.getByTestId("dns-rrset-add"));
    const dialog = await screen.findByTestId("dialog-rrset-form");
    fireEvent.input(within(dialog).getByTestId("field-name"), { target: { value: "www" } });
    fireEvent.change(within(dialog).getByTestId("field-type"), { target: { value: "CNAME" } });
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "ftp" } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(screen.getByTestId("dns-batch").dataset.count).toBe("1"));
    const diff = await review();
    expect((await within(diff).findByTestId("error-notice")).dataset.code).toBe("dns.record.conflict");
    expect((within(diff).getByTestId("plan-confirm") as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(within(diff).getByTestId("plan-cancel"));
    fireEvent.click(screen.getByTestId("batch-item-drop"));
    expect(screen.getByTestId("dns-batch").dataset.count).toBe("0");
  });
});

describe("a batch whose zone changes between the review and Apply", () => {
  const mail = () => setOf("mail.example.test", "A");

  /** Reviews an edit of www, lets somebody else write, and applies. */
  async function applyAfter(col: string, value: string, write: () => void): Promise<HTMLElement> {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await editCell("www/A/0", col, value);
    const reviewed = await review();
    expect(within(reviewed).queryByTestId("batch-differs")).toBeNull();
    write();
    fireEvent.click(within(reviewed).getByTestId("plan-confirm"));
    return screen.findByText(/RRsets? changed, serial/);
  }

  it("shows what was written when it is not what was reviewed", async () => {
    await applyAfter("data", "192.0.2.90", () => Object.assign(www() ?? {}, { ttl: 60, records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.84")] }));
    const written = await screen.findByTestId("dialog-batch-diff");
    expect(within(written).getByTestId("batch-differs").textContent).toContain("The zone was changed after your review");
    expect(within(written).getByTestId("plan-change").textContent).toContain("60 192.0.2.81 | 192.0.2.84 | 192.0.2.90");
    expect(within(written).queryByTestId("plan-confirm")).toBeNull();
    expect(screen.getByTestId("dns-batch").dataset.count).toBe("0");
    expect(await axeViolations(written)).toEqual([]);
    await waitFor(() => expect(document.activeElement).toBe(within(written).getByTestId("plan-cancel")));
    fireEvent.click(within(written).getByTestId("plan-cancel"));
    expect(screen.queryByTestId("dialog-batch-diff")).toBeNull();
    expect(document.activeElement).toBe(grid());
  });

  it("says that nothing was written when the RRset is gone", async () => {
    await applyAfter("ttl", "600", () => sets().splice(sets().findIndex((s) => s === www()), 1));
    expect((await screen.findByTestId("batch-differs")).textContent).toContain("Nothing was written.");
    expect(screen.queryByTestId("plan-change")).toBeNull();
  });

  it.each<[string, () => void]>([
    ["another RRset", () => Object.assign(mail() ?? {}, { ttl: 60 })],
    ["the order of the records and the time of their last change", () => Object.assign(www() ?? {}, { records: [a("192.0.2.81"), a("192.0.2.80")], updated: { ...www()?.updated, at: "2026-10-18T12:00:00.000Z" } })],
  ])("says nothing when only that changed: %s", async (_, write) => {
    await applyAfter("data", "192.0.2.90", write);
    await waitFor(() => expect(screen.queryByTestId("dialog-batch-diff")).toBeNull());
  });
});

describe("edits in place of one RRset", () => {
  it("keeps both data edits of a batch", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await editCell("www/A/0", "data", "192.0.2.90");
    await editCell("www/A/1", "data", "192.0.2.91");
    expect(screen.getByTestId("dns-batch").dataset.count).toBe("2");
    await applyBatch();
    expect(www()).toMatchObject({ ttl: 3600, records: [a("192.0.2.90"), a("192.0.2.91")] });
  });

  it("keeps the records added before a data edit of the batch", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await rowAction(row("dns-records", "www/A/0"), "add");
    const dialog = await screen.findByTestId("dialog-rrset-form");
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.82" } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    await editCell("www/A/0", "data", "192.0.2.90");
    await applyBatch();
    expect(www()?.records).toHaveLength(3);
    expect(www()?.records).toEqual(expect.arrayContaining([a("192.0.2.81"), a("192.0.2.82"), a("192.0.2.90")]));
  });

  it.each([
    ["TTL then data", ["ttl", "data"]],
    ["data then TTL", ["data", "ttl"]],
  ])("keeps the TTL and the data of a batch, %s", async (_, order) => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    for (const col of order) await editCell("www/A/0", col, col === "ttl" ? "600" : "192.0.2.90");
    await applyBatch();
    expect(www()?.ttl).toBe(600);
    expect(www()?.records).toHaveLength(2);
    expect(www()?.records).toEqual(expect.arrayContaining([a("192.0.2.81"), a("192.0.2.90")]));
  });

  it("keeps the TTL of the batch when records are added after it", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await editCell("www/A/0", "ttl", "600");
    await rowAction(row("dns-records", "www/A/0"), "add");
    const dialog = await screen.findByTestId("dialog-rrset-form");
    expect((within(dialog).getByTestId("field-ttl") as HTMLInputElement).value).toBe("600");
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.82" } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    await applyBatch();
    expect(www()).toMatchObject({ ttl: 600, records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.82")] });
  });

  it.each([
    ["data", "192.0.2.90", ["192.0.2.81", "192.0.2.82", "192.0.2.90"]],
    ["ttl", "600", ["192.0.2.80", "192.0.2.81", "192.0.2.82"]],
  ])("keeps the record another administrator added while the page was open, on an edit of the %s: refused, and saved in the new row", async (col, value, after) => {
    open();
    await loaded();
    another({ records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.82")] });
    expect(await messageOf(edit("www/A/0", col, value))).toBe(CHANGED_FIELD);
    expect(www()?.records).toHaveLength(3);
    press("Escape");
    await ended();
    expect(drawn()).toEqual(["192.0.2.80", "192.0.2.81", "192.0.2.82"]);
    await editCell("www/A/0", col, value);
    expect(www()?.records).toHaveLength(3);
    expect(www()?.records).toEqual(expect.arrayContaining(after.map(a)));
  });
});

describe("a read of the zone that fails", () => {
  const failing = (...options: { once: boolean }[]) =>
    server.use(http.get("/api/v1/dns/zones/:id", () => HttpResponse.json({ type: "about:blank", status: 503, code: "sys.store.unavailable", title: "", detail: "", params: {} }, { status: 503 }), ...options));

  it("keeps the batch that waits, says so, and is gone after a good read", async () => {
    const stop = bridgeMockEvents();
    const zone = dnsState().zones.filter((z) => z.id === ZONE);
    for (const z of zone) z.revision = 1;
    const reread = () => commit("dns", { objects: [{ kind: "zone", id: ZONE }] }, zone);
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await editCell("www/A/0", "data", "192.0.2.90");
    failing({ once: true });
    reread();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.unavailable");
    expect(screen.getByTestId("dns-batch").dataset.count).toBe("1");
    expect(screen.getByTestId("zone-name").textContent).toBe("example.test");
    reread();
    await waitFor(() => expect(screen.queryByTestId("error-notice")).toBeNull());
    await applyBatch();
    expect(www()?.records).toEqual([a("192.0.2.81"), a("192.0.2.90")]);
    stop();
  });

  it("shows only the error when no zone was read", async () => {
    failing();
    open();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.unavailable");
    expect(screen.queryByTestId("zone-name")).toBeNull();
  });
});

describe("records added to an RRset", () => {
  /**
   * Adds a record to www through its dialog, with a TTL if one is given; answers the TTL the dialog showed. An
   * Add for an RRset that has `changed` is refused, and made from the same dialog once the list is read again.
   */
  async function add(address: string, ttl?: string, changed = false): Promise<string> {
    await rowAction(row("dns-records", "www/A/0"), "add");
    const dialog = await screen.findByTestId("dialog-rrset-form");
    const field = within(dialog).getByTestId("field-ttl") as HTMLInputElement;
    const shown = field.value;
    if (ttl !== undefined) fireEvent.input(field, { target: { value: ttl } });
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: address } });
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    if (changed) {
      expect((await within(dialog).findByTestId("error-notice")).textContent).toBe(CHANGED);
      fireEvent.click(within(dialog).getByTestId("form-submit"));
    }
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    return shown;
  }

  it.each([
    [undefined, 60],
    ["600", 600],
  ])("the TTL another administrator wrote changes only when one was typed: %s", async (typed, after) => {
    open();
    await loaded();
    another({ ttl: 60 });
    await add("192.0.2.82", typed, true);
    expect(www()).toMatchObject({ ttl: after, records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.82")] });
  });

  // The list has no `new` A, so its Add names no revision: the key alone tells a retry from another act.
  it("sends its key again only with the same request, and what is typed after a lost answer is written", async () => {
    const keys: (string | null)[] = [];
    let answers = false;
    server.use(
      http.post(BATCH, ({ request }) => {
        keys.push(request.headers.get("idempotency-key"));
        return answers ? undefined : HttpResponse.error();
      }),
    );
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-rrset-add"));
    const dialog = await screen.findByTestId("dialog-rrset-form");
    fireEvent.input(within(dialog).getByTestId("field-name"), { target: { value: "new" } });
    const submit = within(dialog).getByTestId("form-submit") as HTMLButtonElement;
    const send = (address: string): void => {
      fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: address } });
      fireEvent.click(submit);
    };
    for (const [i, address] of ["192.0.2.85", "192.0.2.85", "192.0.2.86", "192.0.2.85"].entries()) {
      send(address);
      await waitFor(() => expect([keys.length, submit.disabled]).toEqual([i + 1, false]));
    }
    expect(keys[1]).toBe(keys[0]);
    expect(new Set(keys).size).toBe(3);
    answers = true;
    send("192.0.2.86");
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    expect(setOf("new.example.test", "A")?.records).toEqual([a("192.0.2.86")]);
    expect(new Set(keys).size).toBe(4);
  });

  it("a waiting TTL that is dropped goes with its line", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await editCell("www/A/0", "ttl", "600");
    expect(await add("192.0.2.82")).toBe("600");
    fireEvent.click(within(screen.getAllByTestId("batch-item")[0] as HTMLElement).getByTestId("batch-item-drop"));
    await applyBatch();
    expect(www()).toMatchObject({ ttl: 3600, records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.82")] });
  });

  it("after a waiting delete they are a new RRset, with the TTL that the dialog showed", async () => {
    Object.assign(www() ?? {}, { ttl: 1800 });
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await rowAction(row("dns-records", "www/A/0"), "delete");
    fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
    expect(await add("192.0.2.82")).toBe("1800");
    await applyBatch();
    expect(www()).toMatchObject({ ttl: 1800, records: [a("192.0.2.82")] });
  });
});

const RECORDS = "/api/v1/dns/zones/:id/records";
const BATCH = `${RECORDS}/batch`;
const unavailable = () => new Problem("sys.store.unavailable", { status: 503 }).reply.toResponse();
/** A read of one RRset, which only a batch makes, names it; a read of the list does not. */
const ofOneSet = (url: URL) => url.searchParams.has("name");

const grid = () => within(screen.getByTestId("grid-dns-records")).getByRole("grid");
const foot = () => screen.getByTestId("grid-foot").textContent;
const NEWER = "Newer rows are shown when the edit ends.";
const EXISTS = "The RRset holds this record already, in the list or by your last change. The change was not made.";
const CHANGED = "The RRset has changed since the list was read. Look at the list, then try again.";
/** The same for a value typed in a field, which can still be open. */
const CHANGED_FIELD = "The RRset has changed since the list was read. Press Esc if the field is still open. Look at the list, then make the change again.";
const DONE = "Nothing was written: the zone already had this change.";
/** Presses a key where the focus is, as a person does. */
const press = (key: string) => fireEvent.keyDown(document.activeElement as Element, { key });
/** The text of the data cell the cursor stands on. */
const cursor = () => document.getElementById(grid().getAttribute("aria-activedescendant") ?? "")?.closest("tr")?.querySelector('td[data-col="data"]')?.textContent;
/** The drawn addresses of www, from top to bottom; of a cell with a field what stands in it. */
const drawn = () => rows("dns-records").filter((r) => r.dataset.key?.startsWith("www/A/")).map((r) => cell(r, "data").querySelector("input")?.value ?? cell(r, "data").textContent);
/** The addresses the zone holds for www, in the order of their text. */
const held = () => www()?.records.map((r) => (r.type === "A" ? r.address : "")).sort();
/** The field that has the focus: a cell that saves can keep its own field beside it. */
const field = () => document.activeElement as HTMLInputElement;
/** The end of every editor. */
const ended = () => waitFor(() => expect(screen.queryAllByTestId("cell-editor")).toHaveLength(0));
/** Whether a field says that it saves, itself or by its cell. */
const saves = (el: HTMLElement) => el.matches('[aria-busy="true"], td[aria-busy="true"] *');

/** Opens the zone and puts the cursor on the data of the first record of www. */
async function onWww(batch = false, count = 14): Promise<void> {
  open();
  await loaded(count);
  if (batch) fireEvent.click(screen.getByTestId("dns-batch-toggle"));
  grid().focus();
  fireEvent.click(cell(row("dns-records", "www/A/0"), "data"));
  expect(cursor()).toBe("192.0.2.80");
}

/** The value the editor under the cursor opens with. */
function enter(): string {
  press("Enter");
  expect(field().dataset.testid).toBe("cell-editor");
  return field().value;
}

/** Types into the field that has the focus; with Enter unless told otherwise. */
function write(value: string, keys: { enter?: boolean } = {}): HTMLInputElement {
  const el = field();
  fireEvent.input(el, { target: { value } });
  if (keys.enter ?? true) fireEvent.keyDown(el, { key: "Enter" });
  return el;
}

/** Leaves the editor with Esc; the grid has the focus again. */
async function leave(): Promise<void> {
  press("Escape");
  await ended();
  await waitFor(() => expect(document.activeElement).toBe(grid()));
}

/** Types into the editor under the cursor and saves. */
async function type(value: string): Promise<void> {
  enter();
  write(value);
  await ended();
}

/** Opens a cell with a double-click and types into it. */
function edit(key: string, col: string, value: string): HTMLInputElement {
  fireEvent.dblClick(cell(row("dns-records", key), col));
  return write(value);
}

/** Waits for the toast of a kind and answers its text. */
async function toasted(kind: "ok" | "bad" | "info"): Promise<string> {
  let text = "";
  await waitFor(() => {
    const found = screen.getAllByTestId("toast").filter((el) => el.dataset.key === kind);
    expect(found).toHaveLength(1);
    text = found[0]?.textContent ?? "";
  });
  return text;
}

/** The message under a field, once it has one. */
async function messageOf(el: HTMLElement): Promise<string | null> {
  const alert = await within(grid()).findByRole("alert");
  expect(el.closest("td")?.contains(alert)).toBe(true);
  return alert.textContent;
}

/** The list reads answer 503 until the function it answers is called; `reads` counts every list read. */
function failingList(): { works: () => void; reads: () => number } {
  let fails = true;
  let count = 0;
  server.use(
    http.get(RECORDS, ({ request }) => {
      if (ofOneSet(new URL(request.url))) return undefined;
      count += 1;
      return fails ? unavailable() : undefined;
    }),
  );
  return { works: () => (fails = false), reads: () => count };
}

/** Holds the second write of the page. */
function holdSecond(): ReturnType<typeof hold> {
  let writes = 0;
  return hold("post", BATCH, { once: true, when: () => (writes += 1) === 2 });
}

/** The next write is made, but its answer never comes. */
function loseAnswer(): void {
  let lost = false;
  server.use(
    http.post(BATCH, async ({ request }) => {
      if (lost) return undefined;
      lost = true;
      await getResponse(dnsRoutes, request.clone());
      return HttpResponse.error();
    }),
  );
}

/** The server answers a key that it has seen with its first answer again, and writes nothing. The first answer that `lost` picks never comes. */
function storedAnswers(lost: (url: URL) => boolean = () => true): ReadonlyMap<string, Record<string, unknown>> {
  const answers = new Map<string, Record<string, unknown>>();
  let lose = true;
  server.use(
    http.post(BATCH, async ({ request }) => {
      const key = request.headers.get("idempotency-key") ?? "";
      const before = answers.get(key);
      if (before) return HttpResponse.json(before);
      const answer = await getResponse(dnsRoutes, request.clone());
      answers.set(key, (await answer?.clone().json()) as Record<string, unknown>);
      if (!lose || !lost(new URL(request.url))) return answer;
      lose = false;
      return HttpResponse.error();
    }),
  );
  return answers;
}

/** The zone changed, by another administrator: the page is told and reads its list again. */
const zoneEvent = () => commit("dns", { objects: [{ kind: "zone", id: ZONE }] });

describe("the cursor and the open editor of the record grid", () => {
  it("the next keys after an edit change the record that was typed, which keeps its place", async () => {
    await onWww();
    await type("192.0.2.90");
    expect(document.activeElement).toBe(grid());
    expect(drawn()).toEqual(["192.0.2.90", "192.0.2.81"]);
    expect(enter()).toBe("192.0.2.90");
    await leave();
    await type("192.0.2.91");
    expect(www()?.records).toEqual([a("192.0.2.81"), a("192.0.2.91")]);
    expect(cursor()).toBe("192.0.2.91");
    expect(drawn()).toEqual(["192.0.2.91", "192.0.2.81"]);
  });

  it("the cursor finds a record that the server spells in another way", async () => {
    sets().push({ ...(www() as NonNullable<ReturnType<typeof www>>), name: "www.example.test", type: "AAAA", records: ["2001:db8::80", "2001:db8::81"].map((address) => ({ type: "AAAA", address })) });
    open();
    await waitFor(() => expect(rows("dns-records").length).toBe(16));
    fireEvent.click(cell(row("dns-records", "www/AAAA/0"), "data"));
    await type("2001:DB8:0::0090");
    expect(cursor()).toBe("2001:db8::90");
  });

  it("an open editor keeps its rows, its text and the focus when the rows are read again, and Esc shows the newest", async () => {
    const stop = bridgeMockEvents();
    await onWww();
    enter();
    const el = write("192.0.2.9", { enter: false });
    www()?.records.shift();
    www()?.records.push(a("192.0.2.82"));
    zoneEvent();
    await waitFor(() => expect(foot()).toContain(NEWER));
    expect(drawn()).toEqual(["192.0.2.9", "192.0.2.81"]);
    expect(document.activeElement).toBe(el);
    await leave();
    expect(drawn()).toEqual(["192.0.2.81", "192.0.2.82"]);
    expect(foot()).not.toContain(NEWER);
    stop();
  });

  it("a batch that types one text on two rows keeps the cursor on each row until it is applied", async () => {
    await onWww(true);
    await type("192.0.2.90");
    expect(cursor()).toBe("192.0.2.80");
    press("ArrowDown");
    await type("192.0.2.90");
    expect(cursor()).toBe("192.0.2.81");
    expect(enter()).toBe("192.0.2.90");
    fireEvent.keyDown(screen.getByTestId("cell-editor"), { key: "Escape" });
    await applyBatch();
    expect(www()?.records).toEqual([a("192.0.2.90")]);
    await waitFor(() => expect(cursor()).toBe("192.0.2.90"));
  });

  it("after a batch the cursor stands on what its own row became, not on a later edit, and each record keeps its place", async () => {
    const stop = bridgeMockEvents();
    await onWww(true);
    await type("192.0.2.90");
    press("ArrowDown");
    await type("192.0.2.80");
    await applyBatch();
    expect(www()?.records).toEqual([a("192.0.2.80"), a("192.0.2.90")]);
    await waitFor(() => expect(drawn()).toEqual(["192.0.2.90", "192.0.2.80"]));
    expect(cursor()).toBe("192.0.2.80");
    // The place is the one on the page, also for a read that no write of this page started.
    www()?.records.unshift(a("192.0.2.70"));
    zoneEvent();
    await waitFor(() => expect(drawn()).toEqual(["192.0.2.90", "192.0.2.80", "192.0.2.70"]));
    expect(cursor()).toBe("192.0.2.80");
    stop();
  });

  it("a record that was edited stays between its neighbors, also when the list is read again", async () => {
    const stop = bridgeMockEvents();
    www()?.records.push(a("192.0.2.82"));
    await onWww(false, 15);
    press("ArrowDown");
    await type("192.0.2.91");
    const order = ["192.0.2.80", "192.0.2.91", "192.0.2.82"];
    expect(www()?.records).toEqual([a("192.0.2.80"), a("192.0.2.82"), a("192.0.2.91")]);
    expect(drawn()).toEqual(order);
    expect(cursor()).toBe("192.0.2.91");
    // Another administrator's change shows that the list was read again; a record new to the page comes last.
    www()?.records.unshift(a("192.0.2.70"));
    zoneEvent();
    await waitFor(() => expect(drawn()).toEqual([...order, "192.0.2.70"]));
    expect(cursor()).toBe("192.0.2.91");
    stop();
  });

  it("two records typed one after the other both keep their places when one list read answers for both saves", async () => {
    www()?.records.push(a("192.0.2.82"));
    await onWww(false, 15);
    const first = hold("get", RECORDS, { once: true, when: (url) => !ofOneSet(url) });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    press("ArrowDown");
    enter();
    write("192.0.2.91");
    await ended();
    first.release();
    expect(www()?.records).toEqual([a("192.0.2.82"), a("192.0.2.90"), a("192.0.2.91")]);
    expect(drawn()).toEqual(["192.0.2.90", "192.0.2.91", "192.0.2.82"]);
    expect(cursor()).toBe("192.0.2.91");
  });

  it("the row numbers of an RRset go from top to bottom, and its first row carries the name", async () => {
    await onWww();
    await type("192.0.2.90");
    expect(rows("dns-records").filter((r) => r.dataset.key?.startsWith("www/A/")).map((r) => [r.dataset.key, cell(r, "name").textContent])).toEqual([["www/A/0", "www"], ["www/A/1", ""]]);
  });
});

it("a save that waits its turn when another zone is opened goes to the zone it was typed in", async () => {
  const view = await openApp();
  await loaded();
  const second = holdSecond();
  const first = hold("post", BATCH, { once: true });
  edit("www/A/0", "data", "192.0.2.90");
  await waitFor(() => expect(first.held()).toBe(1));
  edit("www/A/1", "data", "192.0.2.91");
  edit("www/A/0", "ttl", "600");
  view.history.set({ value: `/dns/zones/${DNS_IDS.zone.lab}` });
  first.release();
  await waitFor(() => expect(screen.getByTestId("zone-name").textContent).toBe("lab.example.test"));
  await waitFor(() => expect(second.held()).toBe(1));
  expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
  second.release();
  await waitFor(() => expect([www()?.ttl, held()]).toEqual([600, ["192.0.2.90", "192.0.2.91"]]));
});

describe("another zone in the address bar", () => {
  const goTo = (view: Awaited<ReturnType<typeof openApp>>, zone: string) => view.history.set({ value: `/dns/zones/${zone}` });

  it("shows that zone and its records, without an event or a save", async () => {
    const view = await openApp();
    await loaded();
    goTo(view, DNS_IDS.zone.lab);
    await waitFor(() => expect(screen.getByTestId("zone-name").textContent).toBe("lab.example.test"));
    await loaded(1);
    expect(row("dns-records", "@/SOA/0")).toBeTruthy();
  });

  it("takes no waiting batch along; the batch is dropped, as when the tab is left", async () => {
    const writes = recordWrites();
    const view = await openApp();
    await loaded();
    const wait = async () => {
      fireEvent.click(screen.getByTestId("dns-batch-toggle"));
      await editCell("www/A/0", "ttl", "600");
      expect(screen.getByTestId("dns-batch").dataset.count).toBe("1");
    };
    await wait();
    fireEvent.click(screen.getByTestId("zone-tab-history"));
    await waitFor(() => expect(screen.queryByTestId("zone-records")).toBeNull());
    fireEvent.click(screen.getByTestId("zone-tab-records"));
    await loaded();
    expect(screen.queryByTestId("dns-batch")).toBeNull();

    await wait();
    goTo(view, DNS_IDS.zone.lab);
    await waitFor(() => expect(screen.getByTestId("zone-name").textContent).toBe("lab.example.test"));
    await loaded(1);
    expect(screen.queryByTestId("dns-batch")).toBeNull();
    goTo(view, ZONE);
    await loaded();
    expect(screen.queryByTestId("dns-batch")).toBeNull();
    expect(batches(writes)).toEqual([]);
  });
});

describe("one editor saves while the person goes on", () => {
  it.each([
    ["good", true],
    ["a refusal", false],
  ])("the keys open and save the next record, and the first answer is only a toast (%s)", async (_, good) => {
    const writes = recordWrites();
    await onWww();
    const first = hold("post", BATCH, { once: true, answer: good ? undefined : unavailable });
    enter();
    const saving = write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    expect([saves(saving), saving.readOnly, saving.disabled]).toEqual([true, true, false]);
    for (const key of ["Escape", "Enter"]) press(key);
    fireEvent.dblClick(saving.closest("td") as HTMLElement);
    await waitFor(() => expect(document.activeElement).toBe(saving));
    expect([saves(saving), saving.value]).toEqual([true, "192.0.2.90"]);

    press("ArrowDown");
    expect(document.activeElement).toBe(grid());
    expect(cursor()).toBe("192.0.2.81");
    // Back on the cell that saves, Enter goes to its field and opens nothing.
    press("ArrowUp");
    press("Enter");
    expect(document.activeElement).toBe(saving);
    press("ArrowDown");
    expect(enter()).toBe("192.0.2.81");
    const next = write("192.0.2.9", { enter: false });
    const at = grid().getAttribute("aria-activedescendant");
    first.release();
    await toasted(good ? "ok" : "bad");
    // The first editor ends after the read; its cell shows the row that the grid still holds.
    await waitFor(() => expect(drawn()).toEqual(["192.0.2.80", "192.0.2.9"]));
    if (good) expect(foot()).toContain(NEWER);
    expect(document.activeElement).toBe(next);
    expect(next.value).toBe("192.0.2.9");
    expect(grid().getAttribute("aria-activedescendant")).toBe(at);

    write("192.0.2.91");
    await ended();
    expect(held()).toEqual([good ? "192.0.2.90" : "192.0.2.80", "192.0.2.91"]);
    await waitFor(() => expect(cursor()).toBe("192.0.2.91"));
    expect(document.activeElement).toBe(grid());
    // One write for each Enter on a new value; the Enter in the field that saved sent none.
    expect(batches(writes)).toHaveLength(2);
  });

  it("is told as saved when its row shows it, and until then the field says that it saves", async () => {
    await onWww();
    const list = hold("get", RECORDS, { once: true });
    enter();
    const el = write("192.0.2.90");
    await waitFor(() => expect(list.held()).toBe(1));
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    expect(screen.queryByTestId("toast")).toBeNull();
    const says = within(el.closest("td") as HTMLElement).getByRole("status");
    expect([says.textContent, says.className]).toEqual(["Saving…", "cell-hint"]);
    list.release();
    await toasted("ok");
    await ended();
    expect(drawn()).toEqual(["192.0.2.90", "192.0.2.81"]);
  });

  it("the same keys give the same result when the first answer comes before them", async () => {
    await onWww();
    await type("192.0.2.90");
    press("ArrowDown");
    expect(cursor()).toBe("192.0.2.81");
    await type("192.0.2.91");
    expect(held()).toEqual(["192.0.2.90", "192.0.2.91"]);
    expect(cursor()).toBe("192.0.2.91");
  });

  // 80 becomes 81, which the next row draws, and that row becomes 82. Were the first save written, the
  // second would take the 81 that the person typed.
  it("a record typed as its neighbor is refused, and the edit of the neighbor behind it takes no typed record", async () => {
    await onWww();
    // The edit of 80 waits behind another save.
    const first = hold("post", BATCH, { once: true });
    edit("mail/A/0", "ttl", "300");
    await waitFor(() => expect(first.held()).toBe(1));
    fireEvent.click(cell(row("dns-records", "www/A/0"), "data"));
    enter();
    write("192.0.2.81");
    press("ArrowDown");
    expect(enter()).toBe("192.0.2.81");
    write("192.0.2.82");
    first.release();
    await ended();
    expect(held()).toEqual(["192.0.2.80", "192.0.2.82"]);
    for (const part of ["Record of www A", "192.0.2.81", EXISTS]) expect(await toasted("bad")).toContain(part);
    expect(cursor()).toBe("192.0.2.82");
  });

  it("a record typed as its neighbor is refused before the next keys when the answer is fast", async () => {
    const writes = recordWrites();
    await onWww();
    enter();
    const el = write("192.0.2.81");
    await screen.findByTestId("toast");
    expect([el.value, held()]).toEqual(["192.0.2.81", ["192.0.2.80", "192.0.2.81"]]);
    expect(await messageOf(el)).toBe(EXISTS);
    expect(batches(writes)).toHaveLength(0);
    await leave();
    press("ArrowDown");
    await type("192.0.2.82");
    expect(held()).toEqual(["192.0.2.80", "192.0.2.82"]);
  });

  it.each(["the filter", "a dialog"])("the end of the save leaves the focus in %s", async (where) => {
    await onWww();
    const first = hold("post", BATCH, { once: true });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    if (where === "a dialog") fireEvent.click(screen.getByTestId("dns-rrset-add"));
    const target = where === "a dialog" ? within(await screen.findByTestId("dialog-rrset-form")).getByTestId("field-name") : screen.getByTestId("filter-input");
    target.focus();
    first.release();
    await toasted("ok");
    await ended();
    await waitFor(() => expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]));
    await Promise.resolve();
    expect(document.activeElement).toBe(target);
  });

  // Each act is sent while the save of 80 as 90 still waits for its answer. It must not write the RRset
  // before that: a TTL would bring 80 back, and 90 would come back as a new RRset after a delete.
  describe.each<[string, () => Promise<void>, () => void]>([
    ["a TTL", async () => void edit("www/A/0", "ttl", "600"), () => expect([www()?.ttl, held()]).toEqual([600, ["192.0.2.81", "192.0.2.90"]])],
    ["Remove", () => rowAction(row("dns-records", "www/A/1"), "remove"), () => expect(held()).toEqual(["192.0.2.90"])],
    [
      "Add",
      async () => {
        await rowAction(row("dns-records", "www/A/1"), "add");
        const dialog = await screen.findByTestId("dialog-rrset-form");
        fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.82" } });
        fireEvent.click(within(dialog).getByTestId("form-submit"));
      },
      () => expect(held()).toEqual(["192.0.2.81", "192.0.2.82", "192.0.2.90"]),
    ],
    [
      "Delete RRset",
      async () => {
        await rowAction(row("dns-records", "www/A/1"), "delete");
        fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
      },
      () => expect(www()).toBeUndefined(),
    ],
    [
      "Apply",
      async () => {
        fireEvent.click(screen.getByTestId("dns-batch-toggle"));
        await rowAction(row("dns-records", "mail/A/0"), "delete");
        fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
        await review();
        pressButton(applyButton());
      },
      () => expect([setOf("mail.example.test", "A"), held()]).toEqual([undefined, ["192.0.2.81", "192.0.2.90"]]),
    ],
  ])("then %s", (_, act, result) => {
    it("waits for the answer, and both are written, with no read before a write", async () => {
      const fetched = vi.spyOn(globalThis, "fetch");
      /** The reads of one RRset and the writes that were sent, dry runs left out. */
      const sent = () =>
        fetched.mock.calls
          .map(([url, init]) => `${init?.method ?? "GET"} ${String(url)}`)
          .filter((call) => /^GET .*\/records\?.*name=|^POST .*\/records\/batch$/.test(call))
          .map((call) => call.split(" ")[0]);
      await onWww();
      const first = hold("post", BATCH, { once: true, when: (url) => !url.searchParams.has("dry_run") });
      enter();
      write("192.0.2.90");
      await waitFor(() => expect(first.held()).toBe(1));
      const before = sent();
      await act();
      // Another request goes to the server and back: a write that did not wait would be sent by then.
      await fetch(`/api/v1/dns/zones/${ZONE}`);
      expect(sent()).toEqual(before);
      first.release();
      await waitFor(result);
      await ended();
      await waitFor(() => expect(screen.getAllByTestId("toast").map((el) => el.dataset.key)).toEqual(["ok", "ok"]));
      result();
      expect(sent()).toEqual(["POST", "POST"]);
    });
  });

  it("the TTL that waits is saved also when the save before it fails", async () => {
    await onWww();
    const first = hold("post", BATCH, { once: true, answer: unavailable });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    edit("www/A/0", "ttl", "600");
    first.release();
    await waitFor(() => expect(www()?.ttl).toBe(600));
    expect(held()).toEqual(["192.0.2.80", "192.0.2.81"]);
    await toasted("bad");
    await toasted("ok");
  });
});

describe("a redraw that takes away the button of a row menu that has the focus", () => {
  /** The button of a row menu, with the focus that a click gives it. */
  function menuButton(key: string): HTMLElement {
    const button = within(row("dns-records", key)).getByRole("button", { name: /^Actions for/ });
    button.focus();
    return button;
  }
  /** The button is gone, the grid has the focus, and the keys work. */
  async function keysWork(button: HTMLElement, next: string): Promise<void> {
    await waitFor(() => expect(button.isConnected).toBe(false));
    await Promise.resolve();
    expect(document.activeElement).toBe(grid());
    press("ArrowDown");
    expect(cursor()).toBe(next);
  }

  it.each(["before", "after"])("gives the focus to the grid when a save is answered and the menu closes %s that", async (closes) => {
    await onWww();
    const first = hold("post", BATCH, { once: true });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    const button = menuButton("www/A/0");
    fireEvent.click(button);
    const menu = await screen.findByTestId("row-menu");
    const close = () => fireEvent.keyDown(menu, { key: "Escape" });
    if (closes === "before") {
      close();
      expect(document.activeElement).toBe(button);
    }
    first.release();
    await waitFor(() => expect(button.isConnected).toBe(false));
    if (closes === "after") {
      // The answer brings a new object of the zone, too, and the open menu keeps its focus.
      await toasted("ok");
      expect(menu.contains(document.activeElement)).toBe(true);
      close();
    }
    await keysWork(button, "192.0.2.81");
  });

  it("gives the focus to the grid when Remove was run in it", async () => {
    www()?.records.push(a("192.0.2.82"));
    await onWww(false, 15);
    const button = menuButton("www/A/1");
    await rowAction(row("dns-records", "www/A/1"), "remove");
    await keysWork(button, "192.0.2.82");
  });
});

describe("a save that is refused", () => {
  const KEPT = "www.example.test A is kept by another writer. Take it over first to change it here.";
  /** Another writer takes www while the page is open. */
  const taken = () => Object.assign(www() ?? {}, { origin: "dynamic" });
  /** The red toast names the cell, the typed value and the reason. */
  async function toldInToast(): Promise<void> {
    expect(await toasted("bad")).toBe(`Record of www A was not saved192.0.2.90: ${KEPT}`);
  }

  it("says so in the field that has the focus, too, and the next key types", async () => {
    await onWww();
    taken();
    enter();
    const el = write("192.0.2.90");
    expect(await messageOf(el)).toBe(KEPT);
    await toldInToast();
    expect(document.activeElement).toBe(el);
    expect([el.isConnected, el.value, el.readOnly, el.disabled, saves(el)]).toEqual([true, "192.0.2.90", false, false, false]);
    fireEvent.input(el, { target: { value: "192.0.2.9" } });
    expect(within(grid()).queryByRole("alert")).toBeNull();
  });

  it.each(["the focus is elsewhere", "the page was left"])("says so in the toast alone when %s", async (where) => {
    await onWww();
    taken();
    const first = hold("post", BATCH, { once: true });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    const left = where === "the page was left";
    if (left) fireEvent.click(screen.getByTestId("zone-tab-history"));
    else screen.getByTestId("filter-input").focus();
    if (left) await screen.findByTestId("zone-history");
    first.release();
    await toldInToast();
    await ended();
    if (left) return;
    expect(within(grid()).queryByRole("alert")).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId("filter-input"));
    expect(drawn()).toEqual(["192.0.2.80", "192.0.2.81"]);
  });

  it.each([
    ["with typed text", false],
    ["after a refusal", true],
  ])("a click in the field, a press on its hint and a drag out of it keep the editor %s", async (_, refused) => {
    await onWww();
    if (refused) taken();
    enter();
    const el = write("192.0.2.90", { enter: refused });
    if (refused) await messageOf(el);
    const td = el.closest("td") as HTMLElement;
    const hint = td.querySelector(".cell-hint") as HTMLElement;
    const other = cell(row("dns-records", "www/A/1"), "name");
    /** Down, up and the click, which goes to the nearest element that holds both; down moves the focus unless it is prevented. */
    const mouse = (down: HTMLElement, up: HTMLElement, on: HTMLElement): boolean => {
      const free = fireEvent.mouseDown(down);
      if (free) (down === el ? el : grid()).focus();
      fireEvent.mouseUp(up);
      fireEvent.click(on);
      return free;
    };
    const kept = () => expect([document.activeElement === el, el.isConnected, el.value]).toEqual([true, true, "192.0.2.90"]);
    // A press in the field places the caret, so that one is not prevented.
    expect(mouse(el, el, el)).toBe(true);
    kept();
    expect(mouse(hint, hint, hint)).toBe(false);
    kept();
    mouse(el, hint, td);
    kept();
    mouse(el, cell(row("dns-records", "www/A/0"), "name"), el.closest("tr") as HTMLElement);
    kept();
    mouse(el, other, el.closest("tbody") as HTMLElement);
    kept();
    fireEvent.dblClick(hint);
    kept();
  });
});

const LOST = "No answer from the server.";
const NOT_KNOWN = "It is not known whether the change was made";
const NOT_MADE = "The change was not made";
const noAnswer = () => HttpResponse.error();
const CHECK_FAILED = "The changes could not be checked.";
const WROTE_NOTHING = "This Apply wrote nothing. It is not known whether an earlier one made your changes: look at the list.";

describe("a write that gets no answer", () => {

  it("of an editor that the person has left is told as not known", async () => {
    await onWww();
    const first = hold("post", BATCH, { once: true, answer: noAnswer });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    press("ArrowDown");
    first.release();
    expect(await toasted("bad")).toContain(`Record of www A: it is not known whether this was saved192.0.2.90: ${LOST}`);
  });

  // The headers of a 200 and a part of its body came, and then the connection broke.
  it.each<[string, () => unknown, string]>([
    ["an edit", () => void edit("www/A/0", "data", "192.0.2.90"), "Record of www A: it is not known whether this was saved"],
    ["Remove", () => rowAction(row("dns-records", "www/A/0"), "remove"), "It is not known whether the change was made"],
  ])("whole is told as not known, of %s", async (_, act, title) => {
    await onWww();
    server.use(
      http.post(BATCH, async ({ request }) => {
        await getResponse(dnsRoutes, request.clone());
        const parts = [new TextEncoder().encode('{"changes": [')];
        const pull = (body: ReadableStreamDefaultController<Uint8Array>) => {
          const part = parts.shift();
          if (part) body.enqueue(part);
          else body.error(new TypeError("network error"));
        };
        return new HttpResponse(new ReadableStream({ pull }, { highWaterMark: 0 }), { headers: { "content-type": "application/json" } });
      }),
    );
    await act();
    const message = await screen.findByTestId("toast");
    expect(held()).not.toContain("192.0.2.80");
    expect(message.textContent).toContain(title);
  });

  it.each<[string, (key: string) => Promise<void>]>([
    ["Remove", (key) => rowAction(row("dns-records", key), "remove")],
    [
      "Delete RRset",
      async (key) => {
        await rowAction(row("dns-records", key), "delete");
        fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
      },
    ],
  ])("of %s is told as not known, and a refusal as not made", async (_, act) => {
    await onWww();
    const first = hold("post", BATCH, { once: true, answer: noAnswer });
    first.release();
    await act("www/A/0");
    expect(await toasted("bad")).toContain(`It is not known whether the change was made${LOST}`);
    Object.assign(www() ?? {}, { origin: "dynamic" });
    await act("www/A/0");
    await waitFor(() => expect(screen.getAllByTestId("toast").map((el) => el.textContent?.startsWith("The change was not made"))).toEqual([false, true]));
  });

  it.each([
    ["as not known", noAnswer, `It is not known whether the change was made${LOST}`],
    ["as not made after a refusal", unavailable, "The change was not made"],
  ])("of an Apply is told %s in a message when the tab was left", async (_, answer, text) => {
    const write = await applying(answer);
    fireEvent.click(screen.getByTestId("zone-tab-history"));
    await waitFor(() => expect(diffDialog()).toBeNull());
    write.release();
    expect(await toasted("bad")).toContain(text);
  });

  it("of an Apply is told in its dialog alone while that is there, and the batch stays", async () => {
    (await applying(noAnswer)).release();
    expect((await within(diffDialog() as HTMLElement).findByTestId("error-notice")).textContent).toContain(LOST);
    expect(screen.getByTestId("plan-summary").textContent).toBe(NOT_KNOWN);
    expect(screen.queryByTestId("toast")).toBeNull();
    expect(screen.getByTestId("dns-batch").dataset.count).toBe("1");
  });
});

/** Applies an edit of www in a batch; the write is answered when it is released. */
async function applying(answer?: () => Response): Promise<ReturnType<typeof hold>> {
  await onWww(true);
  await type("192.0.2.90");
  await review();
  const write = hold("post", BATCH, { once: true, when: (url) => !url.searchParams.has("dry_run"), answer });
  pressButton(applyButton());
  await waitFor(() => expect(write.held()).toBe(1));
  return write;
}

describe("the review of a batch", () => {
  const waiting = () => screen.getByTestId("dns-batch").dataset.count;
  const status = () => within(diffDialog() as HTMLElement).getByTestId("plan-summary");
  const back = () => screen.getByTestId("plan-cancel") as HTMLButtonElement;
  const CHECKING = "Checking the changes against the zone…";
  const APPLYING = "Applying the changes…";
  const FOUND = "A dry run found 1 RRset that changes. Nothing is saved until you apply.";
  /** Holds the first dry run from now on. */
  const holdDryRun = (answer?: () => Response) => hold("post", BATCH, { once: true, when: (url) => url.searchParams.has("dry_run"), answer });
  /** Whether the keys stay in the dialog: the focus is in it, and Tab does not take it out. */
  const keysStay = () => (diffDialog()?.contains(document.activeElement) ?? false) && [false, true].every((shiftKey) => !fireEvent.keyDown(document.activeElement as Element, { key: "Tab", shiftKey }));

  it("opens at once, busy, and is filled when the dry run answers; the focus stays off Apply", async () => {
    await onWww(true);
    await type("192.0.2.90");
    const dryRun = holdDryRun();
    pressReview();
    expect([status().textContent, status().getAttribute("role"), applyButton().disabled, back().disabled]).toEqual([CHECKING, "status", true, false]);
    await waitFor(() => expect(dryRun.held()).toBe(1));
    const line = status();
    expect(document.activeElement).toBe(line);
    expect(await axeViolations(diffDialog() as HTMLElement)).toEqual([]);
    dryRun.release();
    await waitFor(() => expect(status().textContent).toBe(FOUND));
    expect(within(diffDialog() as HTMLElement).getByTestId("plan-change").textContent).toContain("192.0.2.90");
    // One and the same line: a screen reader tells what changes in it.
    expect([status() === line, document.activeElement === line, applyButton().disabled]).toEqual([true, true, false]);
    // From that line the keys go round in the dialog.
    fireEvent.keyDown(line, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(applyButton());
  });

  it("can be closed while the dry run runs, whose answer then opens nothing and fills no other review", async () => {
    await onWww(true);
    await type("192.0.2.90");
    const first = holdDryRun();
    pressReview();
    await waitFor(() => expect(first.held()).toBe(1));
    press("Escape");
    expect(diffDialog()).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId("dns-batch-review"));
    await editCell("mail/A/0", "ttl", "300");
    const second = await review();
    expect(status().dataset.count).toBe("2");
    fireEvent.click(back());
    first.release();
    // Another request goes to the server and back: the answer is in by then.
    await fetch(`/api/v1/dns/zones/${ZONE}`);
    expect([diffDialog(), second.isConnected, waiting()]).toEqual([null, false, "2"]);
  });

  it("says that the dry run failed, and nothing of what was saved", async () => {
    await onWww(true);
    await type("192.0.2.90");
    holdDryRun(unavailable).release();
    const dialog = await review();
    expect(within(dialog).getByTestId("error-notice").dataset.code).toBe("sys.store.unavailable");
    expect([status().textContent, applyButton().disabled]).toEqual([CHECK_FAILED, true]);
  });

  it("does not say that nothing was saved when it fails after an Apply that got no answer", async () => {
    await onWww(true);
    await type("192.0.2.90");
    await review();
    loseAnswer();
    pressButton(applyButton());
    await within(diffDialog() as HTMLElement).findByTestId("error-notice");
    fireEvent.click(back());
    holdDryRun(noAnswer).release();
    await review();
    expect([held(), status().textContent]).toEqual([["192.0.2.81", "192.0.2.90"], CHECK_FAILED]);
  });

  it("stays while Apply is on its way, with the focus in it, so no edit is lost; after that the list has the focus", async () => {
    const write = await applying();
    expect([status().textContent, applyButton().disabled, back().disabled]).toEqual([APPLYING, true, true]);
    expect(document.activeElement).toBe(status());
    fireEvent.click(back());
    press("Escape");
    const scrim = diffDialog()?.parentElement as HTMLElement;
    // A press beside the dialog would take the focus out of it.
    expect(fireEvent.mouseDown(scrim)).toBe(false);
    expect(diffDialog()).not.toBeNull();
    expect(keysStay()).toBe(true);
    write.release();
    await waitFor(() => expect(diffDialog()).toBeNull());
    expect([waiting(), held()]).toEqual(["0", ["192.0.2.81", "192.0.2.90"]]);
    expect(document.activeElement).toBe(grid());
    expect(await toasted("ok")).toContain("1 RRset changed");
  });

  it("can be closed again when Apply failed, and the batch can be applied again", async () => {
    (await applying(unavailable)).release();
    await within(diffDialog() as HTMLElement).findByTestId("error-notice");
    expect([status().textContent, applyButton().disabled, back().disabled]).toEqual([NOT_MADE, false, false]);
    expect(document.activeElement).toBe(status());
    fireEvent.click(back());
    expect([diffDialog(), waiting()]).toEqual([null, "1"]);
    await applyBatch();
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
  });

  it("says that it is not known also when the next press of Apply is refused: the one before can have been made", async () => {
    (await applying(noAnswer)).release();
    await within(diffDialog() as HTMLElement).findByTestId("error-notice");
    hold("post", BATCH, { once: true, answer: unavailable }).release();
    pressButton(applyButton());
    await waitFor(() => expect(within(diffDialog() as HTMLElement).getByTestId("error-notice").dataset.code).toBe("sys.store.unavailable"));
    expect(status().textContent).toBe(NOT_KNOWN);
  });

  describe("after an Apply that got no answer", () => {
    /** The first write is made, or not, and the server says that it waited too long: such an answer is not kept for a retry. */
    const firstApply = async (made: boolean): Promise<number> => {
      await onWww(true);
      await type("192.0.2.90");
      await review();
      let first = true;
      server.use(
        http.post(BATCH, async ({ request }) => {
          if (!first) return undefined;
          first = false;
          if (made) await getResponse(dnsRoutes, request.clone());
          return new Problem("sys.store.timeout", { status: 503 }).reply.toResponse();
        }),
      );
      pressButton(applyButton());
      await within(diffDialog() as HTMLElement).findByTestId("error-notice");
      expect(status().textContent).toBe(NOT_KNOWN);
      return db.revision;
    };
    /** Apply again, with the tab there or left when its answer comes; `answer` is what the server says, by itself when absent. */
    const applyAgain = async (leaves: boolean, answer = (request: Request) => getResponse(dnsRoutes, request)): Promise<void> => {
      let release!: () => void;
      const released = new Promise<void>((resolve) => (release = resolve));
      let asked = false;
      server.use(
        http.post(BATCH, async ({ request }) => {
          asked = true;
          await released;
          return answer(request.clone());
        }),
      );
      pressButton(applyButton());
      await waitFor(() => expect(asked).toBe(true));
      if (leaves) fireEvent.click(screen.getByTestId("zone-tab-history"));
      release();
    };
    const tab = [
      ["there", false],
      ["left", true],
    ] as const;

    it.each(tab)("the next one that finds nothing to write says so, and that the first can have made the changes, with the tab %s", async (_, leaves) => {
      await firstApply(true);
      expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
      await applyAgain(leaves);
      expect(await toasted("info")).toBe(WROTE_NOTHING);
      if (leaves) return;
      expect(screen.getByTestId("batch-differs").textContent).toBe(WROTE_NOTHING);
      expect(diffDialog()?.textContent).not.toMatch(/not as reviewed|changed after your review/);
    });

    it.each(tab)("the next one that gets the plan of the first back is not told as written, with the tab %s", async (_, leaves) => {
      const at = await firstApply(true);
      another({ records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.99")] });
      // What the server answers to a retry whose first write it holds: the changes as planned now, and the revision of then.
      await applyAgain(leaves, async (request) => {
        const url = new URL(request.url);
        url.searchParams.set("dry_run", "true");
        const plan = await getResponse(dnsRoutes, new Request(url, { method: "POST", headers: request.headers, body: await request.text() }));
        return HttpResponse.json({ ...((await plan?.json()) as Record<string, unknown>), revision: at });
      });
      expect(await toasted("info")).toBe(WROTE_NOTHING);
      expect(held()).toEqual(["192.0.2.80", "192.0.2.81", "192.0.2.99"]);
      if (!leaves) expect(within(diffDialog() as HTMLElement).queryByTestId("plan-change")).toBeNull();
    });

    it.each(tab)("the next one that writes something else says so, with the tab %s", async (_, leaves) => {
      await firstApply(false);
      another({ records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.99")] });
      await applyAgain(leaves);
      expect(await toasted("ok")).toMatch(leaves ? /^1 RRset changed, serial \d+Applied, but not as reviewed$/ : /^1 RRset changed, serial \d+$/);
      expect(held()).toEqual(["192.0.2.81", "192.0.2.90", "192.0.2.99"]);
      if (!leaves) expect(screen.getByTestId("batch-differs").textContent).toContain("so the result is not the one you reviewed. This RRset was changed:");
    });

    it("a new review that finds nothing to change does not say that nothing is saved", async () => {
      await firstApply(true);
      fireEvent.click(back());
      await review();
      expect([status().textContent, applyButton().disabled]).toEqual(["A dry run found nothing to change.", true]);
    });
  });

  it.each([
    ["Apply", false],
    ["dry run", true],
  ])("is no retry of an earlier review of the same batch, whose %s got no answer", async (_, dryRun) => {
    storedAnswers((url) => url.searchParams.has("dry_run") === dryRun);
    await onWww(true);
    await type("192.0.2.90");
    await review();
    if (!dryRun) pressButton(applyButton());
    await within(diffDialog() as HTMLElement).findByTestId("error-notice");
    fireEvent.click(back());
    // The change of the first review, if it was made, is undone.
    another({ records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.99")] });
    const dialog = await review();
    expect(within(dialog).getByTestId("plan-change").textContent).toContain("192.0.2.99");
    pressButton(applyButton());
    expect(await toasted("ok")).toContain("1 RRset changed");
    expect([held(), diffDialog()]).toEqual([["192.0.2.81", "192.0.2.90", "192.0.2.99"], null]);
  });

  it("takes a second press of Apply for a retry of the first: the change is made once", async () => {
    const answers = storedAnswers((url) => !url.searchParams.has("dry_run"));
    await onWww(true);
    await type("192.0.2.90");
    await review();
    pressButton(applyButton());
    await within(diffDialog() as HTMLElement).findByTestId("error-notice");
    const at = www()?.revision;
    pressButton(applyButton());
    expect(await toasted("ok")).toContain("1 RRset changed");
    // The dry run and one write.
    expect([answers.size, www()?.revision, held()]).toEqual([2, at, ["192.0.2.81", "192.0.2.90"]]);
  });

  it.each([
    ["not as reviewed", true],
    ["as reviewed", false],
  ])("that was applied %s is told so in the message when the tab was left", async (_, differs) => {
    const write = await applying();
    fireEvent.click(screen.getByTestId("zone-tab-history"));
    await waitFor(() => expect(diffDialog()).toBeNull());
    if (differs) another({ records: [a("192.0.2.80"), a("192.0.2.81"), a("192.0.2.99")] });
    write.release();
    expect(await toasted("ok")).toMatch(differs ? /^1 RRset changed, serial \d+Applied, but not as reviewed$/ : /^1 RRset changed, serial \d+$/);
  });

  describe("and an answer that never comes", () => {
    let limits: { ms: number; end: () => void }[];
    beforeEach(() => {
      limits = [];
      vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
        const control = new AbortController();
        limits.push({ ms, end: () => control.abort(new DOMException("The time is up.", "TimeoutError")) });
        return control.signal;
      });
    });

    it("to Apply is waited for two minutes: then it is not known whether it was made, and the review can be closed", async () => {
      const write = await applying(unavailable);
      expect(limits.at(-1)?.ms).toBe(120_000);
      limits.at(-1)?.end();
      expect((await within(diffDialog() as HTMLElement).findByTestId("error-notice")).textContent).toContain(LOST);
      expect(back().disabled).toBe(false);
      fireEvent.click(back());
      expect([diffDialog(), waiting()]).toEqual([null, "1"]);
      write.release();
    });

    it("to the read before Apply, or to a save that Apply waits for, ends the same way", async () => {
      await onWww();
      const save = hold("post", BATCH, { once: true, answer: unavailable });
      edit("mail/A/0", "ttl", "300");
      await waitFor(() => expect(save.held()).toBe(1));
      const saveLimit = limits.at(-1);
      fireEvent.click(screen.getByTestId("dns-batch-toggle"));
      edit("www/A/0", "ttl", "600");
      await review();
      const read = hold("get", RECORDS, { once: true, when: ofOneSet });
      pressButton(applyButton());
      expect(read.held()).toBe(0);
      saveLimit?.end();
      await waitFor(() => expect(read.held()).toBe(1));
      expect([limits.at(-1)?.ms, back().disabled]).toEqual([120_000, true]);
      limits.at(-1)?.end();
      expect((await within(diffDialog() as HTMLElement).findByTestId("error-notice")).textContent).toContain(LOST);
      expect([back().disabled, www()?.ttl]).toEqual([false, 3600]);
      save.release();
      read.release();
    });
  });

  /** Sends an Add whose answer is held. */
  const addFirst = async (answer?: () => Response): Promise<ReturnType<typeof hold>> => {
    const add = hold("post", BATCH, { once: true, answer });
    fireEvent.click(screen.getByTestId("dns-rrset-add"));
    fireEvent.input(await screen.findByTestId("field-name"), { target: { value: "first" } });
    fireEvent.input(screen.getByTestId("field-data"), { target: { value: "192.0.2.70" } });
    fireEvent.click(screen.getByTestId("form-submit"));
    await waitFor(() => expect(add.held()).toBe(1));
    return add;
  };

  it.each([
    ["a refusal", unavailable, NOT_MADE],
    ["no answer", noAnswer, NOT_KNOWN + LOST],
  ])("an Add that ends with %s after its dialog was canceled is told in a message, and in the dialog alone while that is open", async (_, answer, text) => {
    await onWww();
    const add = await addFirst(answer);
    fireEvent.click(screen.getByTestId("form-cancel"));
    add.release();
    expect(await toasted("bad")).toContain(text);
    (await addFirst(answer)).release();
    await within(screen.getByTestId("dialog-rrset-form")).findByTestId("error-notice");
    expect(screen.getAllByTestId("toast")).toHaveLength(1);
  });

  // A dialog that the person closed while its Add was on its way.
  it.each<[string, () => Promise<unknown>, () => unknown]>([
    [
      "a review whose Apply waits for it",
      async () => {
        fireEvent.click(screen.getByTestId("dns-batch-toggle"));
        await type("192.0.2.90");
        const dialog = await review();
        pressButton(applyButton());
        return dialog;
      },
      () => expect([status().textContent, back().disabled]).toEqual([APPLYING, true]),
    ],
    [
      "another Add with its text",
      async () => {
        fireEvent.click(screen.getByTestId("dns-rrset-add"));
        fireEvent.input(await screen.findByTestId("field-name"), { target: { value: "second" } });
      },
      () => expect((screen.getByTestId("field-name") as HTMLInputElement).value).toBe("second"),
    ],
  ])("the answer to an earlier Add does not close %s", async (_, act, stays) => {
    await onWww();
    const add = await addFirst();
    const apply = hold("post", BATCH, { when: (url) => !url.searchParams.has("dry_run") && add.held() > 0 && setOf("first.example.test", "A") !== undefined });
    fireEvent.click(screen.getByTestId("form-cancel"));
    grid().focus();
    await act();
    add.release();
    expect(await toasted("ok")).toContain("1 RRset changed");
    stays();
    apply.release();
    await waitFor(() => expect(diffDialog()).toBeNull());
  });
});

describe("edits in place on a list that could not be read", () => {
  it("the cursor finds the typed record after two failed reads, and a new try gives the grid the focus", async () => {
    const stop = bridgeMockEvents();
    await onWww();
    enter();
    write("192.0.2.9", { enter: false });
    // A page of rows arrives while the editor is open.
    setOf("mail.example.test", "A")?.records.push(a("192.0.2.26"));
    zoneEvent();
    await waitFor(() => expect(foot()).toContain(NEWER));
    const list = failingList();
    write("192.0.2.90");
    await ended();
    expect(list.reads()).toBeGreaterThan(0);
    const failed = list.reads();
    await editCell("mail/A/0", "ttl", "300");
    expect(setOf("mail.example.test", "A")?.ttl).toBe(300);
    expect(list.reads()).toBeGreaterThan(failed);
    fireEvent.click(cell(row("dns-records", "www/A/0"), "data"));
    expect(cursor()).toBe("192.0.2.80");
    list.works();
    const retry = within(screen.getByTestId("grid-dns-records")).getByRole("button", { name: "Try again" });
    retry.focus();
    fireEvent.click(retry);
    await waitFor(() => expect(drawn().toSorted()).toEqual(["192.0.2.81", "192.0.2.90"]));
    expect(document.activeElement).toBe(grid());
    expect(cursor()).toBe("192.0.2.90");
    stop();
  });

  it("another value over a record that is still drawn but gone is refused", async () => {
    await onWww();
    failingList();
    await type("192.0.2.90");
    expect(drawn()).toEqual(["192.0.2.80", "192.0.2.81"]);
    enter();
    expect(await messageOf(write("192.0.2.95"))).toBe(CHANGED_FIELD);
    // The list cannot be read, so the page does not know what became of it.
    expect(await toasted("bad")).toBe(`Record of www A: it is not known whether this was saved192.0.2.95: ${CHANGED_FIELD}`);
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    const notice = await within(screen.getByTestId("grid-dns-records")).findByTestId("error-notice");
    expect(notice.closest(".grid-wrap")).toBeNull();
  });

  it("the drawn TTL typed over another one that was saved is refused", async () => {
    await onWww();
    failingList();
    await editCell("www/A/0", "ttl", "300");
    expect(cell(row("dns-records", "www/A/0"), "ttl").textContent).toBe("3600");
    expect(await messageOf(edit("www/A/0", "ttl", "3600"))).toBe(CHANGED_FIELD);
    expect(www()?.ttl).toBe(300);
  });
});

describe("a save of what the zone has already", () => {
  /** Types 90 over 80; the zone has it, and the page does not know. */
  async function lost(): Promise<HTMLInputElement> {
    await onWww();
    loseAnswer();
    enter();
    const el = write("192.0.2.90");
    expect(await messageOf(el)).toContain("No answer from the server.");
    expect(await toasted("bad")).toContain("Record of www A: it is not known whether this was saved192.0.2.90: ");
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    // A save that failed reads the list again: the newer rows wait behind the editor.
    await waitFor(() => expect(foot()).toContain(NEWER));
    expect(document.activeElement).toBe(el);
    return el;
  }

  it("the same value again after a lost answer is done, and the cursor stands on it", async () => {
    const writes = recordWrites();
    await lost();
    press("Enter");
    expect(await toasted("info")).toBe(DONE);
    await ended();
    expect(cursor()).toBe("192.0.2.90");
    expect(drawn().toSorted()).toEqual(["192.0.2.81", "192.0.2.90"]);
    // The same request again; the server refuses it, for its first one gave the RRset another revision.
    const [first, again] = batches(writes);
    expect(again).toEqual(first);
    expect(batches(writes)).toHaveLength(2);
  });

  it("the same edit once more is written when another administrator has undone it since", async () => {
    const stop = bridgeMockEvents();
    const answers = storedAnswers();
    await onWww();
    enter();
    await messageOf(write("192.0.2.90"));
    press("Enter");
    expect(await toasted("ok")).toContain("1 RRset changed");
    await ended();
    expect(answers.size).toBe(1);
    another({ records: [a("192.0.2.80"), a("192.0.2.81")] });
    zoneEvent();
    await waitFor(() => expect(drawn().toSorted()).toEqual(["192.0.2.80", "192.0.2.81"]));
    fireEvent.click(cell(row("dns-records", `www/A/${drawn().indexOf("192.0.2.80")}`), "data"));
    await type("192.0.2.90");
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    stop();
  });

  it("another value after a lost answer is refused, and Esc shows what the zone has", async () => {
    const el = await lost();
    write("192.0.2.95");
    await waitFor(async () => expect(await messageOf(el)).toBe(CHANGED_FIELD));
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    await leave();
    expect(drawn().toSorted()).toEqual(["192.0.2.81", "192.0.2.90"]);
  });

  it.each<[string, () => Promise<unknown>]>([
    ["the record itself typed again", () => Promise.resolve(edit("www/A/1", "data", "192.0.2.81"))],
    ["the TTL itself typed again", () => Promise.resolve(edit("www/A/0", "ttl", "3600"))],
    ["Remove of a record that is gone", () => {
      another({ records: [a("192.0.2.80")] });
      return rowAction(row("dns-records", "www/A/1"), "remove");
    }],
  ])("%s writes nothing and says so", async (_, act) => {
    const writes = recordWrites();
    await onWww();
    const done = act();
    const at = www()?.revision;
    await done;
    expect(await toasted("info")).toBe(DONE);
    await ended();
    expect(batches(writes)).toHaveLength(1);
    expect(www()?.revision).toBe(at);
  });
});

describe("a save that is on its way while the person leaves the Records tab and comes back", () => {
  /** Types 90 over 80, and opens the tab again before the answer. */
  async function comeBack(): Promise<ReturnType<typeof hold>> {
    await onWww();
    const first = hold("post", BATCH, { once: true });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    fireEvent.click(screen.getByTestId("zone-tab-history"));
    await screen.findByTestId("zone-history");
    fireEvent.click(screen.getByTestId("zone-tab-records"));
    await loaded();
    expect(drawn()).toEqual(["192.0.2.80", "192.0.2.81"]);
    return first;
  }

  it("is shown in the new list once it is answered", async () => {
    const first = await comeBack();
    first.release();
    expect(await toasted("ok")).toContain("1 RRset changed");
    await waitFor(() => expect(drawn().toSorted()).toEqual(["192.0.2.81", "192.0.2.90"]));
  });

  it("does not leave two records when the same row is edited there: the write that comes last is refused", async () => {
    const first = await comeBack();
    await editCell("www/A/0", "data", "192.0.2.95");
    first.release();
    expect(await toasted("bad")).toBe(`Record of www A was not saved192.0.2.90: ${CHANGED_FIELD}`);
    expect(held()).toEqual(["192.0.2.81", "192.0.2.95"]);
    expect(drawn().toSorted()).toEqual(["192.0.2.81", "192.0.2.95"]);
  });
});

// Every act names the revision of its row. When the RRset has another one, the server refuses the act and writes
// nothing, and the list that is read after it says what the person is told.
describe("an act on an RRset that another administrator has changed since the list was read", () => {
  const records = (...last: number[]): Partial<RrSet> => ({ records: last.map((x) => a(`192.0.2.${x}`)) });
  interface Act {
    run: () => unknown;
    /** What the RRset is when it has what the act asks for; a deleted one is not in the list. */
    asked?: Partial<RrSet>;
    /** What the RRset is when it has something else. */
    other?: Partial<RrSet>;
    /** The message when the list has something else, and when it does not tell. */
    refused: string;
    unknown: string;
  }
  const typed = (label: string, text: string) => ({
    refused: `${label} was not saved${text}: ${CHANGED_FIELD}`,
    unknown: `${label}: it is not known whether this was saved${text}: ${CHANGED_FIELD}`,
  });
  const ACTS: Record<string, Act> = {
    "a record": { run: () => edit("www/A/0", "data", "192.0.2.90"), asked: records(81, 90), ...typed("Record of www A", "192.0.2.90") },
    "a record typed as it was": { run: () => edit("www/A/0", "data", "192.0.2.80"), asked: records(80, 82), other: records(83), ...typed("Record of www A", "192.0.2.80") },
    "a TTL": { run: () => edit("www/A/0", "ttl", "600"), asked: { ttl: 600 }, ...typed("TTL of www A", "600") },
    Remove: { run: () => rowAction(row("dns-records", "www/A/0"), "remove"), asked: records(81), refused: NOT_MADE + CHANGED, unknown: NOT_KNOWN + CHANGED },
    "Delete RRset": {
      run: async () => {
        await rowAction(row("dns-records", "www/A/0"), "delete");
        fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
      },
      refused: NOT_MADE + CHANGED,
      unknown: NOT_KNOWN + CHANGED,
    },
    // The dialog stays open and shows the text alone.
    Add: {
      run: async () => {
        await rowAction(row("dns-records", "www/A/0"), "add");
        const dialog = await screen.findByTestId("dialog-rrset-form");
        fireEvent.input(within(dialog).getByTestId("field-ttl"), { target: { value: "900" } });
        fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.82" } });
        fireEvent.click(within(dialog).getByTestId("form-submit"));
      },
      asked: { ttl: 900, ...records(80, 82) },
      refused: CHANGED,
      unknown: CHANGED,
    },
  };
  const acts = Object.entries(ACTS);
  /** The red message of a toast, or of the dialog. */
  const told = async (name: string) => (name === "Add" ? (await within(await screen.findByTestId("dialog-rrset-form")).findByTestId("error-notice")).textContent : toasted("bad"));

  it.each(acts)("%s: refused when the list has something else, after one write with the revision that was drawn", async (name, { run, other = records(80, 83), refused }) => {
    const writes = recordWrites();
    await onWww();
    const seen = www()?.revision;
    another(other);
    const now = structuredClone(www());
    await run();
    expect(await told(name)).toBe(refused);
    expect(www()).toEqual(now);
    expect(batches(writes)).toHaveLength(1);
    const { changes } = batches(writes)[0]?.body as { changes: { expect_revision?: number }[] };
    expect(changes.map((c) => c.expect_revision)).toEqual(changes.map(() => seen));
  });

  it.each(acts.filter(([, act]) => act.asked))("%s: done when the list has what was asked for", async (_, { run, asked }) => {
    await onWww();
    another(asked ?? {});
    const now = structuredClone(www());
    await run();
    expect(await toasted("info")).toBe(DONE);
    await ended();
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    expect(www()).toEqual(now);
  });

  // IPAM writes over an RRset that it keeps, so what was asked for would not last.
  it.each(acts.filter(([, act]) => act.asked))("%s: refused when the list has what was asked for, kept by IPAM", async (name, { run, asked, refused }) => {
    await onWww();
    another({ ...asked, origin: "ipam" });
    await run();
    expect(await told(name)).toBe(refused);
    expect(www()?.origin).toBe("ipam");
  });

  it.each(acts.flatMap(([name, act]) => [[name, "the list cannot be read", act] as const, [name, "the list has no such RRset", act] as const]))("%s: not known when %s", async (name, why, { run, unknown }) => {
    await onWww();
    if (why === "the list cannot be read") {
      failingList();
      another(records(80, 83));
    } else sets().splice(sets().findIndex((s) => s === www()), 1);
    await run();
    expect(await told(name)).toBe(unknown);
  });
});

// A row can draw a record that an act of this page has changed since: under an editor or a press, and as
// long as the list cannot be read. By then the zone can hold that record for another row, so the server refuses
// the act by the revision of the row, and the list says what is told.
describe("a row whose record was changed after it was read", () => {
  const remove = (key: string) => rowAction(row("dns-records", key), "remove");
  /** After `before` acts, the last one is told with this text. */
  async function lastTold(before: number, text: string): Promise<void> {
    await waitFor(() => expect(screen.getAllByTestId("toast")).toHaveLength(before + 1));
    expect(screen.getAllByTestId("toast").at(-1)?.textContent).toBe(text);
  }
  /** Remove was refused, after `before` acts, and the list cannot be read. */
  const refused = (before = 1) => lastTold(before, `It is not known whether the change was made${CHANGED}`);

  it("Remove on the row that saves writes nothing", async () => {
    await onWww();
    const first = hold("post", BATCH, { once: true });
    enter();
    write("192.0.2.90");
    await waitFor(() => expect(first.held()).toBe(1));
    await remove("www/A/0");
    first.release();
    await lastTold(1, DONE);
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
  });

  it("Remove on the row that saves writes nothing also when newer rows wait behind it", async () => {
    await onWww();
    const second = holdSecond();
    enter();
    write("192.0.2.90");
    press("ArrowDown");
    enter();
    write("192.0.2.91");
    await waitFor(() => expect(second.held()).toBe(1));
    await waitFor(() => expect(foot()).toContain(NEWER));
    await remove("www/A/1");
    second.release();
    await lastTold(2, DONE);
    expect(held()).toEqual(["192.0.2.90", "192.0.2.91"]);
  });

  it("Remove in a menu that a press opened over the next editor writes nothing", async () => {
    await onWww();
    enter();
    write("192.0.2.90");
    press("ArrowDown");
    enter();
    await waitFor(() => expect(foot()).toContain(NEWER));
    const button = within(row("dns-records", "www/A/0")).getByRole("button", { name: /^Actions for/ });
    fireEvent.mouseDown(button);
    button.focus();
    await ended();
    expect(drawn()).toEqual(["192.0.2.80", "192.0.2.81"]);
    await remove("www/A/0");
    await lastTold(1, DONE);
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
  });

  it("another value does not replace the same record typed in the next row", async () => {
    await onWww();
    const second = holdSecond();
    enter();
    write("192.0.2.90");
    press("ArrowDown");
    enter();
    write("192.0.2.80");
    await waitFor(() => expect(second.held()).toBe(1));
    await waitFor(() => expect(foot()).toContain(NEWER));
    await waitFor(() => expect(screen.queryAllByTestId("cell-editor")).toHaveLength(1));
    press("ArrowUp");
    expect(enter()).toBe("192.0.2.80");
    const el = write("192.0.2.95");
    second.release();
    await waitFor(() => expect(screen.getAllByTestId("toast")).toHaveLength(3));
    expect(held()).toEqual(["192.0.2.80", "192.0.2.90"]);
    expect(await messageOf(el)).toBe(CHANGED_FIELD);
  });

  // 80 becomes 99, or goes, and 81 becomes 80 in the next row. The first answer is lost, but the write was made. The
  // page does not know that, so the RRset that it goes by holds 80 already, and the second save is refused.
  describe("takes no act that would hit the record typed in the next row", () => {
    /** Types a value over the 80 that the first row draws. */
    const above = (value: string): HTMLInputElement => {
      const target = cell(row("dns-records", "www/A/0"), "data");
      fireEvent.dblClick(target);
      expect(field().value).toBe("192.0.2.80");
      return write(value);
    };
    const below = (value: string): void => {
      press("ArrowDown");
      enter();
      write(value);
    };
    const toasts = () => screen.getAllByTestId("toast").map((el) => [el.dataset.key, el.textContent]);
    /** After three acts: the zone holds what the first one typed, and the others were refused. */
    async function kept(last: string, ...addresses: string[]): Promise<void> {
      await waitFor(() => expect(toasts()).toHaveLength(3));
      expect(held()).toEqual(addresses);
      expect(toasts()).toEqual(["No answer from the server.", EXISTS, last].map((text) => ["bad", expect.stringContaining(text)]));
    }

    it("when the first answer is lost while the second save waits", async () => {
      await onWww();
      loseAnswer();
      const first = hold("post", BATCH, { once: true });
      enter();
      write("192.0.2.99");
      await waitFor(() => expect(first.held()).toBe(1));
      below("192.0.2.80");
      first.release();
      await waitFor(() => expect(toasts()).toHaveLength(2));
      above("192.0.2.81");
      await kept(EXISTS, "192.0.2.81", "192.0.2.99");
    });

    it("in the first field, which still saved when the person came back to it", async () => {
      await onWww();
      loseAnswer();
      const first = hold("post", BATCH, { once: true });
      enter();
      const el = write("192.0.2.99");
      await waitFor(() => expect(first.held()).toBe(1));
      below("192.0.2.80");
      press("ArrowUp");
      press("Enter");
      expect(document.activeElement).toBe(el);
      first.release();
      await messageOf(el);
      write("192.0.2.81");
      await kept(EXISTS, "192.0.2.81", "192.0.2.99");
    });

    it("when the list read fails as well", async () => {
      await onWww();
      loseAnswer();
      failingList();
      enter();
      await messageOf(write("192.0.2.99"));
      await leave();
      below("192.0.2.80");
      await waitFor(() => expect(toasts()).toHaveLength(2));
      above("192.0.2.95");
      await kept(CHANGED_FIELD, "192.0.2.81", "192.0.2.99");
    });

    it("when the first act was Remove, and Remove is chosen again", async () => {
      await onWww();
      loseAnswer();
      failingList();
      await remove("www/A/0");
      await waitFor(() => expect(toasts()).toHaveLength(1));
      fireEvent.click(cell(row("dns-records", "www/A/1"), "data"));
      enter();
      write("192.0.2.80");
      await waitFor(() => expect(toasts()).toHaveLength(2));
      await remove("www/A/0");
      await kept(CHANGED, "192.0.2.81");
    });

    // The rows of a read that began before the act ended are new objects that draw the old record.
    it("on rows that were read while the first act was on its way", async () => {
      const stop = bridgeMockEvents();
      await onWww();
      const first = hold("post", BATCH, { once: true });
      await remove("www/A/0");
      await waitFor(() => expect(first.held()).toBe(1));
      const before = row("dns-records", "www/A/0");
      zoneEvent();
      await waitFor(() => expect(before.isConnected).toBe(false));
      failingList();
      first.release();
      await toasted("ok");
      fireEvent.click(cell(row("dns-records", "www/A/1"), "data"));
      await type("192.0.2.80");
      await remove("www/A/0");
      await refused(2);
      expect(held()).toEqual(["192.0.2.80"]);
      stop();
    });

    // No act of this page was sent for the first row: another administrator took its record away.
    it("on a row whose record another administrator removed", async () => {
      await onWww();
      failingList();
      another({ records: [a("192.0.2.81")] });
      below("192.0.2.80");
      expect(await toasted("bad")).toContain(EXISTS);
      const el = above("192.0.2.95");
      await waitFor(() => expect(toasts()).toHaveLength(2));
      expect(held()).toEqual(["192.0.2.81"]);
      expect(await messageOf(el)).toBe(CHANGED_FIELD);
    });
  });

  it("an Add after the RRset was deleted waits for a list without the old one, and Remove on an old row hits nothing", async () => {
    await onWww();
    const list = failingList();
    await rowAction(row("dns-records", "www/A/0"), "delete");
    fireEvent.click(within(await screen.findByTestId("dialog-rrset-delete")).getByTestId("confirm-ok"));
    await waitFor(() => expect(www()).toBeUndefined());
    await toasted("ok");
    await remove("www/A/0");
    await refused();
    fireEvent.click(screen.getByTestId("dns-rrset-add"));
    const dialog = await screen.findByTestId("dialog-rrset-form");
    fireEvent.input(within(dialog).getByTestId("field-name"), { target: { value: "www" } });
    fireEvent.change(within(dialog).getByTestId("field-type"), { target: { value: "A" } });
    fireEvent.input(within(dialog).getByTestId("field-data"), { target: { value: "192.0.2.80\n192.0.2.83" } });
    list.works();
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    expect((await within(dialog).findByTestId("error-notice")).textContent).toBe(CHANGED);
    expect(www()).toBeUndefined();
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(screen.queryByTestId("dialog-rrset-form")).toBeNull());
    expect(held()).toEqual(["192.0.2.80", "192.0.2.83"]);
  });

  it("another value typed in the field after a refusal is saved", async () => {
    await onWww();
    enter();
    expect(await messageOf(write("192.0.2.81"))).toBe(EXISTS);
    write("192.0.2.90");
    await ended();
    expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
  });

  describe("and the list cannot be read", () => {
    it("Remove is refused, and so is the typed value in a new editor", async () => {
      await onWww();
      failingList();
      await type("192.0.2.90");
      expect(drawn()).toEqual(["192.0.2.80", "192.0.2.81"]);
      await remove("www/A/0");
      await refused();
      enter();
      expect(await messageOf(write("192.0.2.90"))).toBe(CHANGED_FIELD);
      expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    });

    it("Remove is refused also on rows that were read between two saves", async () => {
      await onWww();
      const second = holdSecond();
      enter();
      write("192.0.2.90");
      press("ArrowDown");
      enter();
      write("192.0.2.91");
      await waitFor(() => expect(second.held()).toBe(1));
      await waitFor(() => expect(foot()).toContain(NEWER));
      failingList();
      second.release();
      await ended();
      expect(drawn()).toEqual(["192.0.2.90", "192.0.2.81"]);
      await remove("www/A/1");
      await refused(2);
      expect(held()).toEqual(["192.0.2.90", "192.0.2.91"]);
    });

    // The page goes by the RRset of the row, for its own save took the record of the row away.
    it.each([
      ["", ["192.0.2.81", "192.0.2.90"]],
      [", also with the old record back in the zone", ["192.0.2.80", "192.0.2.81", "192.0.2.90"]],
    ])("the value of the next row is refused, for the record typed first stays%s", async (back, zone) => {
      await onWww();
      failingList();
      await type("192.0.2.90");
      if (back) another({ records: [...(www()?.records ?? []), a("192.0.2.80")] });
      enter();
      const el = write("192.0.2.81");
      await waitFor(() => expect(screen.getAllByTestId("toast").map((t) => t.dataset.key)).toEqual(["ok", "bad"]));
      expect(held()).toEqual(zone);
      expect(await messageOf(el)).toBe(EXISTS);
    });

    it("the row of a record that was removed does not take the same record typed in the next row", async () => {
      await onWww();
      failingList();
      await remove("www/A/0");
      await waitFor(() => expect(held()).toEqual(["192.0.2.81"]));
      await remove("www/A/0");
      await refused();
      fireEvent.click(cell(row("dns-records", "www/A/1"), "data"));
      await type("192.0.2.80");
      await remove("www/A/0");
      await refused(3);
      expect(held()).toEqual(["192.0.2.80"]);
    });

    it("a record typed as it was can still be removed", async () => {
      await onWww();
      failingList();
      await type("192.0.2.80");
      await remove("www/A/0");
      await toasted("ok");
      expect(held()).toEqual(["192.0.2.81"]);
    });

    it("Remove is refused after a batch", async () => {
      await onWww(true);
      await type("192.0.2.90");
      failingList();
      await applyBatch();
      fireEvent.click(screen.getByTestId("dns-batch-toggle"));
      await remove("www/A/0");
      await refused();
      expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]);
    });
  });

  // Another administrator adds 80 again after it became 90.
  it.each([
    ["at once when the list was read", true],
    ["after the list is read again when it could not be read", false],
  ])("the same record that comes back can be removed %s", async (_, read) => {
    const stop = bridgeMockEvents();
    await onWww();
    const list = read ? undefined : failingList();
    await type("192.0.2.90");
    another({ records: [...(www()?.records ?? []), a("192.0.2.80")] });
    if (list) {
      await remove("www/A/0");
      await refused();
      expect(held()).toEqual(["192.0.2.80", "192.0.2.81", "192.0.2.90"]);
      list.works();
    }
    zoneEvent();
    await waitFor(() => expect(drawn().toSorted()).toEqual(["192.0.2.80", "192.0.2.81", "192.0.2.90"]));
    await remove(`www/A/${drawn().indexOf("192.0.2.80")}`);
    await waitFor(() => expect(held()).toEqual(["192.0.2.81", "192.0.2.90"]));
    stop();
  });
});

describe("a text typed as it was, in a batch", () => {
  it.each([
    ["ttl", "3600", "600"],
    ["data", "192.0.2.80", "192.0.2.90"],
  ])("adds no line, of the %s", async (col, first, second) => {
    await onWww(true);
    const count = () => screen.getByTestId("dns-batch").dataset.count;
    await editCell("www/A/0", col, first);
    expect(count()).toBe("0");
    await editCell("www/A/0", col, second);
    const line = screen.getByTestId("batch-item");
    await editCell("www/A/0", col, second);
    expect(count()).toBe("1");
    expect(screen.getByTestId("batch-item")).toBe(line);
  });
});

describe("a list of 1,200 RRsets", () => {
  it("is read again in two requests after a save, and the cursor stands on the typed record at its end", async () => {
    const filler = setOf("mail.example.test", "A") as NonNullable<ReturnType<typeof setOf>>;
    for (let i = sets().length; i < 1200; i += 1) sets().unshift({ ...filler, name: `h${i}.example.test` });
    const limits: number[] = [];
    server.use(
      http.get(RECORDS, ({ request }) => {
        const url = new URL(request.url);
        if (!ofOneSet(url)) limits.push(Number(url.searchParams.get("limit")));
        return undefined;
      }),
    );
    open();
    await waitFor(() => expect(rows("dns-records").length).toBeGreaterThan(14));
    const scroll = (top: number) => scrollGridTo(screen.getByTestId("grid-dns-records"), top);
    // The end of the list in view loads every page; www has two records.
    scroll(1201 * 28);
    await waitFor(() => expect(grid().getAttribute("aria-rowcount")).toBe("1202"));
    scroll(1190 * 28);
    for (const address of ["192.0.2.91", "192.0.2.92"]) {
      sets().unshift({ ...filler, name: `before-${address.slice(-2)}.example.test` });
      limits.length = 0;
      edit("www/A/1", "data", address);
      await ended();
      expect(cursor()).toBe(address);
      expect(document.activeElement).toBe(grid());
      expect(limits).toHaveLength(2);
      expect(Math.max(...limits)).toBeLessThanOrEqual(1000);
    }
  });

  it("comes back whole after a save, also when the server answers it in more than five pages", async () => {
    const filler = setOf("mail.example.test", "A") as NonNullable<ReturnType<typeof setOf>>;
    for (let i = sets().length; i < 1200; i += 1) sets().unshift({ ...filler, name: `h${i}.example.test` });
    server.use(
      http.get(RECORDS, ({ request }) => {
        const url = new URL(request.url);
        if (ofOneSet(url)) return undefined;
        url.searchParams.set("limit", "200");
        return HttpResponse.json(paginate(sets(), url, 1));
      }),
    );
    open();
    await waitFor(() => expect(rows("dns-records").length).toBeGreaterThan(14));
    scrollGridTo(screen.getByTestId("grid-dns-records"), 1201 * 28);
    await waitFor(() => expect(grid().getAttribute("aria-rowcount")).toBe("1202"));
    edit("www/A/1", "data", "192.0.2.91");
    await ended();
    expect(cursor()).toBe("192.0.2.91");
    expect(grid().getAttribute("aria-rowcount")).toBe("1202");
  });
});

describe("edits in place while another administrator deletes", () => {
  it.each([false, true])("a TTL brings back no record that is gone (in a batch: %s)", async (batch) => {
    open();
    await loaded();
    const remove = () => another({ records: [a("192.0.2.81")] });
    if (batch) fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    else {
      remove();
      expect(await messageOf(edit("www/A/0", "ttl", "600"))).toBe(CHANGED_FIELD);
      expect(www()).toMatchObject({ ttl: 3600, records: [a("192.0.2.81")] });
      press("Escape");
      await ended();
    }
    await editCell("www/A/0", "ttl", "600");
    if (batch) {
      remove();
      await applyBatch();
    }
    expect(www()).toMatchObject({ ttl: 600, records: [a("192.0.2.81")] });
  });

  it("a TTL of an RRset that is gone is refused, and Esc shows the rows without it", async () => {
    const writes = recordWrites();
    open();
    await loaded();
    sets().splice(sets().findIndex((s) => s === www()), 1);
    expect(await messageOf(edit("www/A/0", "ttl", "600"))).toBe(CHANGED_FIELD);
    // The list has no such RRset, and a filter can hide one: the page does not say that nothing was made.
    expect(await toasted("bad")).toBe(`TTL of www A: it is not known whether this was saved600: ${CHANGED_FIELD}`);
    await waitFor(() => expect(foot()).toContain(NEWER));
    await leave();
    expect(rows("dns-records").map((r) => r.dataset.key)).not.toContain("www/A/0");
    expect(www()).toBeUndefined();
    expect(batches(writes)).toHaveLength(1);
  });
});

describe("an edit of a cell whose edit waits in the batch", () => {
  /** What the editor of a cell starts with. */
  async function starts(key: string, col: string): Promise<string> {
    const target = cell(row("dns-records", key), col);
    fireEvent.dblClick(target);
    const editor = (await within(target).findByTestId("cell-editor")) as HTMLInputElement;
    const { value } = editor;
    fireEvent.keyDown(editor, { key: "Escape" });
    await waitFor(() => expect(screen.queryByTestId("cell-editor")).toBeNull());
    return value;
  }

  it.each([
    ["ttl", "3600", "600"],
    ["data", "192.0.2.80", "192.0.2.90"],
  ])("starts from what waits, and the first %s typed again changes nothing", async (col, first, second) => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await editCell("www/A/0", col, second);
    expect(await starts("www/A/0", col)).toBe(second);
    await editCell("www/A/0", col, first);
    const diff = await review();
    expect(within(diff).getByTestId("plan-summary").dataset.count).toBe("0");
    expect(within(diff).queryByTestId("error-notice")).toBeNull();
  });

  it("starts empty on a record that is removed, and its value typed again keeps it", async () => {
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-batch-toggle"));
    await rowAction(row("dns-records", "www/A/0"), "remove");
    expect(await starts("www/A/0", "data")).toBe("");
    expect(await starts("www/A/1", "data")).toBe("192.0.2.81");
    await editCell("www/A/0", "data", "192.0.2.80");
    await editCell("www/A/0", "ttl", "600");
    await applyBatch();
    expect(www()).toMatchObject({ ttl: 600, records: [a("192.0.2.80"), a("192.0.2.81")] });
  });
});

describe("the settings tab", () => {
  it("saves the SOA values, the serial policy and the name servers", async () => {
    const writes = recordWrites();
    open("settings");
    const form = await screen.findByTestId("zone-settings");
    await waitFor(() => expect((within(form).getByTestId("field-name_servers") as HTMLInputElement).value).toBe("ns1.example.test"));
    fireEvent.input(within(form).getByTestId("field-soa.refresh"), { target: { value: "7200" } });
    fireEvent.change(within(form).getByTestId("field-serial"), { target: { value: "counter" } });
    fireEvent.input(within(form).getByTestId("field-name_servers"), { target: { value: "ns1, ns2.example.test" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    expect(await screen.findByText("Settings of example.test saved")).toBeTruthy();
    const zone = dnsState().zones.find((z) => z.id === ZONE);
    expect(zone?.soa.refresh).toBe(7200);
    expect(zone?.serial).toBe("counter");
    expect(setOf("example.test", "NS")?.records).toEqual([
      { type: "NS", host: "ns1.example.test" },
      { type: "NS", host: "ns2.example.test" },
    ]);
    const patch = writes().find((w) => w.method === "PATCH");
    expect(patch?.body).not.toHaveProperty("update");
  });

  it("refuses an empty name server list and a TTL that is no number", async () => {
    open("settings");
    const form = await screen.findByTestId("zone-settings");
    await waitFor(() => expect((within(form).getByTestId("field-name_servers") as HTMLInputElement).value).not.toBe(""));
    fireEvent.input(within(form).getByTestId("field-name_servers"), { target: { value: "" } });
    fireEvent.input(within(form).getByTestId("field-soa.ttl"), { target: { value: "an hour" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    await waitFor(() => expect(within(form).getAllByTestId("field-error").map((e) => e.dataset.field).sort()).toEqual(["name_servers", "soa.ttl"]));
  });
});

describe("the history tab", () => {
  it("shows the serial and the changes of the zone from the audit log", async () => {
    open();
    await loaded();
    fireEvent.dblClick(cell(row("dns-records", "www/A/0"), "ttl"));
    const editor = (await within(cell(row("dns-records", "www/A/0"), "ttl")).findByTestId("cell-editor")) as HTMLInputElement;
    fireEvent.input(editor, { target: { value: "900" } });
    fireEvent.keyDown(editor, { key: "Enter" });
    await waitFor(() => expect(setOf("www.example.test", "A")?.ttl).toBe(900));
    fireEvent.click(screen.getByTestId("zone-tab-history"));
    const history = await screen.findByTestId("zone-history");
    const serial = String(dnsState().zones.find((z) => z.id === ZONE)?.soa_serial);
    await waitFor(() => expect(within(history).getByTestId("zone-serial").textContent).toBe(serial));
    await waitFor(() => expect(within(history).getAllByTestId("history-entry").map((e) => e.dataset.kind)).toContain("dns.record.change"));
  });

  it("says why there are no changes for an account that does not read the audit log", async () => {
    server.use(
      http.get("/api/v1/audit", () =>
        HttpResponse.json({ type: "about:blank", status: 403, code: "auth.forbidden", title: "Forbidden", detail: "", params: {} }, { status: 403 }),
      ),
    );
    open("history");
    expect(await screen.findByTestId("zone-history-refused")).toBeTruthy();
  });
});

describe("the export", () => {
  it("downloads the zone file", async () => {
    const created = vi.fn((blob: Blob) => {
      void blob;
      return "blob:zone";
    });
    const urls = vi.spyOn(URL, "createObjectURL").mockImplementation(created as never);
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    open();
    await loaded();
    fireEvent.click(screen.getByTestId("dns-zone-export"));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    const blob = created.mock.calls[0]?.[0] as Blob;
    expect(await blob.text()).toMatch(/^\$ORIGIN example\.test\.\n\$TTL 3600\n/);
    urls.mockRestore();
    click.mockRestore();
  });
});

describe("the delete of a zone whose page sees it go before the answer comes", () => {
  /** The delete is made, and its answer comes when `answer` is called. */
  function lateAnswer(): () => void {
    let answer!: () => void;
    const held = new Promise<void>((resolve) => (answer = resolve));
    server.use(
      http.delete("/api/v1/dns/zones/:id", async ({ request }) => {
        const done = await getResponse(dnsRoutes, request.clone());
        await held;
        return done;
      }),
    );
    return answer;
  }
  const lab = () => dnsState().zones.find((z) => z.id === DNS_IDS.zone.lab);
  const confirm = async () => {
    fireEvent.click(within(await screen.findByTestId("dialog-zone-delete")).getByTestId("confirm-ok"));
    await waitFor(() => expect(lab()).toBeUndefined());
  };
  const DELETED = "Zone lab.example.test deleted";

  it("is told, and the page is left", async () => {
    const stop = bridgeMockEvents();
    const answer = lateAnswer();
    // No view names this one, so it can be deleted.
    const view = open("", DNS_IDS.zone.lab);
    await loaded(1);
    fireEvent.click(screen.getByTestId("dns-zone-delete"));
    await confirm();
    await waitFor(() => expect(document.querySelector('[data-code="dns.zone.not_found"]')).not.toBeNull());
    answer();
    expect(await toasted("ok")).toBe(DELETED);
    await waitFor(() => expect(view.location()).toBe("/dns"));
    stop();
  });

  it("is told also by a page that drops the zone", async () => {
    const answer = lateAnswer();
    const [zone, setZone] = createSignal(lab());
    const done = vi.fn();
    renderRoute(() => <Show when={zone()}>{(z) => <DeleteZoneDialog zone={z()} onClose={() => undefined} onDone={done} />}</Show>);
    await confirm();
    setZone(undefined);
    answer();
    expect(await toasted("ok")).toBe(DELETED);
    expect(done).toHaveBeenCalledTimes(1);
  });
});

describe("a server without the DNS service", () => {
  it("says the service is not built yet", async () => {
    dnsNotBuilt();
    const view = open();
    expect(await screen.findByTestId("dns-not-built")).toBeTruthy();
    expect(screen.queryByTestId("grid-dns-records")).toBeNull();
    expect(await axeViolations(view.container)).toEqual([]);
  });
});

describe("the flip and the release", () => {
  const LAB = DNS_IDS.zone.lab;

  it("flips a secondary zone to primary with the SOA names and the name servers given", async () => {
    const writes = recordWrites();
    const view = renderRoute(ZonePage, { url: `/dns/zones/${LAB}`, path: "/dns/zones/:id/:tab?" });
    fireEvent.click(await screen.findByTestId("dns-zone-flip"));
    const dialog = await screen.findByTestId("dialog-zone-flip");
    expect(screen.queryByTestId("dns-zone-release")).toBeNull();
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    expect(within(dialog).getByTestId("field-ns").getAttribute("aria-invalid")).toBe("true");
    fireEvent.input(within(dialog).getByTestId("field-ns"), { target: { value: "ns1.lab.example.test" } });
    expect(await axeViolations(view.container)).toEqual([]);
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    await waitFor(() => expect(screen.queryByTestId("dialog-zone-flip")).toBeNull());
    const sent = writes().filter((w) => w.url.includes("/flip"));
    expect(sent).toHaveLength(1);
    expect(sent[0]?.body).toMatchObject({ to: "primary", ns: ["ns1.lab.example.test"] });
    expect(dnsState().zones.find((z) => z.id === LAB)?.kind).toBe("primary");
    await waitFor(() => expect(screen.queryByTestId("dns-zone-flip")).toBeNull());
  });

  it("offers neither on a primary zone without frozen names", async () => {
    open();
    await loaded();
    expect(screen.queryByTestId("dns-zone-flip")).toBeNull();
    expect(screen.queryByTestId("dns-zone-release")).toBeNull();
  });

  it("lists the frozen names of a primary zone and deletes them when asked", async () => {
    const frozen = setOf("www.example.test", "A");
    if (frozen) frozen.origin = "transfer";
    const zone = dnsState().zones.find((z) => z.id === ZONE);
    if (zone) zone.origins = [...zone.origins, { origin: "transfer", rrsets: 1 }];
    const writes = recordWrites();
    open();
    fireEvent.click(await screen.findByTestId("dns-zone-release"));
    const dialog = await screen.findByTestId("dialog-zone-release");
    await waitFor(() => expect(within(dialog).getByTestId("release-names").textContent).toBe("www.example.test"));
    expect(within(dialog).queryByTestId("release-more")).toBeNull();
    fireEvent.click(within(dialog).getByTestId("release-delete"));
    fireEvent.click(within(dialog).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("dialog-zone-release")).toBeNull());
    expect(writes().filter((w) => w.url.includes("/release")).map((w) => w.body)).toEqual([{ dry_run: true }, { delete: true }]);
    expect(setOf("www.example.test", "A")).toBeUndefined();
  });
});

describe("making the open names static", () => {
  const URL = `/api/v1/dns/zones/${ZONE}/make-static`;
  const realm = "CORP.EXAMPLE.TEST";
  const page = (url = `/dns/zones/${ZONE}`) => renderRoute(ZonePage, { url, path: "/dns/zones/:id/:tab?" });
  const calls = (writes: ReturnType<typeof recordWrites>) => writes().filter((w) => w.url.includes("/make-static")).map((w) => w.body);
  const text = (testid: string) => screen.getByTestId(testid).textContent;

  /** Gives records of the zone another origin, with the counts that the page reads. */
  function given(origins: Record<string, "ad" | "dynamic">, kerberos = false) {
    for (const [key, origin] of Object.entries(origins)) {
      const [name = "", type = ""] = key.split("/");
      const set = setOf(`${name}.example.test`, type);
      if (!set) throw new Error(`no ${key}`);
      set.origin = origin;
    }
    const zone = dnsState().zones.find((z) => z.id === ZONE);
    if (!zone) throw new Error("no zone");
    const counts = new Map<string, number>();
    for (const set of sets()) counts.set(set.origin, (counts.get(set.origin) ?? 0) + 1);
    zone.origins = [...counts].map(([origin, rrsets]) => ({ origin, rrsets })) as typeof zone.origins;
    if (kerberos) zone.update = { ...zone.update, kerberos: { realms: [realm], privileged: [], owner_hold_days: 14 } } as typeof zone.update;
  }

  const dialog = async () => {
    const el = await screen.findByTestId("dialog-make-static");
    await waitFor(() => expect(within(el).getByTestId("make-static-count")).toBeTruthy());
    return within(el);
  };

  it("lists the open names, says what follows, and approves exactly that list", async () => {
    given({ "www/A": "ad", "ns1/A": "ad" });
    const writes = recordWrites();
    const view = page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const d = await dialog();
    expect(d.getAllByTestId("make-static-row").map((r) => r.dataset.key)).toEqual(["default/ns1.example.test/A", "default/www.example.test/A"]);
    expect(d.getAllByTestId("make-static-row")[1]?.textContent).toContain("192.0.2.80, 192.0.2.81");
    expect(text("make-static-count")).toBe("2 record sets change: 2 become static, 0 go to the owner of their name.");
    expect(text("make-static-refused")).toBe(
      "In a zone that takes secure updates with the Windows ownership rules, a computer is refused at a static name, its own too. That includes names that you approved in a Windows import (none of these record sets) and names that you released from their owner. Let those computers register first. In every other zone, whoever the access lists allow can still change a static name. An update without a signature or signed with a key, when they allow it, can do so in any zone.",
    );
    expect(text("make-static-left")).toBe("No dynamic record set stays open at a name without an owner.");
    expect(d.queryByTestId("make-static-dynamic")).toBeNull();
    expect(await axeViolations(view.container)).toEqual([]);
    fireEvent.click(d.getByTestId("confirm-ok"));
    expect((await screen.findByTestId("make-static-written")).textContent).toContain("2 record sets of example.test are static now.");
    const sent = calls(writes) as { approve?: string }[];
    expect(sent).toEqual([{ dry_run: true, dynamic: false }, { dynamic: false, approve: expect.stringMatching(/^[0-9a-f]{64}$/) }]);
    expect(setOf("www.example.test", "A")?.origin).toBe("manual");
    await waitFor(() => expect(screen.queryByTestId("dns-zone-make-static")).toBeNull());
    fireEvent.click(d.getByTestId("confirm-cancel"));
    expect(screen.queryByTestId("dialog-make-static")).toBeNull();
  });

  // Records, releases and this act do not move the zone's revision: the answer of a save has the same one
  // as every later read.
  it("comes and goes with the records after the settings were saved on the page", async () => {
    onTestFinished(bridgeMockEvents());
    page(`/dns/zones/${ZONE}/settings`);
    const form = await screen.findByTestId("zone-settings");
    await waitFor(() => expect((within(form).getByTestId("field-name_servers") as HTMLInputElement).value).not.toBe(""));
    fireEvent.input(within(form).getByTestId("field-description"), { target: { value: "Home" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    await screen.findByText("Settings of example.test saved");
    const header = () => screen.getByTestId("zone-header-serial").dataset.key;
    const zone = () => dnsState().zones.find((z) => z.id === ZONE);
    await waitFor(() => expect(header()).toBe(String(zone()?.soa_serial)));
    expect(screen.queryByTestId("dns-zone-make-static")).toBeNull();
    const saved = zone()?.revision;
    const write = (address: string) =>
      api.post("/api/v1/dns/zones/{id}/records/batch", { path: { id: ZONE }, body: { changes: [{ op: "add", name: "mail.example.test", type: "A", records: [a(address)] }] } });

    given({ "www/A": "ad" });
    await write("192.0.2.91");
    await screen.findByTestId("dns-zone-make-static");
    await waitFor(() => expect(header()).toBe(String(zone()?.soa_serial)));

    another({ origin: "manual" });
    await write("192.0.2.92");
    await waitFor(() => expect(screen.queryByTestId("dns-zone-make-static")).toBeNull());
    await waitFor(() => expect(header()).toBe(String(zone()?.soa_serial)));
    expect(zone()?.revision).toBe(saved);
  });

  it("offers the act at dynamic records alone only in a zone that keeps owners", async () => {
    given({ "www/A": "dynamic" });
    page();
    await loaded();
    expect(screen.queryByTestId("dns-zone-make-static")).toBeNull();
  });

  it("closes dynamic records only with the box, and says before and after what stays open", async () => {
    given({ "www/A": "dynamic", "ns1/A": "ad" }, true);
    const www = setOf("www.example.test", "A");
    if (www) sets().push({ ...www, name: "phone.example.test" }, { ...www, name: "phone.example.test", type: "DHCID" });
    const writes = recordWrites();
    page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const d = await dialog();
    expect(text("make-static-left")).toBe("3 dynamic record sets stay open at names without an owner.");
    const box = d.getByTestId("make-static-dynamic") as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(document.getElementById(box.getAttribute("aria-describedby") ?? "")?.textContent).toBe(
      "Any computer account can take such a name when the zone takes secure updates. The records come from a zone that was flipped to primary more than once, from updates without a signature or signed with a key, from a DHCP server in DnsUpdateProxy, or from updates while the zone had no ownership rules. With the Windows ownership rules, a DHCP server that signs with its Windows account is refused at the names that this closes. One that signs with a key, or does not sign, is not refused: it writes its names again, and then they are open again. A name with a DHCID record is never closed.",
    );
    fireEvent.click(box);
    await waitFor(() => expect(d.getAllByTestId("make-static-row").map((r) => r.dataset.key)).toEqual(["default/ns1.example.test/A", "default/www.example.test/A"]));
    expect(text("make-static-left")).toBe("2 dynamic record sets stay open at names without an owner.");
    fireEvent.click(d.getByTestId("confirm-ok"));
    await screen.findByTestId("make-static-written");
    expect(text("make-static-left")).toBe("2 dynamic record sets stay open at names without an owner.");
    expect(calls(writes)).toMatchObject([{ dynamic: false }, { dry_run: true, dynamic: true }, { dynamic: true }]);
    // The button stays, since dynamic records stand in a zone that keeps owners.
    expect(screen.getByTestId("dns-zone-make-static")).toBeTruthy();
  });

  it("says that the list is empty and not the zone while dynamic records stay open", async () => {
    given({ "www/A": "dynamic", "ns1/A": "dynamic" }, true);
    page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const d = await dialog();
    expect((d.getByTestId("make-static-dynamic") as HTMLInputElement).checked).toBe(false);
    expect(text("make-static-count")).toBe("This list is empty.");
    expect(text("make-static-left")).toBe("2 dynamic record sets stay open at names without an owner.");
    expect((d.getByTestId("confirm-ok") as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows the owner that gets a record set", async () => {
    given({ "www/A": "ad" }, true);
    dnsState().owners.set(ZONE, [{ scope: "default", name: "www.example.test", principal: `WWW$@${realm}`, since: "2026-10-01T08:00:00Z", how: "claimed", revision: 1 }]);
    page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const d = await dialog();
    expect(d.getByTestId("make-static-row").textContent).toContain(`Owned by WWW$@${realm}`);
    fireEvent.click(d.getByTestId("confirm-ok"));
    expect((await screen.findByTestId("make-static-written")).textContent).toContain("1 record set went to the owner of its name.");
    expect(setOf("www.example.test", "A")?.origin).toBe("dynamic");
  });

  it("does not write a list that changed: it shows the new one with the changes first and marked", async () => {
    given({ "www/A": "ad", "ns1/A": "ad", "nas/A": "ad" });
    page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const d = await dialog();
    const www = setOf("www.example.test", "A");
    if (www) www.records = [{ type: "A", address: "192.0.2.66" }];
    const nas = setOf("nas.example.test", "A");
    if (nas) nas.origin = "manual";
    fireEvent.click(d.getByTestId("confirm-ok"));
    expect((await screen.findByTestId("make-static-changed")).textContent).toContain("nothing was written");
    await waitFor(() => expect(text("make-static-gone")).toBe("No longer in the list: nas A."));
    const marked = d.getAllByTestId("make-static-row").map((r) => [r.dataset.key, r.dataset.new]);
    expect(marked).toEqual([
      ["default/www.example.test/A", "true"],
      ["default/ns1.example.test/A", undefined],
    ]);
    expect(www?.origin).toBe("ad");
    fireEvent.click(d.getByTestId("confirm-ok"));
    await screen.findByTestId("make-static-written");
    expect(www?.origin).toBe("manual");
  });

  it("confirms nothing without a list, and shows why there is none", async () => {
    given({ "www/A": "ad" });
    server.use(http.post(`*${URL}`, () => HttpResponse.json({ type: "about:blank", title: "Busy", status: 429, code: "dns.zone.flip.busy", detail: "a flip runs" }, { status: 429, headers: { "content-type": "application/problem+json" } })));
    page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const el = within(await screen.findByTestId("dialog-make-static"));
    expect((await el.findByTestId("error-notice")).dataset.code).toBe("dns.zone.flip.busy");
    expect((el.getByTestId("confirm-ok") as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows a long list whole before it can be confirmed, and goes on with the next one", async () => {
    given({ "www/A": "ad" });
    const base = setOf("www.example.test", "A");
    const many = Array.from({ length: 1001 }, (_, i) => ({ ...base, name: `h${i}.example.test`, principal: `H${i}$@${realm}` }));
    const report = { zone: ZONE, rrsets: 1001, to_owner: 0, imported: 4, left: 0, more: 7, digest: "aa".repeat(32), sets: many };
    server.use(http.post(`*${URL}`, async ({ request }) => HttpResponse.json({ ...report, dry_run: ((await request.json()) as { dry_run?: boolean }).dry_run === true })));
    page();
    fireEvent.click(await screen.findByTestId("dns-zone-make-static"));
    const d = await dialog();
    expect(d.getAllByTestId("make-static-row")).toHaveLength(1000);
    expect(d.getAllByTestId("make-static-row")[0]?.textContent).toContain(`H0$@${realm}`);
    expect(text("make-static-refused")).toContain("(4 of these record sets)");
    expect(text("make-static-more")).toContain("7 more record sets are open");
    const ok = () => d.getByTestId("confirm-ok") as HTMLButtonElement;
    expect(ok().disabled).toBe(true);
    fireEvent.click(d.getByTestId("make-static-all"));
    expect(d.getAllByTestId("make-static-row")).toHaveLength(1001);
    expect(ok().disabled).toBe(false);
    fireEvent.click(ok());
    expect((await screen.findByTestId("make-static-written")).textContent).toContain("7 more record sets are open");
    fireEvent.click(d.getByTestId("make-static-next"));
    await waitFor(() => expect(d.getAllByTestId("make-static-row")).toHaveLength(1000));
  });

  it("opens with the dialog from the finding, for a person who may write", async () => {
    given({ "www/A": "ad" });
    page(`/dns/zones/${ZONE}?act=make-static`);
    const d = await dialog();
    fireEvent.click(d.getByTestId("confirm-cancel"));
    await waitFor(() => expect(screen.queryByTestId("dialog-make-static")).toBeNull());
  });

  it("offers nothing to a reader", async () => {
    given({ "www/A": "ad" });
    await signInWithRoles(["viewer"]);
    page(`/dns/zones/${ZONE}?act=make-static`);
    await loaded();
    expect(screen.queryByTestId("dns-zone-make-static")).toBeNull();
    expect(screen.queryByTestId("dialog-make-static")).toBeNull();
  });
});
