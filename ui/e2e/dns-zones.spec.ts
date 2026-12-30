// WP4.5: the zones and records of the DNS area. Create a zone, add records, change records in a
// batch with the dry run and its diff before apply, take over an RRset that IPAM keeps, edit the
// SOA and NS on the settings tab, delete the zone; a viewer; Swedish; and what the pages show
// against the real server while it answers the DNS routes with 501 (until WP4.2 lands).
// WP6.2 adds the dynamic update section of the settings tab.
//
// EVERY SCENARIO BUT THE LAST AND THE THREE THAT SAY "real zone routes" FAKES THE DNS ROUTES
// (support/dns-mock.ts, which says why): the views are proven against the declared contract with
// the mock service; the rest of the API (setup, sign-in, the shell, events) is the real server.

import type { Locator, Page } from "@playwright/test";
import { signInAsViewer } from "./support/accounts";
import { FakeDns } from "./support/dns-mock";
import { expect, test } from "./support/fixtures";
import { expectRendered } from "./support/i18n";
import { gridRow, withKey } from "./support/ui";

const record = (page: Page, key: string): Locator => gridRow(page, "dns-records", key);

/** Adds an RRset: `data` is the text of its records, or for a type with fields of its own their texts by name. */
async function addRrset(page: Page, name: string, type: string, data: string | Record<string, string>): Promise<void> {
  await page.getByTestId("dns-rrset-add").click();
  const dialog = page.getByTestId("dialog-rrset-form");
  await dialog.getByTestId("field-name").fill(name);
  await dialog.getByTestId("field-type").selectOption(type);
  for (const [field, text] of Object.entries(typeof data === "string" ? { data } : data)) await dialog.getByTestId(`field-${field}`).fill(text);
  await dialog.getByTestId("form-submit").click();
  await expect(dialog).toHaveCount(0);
}

async function editCell(page: Page, key: string, col: string, value: string): Promise<void> {
  await record(page, key).locator(`[data-col="${col}"]`).dblclick();
  const editor = page.getByTestId("cell-editor");
  await editor.fill(value);
  await editor.press("Enter");
  await expect(editor).toHaveCount(0);
}

test("creates a zone, adds records, changes them in a batch with the diff and deletes the zone", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  await page.goto("/dns");
  await expect(page.getByTestId("grid-dns-zones").getByTestId("row")).toHaveCount(4);
  await expect(gridRow(page, "dns-zones", "lab.example.test").getByTestId("zone-not-served")).toBeVisible();

  // Create: the SOA names follow the zone name.
  await page.getByTestId("dns-zone-create").click();
  const form = page.getByTestId("dialog-zone-form");
  await form.getByTestId("field-name").fill("home.example.test");
  await expect(form.getByTestId("field-soa.mname")).toHaveValue("ns1.home.example.test");
  await form.getByTestId("form-submit").click();
  await expect(page.getByTestId("page-dns-zone")).toBeVisible();
  await expect(page.getByTestId("zone-name")).toHaveText("home.example.test");
  await expect(page.getByTestId("grid-dns-records").getByTestId("row")).toHaveCount(2);

  // Add records, one RRset at a time: each is written at once.
  await addRrset(page, "printer", "A", "192.0.2.30\n192.0.2.31");
  await expect(record(page, "printer/A/1")).toBeVisible();
  await addRrset(page, "www", "CNAME", "printer");
  await expect(record(page, "www/CNAME/0").locator('[data-col="data"]')).toHaveText("printer.home.example.test");
  const written = fake.sent.filter((s) => s.path.endsWith("/records/batch"));
  expect(written.map((s) => s.query)).toEqual(["", ""]);

  // A batch: nothing is sent until Review, which sends a dry run and shows the diff.
  await page.getByTestId("dns-batch-toggle").check();
  await editCell(page, "printer/A/0", "ttl", "600");
  await addRrset(page, "mail", "A", "192.0.2.25");
  await record(page, "www/CNAME/0").getByRole("button", { name: /Actions for/ }).click();
  await page.getByTestId("row-menu").getByTestId("menu-item").and(page.locator('[data-key="delete"]')).click();
  await page.getByTestId("dialog-rrset-delete").getByTestId("confirm-ok").click();
  await expect(page.getByTestId("dns-batch")).toHaveAttribute("data-count", "3");
  expect(fake.sent.filter((s) => s.path.endsWith("/records/batch"))).toHaveLength(2);
  await page.getByTestId("dns-batch-review").click();
  const diff = page.getByTestId("dialog-batch-diff");
  await expect(diff.getByTestId("plan-summary")).toHaveAttribute("data-count", "3");
  await expect(diff.getByTestId("plan-change")).toHaveCount(3);
  await expect(diff.locator('[data-testid="plan-change"][data-key="mail.home.example.test/A"]')).toHaveAttribute("data-kind", "add");
  await expect(diff.locator('[data-testid="plan-change"][data-key="printer.home.example.test/A"]')).toHaveAttribute("data-kind", "change");
  await expect(diff.locator('[data-testid="plan-change"][data-key="www.home.example.test/CNAME"]')).toHaveAttribute("data-kind", "delete");
  const serial = fake.zone("home.example.test")?.soa_serial;
  expect(fake.sent.at(-1)?.query).toBe("dry_run=true");
  await diff.getByTestId("plan-confirm").click();
  await expect(diff).toHaveCount(0);
  await expect(page.getByTestId("dns-batch")).toHaveAttribute("data-count", "0");
  await expect(record(page, "mail/A/0")).toBeVisible();
  await expect(record(page, "www/CNAME/0")).toHaveCount(0);
  await expect(record(page, "printer/A/0").locator('[data-col="ttl"]')).toHaveText("600");
  expect(fake.zone("home.example.test")?.soa_serial).toBeGreaterThan(serial ?? 0);
  expect(fake.sent.at(-1)?.query).toBe("");
  expect((fake.sent.at(-1)?.body as { changes: unknown[] }).changes).toHaveLength(3);

  // Delete the zone from its page.
  await page.getByTestId("dns-zone-delete").click();
  await page.getByTestId("dialog-zone-delete").getByTestId("confirm-ok").click();
  await expect(page.getByTestId("page-dns")).toBeVisible();
  await expect(page.getByTestId("grid-dns-zones").getByTestId("row")).toHaveCount(4);
  expect(fake.zone("home.example.test")).toBeUndefined();
});

test("adds the DS of a child zone, changes it in place and shows the refusal at the apex", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}`);
  // The digest as other servers print it: upper case, with a space.
  await addRrset(page, "lab", "DS", { key_tag: "12345", algorithm: "13", digest_type: "2", digest: `${"AB".repeat(28)} ${"CD".repeat(4)}` });
  const digest = "ab".repeat(28) + "cd".repeat(4);
  const data = record(page, "lab/DS/0").locator('[data-col="data"]');
  await expect(data).toHaveText(`12345 13 2 ${digest}`);
  expect(fake.sent.at(-1)?.body).toMatchObject({
    changes: [{ op: "add", name: "lab.example.test", type: "DS", records: [{ type: "DS", key_tag: 12345, algorithm: 13, digest_type: 2, digest }] }],
  });
  await editCell(page, "lab/DS/0", "data", `12346 13 2 ${digest}`);
  await expect(data).toHaveText(`12346 13 2 ${digest}`);

  await page.getByTestId("dns-rrset-add").click();
  const dialog = page.getByTestId("dialog-rrset-form");
  await dialog.getByTestId("field-type").selectOption("DS");
  // The line as the DNSSEC tab copies it fills the fields, the name too.
  await dialog.getByTestId("field-key_tag").evaluate((el, text) => {
    const clipboardData = new DataTransfer();
    clipboardData.setData("text", text);
    el.dispatchEvent(new ClipboardEvent("paste", { clipboardData, bubbles: true, cancelable: true }));
  }, `lab.example.test. IN DS 12345 13 2 ${digest}`);
  await expect(dialog.getByTestId("field-digest")).toHaveValue(digest);
  await expect(dialog.getByTestId("field-name")).toHaveValue("lab.example.test.");
  await dialog.getByTestId("field-name").fill("@");
  await dialog.getByTestId("form-submit").click();
  await expect(dialog.getByTestId("field-error")).toHaveAttribute("data-field", "name");
  await expect(dialog.getByTestId("field-name")).toBeFocused();
});

// No fake: the server's own rules for these records and for the update policy are the point here.
test("adds a DS, TLSA and HTTPS from their fields and switches DHCP names for a zone (real zone routes)", async ({ page, api, signedIn }) => {
  void signedIn;
  const { id } = await api.post<{ id: string }>("/dns/zones", {
    name: "example.test",
    kind: "primary",
    serial: "counter",
    soa: { mname: "ns1.example.test", rname: "hostmaster.example.test" },
    name_servers: ["ns1.example.test"],
  });
  const stored = async (type: string) => (await api.get<{ items: { ttl: number; records: object[] }[] }>(`/dns/zones/${id}/records`, { type })).items.map(({ ttl, records }) => ({ ttl, records }));
  await page.goto(`/dns/zones/${id}`);
  const digest = "ab".repeat(32);
  const ds = { key_tag: "12345", algorithm: "13", digest_type: "2", digest };
  await addRrset(page, "lab", "DS", ds);
  await addRrset(page, "_25._tcp.mail", "TLSA", { usage: "3", selector: "1", matching_type: "1", data: digest });
  await expect(record(page, "_25._tcp.mail/TLSA/0").locator('[data-col="data"]')).toHaveText(`3 1 1 ${digest}`);
  await addRrset(page, "shop", "HTTPS", { priority: "1", target: ".", params: "port=8443 alpn=h2,h3" });
  await addRrset(page, "shop", "HTTPS", { priority: "2", target: "www", params: "" });
  await editCell(page, "shop/HTTPS/0", "ttl", "600");
  await editCell(page, "shop/HTTPS/0", "data", "1 . alpn=h3");
  await expect(record(page, "shop/HTTPS/0").locator('[data-col="data"]')).toHaveText("1 . alpn=h3");
  expect(await stored("DS")).toEqual([{ ttl: 3600, records: [{ type: "DS", key_tag: 12345, algorithm: 13, digest_type: 2, digest }] }]);
  expect(await stored("HTTPS")).toEqual([
    { ttl: 600, records: [{ type: "HTTPS", priority: 2, target: "www.example.test", params: [] }, { type: "HTTPS", priority: 1, target: ".", params: [{ key: 1, value: "026833" }] }] },
  ]);

  // The zone itself is no place for a DS, and the dialog says so at the name.
  await page.getByTestId("dns-rrset-add").click();
  const dialog = page.getByTestId("dialog-rrset-form");
  await dialog.getByTestId("field-type").selectOption("DS");
  for (const [field, text] of Object.entries({ name: "@", ...ds })) await dialog.getByTestId(`field-${field}`).fill(text);
  await dialog.getByTestId("form-submit").click();
  await expect(dialog.getByTestId("field-error")).toHaveAttribute("data-field", "name");

  // The e2e server runs Lab, whose zones take the names of DHCP clients until one says no.
  const policy = async () => (await api.get<{ update?: object }>(`/dns/zones/${id}`)).update;
  await page.goto(`/dns/zones/${id}/settings`);
  const form = page.getByTestId("zone-settings");
  await expect(form.getByTestId("field-name_servers")).toHaveValue("ns1.example.test");
  await form.getByTestId("field-update.protected_labels").fill("proxy");
  await form.getByTestId("form-submit").click();
  await expect.poll(policy).toEqual({ allowed: [], require_tsig: true, may_replace_ipam: false, protected_labels: ["proxy"] });
  await expect(form.getByTestId("form-submit")).toBeEnabled();
  await expect(form.getByTestId("field-update.dhcp")).toBeChecked();
  await form.getByTestId("field-update.dhcp").uncheck();
  await form.getByTestId("form-submit").click();
  await expect.poll(policy).toEqual({ allowed: [], require_tsig: true, may_replace_ipam: false, protected_labels: ["proxy"], dhcp: false });
});

test("keeps an RRset of IPAM read-only until it is taken over", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}`);
  const nas = record(page, "nas/A/0");
  await expect(nas.getByTestId("rrset-origin")).toHaveAttribute("data-kind", "ipam");
  await nas.locator('[data-col="data"]').dblclick();
  await expect(page.getByTestId("cell-editor")).toHaveCount(0);
  await nas.getByRole("button", { name: /Actions for/ }).click();
  await page.getByTestId("row-menu").locator('[data-key="takeover"]').click();
  await page.getByTestId("dialog-take-over").getByTestId("confirm-ok").click();
  await expect(nas.getByTestId("rrset-taken-over")).toBeVisible();
  await editCell(page, "nas/A/0", "data", "192.0.2.111");
  await expect(nas.getByTestId("rrset-origin")).toHaveAttribute("data-kind", "manual");
  const nasSet = { name: "nas.example.test", type: "A", take_over: true };
  expect(fake.sent.at(-1)?.body).toMatchObject({ changes: [{ ...nasSet, op: "add", records: [{ type: "A", address: "192.0.2.111" }] }, { ...nasSet, op: "remove" }] });
});

// No fake: the order of the changes, the TTL and the spelling of an address are the real server's.
test("loses no record to edits in place, in a batch and on a page older than the server (real zone routes)", async ({ page, api, signedIn }) => {
  void signedIn;
  const zone = await api.post<{ id: string }>("/dns/zones", {
    name: "example.test",
    kind: "primary",
    serial: "counter",
    soa: { mname: "ns1.example.test", rname: "hostmaster.example.test" },
    name_servers: ["ns1.example.test"],
  });
  // What another administrator writes.
  const change = (op: string, type: string, ttl: number, ...records: object[]) =>
    api.post(`/dns/zones/${zone.id}/records/batch`, { changes: [{ op, name: "www.example.test", type, ttl, records: records.map((r) => ({ type, ...r })) }] });
  const add = (type: string, ...addresses: string[]) => change("add", type, 120, ...addresses.map((address) => ({ address })));
  const stored = async (type: string) => {
    const list = await api.get<{ items: { ttl: number; records: { address?: string; host?: string; strings?: string[] }[] }[] }>(`/dns/zones/${zone.id}/records`, { type });
    return list.items.map((s) => [s.ttl, ...s.records.map((r) => r.address ?? r.host ?? (r.strings ?? []).map((part) => part.length).join("+")).sort()]);
  };
  await add("A", "192.0.2.80", "192.0.2.81");
  await add("AAAA", "2001:db8::10");
  await page.goto(`/dns/zones/${zone.id}`);
  const data = (key: string) => record(page, key).locator('[data-col="data"]');

  // The first row takes the value that the second gives up, the TTL changes between them.
  await page.getByTestId("dns-batch-toggle").check();
  await editCell(page, "www/A/0", "data", "192.0.2.81");
  await editCell(page, "www/A/0", "ttl", "600");
  await editCell(page, "www/A/1", "data", "192.0.2.82");
  await expect(page.getByTestId("dns-batch")).toHaveAttribute("data-count", "3");
  const applyBatch = async () => {
    await page.getByTestId("dns-batch-review").click();
    await page.getByTestId("dialog-batch-diff").getByTestId("plan-confirm").click();
    await expect(page.getByTestId("dialog-batch-diff")).toHaveCount(0);
  };
  await applyBatch();
  expect(await stored("A")).toEqual([[600, "192.0.2.81", "192.0.2.82"]]);

  // While a batch waits, another administrator deletes the record that a TTL edit would name and
  // changes the TTL of a set of one: the record stays away and that TTL stays.
  await editCell(page, "www/A/0", "ttl", "900");
  await editCell(page, "www/AAAA/0", "data", "2001:db8::11");
  await change("remove", "A", 600, { address: "192.0.2.81" });
  await change("add", "AAAA", 60, { address: "2001:db8::10" });
  await applyBatch();
  expect(await stored("A")).toEqual([[900, "192.0.2.82"]]);
  expect(await stored("AAAA")).toEqual([[60, "2001:db8::11"]]);
  await page.getByTestId("dns-batch-toggle").uncheck();
  await change("set", "A", 600, { address: "192.0.2.81" }, { address: "192.0.2.82" });

  // The only record of its RRset: the same address in another spelling, and the NS of the apex.
  await expect(data("www/AAAA/0")).toHaveText("2001:db8::11");
  await editCell(page, "www/AAAA/0", "data", "2001:DB8:0:0::11");
  expect(await stored("AAAA")).toEqual([[60, "2001:db8::11"]]);
  // A long text pasted as one string is the record the server has cut; a short one cut anew is another.
  await change("add", "TXT", 60, { strings: ["k".repeat(300)] });
  await page.reload();
  await expect(data("www/TXT/0")).toHaveText(`"${"k".repeat(255)}" "${"k".repeat(45)}"`);
  await editCell(page, "www/TXT/0", "data", "k".repeat(300));
  expect(await stored("TXT")).toEqual([[60, "255+45"]]);
  await editCell(page, "www/TXT/0", "data", '"ab" "c"');
  await expect(data("www/TXT/0")).toHaveText('"ab" "c"');
  await editCell(page, "www/TXT/0", "data", "abc");
  expect(await stored("TXT")).toEqual([[60, "3"]]);
  await editCell(page, "@/NS/0", "data", "ns2");
  await expect(data("@/NS/0")).toHaveText("ns2.example.test");

  // An edited record keeps its place on the page, and the next keys are for that record.
  await expect(data("www/A/1")).toHaveText("192.0.2.82");
  await data("www/A/0").click();
  for (const address of ["192.0.2.84", "192.0.2.81"]) {
    await page.keyboard.press("Enter");
    await page.getByTestId("cell-editor").fill(address);
    await page.keyboard.press("Enter");
    await expect(data("www/A/0")).toHaveText(address);
    await expect(data("www/A/1")).toHaveText("192.0.2.82");
    await expect(page.getByTestId("cell-editor")).toHaveCount(0);
  }
  expect(await stored("A")).toEqual([[600, "192.0.2.81", "192.0.2.82"]]);

  // Esc gives the keys back to the grid, though the browser sends a blur to the field that it takes away.
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("cell-editor")).toHaveValue("192.0.2.81");
  await page.keyboard.press("Escape");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("cell-editor")).toHaveValue("192.0.2.82");
  await page.keyboard.press("Escape");

  // Another administrator adds a record while the page keeps the list it has. The save names the revision that the
  // page shows, so the server refuses it; Esc shows the new list, where the same value is saved.
  await add("A", "192.0.2.90");
  await data("www/A/0").dblclick();
  const editor = page.getByTestId("cell-editor");
  await editor.fill("192.0.2.83");
  await editor.press("Enter");
  await expect(withKey(page, "toast", "bad")).toBeVisible();
  await expect(editor).toHaveValue("192.0.2.83");
  expect(await stored("A")).toEqual([[120, "192.0.2.81", "192.0.2.82", "192.0.2.90"]]);
  await editor.press("Escape");
  await expect(data("www/A/2")).toHaveText("192.0.2.90");
  await editCell(page, "www/A/0", "data", "192.0.2.83");
  expect(await stored("A")).toEqual([[120, "192.0.2.82", "192.0.2.83", "192.0.2.90"]]);
});

test("a field that was scrolled out of view comes back whole below the header when the person types on", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  const sets = fake.rrsets("example.test");
  const mail = sets.find((s) => s.name === "mail.example.test");
  if (!mail) throw new Error("the fake has no mail.example.test");
  for (let i = 0; i < 300; i += 1) sets.push({ ...mail, name: `h${String(i).padStart(3, "0")}.example.test` });
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}`);
  await record(page, "h001/A/0").locator('[data-col="data"]').dblclick();
  const editor = page.getByTestId("cell-editor");
  await editor.fill("192.0.2.7");
  await page.mouse.wheel(0, 3000);
  await expect(editor).not.toBeInViewport();
  await page.keyboard.type("7");
  await expect(editor).toHaveValue("192.0.2.77");
  await expect(editor).toBeInViewport({ ratio: 1 });
  const header = await page.getByTestId("grid-dns-records").locator("thead th").first().boundingBox();
  const field = await editor.boundingBox();
  expect(field?.y).toBeGreaterThanOrEqual((header?.y ?? Infinity) + (header?.height ?? 0));
});

test("edits the SOA values and the name servers on the settings tab", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}/settings`);
  const form = page.getByTestId("zone-settings");
  await expect(form.getByTestId("field-name_servers")).toHaveValue("ns1.example.test");
  await form.getByTestId("field-soa.refresh").fill("7200");
  await form.getByTestId("field-name_servers").fill("ns1, ns2.example.test");
  await form.getByTestId("form-submit").click();
  await expect(page.getByTestId("toast").first()).toBeVisible();
  expect(fake.zone("example.test")?.soa.refresh).toBe(7200);
  expect(fake.rrsets("example.test").find((s) => s.type === "NS")?.records).toEqual([
    { type: "NS", host: "ns1.example.test" },
    { type: "NS", host: "ns2.example.test" },
  ]);
  await page.getByTestId("zone-tab-history").click();
  await expect(page.getByTestId("zone-serial")).toHaveText(String(fake.zone("example.test")?.soa_serial));
});

// No fake: what the server answers to a stale set of name servers, and that a write of records does not
// move the zone's revision, are the point here.
test("puts back no name server that somebody removed, and follows the serial after a save (real zone routes)", async ({ page, api, signedIn }) => {
  void signedIn;
  const { id } = await api.post<{ id: string }>("/dns/zones", {
    name: "example.test",
    kind: "primary",
    serial: "counter",
    soa: { mname: "ns1.example.test", rname: "hostmaster.example.test" },
    name_servers: ["ns1.example.test", "false.example.test"],
  });
  const write = (name: string, type: string, ...records: object[]) =>
    api.post<{ serial: number }>(`/dns/zones/${id}/records/batch`, { changes: [{ op: "set", name, type, ttl: 300, records: records.map((r) => ({ type, ...r })) }] });
  const hosts = async () => {
    const list = await api.get<{ items: { records: { host: string }[] }[] }>(`/dns/zones/${id}/records`, { type: "NS" });
    return list.items.flatMap((s) => s.records.map((r) => r.host)).sort();
  };
  await page.goto(`/dns/zones/${id}/settings`);
  const form = page.getByTestId("zone-settings");
  const servers = form.getByTestId("field-name_servers");
  await expect(servers).toHaveValue(/false\.example\.test/);
  await write("example.test", "NS", { host: "ns1.example.test" });
  await servers.fill("ns1, false, ns3");
  await form.getByTestId("field-description").fill("Home");
  await form.getByTestId("form-submit").click();
  await expect(form.getByTestId("error-notice")).toHaveAttribute("data-code", "dns.record.changed.name_servers");
  expect(await hosts()).toEqual(["ns1.example.test"]);
  expect((await api.get<{ description: string }>(`/dns/zones/${id}`)).description).toBe("Home");

  // Load the page again, as the message says; then two saves of the name servers in a row.
  await page.reload();
  await expect(servers).toHaveValue("ns1.example.test");
  await servers.fill("ns1, ns3");
  await form.getByTestId("form-submit").click();
  await expect(servers).toHaveValue("ns1.example.test, ns3.example.test");
  await servers.fill("ns1, ns3, ns4");
  await form.getByTestId("form-submit").click();
  await expect(servers).toHaveValue("ns1.example.test, ns3.example.test, ns4.example.test");
  await expect(form.getByTestId("error-notice")).toHaveCount(0);
  expect(await hosts()).toEqual(["ns1.example.test", "ns3.example.test", "ns4.example.test"]);

  // Records that change after the save move the serial of the header, not the zone's revision.
  await form.getByTestId("field-description").fill("The home zone");
  await form.getByTestId("form-submit").click();
  await expect.poll(async () => (await api.get<{ description: string }>(`/dns/zones/${id}`)).description).toBe("The home zone");
  await expect(form.getByTestId("form-submit")).toBeEnabled();
  const { serial } = await write("www.example.test", "A", { address: "192.0.2.80" });
  await expect(page.getByTestId("zone-header-serial")).toHaveAttribute("data-key", String(serial));
});

// WP6.1: who may transfer the zone and who is notified, saved in the one PATCH of the settings tab.
test("sets an access list and a NOTIFY target on the settings tab and finds them after a reload", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  const internal = fake.state.acls.find((a) => a.name === "internal")?.id ?? "";
  const peers = fake.state.acls.find((a) => a.name === "transfer-peers")?.id ?? "";
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}/settings`);
  const form = page.getByTestId("zone-settings");
  const transfer = form.getByTestId("zone-transfer");
  await expect(form.getByTestId("field-name_servers")).toHaveValue("ns1.example.test");
  await expect(transfer.getByTestId("transfer-allow")).toHaveText(["transfer-peers"]);
  await transfer.getByTestId("field-allow-add").selectOption(internal);
  await expect(transfer.getByTestId("transfer-allow")).toHaveText(["transfer-peers", "internal"]);
  await transfer.getByTestId("transfer-notify-add").click();
  await transfer.getByTestId("field-notify.0.address").fill("192.0.2.54");
  await transfer.getByTestId("field-notify.0.port").fill("5353");
  await transfer.getByTestId("field-notify.0.key").fill("xfr.example.test");
  await form.getByTestId("form-submit").click();
  await expect(page.getByTestId("toast").first()).toBeVisible();
  const patches = fake.sent.filter((s) => s.method === "PATCH");
  expect(patches).toHaveLength(1);
  expect(patches[0]?.body).toMatchObject({
    transfer: { allow: [peers, internal], notify: [{ address: "192.0.2.54", port: 5353, key: "xfr.example.test" }], require_tsig: true, xot: false },
  });
  expect(patches[0]?.body).not.toHaveProperty("catalog");

  await page.reload();
  const again = page.getByTestId("zone-settings").getByTestId("zone-transfer");
  await expect(again.getByTestId("transfer-allow")).toHaveText(["transfer-peers", "internal"]);
  await expect(again.getByTestId("field-notify.0.address")).toHaveValue("192.0.2.54");
  await expect(again.getByTestId("field-notify.0.port")).toHaveValue("5353");
  await expect(again.getByTestId("field-notify.0.key")).toHaveValue("xfr.example.test");
});

// WP6.2: the dynamic update section of a primary zone.
test("sets who may update a zone, with TSIG and the IPAM rule, on the settings tab", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  const internal = fake.state.acls.find((a) => a.name === "internal")?.id ?? "";
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}/settings`);
  const form = page.getByTestId("zone-settings");
  const update = form.getByTestId("zone-update");
  await expect(form.getByTestId("field-name_servers")).toHaveValue("ns1.example.test");
  await expect(update.getByTestId("update-allow-none")).toContainText("nobody may update this zone");
  await expect(update.getByTestId("field-update.require_tsig")).toBeChecked();
  await update.getByTestId("field-update-allow-add").selectOption(internal);
  await expect(update.getByTestId("update-allow")).toHaveText(["internal"]);
  await update.getByTestId("field-update.may_replace_ipam").check();
  await form.getByTestId("form-submit").click();
  await expect(page.getByTestId("toast").first()).toBeVisible();
  const patches = fake.sent.filter((s) => s.method === "PATCH");
  expect(patches).toHaveLength(1);
  expect(patches[0]?.body).toMatchObject({ update: { allowed: [internal], require_tsig: true, may_replace_ipam: true } });
  expect(patches[0]?.body).not.toHaveProperty("transfer");
  await expect(update.getByTestId("update-allow")).toHaveText(["internal"]);
});

// WP13.4: secure updates (Kerberos) on the settings tab, and the owners tab that follows from them.
test("turns on secure updates with the standard groups and finds the owners tab", async ({ page, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  const domain = "S-1-5-21-1000-2000-3000";
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}/owners`);
  await expect(page.getByTestId("owners-off")).toBeVisible();
  await page.getByTestId("zone-tab-settings").click();
  const block = page.getByTestId("zone-settings").getByTestId("zone-kerberos");
  await block.getByTestId("field-update.kerberos.enabled").check();
  await expect(block.getByTestId("kerberos-no-privileged")).toBeVisible();
  await block.getByTestId("field-update.kerberos.realms").fill("corp.example.test");
  await block.getByTestId("field-update.kerberos.domain_sid").fill(domain);
  await block.getByTestId("kerberos-domain-add").click();
  await expect(block.getByTestId("kerberos-privileged")).toHaveCount(3);
  await page.getByTestId("zone-settings").getByTestId("form-submit").click();
  await expect(page.getByTestId("toast").first()).toBeVisible();
  const patch = fake.sent.filter((x) => x.method === "PATCH").at(-1);
  expect(patch?.body).toMatchObject({ update: { kerberos: { realms: ["CORP.EXAMPLE.TEST"], privileged: [`${domain}-512`, `${domain}-516`, `${domain}-519`] } } });
  await page.getByTestId("zone-tab-owners").click();
  await page.getByTestId("owner-assign").click();
  const dialog = page.getByTestId("dialog-owner-assign");
  await dialog.getByTestId("field-name").fill("pc07");
  await dialog.getByTestId("field-principal").fill("PC07$@CORP.EXAMPLE.TEST");
  await dialog.getByTestId("form-submit").click();
  await expect(gridRow(page, "dns-owners", "pc07")).toContainText("PC07$@CORP.EXAMPLE.TEST");
});

test("offers a viewer the zones to read and nothing to change", async ({ page, api, signedIn }) => {
  void signedIn;
  const fake = await FakeDns.install(page);
  await signInAsViewer(api);
  await page.goto(`/dns/zones/${fake.zone("example.test")?.id}`);
  await expect(record(page, "www/A/0")).toBeVisible();
  await expect(page.getByTestId("dns-rrset-add")).toHaveCount(0);
  await expect(page.getByTestId("dns-zone-delete")).toHaveCount(0);
  await expect(page.locator('[data-testid="dns-nav-link"][data-key="keys"]')).toHaveCount(0);
});

test.describe("in Swedish", () => {
  test.use({ locale: "sv-SE" });

  test("renders the zone list, a zone and the create dialog in Swedish", async ({ page, signedIn }, testInfo) => {
    void signedIn;
    const fake = await FakeDns.install(page);
    await page.goto("/dns");
    await expectRendered(page, page.getByTestId("page-dns"), "sv", testInfo, "dns-zones");
    await page.getByTestId("dns-zone-create").click();
    await expectRendered(page, page.getByTestId("dialog-zone-form"), "sv", testInfo, "dns-zone-form");
    await page.keyboard.press("Escape");
    await page.goto(`/dns/zones/${fake.zone("example.test")?.id}`);
    await expect(record(page, "www/A/0")).toBeVisible();
    await expectRendered(page, page.getByTestId("page-dns-zone"), "sv", testInfo, "dns-zone");
  });
});

test("says so against the real server, which answers the DNS routes with 501 until WP4.2 lands", async ({ page, signedIn }) => {
  void signedIn;
  // No fake: the real server answers. The module list still names DNS, or the gate would show
  // the switched-off page instead; once WP4.2 lands this scenario shows the real zone list.
  await page.route(/\/api\/v1\/system\/modules(\?|$)/, async (route) => {
    const response = await route.fetch();
    const body = (await response.json()) as { running?: string[] };
    if (Array.isArray(body.running) && !body.running.includes("dns")) body.running.push("dns");
    await route.fulfill({ response, json: body });
  });
  await page.goto("/dns");
  const page501 = page.getByTestId("page-dns");
  await expect(page501).toBeVisible();
  const notBuilt = page.getByTestId("dns-not-built");
  const grid = page.getByTestId("grid-dns-zones");
  await expect(notBuilt.or(grid)).toBeVisible();
  const answer = (await notBuilt.isVisible()) ? "501" : "served";
  test.info().annotations.push({ type: "dns-api", description: answer });
  if (answer === "501") {
    await expect(page.getByTestId("dns-zone-create")).toHaveCount(0);
    await page.goto("/dns/acls");
    await expect(page.getByTestId("dns-not-built")).toBeVisible();
  }
});
