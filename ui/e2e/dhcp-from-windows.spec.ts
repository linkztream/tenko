// A person moves a network from a Windows DHCP server: the file that a script wrote there is chosen
// on the page Move from Windows, and Prepare makes the network, its pool, the scope that is off and
// its options over the real routes. The browser is closed after each request that writes, and the
// same file, chosen again, ends at the same place. What Tenko has already is named and stays.
// When the scope is switched on, a device behind the relay agent (support/dhcp-client.ts, UDP on
// the loopback) that asks for a lease of seven days gets the file's, and the file's options octet
// for octet.
//
// NO FAKES: the IPAM, DHCP and node routes and the DHCP engine are the real ones. Documentation
// values only: 192.0.2.0/24, 198.51.100.0/24, MAC 00:00:5e:00:53:xx.

import type { Page } from "@playwright/test";
import type { Api, Schemas } from "./support/api";
import { arrangeScope } from "./support/dhcp";
import { freeDhcpPorts, RelayClient, type DhcpPorts } from "./support/dhcp-client";
import { expect, test as base } from "./support/fixtures";
import { expectRendered } from "./support/i18n";
import { prefixByCidr } from "./support/ipam";
import { measureLayout } from "./support/layout";
import { withKey } from "./support/ui";

/** The server runs the role on ports found for this test; a relay agent is bound to the reply port. */
const test = base.extend<{ ports: DhcpPorts; relay: RelayClient }>({
  // eslint-disable-next-line no-empty-pattern -- a Playwright fixture without dependencies
  ports: async ({}, use) => {
    await use(await freeDhcpPorts());
  },
  serverOptions: async ({ ports }, use) => {
    await use({ dhcp: ports });
  },
  relay: async ({ ports }, use) => {
    const relay = await RelayClient.open(ports);
    try {
      await use(relay);
    } finally {
      await relay.close();
    }
  },
});

const LEASE = { default_secs: 28_800, min_secs: 28_800, max_secs: 28_800 };
const FILE = {
  format: "tenko-dhcp-move/1",
  made: "2026-12-31T18:00:00Z",
  network: "192.0.2.0/24",
  name: "Office",
  pool: { first: "192.0.2.200", last: "192.0.2.250" },
  lease_secs: 28_800,
  options: [
    { code: 3, data: "c0000201" },
    { code: 6, data: "c0000235c6336435" },
    { code: 15, data: "6578616d706c652e74657374" },
    { code: 42, data: "c000023c" },
  ],
  left: [{ code: 43, level: "server", reason: "binary" }],
};

async function choose(page: Page, change: Partial<typeof FILE> = {}): Promise<void> {
  await page.goto("/dhcp");
  await page.getByTestId("dhcp-from-windows").click();
  await expect(page.getByTestId("page-dhcp-windows")).toBeVisible();
  const buffer = Buffer.from(`\uFEFF${JSON.stringify({ ...FILE, ...change }, null, 4).replaceAll("\n", "\r\n")}`);
  await page.getByTestId("field-file").setInputFiles({ name: "tenko-prepare.json", mimeType: "application/json", buffer });
}

/** Everything the page makes of a network, and nothing else, as the server holds it. */
async function expectPrepared(api: Api, cidr: string, pool: typeof FILE.pool): Promise<Schemas["Prefix"]> {
  const prefix = (await prefixByCidr(api, cidr))!;
  expect(prefix).toMatchObject({ role: "network", dns_reverse: "off", meta: { description: "Office" } });
  const ranges = await api.get<Schemas["Page_Range"]>(`/prefixes/${prefix.id}/ranges`);
  expect(ranges.items.map(({ first, last, role }) => ({ first, last, role }))).toEqual([{ ...pool, role: "dhcp_pool" }]);
  const scope = await api.get<Schemas["DhcpScopeItem"]>(`/dhcp/scopes/${prefix.id}`);
  expect(scope).toMatchObject({ enabled: false, authoritative: false, ddns: { enabled: false }, lease: LEASE, restricted: false });
  const set = await api.get<Schemas["OptionSetItem"]>(`/dhcp/option-sets/scope:${prefix.id}`);
  expect(set.values.map(({ code, data }) => ({ code, data }))).toEqual(FILE.options);
  return prefix;
}

test("a network is prepared from the file, and a device gets its lease time and its options", async ({ page, api, signedIn, relay }) => {
  void signedIn;
  await choose(page);
  await expect(withKey(page, "windows-main", "3")).toContainText("192.0.2.1");
  await expect(withKey(page, "windows-main", "6")).toContainText("198.51.100.53");
  await expect(page.getByTestId("windows-options")).toContainText("(15): example.test");
  await expect(page.getByTestId("windows-options")).toContainText("(42): 192.0.2.60");
  await expect(page.getByTestId("windows-left")).toContainText("(43)");
  await expect(page.getByTestId("windows-made")).toBeVisible();
  expect((await api.get<Schemas["Page_Prefix"]>("/prefixes")).items).toEqual([]);

  // The field shows its file, and the page lets go of both on the way to another: one of the same name, too.
  const field = page.getByTestId("field-file");
  await expect(field).toHaveValue(/tenko-prepare\.json$/);
  const chooser = page.waitForEvent("filechooser");
  await field.click();
  await chooser;
  await expect(field).toHaveValue("");
  await expect(page.getByTestId("windows-prepare")).toHaveCount(0);

  await choose(page);
  await page.getByTestId("windows-prepare").click();
  await expect(page.getByTestId("windows-prepared")).toBeVisible();
  const prefix = await expectPrepared(api, FILE.network, FILE.pool);

  // A lease time of the pool wins over the scope's, so the open page takes its word back while there is one.
  const { items } = await api.get<Schemas["Page_DhcpPoolItem"]>(`/dhcp/pools?scope=${prefix.id}`);
  const week = { default_secs: 604_800, min_secs: 604_800, max_secs: 604_800 };
  await api.put(`/dhcp/pools/${items[0]!.range}`, { lease: week });
  await expect(page.getByTestId("windows-differences").locator('[data-key="scope"]')).toBeVisible();
  await expect(page.getByTestId("windows-prepared")).toHaveCount(0);
  await api.delete(`/dhcp/pools/${items[0]!.range}`);
  await expect(page.getByTestId("windows-prepared")).toBeVisible();

  // Tenko hears the network and answers nobody, and the open page says so.
  await relay.discover({ mac: "00:00:5e:00:53:01", hostname: "client-a", network: "192.0.2.0" });
  await expect(page.getByTestId("scope-heard").getByTestId("heard-last")).toHaveAttribute("data-relay", "127.0.0.1");
  await expect(page.getByTestId("heard-inactive")).toBeVisible();

  // Switched on, by hand: the page follows, and the device asks for seven days.
  await api.patch(`/dhcp/scopes/${prefix.id}`, { enabled: true });
  await expect(page.getByTestId("windows-serving")).toBeVisible();
  await expect(page.getByTestId("windows-prepared")).toHaveCount(0);
  const ack = await relay.ack({ mac: "00:00:5e:00:53:01", hostname: "client-a", network: "192.0.2.0", leaseSecs: 7 * 86_400, asks: [3, 6, 15, 42, 51] });
  expect(ack.options.get(51)?.readUInt32BE()).toBe(FILE.lease_secs);
  expect(FILE.options.map(({ code }) => ({ code, data: ack.options.get(code)?.toString("hex") }))).toEqual(FILE.options);
});

test("the browser closed after any request, and the same file again, end at the same place", async ({ context, api, signedIn }) => {
  void signedIn;
  // With a forward zone Tenko makes the reverse zone of a new network by itself, unless it is made with the setting off.
  await api.post("/dns/zones", { name: "example.test", kind: "primary", serial: "counter", soa: { mname: "ns1.example.test", rname: "hostmaster.example.test" }, name_servers: ["ns1.example.test"] });
  const zones = async () => (await api.get<{ items: { name: string }[] }>("/dns/zones")).items.map((zone) => zone.name);
  const networks = ["192.0.2.0/26", "192.0.2.64/26", "192.0.2.128/26"];
  for (const [done, network] of networks.entries()) {
    const host = done * 64;
    const change = { network, pool: { first: `192.0.2.${host + 20}`, last: `192.0.2.${host + 40}` } };
    const tab = await context.newPage();
    await choose(tab, change);
    await expect(tab.getByTestId("windows-made")).toBeVisible();
    // The server has made the write; the page never hears of it.
    let writes = 0;
    const closed = tab.waitForEvent("close");
    await tab.route("**/api/v1/**", async (route) => {
      if (route.request().method() === "GET") return route.continue();
      const response = await route.fetch();
      writes += 1;
      return writes > done ? tab.close() : route.fulfill({ response });
    });
    await tab.getByTestId("windows-prepare").click();
    await closed;
    expect(writes).toBe(done + 1);

    const again = await context.newPage();
    await choose(again, change);
    await expect(again.getByTestId("windows-prepare")).toBeVisible();
    await expect(again.getByTestId("windows-differences").locator('[data-key="reverse_off"]')).toHaveCount(0);
    await again.getByTestId("windows-prepare").click();
    await expect(again.getByTestId("windows-prepared")).toBeVisible();
    await expectPrepared(api, network, change.pool);
    await again.close();
  }

  // A network that somebody made without the setting has its zone by then, and the zone stays, as the page
  // says. The run that made it saw the networks above too: none of them got one, not even an empty one.
  const bare = { network: "192.0.2.192/26", pool: { first: "192.0.2.212", last: "192.0.2.232" } };
  await api.post("/prefixes", { cidr: bare.network, description: "Office" });
  await expect.poll(zones).toContain("192/26.2.0.192.in-addr.arpa");
  const tab = await context.newPage();
  await choose(tab, bare);
  await expect(tab.getByTestId("windows-differences").locator('[data-key="reverse_off"]')).toBeVisible();
  await tab.getByTestId("windows-prepare").click();
  await expect(tab.getByTestId("windows-prepared")).toBeVisible();
  await expectPrepared(api, bare.network, bare.pool);
  expect((await zones()).sort()).toEqual(["192/26.2.0.192.in-addr.arpa", "example.test"]);
});

test("another pool and other options are named, and stay as they are", async ({ page, api, signedIn }) => {
  void signedIn;
  const { prefix, pool } = await arrangeScope(api, { cidr: FILE.network, description: "By hand", pool: { first: "192.0.2.100", last: "192.0.2.199" }, scope: { enabled: false } });
  await api.post(`/dhcp/scopes/${prefix.id}/exclusions`, { first: "192.0.2.245", last: "192.0.2.252" });
  const set = await api.put<Schemas["OptionSetItem"]>(`/dhcp/option-sets/scope:${prefix.id}`, { values: [{ code: 3, data: "c00002fe" }] });
  await choose(page);
  const list = page.getByTestId("windows-differences");
  for (const kind of ["ranges", "scope", "options"]) await expect(list.locator(`[data-key="${kind}"]`)).toBeVisible();
  await expect(list.locator('[data-key="scope"]')).toContainText("Exclusions");
  await expect(page.getByTestId("windows-prepare")).toHaveCount(0);
  await list.locator('[data-key="ranges"] a').click();
  await expect(page.getByTestId("page-ipam")).toBeVisible();
  expect(await api.get(`/ranges/${pool.id}`)).toEqual(pool);
  expect((await api.get<Schemas["OptionSetItem"]>(`/dhcp/option-sets/scope:${prefix.id}`)).revision).toBe(set.revision);
});

test.describe("on a phone, in Swedish", () => {
  test.use({ viewport: { width: 360, height: 780 }, locale: "sv-SE" });

  test("the page fits, and the keyboard alone prepares the network", async ({ page, signedIn }, testInfo) => {
    void signedIn;
    const faults = async () => {
      await page.evaluate(() => document.fonts.ready.then(() => undefined));
      return (await page.evaluate(measureLayout)).map((f) => `${f.kind}: ${f.what}`);
    };
    // The longest value there is: routes that are cut stand as their octets, a word without a break.
    await choose(page, { options: [{ code: 121, data: "21".repeat(255) }] });
    await expect(page.getByTestId("windows-prepare")).toBeVisible();
    expect(await faults()).toEqual([]);

    await choose(page, { options: FILE.options.slice(1) });
    const root = page.getByTestId("page-dhcp-windows");
    await expect(page.getByTestId("windows-prepare")).toBeVisible();
    await expectRendered(page, root, "sv", testInfo, "dhcp-from-windows");
    expect(await faults()).toEqual([]);

    await page.getByTestId("field-file").focus();
    const focused = () => page.evaluate(() => document.activeElement?.getAttribute("data-testid"));
    await expect.poll(async () => (await page.keyboard.press("Tab"), await focused())).toBe("field-new_devices");
    await page.keyboard.press("Space");
    await expect(page.getByTestId("field-new_devices")).not.toBeChecked();
    await page.keyboard.press("Tab");
    expect(await focused()).toBe("windows-prepare");
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("windows-prepared")).toBeVisible();
    await expect(page.getByTestId("scope-heard")).toBeVisible();
    await expectRendered(page, root, "sv", testInfo, "dhcp-from-windows-prepared");
    expect(await faults()).toEqual([]);
    // The focus stands at the answer: the next stop is its link.
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement?.closest("[data-testid]")?.getAttribute("data-testid"))).toBe("windows-prepared");
  });
});
