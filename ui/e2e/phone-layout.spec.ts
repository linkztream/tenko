// The layout on a phone, 390 and 360 px wide and in Swedish (the longest texts the product ships): on
// the main pages the measure finds nothing, from a page that scrolls sideways to a text nobody can
// reach and a list that draws every row it has.
// The measure is support/layout.ts, which goes by the boxes of the elements. The rows of tabs
// scroll, so the chosen tab is in view also when it is the last one, and so is the one the keyboard is on.
//
// NO FAKES: the server runs the Lab profile, so its banner is there, and the pages show a network,
// an address, a host, a DHCP scope and a zone made through the API.

import type { Schemas } from "./support/api";
import { arrangeScope } from "./support/dhcp";
import { expect, test } from "./support/fixtures";
import { expectRendered } from "./support/i18n";
import { measureLayout } from "./support/layout";
import { acknowledgeRecoveryCodes, withKey } from "./support/ui";
import { addPlatformAuthenticator } from "./support/webauthn";

test.use({ viewport: { width: 390, height: 844 }, locale: "sv-SE" });

// The face of the text is the system's own. Every system measures with a wide one here, so what does
// not fit where the system's face is wide (DejaVu Sans on Linux) is found on each of them.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    document.addEventListener("DOMContentLoaded", () => {
      document.documentElement.style.setProperty("--font-ui", 'Verdana, "DejaVu Sans", sans-serif');
    });
  });
});

test("the main pages fit a phone", async ({ page, api, signedIn }) => {
  void signedIn;
  const { prefix } = await arrangeScope(api, { cidr: "192.0.2.0/24", description: "Office on the second floor", pool: { first: "192.0.2.100", last: "192.0.2.199" } });
  await api.post("/addresses", { ip: "192.0.2.10", dns_name: "nas.example.test" });
  await api.post("/hosts", { name: "nas" });
  const zone = await api.post<Schemas["Zone"]>("/dns/zones", {
    name: "example.test",
    kind: "primary",
    serial: "counter",
    soa: { mname: "ns1.example.test", rname: "hostmaster.example.test" },
    name_servers: ["ns1.example.test"],
  });
  // The newest change, so the start page shows it: its code is longer than the row is wide at 360 px.
  await api.post("/dhcp/shared-networks", { name: "floor-2" });
  const routes = [
    "/",
    "/ipam",
    `/ipam/prefixes/${prefix.cidr}`,
    "/ipam/addresses",
    "/ipam/hosts/nas",
    "/ipam/tenants",
    "/dns",
    `/dns/zones/${zone.id}`,
    "/dns/forwarders",
    "/dhcp",
    `/dhcp/scopes/${prefix.id}`,
    "/dhcp/leases",
    "/dhcp/options",
    "/discovery",
    "/topology",
    "/jobs",
    "/audit",
    "/connectors",
    "/nodes",
    "/cluster",
    "/settings",
    "/settings/languages",
    "/account",
  ];
  const found: Record<string, string[]> = {};
  for (const width of [390, 360]) {
    await page.setViewportSize({ width, height: 844 });
    for (const route of routes) {
      await page.goto(route);
      await expectRendered(page, page.locator("#main .page, #main [data-testid^='page-']").first(), "sv");
      await expect(page.locator("#main h1").first()).toBeVisible();
      await expect(page.locator("#main .loading-row")).toHaveCount(0);
      if (route === "/") await expect(page.getByTestId("dashboard-audit").getByText("dhcp.shared_network.create", { exact: true })).toBeVisible();
      await page.evaluate(() => document.fonts.ready.then(() => undefined));
      const faults = await page.evaluate(measureLayout);
      if (faults.length > 0) found[`${width} ${route}`] = faults.map((f) => `${f.kind}: ${f.what}`);
    }
  }
  expect(found).toEqual({});

  // The account again with a passkey: its row holds a name, a tag and a button that stays beside them.
  await addPlatformAuthenticator(page);
  await page.goto("/account");
  await page.getByTestId("field-passkey-label").fill("Reservsäkerhetsnyckel");
  await page.getByTestId("account-passkey-add").click();
  await acknowledgeRecoveryCodes(page);
  await expect(withKey(page, "account-passkey", "Reservsäkerhetsnyckel")).toBeVisible();
  for (const width of [390, 360]) {
    await page.setViewportSize({ width, height: 844 });
    expect(await page.evaluate(measureLayout), `${width} /account with a passkey`).toEqual([]);
  }

  // The bars and the banner alone fill a window this low (400 % zoom): it scrolls, and the page keeps some room.
  await page.setViewportSize({ width: 320, height: 180 });
  expect((await page.locator("#main").boundingBox())?.height).toBeGreaterThan(100);
});

test("the chosen tab and area are in view on a phone, and the hidden buttons are in the account menu", async ({ page, signedIn }) => {
  void signedIn;
  await page.goto("/settings/languages");
  const tabs = page.getByTestId("settings-nav").locator("a");
  await expect(page.getByTestId("settings-nav").locator(".active")).toBeInViewport({ ratio: 1 });
  await expect(page.getByTestId("rail").locator("[data-area='settings']")).toBeInViewport({ ratio: 1 });

  // Back along the tabs with the keyboard: each one is whole when the focus is on it.
  await tabs.last().focus();
  for (let i = (await tabs.count()) - 1; i >= 0; i--) {
    await expect(tabs.nth(i)).toBeFocused();
    await expect(tabs.nth(i)).toBeInViewport({ ratio: 1 });
    await page.keyboard.press("Shift+Tab");
  }

  // The rail reaches an area that starts outside the screen, with the keyboard as well.
  await page.getByTestId("rail").locator("[data-area='dashboard']").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("page-dashboard")).toBeVisible();
  await expect(page.getByTestId("rail").locator("[data-area='dashboard']")).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("g");
  await page.keyboard.press("s");
  await expect(page.getByTestId("settings-nav")).toBeVisible();
  await expect(page.getByTestId("rail").locator("[data-area='settings']")).toBeInViewport({ ratio: 1 });

  // The top bar leaves out the theme and the keyboard sheet, which the account menu has.
  await expect(page.locator(".topbar .in-account-menu").first()).toBeHidden();
  await page.getByTestId("account-menu").click();
  await expect(page.getByTestId("dialog-account")).toBeInViewport({ ratio: 1 });
});

test("on a phone a network takes the place of the tree, and the Networks tab leads back", async ({ page, api, signedIn }) => {
  void signedIn;
  await api.post("/prefixes", { cidr: "192.0.2.0/24" });
  await page.goto("/ipam");
  const tree = page.getByRole("tree");
  await tree.getByRole("treeitem").first().click();
  await expect(page.getByTestId("prefix-pane")).toBeVisible();
  await expect(tree).toBeHidden();
  await page.getByTestId("ipam-nav").locator("[data-tab='networks']").click();
  await expect(tree).toBeVisible();
});
