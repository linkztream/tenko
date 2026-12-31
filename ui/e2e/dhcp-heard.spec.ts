// A person moves a network to Tenko: the scope is made inactive, and its page says since when no
// request of the network was counted; a device behind the relay agent asks (support/dhcp-client.ts,
// UDP on the loopback, subnet selection naming the network), and the open page says without a
// reload that the request reached Tenko, through which relay agent, and that nobody answers; the
// scope is switched on, and the time stays. The DHCP settings page says the same of the scope.
// In Swedish, since the words are what the page is for.
//
// NO FAKES: the scope, node and settings routes, the DHCP engine and its feed from the store are
// the real ones. Documentation values only: 192.0.2.0/24, MAC 00:00:5e:00:53:xx.

import { test as base, expect } from "./support/fixtures";
import { freeDhcpPorts, RelayClient, type DhcpPorts } from "./support/dhcp-client";
import { arrangeScope } from "./support/dhcp";
import { expectRendered } from "./support/i18n";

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

test.use({ locale: "sv-SE" });

test("a scope that is off says whether its network's requests reach Tenko", async ({ page, api, signedIn, relay }, testInfo) => {
  void signedIn;
  const network = "192.0.2.0";
  const { prefix } = await arrangeScope(api, { cidr: `${network}/24`, description: "Kontoret", pool: { first: "192.0.2.100", last: "192.0.2.199" }, scope: { enabled: false } });

  await page.goto(`/dhcp/scopes/${prefix.id}`);
  const block = page.getByTestId("scope-heard");
  await expect(block.getByTestId("heard-none")).toContainText("Tenko har inte räknat någon förfrågan från nätet sedan");
  await expect(block.getByTestId("heard-node")).toHaveText("Sett av nod 1, som visar sidan.");
  await expect(block.getByTestId("heard-last")).toHaveCount(0);

  await relay.discover({ mac: "00:00:5e:00:53:01", hostname: "client-a", network });
  const last = block.getByTestId("heard-last");
  await expect(last).toHaveAttribute("data-relay", "127.0.0.1");
  await expect(last).toContainText("via reläagenten 127.0.0.1");
  await expect(block.getByTestId("heard-inactive")).toContainText("Tenko svarar inte på dem medan omfånget är inaktivt");
  await expectRendered(page, page.getByTestId("page-dhcp-scope"), "sv", testInfo, "dhcp-heard");
  const time = (await last.getAttribute("data-value"))!;

  // Switched on: the words about the inactive scope go, and the time stays. On a phone Save stands far below
  // the switch: it comes into view with the change, and covers no field that the keyboard is on.
  const save = page.getByTestId("scope-save");
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(save).not.toBeInViewport();
  await page.getByTestId("field-enabled").focus();
  await page.keyboard.press("Space");
  await expect(save).toBeInViewport({ ratio: 1 });
  await expect(page.getByTestId("scope-unsaved")).toHaveText("Inte sparat än");
  const uncovered = async () => {
    for (const field of ["lease-inherit", "authoritative", "server_id", "shared_network", "restricted"]) {
      await page.keyboard.press("Tab");
      await expect(page.getByTestId(`field-${field}`)).toBeFocused();
      expect(await page.getByTestId(`field-${field}`).evaluate((el) => {
        const box = el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(box.left + box.width / 2, box.bottom - 1));
      }), field).toBe(true);
    }
  };
  await uncovered();
  // Another person changed the scope: the refusal stands beside the Save that was pressed, and covers no field either.
  await api.patch(`/dhcp/scopes/${prefix.id}`, { description: "Kontoret, plan 2" });
  await save.click();
  await expect(page.getByTestId("error-notice")).toHaveAttribute("data-code", "sys.store.precondition_failed");
  await expect(page.getByTestId("error-notice")).toBeInViewport({ ratio: 1 });
  await page.getByTestId("field-enabled").focus();
  await uncovered();
  await page.reload();
  await page.getByTestId("field-enabled").check();
  await save.click();
  await expect(page.getByTestId("scope-state")).toHaveAttribute("data-key", "on");
  await expect(block.getByTestId("heard-inactive")).toHaveCount(0);
  await expect(last).toHaveAttribute("data-value", time);

  await page.goto("/settings/dhcp");
  const row = page.getByTestId("settings-heard").getByTestId("heard-row");
  await expect(row).toHaveAttribute("data-key", `${network}/24`);
  await expect(row).toHaveAttribute("data-value", time);
  await expectRendered(page, page.getByTestId("page-dhcp-settings"), "sv", testInfo, "dhcp-heard-settings");
});
