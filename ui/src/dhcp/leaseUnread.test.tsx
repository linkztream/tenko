// The lease times of the server while they cannot be read, in every form that starts from them: no time is stated or
// filled in, since a save would store one that the server never gave, and "Try again" fills them in where nothing is typed.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DHCP_IDS } from "../api/mock/dhcp-model";
import { failing } from "../api/mock/node";
import { dhcpState } from "../api/mock/routes-dhcp";
import { renderRoute } from "../app/testing/render";
import { signInAlex } from "../auth/account/testkit";
import { setSessionForTest } from "../auth/session";
import PoliciesPage from "./policies/PoliciesPage";
import ScopePage from "./ScopePage";
import ScopesPage from "./ScopesPage";
import { loaded, recordIfMatch, row, rowAction } from "./testkit";

beforeEach(async () => {
  await signInAlex();
  dhcpState().settings.lease = { default_secs: 14_400, min_secs: 1800, max_secs: 28_800 };
});
afterEach(() => setSessionForTest(null));

const POOL = "192.0.2.100-192.0.2.199";
const FORMS = [
  [
    "a new scope",
    async () => {
      renderRoute(ScopesPage, { url: "/dhcp", path: "/dhcp" });
      await loaded("dhcp-scopes");
      fireEvent.click(screen.getByTestId("dhcp-scope-create"));
      const dialog = await screen.findByTestId("dialog-scope-form");
      const prefix = within(dialog).getByTestId<HTMLSelectElement>("field-prefix");
      await waitFor(() => expect(prefix.options.length).toBeGreaterThan(2));
      fireEvent.change(prefix, { target: { value: DHCP_IDS.iot } });
      return dialog;
    },
  ],
  [
    "a pool",
    async () => {
      renderRoute(ScopePage, { url: `/dhcp/scopes/${DHCP_IDS.lan}/pools`, path: "/dhcp/scopes/:prefix/:tab?" });
      await waitFor(() => row("dhcp-pools", POOL));
      await rowAction(row("dhcp-pools", POOL), "edit");
      return screen.findByTestId("dialog-pool-form");
    },
  ],
  [
    "a policy",
    async () => {
      dhcpState().policies[0]!.action = {};
      renderRoute(PoliciesPage, { url: "/dhcp/policies", path: "/dhcp/policies" });
      await loaded("dhcp-policies");
      await rowAction(row("dhcp-policies", "pxe-boot"), "edit");
      return screen.findByTestId("dialog-policy-form");
    },
  ],
] as const;

describe.each(FORMS)("the lease times of %s while the server's cannot be read", (_, open) => {
  const start = async () => {
    const settings = failing("/api/v1/dhcp/settings");
    const dialog = await open();
    await waitFor(() => expect(settings.asked()).toBeGreaterThan(0));
    fireEvent.click(within(dialog).getByTestId("field-lease-inherit"));
    const times = () => ["min", "default", "max"].map((f) => within(dialog).getByTestId<HTMLInputElement>(`field-lease-${f}`).value);
    const again = async () => fireEvent.click(await within(dialog).findByTestId("lease-retry"));
    return { settings, dialog, again, times };
  };

  it("are empty, a save of them is refused, and Try again fills them in", async () => {
    const writes = recordIfMatch();
    const { settings, dialog, again, times } = await start();
    expect(times()).toEqual(["", "", ""]);
    fireEvent.click(within(dialog).getByTestId("form-submit"));
    expect((await within(dialog).findByTestId("field-error")).dataset.field).toBe("lease-min");
    expect(writes()).toHaveLength(0);
    settings.over();
    await again();
    await waitFor(() => expect(times()).toEqual(["30", "4", "8"]));
    expect(within(dialog).queryByTestId("error-notice")).toBeNull();
  });

  it("stay as they are typed when the server's come", async () => {
    const { settings, dialog, again, times } = await start();
    fireEvent.input(within(dialog).getByTestId("field-lease-default"), { target: { value: "2" } });
    settings.over();
    await again();
    await waitFor(() => expect(within(dialog).queryByTestId("lease-retry")).toBeNull());
    expect(times()).toEqual(["", "2", ""]);
  });
});

describe("the DHCPv6 tab while the lease times of the server cannot be read", () => {
  const change = (value: string) => fireEvent.input(screen.getByTestId("field-preferred"), { target: { value } });
  const said = () => screen.queryByTestId("v6-preferred-default");
  const open = async () => {
    renderRoute(ScopePage, { url: `/dhcp/scopes/${DHCP_IDS.lanV6}/v6`, path: "/dhcp/scopes/:prefix/:tab?" });
    await screen.findByTestId("scope-v6");
  };
  const lan6 = () => dhcpState().scopes.find((s) => s.prefix === DHCP_IDS.lanV6)!;

  it("states no valid lifetime and refuses nothing by one, and Try again gives it", async () => {
    const settings = failing("/api/v1/dhcp/settings");
    await open();
    const again = await screen.findByTestId("v6-lease-retry");
    expect([said(), screen.getByTestId<HTMLInputElement>("field-preferred").placeholder]).toEqual([null, ""]);
    change("soon");
    fireEvent.click(screen.getByTestId("v6-save"));
    expect((await screen.findByTestId("field-error")).dataset.field).toBe("preferred");
    change("90000");
    settings.over();
    fireEvent.click(again);
    await waitFor(() => expect(said()?.dataset.value).toBe("9000"));
    expect(screen.getByTestId<HTMLInputElement>("field-preferred").value).toBe("90000");
    fireEvent.click(screen.getByTestId("v6-save"));
    await waitFor(() => expect(screen.getByTestId("field-error").textContent).toContain("14,400 s"));
  });

  it("asks for nothing when the scope has its own", async () => {
    lan6().lease = { default_secs: 7200, min_secs: 600, max_secs: 86_400 };
    const settings = failing("/api/v1/dhcp/settings");
    await open();
    await waitFor(() => expect(settings.asked()).toBeGreaterThan(0));
    expect(said()?.dataset.value).toBe("4500");
    expect(screen.queryByTestId("v6-lease-retry")).toBeNull();
  });
});
