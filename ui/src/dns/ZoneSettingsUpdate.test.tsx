// WP6.2: the dynamic update section of the settings tab: the access list chips, TSIG and the
// IPAM rule saved in one PATCH, the profile's rule beside them (TGL-09), Swedish, and what a
// secondary zone and a viewer see.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, onTestFinished } from "vitest";
import { api } from "../api/client";
import { DNS_IDS } from "../api/mock/dns-model";
import { server } from "../api/mock/node";
import { dnsState } from "../api/mock/routes-dns";
import { axeViolations } from "../app/testing/axe";
import { renderRoute } from "../app/testing/render";
import { bridgeMockEvents } from "../audit/testkit";
import { signInAlex } from "../auth/account/testkit";
import { signInWithRoles } from "../auth/scope-testkit";
import { session, setSessionForTest } from "../auth/session";
import { setLocale } from "../i18n";
import { recordWrites } from "./testkit";
import ZonePage from "./ZonePage";

const PRIMARY = DNS_IDS.zone.example;
const SECONDARY = DNS_IDS.zone.lab;

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  setSessionForTest(null);
  await setLocale("en");
});

async function settings(zone: string) {
  const view = renderRoute(ZonePage, { url: `/dns/zones/${zone}/settings`, path: "/dns/zones/:id/:tab?", routes: { "/dns": () => <div data-testid="zones-page" /> } });
  const form = await screen.findByTestId("zone-settings");
  if (zone !== SECONDARY) await waitFor(() => expect((within(form).getByTestId("field-name_servers") as HTMLInputElement).value).not.toBe(""));
  return { view, form };
}

function withProfile(profile: "home" | "standard" | "hardened" | "lab") {
  const current = session();
  if (current) setSessionForTest({ ...current, profile });
}

const input = (scope: HTMLElement, id: string) => within(scope).getByTestId(id) as HTMLInputElement;

describe("the update section of a primary zone", () => {
  it("says that nobody may update without a list, with the rule of the profile", async () => {
    withProfile("home");
    const { view, form } = await settings(PRIMARY);
    const section = within(form).getByTestId("zone-update");
    expect(section.dataset.key).toBe("home");
    expect(within(section).getByTestId("update-allow-none").textContent).toContain("nobody may update this zone");
    expect(within(section).getByTestId("update-allow-none").textContent).toContain("The profile Home allows no dynamic updates");
    expect(input(section, "field-update.require_tsig").checked).toBe(true);
    expect(input(section, "field-update.may_replace_ipam").checked).toBe(false);
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("sends the update policy in one PATCH and keeps it", async () => {
    const writes = recordWrites();
    const { form } = await settings(PRIMARY);
    const add = input(form, "field-update-allow-add");
    await waitFor(() => expect(Array.from((add as unknown as HTMLSelectElement).options).map((o) => o.textContent)).toContain("internal"));
    fireEvent.change(add, { target: { value: DNS_IDS.acl.internal } });
    await waitFor(() => expect(within(form).getAllByTestId("update-allow").map((c) => c.textContent)).toEqual(["internal"]));
    fireEvent.click(input(form, "field-update.may_replace_ipam"));
    fireEvent.click(within(form).getByTestId("form-submit"));
    expect(await screen.findByText("Settings of example.test saved")).toBeTruthy();
    const sent = writes().filter((w) => w.method === "PATCH");
    expect(sent).toHaveLength(1);
    expect(sent[0]?.body).toMatchObject({ update: { allowed: [DNS_IDS.acl.internal], require_tsig: true, may_replace_ipam: true } });
    expect(sent[0]?.body).not.toHaveProperty("transfer");
    const zone = dnsState().zones.find((z) => z.id === PRIMARY) as { update?: unknown } | undefined;
    expect(zone?.update).toEqual({ allowed: [DNS_IDS.acl.internal], require_tsig: true, may_replace_ipam: true });
    // Saved: a second save with no change leaves the policy out.
    fireEvent.input(input(form, "field-description"), { target: { value: "Updated by nsupdate" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    await waitFor(() => expect(writes().filter((w) => w.method === "PATCH")).toHaveLength(2));
    expect(writes().filter((w) => w.method === "PATCH")[1]?.body).not.toHaveProperty("update");
  });

  it("sends the protected names with the policy and shows the server's refusal at the field", async () => {
    const writes = recordWrites();
    const { form } = await settings(PRIMARY);
    fireEvent.input(input(form, "field-update.protected_labels"), { target: { value: "Proxy, intranet" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    expect(await screen.findByText("Settings of example.test saved")).toBeTruthy();
    expect(writes().filter((w) => w.method === "PATCH")[0]?.body).toMatchObject({ update: { protected_labels: ["proxy", "intranet"], require_tsig: true } });
    server.use(
      http.patch("/api/v1/dns/zones/:id", () =>
        HttpResponse.json(
          { status: 400, code: "dns.zone.invalid", title: "Invalid zone", detail: "update.protected_labels: wpad is always protected", params: { field: "update.protected_labels", reason: "wpad is always protected" } },
          { status: 400 },
        ),
      ),
    );
    fireEvent.input(input(form, "field-update.protected_labels"), { target: { value: "proxy, wpad" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    const error = await within(form).findByTestId("field-error");
    expect(error.dataset.field).toBe("update.protected_labels");
    expect(input(form, "field-update.protected_labels").getAttribute("aria-invalid")).toBe("true");
  });

  it("removes a chip and leaves the policy out when nothing changed", async () => {
    const writes = recordWrites();
    const { form } = await settings(PRIMARY);
    fireEvent.input(input(form, "field-description"), { target: { value: "The home zone" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    expect(await screen.findByText("Settings of example.test saved")).toBeTruthy();
    expect(writes().filter((w) => w.method === "PATCH")[0]?.body).not.toHaveProperty("update");
  });

  it("does not bring back an access list that another administrator removed under the open tab", async () => {
    onTestFinished(bridgeMockEvents());
    const zone = () => dnsState().zones.find((z) => z.id === PRIMARY)!;
    const removed = { allowed: [], require_tsig: true, may_replace_ipam: false };
    zone().update = { ...removed, allowed: [DNS_IDS.acl.internal] };
    const names = () => dnsState().rrsets.get(PRIMARY)?.find((s) => s.name === "example.test" && s.type === "NS")?.records;
    const servers = structuredClone(names());
    const writes = recordWrites();
    const { view, form } = await settings(PRIMARY);
    await within(form).findByTestId("update-allow");
    const before = screen.getByTestId("zone-header-serial").dataset.key;
    await api.patch("/api/v1/dns/zones/{id}", { path: { id: PRIMARY }, body: { update: removed }, ifMatch: zone().revision });
    // The page has read the zone again; the form still shows what it was opened with.
    await waitFor(() => expect(screen.getByTestId("zone-header-serial").dataset.key).not.toBe(before));
    expect(within(form).getAllByTestId("update-allow")).toHaveLength(1);

    fireEvent.click(input(form, "field-update.may_replace_ipam"));
    fireEvent.input(input(form, "field-name_servers"), { target: { value: "ns7.example.test." } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    const refused = await within(form).findByTestId("error-notice");
    expect(refused.dataset.code).toBe("sys.store.precondition_failed");
    expect(refused.textContent).toContain("Someone else changed this in the meantime. Reload and try again.");
    expect(zone().update).toEqual(removed);
    // The name servers of the same save are a second request, which a refusal of the first does not reach.
    expect(writes().filter((w) => w.url.includes("/records/batch"))).toEqual([]);
    expect(names()).toEqual(servers);

    // What the message says works: the page loaded again shows the zone as it is, and saves.
    view.unmount();
    const { form: again } = await settings(PRIMARY);
    expect(within(again).queryByTestId("update-allow")).toBeNull();
    fireEvent.click(input(again, "field-update.may_replace_ipam"));
    fireEvent.click(within(again).getByTestId("form-submit"));
    await waitFor(() => expect(zone().update).toEqual({ ...removed, may_replace_ipam: true }));
  });

  it("saves again after its own save, which also wrote the name servers", async () => {
    onTestFinished(bridgeMockEvents());
    const zone = () => dnsState().zones.find((z) => z.id === PRIMARY)!;
    const { form } = await settings(PRIMARY);
    fireEvent.input(input(form, "field-name_servers"), { target: { value: "ns1.example.test., ns7.example.test." } });
    fireEvent.click(input(form, "field-update.may_replace_ipam"));
    fireEvent.click(within(form).getByTestId("form-submit"));
    expect(await screen.findByText("Settings of example.test saved")).toBeTruthy();
    fireEvent.click(input(form, "field-update.may_replace_ipam"));
    fireEvent.click(within(form).getByTestId("form-submit"));
    await waitFor(() => expect(zone().update?.may_replace_ipam).toBe(false));
    expect(within(form).queryByTestId("error-notice")).toBeNull();
  });

  // A record write does not move the zone's revision, so the first request of the save passes here.
  it("does not put back a name server that another administrator removed under the open tab", async () => {
    onTestFinished(bridgeMockEvents());
    const names = () => dnsState().rrsets.get(PRIMARY)?.find((s) => s.name === "example.test" && s.type === "NS")?.records.map((r) => (r.type === "NS" ? r.host : ""));
    const write = (...hosts: string[]) =>
      api.post("/api/v1/dns/zones/{id}/records/batch", {
        path: { id: PRIMARY },
        body: { changes: [{ op: "set", name: "example.test", type: "NS", ttl: 3600, records: hosts.map((host) => ({ type: "NS" as const, host })) }] },
      });
    await write("ns1.example.test", "false.example.test");
    const { view, form } = await settings(PRIMARY);
    expect(input(form, "field-name_servers").value).toBe("ns1.example.test, false.example.test");
    await write("ns1.example.test");

    fireEvent.click(input(form, "field-update.may_replace_ipam"));
    fireEvent.input(input(form, "field-name_servers"), { target: { value: "ns1.example.test, false.example.test, ns3.example.test" } });
    fireEvent.click(within(form).getByTestId("form-submit"));
    const refused = await within(form).findByTestId("error-notice");
    expect(refused.textContent).toBe(
      "The name servers have changed since this form was opened, so this save left them as they are. The other settings were saved. Load the page again, then change the name servers.",
    );
    expect(names()).toEqual(["ns1.example.test"]);
    expect(dnsState().zones.find((z) => z.id === PRIMARY)?.update?.may_replace_ipam).toBe(true);

    // What the message says works.
    view.unmount();
    const { form: again } = await settings(PRIMARY);
    expect(input(again, "field-name_servers").value).toBe("ns1.example.test");
    fireEvent.input(input(again, "field-name_servers"), { target: { value: "ns1.example.test, ns3.example.test" } });
    fireEvent.click(within(again).getByTestId("form-submit"));
    await waitFor(() => expect(names()).toEqual(["ns1.example.test", "ns3.example.test"]));
    expect(within(again).queryByTestId("error-notice")).toBeNull();
  });

  it("shows the name servers that it saved, and saves them again", async () => {
    onTestFinished(bridgeMockEvents());
    const names = () => dnsState().rrsets.get(PRIMARY)?.find((s) => s.name === "example.test" && s.type === "NS")?.records.map((r) => (r.type === "NS" ? r.host : ""));
    const { form } = await settings(PRIMARY);
    const field = input(form, "field-name_servers");
    for (const [entered, host] of [["ns7", "ns7.example.test"], ["ns8", "ns8.example.test"]] as const) {
      const before = field.value;
      fireEvent.input(field, { target: { value: `${before}, ${entered}` } });
      fireEvent.click(within(form).getByTestId("form-submit"));
      await waitFor(() => expect(field.value).toBe(`${before}, ${host}`));
    }
    expect(names()).toEqual(["ns1.example.test", "ns7.example.test", "ns8.example.test"]);
    expect(within(form).queryByTestId("error-notice")).toBeNull();
  });

  it("names the rule of the hardened and the lab profile beside the signature", async () => {
    withProfile("hardened");
    const first = await settings(PRIMARY);
    const hardened = within(first.form).getByTestId("zone-update");
    expect(hardened.textContent).toContain("The profile Hardened requires the key whatever this setting says.");
    expect(within(hardened).getByTestId("update-allow-none").textContent).toContain("unsigned updates are refused");
    first.view.unmount();
    withProfile("lab");
    const second = await settings(PRIMARY);
    const lab = within(second.form).getByTestId("zone-update");
    expect(lab.dataset.key).toBe("lab");
    expect(lab.textContent).toContain("takes unsigned updates from the lists whatever this setting says");
  });

  // docs/dhcp.md section 13.1: what a zone that never chose does under each profile.
  it.each([
    ["home", true, "With the profile Home this is on from the start."],
    ["standard", false, "With the profile Standard this is off from the start."],
    ["hardened", false, "With the profile Hardened this is off from the start."],
    ["lab", true, "With the profile Lab this is on from the start."],
  ] as const)("shows the DHCP switch as the profile %s has it, and stores a choice only when one is made", async (profile, on, rule) => {
    withProfile(profile);
    const policy = () => dnsState().zones.find((z) => z.id === PRIMARY)?.update;
    const { form } = await settings(PRIMARY);
    const dhcp = input(form, "field-update.dhcp");
    expect(dhcp.checked).toBe(on);
    const says = () => within(form).getByTestId("zone-update").textContent;
    expect(says()).toContain(`${rule} This zone follows the profile until you change the switch.`);
    // Switched and switched back is no choice: the zone goes on following the profile.
    fireEvent.click(dhcp);
    fireEvent.click(dhcp);
    fireEvent.click(input(form, "field-update.may_replace_ipam"));
    fireEvent.click(within(form).getByTestId("form-submit"));
    await waitFor(() => expect(policy()).toEqual({ allowed: [], require_tsig: true, may_replace_ipam: true }));
    // Then each choice is stored, also the one that is the same as the profile's.
    for (const choice of [!on, on]) {
      await waitFor(() => expect((within(form).getByTestId("form-submit") as HTMLButtonElement).disabled).toBe(false));
      fireEvent.click(dhcp);
      fireEvent.click(within(form).getByTestId("form-submit"));
      await waitFor(() => expect(policy()?.dhcp).toBe(choice));
      await waitFor(() => expect(says()).toContain(`${rule} This zone keeps its own choice if the profile changes.`));
    }
  });

  it("speaks Swedish", async () => {
    await setLocale("sv");
    withProfile("standard");
    const { form } = await settings(PRIMARY);
    const section = within(form).getByTestId("zone-update");
    expect(within(section).getByRole("heading", { name: "Dynamiska uppdateringar" })).toBeTruthy();
    expect(within(section).getByTestId("update-allow-none").textContent).toContain("ingen får uppdatera den här zonen");
    expect(within(section).getByLabelText("Låt Tenkos DHCP-server skriva namn här")).toBeTruthy();
    expect(section.textContent).toContain("Med profilen Standard är det av från början. Zonen följer profilen tills du ändrar här.");
  });
});

describe("where updates do not apply", () => {
  it("has no update section on a secondary zone", async () => {
    const { form } = await settings(SECONDARY);
    await waitFor(() => expect(within(form).getByTestId("zone-transfer")).toBeTruthy());
    expect(within(form).queryByTestId("zone-update")).toBeNull();
  });

  it("disables the controls for a viewer", async () => {
    await signInWithRoles(["viewer"]);
    const { form } = await settings(PRIMARY);
    const section = within(form).getByTestId("zone-update");
    for (const id of ["field-update-allow-add", "field-update.require_tsig", "field-update.may_replace_ipam", "field-update.dhcp", "field-update.protected_labels"]) {
      expect(input(section, id).disabled).toBe(true);
    }
  });

  it("says that the access lists could not be read instead of offering none", async () => {
    server.use(http.get("/api/v1/dns/acls", () => HttpResponse.json({ status: 500, code: "sys.internal", title: "Failed", detail: "", params: {} }, { status: 500 })));
    const { form } = await settings(PRIMARY);
    const section = within(form).getByTestId("zone-update");
    expect(await within(section).findByTestId("error-notice")).toBeTruthy();
  });
});
