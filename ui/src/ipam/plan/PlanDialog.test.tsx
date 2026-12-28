import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { HOST_IDS, INTERFACE_IDS, IPAM_IDS, ipamState } from "../../api/mock/ipam/api";
import { grantMockLease } from "../../api/mock/routes-dhcp-leases";
import type { Address, Host, WriteResponse, Prefix } from "../../api/types";
import { axeViolations } from "../../app/testing/axe";
import { renderRoute } from "../../app/testing/render";
import { signInAlex } from "../../auth/account/testkit";
import { formatDateTime } from "../../i18n";
import { RestoreDialog } from "../DeleteDialog";
import { warningText, writeQuery } from "./describe";
import { PlanDialog, type SendOptions } from "./PlanDialog";

const create = (o: SendOptions) =>
  api.post("/api/v1/prefixes", {
    query: writeQuery(o.dryRun, o.acknowledge),
    body: { cidr: "2001:db8:0:40::/62", vrf: IPAM_IDS.vrf.default, description: "Lab v6" },
  }) as Promise<WriteResponse<Prefix>>;

beforeEach(async () => {
  await signInAlex();
});

describe("plan dialog", () => {
  it("previews first, blocks on a warning that needs an acknowledgment, then applies", async () => {
    const done = vi.fn();
    renderRoute(() => <PlanDialog title="Create prefix 2001:db8:0:40::/62" confirmLabel="Create prefix" send={create} onDone={done} onClose={() => {}} />);
    const dialog = await screen.findByRole("dialog", { name: "Create prefix 2001:db8:0:40::/62" });
    const blocking = await within(dialog).findByTestId("plan-blocking");
    expect(blocking.textContent).toMatch(/nibble boundary/);
    expect(within(dialog).getByTestId("plan-summary").textContent).toMatch(/Prefix: 1 created/);
    const confirm = within(dialog).getByTestId("plan-confirm") as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    // Nothing was written by the preview.
    expect([...ipamState().data.prefix.values()].some((p) => p.cidr === "2001:db8:0:40::/62")).toBe(false);
    fireEvent.click(within(blocking).getByTestId("plan-ack"));
    expect(confirm.disabled).toBe(false);
    expect(await axeViolations(dialog)).toEqual([]);
    fireEvent.click(confirm);
    await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
    const result = done.mock.calls[0]?.[0] as WriteResponse<Prefix>;
    expect(result.item?.cidr).toBe("2001:db8:0:40::/62");
    expect(result.job_id).toBeTruthy();
  });

  it("says what to do first when a host's new mode fixes an address another device leases", async () => {
    const [host, iface] = [HOST_IDS["laptop-ak"] as string, INTERFACE_IDS["laptop-ak"] as string];
    const address = [...ipamState().data.address.values()].find((a) => a.interface === iface && !a.ip.includes(":"));
    grantMockLease({ mac: "00:00:5e:00:53:77", addr: address?.ip ?? "" });
    const send = (o: SendOptions) =>
      api.patch("/api/v1/hosts/{id}", { path: { id: host }, query: writeQuery(o.dryRun, o.acknowledge), body: { mode: "static" }, ifMatch: "*" }) as Promise<WriteResponse<Host>>;
    renderRoute(() => <PlanDialog title="Mode" confirmLabel="Set" reserveFirst send={send} onDone={() => {}} onClose={() => {}} />);
    const alert = await screen.findByRole("alert");
    expect(alert.dataset.code).toBe("ipam.address.leased");
    expect(screen.getByText("Set the host to Reserved first.")).toBeTruthy();
    expect(ipamState().data.host.get(host)?.mode).toBe("dynamic");
  });

  it("gives no such advice when an address without a host is restored", async () => {
    const { item } = (await api.post("/api/v1/addresses", { body: { ip: "192.0.2.77" } as never })) as WriteResponse<Address>;
    const id = item?.id ?? "";
    await api.delete("/api/v1/addresses/{id}", { path: { id }, ifMatch: "*" });
    grantMockLease({ mac: "00:00:5e:00:53:77", addr: "192.0.2.77" });
    renderRoute(() => <RestoreDialog collection="addresses" id={id} kind="address" label="192.0.2.77" revision={ipamState().data.address.get(id)?.meta.revision} onDone={() => {}} onClose={() => {}} />);
    expect((await screen.findByRole("alert")).dataset.code).toBe("ipam.address.leased");
    expect(screen.queryByText("Set the host to Reserved first.")).toBeNull();
  });

  it("words the warning of another device's lease by the family of the address", () => {
    const until = "2026-12-28T12:00:00Z";
    const text = (ip: string) => warningText({ code: "dhcp.reservation.leased", message: "", params: { ip, until } });
    const at = formatDateTime(until);
    expect(text("2001:db8::7")).toBe(`2001:db8::7 is in use by another device, until ${at} at the latest. The other device leaves at its next renewal. The new device gets 2001:db8::7 at its first renewal after ${at}.`);
    expect(text("192.0.2.7")).toContain("cannot renew it");
  });

  it("shows a refused preview as a translated error", async () => {
    const send = (o: SendOptions) =>
      api.post("/api/v1/prefixes", {
        query: writeQuery(o.dryRun, o.acknowledge),
        body: { cidr: "192.0.2.1/24", vrf: IPAM_IDS.vrf.default },
      }) as Promise<WriteResponse<Prefix>>;
    renderRoute(() => <PlanDialog title="Create prefix" confirmLabel="Create prefix" send={send} onDone={() => {}} onClose={() => {}} />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/host bits/);
    expect((screen.getByTestId("plan-confirm") as HTMLButtonElement).disabled).toBe(true);
  });
});
