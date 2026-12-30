import { fireEvent, screen, waitFor } from "@solidjs/testing-library";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { ipamState } from "../api/mock/ipam/api";
import { grantMockLease } from "../api/mock/routes-dhcp-leases";
import type { Host, Interface } from "../api/types";
import { renderRoute } from "../app/testing/render";
import { signInAlex } from "../auth/account/testkit";
import { CUT_OCTETS } from "../dhcp/testkit";
import { applied, confirmPlan, recordWrites, submitForm, typeInto } from "../ipam/testkit";
import { HostForm, InterfaceForm, normalizeDuid, normalizeMac } from "./HostForm";

/** A seeded host by name, as the mock holds it now. */
function host(name: string): Host {
  const found = [...ipamState().data.host.values()].find((h) => h.name === name && !h.meta.deleted);
  if (!found) throw new Error(`no host ${name}`);
  return structuredClone(found);
}

async function edit(name: string) {
  const writes = recordWrites();
  const done = vi.fn();
  renderRoute(() => <HostForm host={host(name)} onDone={done} onClose={() => {}} />);
  await screen.findByTestId("dialog-host-form");
  return { writes, done };
}

async function save(done: ReturnType<typeof vi.fn>) {
  submitForm();
  await confirmPlan();
  await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
}

beforeEach(async () => {
  await signInAlex();
});

it("shows the site that the host has", async () => {
  const garage = [...ipamState().data.site.values()].find((s) => s.name === "Garage")!;
  expect(host("ap-garage").site).toBe(garage.id);
  await edit("ap-garage");
  const site = document.getElementById("host-site") as HTMLSelectElement;
  await waitFor(() => expect(site.options.length).toBeGreaterThan(1));
  expect(site.selectedOptions[0]?.textContent).toBe("Garage");
});

describe("host form custom values", () => {
  it("removes a cleared value by sending it as null", async () => {
    // The seeded nas carries asset_tag A-0042.
    expect(host("nas").meta.custom).toEqual({ asset_tag: { type: "text", value: "A-0042" } });
    const { writes, done } = await edit("nas");
    await waitFor(() => expect(screen.getByTestId("field-custom-asset_tag")).toBeTruthy());
    typeInto("field-custom-asset_tag", "");
    await save(done);
    expect(applied(writes())[0]?.body).toEqual({ custom: { asset_tag: null } });
    expect(host("nas").meta.custom ?? {}).toEqual({});
  });

  it("sends only the value that changed and keeps the others", async () => {
    await api.post("/api/v1/custom-fields", { body: { key: "owner", kind: { type: "text" }, applies_to: ["host"], required: false } });
    const { writes, done } = await edit("nas");
    await waitFor(() => expect(screen.getByTestId("field-custom-owner")).toBeTruthy());
    typeInto("field-custom-owner", "alex");
    await save(done);
    expect(applied(writes())[0]?.body).toEqual({ custom: { owner: { type: "text", value: "alex" } } });
    expect(host("nas").meta.custom).toEqual({
      asset_tag: { type: "text", value: "A-0042" },
      owner: { type: "text", value: "alex" },
    });
  });

  it("leaves the custom values out of a change that does not touch them", async () => {
    const { writes, done } = await edit("nas");
    typeInto("field-description", "Storage server in the hall");
    await save(done);
    expect(applied(writes())[0]?.body).toEqual({ description: "Storage server in the hall" });
    expect(host("nas").meta.custom).toEqual({ asset_tag: { type: "text", value: "A-0042" } });
  });
});

describe("host form mode", () => {
  it.each([
    ["laptop-ak", true],
    ["thermostat-1", false],
  ])("says for %s whether Reserved first helps against another device's lease: %s", async (name, helps) => {
    for (const addr of ["192.0.2.20", "192.0.2.41"]) grantMockLease({ mac: "00:00:5e:00:53:77", addr });
    await edit(name);
    fireEvent.click(screen.getAllByTestId("field-mode").find((radio) => radio.dataset.key === "static") as HTMLElement);
    submitForm();
    expect((await screen.findByRole("alert")).dataset.code).toBe("ipam.address.leased");
    expect(screen.queryByText("Set the host to Reserved first.") !== null).toBe(helps);
  });
});

describe("the identifiers of an interface", () => {
  const nothing = () => {};
  /** The forms with identifiers, each with the labels of its fields. */
  const FORMS = {
    host: { open: () => renderRoute(() => <HostForm onDone={nothing} onClose={nothing} />), dialog: "dialog-host-form" },
    interface: { open: () => renderRoute(() => <InterfaceForm host={host("nas")} onDone={nothing} onClose={nothing} />), dialog: "dialog-interface-form" },
  };
  const FIELDS = [
    ["host", "MAC"],
    ["host", "DUID"],
    ["interface", "MAC"],
    ["interface", "DUID"],
    ["interface", "DHCP client id"],
  ] as const;

  it.each(FIELDS)("takes no address and no cut octets in the form of the %s as a %s", async (form, label) => {
    const writes = recordWrites();
    FORMS[form].open();
    await screen.findByTestId(FORMS[form].dialog);
    if (form === "host") typeInto("field-name", "lab");
    else typeInto("field-name", "eth9");
    const field = screen.getByLabelText(label);
    const taken: string[] = [];
    // The last one is an IPv6 address with the twelve digits of a MAC address.
    for (const text of [...CUT_OCTETS, "2001:db8::1234:1"]) {
      fireEvent.input(field, { target: { value: "" } });
      fireEvent.input(field, { target: { value: text } });
      submitForm();
      if (screen.queryByTestId("dialog-plan")) {
        taken.push(text);
        break;
      }
      expect(field.getAttribute("aria-invalid"), text).toBe("true");
    }
    expect([taken, writes()]).toEqual([[], []]);
  });

  it.each(["00:00:5E:00:53:01", "00-00-5e-00-53-01", "0000.5e00.5301", "00005e005301"])("reads the MAC address %s", (text) => {
    expect(normalizeMac(text)).toBe("00:00:5e:00:53:01");
  });

  it("asks for the six octets of a MAC address and the 2 to 130 of a DUID", () => {
    expect(["00:00:5e", "00:00:5e:00:53", "00:00:5e:00:53:01:02"].map(normalizeMac)).toEqual([null, null, null]);
    expect([1, 2, 130, 131].map((n) => normalizeDuid("ab".repeat(n))?.length)).toEqual([undefined, 4, 260, undefined]);
  });

  it("stores them in one form, whatever separates their octets", async () => {
    const done = vi.fn();
    renderRoute(() => <InterfaceForm host={host("nas")} onDone={done} onClose={nothing} />);
    await screen.findByTestId("dialog-interface-form");
    typeInto("field-name", "eth9");
    typeInto("field-mac", "0000.5E00.5309");
    typeInto("field-duid", "00:03:00:01 00005e005309");
    typeInto("field-client_id", "01-00-00-5E-00-53-09");
    await save(done);
    const made: Interface | undefined = [...ipamState().data.interface.values()].find((i) => i.name === "eth9");
    expect([made?.mac, made?.duid, made?.client_id]).toEqual(["00:00:5e:00:53:09", "0003000100005e005309", "0100005e005309"]);
  });
});
