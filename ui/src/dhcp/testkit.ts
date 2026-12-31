// Helpers of the DHCP view tests: the grid rows and their menus (as in the DNS tests), the 501
// answer of a server without the service, the switched-off module, a DHCP change announced to a view, a write that waits for its answer, and the writes a view sent.
import { http, HttpResponse } from "msw";
import { vi } from "vitest";
import { events, type ApiEvent } from "../api/events";
import { db } from "../api/mock/db";
import { server } from "../api/mock/node";
import { dhcpStubs } from "../api/mock/routes-dhcp";
import type { SentValue } from "./model";
import type { OptionValueInput } from "./types";

/** Values a test gives the server itself, without the field that a page has to send them from. */
export const givenValues = (...values: OptionValueInput[]) => values as SentValue[];

export { cell, loaded, recordWrites, row, rowAction, rowActions, rows, type SentRequest } from "../dns/testkit";

/**
 * Texts that no field reads as octets. A separator stands inside an octet: single digits, a MAC
 * address without all or some of its leading zeros, three digits per group, a cut octet. Or the text
 * is an IP address or a list of them, also one whose groups are whole octets when they are read as
 * hexadecimal, or an address stands beside octets.
 */
export const CUT_OCTETS = [
  ...["1 2", "0x1 2", "0:1:2:3:4:5", "0-1-2-3", "0:0:5e:0:53:1", "00:0:5e:0:53:01", "001.122.334.455", "c0f f00"],
  ...["192.0.2.1", "10.20.30.40", "fe80::", "fd12:3456:789a::10", "2001:0db8:10:20:30:40:50:60"],
  ...["10.20.30.40 10.20.30.41", "2001:0db8:10:20:30:40:50:60 2001:0db8:10:20:30:40:50:61", "c0ff 10.20.30.40", "10.20.30.40. c0ff"],
] as const;

export interface SentWrite {
  url: string;
  method: string;
  body: Record<string, unknown> | undefined;
  /** The `If-Match` header of the write, as sent. */
  ifMatch: string | null;
}

/** Records the writes the views send, with their `If-Match`. */
export function recordIfMatch(): () => SentWrite[] {
  const spy = vi.spyOn(globalThis, "fetch");
  return () =>
    spy.mock.calls
      .map(([url, init]) => ({
        url: String(url),
        method: String(init?.method ?? "GET"),
        body: typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : undefined,
        ifMatch: new Headers(init?.headers).get("if-match"),
      }))
      .filter((call) => call.method !== "GET");
}

/** Watches the subscriptions of what is mounted after it; the function it returns announces a DHCP change to them, a lease unless it names another table. */
export function dhcpChanges(): (table?: string) => void {
  const subscribe = vi.spyOn(events, "subscribe");
  return (table = "dhcp.leases") => {
    const revision = db.revision + 100_000;
    const event: ApiEvent = { topic: "dhcp", type: "dhcp", objects: [], deleted: [], revision, data: { tables: [table], revision } };
    for (const [topic, handler] of subscribe.mock.calls) if (topic === "dhcp") handler(event);
  };
}

/** Holds every DHCP write until the returned function is called; the write then goes on. */
export function holdWrites(): () => void {
  let release = () => {};
  const released = new Promise<void>((resolve) => (release = resolve));
  server.use(
    http.all("/api/v1/dhcp/*", async ({ request }) => {
      if (request.method !== "GET") await released;
    }),
  );
  return release;
}

/** The fields of a form that take a change, by their test id. */
export const openFields = (form: HTMLElement) =>
  [...form.querySelectorAll<HTMLInputElement | HTMLSelectElement>("input, select")].filter((el) => !el.disabled && !("readOnly" in el && el.readOnly)).map((el) => el.dataset.testid);

/** Every DHCP route answers 501, as a server without the service does. */
export function dhcpNotBuilt(): void {
  server.use(...dhcpStubs);
}

/** Every DHCP route answers 404 `sys.route_not_found`, as with the module switched off. */
export function dhcpSwitchedOff(): void {
  server.use(
    http.all("/api/v1/dhcp/*", () =>
      HttpResponse.json(
        { type: "about:blank", status: 404, code: "sys.route_not_found", title: "Not Found", detail: "no such route", params: {} },
        { status: 404, headers: { "content-type": "application/problem+json" } },
      ),
    ),
  );
}

/** Every DHCP route answers 409 `dhcp.module.disabled`, as a server that runs no configuration service does. */
export function dhcpNoService(): void {
  server.use(
    http.all("/api/v1/dhcp/*", () =>
      HttpResponse.json(
        { type: "about:blank", status: 409, code: "dhcp.module.disabled", title: "Conflict", detail: "the DHCP module is off", params: {} },
        { status: 409, headers: { "content-type": "application/problem+json" } },
      ),
    ),
  );
}
