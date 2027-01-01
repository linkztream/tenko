// The DNS records block of the host and address pages: the A, AAAA and PTR records of each
// address from the zones that hold its name and its reverse name, "no zone in Tenko" where none
// does, and nothing at all while the module is off or the server has no DNS service.
import { render, screen, waitFor, within } from "@solidjs/testing-library";
import { MemoryRouter, createMemoryHistory } from "@solidjs/router";
import { createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DNS_IDS } from "../api/mock/dns-model";
import { dnsState, dnsStubs } from "../api/mock/routes-dns";
import { failing, server } from "../api/mock/node";
import { axeViolations } from "../app/testing/axe";
import { signInAlex } from "../auth/account/testkit";
import { setSessionForTest } from "../auth/session";
import { setLocale } from "../i18n";
import { resetModules, setModulesForTest } from "../updates/modules";
import { DnsRecords, type DnsAddress } from "./DnsRecords";

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  setSessionForTest(null);
  resetModules();
  await setLocale("en");
});

function show(addresses: DnsAddress[]) {
  const history = createMemoryHistory();
  history.set({ value: "/ipam/hosts/nas.example.test" });
  return render(() => (
    <MemoryRouter history={history}>{[{ path: "*rest", component: () => <DnsRecords addresses={addresses} /> }]}</MemoryRouter>
  ));
}

const records = (ip: string, kind: string) =>
  within(screen.getAllByTestId("host-dns-row").find((r) => r.dataset.key === ip) as HTMLElement)
    .queryAllByTestId("host-dns-record")
    .filter((r) => r.dataset.kind === kind)
    .map((r) => r.dataset.key);

describe("the DNS records of a host", () => {
  it("shows the name and reverse records of each address", async () => {
    const view = show([
      { ip: "192.0.2.1", dns_name: "gw.example.test" },
      { ip: "2001:db8:0:10::1", dns_name: "gw.example.test" },
    ]);
    await screen.findByTestId("host-dns");
    expect(records("192.0.2.1", "forward")).toEqual(["A 192.0.2.1"]);
    expect(records("2001:db8:0:10::1", "forward")).toEqual(["AAAA 2001:db8:0:10::1"]);
    expect(records("192.0.2.1", "reverse")).toEqual(["PTR gw.example.test"]);
    const v6 = screen.getAllByTestId("host-dns-row").find((r) => r.dataset.key === "2001:db8:0:10::1") as HTMLElement;
    expect(within(v6).getByTestId("host-dns-none").dataset.kind).toBe("reverse");
    expect(within(v6).getAllByTestId("host-dns-zone")[0]?.textContent).toBe("example.test");
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("finds the zone by the longest suffix, and promises no record in a zone that another server keeps", async () => {
    show([{ ip: "203.0.113.200", dns_name: "cam-1.lab.example.test" }]);
    await screen.findByTestId("host-dns");
    const r = screen.getByTestId("host-dns-row");
    // lab.example.test is a secondary zone; example.test above it is a primary one.
    expect(within(r).getByTestId("host-dns-empty").textContent).toBe("–");
    expect(within(r).getByTestId("host-dns-none").dataset.kind).toBe("reverse");
  });

  it("says no zone in Tenko for a name outside every zone", async () => {
    show([{ ip: "198.51.100.7", dns_name: "printer.other.test" }]);
    await screen.findByTestId("host-dns");
    expect(screen.getAllByTestId("host-dns-none").map((n) => [n.dataset.kind, n.textContent])).toEqual([
      ["forward", "No zone in Tenko"],
      ["reverse", "No zone in Tenko"],
    ]);
  });

  it("goes away with the last address of the host", async () => {
    const [addresses, setAddresses] = createSignal<DnsAddress[]>([{ ip: "192.0.2.1", dns_name: "gw.example.test" }]);
    const history = createMemoryHistory();
    history.set({ value: "/ipam/hosts/nas.example.test" });
    render(() => <MemoryRouter history={history}>{[{ path: "*rest", component: () => <DnsRecords addresses={addresses()} /> }]}</MemoryRouter>);
    await screen.findByTestId("host-dns");
    setAddresses([]);
    await waitFor(() => expect(screen.queryByTestId("host-dns")).toBeNull());
  });

  it("shows nothing while the DNS module is off", async () => {
    setModulesForTest(["ipam"]);
    show([{ ip: "192.0.2.11", dns_name: "nas.example.test" }]);
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByTestId("host-dns")).toBeNull();
  });

  it("shows nothing while the server has no DNS service", async () => {
    server.use(...dnsStubs);
    show([{ ip: "192.0.2.11", dns_name: "nas.example.test" }]);
    await waitFor(() => expect(screen.queryByTestId("host-dns")).toBeNull());
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByTestId("host-dns")).toBeNull();
  });

  describe("while IPAM has not written the records yet", () => {
    beforeEach(() => void vi.useFakeTimers({ shouldAdvanceTime: true }));
    afterEach(() => void vi.useRealTimers());

    const NAME = "printer.example.test";
    /** What the reconciler makes of the records of the address 192.0.2.77 and its name, some seconds after a change; no data removes them. */
    const written = (zone: string, type: "A" | "PTR", ...data: string[]) => {
      const sets = dnsState().rrsets.get(zone)!;
      const like = sets.find((s) => s.type === type)!;
      const name = type === "A" ? NAME : "77.2.0.192.in-addr.arpa";
      const rest = sets.filter((s) => s.name !== name);
      const records = data.map((d) => (type === "A" ? { type, address: d } : { type, target: d }));
      dnsState().rrsets.set(zone, records.length ? [...rest, { ...like, name, origin: "ipam", records }] : rest);
    };
    /** Shows one address that changes while the page is open. */
    const showChanging = (first: DnsAddress) => {
      const [address, setAddress] = createSignal(first);
      const history = createMemoryHistory();
      history.set({ value: "/ipam/hosts/nas.example.test" });
      render(() => <MemoryRouter history={history}>{[{ path: "*rest", component: () => <DnsRecords addresses={[address()]} /> }]}</MemoryRouter>);
      return setAddress;
    };
    const cells = () => [...screen.getByTestId("host-dns-row").querySelectorAll("td")].map((td) => td.textContent);
    /** Counts the reads of the block: each asks for the zones once. */
    const reads = () => {
      const asked = vi.spyOn(globalThis, "fetch");
      return () => asked.mock.calls.filter(([url]) => new URL(String(url), location.href).pathname === "/api/v1/dns/zones").length;
    };
    const empties = () => screen.queryAllByTestId("host-dns-empty").map((e) => `${e.dataset.kind}: ${e.textContent}`);

    it("shows them without a new visit, and reads no more then", async () => {
      const count = reads();
      show([{ ip: "192.0.2.77", dns_name: NAME }]);
      await screen.findByTestId("host-dns");
      expect(empties()).toEqual(["forward: Not in example.test yet", "reverse: Not in 2.0.192.in-addr.arpa yet"]);
      written(DNS_IDS.zone.example, "A", "192.0.2.77");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.77"]));
      expect(empties()).toEqual(["reverse: Not in 2.0.192.in-addr.arpa yet"]);
      written(DNS_IDS.zone.reverse, "PTR", NAME);
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "reverse")).toEqual([`PTR ${NAME}`]));
      const until = count();
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(until);
    });

    it("gives up after a while, and begins anew with another name", async () => {
      const count = reads();
      const change = showChanging({ ip: "192.0.2.77", dns_name: NAME });
      const row = await screen.findByTestId("host-dns-row");
      await vi.advanceTimersByTimeAsync(600_000);
      const end = count();
      expect(end).toBeGreaterThan(5);
      expect(end).toBeLessThan(50);
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(end);
      // An answer that says the same draws nothing anew: a link in the row keeps its focus.
      expect(screen.getByTestId("host-dns-row")).toBe(row);
      // Something keeps IPAM from writing them: the page promises them no longer.
      expect(cells()).toEqual(["192.0.2.77", "–", "–"]);
      change({ ip: "192.0.2.77", dns_name: "scanner.example.test" });
      await waitFor(() => expect(empties()).toEqual(["forward: Not in example.test yet", "reverse: Not in 2.0.192.in-addr.arpa yet"]));
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(2 * end);
    });

    it("does not take the records of another address or of an old name for the new ones", async () => {
      written(DNS_IDS.zone.example, "A", "192.0.2.10");
      written(DNS_IDS.zone.reverse, "PTR", "old.example.test");
      show([{ ip: "192.0.2.77", dns_name: NAME }]);
      await screen.findByTestId("host-dns");
      expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.10"]);
      expect(records("192.0.2.77", "reverse")).toEqual(["PTR old.example.test"]);
      written(DNS_IDS.zone.example, "A", "192.0.2.10", "192.0.2.77");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.10", "A 192.0.2.77"]));
      written(DNS_IDS.zone.reverse, "PTR", NAME);
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "reverse")).toEqual([`PTR ${NAME}`]));
    });

    it.each([
      ["the name is removed", { ip: "192.0.2.77" }],
      ["the address is deleted", { ip: "192.0.2.77", dns_name: NAME, meta: { deleted: { at: "2026-10-17T12:00:00Z", by: { kind: "system", component: "api" } } } }],
    ] satisfies [string, DnsAddress][])("shows that the records are gone after %s, and reads no more then", async (_, after) => {
      const count = reads();
      written(DNS_IDS.zone.example, "A", "192.0.2.77");
      written(DNS_IDS.zone.reverse, "PTR", NAME);
      const change = showChanging({ ip: "192.0.2.77", dns_name: NAME });
      await screen.findByTestId("host-dns");
      expect(records("192.0.2.77", "reverse")).toEqual([`PTR ${NAME}`]);
      change(after);
      await vi.advanceTimersByTimeAsync(1_000);
      written(DNS_IDS.zone.example, "A");
      written(DNS_IDS.zone.reverse, "PTR");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(cells()).toEqual(["192.0.2.77", "–", "–"]));
      const until = count();
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(until);
    });

    it("waits for a planned address from when it is active", async () => {
      const count = reads();
      const change = showChanging({ ip: "192.0.2.77", dns_name: NAME, status: "planned" });
      await screen.findByTestId("host-dns");
      expect(cells()).toEqual(["192.0.2.77", "–", "–"]);
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(1);
      change({ ip: "192.0.2.77", dns_name: NAME, status: "active" });
      await waitFor(() => expect(empties()).toEqual(["forward: Not in example.test yet", "reverse: Not in 2.0.192.in-addr.arpa yet"]));
    });

    it("waits for nothing in a zone that another server keeps", async () => {
      const count = reads();
      show([{ ip: "203.0.113.200", dns_name: "cam-1.lab.example.test" }]);
      await screen.findByTestId("host-dns");
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(1);
    });

    it("does not read in a hidden browser tab, and goes on when it shows again", async () => {
      const count = reads();
      const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
      show([{ ip: "192.0.2.77", dns_name: NAME }]);
      await screen.findByTestId("host-dns");
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(1);
      written(DNS_IDS.zone.example, "A", "192.0.2.77");
      hidden.mockRestore();
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.77"]));
    });

    it("keeps what it shows when one of these reads fails, and goes on", async () => {
      show([{ ip: "192.0.2.77", dns_name: NAME }]);
      await screen.findByTestId("host-dns");
      const zones = failing("/api/v1/dns/zones");
      await waitFor(async () => {
        await vi.advanceTimersByTimeAsync(1_000);
        expect(zones.asked()).toBeGreaterThan(0);
      });
      await vi.advanceTimersByTimeAsync(1_000);
      expect(screen.getByTestId("host-dns")).toBeTruthy();
      zones.over();
      written(DNS_IDS.zone.example, "A", "192.0.2.77");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.77"]));
    });

    it("goes on after an outage that is longer than the wait", async () => {
      const count = reads();
      show([{ ip: "192.0.2.77", dns_name: NAME }]);
      await screen.findByTestId("host-dns");
      const zones = failing("/api/v1/dns/zones");
      await vi.advanceTimersByTimeAsync(600_000);
      expect(zones.asked()).toBeGreaterThan(20);
      // No answer says that the records will not come.
      expect(empties()).toEqual(["forward: Not in example.test yet", "reverse: Not in 2.0.192.in-addr.arpa yet"]);
      zones.over();
      written(DNS_IDS.zone.example, "A", "192.0.2.77");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.77"]));
      // The reverse record never comes: the answered reads have their bound still.
      await vi.advanceTimersByTimeAsync(600_000);
      const end = count();
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(end);
    });

    it.each([
      ["with", NAME],
      ["without", undefined],
    ])("shows the alias at the reverse name in a network smaller than /24 for an address %s a DNS name, and waits for nothing there", async (_, name) => {
      const sets = dnsState().rrsets.get(DNS_IDS.zone.reverse)!;
      const like = sets.find((s) => s.type === "PTR")!;
      // What IPAM writes for every address of 192.0.2.64/26 (RFC 2317); the PTR stands in the zone of the network.
      const alias = { ...like, type: "CNAME", name: "77.2.0.192.in-addr.arpa", origin: "ipam" as const, records: [{ type: "CNAME" as const, target: "77.64/26.2.0.192.in-addr.arpa" }] };
      dnsState().rrsets.set(DNS_IDS.zone.reverse, [...sets, alias]);
      written(DNS_IDS.zone.example, "A", "192.0.2.77");
      const count = reads();
      show([{ ip: "192.0.2.77", dns_name: name }]);
      await screen.findByTestId("host-dns");
      expect(records("192.0.2.77", "reverse")).toEqual(["CNAME 77.64/26.2.0.192.in-addr.arpa"]);
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(1);
    });

    it("waits for nothing for an address without a DNS name", async () => {
      const count = reads();
      show([{ ip: "192.0.2.77" }]);
      const row = await screen.findByTestId("host-dns-row");
      expect([...row.querySelectorAll("td")].map((td) => td.textContent)).toEqual(["192.0.2.77", "–", "–"]);
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(1);
    });
  });
});
