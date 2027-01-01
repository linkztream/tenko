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

  it("finds the zone by the longest suffix and says when it has no records yet", async () => {
    show([{ ip: "203.0.113.200", dns_name: "cam-1.lab.example.test" }]);
    await screen.findByTestId("host-dns");
    const r = screen.getByTestId("host-dns-row");
    expect(within(r).getByTestId("host-dns-empty").textContent).toBe("Not in lab.example.test yet");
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
    /** What the reconciler writes for the address 192.0.2.77 some seconds after it got the name. */
    const written = (zone: string, type: "A" | "PTR") => {
      const like = dnsState().rrsets.get(zone)!.find((s) => s.type === type)!;
      dnsState().rrsets.get(zone)!.push(
        type === "A"
          ? { ...like, name: NAME, origin: "ipam", records: [{ type, address: "192.0.2.77" }] }
          : { ...like, name: "77.2.0.192.in-addr.arpa", origin: "ipam", records: [{ type, target: NAME }] },
      );
    };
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
      written(DNS_IDS.zone.example, "A");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.77"]));
      expect(empties()).toEqual(["reverse: Not in 2.0.192.in-addr.arpa yet"]);
      written(DNS_IDS.zone.reverse, "PTR");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "reverse")).toEqual([`PTR ${NAME}`]));
      const until = count();
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(until);
    });

    it("gives up after a while, and begins anew with another name", async () => {
      const count = reads();
      const [name, setName] = createSignal(NAME);
      show([
        {
          ip: "192.0.2.77",
          get dns_name() {
            return name();
          },
        },
      ]);
      const row = await screen.findByTestId("host-dns-row");
      await vi.advanceTimersByTimeAsync(600_000);
      const end = count();
      expect(end).toBeGreaterThan(5);
      expect(end).toBeLessThan(50);
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(end);
      // An answer that says the same draws nothing anew: a link in the row keeps its focus.
      expect(screen.getByTestId("host-dns-row")).toBe(row);
      setName("scanner.example.test");
      await vi.advanceTimersByTimeAsync(600_000);
      expect(count()).toBe(2 * end);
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
      written(DNS_IDS.zone.example, "A");
      await vi.advanceTimersByTimeAsync(5_000);
      await waitFor(() => expect(records("192.0.2.77", "forward")).toEqual(["A 192.0.2.77"]));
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
