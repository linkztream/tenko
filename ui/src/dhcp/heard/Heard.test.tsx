// What the scope page and the DHCP settings page say about the requests of a network, state by
// state (docs/dhcp.md section 9.9): the words claim what the node counted and no more. A test that
// begins with "row" holds that row of the design.
import { screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { nodeStatusOf } from "../../api/mock/dhcp-leases-model";
import { DHCP_IDS } from "../../api/mock/dhcp-model";
import { server } from "../../api/mock/node";
import { dhcpState } from "../../api/mock/routes-dhcp";
import { axeViolations } from "../../app/testing/axe";
import { renderRoute } from "../../app/testing/render";
import { signInAlex } from "../../auth/account/testkit";
import { session, setSessionForTest } from "../../auth/session";
import { formatDateTime, setLocale, t } from "../../i18n";
import { rolesAre, STOPPED_AT } from "../../nodes/testkit";
import type { NodeStatus } from "../leases/model";
import ScopePage from "../ScopePage";
import DhcpSettingsPage from "../settings/DhcpSettingsPage";
import { POLL_MS } from "./Heard";
import type { HeardScope } from "./model";

const SINCE = "2026-11-02T06:00:00Z";
const LAST = "2026-11-02T08:15:30Z";
const LATER = "2026-11-02T08:20:00Z";
const INACTIVE = "Requests from this network have reached Tenko. It does not answer them while the scope is inactive. To see that they still arrive, turn a device's network off and on.";
const NONE = "Tenko has counted no request from this network since Nov 2, 2026, 6:00:00 AM. That proves nothing on a quiet network: turn a device's network off and on.";

// An address alone is a listener for relay agents, which hears no device on the server's own link.
const WHERE =
  "To add a listener, write an address of this server in listen under [dhcp] in tenko.toml, and restart Tenko. An address alone hears only what a relay agent sends on: for the network that the server itself is on, add mode = \"direct\" and the interface.";

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  vi.restoreAllMocks();
  setSessionForTest(null);
  await setLocale("en");
});

/** The row of the LAN, 192.0.2.0/24, in the report. */
const lan = (row: Partial<HeardScope> = {}): HeardScope => ({ scope: DHCP_IDS.lan, network: "192.0.2.0/24", served: false, since: SINCE, ...row });
const relayed = { last: LAST, relay: "192.0.2.1" };
const listed = { listed: true, trust_any: false, refused: [], unlogged: 0, relayed: [], any_link: [] };
const refusal = { source: "192.0.2.7", relay: "192.0.2.1", count: 3, first: SINCE, last: LATER, seen_before: false };

/** The node answers with this report from now on; answers how often it was read, and how often the system status was. */
function reports(heard: HeardScope[], rest: Partial<NodeStatus> = {}) {
  const reads = { node: 0, status: 0 };
  server.use(
    http.get("/api/v1/nodes/:id/dhcp", () => {
      reads.node += 1;
      return HttpResponse.json({ ...nodeStatusOf({ leases: [], events: [] }, 1), relays: listed, heard, ...rest });
    }),
    http.get("/api/v1/system/status", () => {
      reads.status += 1;
    }),
  );
  return reads;
}

/** Holds the clock of the block and of nothing else: `tick` lets one interval of it go by, `running` counts the ones that still run. */
function pollClock() {
  const running = new Map<unknown, () => void>();
  const start = globalThis.setInterval;
  const stop = globalThis.clearInterval;
  vi.spyOn(globalThis, "setInterval").mockImplementation(((handler: () => void, ms?: number) => {
    if (ms !== POLL_MS) return start(handler, ms);
    const id = Symbol("poll");
    running.set(id, handler);
    return id;
  }) as unknown as typeof setInterval);
  vi.spyOn(globalThis, "clearInterval").mockImplementation((id) => {
    if (!running.delete(id)) stop(id);
  });
  return { tick: () => [...running.values()].forEach((handler) => handler()), running: () => running.size };
}

/** The node refuses the report; answers how often it was asked. */
function refuses(status: number, code: string) {
  const reads = { node: 0 };
  server.use(
    http.get("/api/v1/nodes/:id/dhcp", () => {
      reads.node += 1;
      return HttpResponse.json({ type: "about:blank", status, code, title: "No", detail: "no", params: {} }, { status, headers: { "content-type": "application/problem+json" } });
    }),
  );
  return reads;
}

const stored = () => dhcpState().scopes.find((s) => s.prefix === DHCP_IDS.lan)!;
const openScope = (prefix: string = DHCP_IDS.lan) => renderRoute(ScopePage, { url: `/dhcp/scopes/${prefix}`, path: "/dhcp/scopes/:prefix/:tab?" });
const openSettings = () => renderRoute(DhcpSettingsPage, { url: "/settings/dhcp", path: "/settings/dhcp" });
const block = () => screen.findByTestId("scope-heard");
/** The test ids of the lines the block shows, without the two that always stand last. */
const lines = (el: HTMLElement) => {
  const all = [...el.querySelectorAll<HTMLElement>("[data-testid]")].map((line) => line.dataset.testid);
  expect(all.slice(-2)).toEqual(["heard-not-counted", "heard-node"]);
  return all.slice(0, -2);
};

describe("a scope that is inactive", () => {
  beforeEach(() => {
    stored().enabled = false;
  });

  it("row 1: a request through a relay agent has reached Tenko, and is not answered", async () => {
    reports([lan(relayed)]);
    const view = openScope();
    const el = await block();
    expect(lines(el)).toEqual(["heard-last", "heard-inactive"]);
    expect(within(el).getByTestId("heard-last").textContent).toBe("The last request counted here reached Tenko at Nov 2, 2026, 8:15:30 AM, through the relay agent 192.0.2.1.");
    expect(within(el).getByTestId("heard-inactive").textContent).toBe(INACTIVE);
    expect(within(el).getByRole("heading").textContent).toBe("Requests from this network");
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("row 3: a request that came directly says so", async () => {
    reports([lan({ last: LAST })]);
    openScope();
    const el = await block();
    expect(lines(el)).toEqual(["heard-last", "heard-inactive"]);
    expect(within(el).getByTestId("heard-last").textContent).toBe("The last request counted here reached Tenko at Nov 2, 2026, 8:15:30 AM, directly, on this server's own link.");
  });

  it("row 5: does not say that Tenko is silent while its role still serves the scope", async () => {
    reports([lan({ ...relayed, served: true })]);
    openScope();
    expect(lines(await block())).toEqual(["heard-last"]);
  });

  it("row 7: names a refused relay agent of the network until a later request counts", async () => {
    const relays = { ...listed, refused: [refusal] };
    reports([lan()], { relays });
    const first = openScope();
    expect(lines(await block())).toEqual(["heard-none", "heard-refused"]);
    expect(screen.getByTestId("heard-refused").textContent).toBe("This server refused relay agents: see DHCP settings.");
    expect(within(screen.getByTestId("heard-refused")).getByRole("link").getAttribute("href")).toBe("/settings/dhcp");
    first.unmount();
    for (const [row, entry, shown] of [
      // Older than the refusal, and newer than it.
      [relayed, refusal, true],
      [{ ...relayed, last: "2026-11-02T08:20:01Z" }, refusal, false],
      // A trusted relay agent that named the network as its link, and one that has nothing to do with it.
      [{}, { ...refusal, relay: "198.51.100.1", link: "192.0.2.0/24" }, true],
      [{}, { ...refusal, relay: "198.51.100.1", link: "198.51.100.0/24" }, false],
      [{}, { ...refusal, relay: "198.51.100.1", count: 1 }, false],
    ] as const) {
      reports([lan(row)], { relays: { ...listed, refused: [entry] } });
      const view = openScope();
      expect(lines(await block()).includes("heard-refused"), JSON.stringify([row, entry])).toBe(shown);
      view.unmount();
    }
  });

  it("row 7: names a refused relay agent whose last address was of another network, while nothing was counted", async () => {
    // The log keeps the last address alone, so a gateway of several networks hides the others.
    const gateway = { ...refusal, relay: "198.51.100.1" };
    const other = (last: string): HeardScope => ({ scope: DHCP_IDS.iot, network: "198.51.100.0/24", served: true, since: SINCE, last, relay: gateway.source });
    for (const [heard, entry, shown] of [
      [[lan()], gateway, true],
      // A request of this network was counted, or one that the same sender relayed later: it is trusted now.
      [[lan(relayed)], gateway, false],
      [[lan(), other(LAST)], gateway, true],
      [[lan(), other("2026-11-02T08:20:01Z")], gateway, false],
      // A DHCPv6 relay agent says nothing about a DHCPv4 network.
      [[lan()], { ...gateway, source: "2001:db8:ff::1", relay: "2001:db8:2::1" }, false],
    ] as const) {
      reports([...heard], { relays: { ...listed, refused: [entry] } });
      const view = openScope();
      expect(lines(await block()).includes("heard-refused"), JSON.stringify([heard, entry])).toBe(shown);
      view.unmount();
    }
  });

  it("row 7: gives a reader who is no administrator the name of the page without a link", async () => {
    setSessionForTest({ ...session()!, roles: ["viewer"] });
    reports([lan()], { relays: { ...listed, refused: [refusal] } });
    openScope();
    const line = within(await block()).getByTestId("heard-refused");
    expect(line.textContent).toBe("This server refused relay agents: see DHCP settings.");
    expect(within(line).queryByRole("link")).toBeNull();
  });

  it("row 17: keeps the last time alone while the node cannot be read", async () => {
    const clock = pollClock();
    const relays = { ...listed, refused: [refusal] };
    const all = ["heard-last", "heard-inactive", "heard-refused"];
    reports([lan(relayed)], { relays });
    const view = openScope();
    expect(lines(await block())).toEqual(all);
    refuses(503, "sys.not_ready");
    clock.tick();
    await waitFor(() => expect(lines(screen.getByTestId("scope-heard"))).toEqual(["heard-last"]));
    // How long ago it was could be wrong: a later request may have come.
    expect(screen.getByTestId("scope-heard").querySelector("time")).toBeNull();
    reports([lan(relayed)], { relays });
    await waitFor(() => {
      clock.tick();
      expect(lines(screen.getByTestId("scope-heard"))).toEqual(all);
    });
    view.unmount();
    // Nothing was counted, or the server heard nothing by its own fault: neither is known now.
    for (const rest of [{}, { serving: false, listeners: [] }]) {
      reports([lan()], rest);
      const quiet = openScope();
      await block();
      refuses(503, "sys.not_ready");
      clock.tick();
      await waitFor(() => expect(screen.queryByTestId("scope-heard")).toBeNull());
      quiet.unmount();
    }
  });

  it("row 9: says why a scope of a shared network may count nothing", async () => {
    stored().shared_network = DHCP_IDS.sharedNetwork;
    reports([lan()]);
    const quiet = openScope();
    const el = await block();
    expect(lines(el)).toEqual(["heard-none", "heard-shared"]);
    expect(within(el).getByTestId("heard-shared").textContent).toContain("look at the other scopes too");
    quiet.unmount();
    reports([lan(relayed)]);
    openScope();
    expect(lines(await block())).toEqual(["heard-last", "heard-inactive"]);
  });

  it("row 14: says since when nothing was counted, and never that nothing ever was", async () => {
    reports([lan()]);
    openScope();
    const el = await block();
    expect(lines(el)).toEqual(["heard-none"]);
    expect(within(el).getByTestId("heard-none").textContent).toBe(NONE);
    expect(el.textContent).not.toMatch(/never|aldrig/i);
  });

  it("row 16: says nothing about a scope that the role has not taken yet", async () => {
    const reads = reports([]);
    openScope();
    await screen.findByTestId("scope-name");
    await waitFor(() => expect(reads.node).toBeGreaterThan(0));
    expect(screen.queryByTestId("scope-heard")).toBeNull();
  });

  it("speaks Swedish", async () => {
    await setLocale("sv");
    reports([lan(relayed)]);
    openScope();
    const el = await block();
    expect(within(el).getByRole("heading").textContent).toBe("Förfrågningar från nätet");
    expect(within(el).getByTestId("heard-last").textContent).toBe("Den senaste räknade förfrågan nådde Tenko 2 nov. 2026 08:15:30, via reläagenten 192.0.2.1.");
    expect(within(el).getByTestId("heard-inactive").textContent).toBe("Förfrågningar från nätet har nått Tenko. Tenko svarar inte på dem medan omfånget är inaktivt. Slå av och på nätverket på en enhet för att se att de fortfarande når fram.");
  });
});

describe("a scope that is active", () => {
  it("rows 5, 12 and 18: gives the time, what does not count and which node says so", async () => {
    reports([lan({ ...relayed, served: true })], { node: 7 });
    openScope();
    const el = await block();
    expect(lines(el)).toEqual(["heard-last"]);
    expect(within(el).getByTestId("heard-not-counted").textContent).toBe("Renewals and other messages that a device sends straight to Tenko do not count.");
    expect(within(el).getByTestId("heard-node").textContent).toBe("Seen by node 7, which shows this page.");
  });

  it("row 5: does not say that the scope is inactive before the role has taken the switch", async () => {
    reports([lan(relayed)]);
    openScope();
    expect(lines(await block())).toEqual(["heard-last"]);
  });

  it("row 15: puts the server's own fault in place of a quiet network, and keeps the last time", async () => {
    const proxy = { address: "192.0.2.10", mode: "proxy", port: 4011, workers: 1 } as const;
    for (const [rest, why, words] of [
      [{ unready: "dhcp_worker_ended" }, "worker_ended", "A part of the DHCP role on node 1 has stopped. Restart the service."],
      [{ serving: false, listeners: [] }, "not_serving", "The DHCP role on node 1 has no listener or has stopped, so it answers no DHCP request."],
      [{ listeners: [proxy] }, "no_listener", "This server has no DHCPv4 listener, so it hears no request from this network."],
    ] as const) {
      const status = rest as unknown as Partial<NodeStatus>;
      reports([lan({ served: true })], status);
      const quiet = openScope();
      expect(lines(await block())).toEqual(["heard-deaf"]);
      expect(screen.getByTestId("heard-deaf").dataset.key).toBe(why);
      expect(screen.getByTestId("heard-deaf").textContent).toBe(words);
      // Where a listener is made, when that is what is missing.
      expect(screen.getByTestId("scope-heard").textContent?.includes(WHERE)).toBe(why !== "worker_ended");
      quiet.unmount();
      stored().enabled = false;
      reports([lan(relayed)], status);
      const heard = openScope();
      expect(lines(await block())).toEqual(["heard-last", "heard-deaf"]);
      heard.unmount();
      stored().enabled = true;
    }
  });

  it("row 15: a DHCPv6 scope looks at the DHCPv6 listeners", async () => {
    const v6: HeardScope = { scope: DHCP_IDS.lanV6, network: "2001:db8:0:10::/64", served: true, since: SINCE };
    reports([v6]);
    const without = openScope(DHCP_IDS.lanV6);
    expect(lines(await block())).toEqual(["heard-deaf"]);
    expect(screen.getByTestId("heard-deaf").textContent).toBe("This server has no DHCPv6 listener, so it hears no request from this network.");
    without.unmount();
    reports([v6], { listeners6: [{ address: "2001:db8:0:10::10", mode: "relay", port: 547, workers: 1 }] });
    openScope(DHCP_IDS.lanV6);
    expect(lines(await block())).toEqual(["heard-none"]);
  });

  it("row 17: shows a new time without a reload, and reads the node alone and only while the page is visible", async () => {
    const clock = pollClock();
    reports([lan({ served: true })]);
    const view = openScope();
    await screen.findByTestId("heard-none");
    const after = reports([lan({ ...relayed, served: true })]);
    expect(POLL_MS).toBeLessThan(5000);
    clock.tick();
    expect((await screen.findByTestId("heard-last")).dataset.value).toBe(LAST);
    expect(after).toEqual({ node: 1, status: 0 });
    // A read that fails leaves the time: it is still true.
    const failed = refuses(503, "sys.not_ready");
    clock.tick();
    await waitFor(() => expect(failed.node).toBe(1));
    expect(screen.getByTestId("heard-last").dataset.value).toBe(LAST);
    // Nobody looks at a hidden page: it asks nothing until it is shown again.
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    const unseen = reports([lan({ ...relayed, last: LATER, served: true })]);
    clock.tick();
    // A request sent after the tick has its answer: one of the block would have been counted before it.
    await api.get("/api/v1/system/status");
    expect(unseen).toEqual({ node: 0, status: 1 });
    // Shown again it asks at once, without waiting for the clock.
    hidden.mockReturnValue(false);
    document.dispatchEvent(new Event("visibilitychange"));
    await waitFor(() => expect(screen.getByTestId("heard-last").dataset.value).toBe(LATER));
    expect(unseen).toEqual({ node: 1, status: 1 });
    view.unmount();
    document.dispatchEvent(new Event("visibilitychange"));
    await api.get("/api/v1/system/status");
    expect([unseen, clock.running()]).toEqual([{ node: 1, status: 2 }, 0]);
  });

  it("row 17: a read that gets no answer is a failed one, and the next goes out", async () => {
    const clock = pollClock();
    const late: AbortController[] = [];
    vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
      expect(ms).toBe(15_000);
      late.push(new AbortController());
      return late.at(-1)!.signal;
    });
    reports([lan({ ...relayed, served: true })]);
    openScope();
    await screen.findByTestId("heard-last");
    const ago = () => screen.getByTestId("scope-heard").querySelector("time");
    expect(ago()).not.toBeNull();
    server.use(http.get("/api/v1/nodes/:id/dhcp", () => new Promise<never>(() => undefined)));
    clock.tick();
    await waitFor(() => expect(late).toHaveLength(2));
    late.at(-1)!.abort(new DOMException("The time is up.", "TimeoutError"));
    await waitFor(() => expect(ago()).toBeNull());
    expect(screen.getByTestId("heard-last").dataset.value).toBe(LAST);
    reports([lan({ ...relayed, last: LATER, served: true })]);
    clock.tick();
    await waitFor(() => expect(screen.getByTestId("heard-last").dataset.value).toBe(LATER));
    expect(ago()).not.toBeNull();
  });

  it("row 17: reads the report in a browser that cannot join two signals", async () => {
    // As a browser of before 2024 answers, which has no such function.
    vi.spyOn(AbortSignal, "any").mockImplementation(() => {
      throw new TypeError("AbortSignal.any is not a function");
    });
    reports([lan({ ...relayed, served: true })]);
    openScope();
    expect((await screen.findByTestId("heard-last")).dataset.value).toBe(LAST);
  });

  it("row 17: a read that ends after the page is left asks for nothing more", async () => {
    const reads = reports([lan({ ...relayed, served: true })]);
    let answer!: () => void;
    const held = new Promise<void>((resolve) => (answer = resolve));
    const asked = vi.fn();
    // Falls through to the status of the mock once it is let go.
    server.use(
      http.get("/api/v1/system/status", async () => {
        asked();
        await held;
      }),
    );
    const view = openScope();
    await waitFor(() => expect(asked).toHaveBeenCalledOnce());
    view.unmount();
    answer();
    // Asked one after the other: the report of the block would have been counted before the last answer.
    for (let i = 0; i < 3; i += 1) await api.get("/api/v1/system/status");
    expect(reads).toEqual({ node: 0, status: 4 });
  });

  it("says how long ago the last request was, and the time moves on without another answer of the node", async () => {
    // The clock of the browser ticks once a second, and may stand just before a request that came now.
    const clock = vi.spyOn(Date, "now").mockImplementation(() => Date.parse(LAST) - 1000);
    const poll = pollClock();
    const reads = reports([lan({ ...relayed, served: true })]);
    openScope();
    await screen.findByTestId("heard-last");
    const ago = () => screen.getByTestId("heard-last").nextElementSibling?.textContent;
    await waitFor(() => expect(ago()).toBe("That was 1 second ago."));
    for (const minutes of [14, 15]) {
      clock.mockImplementation(() => Date.parse(LAST) + minutes * 60_000);
      await waitFor(() => expect(ago()).toBe(`That was ${minutes} minutes ago.`));
    }
    // A clock that is behind the server's cannot tell: an old request would stand as a new one.
    clock.mockImplementation(() => Date.parse(LAST) - 60_000);
    await waitFor(() => expect(ago()).toBeUndefined());
    expect(screen.getByTestId("heard-last").dataset.value).toBe(LAST);
    expect([reads.node, poll.running()]).toEqual([1, 1]);
  });

  it("row 18: says that a node does not run the role", async () => {
    refuses(409, "dhcp.node.not_dhcp");
    openScope();
    const notice = within(await block()).getByTestId("heard-not-dhcp");
    expect(notice.textContent).toContain("does not run");
    // Where the role is switched on, by the names that the page has there. Not how: --roles can pin the roles.
    expect(notice.textContent).toContain(`The page Nodes shows the roles of this server, under ${t("nodes.roles.self_title")}, and where they are changed.`);
    expect(within(notice).getByRole("link", { name: "Nodes" }).getAttribute("href")).toBe("/nodes");
  });

  it("row 18: says that the role is stopped on the machine, who can start it again and what it then serves", async () => {
    const clock = pollClock();
    refuses(409, "dhcp.node.not_dhcp");
    rolesAre(["controller", "dhcp"], ["dhcp"]);
    const view = openScope();
    const notice = within(await block()).getByTestId("heard-stopped");
    expect(notice.textContent).toBe(
      `The administrator of this machine stopped the role(s) dhcp (last changed ${formatDateTime(STOPPED_AT)}). Nothing the controllers store or send lifts the stop; only the administrator of the machine can, there, with sudo /usr/local/sbin/tenko dhcp start (on Windows in an elevated PowerShell). If the node has the DHCP role, every active DHCP scope then serves clients again: before that, untick Serve clients on the Settings tab of each scope that must not.`,
    );
    // By the names that the page has there.
    expect([t("dhcp.scope.field.enabled"), t("dhcp.scope.tab.settings")]).toEqual(["Serve clients", "Settings"]);
    expect(screen.queryByTestId("heard-not-dhcp")).toBeNull();
    expect(await axeViolations(view.container)).toEqual([]);
    // Started again without a reload of the page.
    reports([lan(relayed)]);
    clock.tick();
    await screen.findByTestId("heard-last");
    expect(screen.queryByTestId("heard-stopped")).toBeNull();
  });

  it("row 18: a stop on a node that was not given the role does not hide where the role is switched on", async () => {
    refuses(409, "dhcp.node.not_dhcp");
    rolesAre(["controller", "dns"], ["dns", "dhcp"]);
    openScope();
    expect(within(await block()).getByTestId("heard-not-dhcp")).toBeTruthy();
    expect(screen.queryByTestId("heard-stopped")).toBeNull();
  });

  it("row 18: names the file of a stop that cannot be read, and what the role then serves", async () => {
    refuses(409, "dhcp.node.not_dhcp");
    rolesAre(["controller", "dhcp"], ["dns", "dhcp"], {
      findings: [{ code: "node.roles.local_stop_unreadable", detail: "no", params: { file: "/etc/tenko/local-stop", problem: "it names no role" } }],
    });
    openScope();
    const text = within(await block()).getByTestId("heard-stopped").textContent;
    expect(text).toContain("The local stop /etc/tenko/local-stop cannot be read (it names no role)");
    // Also on Windows, which has no root; the service reads the file only when it starts.
    expect(text).toContain("Fix or remove the file as the administrator of the machine, and restart the service.");
    expect(text).toContain("every active DHCP scope then serves clients again");
  });

  it("row 18: does not send a reader to an editor that --roles pins", async () => {
    refuses(409, "dhcp.node.not_dhcp");
    // The stored set is from before the pin, and the node does not use it.
    rolesAre(["controller", "dns"], ["dhcp"], { pinned: true });
    openScope();
    expect(within(await block()).getByTestId("heard-stopped")).toBeTruthy();
    expect(screen.queryByTestId("heard-not-dhcp")).toBeNull();
  });

  it("row 18: says nothing about the role while it is not known why it does not run", async () => {
    refuses(409, "dhcp.node.not_dhcp");
    const asked = vi.fn();
    server.use(
      http.get("/api/v1/nodes/:id/roles", () => {
        asked();
        return HttpResponse.json({ type: "about:blank", status: 503, code: "node.roles.store", title: "No", detail: "no" }, { status: 503, headers: { "content-type": "application/problem+json" } });
      }),
    );
    openScope();
    await waitFor(() => expect(asked).toHaveBeenCalled());
    await api.get("/api/v1/system/status");
    expect(screen.queryByTestId("scope-heard")).toBeNull();
  });

  it("row 19: shows a reader without the right to the node no block and no error, and asks once", async () => {
    const clock = pollClock();
    const asked = refuses(403, "sys.forbidden");
    openScope();
    await screen.findByTestId("util-pool_size");
    await waitFor(() => expect([asked.node, clock.running()]).toEqual([1, 0]));
    document.dispatchEvent(new Event("visibilitychange"));
    await api.get("/api/v1/system/status");
    expect(asked.node).toBe(1);
    expect(screen.queryByTestId("scope-heard")).toBeNull();
    expect(screen.queryByTestId("error-notice")).toBeNull();
  });
});

describe("the DHCP settings page", () => {
  const v6: HeardScope = { scope: DHCP_IDS.lanV6, network: "2001:db8:0:10::/64", served: true, since: SINCE };
  const list = () => screen.findByTestId("settings-heard");
  const told = (el: HTMLElement) => within(el).getAllByTestId("heard-row").map((row) => [row.dataset.key, row.textContent]);

  it("lists every scope with its last request or since when there was none", async () => {
    const both = { listeners6: [{ address: "2001:db8:0:10::10", mode: "relay", port: 547, workers: 1 }] } as Partial<NodeStatus>;
    reports([lan(relayed), v6], both);
    const view = openSettings();
    const el = await list();
    expect(told(el)).toEqual([
      ["192.0.2.0/24", "The last request counted here reached Tenko at Nov 2, 2026, 8:15:30 AM, through the relay agent 192.0.2.1."],
      ["2001:db8:0:10::/64", NONE],
    ]);
    expect(within(el).queryByTestId("heard-deaf")).toBeNull();
    expect(within(el).getByRole("link", { name: "192.0.2.0/24" }).getAttribute("href")).toBe(`/dhcp/scopes/${DHCP_IDS.lan}`);
    expect(within(el).getAllByTestId("heard-node")).toHaveLength(1);
    expect(within(el).getAllByTestId("heard-not-counted")).toHaveLength(1);
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("row 15: says once why the server hears nothing", async () => {
    reports([lan(relayed), v6]);
    const family = openSettings();
    let el = await list();
    expect(within(el).getAllByTestId("heard-deaf").map((n) => n.textContent)).toEqual(["This server has no DHCPv6 listener, so it hears no request from the DHCPv6 networks."]);
    expect(told(el)[1]).toEqual(["2001:db8:0:10::/64", "\u2014"]);
    expect(within(el).getAllByText(WHERE, { exact: false })).toHaveLength(1);
    family.unmount();
    reports([lan(relayed), v6], { unready: "dhcp_worker_ended" });
    openSettings();
    el = await list();
    expect(within(el).getAllByTestId("heard-deaf").map((n) => n.dataset.key)).toEqual(["worker_ended"]);
    expect(told(el).map(([, words]) => words === "\u2014")).toEqual([false, true]);
  });

  it("keeps the link that has the focus when the report is read again", async () => {
    const clock = pollClock();
    reports([lan()]);
    openSettings();
    const link = within(await list()).getByRole("link");
    link.focus();
    reports([lan(relayed)]);
    clock.tick();
    await waitFor(() => expect(screen.getByTestId("heard-row").dataset.value).toBe(LAST));
    expect(document.activeElement).toBe(link);
  });

  it("row 17: keeps the last times alone while the node cannot be read", async () => {
    const clock = pollClock();
    // The second network has a listener and counted nothing; the third has no listener.
    reports([lan(relayed), lan({ scope: DHCP_IDS.iot, network: "198.51.100.0/24" }), v6]);
    openSettings();
    const el = await list();
    expect(within(el).getAllByTestId("heard-deaf")).toHaveLength(1);
    expect(told(el)[1]).toEqual(["198.51.100.0/24", NONE]);
    const [counted] = told(el);
    refuses(503, "sys.not_ready");
    clock.tick();
    await waitFor(() => expect(within(el).queryByTestId("heard-deaf")).toBeNull());
    expect(told(el)).toEqual([counted, ["198.51.100.0/24", "\u2014"], ["2001:db8:0:10::/64", "\u2014"]]);
  });

  it("row 18: says that the role is stopped on the machine, in Swedish too", async () => {
    await setLocale("sv");
    refuses(409, "dhcp.node.not_dhcp");
    rolesAre(["controller", "dhcp"], ["dhcp"]);
    openSettings();
    expect(within(await list()).getByTestId("heard-stopped").textContent).toBe(
      `Maskinens administratör stoppade rollen/rollerna dhcp (senast ändrat ${formatDateTime(STOPPED_AT)}). Inget som kontrollerna lagrar eller skickar häver stoppet; det kan bara maskinens administratör göra, på maskinen, med sudo /usr/local/sbin/tenko dhcp start (i Windows i ett PowerShell-fönster som körs som administratör). Om noden har DHCP-rollen betjänar varje aktivt DHCP-omfång då klienter igen. Bocka före det ur Betjäna klienter på fliken Inställningar i de omfång som inte ska göra det.`,
    );
    expect([t("dhcp.scope.field.enabled"), t("dhcp.scope.tab.settings")]).toEqual(["Betjäna klienter", "Inställningar"]);
  });

  it("row 19: shows nothing when the node cannot be read", async () => {
    const clock = pollClock();
    const asked = refuses(403, "sys.forbidden");
    openSettings();
    await screen.findByTestId("dhcp-settings-form");
    await waitFor(() => expect([asked.node > 0, clock.running()]).toEqual([true, 0]));
    expect(screen.queryByTestId("settings-heard")).toBeNull();
  });
});
