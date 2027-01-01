// The page Move from Windows. A test that begins with P and a number holds that row of the design:
// what the page says of the file before the button, what the button makes and in which order, that
// it makes only what is missing and writes nothing over, and what is left to do afterwards.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import { nodeStatusOf } from "../../api/mock/dhcp-leases-model";
import { DHCP_IDS } from "../../api/mock/dhcp-model";
import { IPAM_IDS, ipamState } from "../../api/mock/ipam/api";
import { failing, server } from "../../api/mock/node";
import { dhcpState } from "../../api/mock/routes-dhcp";
import type { Prefix, Range } from "../../api/types";
import { axeViolations } from "../../app/testing/axe";
import { renderRoute } from "../../app/testing/render";
import { bridgeMockEvents } from "../../audit/testkit";
import { signInAlex } from "../../auth/account/testkit";
import { signInScopedOperator, signInWithRoles } from "../../auth/scope-testkit";
import { session, setSessionForTest } from "../../auth/session";
import { setLocale } from "../../i18n";
import { createExclusion, createPolicy, createScope, getOptionSet, listPools, putOptionSet, setPool, updateScope, type OptionValueInput, type PoolSet, type ScopeCreate } from "../api";
import { dhcpChanges, givenValues, recordIfMatch } from "../testkit";
import FromWindowsPage from "./FromWindowsPage";
import { CONTENT, moveFile } from "./testkit";

const LEASE = { default_secs: 28_800, min_secs: 28_800, max_secs: 28_800 };
const VALUES: OptionValueInput[] = CONTENT.options;

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  vi.restoreAllMocks();
  setSessionForTest(null);
  await setLocale("en");
});

const open = () => renderRoute(FromWindowsPage, { url: "/dhcp/from-windows", path: "/dhcp/from-windows" });
const choose = (...file: Parameters<typeof moveFile>) => fireEvent.change(screen.getByTestId("field-file"), { target: { files: [moveFile(...file)] } });
const press = async () => fireEvent.click(await screen.findByTestId("windows-prepare"));
const text = (testid: string) => screen.getByTestId(testid).textContent;
/** The lines of a list on the page, by their key. */
const lines = async (testid: string) => Object.fromEntries([...(await screen.findByTestId(testid)).querySelectorAll("li")].map((li) => [li.dataset.key, li]));

const network = () => [...ipamState().data.prefix.values()].find((p) => p.cidr === CONTENT.network && !p.meta.deleted);
const ranges = () => [...ipamState().data.range.values()].filter((r) => r.prefix === network()?.id).map((r) => [r.first, r.last, r.role]);
const scope = () => dhcpState().scopes.find((s) => s.prefix === network()?.id);
const options = () => (dhcpState().optionSets.get(`scope:${network()?.id}`)?.values ?? []).map((v) => [v.code, v.data]);

/** All that Prepare makes, as the mock holds it. */
function expectPrepared() {
  expect(network()).toMatchObject({ role: "network", dns_reverse: "off", vrf: IPAM_IDS.vrf.default, meta: { description: "Office" } });
  expect(ranges()).toEqual([[CONTENT.pool.first, CONTENT.pool.last, "dhcp_pool"]]);
  expect(scope()).toMatchObject({ enabled: false, authoritative: false, ddns: { enabled: false }, lease: LEASE });
  expect(options()).toEqual(CONTENT.options.map((o) => [o.code, o.data]));
}

// The parts, made by hand before the page looks.
async function givenNetwork(dns_reverse: "off" | "managed" | null = "off"): Promise<Prefix> {
  const { item } = await api.post("/api/v1/prefixes", { body: { cidr: CONTENT.network, role: "network", description: "Office" } });
  return dns_reverse === null ? item! : (await api.patch("/api/v1/prefixes/{id}", { path: { id: item!.id }, body: { dns_reverse } })).item!;
}
const givenRange = (prefix: Prefix, first = CONTENT.pool.first, last = CONTENT.pool.last, role: Range["role"] = "dhcp_pool", lease_secs?: number) =>
  api.post("/api/v1/prefixes/{id}/ranges", { path: { id: prefix.id }, body: { first, last, role, ...(lease_secs ? { lease_secs } : {}) } });
const givenScope = (prefix: Prefix, change: Partial<ScopeCreate> = {}) =>
  createScope({ prefix: prefix.id, enabled: false, authoritative: false, ddns: { enabled: false }, lease: LEASE, restricted: false, ...change });
const givenOptions = async (owner: string, values: OptionValueInput[]) => putOptionSet(await getOptionSet(owner), givenValues(...values));
/** All that Prepare makes; the network and its pool. */
async function givenAll(): Promise<{ prefix: Prefix; range: string }> {
  const prefix = await givenNetwork();
  await givenRange(prefix);
  await givenScope(prefix);
  await givenOptions(`scope:${prefix.id}`, VALUES);
  return { prefix, range: (await listPools(prefix.id)).items[0]!.range };
}

describe("before the button", () => {
  it.each([
    ["pins.csv", {}, "That file is for the import page. Choose tenko-prepare.json here."],
    ["tenko-prepare.json", "{", "This is not tenko-prepare.json, or a part of it is missing. Copy it from the Windows server again."],
    ["tenko-prepare.json", { pool: { first: "203.0.113.240", last: "192.0.2.1" } }, "Tenko cannot use this file: the field pool is missing, wrong or unknown."],
    ["tenko-prepare.json", { options: [{ code: 3, data: "cb0071f5" }] }, "Tenko cannot use this file: 203.0.113.245 is the router or a DNS server, and a new device could get the same address. The script must set other addresses aside for new devices."],
  ])("P1: %s with %j is refused in one sentence, and nothing is sent", async (name, content, words) => {
    open();
    choose();
    await screen.findByTestId("windows-prepare");
    const asked = vi.spyOn(globalThis, "fetch");
    choose(content, name);
    await waitFor(() => expect(text("field-error")).toBe(words));
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
    expect(asked).not.toHaveBeenCalled();
    // The right file goes on from there.
    choose();
    await screen.findByTestId("windows-prepare");
    expect(screen.queryByTestId("field-error")).toBeNull();
  });

  it("P2: shows what the file says before anything is made, the router and the DNS servers in words", async () => {
    const writes = recordIfMatch();
    const view = open();
    choose({ name: "<b>Office</b>" });
    await screen.findByTestId("windows-prepare");
    expect(screen.getAllByTestId("windows-main").map((box) => [...box.children].map((el) => el.textContent))).toEqual([
      ["Router", "203.0.113.225"],
      ["DNS servers", "192.0.2.53", "198.51.100.53"],
    ]);
    expect(text("windows-network")).toBe("203.0.113.224/27 <b>Office</b>");
    expect(text("windows-pool")).toBe("203.0.113.240 to 203.0.113.250 (11)");
    expect(text("windows-lease")).toBe("8 hr");
    expect([...screen.getByTestId("windows-options").children].map((el) => el.textContent)).toEqual(["domain-name (15): example.test", "ntp-servers (42): 192.0.2.60"]);
    expect(text("windows-made")).toBe("Tenko has nothing of this yet.");
    expect(screen.getByText(/^The scope is inactive to begin with: Tenko answers nobody/)).toBeTruthy();
    expect(writes()).toEqual([]);
    expect(screen.getByTestId("dhcp-nav").querySelector('[data-key="scopes"]')!.getAttribute("aria-current")).toBe("page");
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("P2: shows the value of every other option, and that many devices take their routes from option 121 or 249", async () => {
    open();
    choose({
      options: [
        ...CONTENT.options.slice(0, 1),
        { code: 1, data: "ff000000" },
        { code: 26, data: "05dc" },
        { code: 66, data: "3230332e302e3131332e36" },
        { code: 67, data: "61e280ae62" },
        { code: 121, data: "00cb007106" },
        { code: 249, data: "00cb007107" },
        { code: 252, data: "687474703a2f2f3230332e302e3131332e362f77" },
      ],
    });
    await screen.findByTestId("windows-prepare");
    expect([...screen.getByTestId("windows-options").children].map((el) => el.textContent)).toEqual([
      "subnet-mask (1): 255.0.0.0",
      "interface-mtu (26): 1500",
      "tftp-server-name (66): 203.0.113.6",
      "boot-file-name (67): 0x61e280ae62",
      "classless-static-route (121): 0.0.0.0/0 via 203.0.113.6",
      "ms-classless-static-route (249): 0.0.0.0/0 via 203.0.113.7",
      "wpad (252): http://203.0.113.6/w",
    ]);
    const [router, dns] = screen.getAllByTestId("windows-main");
    expect([...router!.querySelectorAll(".bad")].map((el) => el.textContent)).toEqual([
      "Many devices use the routes of option 121 instead: 0.0.0.0/0 via 203.0.113.6",
      "Many devices use the routes of option 249 instead: 0.0.0.0/0 via 203.0.113.7",
    ]);
    expect(dns!.textContent).not.toContain("of option");
  });

  it("P2: says of option 43 that Tenko sends it to fewer devices than Windows does, and of no other option", async () => {
    open();
    choose({ options: [...CONTENT.options, { code: 43, data: "0104c0000207" }] });
    await screen.findByTestId("windows-prepare");
    const [ntp, vendor] = [...screen.getByTestId("windows-options").children].slice(-2).map((el) => el.textContent);
    expect(vendor).toBe("vendor-encapsulated-options (43): 0x0104c0000207. Tenko sends it only to a device that asks for it, or to a network boot client that gets a boot file.");
    expect(ntp).toBe("ntp-servers (42): 192.0.2.60");
  });

  it("P2: puts the reader where the file's content begins", async () => {
    open();
    choose();
    await screen.findByTestId("windows-prepare");
    expect(document.activeElement).toBe(screen.getByRole("heading", { name: "This is what the file says. Is it right?" }));
  });

  it("shows nothing of the old file, and has no button, once the field has let go of it", async () => {
    open();
    choose();
    await screen.findByTestId("windows-prepare");
    fireEvent.click(screen.getByTestId("field-file"));
    expect(screen.queryByTestId("windows-main")).toBeNull();
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
  });

  it("P2: says in red that the file has no router", async () => {
    open();
    choose({ options: [] });
    await screen.findByTestId("windows-prepare");
    const [router, dns] = screen.getAllByTestId("windows-main").map((box) => box.querySelector("dd")!);
    expect(router!.textContent).toBe("The file has none. Without a router the devices reach nothing outside their network.");
    expect(router!.className).toBe("bad");
    expect(dns!.textContent).toBe("The file has none. Without a DNS server the devices find no names.");
    expect(text("windows-options")).toBe("None");
  });

  it("P7: names an option of Tenko's server that the file lacks", async () => {
    await givenOptions("server", [{ code: 6, data: "c0000201" }, { code: 66, data: "626f6f74" }, { space: "dhcp6", code: 23, data: "20010db8000000000000000000000001" }]);
    open();
    choose();
    const { server_options, ...rest } = await lines("windows-differences");
    expect(server_options!.textContent).toContain("These options of the Tenko server will reach this network too: tftp-server-name (66).");
    expect(server_options!.querySelector("a")!.getAttribute("href")).toBe("/dhcp/options");
    expect(rest).toEqual({});
    expect(screen.getByTestId("windows-prepare")).toBeTruthy();
  });

  it("P7: does not name an option of the server that the scope has its own of", async () => {
    const { prefix } = await givenAll();
    await givenOptions(`scope:${prefix.id}`, [...VALUES, { code: 66, data: "626f6f7432" }]);
    await givenOptions("server", [{ code: 66, data: "626f6f74" }]);
    open();
    choose();
    expect(Object.keys(await lines("windows-differences"))).toEqual(["options"]);
  });

  it("P7: names the policies that can give a device something else, the scope's own and those of every scope", async () => {
    const { prefix } = await givenAll();
    const condition = { join: "or" as const, terms: [{ class: DHCP_IDS.class }] };
    await createPolicy({ name: "phones", scope: prefix.id, condition });
    await createPolicy({ name: "everywhere", condition });
    await createPolicy({ name: "switched-off", condition, enabled: false });
    open();
    choose();
    const { policies, ...rest } = await lines("windows-differences");
    expect(policies!.textContent).toContain("Policies can give some devices something else: everywhere and phones.");
    expect(policies!.querySelector("a")!.getAttribute("href")).toBe("/dhcp/policies");
    expect(rest).toEqual({});
    expect(screen.getByTestId("windows-prepared")).toBeTruthy();
  });

  it("P9: lists what Windows gives and Tenko will not, by code and reason, and makes the rest", async () => {
    open();
    choose({
      options: [...CONTENT.options, { code: 58, data: "00003840" }, { code: 240, data: "00" }],
      left: [
        { code: 43, level: "scope", reason: "class" },
        { code: 249, level: "reservation", reason: "reservation" },
        { code: 77, level: "server", reason: "unreadable" },
      ],
    });
    const left = await screen.findByTestId("windows-left");
    expect(left.textContent).toContain("Windows gives this, Tenko will not:");
    expect([...left.querySelectorAll("li")].map((li) => li.textContent)).toEqual([
      "dhcp-renewal-time (58): Tenko sets its own value",
      "240: Tenko does not know this code. Define it before you press Prepare, then choose the file again. Define an option",
      "vendor-encapsulated-options (43): only for some devices, by a class or a policy in Windows (on the scope)",
      "ms-classless-static-route (249): only for a reserved address (on a reservation)",
      "77: the script could not read its value (on the server)",
    ]);
    // The one link leads to the definitions: an option that is set there reaches every scope.
    expect(within(left).getByRole("link", { name: "Define an option" }).getAttribute("href")).toBe("/dhcp/options");
    expect(within(left).queryAllByRole("link")).toHaveLength(1);
    expect(left.textContent).toContain("After Prepare you can set options by hand on the scope.");
    expect([...left.querySelectorAll("p")].map((p) => p.textContent)).toEqual([
      "For a reserved address: set the option on the host of the device, after the import on the evening of the move.",
      "For a vendor class: Tenko wants the text that the devices send as option 60. That is not the name of the class in Windows; the DHCP console shows it as the ASCII data of the class, under IPv4, Define Vendor Classes, Edit.",
    ]);
    await press();
    await screen.findByTestId("windows-prepared");
    expectPrepared();
    expect(within(await screen.findByTestId("windows-left")).getByRole("link", { name: "Set options by hand" }).getAttribute("href")).toBe(`/dhcp/scopes/${network()!.id}/options`);
  });

  it("P9: no longer lists an option that somebody has set by hand on the scope; a value of the server is not the one that Windows gives", async () => {
    const { prefix } = await givenAll();
    await givenOptions(`scope:${prefix.id}`, [...VALUES, { code: 43, data: "0104" }]);
    await givenOptions("server", [{ code: 66, data: "626f6f74" }]);
    open();
    choose({
      left: [
        { code: 43, level: "scope", reason: "binary" },
        { code: 43, level: "scope", reason: "class" },
        { code: 66, level: "server", reason: "unreadable" },
        { code: 77, level: "server", reason: "unreadable" },
      ],
    });
    expect((await screen.findByTestId("windows-left")).textContent).not.toContain("For a reserved address");
    expect([...(await screen.findByTestId("windows-left")).querySelectorAll("li")].map((li) => li.textContent)).toEqual([
      "vendor-encapsulated-options (43): only for some devices, by a class or a policy in Windows (on the scope)",
      "tftp-server-name (66): the script could not read its value (on the server)",
      "77: the script could not read its value (on the server)",
    ]);
  });

  it("P9: carries an option that somebody defined in Tenko", async () => {
    dhcpState().optionDefs.push({ ...dhcpState().optionDefs[0]!, id: "0190d1c2-0000-7000-8000-0000000d0240", space: "dhcp4", code: 240, name: "house-code", kind: "binary", array: false });
    open();
    choose({ options: [...CONTENT.options, { code: 240, data: "0a0b" }] });
    await press();
    await screen.findByTestId("windows-prepared");
    expect(options().at(-1)).toEqual([240, "0a0b"]);
    expect(screen.queryByTestId("windows-left")).toBeNull();
  });
});

describe("P3: devices that are new", () => {
  const box = async () => (await screen.findByTestId("field-new_devices")) as HTMLInputElement;
  const sent = (writes: ReturnType<typeof recordIfMatch>) => writes().find((w) => w.url === "/api/v1/dhcp/scopes")!.body;
  const profile = (name: "home" | "hardened") => setSessionForTest({ ...session()!, profile: name });

  it("get an address as the profile has it, and the server decides when nobody touched the box", async () => {
    profile("home");
    const writes = recordIfMatch();
    open();
    choose();
    expect((await box()).checked).toBe(true);
    expect(screen.getByText("Without the tick only devices with a reserved address, or that a MAC filter allows, get one.")).toBeTruthy();
    await press();
    expect((await screen.findByTestId("windows-prepared")).textContent).toContain("When it does, devices that are new get an address too.");
    expect(sent(writes)).not.toHaveProperty("restricted");
  });

  it("get none under Hardened until the person ticks the box", async () => {
    profile("hardened");
    const writes = recordIfMatch();
    open();
    choose();
    expect((await box()).checked).toBe(false);
    fireEvent.click(await box());
    await press();
    await screen.findByTestId("windows-prepared");
    expect(sent(writes)).toHaveProperty("restricted", false);
  });

  it("get none when the profile or the person says so, and the page says it", async () => {
    profile("hardened");
    const writes = recordIfMatch();
    open();
    choose();
    await box();
    await press();
    expect((await screen.findByTestId("windows-prepared")).textContent).toContain("When it does, devices that are new get no address.");
    expect(sent(writes)).toHaveProperty("restricted", true);
  });

  it("are what a scope that exists says, and its box is not for changing", async () => {
    await givenScope(await givenNetwork(), { restricted: true });
    open();
    choose();
    expect([(await box()).checked, (await box()).disabled]).toEqual([false, true]);
  });
});

describe("Prepare", () => {
  it("P4: makes the network, its pool, the scope that is off and its options, and says so", async () => {
    const writes = recordIfMatch();
    const view = open();
    choose();
    await press();
    expect((await screen.findByTestId("windows-prepared")).textContent).toContain("Prepared. Tenko does not answer anybody yet.");
    expectPrepared();
    const { id } = network()!;
    expect(writes().map((w) => [w.method, w.url, w.body])).toEqual([
      ["POST", "/api/v1/prefixes", { cidr: CONTENT.network, role: "network", description: "Office", dns_reverse: "off" }],
      ["POST", `/api/v1/prefixes/${id}/ranges`, { ...CONTENT.pool, role: "dhcp_pool" }],
      ["POST", "/api/v1/dhcp/scopes", { prefix: id, enabled: false, lease: LEASE, authoritative: false, ddns: { enabled: false } }],
      ["PUT", `/api/v1/dhcp/option-sets/scope%3A${id}`, { values: CONTENT.options }],
    ]);
    expect(writes().map((w) => w.ifMatch)).toEqual([null, null, null, '"0"']);
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId("windows-prepared").parentElement);
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("P4: makes the network in the VRF default, also when another VRF has one like it", async () => {
    const { item } = await api.post("/api/v1/prefixes", { body: { cidr: CONTENT.network, role: "network", vrf: IPAM_IDS.vrf.isolated } });
    open();
    choose();
    await press();
    await screen.findByTestId("windows-prepared");
    expect(dhcpState().scopes.some((s) => s.prefix === item!.id)).toBe(false);
    expect([...ipamState().data.prefix.values()].filter((p) => p.cidr === CONTENT.network).map((p) => p.vrf)).toEqual([IPAM_IDS.vrf.isolated, IPAM_IDS.vrf.default]);
  });

  it("P5: pressed twice, makes everything once", async () => {
    const writes = recordIfMatch();
    open();
    choose();
    await press();
    await press();
    await screen.findByTestId("windows-prepared");
    expect(writes()).toHaveLength(4);
    expectPrepared();
  });

  it.each([
    ["the network", ["network"], 3, "Tenko has the network. Prepare makes the rest."],
    ["the network without its reverse DNS", ["bare network"], 4, "Tenko has the network. Prepare makes the rest."],
    ["the pool", ["network", "pool"], 2, "Tenko has the network and the pool. Prepare makes the rest."],
    ["the scope", ["network", "pool", "scope"], 1, "Tenko has the network, the pool, and the scope. Prepare makes the rest."],
    ["all, and somebody deleted the pool", ["network", "scope", "options"], 1, "Tenko has the network, the scope, and the options. Prepare makes the rest."],
    ["all but the reverse DNS", ["bare network", "pool", "scope", "options"], 1, "Tenko has the network, the pool, the scope, and the options. Prepare makes the rest."],
  ])("P5: goes on where it stopped after %s", async (_, has, left, words) => {
    const prefix = await givenNetwork(has.includes("network") ? "off" : null);
    if (has.includes("pool")) await givenRange(prefix);
    if (has.includes("scope")) await givenScope(prefix);
    if (has.includes("options")) await givenOptions(`scope:${prefix.id}`, VALUES);
    const writes = recordIfMatch();
    open();
    choose();
    await waitFor(() => expect(text("windows-made")).toBe(words));
    // Without a setting Tenko can keep the reverse zone already, so the page says that Prepare ends that.
    const reverse = screen.queryByTestId("windows-differences")?.querySelector('[data-key="reverse_off"]');
    if (has.includes("network")) expect(reverse).toBeUndefined();
    else {
      expect(reverse!.textContent).toContain("Prepare sets the reverse zones of 203.0.113.224/27 to Off: Tenko writes no reverse names for it any more. A reverse zone that Tenko has made stays until you delete it.");
      expect(reverse!.querySelector("a")!.getAttribute("href")).toBe(`/ipam/prefixes/${CONTENT.network}`);
    }
    await press();
    await screen.findByTestId("windows-prepared");
    expect(writes()).toHaveLength(left);
    // A network that Tenko has is changed as the page saw it.
    const change = { url: `/api/v1/prefixes/${prefix.id}`, body: { dns_reverse: "off" }, ifMatch: expect.stringMatching(/^"\d+"$/) };
    expect(writes().filter((w) => w.method === "PATCH")).toEqual(has.includes("network") ? [] : [expect.objectContaining(change)]);
    expect(screen.queryByTestId("error-notice")).toBeNull();
    expectPrepared();
  });

  it("P5: says that all is prepared when the same file is chosen again, and sends nothing", async () => {
    await givenAll();
    const writes = recordIfMatch();
    open();
    choose();
    await screen.findByTestId("windows-prepared");
    expect(writes()).toEqual([]);
  });

  it("P10: shows the error of a route and which parts are made, and goes on when it is pressed again", async () => {
    const scopes = failing("/api/v1/dhcp/scopes", "post");
    open();
    choose();
    await press();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.storage");
    await waitFor(() => expect(text("windows-made")).toBe("Tenko has the network and the pool. Prepare makes the rest."));
    expect(screen.queryByTestId("windows-prepared")).toBeNull();
    scopes.over();
    await press();
    await screen.findByTestId("windows-prepared");
    expect(screen.queryByTestId("error-notice")).toBeNull();
    expectPrepared();
  });

  it("P10: names the option whose value Tenko refuses, and what to do about it", async () => {
    open();
    // A name of 101 octets that is cut: the form of option 119 that somebody typed in Windows.
    choose({ options: [...CONTENT.options, { code: 119, data: "6578616d706c652e74657374" }] });
    server.use(
      http.put("/api/v1/dhcp/option-sets/:owner", () =>
        HttpResponse.json({ type: "about:blank", status: 400, code: "dhcp.option.invalid", title: "", detail: "", params: { space: "dhcp4", code: "119", reason: "a label is longer than 63 octets" } }, { status: 400 }),
      ),
    );
    await press();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("dhcp.option.invalid");
    expect(text("windows-refused")).toBe("Tenko refuses the value of domain-search (119). Correct the option in Windows or take it away there, then run the script again. If you take it away, devices no longer get it from Windows either.");
    await waitFor(() => expect(text("windows-made")).toBe("Tenko has the network, the pool, and the scope. Prepare makes the rest."));
    await setLocale("sv");
    expect(text("windows-refused")).toContain("Tar du bort det får enheterna det inte heller från Windows.");
  });

  it("P10: takes the error away when somebody else has made the rest", async () => {
    failing("/api/v1/dhcp/scopes", "post");
    const stop = bridgeMockEvents();
    open();
    choose();
    await press();
    await screen.findByTestId("error-notice");
    server.resetHandlers();
    await givenScope(network()!);
    await givenOptions(`scope:${network()!.id}`, VALUES);
    await screen.findByTestId("windows-prepared");
    expect(screen.queryByTestId("error-notice")).toBeNull();
    stop();
  });

  it("P10: says that it could not read what Tenko has, and has no button until it can", async () => {
    const scopes = failing("/api/v1/dhcp/scopes");
    open();
    choose();
    await screen.findByTestId("error-notice");
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
    scopes.over();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByTestId("windows-prepare");
  });

  it("says no longer that all is prepared when a later read fails", async () => {
    const announce = dhcpChanges();
    open();
    choose();
    await press();
    await screen.findByTestId("windows-prepared");
    failing("/api/v1/dhcp/scopes");
    announce("dhcp.scopes");
    await screen.findByTestId("error-notice");
    expect(screen.queryByTestId("windows-prepared")).toBeNull();
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
  });

  it.each(["dhcp.scopes", "dhcp.option_sets", "dhcp.option_defs", "dhcp.pools", "dhcp.exclusions", "dhcp.policies"])("reads again after a change of %s, and not after a lease", async (table) => {
    const announce = dhcpChanges();
    open();
    choose();
    await screen.findByTestId("windows-prepare");
    const asked = vi.spyOn(globalThis, "fetch");
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      announce();
      vi.advanceTimersByTime(60_000);
      expect(asked).not.toHaveBeenCalled();
      announce(table);
      vi.advanceTimersByTime(60_000);
      expect(asked).toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("P6: something else in Tenko", () => {
  /** Nothing can be pressed, and the lines name what is there. */
  async function expectStopped(kind: string, words: string, href: string) {
    const list = await lines("windows-differences");
    expect(screen.getByRole("alert").textContent).toContain("Tenko has something else for this network and writes nothing over. Change it, then choose the file again.");
    expect(list[kind]!.textContent).toContain(words);
    expect(list[kind]!.querySelector("a")!.getAttribute("href")).toBe(href);
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
  }

  it("names another pool, with a link to the network", async () => {
    await givenRange(await givenNetwork(), "203.0.113.230", "203.0.113.250");
    open();
    choose();
    await expectStopped("ranges", "The network has other ranges: 203.0.113.230\u2013203.0.113.250.", `/ipam/prefixes/${CONTENT.network}`);
  });

  it("names a pool that begins like the file's and ends elsewhere", async () => {
    await givenRange(await givenNetwork(), CONTENT.pool.first, "203.0.113.252");
    open();
    choose();
    await expectStopped("ranges", "203.0.113.240\u2013203.0.113.252", `/ipam/prefixes/${CONTENT.network}`);
  });

  it("names a reserved range at the place of the pool, and not what Prepare would do without it", async () => {
    await givenRange(await givenNetwork(null), CONTENT.pool.first, CONTENT.pool.last, "reserved");
    open();
    choose();
    await expectStopped("ranges", "203.0.113.240\u2013203.0.113.250.", `/ipam/prefixes/${CONTENT.network}`);
    expect(Object.keys(await lines("windows-differences"))).toEqual(["ranges"]);
  });

  it("names the pool when it has a lease time of its own, also before there is a scope", async () => {
    await givenRange(await givenNetwork(), CONTENT.pool.first, CONTENT.pool.last, "dhcp_pool", 604_800);
    open();
    choose();
    await expectStopped("ranges", "The network has other ranges: 203.0.113.240\u2013203.0.113.250 (Lease time: 7 days).", `/ipam/prefixes/${CONTENT.network}`);
  });

  it("takes a pool whose own lease time is the file's", async () => {
    await givenRange(await givenNetwork(), CONTENT.pool.first, CONTENT.pool.last, "dhcp_pool", CONTENT.lease_secs);
    open();
    choose();
    await press();
    await screen.findByTestId("windows-prepared");
  });

  it.each<[string, PoolSet, OptionValueInput[]]>([
    ["lease time", { lease: { ...LEASE, max_secs: 604_800 } }, []],
    ["classes", { classes: [DHCP_IDS.class] }, []],
    ["router", {}, [{ code: 3, data: "cb0071fe" }]],
  ])("names the pool that has another %s than the scope", async (_, settings, values) => {
    const { prefix, range } = await givenAll();
    await setPool({ range, revision: 0 }, settings);
    await givenOptions(`pool:${range}`, values);
    open();
    choose();
    await expectStopped("scope", "The scope has other settings than the file: Pools.", `/dhcp/scopes/${prefix.id}`);
  });

  it("takes a pool that repeats the file, and names an option that only the pool has", async () => {
    const { range } = await givenAll();
    await setPool({ range, revision: 0 }, { lease: LEASE });
    await givenOptions(`pool:${range}`, [CONTENT.options[0]!, { code: 66, data: "626f6f74" }]);
    open();
    choose();
    await screen.findByTestId("windows-prepared");
    const { options, ...rest } = await lines("windows-differences");
    expect(options!.textContent).toContain("The scope and the file have different options: tftp-server-name (66).");
    expect(rest).toEqual({});
  });

  it("names an exclusion that takes addresses from the pool, and not one beside it", async () => {
    const { prefix } = await givenAll();
    await createExclusion(prefix.id, { first: "203.0.113.226", last: "203.0.113.239" });
    const stop = bridgeMockEvents();
    open();
    choose();
    await screen.findByTestId("windows-prepared");
    expect(screen.queryByTestId("windows-differences")).toBeNull();
    await createExclusion(prefix.id, { first: "203.0.113.241", last: "203.0.113.250" });
    await expectStopped("scope", "The scope has other settings than the file: Exclusions.", `/dhcp/scopes/${prefix.id}`);
    stop();
  });

  it("names a second pool beside the right one", async () => {
    const prefix = await givenNetwork();
    await givenRange(prefix);
    await givenRange(prefix, "203.0.113.226", "203.0.113.230");
    open();
    choose();
    await expectStopped("ranges", "203.0.113.226\u2013203.0.113.230", `/ipam/prefixes/${CONTENT.network}`);
  });

  it("names a range for something else that overlaps the pool", async () => {
    await givenRange(await givenNetwork(), "203.0.113.250", "203.0.113.252", "reserved");
    open();
    choose();
    await expectStopped("ranges", "203.0.113.250\u2013203.0.113.252", `/ipam/prefixes/${CONTENT.network}`);
  });

  it("names a range for something else beside the pool, which hinders nothing", async () => {
    await givenRange(await givenNetwork(), "203.0.113.226", "203.0.113.230", "infrastructure");
    open();
    choose();
    expect((await lines("windows-differences")).ranges!.textContent).toContain("The network has other ranges: 203.0.113.226\u2013203.0.113.230.");
    await press();
    await screen.findByTestId("windows-prepared");
  });

  it("names a reverse zone that somebody asked for", async () => {
    await givenNetwork("managed");
    open();
    choose();
    await expectStopped("reverse", "Set its reverse zones to Off.", `/ipam/prefixes/${CONTENT.network}`);
  });

  it.each<[string, Partial<ScopeCreate>]>([
    ["Shared network", { shared_network: DHCP_IDS.sharedNetwork }],
    ["Lease times", { lease: { ...LEASE, max_secs: 604_800 } }],
    ["Authoritative", { authoritative: true }],
    ["DDNS", { ddns: { enabled: true } }],
    ["Server identifier", { server_id: "203.0.113.226" }],
    ["Admitted classes", { classes: [DHCP_IDS.class] }],
  ])("names another %s of the scope", async (label, change) => {
    const prefix = await givenNetwork();
    await givenRange(prefix);
    await givenScope(prefix, change);
    open();
    choose();
    await expectStopped("scope", `The scope has other settings than the file: ${label}.`, `/dhcp/scopes/${prefix.id}`);
  });

  it("names other options and writes nothing over them", async () => {
    const prefix = await givenNetwork();
    await givenRange(prefix);
    await givenScope(prefix);
    await givenOptions(`scope:${prefix.id}`, [{ code: 3, data: "cb0071fe" }]);
    open();
    choose();
    await expectStopped("options", "routers (3)", `/dhcp/scopes/${prefix.id}/options`);
    expect(options()).toEqual([[3, "cb0071fe"]]);
  });

  it("takes an option that somebody added to the file's own, and names it", async () => {
    const prefix = await givenNetwork();
    await givenRange(prefix);
    await givenScope(prefix);
    await givenOptions(`scope:${prefix.id}`, [...VALUES, { code: 43, data: "0104" }]);
    open();
    choose();
    await screen.findByTestId("windows-prepared");
    expect((await lines("windows-differences")).options!.textContent).toContain("vendor-encapsulated-options (43)");
  });

  it("follows a change that takes the difference away", async () => {
    const prefix = await givenNetwork();
    const { item } = await givenRange(prefix, "203.0.113.230", "203.0.113.250");
    const stop = bridgeMockEvents();
    open();
    choose();
    await screen.findByTestId("windows-differences");
    await api.delete("/api/v1/ranges/{id}", { path: { id: item!.id } });
    await screen.findByTestId("windows-prepare");
    stop();
  });

  it("sees at the press what came after the page was read", async () => {
    open();
    choose();
    await screen.findByTestId("windows-prepare");
    await givenRange(await givenNetwork(), "203.0.113.230", "203.0.113.250");
    const writes = recordIfMatch();
    await press();
    await screen.findByTestId("windows-differences");
    expect(writes()).toEqual([]);
  });

  it("writes no options over those that came between the scope and its options", async () => {
    server.use(
      http.post("/api/v1/dhcp/scopes", async ({ request }) => {
        const body = (await request.clone().json()) as ScopeCreate;
        // The mock makes the scope after this handler; the options are there when they are read.
        dhcpState().optionSets.set(`scope:${body.prefix}`, { path: `scope:${body.prefix}`, values: [{ space: "dhcp4", code: 3, data: "cb0071fe" }], updated: dhcpState().scopes[0]!.updated, revision: 7 });
      }),
    );
    open();
    choose();
    await press();
    await lines("windows-differences");
    expect(options()).toEqual([[3, "cb0071fe"]]);
    expect(screen.queryByTestId("windows-prepared")).toBeNull();
  });
});

describe("P8: a scope that is on", () => {
  it("is left alone, and the page says that Tenko serves the network", async () => {
    const writes = recordIfMatch();
    open();
    choose({ network: "192.0.2.0/24", pool: { first: "192.0.2.200", last: "192.0.2.210" } });
    const serving = await screen.findByTestId("windows-serving");
    expect(serving.textContent).toContain("Tenko serves this network already. Nothing is changed.");
    expect(within(serving).getByRole("link").getAttribute("href")).toBe(`/dhcp/scopes/${DHCP_IDS.lan}`);
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
    expect(screen.queryByTestId("windows-differences")).toBeNull();
    expect(writes()).toEqual([]);
  });

  it("is found in another VRF too: Tenko chooses the scope by the address alone", async () => {
    const { item } = await api.post("/api/v1/prefixes", { body: { cidr: "203.0.113.0/24", role: "network", vrf: IPAM_IDS.vrf.isolated } });
    await createScope({ prefix: item!.id, enabled: true });
    open();
    choose();
    expect(within(await screen.findByRole("alert")).getByRole("link").getAttribute("href")).toBe(`/dhcp/scopes/${item!.id}`);
    expect(text("windows-serving")).toContain("Tenko serves this network already.");
    expect(screen.queryByTestId("windows-prepare")).toBeNull();
  });

  it("does not say Prepared any longer when somebody switches it on", async () => {
    const stop = bridgeMockEvents();
    open();
    choose();
    await press();
    await screen.findByTestId("windows-prepared");
    await updateScope({ prefix: network()!.id, revision: scope()!.revision }, { enabled: true });
    await screen.findByTestId("windows-serving");
    expect(screen.queryByTestId("windows-prepared")).toBeNull();
    stop();
  });
});

describe("P11: after Prepare", () => {
  /** The node says of the prepared network what `report` holds. */
  const reports = (report: { last?: string; listeners?: [] }) =>
    server.use(
      http.get("/api/v1/nodes/:id/dhcp", () => {
        const node = nodeStatusOf({ leases: [], events: [] }, 1);
        const heard = [{ scope: network()?.id, network: CONTENT.network, served: false, since: "2026-12-31T06:00:00Z", ...(report.last ? { last: report.last, relay: "203.0.113.225" } : {}) }];
        return HttpResponse.json({ ...node, heard, ...(report.listeners ? { listeners: report.listeners } : {}) });
      }),
    );
  const prepared = async () => {
    open();
    choose();
    await press();
    await screen.findByTestId("windows-prepared");
  };

  it("names the preview of the list with a link to Import, and whether Tenko hears the network", async () => {
    reports({ last: "2026-12-31T08:15:30Z" });
    await prepared();
    const next = screen.getByTestId("windows-next");
    expect(next.textContent).toContain("Choose pins-preview.csv under Import, look at the preview and discard the upload. It must say 0 to update, but for devices that you have reserved in Tenko yourself, at the same address with the same MAC address. Tenko cannot see here whether you have done this. To see this list again, choose the file again.");
    expect(within(next).getByRole("link").getAttribute("href")).toBe("/ipam/import");
    const heard = await screen.findByTestId("scope-heard");
    expect(within(heard).getByTestId("heard-last").textContent).toContain("through the relay agent 203.0.113.225");
  });

  it("says why Tenko hears nothing, in the words of the scope's page", async () => {
    reports({ listeners: [] });
    await prepared();
    expect((await screen.findByTestId("heard-deaf")).dataset.key).toBe("no_listener");
  });
});

describe("P12: without the right to write", () => {
  it.each([
    ["a viewer", () => signInWithRoles(["viewer"])],
    ["an operator of some networks", signInScopedOperator],
  ])("tells %s which rights the page takes, and has no field", async (_, signIn) => {
    await signIn();
    open();
    expect(text("windows-rights")).toContain("the right to change both IPAM and DHCP, on every network");
    expect(screen.queryByTestId("field-file")).toBeNull();
  });
});

it("speaks Swedish", async () => {
  await setLocale("sv");
  open();
  choose({ left: [{ code: 43, level: "server", reason: "binary" }] });
  expect((await screen.findByTestId("windows-left")).textContent).toContain("Det här ger Windows, men inte Tenko:");
  await press();
  expect((await screen.findByTestId("windows-prepared")).textContent).toContain("Förberett. Tenko svarar inte någon än.");
});
