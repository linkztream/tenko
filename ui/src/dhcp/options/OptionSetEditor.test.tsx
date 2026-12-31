// The option set editor on its own, on the option set of the server: a value input by the type of
// each option (a list of addresses, a number, true or false, text, names, classless routes, octets,
// a flag), the typed data it sends, a code without a known type as hexadecimal, removing a row, the
// refusals under the row they name or at the top, the read-only view, and what is being typed while
// the definitions change or cannot be read. The dialog around it: when it closes, and what its button says.
import { fireEvent, render, screen, waitFor, within } from "@solidjs/testing-library";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DHCP_IDS } from "../../api/mock/dhcp-model";
import { server } from "../../api/mock/node";
import { dhcpState } from "../../api/mock/routes-dhcp";
import { axeViolations } from "../../app/testing/axe";
import { IconSprite } from "../../components/Icon";
import { Toasts } from "../../components/toast";
import { signInAlex } from "../../auth/account/testkit";
import { setSessionForTest } from "../../auth/session";
import { setLocale } from "../../i18n";
import { CUT_OCTETS, dhcpChanges, recordIfMatch } from "../testkit";
import type { OptionKind } from "../types";
import { OptionSetDialog } from "./OptionSetDialog";
import { OptionSetEditor } from "./OptionSetEditor";

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  setSessionForTest(null);
  await setLocale("en");
});

function mount(props: { owner?: string; canWrite?: boolean; space?: "dhcp4" | "dhcp6" | "both" } = {}) {
  const view = render(() => (
    <>
      <IconSprite />
      <OptionSetEditor owner={props.owner ?? "server"} label="Options of the server" canWrite={props.canWrite ?? true} space={props.space} />
      <Toasts />
    </>
  ));
  return view;
}

const rowsOf = () => screen.getAllByTestId("optset-row");
const rowOf = (key: string) => rowsOf().find((r) => r.dataset.key === key) as HTMLElement;
const loaded = () => waitFor(() => expect(screen.getAllByTestId("optset-row").length).toBeGreaterThan(0));
const add = (value: string) => fireEvent.change(screen.getByTestId("optset-add"), { target: { value } });
const type = (key: string, text: string) => fireEvent.input(within(rowOf(key)).getByTestId("optset-value"), { target: { value: text } });
const serverSet = () => dhcpState().optionSets.get("server");
const addCode = (code: string) => {
  fireEvent.input(screen.getByTestId("optset-add-code"), { target: { value: code } });
  fireEvent.click(screen.getByTestId("optset-add-code-go"));
};
const valueOf = (key: string) => (within(rowOf(key)).getByTestId("optset-value") as HTMLInputElement).value;

describe("the option set editor", () => {
  it("shows the options of the set with their names and types, and is accessible", async () => {
    const view = mount();
    await loaded();
    expect(rowsOf().map((r) => r.dataset.key)).toEqual(["dhcp4:6", "dhcp4:15"]);
    const dns = rowOf("dhcp4:6");
    expect(dns.textContent).toContain("domain-name-servers");
    expect(dns.textContent).toContain("IPv4 address, list");
    expect((within(dns).getByTestId("optset-value") as HTMLTextAreaElement).value).toBe("192.0.2.53");
    expect((within(rowOf("dhcp4:15")).getByTestId("optset-value") as HTMLInputElement).value).toBe("example.test");
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("says what parts two values of an option that takes several, and either of them works", async () => {
    mount();
    await loaded();
    const dns = within(rowOf("dhcp4:6")).getByTestId("optset-value");
    const help = document.getElementById(dns.getAttribute("aria-describedby")!);
    expect(help?.textContent).toBe("Several values: a space or a comma between them.");
    expect(within(rowOf("dhcp4:15")).getByTestId("optset-value").getAttribute("aria-describedby")).toBeNull();
    for (const text of ["192.0.2.53 192.0.2.54", "192.0.2.53,192.0.2.54"]) {
      type("dhcp4:6", text);
      fireEvent.click(screen.getByTestId("optset-save"));
      await waitFor(() => expect(valueOf("dhcp4:6")).toBe("192.0.2.53, 192.0.2.54"));
    }
  });

  it("offers the codes of the catalog and the definitions that are not in the set and are not the server's own", async () => {
    mount();
    await loaded();
    const options = Array.from((screen.getByTestId("optset-add") as HTMLSelectElement).options).map((o) => o.value);
    expect(options).toContain("dhcp4|3");
    expect(options).toContain("dhcp4|230");
    expect(options).not.toContain("dhcp4|6");
    expect(options).not.toContain("dhcp4|54");
    expect(options).not.toContain("dhcp4|51");
  });

  it("types each value by the type of its option and sends the typed data", async () => {
    const writes = recordIfMatch();
    mount();
    await loaded();
    add("dhcp4|3");
    type("dhcp4:3", "192.0.2.1");
    add("dhcp4|19");
    fireEvent.change(within(rowOf("dhcp4:19")).getByTestId("optset-value"), { target: { value: "false" } });
    add("dhcp4|2");
    type("dhcp4:2", "-3600");
    add("dhcp4|119");
    type("dhcp4:119", "example.test, lab.example.test");
    add("dhcp4|121");
    type("dhcp4:121", "203.0.113.0/24 via 192.0.2.1");
    add("dhcp4|43");
    type("dhcp4:43", "c0:ff");
    add("dhcp4|230");
    type("dhcp4:230", "4");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()?.values).toHaveLength(9));
    const sent = writes().find((w) => w.method === "PUT");
    expect((sent?.body as { values: unknown[] }).values).toEqual([
      { code: 6, data: "c0000235" },
      { code: 15, data: "6578616d706c652e74657374" },
      { code: 3, typed: { ipv4: { values: ["192.0.2.1"] } } },
      { code: 19, typed: { bool: [false] } },
      { code: 2, typed: { signed: -3600 } },
      { code: 119, typed: { names: ["example.test", "lab.example.test"] } },
      { code: 121, typed: { routes: [{ destination: "203.0.113.0/24", router: "192.0.2.1" }] } },
      { code: 43, typed: { binary: "c0ff" } },
      { code: 230, typed: { unsigned: [4] } },
    ]);
    // Read back, the routes and the octets show the way they were typed.
    await waitFor(() => expect((within(rowOf("dhcp4:121")).getByTestId("optset-value") as HTMLTextAreaElement).value).toBe("203.0.113.0/24 via 192.0.2.1"));
    expect(serverSet()?.values.find((v) => v.code === 43)?.data).toBe("c0ff");
  });

  // Octets the server takes for each type. The text of the field does not say all of them: a line
  // break, capitals in a name, the bits of a route after its width, a value without octets.
  const STORED: Readonly<Record<OptionKind, string>> = {
    ipv4_address: "c0000235",
    ipv6_address: "20010db8000000000000000000000053",
    ipv6_prefix: "3020010db8001200000000000000000000",
    u8: "40",
    u16: "05dc",
    u32: "ffffffff",
    i32: "fffff1f0",
    bool: "00",
    string: "610a",
    fqdn: "034c414200",
    classless_routes: "14cb007fc0000201",
    binary: "",
    empty: "",
  };

  it("sends a stored value of every type back as its octets when another row is edited", async () => {
    const kinds = Object.entries(STORED) as [OptionKind, string][];
    const def = dhcpState().optionDefs[0]!;
    dhcpState().optionDefs = kinds.map(([kind], i) => ({ ...def, id: `def-${kind}`, code: 231 + i, name: `site-${kind}`, kind, array: false }));
    serverSet()!.values.push(...kinds.map(([, data], i) => ({ space: "dhcp4", code: 231 + i, data })));
    const shown = () => rowsOf().slice(2).map((row) => [row.textContent, (within(row).queryByTestId("optset-value") as HTMLInputElement | null)?.value]);
    const writes = recordIfMatch();
    mount();
    await loaded();
    const before = shown();
    type("dhcp4:15", "edited.example.test");
    fireEvent.click(screen.getByTestId("optset-save"));
    await screen.findByText("Options saved");
    expect((writes()[0]?.body as { values: unknown[] }).values).toEqual([
      { code: 6, data: "c0000235" },
      { code: 15, typed: { text: "edited.example.test" } },
      ...kinds.map(([, data], i) => ({ code: 231 + i, data })),
    ]);
    // Read again, the octets have their type: every row shows as before the save.
    await waitFor(() => expect((screen.getByTestId("optset-save") as HTMLButtonElement).disabled).toBe(false));
    expect(shown()).toEqual(before);
  });

  it.each([
    { what: "keeps the octets of a name that is typed again as it was", kind: "fqdn", sent: { code: 230, data: STORED.fqdn } },
    { what: "stores what the field shows when a text with a line break is typed again, which is its octets", kind: "string", sent: { code: 230, data: STORED.string } },
  ] as const)("$what", async ({ kind, sent }) => {
    dhcpState().optionDefs[0]!.kind = kind;
    serverSet()!.values.push({ space: "dhcp4", code: 230, data: STORED[kind] });
    const writes = recordIfMatch();
    mount();
    await loaded();
    const text = valueOf("dhcp4:230");
    type("dhcp4:230", "other");
    type("dhcp4:230", text);
    fireEvent.click(screen.getByTestId("optset-save"));
    await screen.findByText("Options saved");
    expect((writes()[0]?.body as { values: unknown[] }).values[2]).toEqual(sent);
  });

  it("shows a text with a line break as octets, and says how it is edited as text", async () => {
    dhcpState().optionDefs[0]!.kind = "string";
    serverSet()!.values.push({ space: "dhcp4", code: 230, data: STORED.string });
    const writes = recordIfMatch();
    mount();
    await loaded();
    expect(valueOf("dhcp4:230")).toBe(STORED.string);
    expect(rowOf("dhcp4:230").textContent).toContain("(in hexadecimal; to edit it as its type, remove the row and add the option again)");
    fireEvent.click(within(rowOf("dhcp4:230")).getByTestId("optset-remove"));
    add("dhcp4|230");
    expect(rowOf("dhcp4:230").textContent).toContain("Text");
    type("dhcp4:230", "a");
    fireEvent.click(screen.getByTestId("optset-save"));
    await screen.findByText("Options saved");
    expect((writes()[0]?.body as { values: unknown[] }).values[2]).toEqual({ code: 230, typed: { text: "a" } });
  });

  it("writes a stored value anew when its row is removed and added again", async () => {
    dhcpState().optionDefs[0]!.kind = "fqdn";
    serverSet()!.values.push({ space: "dhcp4", code: 230, data: STORED.fqdn });
    mount();
    await loaded();
    const text = valueOf("dhcp4:230");
    fireEvent.click(within(rowOf("dhcp4:230")).getByTestId("optset-remove"));
    add("dhcp4|230");
    type("dhcp4:230", text);
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()?.values[2]?.data).toBe("036c616200"));
  });

  it("names what is wrong with a value under its row and sends nothing", async () => {
    const writes = recordIfMatch();
    mount();
    await loaded();
    add("dhcp4|26");
    type("dhcp4:26", "70000");
    add("dhcp4|121");
    type("dhcp4:121", "203.0.113.0/24");
    type("dhcp4:15", "");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(screen.getAllByTestId("optset-row-error").map((e) => e.dataset.key)).toEqual(["dhcp4:15", "dhcp4:26", "dhcp4:121"]));
    expect(screen.getAllByTestId("optset-row-error").map((e) => e.textContent)).toEqual([
      "Enter a value.",
      "A number is out of range for this option.",
      "Enter one route per line: destination via router.",
    ]);
    expect(writes()).toHaveLength(0);
  });

  it("edits a code without a known type as hexadecimal", async () => {
    mount();
    await loaded();
    fireEvent.input(screen.getByTestId("optset-add-code"), { target: { value: "x" } });
    fireEvent.click(screen.getByTestId("optset-add-code-go"));
    expect(screen.getByTestId("optset-code-error").textContent).toBe("Enter a code from 1 to 254.");
    fireEvent.input(screen.getByTestId("optset-add-code"), { target: { value: "200" } });
    fireEvent.click(screen.getByTestId("optset-add-code-go"));
    const raw = rowOf("dhcp4:200");
    expect(raw.textContent).toContain("no known type");
    type("dhcp4:200", "zz");
    fireEvent.click(screen.getByTestId("optset-save"));
    expect((await screen.findByTestId("optset-row-error")).textContent).toBe("Enter whole octets in hexadecimal, two digits for each octet, such as c0ff. An IP address is not accepted.");
  });

  it.each(CUT_OCTETS)("refuses %j, an address or cut octets, with and without a known type", async (text) => {
    const writes = recordIfMatch();
    mount();
    await loaded();
    add("dhcp4|43");
    type("dhcp4:43", text);
    addCode("200");
    type("dhcp4:200", text);
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(screen.getAllByTestId("optset-row-error").map((e) => e.dataset.key)).toEqual(["dhcp4:43", "dhcp4:200"]));
    expect(writes()).toHaveLength(0);
  });

  it("shows the refusal of the server under the row of its code and keeps what was typed", async () => {
    mount();
    await loaded();
    fireEvent.input(screen.getByTestId("optset-add-code"), { target: { value: "200" } });
    fireEvent.click(screen.getByTestId("optset-add-code-go"));
    type("dhcp4:200", "c0ff");
    fireEvent.click(screen.getByTestId("optset-save"));
    const error = await screen.findByTestId("optset-row-error");
    expect(error.dataset.key).toBe("dhcp4:200");
    expect(error.textContent).toBe("This code has no definition. Define the option first.");
    expect((within(rowOf("dhcp4:200")).getByTestId("optset-value") as HTMLInputElement).value).toBe("c0ff");
    expect(serverSet()?.values).toHaveLength(2);
  });

  it("shows a refusal that names no row at the top", async () => {
    mount();
    await loaded();
    // Another session changed the set: the revision the editor holds is stale.
    serverSet()!.revision += 3;
    fireEvent.click(screen.getByTestId("optset-save"));
    const notice = await screen.findByTestId("error-notice");
    expect(notice.dataset.code).toBe("sys.store.precondition_failed");
  });

  it("removes a row and saves the rest, and clears the set when every row is gone", async () => {
    mount();
    await loaded();
    fireEvent.click(within(rowOf("dhcp4:15")).getByTestId("optset-remove"));
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()?.values.map((v) => v.code)).toEqual([6]));
    // The editor reads the saved set again before it takes new edits.
    await waitFor(() => expect((screen.getByTestId("optset-save") as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(within(rowOf("dhcp4:6")).getByTestId("optset-remove"));
    expect(await screen.findByTestId("optset-empty")).toBeTruthy();
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()).toBeUndefined());
  });

  it("discards the changes that are not saved", async () => {
    mount();
    await loaded();
    add("dhcp4|26");
    expect(rowsOf()).toHaveLength(3);
    fireEvent.click(screen.getByTestId("optset-revert"));
    await waitFor(() => expect(rowsOf()).toHaveLength(2));
  });

  it("keeps what is being typed when the server announces a change, such as a lease", async () => {
    const announce = dhcpChanges();
    let reads = 0;
    server.events.on("request:start", ({ request }) => void (reads += new URL(request.url).pathname.endsWith("/option-defs") ? 1 : 0));
    try {
      mount();
      await loaded();
      type("dhcp4:15", "typed.example.test");
      const before = reads;
      announce();
      // The definitions are read again; a change of theirs shows in the list of codes, which is the sign that the answer arrived.
      dhcpState().optionDefs[0]!.name = "renamed-code";
      await waitFor(() => expect(reads).toBeGreaterThan(before));
      await waitFor(() => expect(screen.getByTestId("optset-add").textContent).toContain("renamed-code"));
      expect((within(rowOf("dhcp4:15")).getByTestId("optset-value") as HTMLInputElement).value).toBe("typed.example.test");
    } finally {
      server.events.removeAllListeners();
    }
  });

  // `text` is what the octets read as under the new type.
  it.each([
    { kind: "u8", typed: "10", text: "16" },
    { kind: "u16", typed: "0190", text: "400" },
    { kind: "string", typed: "3130", text: "10" },
  ] as const)("saves the octets typed for a code that is defined as $kind meanwhile", async ({ kind, typed, text }) => {
    const announce = dhcpChanges();
    const writes = recordIfMatch();
    mount();
    await loaded();
    addCode("200");
    type("dhcp4:200", typed);
    fireEvent.click(screen.getByTestId("optset-save"));
    expect((await screen.findByTestId("optset-row-error")).textContent).toBe("This code has no definition. Define the option first.");

    dhcpState().optionDefs.push({ ...dhcpState().optionDefs[0]!, id: "def-200", code: 200, name: "site-octets", kind, array: false });
    announce();
    await waitFor(() => expect(rowOf("dhcp4:200").textContent).toContain("site-octets"));
    const words = rowOf("dhcp4:200").textContent;
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()?.values).toHaveLength(3));
    expect(serverSet()?.values[2]?.data).toBe(typed);
    expect((writes()[1]?.body as { values: unknown[] }).values[2]).toEqual({ code: 200, data: typed });
    expect(words).toContain("hexadecimal");
    // Read back, the row has the type of the definition.
    await waitFor(() => expect(valueOf("dhcp4:200")).toBe(text));
    expect(rowOf("dhcp4:200").textContent).not.toContain("hexadecimal");
  });

  const invalid = "An option or an option definition is not valid.";
  it.each([
    { from: "added", to: "binary", refusal: invalid },
    { from: "added", to: "string", refusal: invalid },
    { from: "added", to: "deleted", refusal: "This code has no definition. Define the option first." },
    { from: "read with the page", to: "binary", refusal: invalid },
  ] as const)("sends the number of a row $from as a number when its definition becomes $to meanwhile, and the server refuses it", async ({ from, to, refusal }) => {
    const announce = dhcpChanges();
    const writes = recordIfMatch();
    if (from !== "added") serverSet()!.values.push({ space: "dhcp4", code: 230, data: "0004" });
    const before = structuredClone(serverSet()?.values);
    mount();
    await loaded();
    if (from === "added") add("dhcp4|230");
    type("dhcp4:230", "10");
    if (to === "deleted") dhcpState().optionDefs.splice(0, 1);
    else Object.assign(dhcpState().optionDefs[0]!, { kind: to, name: "renamed-code" });
    announce();
    await waitFor(() => expect(rowOf("dhcp4:230").textContent).toContain(to === "deleted" ? "Option 230" : "renamed-code"));
    const words = rowOf("dhcp4:230").textContent;
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect((writes()[0]?.body as { values: unknown[] }).values[2]).toEqual({ code: 230, typed: { unsigned: [10] } });
    expect(words).toContain("Number (0 to 65535)");
    const error = await screen.findByTestId("optset-row-error");
    expect([error.dataset.key, error.textContent]).toEqual(["dhcp4:230", refusal]);
    expect(valueOf("dhcp4:230")).toBe("10");
    expect(serverSet()?.values).toEqual(before);
  });

  // One octet, or none, for a number of two: the server gives the data and no typed value.
  it.each(["10", ""])("saves the stored octets \"%s\" that do not fit their type as octets", async (data) => {
    serverSet()!.values.push({ space: "dhcp4", code: 230, data });
    const writes = recordIfMatch();
    mount();
    await loaded();
    const words = rowOf("dhcp4:230").textContent;
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect((writes()[0]?.body as { values: unknown[] }).values[2]).toEqual({ code: 230, data });
    expect(words).toContain("hexadecimal");
    expect((await screen.findByTestId("optset-row-error")).dataset.key).toBe("dhcp4:230");
    expect(serverSet()?.values[2]?.data).toBe(data);
  });

  it("keeps the rows and says so when a later read of the definitions fails", async () => {
    const announce = dhcpChanges();
    mount();
    await loaded();
    add("dhcp4|230");
    type("dhcp4:230", "10");
    server.use(
      http.get("/api/v1/dhcp/option-defs", () =>
        HttpResponse.json({ type: "about:blank", status: 503, code: "sys.store.no_quorum", title: "Unavailable", detail: "no", params: {} }, { status: 503, headers: { "content-type": "application/problem+json" } }),
      ),
    );
    announce();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.no_quorum");
    expect(valueOf("dhcp4:230")).toBe("10");
    expect(rowOf("dhcp4:230").textContent).toContain("site-code");
    // The next read succeeds: the notice goes, the row stays and is saved.
    server.resetHandlers();
    announce();
    await waitFor(() => expect(screen.queryByTestId("error-notice")).toBeNull());
    expect(valueOf("dhcp4:230")).toBe("10");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()?.values[2]?.data).toBe("000a"));
  });

  it.each(["at first", "after a discard", "after a save"] as const)("reads the set again on request when the read %s fails, and saves nothing before", async (when) => {
    const fail = () =>
      server.use(
        http.get("/api/v1/dhcp/option-sets/:owner", () =>
          HttpResponse.json({ type: "about:blank", status: 503, code: "sys.store.no_quorum", title: "Unavailable", detail: "no", params: {} }, { status: 503, headers: { "content-type": "application/problem+json" } }),
        ),
      );
    if (when === "at first") fail();
    const writes = recordIfMatch();
    mount();
    if (when !== "at first") {
      await loaded();
      type("dhcp4:15", "typed.example.test");
      fail();
      fireEvent.click(screen.getByTestId(when === "after a save" ? "optset-save" : "optset-revert"));
    }
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.no_quorum");
    // Another session writes the set meanwhile: the rows and the revision are those of the read that succeeds.
    const revision = serverSet()!.revision + 3;
    Object.assign(serverSet()!, { revision, values: [{ space: "dhcp4", code: 15, data: "6162" }] });
    server.resetHandlers();
    const retry = screen.getByTestId("optset-retry") as HTMLButtonElement;
    fireEvent.click(retry);
    expect([retry.disabled, screen.queryByTestId("optset-save")]).toEqual([true, null]);
    await loaded();
    expect([rowsOf().length, valueOf("dhcp4:15"), screen.queryByTestId("error-notice"), screen.queryByTestId("optset-retry")]).toEqual([1, "ab", null, null]);
    type("dhcp4:15", "cd");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(serverSet()?.values.map((v) => v.data)).toEqual(["6364"]));
    expect(writes().at(-1)?.ifMatch).toBe(`"${revision}"`);
  });

  it.each(["option-sets/:owner", "option-catalog", "option-defs"])("reads %s again on request after its read failed, and nothing else", async (route) => {
    server.use(
      http.get(`/api/v1/dhcp/${route}`, () =>
        HttpResponse.json({ type: "about:blank", status: 503, code: "sys.store.no_quorum", title: "Unavailable", detail: "no", params: {} }, { status: 503, headers: { "content-type": "application/problem+json" } }),
      ),
    );
    mount();
    await screen.findByTestId("error-notice");
    server.resetHandlers();
    const reads = vi.spyOn(globalThis, "fetch");
    fireEvent.click(screen.getByTestId("optset-retry"));
    await loaded();
    expect([screen.queryByTestId("error-notice"), screen.queryByTestId("optset-retry")]).toEqual([null, null]);
    expect(reads.mock.calls.map(([url]) => new URL(String(url), "http://localhost").pathname)).toEqual([`/api/v1/dhcp/${route.replace(":owner", "server")}`]);
  });

  it("shows a set without options at revision 0 as empty", async () => {
    mount({ owner: `shared_network:${DHCP_IDS.sharedNetwork}` });
    expect(await screen.findByText("No options are set at this level.")).toBeTruthy();
  });

  it("is read only without the right to write", async () => {
    mount({ canWrite: false });
    await loaded();
    expect(screen.queryByTestId("optset-save")).toBeNull();
    expect(screen.queryByTestId("optset-add")).toBeNull();
    expect(screen.queryByTestId("optset-remove")).toBeNull();
    expect((within(rowOf("dhcp4:15")).getByTestId("optset-value") as HTMLInputElement).readOnly).toBe(true);
  });

  it.each(["option-sets/:owner", "option-catalog", "option-defs"])("shows a refused read of %s and nothing to edit", async (route) => {
    server.use(
      http.get(`/api/v1/dhcp/${route}`, () =>
        HttpResponse.json({ type: "about:blank", status: 403, code: "auth.forbidden", title: "Forbidden", detail: "no", params: {} }, { status: 403, headers: { "content-type": "application/problem+json" } }),
      ),
    );
    mount();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("auth.forbidden");
    expect(screen.queryByTestId("optset-save")).toBeNull();
    expect(screen.queryByText("Loading…")).toBeNull();
  });

  it("speaks Swedish", async () => {
    await setLocale("sv");
    mount();
    await loaded();
    expect(screen.getByTestId("optset-save").textContent).toBe("Spara alternativen");
    expect(rowOf("dhcp4:6").textContent).toContain("IPv4-adress, lista");
  });
});

// WP9.4: the option space whose codes the editor offers.
describe("the option space of the editor", () => {
  const lan6 = `scope:${DHCP_IDS.lanV6}`;
  const offered = () => Array.from((screen.getByTestId("optset-add") as HTMLSelectElement).options).map((o) => o.value).filter((v) => v !== "");

  it("offers the DHCPv4 catalog by default and none of the DHCPv6 one", async () => {
    mount();
    await loaded();
    expect(offered().every((v) => v.startsWith("dhcp4|"))).toBe(true);
    expect(offered()).toContain("dhcp4|3");
  });

  it("offers the DHCPv6 catalog and the definitions of the space for dhcp6, without the codes the server writes", async () => {
    dhcpState().optionDefs.push({ id: "def-six", space: "dhcp6", code: 200, name: "site-six", kind: "string", array: false, created: dhcpState().optionDefs[0]!.created, updated: dhcpState().optionDefs[0]!.updated, revision: 1 });
    mount({ owner: lan6, space: "dhcp6" });
    await loaded();
    const codes = offered();
    expect(codes.every((v) => v.startsWith("dhcp6|"))).toBe(true);
    expect(codes).toEqual(expect.arrayContaining(["dhcp6|21", "dhcp6|22", "dhcp6|31", "dhcp6|56", "dhcp6|82", "dhcp6|200"]));
    // 23 and 24 are in the set; 1 to 14, 18 to 20, 25, 26, 37, 39 and 79 are the server's.
    for (const code of [23, 24, 1, 2, 3, 6, 14, 18, 25, 26, 37, 39, 79]) expect(codes, String(code)).not.toContain(`dhcp6|${code}`);
    // The options of the DHCPv4 set stay out, the kind of each option is the catalog's.
    expect(rowsOf().map((r) => r.dataset.key)).toEqual(["dhcp6:23", "dhcp6:24"]);
    expect(rowOf("dhcp6:24").textContent).toContain("Domain name, list");
  });

  it("types a dhcp6 value by its catalog type and sends it with its space", async () => {
    const writes = recordIfMatch();
    mount({ owner: lan6, space: "dhcp6" });
    await loaded();
    add("dhcp6|32");
    type("dhcp6:32", "3600");
    add("dhcp6|64");
    type("dhcp6:64", "aftr.example.net");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(dhcpState().optionSets.get(lan6)?.values.map((v) => v.code)).toEqual([23, 24, 32, 64]));
    expect(writes().find((w) => w.method === "PUT")?.body).toEqual({
      values: [
        { space: "dhcp6", code: 23, data: "20010db8000000100000000000000053" },
        { space: "dhcp6", code: 24, data: "076578616d706c65036e657400" },
        { space: "dhcp6", code: 32, typed: { unsigned: [3600] } },
        { space: "dhcp6", code: 64, typed: { names: ["aftr.example.net"] } },
      ],
    });
  });

  it("refuses an IPv4 address for an IPv6 option, and a number for a name, before it sends", async () => {
    const writes = recordIfMatch();
    mount({ owner: lan6, space: "dhcp6" });
    await loaded();
    type("dhcp6:23", "192.0.2.53");
    type("dhcp6:24", "not a name!");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(screen.getAllByTestId("optset-row-error").map((e) => e.dataset.key)).toEqual(["dhcp6:23", "dhcp6:24"]));
    expect(screen.getAllByTestId("optset-row-error")[0]?.textContent).toBe("Enter IPv6 addresses.");
    expect(writes()).toHaveLength(0);
  });

  it("takes a DHCPv6 code typed in up to 65535 and not a code the server writes", async () => {
    mount({ owner: lan6, space: "dhcp6" });
    await loaded();
    const go = (code: string) => {
      fireEvent.input(screen.getByTestId("optset-add-code"), { target: { value: code } });
      fireEvent.click(screen.getByTestId("optset-add-code-go"));
    };
    go("70000");
    expect(screen.getByTestId("optset-code-error").textContent).toBe("Enter a code from 1 to 65535.");
    go("3");
    expect(screen.getByTestId("optset-code-error").textContent).toBe("The server sets this option itself.");
    go("300");
    await waitFor(() => expect(rowsOf().map((r) => r.dataset.key)).toEqual(["dhcp6:23", "dhcp6:24", "dhcp6:300"]));
    expect(screen.queryByTestId("optset-code-error")).toBeNull();
  });

  it("offers both spaces in groups, DHCPv4 first, and says a DHCPv6 row is one", async () => {
    mount({ owner: "server", space: "both" });
    await loaded();
    const groups = Array.from((screen.getByTestId("optset-add") as HTMLSelectElement).querySelectorAll("optgroup"));
    expect(groups.map((g) => g.label)).toEqual(["DHCPv4", "DHCPv6"]);
    expect(Array.from(groups[0]?.querySelectorAll("option") ?? []).every((o) => o.value.startsWith("dhcp4|"))).toBe(true);
    expect(Array.from(groups[1]?.querySelectorAll("option") ?? []).every((o) => o.value.startsWith("dhcp6|"))).toBe(true);
    add("dhcp6|23");
    expect(rowOf("dhcp6:23").textContent).toContain("DHCPv6");
    expect(rowOf("dhcp4:6").textContent).not.toContain("DHCPv6");
  });
});

describe("the dialog of an option set", () => {
  const open = () => {
    const onClose = vi.fn();
    render(() => (
      <>
        <IconSprite />
        <OptionSetDialog owner="server" name="home" space="dhcp4" canWrite onClose={onClose}>
          <p>Words</p>
        </OptionSetDialog>
      </>
    ));
    return onClose;
  };
  const button = () => screen.getByTestId("form-cancel") as HTMLButtonElement;

  it("does not close while a save runs, so a refusal is seen", async () => {
    let refuse = () => {};
    const answered = new Promise<void>((resolve) => (refuse = resolve));
    server.use(
      http.put("/api/v1/dhcp/option-sets/:owner", async () => {
        await answered;
        return HttpResponse.json(
          { type: "about:blank", status: 412, code: "sys.store.precondition_failed", title: "Precondition Failed", detail: "no", params: {} },
          { status: 412, headers: { "content-type": "application/problem+json" } },
        );
      }),
    );
    const onClose = open();
    await loaded();
    type("dhcp4:15", "typed.example.test");
    fireEvent.click(screen.getByTestId("optset-save"));
    fireEvent.keyDown(screen.getByTestId("dialog-options"), { key: "Escape" });
    fireEvent.mouseDown(document.querySelector(".overlay") as HTMLElement);
    fireEvent.click(button());
    expect([onClose.mock.calls.length, button().disabled]).toEqual([0, true]);
    refuse();
    expect((await screen.findByTestId("error-notice")).dataset.code).toBe("sys.store.precondition_failed");
    expect(valueOf("dhcp4:15")).toBe("typed.example.test");
    expect(button().disabled).toBe(false);
    fireEvent.click(button());
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["a changed text", () => type("dhcp4:15", "typed.example.test")],
    ["an added option", () => add("dhcp4|26")],
    ["a removed option", () => fireEvent.click(within(rowOf("dhcp4:15")).getByTestId("optset-remove"))],
    ["an option removed and added again", () => {
      fireEvent.click(within(rowOf("dhcp4:15")).getByTestId("optset-remove"));
      add("dhcp4|15");
    }],
  ])("says Cancel while the set holds %s that is not saved", async (_, edit) => {
    open();
    await loaded();
    expect(button().textContent).toBe("Close");
    edit();
    expect(button().textContent).toBe("Cancel");
    fireEvent.click(screen.getByTestId("optset-revert"));
    await waitFor(() => expect(button().textContent).toBe("Close"));
  });

  it("says Close again when the text is as it was, and after a save", async () => {
    open();
    await loaded();
    type("dhcp4:15", "typed.example.test");
    type("dhcp4:15", "example.test");
    expect(button().textContent).toBe("Close");
    type("dhcp4:15", "typed.example.test");
    expect(button().textContent).toBe("Cancel");
    fireEvent.click(screen.getByTestId("optset-save"));
    await waitFor(() => expect(button().textContent).toBe("Close"));
    expect(valueOf("dhcp4:15")).toBe("typed.example.test");
  });
});
