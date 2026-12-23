// A DHCP field sends what it shows: the stored octets while its text is the one they were shown as,
// else exactly what the text says, else nothing, and the field names the fault. First every kind of
// option value (`fieldOf`, `valueOf`), then every page with a text the server stores as it is typed:
// the last test reads the sources and fails for a file that sends such a text and has no row here.
import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DHCP_IDS, decodeData, encodeData } from "../api/mock/dhcp-model";
import { dhcpState } from "../api/mock/routes-dhcp";
import { renderRoute } from "../app/testing/render";
import { signInAlex } from "../auth/account/testkit";
import { setSessionForTest } from "../auth/session";
import { setLocale, t } from "../i18n";
import ClassesPage from "./classes/ClassesPage";
import { fieldOf, keptValue, valueOf, type OptionShape, type ValueProblem } from "./model";
import OptionsPage from "./options/OptionsPage";
import PoliciesPage from "./policies/PoliciesPage";
import ScopePage from "./ScopePage";
import { loaded, recordIfMatch, row, rowAction } from "./testkit";
import type { Match, OptionKind, OptionValueItem } from "./types";

interface Case {
  array?: true;
  /** Octets the server holds. */
  stored: string[];
  /** The text of a field that shows nothing, and the octets it gives. */
  typed: Record<string, string>;
  /** Texts a field refuses, and why. */
  refused: Record<string, ValueProblem>;
  /** A text without what does not change its value: two texts of the same value are equal here. */
  value: (text: string) => string;
}

const list = (one: (item: string) => string) => (text: string) => text.split(/[\s,;]+/).filter((item) => item !== "").map(one).join(" ");
/** An IPv6 address in the spelling of the URL standard. */
const ipv6 = (text: string) => new URL(`http://[${text}]/`).hostname;
const digits = (text: string) => text.replace(/^0+(?=\d)/, "");
const V6 = "20010db80000000000000000000000";

// Every kind has a case: the type of the table fails the typecheck without one.
const KINDS: Readonly<Record<OptionKind, Case>> = {
  ipv4_address: {
    array: true,
    stored: ["c0000235", "c0000235c0000236"],
    typed: { "192.0.2.53": "c0000235", " 192.0.2.53;192.0.2.54,\n": "c0000235c0000236" },
    refused: { "": "empty", "192.0.2": "ipv4", "192.0.2.053": "ipv4", "2001:db8::1": "ipv4" },
    value: list((item) => item),
  },
  ipv6_address: {
    array: true,
    stored: [`${V6}53`, `${V6}53${V6}54`],
    typed: { "2001:db8::53": `${V6}53`, "2001:0DB8:0::0053 2001:db8::0.0.0.84": `${V6}53${V6}54` },
    refused: { " ": "empty", "2001:db8:53": "ipv6", "192.0.2.53": "ipv6" },
    value: list(ipv6),
  },
  ipv6_prefix: {
    array: true,
    stored: ["3020010db8001200000000000000000000"],
    typed: { "2001:db8:12::/48": "3020010db8001200000000000000000000", "2001:DB8::/32": "2020010db8000000000000000000000000" },
    refused: { "": "empty", "2001:db8:12::": "prefix", "2001:db8:12::1/48": "prefix" },
    value: list((item) => item.replace(/^[^/]+/, ipv6)),
  },
  u8: { stored: ["40"], typed: { "64": "40", "007": "07" }, refused: { "": "empty", "256": "range", "-1": "number", "1 2": "count" }, value: list(digits) },
  u16: { array: true, stored: ["05dc", "05dc0001"], typed: { "1500": "05dc", "1500, 1": "05dc0001" }, refused: { "65536": "range", "0x10": "number" }, value: list(digits) },
  u32: { stored: ["ffffffff"], typed: { "4294967295": "ffffffff" }, refused: { "4294967296": "range", "1.5": "number" }, value: list(digits) },
  i32: {
    stored: ["fffff1f0", "00000000"],
    typed: { "-3600": "fffff1f0", "-0": "00000000", "05": "00000005" },
    refused: { "": "number", "2147483648": "range", "1 2": "number" },
    value: (text) => text.trim().replace(/^(-?)0+(?=\d)/, "$1").replace(/^-0$/, "0"),
  },
  bool: { stored: ["00", "01"], typed: { TRUE: "01", "false ": "00" }, refused: { "": "empty", "1": "bool" }, value: list((item) => item.toLowerCase()) },
  string: {
    stored: ["6162", "612062", "c3a5"],
    typed: { ab: "6162", "a b": "612062", "\u00e5": "c3a5" },
    refused: {
      "": "empty",
      "   ": "empty",
      " ab": "unseen",
      "ab ": "unseen",
      "a\nb": "unseen",
      "a\tb": "unseen",
      "a\u00a0b": "unseen",
      "a\u2028b": "unseen",
      "a\u0000b": "unseen",
      "a\u00adb": "unseen",
      "ab\u200b": "unseen",
      "\u200eab": "unseen",
      "\ufeffab": "unseen",
      // No control or format characters: a joiner, a variation selector, two Hangul fillers and an empty braille cell.
      "a\u034fb": "unseen",
      "ab\ufe0f": "unseen",
      "a\u3164b": "unseen",
      "a\u115fb": "unseen",
      "a\u2800b": "unseen",
    },
    value: (text) => text,
  },
  fqdn: {
    array: true,
    // The second one is LAB in capitals, which shows as lab.
    stored: ["036c616200", "034c414200"],
    typed: { "Lab.Example.test.": "036c6162076578616d706c65047465737400" },
    refused: { "": "empty", "lab..test": "name", "lab example!": "name" },
    value: list((item) => item.toLowerCase().replace(/\.$/, "")),
  },
  classless_routes: {
    // The second one has bits after its width, which the text does not show.
    stored: ["18cb0071c0000201", "14cb007fc0000201"],
    typed: { "203.0.113.0/24 VIA  192.0.2.1\n\n0.0.0.0/0 via 192.0.2.2 ": "18cb0071c000020100c0000202" },
    refused: { "": "empty", "203.0.113.0/24": "route", "203.0.113.1/24 via 192.0.2.1": "route" },
    value: (text) => text.split("\n").map((line) => line.trim().replace(/\s+/g, " ").toLowerCase()).filter((line) => line !== "").join("\n"),
  },
  binary: {
    stored: ["c0ff", ""],
    typed: { c0ff: "c0ff", "0xC0FF": "c0ff", "c0 ff\n ee:00:": "c0ffee00", "c0.00.02.01": "c0000201", "00:00:5e:00:53:01 01:02:03:04:05:06:07:08": "00005e0053010102030405060708" },
    refused: { "": "hex", c0f: "hex", "c0f f00": "hex", "fe80::": "hex", "2001:0db8:10:20:30:40:50:60": "hex", "10.20.30.40": "hex", "10.20.30.40\n10.20.30.41": "hex", "c0::ff": "hex" },
    value: (text) => text.trim().toLowerCase().replace(/^0x/, "").replace(/[\s:.-]/g, ""),
  },
  empty: { stored: [""], typed: { "": "" }, refused: {}, value: () => "" },
};

const cases = (Object.entries(KINDS) as [OptionKind, Case][]).map(([kind, of]) => ({ kind, ...of, shape: { kind, array: of.array ?? false } }));
const field = (shape: OptionShape) => ({ space: "dhcp4", code: 230, shape });

/** A stored value as the server gives it: with its typed form when the octets have one. */
function item({ kind, array }: OptionShape, data: string): OptionValueItem {
  const read = decodeData(kind, array, data);
  return { space: "dhcp4", code: 230, data, ...("data" in read ? { typed: read.data } : {}) };
}

/** The octets a field stores for a text, by the encoder of the mock server; undefined when it refuses the text. */
function octets(shape: OptionShape, text: string): string | undefined {
  const read = valueOf(field(shape), text);
  if (!read.ok) return undefined;
  const { typed } = read.value;
  if (typed === undefined || typed === null) throw new Error("a typed field sends typed data");
  const wire = encodeData(shape.kind, shape.array, typed);
  if ("reason" in wire) throw new Error(`the server refuses ${JSON.stringify(text)}: ${wire.reason}`);
  return wire.hex;
}

/** Every text one key away: a character more, one less, or another in its place. */
function* oneKey(text: string): Generator<string> {
  const KEYS = [" ", "\n", "\t", "\u00a0", "\u200b", ",", ";", ":", ".", "-", "/", "0", "1", "a", "A", "x", "V"];
  for (let at = 0; at <= text.length; at += 1) {
    if (at < text.length) yield text.slice(0, at) + text.slice(at + 1);
    for (const key of KEYS) {
      yield text.slice(0, at) + key + text.slice(at);
      if (at < text.length) yield text.slice(0, at) + key + text.slice(at + 1);
    }
  }
}

describe.each(cases)("a value of the kind $kind", ({ shape, stored, typed, refused, value }) => {
  it("goes back as its octets while nobody edits it", () => {
    for (const data of stored) {
      const shown = fieldOf(item(shape, data), shape);
      expect(valueOf(shown, shown.shown ?? "")).toEqual({ ok: true, value: { code: 230, data } });
      expect(keptValue(item(shape, data))).toEqual({ code: 230, data });
    }
  });

  it("is what the typed text says, or is refused with the reason", () => {
    expect(Object.fromEntries(Object.keys(typed).map((text) => [text, octets(shape, text)]))).toEqual(typed);
    const problem = (text: string) => {
      const read = valueOf(field(shape), text);
      return read.ok ? read.value : read.problem;
    };
    expect(Object.fromEntries(Object.keys(refused).map((text) => [text, problem(text)]))).toEqual(refused);
  });

  it("is the same for two texts one key apart only when they say the same", () => {
    const wrong: string[] = [];
    for (const text of Object.keys(typed)) {
      const own = octets(shape, text);
      for (const other of oneKey(text)) {
        const theirs = octets(shape, other);
        if (theirs !== undefined && (theirs === own) !== (value(other) === value(text))) wrong.push(`${JSON.stringify(text)} and ${JSON.stringify(other)}: ${own} and ${theirs}`);
      }
    }
    expect(wrong).toEqual([]);
  });
});

describe("a stored text that a field cannot show", () => {
  const shape: OptionShape = { kind: "string", array: false };

  // An outer space, a line break, a tab, a no-break space, a zero-width space, a byte order mark, a variation selector, a Hangul filler, an empty braille cell.
  it.each(["2061", "6120", "610a", "610a62", "610962", "61c2a062", "61e2808b", "efbbbf61", "6162efb88f", "61e385a4", "61e2a080"])("%s is shown as octets", (data) => {
    const shown = fieldOf(item(shape, data), shape);
    expect([shown.shape, shown.shown]).toEqual([undefined, data]);
    expect(valueOf(shown, "206162")).toEqual({ ok: true, value: { code: 230, data: "206162" } });
  });
});

// -------------------------------------------------------------------------------------------------
// The pages

beforeEach(async () => {
  await signInAlex();
});

afterEach(() => {
  vi.restoreAllMocks();
  setSessionForTest(null);
});

const input = (id: string, root: HTMLElement = document.body) => within(root).findByTestId(id) as Promise<HTMLInputElement>;
const press = (id: string, root: HTMLElement = document.body) => fireEvent.click(within(root).getByTestId(id));
const type = (at: HTMLElement, value: string) => fireEvent.input(at, { target: { value } });
const choose = (at: HTMLElement, value: string) => fireEvent.change(at, { target: { value } });
const scopeTab = (prefix: string, tab: string) => renderRoute(ScopePage, { url: `/dhcp/scopes/${prefix}/${tab}`, path: "/dhcp/scopes/:prefix/:tab?" });

async function dialog(page: "classes" | "policies" | "options", button: string, id: string): Promise<HTMLElement> {
  const view = { classes: ClassesPage, policies: PoliciesPage, options: OptionsPage }[page];
  renderRoute(view, { url: `/dhcp/${page}`, path: `/dhcp/${page}` });
  fireEvent.click(await screen.findByTestId(button));
  return screen.findByTestId(id);
}

interface OpenPage {
  field: HTMLInputElement;
  save: () => void;
}

/** The pages whose text the server stores as an option, or cuts by itself: a text with a part nobody sees is refused. */
const REFUSING: Readonly<Record<string, () => Promise<OpenPage>>> = {
  "the option editor": async () => {
    renderRoute(OptionsPage, { url: "/dhcp/options", path: "/dhcp/options" });
    const editor = await screen.findByTestId("server-optset");
    const name = await waitFor(() => within(editor).getAllByTestId("optset-row").find((r) => r.dataset.key === "dhcp4:15") as HTMLElement);
    return { field: await input("optset-value", name), save: () => press("optset-save", editor) };
  },
  "the boot tab": async () => {
    scopeTab(DHCP_IDS.lan, "boot");
    return { field: await input("field-boot-file"), save: () => press("boot-save") };
  },
  "the boot file dialog": async () => {
    scopeTab(DHCP_IDS.lan, "boot");
    fireEvent.click(await screen.findByTestId("boot-add"));
    const add = await screen.findByTestId("dialog-boot-add");
    return { field: await input("field-boot-add-file", add), save: () => press("form-submit", add) };
  },
  "the Interface-Id": async () => {
    scopeTab(DHCP_IDS.lanV6, "v6");
    return { field: await input("field-interface_id"), save: () => press("v6-save") };
  },
  "the vendor class of a definition": async () => {
    const define = await dialog("options", "dhcp-def-create", "dialog-def-form");
    type(await input("field-code", define), "240");
    type(await input("field-name", define), "lab-code");
    return { field: await input("field-vendor_class", define), save: () => press("form-submit", define) };
  },
};

describe.each(Object.keys(REFUSING))("%s", (page) => {
  it.each([" ab", "ab ", "ab\u200b", "a\u00a0b", "ab\ufe0f"])("refuses %j and sends nothing", async (text) => {
    const writes = recordIfMatch();
    const { field, save } = await REFUSING[page]!();
    type(field, text);
    save();
    const error = await screen.findByTestId(/^(field|optset-row)-error$/);
    expect(error.textContent).toBe("The text starts or ends with a space, or holds a character that does not show. Remove it.");
    expect([field.getAttribute("aria-invalid"), writes()]).toEqual(["true", []]);
  });
});

describe("the words for a refused octet text", () => {
  afterEach(() => setLocale("en"));

  it.each([
    ["en", "two digits for each octet", "An IP address is not accepted."],
    ["sv", "två siffror för varje oktett", "En IP-adress godtas inte."],
  ])("name the rule at every field, in %s", async (locale, digitsRule, addressRule) => {
    await setLocale(locale);
    const words = [
      ...[t("dhcp.check.hex"), t("dhcp.check.match_hex"), t("dhcp.optset.check.hex"), t("dhcp.reserve.check.client_id")],
      ...[t("hosts.form.duid_invalid"), t("hosts.form.hex_invalid")],
    ];
    expect(words.filter((text) => !text.includes(digitsRule) || !text.includes(addressRule))).toEqual([]);
  });
});

/** The two forms of a match, each with the match of its last request. */
const MATCHING: Readonly<Record<string, { open: (kind: string) => Promise<OpenPage>; sent: (body: Record<string, unknown> | undefined) => unknown }>> = {
  "a class": {
    open: async (kind) => {
      const form = await dialog("classes", "dhcp-class-create", "dialog-class-form");
      type(await input("field-name", form), "lab");
      choose(within(form).getByTestId("match-kind"), kind);
      return { field: await input("match-value", form), save: () => press("form-submit", form) };
    },
    sent: (body) => (body as { matches: unknown[] }).matches[0],
  },
  "a policy": {
    open: async (kind) => {
      const form = await dialog("policies", "dhcp-policy-create", "dialog-policy-form");
      type(await input("field-name", form), "lab");
      choose(within(form).getByTestId("term-kind"), "match");
      choose(within(form).getByTestId("match-kind"), kind);
      return { field: await input("match-value", form), save: () => press("form-submit", form) };
    },
    sent: (body) => (body as { condition: { terms: { match: unknown }[] } }).condition.terms[0]?.match,
  },
};

describe.each(Object.keys(MATCHING))("a match of %s", (form) => {
  const { open, sent } = MATCHING[form]!;

  it.each([
    ["vendor_class", "MSFT "],
    ["user_class", " lab"],
    ["host_name", "printer\u200b"],
    ["vendor_class", " "],
  ])("of the kind %s is stored as %j, and the row says so before", async (kind, text) => {
    const writes = recordIfMatch();
    const { field, save } = await open(kind);
    expect(screen.queryByTestId("match-unseen")).toBeNull();
    type(field, text);
    const note = screen.getByTestId("match-unseen");
    expect(note.textContent).toBe("The text starts or ends with a space, or holds a character that does not show. It is saved as it is.");
    expect(field.getAttribute("aria-describedby")).toBe(note.id);
    expect(writes()).toEqual([]);
    save();
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(sent(writes()[0]?.body)).toMatchObject({ [kind]: { value: text } });
  });

  it("says nothing about a space around octets, which is not stored", async () => {
    const writes = recordIfMatch();
    const { field, save } = await open("client_id");
    type(field, " 01:aa ");
    expect(screen.queryByTestId("match-unseen")).toBeNull();
    save();
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(sent(writes()[0]?.body)).toEqual({ client_id: { value: "01aa" } });
  });
});

describe("a stored match with an outer space", () => {
  const match: Match = { vendor_class: { value: "MSFT ", prefix: false } };

  it("stays when only the description of its class is edited", async () => {
    dhcpState().classes[0]!.matches = [match];
    const writes = recordIfMatch();
    renderRoute(ClassesPage, { url: "/dhcp/classes", path: "/dhcp/classes" });
    await loaded("dhcp-classes");
    await rowAction(row("dhcp-classes", "pxe-clients"), "edit");
    const form = await screen.findByTestId("dialog-class-form");
    type(await input("field-description", form), "Edited");
    press("form-submit", form);
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0]?.body).toEqual({ name: "pxe-clients", description: "Edited", matches: [match] });
  });

  it("stays when only the order of its policy is edited", async () => {
    const condition = { join: "or" as const, terms: [{ class: DHCP_IDS.class }, { not_match: match }] };
    dhcpState().policies[0]!.condition = condition;
    const writes = recordIfMatch();
    renderRoute(PoliciesPage, { url: "/dhcp/policies", path: "/dhcp/policies" });
    await loaded("dhcp-policies");
    await rowAction(row("dhcp-policies", "pxe-boot"), "edit");
    const form = await screen.findByTestId("dialog-policy-form");
    type(await input("field-order", form), "4");
    press("form-submit", form);
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0]?.body).toMatchObject({ order: 4, condition });
  });
});

describe("a stored match with a line break", () => {
  const matches: Match[] = [{ vendor_class: { value: "MSFT\n", prefix: false } }, { host_name: { value: " a\r\nb", prefix: true } }];
  const edit = async () => {
    dhcpState().classes[0]!.matches = structuredClone(matches);
    renderRoute(ClassesPage, { url: "/dhcp/classes", path: "/dhcp/classes" });
    await loaded("dhcp-classes");
    await rowAction(row("dhcp-classes", "pxe-clients"), "edit");
    return screen.findByTestId("dialog-class-form");
  };

  it("says that the break goes when the text is edited, and keeps it until then", async () => {
    const writes = recordIfMatch();
    const form = await edit();
    const [vendor, host] = within(form).getAllByTestId("match-value") as HTMLInputElement[];
    const words = () => within(form).queryAllByTestId("match-unseen").map((note) => note.textContent);
    const breaks = "The text holds a line break, which this field cannot show. It stays while you do not edit the text, and goes when you do.";
    expect(words()).toEqual([breaks, breaks]);
    expect(vendor!.getAttribute("aria-describedby")).toBe(within(form).getAllByTestId("match-unseen")[0]!.id);
    // The field holds no break, so the first key takes it out; what is left has a space at the start.
    type(host!, `${host!.value}c`);
    expect(words()).toEqual([breaks, "The text starts or ends with a space, or holds a character that does not show. It is saved as it is."]);
    press("form-submit", form);
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect((writes()[0]?.body as { matches: Match[] }).matches).toEqual([matches[0], { host_name: { value: " abc", prefix: true } }]);
  });
});

describe("a text the page shows with a space in it", () => {
  it("asks for the effective options of exactly the client described", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    scopeTab(DHCP_IDS.lan, "options");
    type(await input("field-mac"), "00:00:5e:00:53:01");
    type(await input("field-vendor_class"), "MSFT ");
    type(await input("field-user_class"), " lab");
    type(await input("field-host_name"), " ");
    press("effective-show");
    const asked = () => spy.mock.calls.map(([url]) => String(url)).find((url) => url.includes("/effective-options"));
    await waitFor(() => expect(asked()).toBeDefined());
    expect(Object.fromEntries(new URL(asked()!, "http://localhost").searchParams)).toEqual({ mac: "00:00:5e:00:53:01", vendor_class: "MSFT ", user_class: " lab", host_name: " " });
  });

  it("takes a space out of a stored boot file", async () => {
    const scope = dhcpState().optionSets.get(`scope:${DHCP_IDS.lan}`)!;
    scope.values.push({ space: "dhcp4", code: 67, data: "2061" });
    const writes = recordIfMatch();
    const { field, save } = await REFUSING["the boot tab"]!();
    await waitFor(() => expect(field.value).toBe(" a"));
    type(field, "a");
    save();
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0]?.body).toEqual({ values: [{ code: 3, data: "c0000201" }, { code: 67, typed: { text: "a" } }] });
  });

  it("keeps a stored Interface-Id with a space when another setting is edited", async () => {
    dhcpState().scopes.find((s) => s.prefix === DHCP_IDS.lanV6)!.v6 = { rapid_commit: true, interface_id: "ge-0/0/1 " };
    const writes = recordIfMatch();
    const { save } = await REFUSING["the Interface-Id"]!();
    type(await input("field-preferred"), "600");
    save();
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0]?.body).toEqual({ v6: { rapid_commit: true, preferred_secs: 600, interface_id: "ge-0/0/1 " } });
  });
});

/** The functions of `api.ts` whose body can hold an option value, a match, an Interface-Id or a vendor class. */
const WRITERS = /\b(putOptionSet|(create|update)(Scope|Class|Policy|OptionDef))\b/;

/** Every source file that names a writer, with the rows above that type in its fields. */
const WRITING: Readonly<Record<string, readonly string[]>> = {
  "dhcp/options/OptionSetEditor.tsx": ["the option editor"],
  "dhcp/boot/ScopeBoot.tsx": ["the boot tab"],
  "dhcp/boot/AddBootDialog.tsx": ["the boot file dialog"],
  "dhcp/v6/ScopeV6.tsx": ["the Interface-Id"],
  "dhcp/options/OptionsPage.tsx": ["the vendor class of a definition"],
  "dhcp/classes/ClassesPage.tsx": ["a class"],
  "dhcp/policies/PoliciesPage.tsx": ["a policy"],
  // These send a description, numbers, choices, DDNS names and checked addresses, and no such text.
  "dhcp/ScopeDialogs.tsx": [],
  "dhcp/ScopeSettings.tsx": [],
  "dhcp/ddns/ScopeDdns.tsx": [],
  "setup/dhcp.ts": [],
};

describe("the pages of this file", () => {
  it("are all the sources that send a text the server stores as it is typed", () => {
    const sources = import.meta.glob<string>(["../**/*.{ts,tsx}", "!../**/*.test.{ts,tsx}", "!../api/{mock,generated}/**", "!./api.ts"], { query: "?raw", import: "default", eager: true });
    const writing = Object.entries(sources).filter(([, text]) => WRITERS.test(text)).map(([path]) => path.replace(/^\.\//, "dhcp/").replace(/^\.\.\//, ""));
    expect(writing.sort()).toEqual(Object.keys(WRITING).sort());
    expect(Object.values(WRITING).flat().sort()).toEqual([...Object.keys(REFUSING), ...Object.keys(MATCHING)].sort());
  });
});
