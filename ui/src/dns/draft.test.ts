// What the record grid sends for its edits, run by the mock DNS service: nothing of an RRset is
// lost that the person did not change, in a batch and against a page older than the server.
import { beforeEach, describe, expect, it } from "vitest";
import { changeRecords, DNS_IDS, seedDns, type DnsContext, type DnsState } from "../api/mock/dns-model";
import { addToDraft, asAsked, becomes, draftOp, openAfterRead, openAfterWrite, ownWrites, reread, singleChanges, standsAt, toChanges, ttlIn, typedTwice, type DraftItem, type GridEdit, type Unanswered } from "./draft";
import { parseRecord } from "./model";
import type { Origin, RecordChange, RecordData, RrSet } from "./types";

const ZONE = DNS_IDS.zone.example;
const [A, B, C, D, E] = ["192.0.2.80", "192.0.2.81", "192.0.2.82", "192.0.2.83", "192.0.2.84"].map((address): RecordData => ({ type: "A", address })) as [
  RecordData,
  RecordData,
  RecordData,
  RecordData,
  RecordData,
];

let state: DnsState;
let ctx: DnsContext;

beforeEach(() => {
  let n = 0;
  ctx = {
    now: () => Date.UTC(2026, 9, 17, 12),
    nextRevision: () => (n += 1),
    principal: () => ({ kind: "system", component: "api" }),
    newId: () => `id-${(n += 1)}`,
    newSecret: () => "secret",
  };
  state = seedDns(ctx);
});

const stored = (name: string, type: string) => state.rrsets.get(ZONE)?.find((s) => s.name === `${name}example.test` && s.type === type);

/** The RRset as the page read it: a copy, so a later change of the service does not show. */
function read(name: string, type: string): RrSet {
  const set = stored(name, type);
  if (!set) throw new Error(`no RRset ${name}example.test ${type}`);
  return structuredClone(set);
}

/** Puts an RRset with its own TTL into the service, and reads it. */
function put(name: string, records: RecordData[], more: Partial<RrSet> = {}): RrSet {
  state.rrsets.get(ZONE)?.push({ ...read("mail.", "A"), name: `${name}example.test`, type: records[0]?.type ?? "", ttl: 120, records, ...more });
  return read(name, records[0]?.type ?? "");
}

const collect = (items: readonly DraftItem[]) => items.reduce<DraftItem[]>(addToDraft, []);
/** Sends a draft as the page does: a draft that changes nothing is not sent. */
function apply(items: readonly DraftItem[]): void {
  const changes = toChanges(collect(items));
  if (changes.length > 0) changeRecords(state, ctx, ZONE, { changes }, false);
}
const added = (record: RecordData, ttl = 3600): RecordChange => ({ op: "add", name: "www.example.test", type: "A", ttl, records: [record] });

describe("a batch of grid edits of www A, which holds A and B", () => {
  const www = () => read("www.", "A");
  const row = (from: RecordData, to: RecordData | null): DraftItem => ({ rrset: www(), from, to });
  const ttl = (seconds: number): DraftItem => ({ rrset: www(), ttl: seconds });
  const drop = (): DraftItem => ({ op: "delete", name: "www.example.test", type: "A" });

  it.each<[string, () => DraftItem[], RecordData[], number]>([
    ["two rows", () => [row(A, C), row(B, D)], [C, D], 3600],
    ["one row twice: the last value counts", () => [row(A, C), row(A, D)], [B, D], 3600],
    ["a row takes the value of a row that changes after it", () => [row(A, B), row(B, C)], [B, C], 3600],
    ["two rows change places", () => [row(A, B), row(B, A)], [A, B], 3600],
    ["a row takes the value of a row that stays", () => [row(A, B)], [B], 3600],
    ["a row takes the value of a row that is removed", () => [row(A, B), row(B, null)], [B], 3600],
    ["an added record and a row", () => [added(C), row(A, D)], [B, C, D], 3600],
    ["an added record brings back the one a row gave up", () => [row(A, C), added(A), row(B, D)], [A, C, D], 3600],
    ["the TTL, then a row", () => [ttl(600), row(A, C)], [B, C], 600],
    ["a row, then the TTL", () => [row(A, C), ttl(600)], [B, C], 600],
    ["both rows and the TTL between them", () => [row(A, C), ttl(600), row(B, D)], [C, D], 600],
    ["the TTL twice", () => [ttl(600), ttl(300)], [A, B], 300],
    ["an added record, then the TTL", () => [added(C), ttl(600)], [A, B, C], 600],
    ["a removed row stays away when the TTL changes", () => [row(A, null), ttl(600)], [B], 600],
    ["a changed row that is removed", () => [row(A, C), row(A, null)], [B], 3600],
    ["an edit takes the place of a waiting delete", () => [drop(), row(A, C)], [B, C], 3600],
    ["an edit takes the place of two waiting deletes", () => [drop(), drop(), row(A, C)], [B, C], 3600],
    ["a TTL leaves the delete that an added record came after", () => [drop(), added(D, 900), ttl(600)], [D], 600],
    ["a row leaves the delete that an added record came after", () => [drop(), added(D, 900), row(A, C)], [C, D], 900],
    ["a TTL brings back no record that was typed before the delete", () => [row(A, C), drop(), added(D, 900), ttl(600)], [D], 600],
  ])("%s", (_, items, records, seconds) => {
    apply(items());
    expect(stored("www.", "A")?.records).toHaveLength(records.length);
    expect(stored("www.", "A")).toMatchObject({ ttl: seconds, records: expect.arrayContaining(records) as unknown });
  });

  it("deletes the RRset when the delete comes last", () => {
    apply([row(A, C), drop()]);
    expect(stored("www.", "A")).toBeUndefined();
  });

  it("deletes the RRset when the record added after the delete is dropped, whatever its TTL edit", () => {
    const draft = collect([drop(), added(D, 900), ttl(600)]);
    changeRecords(state, ctx, ZONE, { changes: toChanges(draft.filter((_, i) => i !== 1)) }, false);
    expect(stored("www.", "A")).toBeUndefined();
  });

  it("gives every edit a line of its own that can be dropped alone", () => {
    const draft = collect([row(A, B), row(B, C), ttl(600), row(A, D), row(B, null)]);
    expect(draft.map(draftOp)).toEqual(["set", "set", "remove"]);
    changeRecords(state, ctx, ZONE, { changes: toChanges(draft.slice(1)) }, false);
    expect(stored("www.", "A")).toMatchObject({ ttl: 3600, records: [D] });
  });

  it("knows the TTL a batch gives the RRset", () => {
    expect(ttlIn(toChanges([row(A, C)]), www())).toBeUndefined();
    expect(ttlIn(toChanges([ttl(600), row(A, C)]), www())).toBe(600);
    expect(ttlIn(toChanges([ttl(600)]), read("mail.", "A"))).toBeUndefined();
  });
});

describe("an edit from a page older than the server", () => {
  it("keeps the records and the TTL another administrator wrote", () => {
    const page = read("www.", "A");
    Object.assign(stored("www.", "A") ?? {}, { ttl: 60, records: [A, B, C] });
    apply([{ rrset: page, from: A, to: D }]);
    expect(stored("www.", "A")).toMatchObject({ ttl: 60, records: [B, C, D] });
    apply([{ rrset: page, ttl: 900 }]);
    expect(stored("www.", "A")?.ttl).toBe(900);
    expect(stored("www.", "A")?.records).toEqual(expect.arrayContaining([B, C, D]));
  });

  it("leaves both records when the old one has become another", () => {
    const page = read("www.", "A");
    Object.assign(stored("www.", "A") ?? {}, { records: [E, B] });
    apply([{ rrset: page, from: A, to: C }]);
    expect(stored("www.", "A")?.records).toEqual([E, B, C]);
  });
});

describe("a batch that waits while the page reads the RRset again", () => {
  it("sends the edits of both reads and leaves what the other administrator wrote", () => {
    const first: DraftItem = { rrset: read("www.", "A"), from: A, to: D };
    Object.assign(stored("www.", "A") ?? {}, { ttl: 60, records: [A, B, C] });
    apply([first, { rrset: read("www.", "A"), from: C, to: E }]);
    expect(stored("www.", "A")).toMatchObject({ ttl: 60, records: [B, D, E] });
  });
});

describe("an RRset of one record", () => {
  it.each<[string, RecordData, RecordData]>([
    ["AAAA in another spelling", { type: "AAAA", address: "2001:db8::10" }, { type: "AAAA", address: "2001:db8:0:0::10" }],
    ["CNAME", { type: "CNAME", target: "www.example.test" }, { type: "CNAME", target: "mail.example.test" }],
    ["DNAME", { type: "DNAME", target: "old.example.test" }, { type: "DNAME", target: "new.example.test" }],
  ])("%s: the record changes and the RRset keeps its TTL", (_, from, to) => {
    const set = put("one.", [from]);
    apply([{ rrset: set, from, to }]);
    expect(stored("one.", set.type)).toMatchObject({ ttl: 120, records: [from.type === "AAAA" ? from : to] });
  });

  it("the NS of the apex changes", () => {
    apply([{ rrset: read("", "NS"), from: { type: "NS", host: "ns1.example.test" }, to: { type: "NS", host: "ns2.example.test" } }]);
    expect(stored("", "NS")?.records).toEqual([{ type: "NS", host: "ns2.example.test" }]);
  });

  it("takes the TTL that a record added in the same batch has", () => {
    const set = put("one.", [A]);
    apply([{ ...added(B, 600), name: set.name }, { rrset: set, from: A, to: C }]);
    expect(stored("one.", "A")).toMatchObject({ ttl: 600, records: [B, C] });
  });

  it("of another writer is taken over by every change", () => {
    const set = put("one.", [A], { origin: "ipam" });
    const edits: DraftItem[] = [{ rrset: set, from: A, to: B }, { rrset: set, ttl: 60 }];
    expect(toChanges(edits)).toEqual([
      { op: "add", name: set.name, type: "A", records: [B], take_over: true },
      { op: "add", name: set.name, type: "A", ttl: 60, records: [B], take_over: true },
      { op: "remove", name: set.name, type: "A", records: [A], take_over: true },
    ]);
    apply(edits);
    expect(stored("one.", "A")).toMatchObject({ origin: "manual", ttl: 60, records: [B] });
  });
});

// What the page saw, what the server has by the time the edit is sent, the edit, and what the server
// must hold after it: every record the person typed, no record that went, and else what the server
// had, with its TTL unless the person typed one. The page always saw the TTL 120; the zone's is 3600.
describe("what the server holds after an edit, whatever another administrator wrote meanwhile", () => {
  /** An RRset by its records and its TTL; null: there is none. */
  type Held = [RecordData[], number] | null;
  type Edit = (seen: RrSet) => DraftItem;
  const to = (from: RecordData, next: RecordData | null): Edit => (rrset) => ({ rrset, from, to: next });
  const ttl = (seconds: number): Edit => (rrset) => ({ rrset, ttl: seconds });
  const dialog = (record: RecordData, seconds: number): Edit => ({ name, type }) => ({ op: "add", name, type, ttl: seconds, records: [record] });
  const typed = (type: string, text: string): RecordData => {
    const parsed = parseRecord(type, text, "example.test");
    if (!parsed.ok) throw new Error(`${type} ${text}: ${parsed.code}`);
    return parsed.data;
  };
  const [X, Y, Z] = ["x", "y", "z"].map((n) => typed("CNAME", n)) as [RecordData, RecordData, RecordData];
  const [DX, DZ] = [typed("DNAME", "x"), typed("DNAME", "z")];
  const [N1, N2] = [typed("NS", "ns1"), typed("NS", "ns2")];
  const V6: RecordData = { type: "AAAA", address: "2001:db8::10" };
  const V6_LONG = typed("AAAA", "2001:DB8:0:0::10");
  // A text of more than 255 octets as the server cuts it, and as a person pastes it.
  const TEXT: RecordData = { type: "TXT", strings: ["k".repeat(255), "k".repeat(45)] };
  const TEXT_WHOLE = typed("TXT", "k".repeat(300));
  const [TWO, ONE] = [typed("TXT", '"ab" "c"'), typed("TXT", "abc")];

  it.each<[string, RecordData[], Held, Edit[], Held | string, [Origin, Origin]?]>([
    ["nobody else wrote", [A, B], [[A, B], 120], [to(A, C)], [[B, C], 120]],
    ["the record that stayed is deleted", [A, B], [[A], 120], [to(A, C)], [[C], 120]],
    ["the TTL is another", [A], [[A], 60], [to(A, C)], [[C], 60]],
    ["the TTL is another and a record is new", [A], [[A, B], 60], [to(A, C)], [[B, C], 60]],
    ["the record itself is deleted: the new one comes all the same", [A, B], [[B], 60], [to(A, C)], [[B, C], 60]],
    ["the RRset is deleted: it is a new one, with the TTL of the zone", [A, B], null, [to(A, C)], [[C], 3600]],
    ["the RRset is deleted: it is a new one, with the TTL that was typed", [A, B], null, [to(A, C), ttl(600)], [[C], 600]],
    ["a TTL, and the first record is deleted", [A, B], [[B], 120], [ttl(600)], [[B], 600]],
    ["a TTL, and every record is another", [A, B], [[C], 60], [ttl(600)], [[C], 600]],
    ["a TTL, and the RRset is deleted", [A, B], null, [ttl(600)], null],
    ["a TTL and a removed record, and the other one is deleted", [A, B], [[A], 60], [to(A, null), ttl(600)], null],
    ["a removed record and a TTL, and that record is deleted", [A, B], [[B], 60], [to(A, null), ttl(600)], [[B], 600]],
    ["all records removed and a TTL, and a record is new", [A, B], [[A, B, C], 60], [to(A, null), to(B, null), ttl(600)], [[C], 600]],
    ["a TTL typed back to the one the page saw", [A], [[A], 60], [ttl(600), ttl(120)], [[A], 120]],
    ["two rows change places", [A, B], [[A, B], 60], [to(A, B), to(B, A)], [[A, B], 60]],
    ["two rows change places and one is deleted: the person typed both", [A, B], [[A], 60], [to(A, B), to(B, A)], [[A, B], 60]],
    ["two rows change places, and a TTL", [A, B], [[A, B], 60], [to(A, B), ttl(600), to(B, A)], [[A, B], 600]],
    ["a row takes the value of a row that changes", [A, B], [[A, B], 60], [to(A, B), to(B, C)], [[B, C], 60]],
    ["a row typed back to its first value", [A, B], [[A, B], 60], [to(A, C), to(A, A)], [[A, B], 60]],
    ["a row typed back to its first value, and the record is deleted", [A, B], [[B], 60], [to(A, C), to(A, A)], [[B], 60]],
    ["an added record gives its TTL", [A], [[A], 60], [dialog(D, 600), to(A, C)], [[C, D], 600]],
    ["the last TTL counts: the one of an added record", [A], [[A], 60], [ttl(600), dialog(D, 900), to(A, C)], [[C, D], 900]],
    ["the last TTL counts: the one of the RRset", [A], [[A], 60], [dialog(D, 900), ttl(120), to(A, C)], [[C, D], 120]],
    ["an added record that is removed afterwards", [A, B], [[A, B], 60], [dialog(B, 600), to(B, null)], [[A], 600]],
    ["an address in another spelling", [V6], [[V6], 60], [to(V6, V6_LONG)], [[V6], 60]],
    ["an address in another spelling, and the RRset is deleted", [V6], null, [to(V6, V6_LONG)], null],
    ["a row takes the value of another in another spelling", [V6, typed("AAAA", "2001:db8::11")], [[V6, typed("AAAA", "2001:db8::11")], 60], [to(V6, null), to(typed("AAAA", "2001:db8::11"), V6_LONG)], [[V6], 60]],
    ["a long text pasted as one string", [TEXT], [[TEXT], 60], [to(TEXT, TEXT_WHOLE)], [[TEXT], 60]],
    ["a short text cut differently is another record", [TWO], [[TWO], 60], [to(TWO, ONE)], [[ONE], 60]],
    ["a CNAME", [X], [[X], 60], [to(X, Z)], [[Z], 60]],
    ["a CNAME that is another by now", [X], [[Y], 60], [to(X, Z)], "dns.record.invalid"],
    ["a DNAME", [DX], [[DX], 60], [to(DX, DZ)], [[DZ], 60]],
    ["the only NS of the apex", [N1], [[N1], 60], [to(N1, N2)], [[N2], 60]],
    ["an RRset the person took over", [A], [[A], 60], [to(A, C)], [[C], 60], ["ipam", "ipam"]],
    ["an RRset the person took over, and a TTL", [A, B], [[B], 60], [ttl(600)], [[B], 600], ["ipam", "ipam"]],
    ["an RRset that IPAM took meanwhile", [A], [[A], 60], [to(A, C)], "dns.record.origin", ["manual", "ipam"]],
    ["an RRset that IPAM took meanwhile, and a TTL", [A], [[A], 60], [ttl(600)], "dns.record.origin", ["manual", "ipam"]],
  ])("%s", async (_, page, server, edits, after, [seenAs, isNow] = ["manual", "manual"]) => {
    const type = page[0]?.type ?? "";
    const name = type === "NS" ? "" : "one.";
    state.rrsets.set(ZONE, (state.rrsets.get(ZONE) ?? []).filter((s) => s.name !== `${name}example.test` || s.type !== type));
    const seen: RrSet = { ...read("mail.", "A"), name: `${name}example.test`, type, ttl: 120, records: page, origin: seenAs };
    if (server) state.rrsets.get(ZONE)?.push({ ...seen, records: [...server[0]], ttl: server[1], origin: isNow });
    const before = structuredClone(stored(name, type));

    const draft = await reread(collect(edits.map((edit) => edit(seen))), (set) => Promise.resolve(stored(name, set.type)));
    if (typeof after === "string") {
      expect(() => apply(draft)).toThrow(expect.objectContaining({ code: after }) as Error);
      expect(stored(name, type)).toEqual(before);
      return;
    }
    apply(draft);
    const held = stored(name, type);
    expect(held && [held.ttl, held.origin, held.records.length]).toEqual(after ? [after[1], "manual", after[0].length] : undefined);
    if (after) expect(held?.records).toEqual(expect.arrayContaining(after[0]));
  });
});

describe("what waits for a cell", () => {
  it("is the last edit of its row, and nothing for another row or RRset", () => {
    const www = read("www.", "A");
    const draft = collect([{ rrset: www, from: A, to: C }, { rrset: www, from: A, to: D }, { rrset: www, from: B, to: null }]);
    expect([becomes(draft, www, A), becomes(draft, www, B), becomes(draft, www, C)]).toEqual([D, null, undefined]);
    expect(becomes(draft, read("mail.", "A"), A)).toBeUndefined();
  });

  it("is the last TTL, of an added record too", () => {
    const www = read("www.", "A");
    expect(ttlIn(collect([{ rrset: www, ttl: 600 }, added(C, 900)]), www)).toBe(900);
    expect(ttlIn(collect([added(C, 900), { rrset: www, ttl: 600 }]), www)).toBe(600);
    expect(ttlIn(collect([{ rrset: www, from: A, to: C }]), www)).toBeUndefined();
  });
});

/** www A as the list gives it. */
const WWW: RrSet = {
  scope: "default",
  name: "www.example.test",
  type: "A",
  ttl: 3600,
  records: [A, B],
  origin: "manual",
  key: null,
  updated: { at: "2026-10-17T12:00:00.000Z", by: { kind: "system", component: "api" } },
};

// The page drew A and B with the TTL 3600 at the revision 5. The own writes after that were answered, and
// the list is not read again.
describe("a single act on an RRset that own writes have changed since it was drawn", () => {
  const set = (revision: number, records: RecordData[], ttl = 3600, more: Partial<RrSet> = {}): RrSet => ({ ...WWW, revision, records, ttl, ...more });
  const drawn = set(5, [A, B]);
  /** An own write, from one state of the RRset to the next. */
  const wrote = (before: RrSet, after: RrSet) => ownWrites([{ scope: before.scope, name: before.name, type: before.type, before, after }]);
  const data = (from: RecordData, to: RecordData | null): GridEdit => ({ rrset: drawn, from, to });
  const ttl = (seconds: number): GridEdit => ({ rrset: drawn, ttl: seconds });
  const drop: DraftItem = { op: "delete", name: "www.example.test", type: "A" };
  const AtoC = wrote(drawn, set(6, [B, C]));
  const TtlTo600 = wrote(drawn, set(6, [A, B], 600));
  const www = { name: "www.example.test", type: "A" };

  it.each<[string, DraftItem, ReturnType<typeof wrote>, RecordChange[]]>([
    ["no own write", data(A, C), [], [{ op: "add", ...www, records: [C], expect_revision: 5 }, { op: "remove", ...www, records: [A], expect_revision: 5 }]],
    ["data, and the record is still there", data(B, D), AtoC, [{ op: "add", ...www, records: [D], expect_revision: 6 }, { op: "remove", ...www, records: [B], expect_revision: 6 }]],
    ["data, and the record became another", data(A, D), AtoC, [{ op: "add", ...www, records: [D], expect_revision: 5 }, { op: "remove", ...www, records: [A], expect_revision: 5 }]],
    ["data typed as it was", data(B, B), AtoC, [{ op: "add", ...www, records: [B], expect_revision: 6 }]],
    ["Remove, and the record is still there", data(B, null), AtoC, [{ op: "remove", ...www, records: [B], expect_revision: 6 }]],
    ["Remove, and the record became another", data(A, null), AtoC, [{ op: "remove", ...www, records: [A], expect_revision: 5 }]],
    ["a TTL goes out with a record of the RRset that it is sent for", ttl(600), AtoC, [{ op: "add", ...www, ttl: 600, records: [B], expect_revision: 6 }]],
    ["a TTL, and the drawn TTL became another", ttl(900), TtlTo600, [{ op: "add", ...www, ttl: 900, records: [A], expect_revision: 5 }]],
    ["a TTL typed as it was, and the drawn TTL became another", ttl(3600), TtlTo600, [{ op: "add", ...www, ttl: 3600, records: [A], expect_revision: 5 }]],
    ["Delete goes past every own write", drop, AtoC, [{ ...drop, expect_revision: 6 }]],
    ["Add goes past every own write", added(D, 600), TtlTo600, [{ ...added(D, 600), expect_revision: 6 }]],
    ["two own writes in a row", data(B, D), [...AtoC, ...wrote(set(6, [B, C]), set(7, [B, C], 600))], [{ op: "add", ...www, records: [D], expect_revision: 7 }, { op: "remove", ...www, records: [B], expect_revision: 7 }]],
    ["somebody else wrote between two own writes", data(B, D), [...AtoC, ...wrote(set(8, [B, C]), set(9, [B, C], 600))], [{ op: "add", ...www, records: [D], expect_revision: 6 }, { op: "remove", ...www, records: [B], expect_revision: 6 }]],
    ["a second own write took the record", data(B, D), [...AtoC, ...wrote(set(6, [B, C]), set(7, [C, E]))], [{ op: "add", ...www, records: [D], expect_revision: 6 }, { op: "remove", ...www, records: [B], expect_revision: 6 }]],
    ["the answer of an earlier job: its revision is below the one before", drop, wrote(drawn, set(4, [B, C])), [{ ...drop, expect_revision: 5 }]],
  ])("%s", (_, act, own, sent) => {
    expect(singleChanges(act, standsAt(act, drawn, own))).toEqual(sent);
  });

  it("is sent without a revision when the list has no RRset, or its server gives none", () => {
    expect(singleChanges(added(C), undefined)).toEqual([added(C)]);
    const old = { ...drawn, revision: undefined };
    const own = ownWrites([{ ...old, before: old, after: { ...old, records: [B, C] } }]);
    expect(own).toEqual([]);
    expect(singleChanges(data(B, D), standsAt(data(B, D), old, own))).toEqual([{ op: "add", ...www, records: [D] }, { op: "remove", ...www, records: [B] }]);
  });

  it("takes over an RRset of another writer until an own write has made it manual", () => {
    const ipam = set(5, [A, B], 3600, { origin: "ipam" });
    const act: GridEdit = { rrset: ipam, from: B, to: B };
    expect(singleChanges(act, standsAt(act, ipam, []))).toEqual([{ op: "add", ...www, records: [B], take_over: true, expect_revision: 5 }]);
    expect(singleChanges(act, standsAt(act, ipam, wrote(ipam, set(6, [B, C]))))).toEqual([{ op: "add", ...www, records: [B], expect_revision: 6 }]);
  });

  it.each<[string, GridEdit, RrSet, boolean]>([
    ["another record of the drawn RRset", data(A, B), drawn, true],
    ["another record of the RRset that it is sent for", data(B, C), set(6, [B, C]), true],
    ["a record that is only drawn", data(B, A), set(6, [B, C]), false],
    ["the record itself", data(A, A), drawn, false],
    ["a new record", data(A, C), drawn, false],
    ["Remove", data(A, null), drawn, false],
    ["a TTL", ttl(600), drawn, false],
  ])("knows a typed record that the RRset holds already: %s", (_, act, at, twice) => {
    expect(typedTwice(act, at)).toBe(twice);
  });
});

// What a list read after a refusal shows, against what the act asked for.
describe("an RRset that is as an act asked", () => {
  const now = (records: RecordData[], ttl = 3600, origin: Origin = "manual"): RrSet => ({ ...WWW, records, ttl, origin });
  const data = (from: RecordData, to: RecordData | null): GridEdit => ({ rrset: WWW, from, to });
  const V6: RecordData = { type: "AAAA", address: "2001:db8::10" };
  const V6_LONG: RecordData = { type: "AAAA", address: "2001:DB8:0:0::10" };

  it.each<[string, DraftItem, RrSet, boolean]>([
    ["data: the typed record, and the old one is gone", data(A, C), now([B, C], 60), true],
    ["data: the typed record is the old one", data(A, A), now([A, B]), true],
    ["data: another spelling of the old one", data(V6, V6_LONG), now([V6]), true],
    ["data: the old one is there too", data(A, C), now([A, C]), false],
    ["data: not the typed record", data(A, C), now([B]), false],
    ["data: the typed record, kept by IPAM", data(A, C), now([C], 3600, "ipam"), false],
    ["Remove: not the record", data(A, null), now([B]), true],
    ["Remove: the record", data(A, null), now([A, B]), false],
    ["TTL: the typed one", { rrset: WWW, ttl: 600 }, now([C], 600), true],
    ["TTL: another one", { rrset: WWW, ttl: 600 }, now([A, B]), false],
    ["Add: every typed record", { ...added(C), records: [C, D], ttl: undefined }, now([A, C, D], 60), true],
    ["Add: one of them", { ...added(C), records: [C, D], ttl: undefined }, now([A, C]), false],
    ["Add: with the TTL that was sent", added(C, 600), now([C], 600), true],
    ["Add: with another TTL", added(C, 600), now([C], 3600), false],
    ["Delete: the RRset", { op: "delete", name: "www.example.test", type: "A" }, now([A]), false],
  ])("%s", (_, act, held, yes) => {
    expect(asAsked(act, held)).toBe(yes);
  });
});

describe("an own write that got no answer", () => {
  const list = (revision: number, records = [A, B], ttl = 3600): RrSet[] => [{ ...WWW, revision, records, ttl }];
  const edit: Unanswered = { act: { rrset: WWW, from: A, to: C }, revision: 5 };
  const add: Unanswered = { act: added(E, 600), revision: undefined };

  it.each<[string, Unanswered, RrSet[], boolean]>([
    ["a lower revision, of a list that was not read since an own write", edit, list(4), true],
    ["the revision that was sent", edit, list(5), true],
    ["a higher revision", edit, list(6), false],
    ["the RRset in no row", edit, [], true],
    ["an Add without a revision beside a record of another person", add, list(9, [A]), true],
    ["an Add without a revision, with another TTL", add, list(9, [A, E]), true],
    ["an Add without a revision, as it was asked for", add, list(9, [A, E], 600), false],
  ])("can still be made when the list shows %s: %s", (_, lost, sets, open) => {
    expect(openAfterRead([lost], sets)).toEqual(open ? [lost] : []);
  });

  it("can no longer be made once another own write of the RRset is answered as written, but for an Add without a revision", () => {
    const [before, after] = [list(5)[0], list(6, [B, D])[0]] as [RrSet, RrSet];
    const answer = (more: object) => [{ scope: before.scope, name: before.name, type: before.type, before, after, ...more }];
    expect(openAfterWrite([edit, add], answer({}))).toEqual([add]);
    expect(openAfterWrite([edit], answer({ after: undefined }))).toEqual([]);
    // The answer of an earlier job of the same key: nothing was written now.
    expect(openAfterWrite([edit], answer({ after: list(4)[0] }))).toEqual([edit]);
    expect(openAfterWrite([edit], answer({ name: "mail.example.test" }))).toEqual([edit]);
  });
});
