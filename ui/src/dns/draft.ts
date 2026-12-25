// What the record grid sends. An edit names the record its row shows and what that record
// becomes, never the whole RRset: the page can be older than the server's set, and a batch can
// hold other changes of it. No DOM, no i18n.
import { isOwned, recordId, rrsetKey, sameRecord } from "./model";
import type { RecordChange, RecordData, RecordDiff, RrSet } from "./types";

/** An edit in the grid: the record of a row becomes another (null: it goes), or the RRset gets a TTL. */
export type GridEdit = { rrset: RrSet; from: RecordData; to: RecordData | null } | { rrset: RrSet; ttl: number };

/** What waits in a batch: a change as it is sent, or an edit that `toChanges` turns into changes. */
export type DraftItem = RecordChange | GridEdit;

export const isEdit = (item: DraftItem): item is GridEdit => "rrset" in item;
const isDelete = (item: DraftItem): boolean => !isEdit(item) && item.op === "delete";

/** The owner and type of an item. */
export function draftSet(item: DraftItem): Pick<RrSet, "name" | "type"> {
  return isEdit(item) ? item.rrset : item;
}

/** The key of the RRset an item changes (`rrsetKey`); the grid shows and writes the scope `default`. */
export function draftKey(item: DraftItem): string {
  const { name, type } = draftSet(item);
  return rrsetKey({ scope: "default", name, type });
}

/** The operation the list of waiting changes names. */
export function draftOp(item: DraftItem): RecordChange["op"] {
  if (!isEdit(item)) return item.op;
  return "from" in item && item.to === null ? "remove" : "set";
}

/** A change of an RRset another writer keeps says so. */
export function takeOver(set: Pick<RrSet, "origin">): { take_over?: boolean } {
  return isOwned(set.origin) ? {} : { take_over: true };
}

/**
 * The draft with one more item. The grid shows the server's records while a batch waits, so every
 * edit starts from those: the second edit of a row, or of the TTL, takes the place of the first,
 * and an edit takes the place of a waiting delete of its RRset, unless records were added after it.
 */
export function addToDraft(draft: readonly DraftItem[], item: DraftItem): DraftItem[] {
  if (!isEdit(item)) return [...draft, item];
  const deletes = waitingDeletes(draft, item.rrset);
  const replaced = (d: DraftItem): boolean => {
    if (draftKey(d) !== draftKey(item)) return false;
    if (!isEdit(d)) return deletes.includes(d);
    return "from" in item ? "from" in d && sameRecord(d.from, item.from) : "ttl" in d;
  };
  return [...draft.filter((d) => !replaced(d)), item];
}

/** The deletes of an RRset that wait with no records added after them: those are a new RRset. */
export function waitingDeletes(draft: readonly DraftItem[], set: Pick<RrSet, "name" | "type">): DraftItem[] {
  const changes = draft.filter((d) => !isEdit(d) && d.name === set.name && d.type === set.type);
  return changes.slice(changes.findLastIndex((d) => !isDelete(d)) + 1);
}

/** The TTL that waits for an RRset, of a TTL edit or of added records: the last one counts. */
export function ttlIn(draft: readonly DraftItem[], set: Pick<RrSet, "name" | "type">): number | undefined {
  const ofSet = draft.filter((d) => draftSet(d).name === set.name && draftSet(d).type === set.type);
  return ofSet.flatMap((d) => ("ttl" in d && typeof d.ttl === "number" ? [d.ttl] : [])).at(-1);
}

/** What the record of a row becomes in the draft (null: it goes); undefined when no edit of it waits. */
export function becomes(draft: readonly DraftItem[], rrset: RrSet, record: RecordData): RecordData | null | undefined {
  const key = rrsetKey(rrset);
  return draft.flatMap((d) => (isEdit(d) && "from" in d && draftKey(d) === key && sameRecord(d.from, record) ? [d.to] : [])).at(-1);
}

/** The rows that a write of the draft changes: the id of the record before, and of the record typed. */
export function changedRows(draft: readonly DraftItem[]): ReadonlyMap<string, string> {
  return new Map(draft.flatMap((d): [string, string][] => (isEdit(d) && "from" in d && d.to ? [[recordId(d.rrset, d.from), recordId(d.rrset, d.to)]] : [])));
}

/**
 * The draft with the records that each RRset of a TTL edit has on the server now (`read`; none when
 * it is gone), for `toChanges`. The origin stays the one the person saw: only a person takes over.
 */
export function reread(draft: readonly DraftItem[], read: (set: RrSet) => Promise<RrSet | undefined>): Promise<DraftItem[]> {
  return Promise.all(
    draft.map(async (item) => (isEdit(item) && "ttl" in item ? { ...item, rrset: { ...item.rrset, records: (await read(item.rrset))?.records ?? [] } } : item)),
  );
}

/**
 * The changes to send, in order. After them the RRset holds every record the person typed, none that
 * the person changed or removed, and else what the server had, with its TTL unless a TTL was typed:
 *
 * - The records that go stand last: an RRset that is empty for a moment comes back with the zone's TTL.
 * - A record goes only when no row becomes it and nobody adds it afterwards. A row that is typed back
 *   to its record, or to another spelling of it, is no edit: the record may be gone by now.
 * - The API has no change of a TTL alone, so a TTL goes out with a record: one that the draft names
 *   and settles itself, else one of its RRset (`reread` for a batch). If that one is deleted between
 *   the read and the write of a batch, it comes back. This window stays open. After a delete in the batch, only a record that the
 *   batch gives the RRset afterwards carries it: no other is left.
 * - An RRset that was deleted meanwhile is a new one to the server: an edited record gets the zone's TTL.
 */
export function toChanges(draft: readonly DraftItem[]): RecordChange[] {
  const items = draft.filter((d) => !(isEdit(d) && "from" in d && d.to && sameRecord(d.from, d.to)));
  const comes: RecordChange[] = [];
  const goes: RecordChange[] = [];
  for (const [i, item] of items.entries()) {
    if (!isEdit(item)) {
      comes.push(item);
      continue;
    }
    const { rrset } = item;
    const set = { name: rrset.name, type: rrset.type, ...takeOver(rrset) };
    const ofSet = (d: DraftItem): boolean => draftKey(d) === draftKey(item);
    if ("ttl" in item) {
      const deleted = items.findLastIndex((d) => ofSet(d) && isDelete(d));
      const named = items.filter((d, j) => j > deleted && ofSet(d)).flatMap((d) => (isEdit(d) ? ("from" in d ? [d.to ?? d.from] : []) : (d.records ?? [])));
      const carrier = named[0] ?? (deleted < 0 ? rrset.records[0] : undefined);
      if (carrier) comes.push({ op: "add", ...set, ttl: item.ttl, records: [carrier] });
      continue;
    }
    const { from, to } = item;
    if (to) comes.push({ op: "add", ...set, records: [to] });
    const wanted = items.some((d, j) => ofSet(d) && (isEdit(d) ? "from" in d && d.to && sameRecord(d.to, from) : j > i && d.records?.some((r) => sameRecord(r, from))));
    if (!wanted) goes.push({ op: "remove", ...set, records: [from] });
  }
  return [...comes, ...goes];
}

const holds = (set: RrSet, record: RecordData): boolean => set.records.some((r) => sameRecord(r, record));

/** An own write that was answered: the RRset as it was, and what the write made of it. */
export interface OwnWrite {
  before: RrSet;
  after: RrSet;
}

/** Whether a change of an answer was written now: a retry can get the revision of an earlier write (docs/dns.md, section 3). */
const isWritten = ({ before, after }: RecordDiff): boolean => !before || !after || (after.revision ?? 0) > (before.revision ?? 0);

/** What the answer to a single act made of the RRsets that were there before and still are. */
export function ownWrites(changes: readonly RecordDiff[]): OwnWrite[] {
  return changes.flatMap((c) => (c.before && c.after && isWritten(c) ? [{ before: c.before, after: c.after }] : []));
}

/**
 * The RRset that a single act is sent for: `drawn`, the one that the person saw, or what own writes
 * made of it since. The act goes past an own write only when that one found the RRset as the act has
 * it and left what the act is about, its record or the drawn TTL. The server refuses the rest.
 */
export function standsAt(act: DraftItem, drawn: RrSet, own: readonly OwnWrite[]): RrSet {
  const left = (after: RrSet): boolean => !isEdit(act) || ("ttl" in act ? after.ttl === act.rrset.ttl : holds(after, act.from));
  const goesOn = (at: RrSet, w: OwnWrite): boolean => rrsetKey(w.before) === rrsetKey(at) && w.before.revision === at.revision && left(w.after);
  return own.reduce((at, w) => (goesOn(at, w) ? w.after : at), drawn);
}

/** Whether the typed record of an edit is another record of the RRset, whose own row the page can still draw. */
export function typedTwice(act: DraftItem, at: RrSet): boolean {
  return isEdit(act) && "from" in act && !!act.to && !sameRecord(act.from, act.to) && holds(at, act.to);
}

/**
 * The changes of a single act on the RRset `at` (none: an Add of an RRset that the list does not have),
 * which must stand at that revision. A record typed as it was goes out too: only the server knows
 * whether the zone still has it.
 */
export function singleChanges(act: DraftItem, at: RrSet | undefined): RecordChange[] {
  const changes = !isEdit(act) || !at ? [act as RecordChange] : toChanges([{ ...act, rrset: at }]);
  const again = isEdit(act) && at && "from" in act && changes.length === 0;
  return (again ? [{ op: "add" as const, name: at.name, type: at.type, ...takeOver(at), records: [act.from] }] : changes).map((c) => ({ ...c, expect_revision: at?.revision }));
}

/** Whether an RRset, as the list has it, is what an act asked for. A change made here also leaves it `manual`: IPAM writes over one that it keeps. */
export function asAsked(act: DraftItem, now: RrSet): boolean {
  if (!isOwned(now.origin)) return false;
  if (!isEdit(act)) return act.op === "add" && (act.records ?? []).every((r) => holds(now, r)) && (typeof act.ttl !== "number" || now.ttl === act.ttl);
  if ("ttl" in act) return now.ttl === act.ttl;
  return act.to ? holds(now, act.to) && (sameRecord(act.from, act.to) || !holds(now, act.from)) : !holds(now, act.from);
}

/** A single act whose request got no answer, with the revision it was sent for: the server can still make it. */
export interface Unanswered {
  act: DraftItem;
  revision: number | null | undefined;
}

/**
 * Those that can still be made once the list was read. The server makes one only at its
 * revision, so a higher one ends it. An Add without a revision lands on any state: it ends when the
 * list has what it asked for.
 */
export function openAfterRead(lost: readonly Unanswered[], list: readonly RrSet[]): Unanswered[] {
  return lost.filter(({ act, revision }) => {
    const now = list.find((set) => rrsetKey(set) === draftKey(act));
    return !now || (typeof revision === "number" ? (now.revision ?? 0) <= revision : !asAsked(act, now));
  });
}

/** Those that can still be made once another own write was answered. */
export function openAfterWrite(lost: readonly Unanswered[], changes: readonly RecordDiff[]): Unanswered[] {
  const written = new Set(changes.filter(isWritten).map(rrsetKey));
  return lost.filter(({ act, revision }) => typeof revision !== "number" || !written.has(draftKey(act)));
}
