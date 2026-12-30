// The records of a zone on the Phase 1 grid: one row per record, the records of an RRset
// together with the owner, type, TTL and origin on the RRset's first row; paged through
// `list_dns_records` with the owner-prefix, type and origin filters. Enter edits the TTL (of
// the RRset) or the data (of one record) in place. Each write is one batch of its own, or, in
// batch mode, they collect until Review sends them as a dry run, shows the diff and applies them:
// the review opens at once, and cannot be closed while Apply is on its way.
// A write of its own names the revision of the RRset that the person saw, and the server refuses
// it when the RRset has another one; the tab remembers its own writes, which the list need not show.
// RRsets IPAM keeps (`ipam`, and the other writers' origins) are read-only until the person
// takes one over; the change then carries `take_over`.
import { createEffect, createMemo, createSignal, For, on, onCleanup, Show, untrack, type Accessor, type Setter } from "solid-js";
import { outcomeUnknown, withOutcomeUnknown, type PathsWith } from "../api/client";
import { ApiError, errorMessage, isApiError } from "../api/problem";
import { Icon } from "../components/Icon";
import { ConfirmDialog } from "../components/Dialog";
import { Notice } from "../components/Notice";
import { toast } from "../components/toast";
import { DataGrid, type CellEditor } from "../grid/DataGrid";
import { createListSource } from "../grid/source";
import { TextEditor } from "../grid/TextEditor";
import type { Column, RowAction } from "../grid/types";
import { formatNumber, t } from "../i18n";
import { ANSWER_LIMIT_MS, changeRecords, listRecords, ORIGINS, RECORDS_PATH, type BatchResult, type Origin, type RrSet, type Zone } from "./api";
import { mayWriteDns } from "./access";
import {
  addToDraft,
  asAsked,
  becomes,
  changedRows,
  draftKey,
  draftOp,
  draftSet,
  isEdit,
  openAfterRead,
  openAfterWrite,
  ownWrites,
  reread,
  singleChanges,
  standsAt,
  takeOver,
  toChanges,
  ttlIn,
  typedTwice,
  waitingDeletes,
  type DraftItem,
  type OwnWrite,
  type Unanswered,
} from "./draft";
import { editText, isEditableType, isOwned, parseRecord, parseTtl, recordRows, recordText, relativeName, rrsetKey, sameDiffs, type RecordRow } from "./model";
import { checkMessage, OriginTag, originWord } from "./Parts";
import { DiffDialog, requestKeys, RrsetDialog, TakeOverDialog, type KeyOf, type Review } from "./RecordDialogs";

/** The types offered by the type filter. */
const FILTER_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA", "DNAME", "DS", "TLSA", "SVCB", "HTTPS"] as const;

type ReviewDialog = { kind: "diff"; review: Accessor<Review>; show: Setter<Review>; keyOf: KeyOf };
type Dialog =
  | { kind: "add"; rrset?: RrSet; deleted?: boolean }
  | { kind: "delete"; rrset: RrSet }
  | { kind: "takeover"; rrset: RrSet }
  | ReviewDialog;

/** The last own write that the zone has, and its tab: one that was left and opened again meanwhile is another tab. */
const [lastMade, setLastMade] = createSignal<{ zone: string; tab: object }>();

export function RecordsTab(props: { zone: Zone; onWritten: () => void }) {
  const zoneName = () => props.zone.name;
  const [nameText, setNameText] = createSignal("");
  const [name, setName] = createSignal("");
  const [type, setType] = createSignal("");
  const [origin, setOrigin] = createSignal<Origin | "">("");
  const [batch, setBatch] = createSignal(false);
  const [draft, setDraft] = createSignal<DraftItem[]>([]);
  const [taken, setTaken] = createSignal<ReadonlySet<string>>(new Set());
  const [dialog, setDialog] = createSignal<Dialog | null>(null);
  /** What own writes made of the rows, until the list is read again. */
  const [became, setBecame] = createSignal<ReadonlyMap<string, string>>(new Map());

  let timer: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => clearTimeout(timer));
  const onName = (value: string) => {
    setNameText(value);
    clearTimeout(timer);
    timer = setTimeout(() => setName(value.trim().toLowerCase()), 200);
  };

  // The page makes one tab for each zone. A write brings a new object of it, which must not start the list again.
  const zoneId = createMemo(() => props.zone.id);
  const source = createListSource<RrSet>({
    path: RECORDS_PATH as PathsWith<"get">,
    pathParams: () => ({ id: zoneId() }),
    query: () => ({ name: name() || undefined, type: type() || undefined, origin: origin() || undefined }),
    rowId: rrsetKey,
    topics: ["dns"],
    relevant: (e) => e.objects.some((o) => o.kind === "zone" && o.id === zoneId()),
    maxLivePages: Infinity,
  });
  const rows = createMemo<RecordRow[]>((before) => recordRows(source.rows(), before, untrack(became)), []);
  createEffect(on(rows, () => setBecame(new Map()), { defer: true }));
  /** The single writes that were answered: the list need not show them yet. */
  const own: OwnWrite[] = [];
  /** The single writes that got no answer and can still be made. */
  let unanswered: readonly Unanswered[] = [];
  createEffect(on(source.rows, (sets) => (unanswered = openAfterRead(unanswered, sets))));
  /** The RRset of an act as the list has it now. */
  const inList = (item: DraftItem): RrSet | undefined => source.rows().find((set) => rrsetKey(set) === draftKey(item));
  const pending = createMemo(() => new Set(draft().map(draftKey)));

  // WP6.1: the records of a secondary zone come from its zone transfers; an RRset of origin
  // `transfer` is read-only for everyone (no take-over), and nothing is added or changed in a secondary zone.
  const secondary = () => props.zone.kind === "secondary";
  const fixed = (set: RrSet) => secondary() || set.origin === "transfer";
  const owned = (set: RrSet) => isOwned(set.origin) || taken().has(rrsetKey(set));
  const editable = (set: RrSet) => mayWriteDns() && !fixed(set) && owned(set) && set.type !== "SOA";

  /** An RRset as zone `id` has it now. */
  const readSet = async (id: string, set: RrSet): Promise<RrSet | undefined> =>
    (await listRecords(id, { name: set.name, type: set.type }, AbortSignal.timeout(ANSWER_LIMIT_MS))).find((s) => rrsetKey(s) === rrsetKey(set));

  /** Sends a draft to zone `id` as one batch; one that changes nothing is not sent. */
  const send = async (id: string, items: readonly DraftItem[], dryRun: boolean, keyOf: KeyOf): Promise<BatchResult> => {
    const changes = toChanges(await reread(items, (set) => readSet(id, set)));
    return changes.length > 0 ? changeRecords(id, changes, dryRun, keyOf(JSON.stringify([dryRun, changes]))) : { changes: [], dry_run: dryRun };
  };

  let last: Promise<unknown> = Promise.resolve();
  /** The list read that the last failed write started. */
  let afterFailure: Promise<void> = Promise.resolve();
  /**
   * Runs the writes of the tab one after another, in the order of the acts: what one is sent for is
   * what the one before it left. After one that failed the list is read again: no event tells the
   * page what the zone has now.
   */
  const inTurn = <R,>(write: () => Promise<R>): Promise<R> => {
    const turn = last.then(write);
    last = turn.catch(() => void (afterFailure = source.reread()));
    return turn;
  };

  const tab = {};
  /** Zone `id` has what was typed: each such record takes the place, and the cursor, of its old one. */
  const made = (id: string, items: readonly DraftItem[]): void => {
    setBecame(new Map([...became(), ...changedRows(items)]));
    props.onWritten();
    setLastMade({ zone: id, tab });
  };
  createEffect(on(lastMade, (made) => made && made.tab !== tab && made.zone === zoneId() && source.reload(), { defer: true }));

  /**
   * Sends one act for the RRset that the person saw (`set`; none: an Add of one that the list does not
   * have), at the revision where the own writes since then left it. Without `keyOf` the client's rule
   * for a retry applies.
   */
  const sendOne = async (id: string, item: DraftItem, set: RrSet | undefined, keyOf?: KeyOf): Promise<BatchResult> => {
    const at = set && standsAt(item, set, own);
    if (at && typedTwice(item, at)) throw new ApiError({ status: 409, code: "dns.record.exists", title: "", detail: "" });
    const changes = singleChanges(item, at);
    try {
      const result = await changeRecords(id, changes, false, keyOf?.(JSON.stringify([id, changes])));
      own.push(...ownWrites(result.changes));
      unanswered = openAfterWrite(unanswered, result.changes);
      return result;
    } catch (err) {
      if (outcomeUnknown(err)) unanswered = [...unanswered, { act: item, revision: at?.revision }];
      throw err;
    }
  };

  /**
   * An act wrote nothing: by a good answer without a change, or by `refusal`, for the RRset had another
   * revision than the one that was sent. An earlier request of the same act can have made it, and the
   * good answer can be the stored one of such a request. So the list, which was read since, says what is
   * told: the zone has it, it was not made, or, after a refusal, that nobody knows.
   */
  const wroteNothing = (id: string, item: DraftItem, refusal?: ApiError): void => {
    const now = source.error() ? undefined : inList(item);
    if (now ? asAsked(item, now) : !refusal) {
      made(id, [item]);
      const canCome = unanswered.some((u) => draftKey(u.act) === draftKey(item));
      toast({ kind: "info", title: t(canCome ? "dns.rrset.unchanged_unanswered" : "dns.rrset.unchanged") });
      return;
    }
    const code = draftOp(item) === "set" ? "dns.record.changed.field" : "dns.record.changed";
    const told = new ApiError({ status: 409, code, title: "", detail: "" });
    throw now ? told : withOutcomeUnknown(told);
  };

  /** Sends one change or edit now, or adds it to the batch. */
  const submit = async (item: DraftItem, set: RrSet | undefined = isEdit(item) ? item.rrset : undefined, keyOf?: KeyOf): Promise<void> => {
    if (batch()) {
      setDraft(addToDraft(draft(), item));
      return;
    }
    const id = zoneId();
    let result: BatchResult;
    try {
      result = await inTurn(() => sendOne(id, item, set, keyOf));
    } catch (err) {
      if (!isApiError(err, "dns.record.changed")) throw err;
      await afterFailure;
      return wroteNothing(id, item, err);
    }
    const { length: count } = result.changes;
    if (count > 0) made(id, [item]);
    // An editor stays busy until its row shows what was typed: Enter would open the old record again. The
    // message waits as well: after it the person types on, and a busy field takes no text.
    await source.reread();
    if (count === 0) return wroteNothing(id, item);
    toast({ kind: "ok", title: t("dns.rrset.saved", { count, serial: String(result.serial ?? "") }) });
  };

  /** Tells how Remove, Delete, or an Add or Apply whose dialog is gone, failed. */
  const failed = (err: unknown): void => {
    toast({ kind: "bad", title: t(outcomeUnknown(err) ? "dns.rrset.unknown" : "dns.rrset.failed"), body: errorMessage(err) });
  };

  const openReview = (first: Review): ReviewDialog => {
    const [review, show] = createSignal(first);
    const opened = { kind: "diff", review, show, keyOf: requestKeys() } as const;
    setDialog(opened);
    return opened;
  };

  /** Opens the review at once, so that the person types nothing under it, and fills it when the dry run answers, unless it was closed. */
  const review = async () => {
    const { show, keyOf } = openReview({});
    try {
      show({ result: await send(zoneId(), draft(), true, keyOf) });
    } catch (error) {
      show({ error });
    }
  };

  let table!: HTMLTableElement;
  /** After an Apply the button that opened the review is off, for nothing waits: the list gets the focus. */
  const closeReview = () => {
    setDialog(null);
    if (document.activeElement === document.body) table.focus({ preventScroll: true });
  };

  /** The review stays open until each request of Apply was answered, or `ANSWER_LIMIT_MS` have passed without an answer. */
  const apply = async (reviewed: ReviewDialog) => {
    const { result: seen, error: before } = reviewed.review();
    if (!seen) return;
    // An earlier press of Apply that got no answer can have been made, however this one ends.
    const again = outcomeUnknown(before);
    reviewed.show({ result: seen, applying: true });
    try {
      const items = draft();
      const id = zoneId();
      const answer = await inTurn(() => send(id, items, false, reviewed.keyOf));
      // A retry can get what was planned, with the revision of the first write: then nothing was written now (docs/dns.md, section 3).
      const replayed = answer.changes.some((c) => (c.before?.revision ?? 0) > (answer.revision ?? Infinity));
      const result = replayed ? { ...answer, changes: [] } : answer;
      const count = result.changes.length;
      const nothing = again && count === 0;
      // The person can have left the tab: then the message alone tells how Apply ended.
      const left = dialog() !== reviewed;
      const differs = !sameDiffs(seen.changes, result.changes);
      setDraft([]);
      if (differs) openReview({ result, applied: true, nothing });
      else closeReview();
      if (nothing) toast({ kind: "info", title: t("dns.batch.nothing") });
      else {
        toast({
          kind: "ok",
          title: t("dns.batch.applied", { count, serial: String(result.serial ?? "") }),
          body: left && differs ? t("dns.batch.differs_title") : undefined,
        });
      }
      made(id, items);
      source.reload();
    } catch (error) {
      if (again && error instanceof ApiError) withOutcomeUnknown(error);
      if (dialog() === reviewed) reviewed.show({ result: seen, error });
      else failed(error);
    }
  };
  onCleanup(() => setDialog(null));

  // An editor starts from what waits in the batch, so that the server's value typed again is an edit.
  const ttlText = (set: RrSet): string => String(ttlIn(draft(), set) ?? set.ttl);
  const dataText = ({ rrset, record }: RecordRow): string => {
    const next = becomes(draft(), rrset, record);
    return next === null ? "" : editText(next ?? record);
  };

  const ttlEditor: CellEditor<RecordRow> = (p) => (
    <TextEditor
      value={ttlText(p.row.rrset)}
      label={t("dns.rrset.edit_ttl", { name: relativeName(p.row.rrset.name, zoneName()), type: p.row.rrset.type })}
      hint={batch() ? t("dns.batch.hint") : t("dns.rrset.edit_hint")}
      validate={(v) => (parseTtl(v) === null ? t("dns.check.ttl") : null)}
      commit={(v) => {
        const ttl = parseTtl(v);
        if (ttl === null) return Promise.reject(new Error("ttl"));
        return batch() && v === ttlText(p.row.rrset) ? Promise.resolve() : submit({ rrset: p.row.rrset, ttl });
      }}
      close={p.close}
    />
  );

  const dataEditor: CellEditor<RecordRow> = (p) => (
    <TextEditor
      value={dataText(p.row)}
      label={t("dns.rrset.edit_data", { name: relativeName(p.row.rrset.name, zoneName()), type: p.row.rrset.type })}
      hint={batch() ? t("dns.batch.hint") : t("dns.rrset.edit_hint")}
      validate={(v) => {
        const parsed = parseRecord(p.row.rrset.type, v, zoneName());
        return parsed.ok ? null : checkMessage(parsed);
      }}
      commit={(v) => {
        const parsed = parseRecord(p.row.rrset.type, v, zoneName(), p.row.record);
        if (!parsed.ok) return Promise.reject(new Error(parsed.code));
        return batch() && v === dataText(p.row) ? Promise.resolve() : submit({ rrset: p.row.rrset, from: p.row.record, to: parsed.data });
      }}
      close={p.close}
    />
  );

  const columns: Column<RecordRow>[] = [
    {
      id: "name",
      header: () => t("dns.col.name"),
      width: 240,
      fixed: true,
      text: (r) => relativeName(r.rrset.name, zoneName()),
      render: (r) => (
        <Show when={r.first}>
          <span class="mono">{relativeName(r.rrset.name, zoneName())}</span>
        </Show>
      ),
    },
    { id: "type", header: () => t("dns.col.type"), width: 80, text: (r) => r.rrset.type, render: (r) => <Show when={r.first}><span class="mono">{r.rrset.type}</span></Show> },
    {
      id: "ttl",
      header: () => t("dns.col.ttl"),
      width: 90,
      align: "right",
      text: (r) => String(r.rrset.ttl),
      editable: (r) => r.first && editable(r.rrset),
      render: (r) => <Show when={r.first}><span class="num">{r.rrset.ttl}</span></Show>,
    },
    {
      id: "data",
      header: () => t("dns.col.data"),
      text: (r) => recordText(r.record),
      editable: (r) => editable(r.rrset) && isEditableType(r.rrset.type),
      render: (r) => <span class="mono dns-data">{recordText(r.record)}</span>,
    },
    {
      id: "origin",
      header: () => t("dns.col.origin"),
      width: 190,
      text: (r) => r.rrset.origin,
      render: (r) => (
        <Show when={r.first}>
          <span class="dns-chips">
            <OriginTag origin={r.rrset.origin} />
            <Show when={!isOwned(r.rrset.origin) && taken().has(rrsetKey(r.rrset))}>
              <span class="tag discrepancy" data-testid="rrset-taken-over">
                {t("dns.takeover.tag")}
              </span>
            </Show>
            <Show when={pending().has(rrsetKey(r.rrset))}>
              <span class="tag accent" data-testid="rrset-pending">
                {t("dns.batch.pending_tag")}
              </span>
            </Show>
          </span>
        </Show>
      ),
    },
  ];

  const actions: RowAction<RecordRow>[] = [
    {
      id: "add",
      label: () => t("dns.do.add_records"),
      hidden: (r) => !editable(r.rrset) || !isEditableType(r.rrset.type),
      // The dialog shows the TTL that waits in the batch, if one does.
      run: (r) =>
        setDialog({ kind: "add", rrset: { ...r.rrset, ttl: ttlIn(draft(), r.rrset) ?? r.rrset.ttl }, deleted: waitingDeletes(draft(), r.rrset).length > 0 }),
    },
    {
      id: "remove",
      label: () => t("dns.do.remove_record"),
      hidden: (r) => !editable(r.rrset) || r.rrset.records.length < 2,
      run: (r) => void submit({ rrset: r.rrset, from: r.record, to: null }).catch(failed),
    },
    { id: "delete", label: () => t("dns.do.delete_rrset"), danger: true, hidden: (r) => !editable(r.rrset), run: (r) => setDialog({ kind: "delete", rrset: r.rrset }) },
    {
      id: "takeover",
      label: () => t("dns.do.take_over"),
      hidden: (r) => !mayWriteDns() || fixed(r.rrset) || owned(r.rrset) || r.rrset.type === "SOA",
      run: (r) => setDialog({ kind: "takeover", rrset: r.rrset }),
    },
  ];

  return (
    <div class="dns-records" data-testid="zone-records">
      <div class="filterbar" role="toolbar" aria-label={t("dns.records.filter_label")} data-testid="filterbar">
        <label class="query">
          <Icon name="search" size="sm" />
          <input
            class="dns-search"
            value={nameText()}
            placeholder={t("dns.records.filter_placeholder")}
            aria-label={t("dns.records.filter_label")}
            spellcheck={false}
            data-testid="filter-input"
            onInput={(e) => onName(e.currentTarget.value)}
          />
        </label>
        <select class="select" aria-label={t("dns.records.type_filter")} value={type()} data-testid="filter-type" onChange={(e) => setType(e.currentTarget.value)}>
          <option value="">{t("dns.records.any_type")}</option>
          <For each={FILTER_TYPES}>{(k) => <option value={k}>{k}</option>}</For>
        </select>
        <select class="select" aria-label={t("dns.records.origin_filter")} value={origin()} data-testid="filter-origin" onChange={(e) => setOrigin(e.currentTarget.value as Origin | "")}>
          <option value="">{t("dns.records.any_origin")}</option>
          <For each={ORIGINS}>{(o) => <option value={o}>{originWord(o)}</option>}</For>
        </select>
        <Show when={mayWriteDns() && !secondary()}>
          <span class="grow" />
          <label class="dns-toggle">
            <input
              type="checkbox"
              class="cb"
              checked={batch()}
              data-testid="dns-batch-toggle"
              onChange={(e) => {
                setBatch(e.currentTarget.checked);
                if (!e.currentTarget.checked) setDraft([]);
              }}
            />
            {t("dns.batch.mode")}
          </label>
          <button type="button" class="btn sm" data-testid="dns-rrset-add" onClick={() => setDialog({ kind: "add" })}>
            <Icon name="plus" size="sm" />
            {t("dns.rrset.add_action")}
          </button>
        </Show>
      </div>
      <Show when={secondary()}>
        <Notice kind="info" role="status" testid="zone-records-readonly">
          {t("dns.transfer.records_readonly")}
        </Notice>
      </Show>
      <Show when={batch()}>
        <div class="dns-batchbar" role="status" data-testid="dns-batch" data-count={draft().length}>
          <span>{t("dns.batch.count", { count: draft().length, changes: formatNumber(draft().length) })}</span>
          <ul class="dns-draft" aria-label={t("dns.batch.list_label")}>
            <For each={draft()}>
              {(c, i) => (
                <li data-testid="batch-item" data-index={i()} data-key={`${draftSet(c).name}/${draftSet(c).type}`}>
                  <span class="tag">{t(`dns.op.${draftOp(c)}`)}</span> <span class="mono">{relativeName(draftSet(c).name, zoneName())}</span>{" "}
                  <span class="mono">{draftSet(c).type}</span>
                  <button
                    type="button"
                    class="icon-btn"
                    aria-label={t("dns.batch.drop", { name: relativeName(draftSet(c).name, zoneName()), type: draftSet(c).type })}
                    data-testid="batch-item-drop"
                    onClick={() => setDraft(draft().filter((_, j) => j !== i()))}
                  >
                    <Icon name="x" size="xs" />
                  </button>
                </li>
              )}
            </For>
          </ul>
          <span class="grow" />
          <button type="button" class="btn sm ghost" data-testid="dns-batch-discard" disabled={draft().length === 0} onClick={() => setDraft([])}>
            {t("dns.batch.discard")}
          </button>
          <button type="button" class="btn sm primary" data-testid="dns-batch-review" disabled={draft().length === 0} onClick={() => void review()}>
            {t("dns.batch.review")}
          </button>
        </div>
      </Show>
      <div class="dns-list-body">
        <DataGrid
          id="dns-records"
          ref={(el) => (table = el)}
          label={t("dns.records.label", { zone: zoneName() })}
          noSelection
          columns={columns}
          rows={rows()}
          rowId={(r) => r.id}
          rowKey={(r) => `${relativeName(r.rrset.name, zoneName())}/${r.rrset.type}/${r.index}`}
          rowLabel={(r) => `${relativeName(r.rrset.name, zoneName())} ${r.rrset.type} ${recordText(r.record)}`}
          rowClass={(r) => (r.first ? "dns-rrset-first" : "dns-rrset-more")}
          loading={source.loading()}
          initial={source.initial()}
          hasMore={source.hasMore()}
          onLoadMore={source.loadMore}
          error={source.error()}
          onRetry={source.reload}
          flashed={(id) => source.flashed(id.split("#")[0] ?? id)}
          editors={{ ttl: ttlEditor, data: dataEditor }}
          became={became()}
          rowActions={actions}
          empty={
            <div class="empty" data-testid="dns-records-empty">
              <h3>{name() || type() || origin() ? t("grid.empty.filtered") : t("dns.records.empty")}</h3>
            </div>
          }
        />
      </div>
      <Show when={dialog()} keyed>
        {(d) => {
          // The answer to an Add can come when another dialog has taken its place.
          const close = () => dialog() === d && setDialog(null);
          switch (d.kind) {
            case "add":
              return (
                <RrsetDialog
                  zone={props.zone}
                  rrset={d.rrset}
                  deleted={d.deleted}
                  batch={batch()}
                  onSubmit={(c, keyOf) =>
                    submit({ ...c, take_over: taken().has(draftKey(c)) }, inList(c), keyOf).catch((err: unknown) => {
                      // The dialog tells it while it is open.
                      if (dialog() !== d) failed(err);
                      throw err;
                    })
                  }
                  onClose={close}
                />
              );
            case "delete":
              return (
                <ConfirmDialog
                  title={t("dns.rrset.delete_title", { name: relativeName(d.rrset.name, zoneName()), type: d.rrset.type })}
                  testid="dialog-rrset-delete"
                  danger
                  confirmLabel={batch() ? t("dns.batch.add_to") : t("dns.rrset.delete_confirm")}
                  cancelLabel={t("common.action.cancel")}
                  body={<p>{t("dns.rrset.delete_body", { count: d.rrset.records.length })}</p>}
                  onClose={() => setDialog(null)}
                  onConfirm={() => {
                    setDialog(null);
                    void submit({ op: "delete", name: d.rrset.name, type: d.rrset.type, ...takeOver(d.rrset) }, d.rrset).catch(failed);
                  }}
                />
              );
            case "takeover":
              return (
                <TakeOverDialog
                  rrset={d.rrset}
                  zone={zoneName()}
                  onClose={() => setDialog(null)}
                  onConfirm={() => {
                    setTaken(new Set([...taken(), rrsetKey(d.rrset)]));
                    setDialog(null);
                  }}
                />
              );
            case "diff":
              return <DiffDialog zone={props.zone} review={d.review()} onApply={() => void apply(d)} onClose={closeReview} />;
          }
        }}
      </Show>
    </div>
  );
}
