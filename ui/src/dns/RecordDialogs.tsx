// The dialogs of the record grid: add an RRset (or records to one), the review of a batch with
// the diff of its dry run and Apply, and the confirmation that takes over an RRset another writer owns
// (IPAM keeps `ipam` records; a change of one replaces it and makes it manual).
import { createSignal, For, Show, untrack } from "solid-js";
import { Dynamic } from "solid-js/web";
import { errorMessage, isApiError } from "../api/problem";
import { newIdempotencyKey, outcomeUnknown } from "../api/client";
import { ConfirmDialog, Dialog } from "../components/Dialog";
import { ErrorNotice, Notice } from "../components/Notice";
import { t, type MessageKey } from "../i18n";
import type { BatchResult, RecordChange, RecordData, RrSet, Zone } from "./api";
import {
  DATA_FIELDS,
  diffKind,
  EDITABLE_TYPES,
  hasFields,
  inZone,
  ownerName,
  parseFields,
  parseRecords,
  parseTtl,
  recordText,
  relativeName,
  splitFields,
  validName,
  type DataField,
  type EditableType,
  type FieldType,
} from "./model";
import { checkMessage, describedBy, Field, originWord } from "./Parts";

/** An example of the data of each type that is typed one record per line, for the help line. */
const EXAMPLE: Record<Exclude<EditableType, FieldType>, string> = {
  A: "192.0.2.10",
  AAAA: "2001:db8::10",
  CNAME: "www",
  DNAME: "other.example.test.",
  MX: "10 mail",
  NS: "ns1",
  PTR: "host.example.test.",
  SRV: "0 100 389 ldap",
  TXT: '"v=spf1 -all"',
  CAA: '0 issue "ca.example.test"',
};

/** The help of the name for the types that stand at a name of a special kind. */
const NAME_HELP: Partial<Record<string, MessageKey>> = { DS: "dns.rrset.field.ds_help", TLSA: "dns.rrset.field.tlsa_help" };

/** The types for which a Windows DNS server that copies a zone refuses the whole zone (docs/dns.md, section 10.3). */
const WINDOWS_REFUSES = ["SVCB", "HTTPS", "CAA"];

/** The idempotency key of a request, for one dialog: only the request before, sent again from the same dialog, is a retry. */
export type KeyOf = (request: string) => string;

export function requestKeys(): KeyOf {
  let sent = { request: "", key: "" };
  return (request) => {
    if (sent.request !== request) sent = { request, key: newIdempotencyKey() };
    return sent.key;
  };
}

export function RrsetDialog(props: {
  zone: Pick<Zone, "name" | "soa" | "transfer">;
  /** An existing RRset to add records to (name and type fixed). */
  rrset?: RrSet | undefined;
  /** Whether that RRset is deleted by the time the records come: they make a new one. */
  deleted?: boolean | undefined;
  /** Whether the change joins the batch instead of being sent now. */
  batch: boolean;
  onSubmit: (change: RecordChange, keyOf: KeyOf) => Promise<void>;
  onClose: () => void;
}) {
  let first!: HTMLInputElement | HTMLTextAreaElement;
  let form!: HTMLFormElement;
  // The RRset and the zone are fixed for the life of the dialog.
  const { fixed, zoneName, zoneTtl } = untrack(() => ({ fixed: props.rrset, zoneName: props.zone.name, zoneTtl: props.zone.soa.ttl }));
  const [name, setName] = createSignal(fixed ? relativeName(fixed.name, zoneName) : "");
  const [type, setType] = createSignal<string>(fixed?.type ?? "A");
  const [ttl, setTtl] = createSignal(String(fixed?.ttl ?? zoneTtl ?? 3600));
  const [data, setData] = createSignal("");
  /** The fields of a type that has its own (`DATA_FIELDS`), in their order. */
  const [parts, setParts] = createSignal<readonly string[]>([]);
  const [errors, setErrors] = createSignal<Record<string, string>>({});
  const [error, setError] = createSignal<unknown>();
  const [busy, setBusy] = createSignal(false);

  const keyOf = requestKeys();

  const example = () => EXAMPLE[type() as keyof typeof EXAMPLE] ?? "";
  const fieldType = () => {
    const kind = type();
    return hasFields(kind) ? kind : undefined;
  };
  const nameHelp = () => t(NAME_HELP[type()] ?? "dns.rrset.field.name_help", { zone: props.zone.name });

  /** The records that were typed; what is wrong with them goes to `e`, by field. */
  const typedRecords = (e: Record<string, string>): RecordData[] => {
    const kind = fieldType();
    if (kind) {
      const parsed = parseFields(kind, parts(), props.zone.name);
      if (parsed.ok) return [parsed.data];
      for (const [field, problem] of Object.entries(parsed.problems)) e[field] = checkMessage(problem);
      return [];
    }
    const parsed = parseRecords(type(), data(), props.zone.name);
    if (parsed.ok) return parsed.records;
    e.data = t("dns.record.line_error", { line: parsed.line, message: checkMessage(parsed) });
    return [];
  };

  /**
   * A whole line pasted into the first field fills all of them. One that starts with its name fills in the name
   * and the TTL too, and is refused beside another name: its record belongs nowhere else.
   */
  const onPaste = (event: ClipboardEvent, kind: FieldType) => {
    const line = (event.clipboardData?.getData("text") ?? "").trim();
    const [head = "", owner, seconds] = new RegExp(`^(?:(?!IN\\s)(\\S+)\\s+)?(?:(\\d+)\\s+)?(?:IN\\s+)?${kind}\\s+`, "i").exec(line) ?? [];
    const texts = splitFields(kind, line.slice(head.length));
    if (!/^\d+$/.test(texts[0] ?? "") || !texts[1]) return;
    event.preventDefault();
    if (line.includes("\n")) {
      setErrors({ [DATA_FIELDS[kind][0]]: t("dns.data.one_line") });
      return;
    }
    if (owner && name().trim() === "") setName(owner);
    const stands = owner && ownerName(owner, props.zone.name);
    if (stands && stands !== ownerName(name(), props.zone.name)) {
      setErrors({ name: t("dns.data.other_name", { name: stands }) });
      first.focus();
      return;
    }
    // The TTL is one for a whole set: one that stands keeps its own.
    if (seconds && !fixed) setTtl(seconds);
    setParts(texts);
    setErrors({});
  };

  const changeType = (next: string) => {
    // SVCB and HTTPS have the same fields: what was typed stays.
    if (String(DATA_FIELDS[next as FieldType]) !== String(DATA_FIELDS[type() as FieldType])) setParts([]);
    setType(next);
    setErrors({});
  };

  const submit = async (event: Event) => {
    event.preventDefault();
    if (busy()) return;
    const e: Record<string, string> = {};
    const owner = ownerName(name(), props.zone.name);
    if (!validName(owner)) e.name = t("dns.check.name");
    else if (!inZone(owner, props.zone.name)) e.name = t("dns.check.outside");
    const seconds = parseTtl(ttl());
    if (seconds === null) e.ttl = t("dns.check.ttl");
    const records = typedRecords(e);
    setErrors(e);
    if (Object.keys(e).length > 0) {
      const bad = form.querySelector<HTMLElement>('[aria-invalid="true"]');
      bad?.focus();
      // The message stands below its field, where the buttons cover it on a phone.
      bad?.closest(".field")?.scrollIntoView?.({ block: "center" });
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      // A TTL sets the whole RRset: one that nobody touched may be older than the server's.
      const untouched = fixed && !props.deleted && seconds === fixed.ttl;
      await props.onSubmit({ op: "add", name: owner, type: type(), ...(untouched ? {} : { ttl: seconds }), records }, keyOf);
      props.onClose();
    } catch (err) {
      // The fields of the data were checked, so these refusals are about the name.
      if (fieldType() && (isApiError(err, "dns.record.invalid") || isApiError(err, "dns.record.conflict"))) {
        setErrors({ name: errorMessage(err) });
        first.focus();
      } else setError(err);
    } finally {
      setBusy(false);
    }
  };

  const title = () => (fixed ? t("dns.rrset.add_records_title", { name: relativeName(fixed.name, props.zone.name), type: fixed.type }) : t("dns.rrset.add_title"));

  return (
    <Dialog label={title()} onClose={props.onClose} class="dialog wide dns-dialog" testid="dialog-rrset-form" initialFocus={() => first}>
      <h2 class="dialog-title">{title()}</h2>
      <form ref={form} class="dialog-body dns-form" onSubmit={(e) => void submit(e)} novalidate>
        <div class="field-row">
          <Field id="name" label={t("dns.rrset.field.name")} error={errors().name} help={nameHelp()}>
            <input
              ref={(el) => {
                if (!fixed) first = el;
              }}
              id="dns-f-name"
              class="input mono"
              value={name()}
              disabled={!!fixed}
              spellcheck={false}
              autocomplete="off"
              aria-invalid={errors().name ? "true" : undefined}
              aria-describedby={describedBy("name", errors().name, "help")}
              data-testid="field-name"
              onInput={(e) => setName(e.currentTarget.value)}
            />
          </Field>
          <Field id="type" label={t("dns.rrset.field.type")}>
            <select id="dns-f-type" class="select" value={type()} disabled={!!fixed} data-testid="field-type" onChange={(e) => changeType(e.currentTarget.value)}>
              <For each={EDITABLE_TYPES}>{(k) => <option value={k}>{k}</option>}</For>
            </select>
          </Field>
          <Field id="ttl" label={t("dns.rrset.field.ttl")} error={errors().ttl}>
            <input
              id="dns-f-ttl"
              class="input mono"
              inputMode="numeric"
              value={ttl()}
              aria-invalid={errors().ttl ? "true" : undefined}
              aria-describedby={describedBy("ttl", errors().ttl)}
              data-testid="field-ttl"
              onInput={(e) => setTtl(e.currentTarget.value)}
            />
          </Field>
        </div>
        <Show when={WINDOWS_REFUSES.includes(type()) && props.zone.transfer?.allow?.length}>
          <Notice kind="info" role="status" testid="rrset-windows-secondary">
            {t("dns.transfer.windows_secondary")}
          </Notice>
        </Show>
        <Show
          when={fieldType()}
          keyed
          fallback={
            <Field id="data" label={t("dns.rrset.field.data")} error={errors().data} help={t("dns.rrset.field.data_help", { example: example() })}>
              <textarea
                ref={(el) => {
                  if (fixed) first = el;
                }}
                id="dns-f-data"
                class="input mono"
                rows={4}
                value={data()}
                spellcheck={false}
                aria-invalid={errors().data ? "true" : undefined}
                aria-describedby={describedBy("data", errors().data, "help")}
                data-testid="field-data"
                onInput={(e) => setData(e.currentTarget.value)}
              />
            </Field>
          }
        >
          {(kind) => {
            const fields: readonly DataField[] = DATA_FIELDS[kind];
            const control = (field: DataField, i: number) => (
              <Field id={field} label={t(`dns.data.${field}`)} error={errors()[field]} help={t(`dns.data.${field}_help`)}>
                <Dynamic
                  component={i === fields.length - 1 ? "textarea" : "input"}
                  ref={(el: HTMLInputElement | HTMLTextAreaElement) => {
                    if (fixed && i === 0) first = el;
                  }}
                  id={`dns-f-${field}`}
                  class="input mono"
                  value={parts()[i] ?? ""}
                  spellcheck={false}
                  autocomplete="off"
                  aria-invalid={errors()[field] ? "true" : undefined}
                  aria-describedby={describedBy(field, errors()[field], "help")}
                  data-testid={`field-${field}`}
                  onPaste={(e: ClipboardEvent) => i === 0 && onPaste(e, kind)}
                  onInput={(e: InputEvent & { currentTarget: HTMLInputElement }) => setParts(fields.map((_, j) => (j === i ? e.currentTarget.value : (parts()[j] ?? ""))))}
                />
              </Field>
            );
            return (
              <>
                <p class="help">{t("dns.data.line_help", { field: t(`dns.data.${DATA_FIELDS[kind][0]}`) })}</p>
                <div class="field-row">{fields.slice(0, -1).map(control)}</div>
                {control(fields[fields.length - 1] as DataField, fields.length - 1)}
              </>
            );
          }}
        </Show>
        <ErrorNotice error={error()} />
        <div class="dialog-actions">
          <button type="button" class="btn ghost" data-testid="form-cancel" onClick={() => props.onClose()}>
            {t("common.action.cancel")}
          </button>
          <button type="submit" class="btn primary" data-testid="form-submit" disabled={busy()}>
            {props.batch ? t("dns.batch.add_to") : t("dns.rrset.add_submit")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** An RRset of the diff in one line: TTL, the records, and the origin when it is not manual. */
function setText(set: RrSet | null | undefined): string {
  if (!set) return "";
  return `${set.ttl} ${set.records.map((r) => recordText(r)).join(" | ")}${set.origin !== "manual" ? ` (${originWord(set.origin)})` : ""}`;
}

/**
 * What the review of a batch shows. With neither a result nor an error its dry run is on its way; with an error alone
 * that failed, and with both Apply did.
 */
export interface Review {
  result?: BatchResult;
  error?: unknown;
  /** Apply is on its way. */
  applying?: boolean;
  /** The result is what was written, and not what the person reviewed. */
  applied?: boolean;
  /** Nothing was written now, after an Apply of the same review whose outcome is not known. */
  nothing?: boolean;
}

/**
 * The diff of a dry run, one line per RRset that changes, with Apply; or what Apply wrote, when that is something else.
 * While Apply is on its way it stays open: what the page under it would add to the batch would be lost. The focus is
 * on the line that says how far it has come, and goes to Apply only by the person: no key meant for something else applies.
 */
export function DiffDialog(props: { zone: Pick<Zone, "name">; review: Review; onApply: () => void; onClose: () => void }) {
  let back!: HTMLButtonElement;
  let line: HTMLParagraphElement | undefined;
  const title = () => t(!props.review.applied ? "dns.batch.diff_title" : props.review.nothing ? "dns.batch.nothing_title" : "dns.batch.differs_title");
  const changes = () => props.review.result?.changes ?? [];
  const status = () => {
    const { result, error, applying } = props.review;
    if (applying) return t("dns.batch.applying");
    if (result && error) return t(outcomeUnknown(error) ? "dns.rrset.unknown" : "dns.rrset.failed");
    if (result) return t("dns.batch.diff_summary", { count: result.changes.length });
    return t(error ? "dns.batch.check_failed" : "dns.batch.checking");
  };
  return (
    <Dialog
      label={title()}
      onClose={() => !props.review.applying && props.onClose()}
      class="dialog wide dns-dialog dns-diff"
      testid="dialog-batch-diff"
      initialFocus={() => line ?? back}
    >
      <h2 class="dialog-title">{title()}</h2>
      <div class="dialog-body">
        <Show
          when={props.review.applied}
          fallback={
            <p ref={line} tabIndex={-1} role="status" data-testid="plan-summary" data-count={props.review.result?.changes.length}>
              {status()}
            </p>
          }
        >
          <Notice kind="warn" role="alert" testid="batch-differs">
            {props.review.nothing ? t("dns.batch.nothing") : t("dns.batch.differs", { count: changes().length })}
          </Notice>
        </Show>
        <Show when={changes().length > 0}>
          <div class="table-wrap">
            <table class="plain">
              <thead>
                <tr>
                  <th>{t("dns.batch.col.change")}</th>
                  <th>{t("dns.col.name")}</th>
                  <th>{t("dns.col.type")}</th>
                  <th>{t("dns.batch.col.before")}</th>
                  <th>{t("dns.batch.col.after")}</th>
                </tr>
              </thead>
              <tbody>
                <For each={changes()}>
                  {(d) => (
                    <tr data-testid="plan-change" data-kind={diffKind(d)} data-key={`${d.name}/${d.type}`}>
                      <td>
                        <span class={`tag dns-diff-${diffKind(d)}`}>{t(`dns.batch.kind.${diffKind(d)}`)}</span>
                      </td>
                      <td class="mono">{relativeName(d.name, props.zone.name)}</td>
                      <td class="mono">{d.type}</td>
                      <td class="mono muted">{setText(d.before)}</td>
                      <td class="mono">{setText(d.after)}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </Show>
        <ErrorNotice error={props.review.error} />
      </div>
      <div class="dialog-actions">
        <button ref={back} type="button" class="btn ghost" data-testid="plan-cancel" disabled={props.review.applying} onClick={() => props.onClose()}>
          {t(props.review.applied ? "common.action.close" : "dns.batch.back")}
        </button>
        <Show when={!props.review.applied}>
          <button
            type="button"
            class="btn primary"
            data-testid="plan-confirm"
            disabled={props.review.applying || changes().length === 0}
            onClick={() => {
              // A button that is off loses the focus, and the keys then go to the page.
              line?.focus();
              props.onApply();
            }}
          >
            {t("dns.batch.apply", { count: changes().length })}
          </button>
        </Show>
      </div>
    </Dialog>
  );
}

/** Asks before an RRset of another origin becomes editable here. */
export function TakeOverDialog(props: { rrset: RrSet; zone: string; onConfirm: () => void; onClose: () => void }) {
  return (
    <ConfirmDialog
      title={t("dns.takeover.title", { name: relativeName(props.rrset.name, props.zone), type: props.rrset.type })}
      testid="dialog-take-over"
      confirmLabel={t("dns.takeover.confirm")}
      cancelLabel={t("common.action.cancel")}
      onConfirm={() => props.onConfirm()}
      onClose={props.onClose}
      body={<p>{t("dns.takeover.body", { origin: originWord(props.rrset.origin) })}</p>}
    />
  );
}
