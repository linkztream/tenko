// The editor of one option set (the options of the server, of a scope, and of any other owner the
// later packages add): one row per option with its code, its name and a value input by the type
// of the option. Codes come from the catalog and the custom definitions (the codes the server sets
// itself are not offered); a code without a known type, and a value its type cannot show, are edited
// as hexadecimal. The codes on offer are those of one option space: `dhcp4` by default, `dhcp6` for
// the set of a DHCPv6 scope (WP9.4), or both (the set of the server); the rows already in the set
// show whatever their space. The whole set is saved with `PUT /dhcp/option-sets/{owner}` and the
// revision read; a value nobody edited goes back as the octets the server gave. The errors of the
// server show under the row they name (`params.code`, or its place in `params.field`) or at the top.
import { createEffect, createMemo, createResource, createSignal, For, Match, on, Show, Switch, untrack } from "solid-js";
import { createLiveQuery, latest } from "../../api/live";
import { ApiError, errorMessage } from "../../api/problem";
import { Icon } from "../../components/Icon";
import { ErrorNotice } from "../../components/Notice";
import { toast } from "../../components/toast";
import { t } from "../../i18n";
import { getOptionSet, listCatalog, listOptionDefs, putOptionSet } from "../api";
import { fieldOf, valueOf, type OptionField, type OptionShape, type SentValue } from "../model";
import type { OptionDef, OptionKind } from "../types";
import { kindWords } from "../words";

/** A field and what is typed in it. Its type stays when the definition changes: the text keeps its meaning. */
interface Row extends OptionField {
  /** `space:code`. */
  key: string;
  /** The value as typed; a signal of its own, so typing does not rebuild the row. */
  text: () => string;
  setText: (text: string) => void;
}

function makeRow(field: OptionField, text = field.shown ?? ""): Row {
  const [get, set] = createSignal(text);
  return { ...field, key: keyOf(field.space, field.code), text: get, setText: set };
}

interface Known extends OptionShape {
  name: string;
}

const keyOf = (space: string, code: number) => `${space}:${code}`;

/** Which option spaces the editor offers codes of: one, or both (the set of the server holds values of both). */
export type EditorSpace = "dhcp4" | "dhcp6" | "both";

/** Whether the editor offers codes of a space; a vendor space (option 43 sub-options) belongs to `dhcp4`. */
function offered(mode: EditorSpace, space: string): boolean {
  if (mode === "both") return true;
  return mode === "dhcp6" ? space === "dhcp6" : space !== "dhcp6";
}

/** The shape of every option the editor can type (the catalog of both spaces and the custom definitions) and the codes it offers in `mode`. */
function createShapes(mode: () => EditorSpace) {
  const [catalog, { refetch: readCatalog }] = createResource(() => listCatalog());
  const entries = () => latest(catalog) ?? [];
  // The definitions follow the configuration: a code defined meanwhile is offered at once.
  const defsQuery = createLiveQuery({
    topics: ["dhcp"],
    fetch: async (signal) => {
      const page = await listOptionDefs(signal);
      return { value: page.items, revision: page.revision };
    },
  });
  // The last good answer: a later read that fails takes nothing away from the rows being typed.
  const defs = createMemo<readonly OptionDef[] | undefined>((last) => defsQuery.latest() ?? last);
  const known = createMemo(() => {
    const map = new Map<string, Known>();
    for (const c of entries()) map.set(keyOf(c.space, c.code), { kind: c.kind, array: c.array, name: c.name });
    for (const d of defs() ?? []) map.set(keyOf(d.space, d.code), { kind: d.kind, array: d.array ?? false, name: d.name });
    return map;
  });
  const managed = createMemo(() => new Set(entries().filter((c) => c.server_managed).map((c) => keyOf(c.space, c.code))));
  const choices = createMemo(() => {
    const out: { space: string; code: number; name: string }[] = [];
    for (const c of entries()) if (!c.server_managed && offered(mode(), c.space)) out.push({ space: c.space, code: c.code, name: c.name });
    for (const d of defs() ?? []) if (offered(mode(), d.space)) out.push({ space: d.space, code: d.code, name: d.name });
    return out.sort((a, b) => (a.space === b.space ? a.code - b.code : a.space < b.space ? -1 : 1));
  });
  // A memo: a lease event reads the definitions again, and the rows must not follow each answer.
  const ready = createMemo(() => catalog.state === "ready" && defs() !== undefined);
  return {
    known,
    managed,
    choices,
    ready,
    reads: [
      { of: catalog, again: () => void readCatalog() },
      { of: defsQuery.value, again: defsQuery.refetch },
    ],
    reload: () => defsQuery.refetch(),
  };
}

const LISTED: ReadonlySet<OptionKind> = new Set(["ipv4_address", "ipv6_address", "ipv6_prefix", "fqdn"]);

/** Whether the value of an option is typed in a text area: routes, octets and lists of addresses or names. */
function multiline(shape: OptionShape | undefined): boolean {
  return !!shape && (shape.kind === "classless_routes" || shape.kind === "binary" || (shape.array && LISTED.has(shape.kind)));
}

export interface EditorState {
  /** A save runs: what surrounds the editor stays, because a refusal shows in it. */
  busy: boolean;
  /** The rows hold something that is not saved. */
  edited: boolean;
}

export function OptionSetEditor(props: {
  /** The owner in its path form: `server`, `scope:<prefix>`. */
  owner: string;
  /** Names the editor for assistive technology. */
  label: string;
  /** The option space whose codes are offered: `dhcp4` (the default), `dhcp6` for a DHCPv6 scope, or `both`. */
  space?: EditorSpace | undefined;
  canWrite: boolean;
  /** A value that changes when the definitions changed on the page around the editor: they are read again. */
  refresh?: unknown;
  /** Called after a save, with the saved set. */
  onSaved?: () => void;
  /** Called when a save starts or ends, and when the rows start or stop to differ from the set that was read. */
  onState?: (state: EditorState) => void;
  testid?: string;
}) {
  const mode = (): EditorSpace => props.space ?? "dhcp4";
  const shapes = createShapes(mode);
  createEffect(on(() => props.refresh, () => shapes.reload(), { defer: true }));
  const [set, { refetch }] = createResource(
    () => props.owner,
    (owner) => getOptionSet(owner),
  );
  const [rows, setRows] = createSignal<Row[]>([]);
  const [errors, setErrors] = createSignal<Record<string, string>>({});
  const [top, setTop] = createSignal<unknown>();
  const [busy, setBusy] = createSignal(false);
  const [codeText, setCodeText] = createSignal("");
  const [codeError, setCodeError] = createSignal<string | undefined>();

  // The rows follow the set the server holds, once the types are known.
  createEffect(() => {
    const current = latest(set);
    if (!current || !shapes.ready()) return;
    // The types are read without a dependency: a definition that arrives later does not discard what is being typed.
    const known = untrack(shapes.known);
    setRows(current.values.map((v) => makeRow(fieldOf(v, known.get(keyOf(v.space, v.code))))));
    setErrors({});
    setTop(undefined);
  });

  const available = createMemo(() => shapes.choices().filter((c) => !rows().some((r) => r.key === keyOf(c.space, c.code))));
  const editable = () => props.canWrite && !busy();
  const edited = createMemo(() => {
    const current = latest(set);
    return !!current && (rows().length !== current.values.length || rows().some((r) => r.data === undefined || r.text() !== (r.shown ?? "")));
  });
  createEffect(() => props.onState?.({ busy: busy(), edited: edited() }));
  /** The reads that failed: the retry button reads these again and no others. */
  const failed = () => [{ of: set, again: () => void refetch() }, ...shapes.reads].filter((read) => read.of.error);

  const remove = (key: string) => setRows((list) => list.filter((r) => r.key !== key));
  const add = (space: string, code: number) => {
    const key = keyOf(space, code);
    if (rows().some((r) => r.key === key)) return;
    const shape = shapes.known().get(key);
    setRows((list) => [...list, makeRow({ space, code, shape }, shape?.kind === "bool" && !shape.array ? "true" : "")]);
  };
  const addCode = () => {
    const text = codeText().trim();
    const code = Number(text);
    // A code typed in is of the editor's space (`dhcp4` when it offers both); DHCPv6 codes are 16 bits wide.
    const space = mode() === "dhcp6" ? "dhcp6" : "dhcp4";
    if (!/^\d+$/.test(text) || code < 1 || code > (space === "dhcp6" ? 65_535 : 254)) {
      setCodeError(t(space === "dhcp6" ? "dhcp.optset.check.code6" : "dhcp.optset.check.code"));
      return;
    }
    if (shapes.managed().has(keyOf(space, code))) {
      setCodeError(t("dhcp.optset.check.managed"));
      return;
    }
    setCodeError(undefined);
    add(space, code);
    setCodeText("");
  };

  const save = async () => {
    const current = latest(set);
    if (!current || busy()) return;
    const problems: Record<string, string> = {};
    const values: SentValue[] = [];
    for (const row of rows()) {
      const read = valueOf(row, row.text());
      if (read.ok) values.push(read.value);
      else problems[row.key] = t(`dhcp.optset.check.${read.problem}`);
    }
    setErrors(problems);
    setTop(undefined);
    if (Object.keys(problems).length > 0) return;
    setBusy(true);
    try {
      await putOptionSet(current, values);
      toast({ kind: "ok", title: t("dhcp.optset.saved") });
      await refetch();
      props.onSaved?.();
    } catch (err) {
      // The server names a value by its code, or by its place among the values: one per row, in their order.
      const { code, space = "dhcp4", field = "" } = err instanceof ApiError ? err.params : {};
      const place = /^values\[(\d+)\]$/.exec(field)?.[1];
      const row = rows().find((r, i) => (code ? r.key === keyOf(space, Number(code)) : String(i) === place));
      if (row) setErrors({ [row.key]: errorMessage(err) });
      else setTop(err);
    } finally {
      setBusy(false);
    }
  };

  /** What the row is read by: its type, or octets with the way to the type when the option has one. */
  const kind = ({ key, shape }: Row) => (shape ? kindWords(shape.kind, shape.array) : t(shapes.known().has(key) ? "dhcp.optset.raw_typed" : "dhcp.optset.raw"));
  const label = (row: Row) => shapes.known().get(row.key)?.name ?? t("dhcp.optset.unknown", { code: row.code });

  return (
    <div class="dhcp-optset" data-testid={props.testid ?? "optset-editor"} data-owner={props.owner}>
      <ErrorNotice error={failed()[0]?.of.error} />
      <Show when={failed().length > 0}>
        <button type="button" class="btn sm" disabled={failed().some((read) => read.of.loading)} data-testid="optset-retry" onClick={() => failed().forEach((read) => read.again())}>
          {t("common.action.retry")}
        </button>
      </Show>
      <Show when={latest(set) && shapes.ready()} fallback={<Show when={failed().length === 0}><p class="muted">{t("common.loading")}</p></Show>}>
        <Show when={rows().length > 0} fallback={<p class="muted" data-testid="optset-empty">{t("dhcp.optset.empty")}</p>}>
          <div class="table-wrap">
            <table class="plain">
              <caption class="sr-only">{props.label}</caption>
              <thead>
                <tr>
                  <th scope="col">{t("dhcp.optset.col.code")}</th>
                  <th scope="col">{t("dhcp.optset.col.name")}</th>
                  <th scope="col">{t("dhcp.optset.col.value")}</th>
                  <th scope="col">
                    <span class="sr-only">{t("dhcp.optset.col.actions")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                <For each={rows()}>
                  {(row) => {
                    const { shape } = row;
                    const error = () => errors()[row.key];
                    const common = () => ({
                      id: `dhcp-f-optset-${row.key}`,
                      "aria-label": t("dhcp.optset.value_of", { name: label(row) }),
                      "aria-invalid": error() ? ("true" as const) : undefined,
                      "aria-describedby": error() ? `dhcp-f-optset-${row.key}-error` : shape?.array ? `dhcp-f-optset-${row.key}-help` : undefined,
                    });
                    return (
                      <>
                        <tr data-testid="optset-row" data-key={row.key} data-code={row.code}>
                          <td class="mono">
                            {row.code}
                            {/* WP9.4: a row that is not of the editor's own family says which it is. */}
                            <Show when={mode() === "dhcp6" ? row.space !== "dhcp6" : row.space === "dhcp6"}>
                              <span class="muted"> {row.space === "dhcp6" ? t("dhcp.family.v6") : row.space}</span>
                            </Show>
                          </td>
                          <td>
                            <span class="mono">{label(row)}</span>
                            <span class="muted"> {kind(row)}</span>
                          </td>
                          <td class="dhcp-optset-value">
                            <Switch
                              fallback={
                                <input
                                  {...common()}
                                  class="input mono"
                                  value={row.text()}
                                  readOnly={!editable()}
                                  spellcheck={false}
                                  data-testid="optset-value"
                                  onInput={(e) => row.setText(e.currentTarget.value)}
                                />
                              }
                            >
                              <Match when={shape?.kind === "empty"}>
                                <span class="muted" data-testid="optset-flag">{t("dhcp.optset.flag")}</span>
                              </Match>
                              <Match when={shape?.kind === "bool" && !shape?.array}>
                                <select
                                  {...common()}
                                  class="select"
                                  value={row.text()}
                                  disabled={!editable()}
                                  data-testid="optset-value"
                                  onChange={(e) => row.setText(e.currentTarget.value)}
                                >
                                  <option value="true">{t("common.yes")}</option>
                                  <option value="false">{t("common.no")}</option>
                                </select>
                              </Match>
                              <Match when={multiline(shape)}>
                                <textarea
                                  {...common()}
                                  class="input mono"
                                  rows={shape?.kind === "classless_routes" ? 3 : 2}
                                  value={row.text()}
                                  readOnly={!editable()}
                                  spellcheck={false}
                                  data-testid="optset-value"
                                  onInput={(e) => row.setText(e.currentTarget.value)}
                                />
                              </Match>
                            </Switch>
                            <Show when={shape?.kind === "classless_routes"}>
                              <span class="help">{t("dhcp.optset.routes_help")}</span>
                            </Show>
                            <Show when={shape?.array}>
                              <span class="help" id={`dhcp-f-optset-${row.key}-help`}>
                                {t("dhcp.optset.list_help")}
                              </span>
                            </Show>
                          </td>
                          <td class="r">
                            <Show when={props.canWrite}>
                              <button
                                type="button"
                                class="icon-btn"
                                aria-label={t("dhcp.optset.remove", { name: label(row) })}
                                disabled={busy()}
                                data-testid="optset-remove"
                                onClick={() => remove(row.key)}
                              >
                                <Icon name="trash" />
                              </button>
                            </Show>
                          </td>
                        </tr>
                        <Show when={error()}>
                          <tr data-testid="optset-row-error-line">
                            <td colSpan={4}>
                              <span class="help bad" id={`dhcp-f-optset-${row.key}-error`} data-testid="optset-row-error" data-key={row.key}>
                                {error()}
                              </span>
                            </td>
                          </tr>
                        </Show>
                      </>
                    );
                  }}
                </For>
              </tbody>
            </table>
          </div>
        </Show>
        <ErrorNotice error={top()} />
        <Show when={props.canWrite}>
          <div class="dhcp-optset-add">
            <select
              class="select"
              aria-label={t("dhcp.optset.add")}
              value=""
              disabled={busy() || available().length === 0}
              data-testid="optset-add"
              onChange={(e) => {
                const [space, code] = e.currentTarget.value.split("|");
                if (space && code) add(space, Number(code));
                e.currentTarget.value = "";
              }}
            >
              <option value="">{t("dhcp.optset.add")}</option>
              <Show
                when={mode() === "both"}
                fallback={<For each={available()}>{(c) => <option value={`${c.space}|${c.code}`}>{`${c.code} ${c.name}`}</option>}</For>}
              >
                {/* WP9.4: the server's set holds values of both spaces. */}
                <For each={["dhcp4", "dhcp6"] as const}>
                  {(space) => (
                    <optgroup label={space === "dhcp6" ? t("dhcp.family.v6") : t("dhcp.family.v4")}>
                      <For each={available().filter((c) => (space === "dhcp6" ? c.space === "dhcp6" : c.space !== "dhcp6"))}>
                        {(c) => <option value={`${c.space}|${c.code}`}>{`${c.code} ${c.name}`}</option>}
                      </For>
                    </optgroup>
                  )}
                </For>
              </Show>
            </select>
            <span class="dhcp-optset-code">
              <input
                class="input"
                inputmode="numeric"
                aria-label={t("dhcp.optset.add_code")}
                placeholder={t("dhcp.optset.add_code")}
                value={codeText()}
                aria-invalid={codeError() ? "true" : undefined}
                data-testid="optset-add-code"
                onInput={(e) => setCodeText(e.currentTarget.value)}
              />
              <button type="button" class="btn" disabled={busy()} data-testid="optset-add-code-go" onClick={addCode}>
                {t("common.action.add")}
              </button>
            </span>
            <Show when={codeError()}>
              <span class="help bad" data-testid="optset-code-error">{codeError()}</span>
            </Show>
          </div>
          <div class="dhcp-actions">
            <button type="button" class="btn primary" disabled={busy()} data-testid="optset-save" onClick={() => void save()}>
              {t("dhcp.optset.save")}
            </button>
            <button
              type="button"
              class="btn ghost"
              disabled={busy()}
              data-testid="optset-revert"
              onClick={() => {
                void refetch();
              }}
            >
              {t("dhcp.optset.revert")}
            </button>
          </div>
        </Show>
      </Show>
    </div>
  );
}
