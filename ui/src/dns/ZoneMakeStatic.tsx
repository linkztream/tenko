// The act that makes the open names of a primary zone static: the dialog lists what a dry run
// answers, the write approves exactly that list, and what stays open is said before and after it.
// docs/dns.md section 10.7.
import { createMemo, createSignal, For, onMount, Show } from "solid-js";
import { api } from "../api/client";
import type { components } from "../api/generated/schema";
import { ApiError } from "../api/problem";
import { Dialog } from "../components/Dialog";
import { ErrorNotice, Notice } from "../components/Notice";
import { formatNumber, t } from "../i18n";
import type { Zone } from "./api";
import { recordText, relativeName } from "./model";
import { keepsOwners } from "./OwnersTab";

type S = components["schemas"];
type Report = S["ZoneMakeStaticResult"];
type OpenSet = S["MadeStaticItem"];

/** The sets the dialog shows at first; the rest come with one press, before the approval. */
const LISTED = 1000;

const holds = (zone: Zone, origin: string) => (zone.origins ?? []).some((o) => o.origin === origin && o.rrsets > 0);

/**
 * Whether the zone page offers the act: a primary zone that is no catalog zone, with RRsets
 * without an owner (`ad`), or with `dynamic` ones while it keeps owners.
 */
export function mayMakeStatic(zone: Zone): boolean {
  return zone.kind === "primary" && !zone.catalog && (holds(zone, "ad") || (keepsOwners(zone) && holds(zone, "dynamic")));
}

function makeStatic(id: string, body: S["ZoneMakeStatic"]): Promise<Report> {
  return api.post("/api/v1/dns/zones/{id}/make-static", { path: { id }, body });
}

const keyOf = (set: OpenSet) => `${set.scope}/${set.name}/${set.type}`;

/** What an approval covers of a set: another value is another set to the person who reads it. */
const stateOf = (set: OpenSet) => JSON.stringify([set.ttl, set.records, set.owner ?? null]);

export function MakeStaticDialog(props: { zone: Zone; onClose: () => void; onWritten: () => void }) {
  const [dynamic, setDynamic] = createSignal(false);
  const [list, setList] = createSignal<Report | null>(null);
  /** The list that the server refused because the zone had changed; the new one marks what differs. */
  const [refused, setRefused] = createSignal<Report | null>(null);
  const [written, setWritten] = createSignal<Report | null>(null);
  const [whole, setWhole] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<unknown>();
  let asked = 0;

  const load = async () => {
    const mine = ++asked;
    setList(null);
    setWritten(null);
    setWhole(false);
    setError(undefined);
    try {
      const report = await makeStatic(props.zone.id, { dry_run: true, dynamic: dynamic() });
      if (mine === asked) setList(report);
    } catch (err) {
      if (mine === asked) setError(err);
    }
  };
  onMount(() => void load());

  const known = createMemo(() => new Map((refused()?.sets ?? []).map((set) => [keyOf(set), stateOf(set)])));
  const isNew = (set: OpenSet) => refused() !== null && known().get(keyOf(set)) !== stateOf(set);
  // What differs from the list the person read stands first.
  const sets = createMemo(() => {
    const all = list()?.sets ?? [];
    return refused() ? [...all.filter(isNew), ...all.filter((set) => !isNew(set))] : all;
  });
  const gone = createMemo(() => {
    const now = new Set((list()?.sets ?? []).map(keyOf));
    return (refused()?.sets ?? []).filter((set) => !now.has(keyOf(set)));
  });
  const shown = () => (whole() ? sets() : sets().slice(0, LISTED));
  const ready = () => list() !== null && sets().length > 0 && shown().length === sets().length;

  const confirm = async () => {
    const approved = list();
    if (!approved || !ready() || busy()) return;
    setBusy(true);
    setError(undefined);
    try {
      const report = await makeStatic(props.zone.id, { dynamic: dynamic(), approve: approved.digest });
      setRefused(null);
      setList(null);
      setWritten(report);
      props.onWritten();
    } catch (err) {
      if (err instanceof ApiError && err.code === "dns.zone.make_static.changed") {
        setRefused(approved);
        await load();
      } else {
        setError(err);
      }
    } finally {
      setBusy(false);
    }
  };

  const name = (set: OpenSet) => relativeName(set.name, props.zone.name) + (set.scope === "default" ? "" : ` (${set.scope})`);
  const nameAndType = (set: OpenSet) => `${name(set)} ${set.type}`;
  /** How many sets stay open or wait, the same words before and after the write. */
  const remains = (report: Report) => (
    <>
      <p data-testid="make-static-left" data-count={report.left}>
        {t("dns.zone.make_static.left", { count: report.left })}
      </p>
      <Show when={report.more > 0}>
        <p data-testid="make-static-more" data-count={report.more}>
          {t("dns.zone.make_static.more", { count: report.more })}
        </p>
      </Show>
    </>
  );
  const title = () => t("dns.zone.make_static.title", { name: props.zone.name });

  return (
    <Dialog label={title()} onClose={props.onClose} class="dialog wide dns-dialog" testid="dialog-make-static">
      <h2 class="dialog-title">{title()}</h2>
      <div class="dialog-body dns-claim">
        <Show
          when={written()}
          fallback={
            <>
              <p>{t("dns.zone.make_static.body")}</p>
              <Show when={refused()}>
                <Notice kind="warn" role="alert" testid="make-static-changed">
                  {t("dns.zone.make_static.changed")}
                  <Show when={list() && gone().length > 0}>
                    {" "}
                    <span data-testid="make-static-gone">{t("dns.zone.make_static.gone", { names: gone().map(nameAndType).join(", ") })}</span>
                  </Show>
                </Notice>
              </Show>
              <Show when={list()} fallback={<Show when={!error()}><p class="muted">{t("common.loading")}</p></Show>}>
                {(report) => (
                  <>
                    <p data-testid="make-static-count" data-count={sets().length}>
                      {t("dns.zone.make_static.count", { count: sets().length, rrsets: formatNumber(report().rrsets), to_owner: formatNumber(report().to_owner) })}
                    </p>
                    <Show when={sets().length > 0}>
                      <div class="table-wrap dns-claim-list" tabIndex={0} role="region" aria-label={t("dns.zone.make_static.list")}>
                        <table class="plain" data-testid="make-static-sets">
                          <thead>
                            <tr>
                              <th>{t("dns.col.name")}</th>
                              <th>{t("dns.col.type")}</th>
                              <th>{t("dns.col.data")}</th>
                              <th>{t("dns.zone.make_static.writer")}</th>
                              <th>{t("dns.zone.make_static.becomes")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            <For each={shown()}>
                              {(set) => (
                                <tr data-testid="make-static-row" data-key={keyOf(set)} data-new={isNew(set) ? "true" : undefined}>
                                  <td class="mono">
                                    {name(set)}
                                    <Show when={isNew(set)}>
                                      {" "}
                                      <span class="tag dns-diff-change">{t("dns.zone.make_static.new")}</span>
                                    </Show>
                                  </td>
                                  <td class="mono">{set.type}</td>
                                  <td class="mono">{set.records.map(recordText).join(", ")}</td>
                                  <td class="mono">{set.principal ?? set.key ?? "–"}</td>
                                  <td>
                                    <Show when={set.owner} fallback={t("dns.zone.make_static.static")}>
                                      {(owner) => t("dns.zone.make_static.owners", { owner: owner() })}
                                    </Show>
                                  </td>
                                </tr>
                              )}
                            </For>
                          </tbody>
                        </table>
                      </div>
                      <Show when={shown().length < sets().length}>
                        <p class="muted dns-claim-paging">
                          {t("dns.zone.make_static.shown", { shown: formatNumber(shown().length), total: formatNumber(sets().length) })}
                          <button type="button" class="btn" data-testid="make-static-all" onClick={() => setWhole(true)}>
                            {t("dns.zone.make_static.show_all")}
                          </button>
                        </p>
                      </Show>
                      <p data-testid="make-static-refused">{t("dns.zone.make_static.refused", { count: report().imported })}</p>
                    </Show>
                    {remains(report())}
                  </>
                )}
              </Show>
              <Show when={keepsOwners(props.zone)}>
                <div>
                  <label class="ackrow">
                    <input
                      type="checkbox"
                      class="cb"
                      checked={dynamic()}
                      disabled={busy()}
                      data-testid="make-static-dynamic"
                      aria-describedby="make-static-dynamic-help"
                      onChange={(e) => {
                        setDynamic(e.currentTarget.checked);
                        setRefused(null);
                        void load();
                      }}
                    />
                    {t("dns.zone.make_static.dynamic")}
                  </label>
                  <p class="muted" id="make-static-dynamic-help">
                    {t("dns.zone.make_static.dynamic_help")}
                  </p>
                </div>
              </Show>
            </>
          }
        >
          {(report) => (
            <div role="status" data-testid="make-static-written">
              <p>{t("dns.zone.make_static.done", { count: report().rrsets, name: props.zone.name })}</p>
              <Show when={report().to_owner > 0}>
                <p>{t("dns.zone.make_static.done_owner", { count: report().to_owner })}</p>
              </Show>
              {remains(report())}
            </div>
          )}
        </Show>
        <ErrorNotice error={error()} />
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn ghost" data-testid="confirm-cancel" onClick={() => props.onClose()}>
          {written() ? t("common.action.close") : t("common.action.cancel")}
        </button>
        <Show
          when={written()}
          fallback={
            <button type="button" class="btn primary" data-testid="confirm-ok" disabled={busy() || !ready()} onClick={() => void confirm()}>
              {t("dns.zone.make_static.confirm")}
            </button>
          }
        >
          {(report) => (
            <Show when={report().more > 0}>
              <button type="button" class="btn primary" data-testid="make-static-next" onClick={() => void load()}>
                {t("dns.zone.make_static.next")}
              </button>
            </Show>
          )}
        </Show>
      </div>
    </Dialog>
  );
}
