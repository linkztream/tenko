// Move from Windows (/dhcp/from-windows): a person chooses the file that a script on a Windows DHCP
// server wrote, sees what it says, the router and the DNS servers first, and has Tenko make the
// network, its pool and its scope, which answers nobody. The page reads what Tenko has again when it
// changes, so what it calls done is so. The file itself never leaves the browser.
import { A } from "@solidjs/router";
import { createSignal, For, onMount, Show, untrack } from "solid-js";
import { createLiveQuery, kept } from "../../api/live";
import { ApiError } from "../../api/problem";
import { paths } from "../../app/paths";
import { session } from "../../auth/session";
import { ErrorNotice, Notice, ReadAgain } from "../../components/Notice";
import { PageHead } from "../../components/PageHead";
import { formatDateTime, formatDuration, formatList, formatNumber, t, tx } from "../../i18n";
import { parseIp, rangeSize } from "../../ipam/ip";
import { restrictedByDefault } from "../../setup/dhcp";
import { createOldQuery } from "../../shell/known";
import { mayWriteDhcp } from "../access";
import { DhcpNav } from "../DhcpNav";
import { ScopeHeard } from "../heard/Heard";
import { Check, describedBy, Field } from "../Parts";
import { dhcpPaths } from "../paths";
import { addressesOf, readMoveFile, wordsOf, type Chosen, type MoveFile } from "./file";
import { look, prepare } from "./prepare";
import "../dhcp.css";

function Network(props: { file: MoveFile }) {
  const file = untrack(() => props.file);
  const query = createLiveQuery({
    topics: ["dhcp", "ipam"],
    // A lease changes nothing here, and on a busy server there is always one.
    relevant: ({ data: { tables } }) => !Array.isArray(tables) || tables.some((table) => !/^dhcp\.(leases|history)/.test(String(table))),
    fetch: async (signal) => {
      const value = await look(file, signal);
      return { value, revision: value.revision };
    },
  });
  const old = createOldQuery(query);
  const found = kept(query);
  const [chosen, setChosen] = createSignal<boolean>();
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<unknown>();
  let what!: HTMLHeadingElement;
  let result!: HTMLElement;
  // The person is to read this before anything else, also who hears the page.
  onMount(() => what.focus());

  const scope = () => found()?.has.scope;
  // Unknown while the answer may be old.
  const state = () => (query.value.error || old() ? undefined : found()?.state);
  const newDevices = () => (scope() ? !scope()!.restricted : (chosen() ?? !restrictedByDefault(session()?.profile ?? "hardened")));
  const made = () => (["prefix", "pool", "scope", "options"] as const).filter((part) => found()?.has[part]).map((part) => t(`dhcp.windows.part.${part}`));
  /** An error of a write says nothing of what Tenko has once somebody else has made or changed it. */
  const failed = () => (state() === undefined || state() === "open" ? error() : undefined);
  /** The option whose value the server refused. */
  const refused = () => {
    const err = failed();
    return err instanceof ApiError && err.params.code ? found()?.nameOf({ code: Number(err.params.code) }) : undefined;
  };
  /** What hinders nothing waits until nothing is in the way. */
  const differences = () => found()?.differences.filter((d) => d.stops || state() !== "stops") ?? [];
  const routes = file.options.filter((o) => o.code === 121 || o.code === 249);
  const others = () => found()?.carried.filter((o) => o.code !== 3 && o.code !== 6) ?? [];
  const says = () => ({
    network: `${file.network} ${file.name}`,
    pool: t("dhcp.windows.pool_words", { first: file.pool.first, last: file.pool.last, size: formatNumber(Number(rangeSize(parseIp(file.pool.first)!, parseIp(file.pool.last)!))) }),
    lease: formatDuration(file.lease_secs),
  });

  const run = async () => {
    setBusy(true);
    setError(undefined);
    try {
      // A tick that nobody made is left to the server: its profile can be Hardened while the page still has the old one.
      await prepare(file, chosen() === undefined && newDevices() ? undefined : !newDevices());
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
      query.refetch();
      // The button goes when all is made: the keyboard goes on where the answer stands.
      result.focus();
    }
  };

  return (
    <>
      <div class="page-body">
        <section class="page-section" aria-labelledby="windows-what">
          <h2 id="windows-what" tabIndex={-1} ref={what}>{t("dhcp.windows.what")}</h2>
          <dl class="dhcp-windows-main">
            <For each={[3, 6] as const}>
              {(code) => (
                <div data-testid="windows-main" data-key={code}>
                  <dt>{t(`dhcp.windows.main.${code}`)}</dt>
                  <For each={addressesOf(file.options.find((o) => o.code === code)?.data ?? "")} fallback={<dd class="bad">{t(`dhcp.windows.main.${code}_none`)}</dd>}>
                    {(address) => <dd class="mono">{address}</dd>}
                  </For>
                  {/* A device that takes option 121, or 249, Microsoft's number for the same, leaves the router aside (RFC 3442). */}
                  <For each={code === 3 && routes}>{(o) => <dd class="bad">{t("dhcp.windows.main.routes", { option: o.code, routes: wordsOf(o.data, "classless_routes") })}</dd>}</For>
                </div>
              )}
            </For>
          </dl>
          <dl class="kv">
            <For each={["network", "pool", "lease"] as const}>
              {(name) => (
                <>
                  <dt>{t(`dhcp.windows.says.${name}`)}</dt>
                  <dd data-testid={`windows-${name}`}>{says()[name]}</dd>
                </>
              )}
            </For>
            <dt>{t("dhcp.windows.says.options")}</dt>
            <dd data-testid="windows-options">
              <For each={others()} fallback={found() ? t("dhcp.windows.options_none") : t("common.loading")}>
                {(o) => (
                  <div>
                    {found()!.nameOf(o)}: <span class="mono">{o.words}</span>
                    {o.code === 43 && `. ${t("dhcp.windows.option_43")}`}
                  </div>
                )}
              </For>
            </dd>
          </dl>
        </section>
        <ReadAgain error={query.value.error} old={old()} busy={query.value.loading} onRetry={query.refetch} />
        <Show when={(found()?.notCarried.length ?? 0) > 0}>
          <Notice kind="warn" title={t("dhcp.windows.left")} testid="windows-left">
            <ul>
              <For each={found()!.notCarried}>
                {(o) => (
                  <li data-key={o.code}>
                    {found()!.nameOf(o)}: {t(`dhcp.windows.reason.${o.reason}`)}
                    {o.level && ` (${t(`dhcp.windows.level.${o.level}`)})`}
                    <Show when={o.reason === "unknown"}>
                      . <A href={dhcpPaths.options()}>{t("dhcp.def.create")}</A>
                    </Show>
                  </li>
                )}
              </For>
            </ul>
            <For each={(["reservation", "class"] as const).filter((reason) => found()!.notCarried.some((o) => o.reason === reason))}>{(reason) => <p>{t(`dhcp.windows.by_hand.${reason}`)}</p>}</For>
            {/* No link to the server's options before there is a scope: they reach every other scope too. */}
            <Show when={scope()} fallback={t("dhcp.windows.left_after")}>
              {(made) => <A href={dhcpPaths.scope(made().prefix, "options")}>{t("dhcp.windows.left_link")}</A>}
            </Show>
          </Notice>
        </Show>
        <Show when={state() && state() !== "serving" && differences().length > 0}>
          <Notice kind={state() === "stops" ? "bad" : "info"} role={state() === "stops" ? "alert" : "status"} title={state() === "stops" ? t("dhcp.windows.stops") : t("dhcp.windows.notes")} testid="windows-differences">
            <ul>
              <For each={differences()}>
                {(d) => (
                  <li data-key={d.kind}>
                    {t(`dhcp.windows.diff.${d.kind}`, { values: formatList(d.values()) })} <A href={d.href}>{t("common.action.show")}</A>
                  </li>
                )}
              </For>
            </ul>
          </Notice>
        </Show>
        <section class="page-section" tabIndex={-1} ref={result} aria-label={t("dhcp.windows.prepare")}>
          <ErrorNotice error={failed()} />
          <Show when={refused()}>{(option) => <p data-testid="windows-refused">{t("dhcp.windows.refused", { option: option() })}</p>}</Show>
          <Show when={state() === "serving"}>
            <Notice kind="bad" role="alert" testid="windows-serving">
              {t("dhcp.windows.serving")} <A href={dhcpPaths.scope(found()!.serving!.prefix)}>{t("common.action.show")}</A>
            </Notice>
          </Show>
          <Show when={state() === "open"}>
            <Check id="new_devices" label={t("dhcp.windows.new_devices")} checked={newDevices()} onChange={setChosen} disabled={busy() || !!scope()} help={t("dhcp.windows.new_devices_help")} />
            <p>{t("dhcp.windows.starts_words")}</p>
            <p data-testid="windows-made">{t("dhcp.windows.made", { count: made().length, parts: formatList(made()) })}</p>
            <div>
              <button type="button" class="btn primary" disabled={busy()} data-testid="windows-prepare" onClick={() => void run()}>
                {t("dhcp.windows.prepare")}
              </button>
            </div>
          </Show>
          <Show when={state() === "done"}>
            <Notice kind="ok" role="status" title={t("dhcp.windows.prepared")} testid="windows-prepared">
              {newDevices() ? t("dhcp.windows.new_yes") : t("dhcp.windows.new_no")} <A href={dhcpPaths.scope(scope()!.prefix)}>{t("common.action.show")}</A>
            </Notice>
            <h2>{t("dhcp.windows.next")}</h2>
            <ol data-testid="windows-next">
              <li>{tx("dhcp.windows.next_preview", { import: <A href={paths.imports()}>{t("dhcp.windows.import")}</A> })}</li>
              <li>{t("dhcp.windows.next_heard")}</li>
            </ol>
          </Show>
        </section>
      </div>
      <Show when={state() === "done" && scope()}>{(prepared) => <ScopeHeard scope={prepared()} />}</Show>
    </>
  );
}

export default function FromWindowsPage() {
  const [read, setRead] = createSignal<Chosen>();
  const file = () => read()?.file;
  const error = () => read()?.problem && t(`dhcp.windows.check.${read()!.problem!.kind}`, { field: read()!.problem!.field ?? "" });
  const choose = async (input: HTMLInputElement) => {
    if (input.files?.[0]) setRead(await readMoveFile(input.files[0]));
  };
  return (
    <div class="page dhcp-page" data-testid="page-dhcp-windows">
      <DhcpNav />
      <PageHead crumbs={<A href={dhcpPaths.scopes()}>{t("dhcp.scopes.title")}</A>} title={t("dhcp.windows.title")} sub={t("dhcp.windows.sub")} />
      <div class="page-body dhcp-form">
        {/* The same roles write IPAM. */}
        <Show when={mayWriteDhcp()} fallback={<Notice kind="warn" testid="windows-rights">{t("dhcp.windows.rights")}</Notice>}>
          <Field id="file" label={t("dhcp.windows.file")} error={error()} help={file() ? t("dhcp.windows.file_made", { time: formatDateTime(file()!.made) }) : t("dhcp.windows.file_help")}>
            <input
              id="dhcp-f-file"
              class="input"
              type="file"
              accept=".json"
              aria-invalid={error() ? "true" : undefined}
              aria-describedby={describedBy("file", error(), "help")}
              data-testid="field-file"
              // A file of the same name can be chosen again: it is another one when the script has run again.
              // The page lets go of the old one with the field, so that it never offers a file that the field does not name.
              onClick={(e) => {
                e.currentTarget.value = "";
                setRead(undefined);
              }}
              onChange={(e) => void choose(e.currentTarget)}
            />
          </Field>
        </Show>
      </div>
      <Show when={file()} keyed>
        {(chosen) => <Network file={chosen} />}
      </Show>
    </div>
  );
}
