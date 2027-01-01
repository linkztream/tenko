// When a DHCP request of a network last reached this server, also while its scope is inactive: the
// block of the scope page and the one of the DHCP settings page (docs/dhcp.md section 9.9). A
// person who moves a network to Tenko looks here before the scope is switched on. The words claim
// only what the node counted since its DHCP role started: they never say "never", and name the
// node, since each controller answers for itself. Without the right to read the node there is no
// block and no error.
import { A } from "@solidjs/router";
import { createSignal, Index, Match, onCleanup, Show, Switch, type Accessor } from "solid-js";
import { getNodeRoles } from "../../api/nodes";
import { ApiError, isApiError } from "../../api/problem";
import { paths } from "../../app/paths";
import { isAdmin } from "../../auth/session";
import { Notice } from "../../components/Notice";
import { formatDateTime, formatRelative, t, tx } from "../../i18n";
import { DEADLINE_MS, now } from "../../shell/known";
import type { Scope } from "../api";
import { nodeDhcp, thisNode } from "../leases/api";
import { familyName, type NodeStatus } from "../leases/model";
import { isV6 } from "../model";
import { dhcpPaths } from "../paths";
import { deafOf, deafTo, isV6Network, refusedSince, type Deaf, type HeardScope } from "./model";

/** How often the report is read again: a device that reconnects shows within five seconds. */
export const POLL_MS = 4000;

const TIME: Intl.DateTimeFormatOptions = { dateStyle: "medium", timeStyle: "medium" };

/** Why a node has no report: it was never given the role, or root keeps the role off on its machine (docs/cluster.md section 13.6). */
export type NoRole = "not_dhcp" | "stopped";

interface Watched {
  /** The report read last, or why there is none; undefined while nothing is known. */
  node: Accessor<NodeStatus | NoRole | undefined>;
  /** Whether a read failed after it: then only the times of its last requests are still true. */
  lost: Accessor<boolean>;
}

/** The report of the role, or why the node does not run it. */
const nodeOrWhyNot = (id: number, signal: AbortSignal): Promise<NodeStatus | NoRole> =>
  nodeDhcp(id, signal).catch(async (err: unknown) => {
    if (!isApiError(err, "dhcp.node.not_dhcp")) throw err;
    const roles = await getNodeRoles(id, signal);
    // A stop that cannot be read keeps the role off on a node that was never given it, too.
    return roles.stopped?.includes("dhcp") && roles.configured.includes("dhcp") ? "stopped" : "not_dhcp";
  });

/** The report of this server's node, read again while the page is visible, and at once when it is shown again. */
export function createNodeWatch(): Watched {
  const [node, setNode] = createSignal<NodeStatus | NoRole>();
  const [lost, setLost] = createSignal(false);
  let id: number | undefined;
  let reading = false;
  let stopped = false;
  const read = async () => {
    if (reading || document.hidden) return;
    reading = true;
    // A connection that went dead without an error gives no answer: the old one may not stand for it.
    const signal = AbortSignal.timeout(DEADLINE_MS);
    try {
      // The whole system status, once, for the id alone.
      id ??= await thisNode(signal);
      if (id !== undefined && !stopped) setNode(await nodeOrWhyNot(id, signal));
      setLost(false);
    } catch (err) {
      if (!(err instanceof ApiError)) return;
      if (err.status === 403) {
        stop();
        setNode(undefined);
      } else setLost(true);
    } finally {
      reading = false;
    }
  };
  const again = () => void read();
  const timer = setInterval(again, POLL_MS);
  document.addEventListener("visibilitychange", again);
  const stop = () => {
    stopped = true;
    clearInterval(timer);
    document.removeEventListener("visibilitychange", again);
  };
  onCleanup(stop);
  again();
  return { node, lost };
}

const lastWords = (row: HeardScope, last: string) => t("dhcp.heard.last", { last: formatDateTime(last, TIME), way: row.relay ? "relay" : "direct", relay: row.relay ?? "" });
/** Whether the clock of the browser is behind the server's: a time that has not come yet cannot be told as "ago". Two ticks of it are no fault. */
const clockBehind = (last: string) => now() < Date.parse(last) - 2000;
/** How long ago that was, which moves on by itself; at least a second. */
const agoWords = (last: string) => t("dhcp.heard.ago", { ago: formatRelative(last, Math.max(now(), Date.parse(last) + 1000)) });
const noneWords = (row: HeardScope) => t("dhcp.heard.none", { since: formatDateTime(row.since, TIME) });

/** The page with the list of relay agents, which is for administrators alone. */
export const settingsLink = () => (isAdmin() ? <A href={dhcpPaths.settings()}>{t("dhcp.heard.refused_link")}</A> : t("dhcp.heard.refused_link"));

/** Where a listener is made, which no page does. */
export function WhereListener(props: { why: Deaf | undefined }) {
  return (
    <Show when={props.why === "not_serving" || props.why === "no_listener"}>
      <p class="muted">{t("dhcp.heard.where_listener")}</p>
    </Show>
  );
}

/** Why this server hears nothing, for one network or (`all`) for every network of the family. */
export function DeafNotice(props: { why: Deaf; node: NodeStatus; v6: boolean; all?: boolean }) {
  const words = () => {
    const protocol = familyName(props.v6 ? "v6" : "v4");
    switch (props.why) {
      case "not_serving":
        return t("dhcp.heard.not_serving", { node: props.node.node });
      case "worker_ended":
        return t("dhcp.heard.worker_ended", { node: props.node.node });
      case "no_listener":
        return props.all ? t("dhcp.heard.no_listener_all", { protocol }) : t("dhcp.heard.no_listener", { protocol });
    }
  };
  return (
    <>
      <div data-testid="heard-deaf" data-key={props.why}>
        <Notice kind="warn">{words()}</Notice>
      </div>
      <Show when={!props.all}>
        <WhereListener why={props.why} />
      </Show>
    </>
  );
}

/** What the block does not count, and whose observation it is. */
function Fineprint(props: { node: NodeStatus }) {
  return (
    <>
      <p class="muted" data-testid="heard-not-counted">
        {t("dhcp.heard.not_counted")}
      </p>
      <p class="muted" data-testid="heard-node">
        {t("dhcp.heard.node", { node: props.node.node })}
      </p>
    </>
  );
}

/** This server's node does not run the role: where the role is switched on, or who can start it again and what it then serves. */
export function NotDhcp(props: { why: NodeStatus | NoRole | undefined }) {
  return (
    <Show
      when={props.why === "stopped"}
      fallback={
        <Notice kind="info" role="status" title={t("dhcp.strip.not_dhcp_title")} testid="heard-not-dhcp">
          {tx("dhcp.strip.not_dhcp_body", { nodes: <A href={paths.nodes()}>{t("shell.nav.nodes")}</A> })}
        </Notice>
      }
    >
      <Notice kind="warn" role="status" title={t("dhcp.strip.stopped_title")} testid="heard-stopped">
        {t("dhcp.strip.stopped_body")}
      </Notice>
    </Show>
  );
}

/** What this server heard from the network of one scope. */
export function ScopeHeard(props: { scope: Scope }) {
  const { node, lost } = createNodeWatch();
  const report = () => {
    const read = node();
    return typeof read === "string" ? undefined : read;
  };
  // Absent while the role has not taken the scope yet: then nothing is known about its network.
  const row = () => report()?.heard?.find((heard) => heard.scope === props.scope.prefix && (heard.last || !lost()));
  const deaf = () => {
    const read = report();
    return read && !lost() ? deafTo(read, isV6(props.scope)) : undefined;
  };
  return (
    <Show when={typeof node() === "string" || row() || deaf()}>
      <div class="page-body">
        <section class="page-section" aria-labelledby="dhcp-heard-title" data-testid="scope-heard">
          <h2 id="dhcp-heard-title">{t("dhcp.heard.title")}</h2>
          <Show when={report()} fallback={<NotDhcp why={node()} />}>
            {(read) => (
              <>
                <Show when={row()}>
                  {(heard) => (
                    <>
                      <Show when={heard().last}>
                        {(last) => (
                          <p>
                            <span data-testid="heard-last" data-value={last()} data-relay={heard().relay ?? undefined}>
                              {lastWords(heard(), last())}
                            </span>{" "}
                            {/* While the node cannot be read a later request may have come: only the time stands. */}
                            <Show when={!lost() && !clockBehind(last())}>
                              <time datetime={last()}>{agoWords(last())}</time>
                            </Show>
                          </p>
                        )}
                      </Show>
                      <Switch>
                        <Match when={deaf()}>{null}</Match>
                        <Match when={!heard().last}>
                          <p data-testid="heard-none">{noneWords(heard())}</p>
                          <Show when={props.scope.shared_network}>
                            <p data-testid="heard-shared">{t("dhcp.heard.shared")}</p>
                          </Show>
                        </Match>
                        {/* The role may answer from an older or a newer image than the scope the page shows. */}
                        <Match when={!lost() && !heard().served && props.scope.enabled === false}>
                          <p data-testid="heard-inactive">{t("dhcp.heard.inactive")}</p>
                        </Match>
                      </Switch>
                      <Show when={!lost() && refusedSince(read(), heard())}>
                        <Notice kind="warn" testid="heard-refused">
                          {tx("dhcp.heard.refused", { settings: settingsLink() })}
                        </Notice>
                      </Show>
                    </>
                  )}
                </Show>
                <Show when={deaf()}>{(why) => <DeafNotice why={why()} node={read()} v6={isV6(props.scope)} />}</Show>
                <Fineprint node={read()} />
              </>
            )}
          </Show>
        </section>
      </div>
    </Show>
  );
}

/** What this server heard from the network of every scope the reader may see. */
export function NetworksHeard() {
  const { node, lost } = createNodeWatch();
  const report = () => {
    const read = node();
    return typeof read === "string" ? undefined : read;
  };
  const rows = () => report()?.heard ?? [];
  const deaf = () => {
    const read = report();
    if (!read || lost()) return [];
    return deafOf(read, [false, true].filter((v6) => rows().some((row) => isV6Network(row) === v6)));
  };
  const words = (row: HeardScope) => {
    if (row.last) return lastWords(row, row.last);
    const read = report();
    return lost() || (read && deafTo(read, isV6Network(row))) ? "\u2014" : noneWords(row);
  };
  return (
    <Show when={typeof node() === "string" || rows().length > 0}>
      <section class="page-section" aria-labelledby="dhcp-heard-title" data-testid="settings-heard">
        <h2 id="dhcp-heard-title">{t("dhcp.heard.title_all")}</h2>
        <Show when={report()} fallback={<NotDhcp why={node()} />}>
          {(read) => (
            <>
              <Index each={deaf()}>{(found) => <DeafNotice why={found().why} node={read()} v6={found().v6} all />}</Index>
              <WhereListener why={deaf()[0]?.why} />
              {/* By place, not by value: a row keeps its element, and the focus on its link, from one read to the next. */}
              <dl class="dhcp-heard">
                <Index each={rows()}>
                  {(row) => (
                    <>
                      <dt>
                        <A class="mono" href={dhcpPaths.scope(row().scope)}>
                          {row().network}
                        </A>
                      </dt>
                      <dd data-testid="heard-row" data-key={row().network} data-value={row().last ?? undefined}>
                        {words(row())}
                      </dd>
                    </>
                  )}
                </Index>
              </dl>
              <Fineprint node={read()} />
            </>
          )}
        </Show>
      </section>
    </Show>
  );
}
