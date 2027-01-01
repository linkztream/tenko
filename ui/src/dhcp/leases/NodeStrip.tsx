// The status strip of the leases page (WP7.5): what this server's `dhcp` role does now: serving,
// accepting lease writes, conflict detection, listeners, scopes, leases by state, the last commit
// and the revision of the configuration image. A node that does not run the role says so; any other
// failure (no node, no permission, an older server) hides the strip, the page works without it.
// A node that serves DHCPv6 (WP9.4) counts both families: the listeners, the scopes and the leases
// ("12 DHCPv4 and 3 DHCPv6 active leases"); a node without it keeps the plain counts. The strip also
// shows the DHCPv6 server DUID and, below it, the router advertisement panel (WP9.4).
import { A } from "@solidjs/router";
import { For, Index, Match, Show, Switch } from "solid-js";
import { paths } from "../../app/paths";
import { Notice } from "../../components/Notice";
import { formatNumber, t, tx } from "../../i18n";
import { DeafNotice, NotDhcp, WhereListener, createNodeWatch, settingsLink } from "../heard/Heard";
import { activeFamilies, deafOf, roleState } from "../heard/model";
import { RaPanel } from "../v6/RaPanel";
import { colons, shortDuid } from "./model";
import { hasV6, leaseTotals } from "./overview";

// A limited role still renews: the word stays, without the green, and why stands below.
const STATE_WORD = { serving: "dhcp.strip.serving", limited: "dhcp.strip.serving", inactive: "dhcp.scope.disabled", not_serving: "dhcp.strip.not_serving" } as const;
const STATE_TAG = { serving: "tag ok", limited: "tag discrepancy", inactive: "tag", not_serving: "tag conflict" } as const;

export function NodeStrip() {
  const { node, lost } = createNodeWatch();
  const shown = () => {
    const read = node();
    return typeof read === "string" || lost() ? undefined : read;
  };
  const deaf = () => {
    const read = shown();
    return read ? deafOf(read, activeFamilies(read)) : [];
  };
  // For a reason that the server gives; a family without a listener has its own words.
  const limited = () => {
    const read = shown();
    return read?.unready && roleState(read) === "limited";
  };
  const unreachable = () => shown()?.unready === "dhcp_scope_unreachable";
  return (
    <>
      <Switch>
        <Match when={typeof node() === "string"}>
          <div class="dhcp-strip-note">
            <NotDhcp why={node()} />
          </div>
        </Match>
        <Match when={shown()}>
          {(node) => (
            <div class="dhcp-strip" role="group" aria-label={t("dhcp.strip.label")} data-testid="dhcp-strip" data-accepting={String(node().accepting)}>
              <span class={STATE_TAG[roleState(node())]} data-testid="strip-serving" data-key={roleState(node())}>
                {t(STATE_WORD[roleState(node())])}
              </span>
              <span class={node().accepting ? "tag" : "tag conflict"} data-testid="strip-accepting">
                {node().accepting ? t("dhcp.strip.accepting") : t("dhcp.strip.refusing")}
              </span>
              <span class="dhcp-fact" data-testid="strip-probe" data-key={String(node().probe)}>
                {node().probe ? t("dhcp.strip.probe_on") : t("dhcp.strip.probe_off")}
              </span>
              <span class="dhcp-fact" data-testid="strip-listeners">
                <Show when={hasV6(node())} fallback={t("dhcp.strip.listeners", { count: node().listeners.length })}>
                  {t("dhcp.leases6.strip_listeners", { v4: node().listeners.length, v6: node().listeners6?.length ?? 0 })}
                </Show>
              </span>
              <span class="dhcp-fact" data-testid="strip-scopes">
                <Show when={hasV6(node())} fallback={t("dhcp.strip.scopes", { count: node().scopes })}>
                  {t("dhcp.leases6.strip_scopes", { v4: node().scopes, v6: node().scopes6 ?? 0 })}
                </Show>
              </span>
              <For each={leaseTotals(node())}>
                {(entry) => (
                  <span class="dhcp-fact" data-testid="strip-leases" data-key={entry.state} data-v4={String(entry.v4)} data-v6={String(entry.v6)}>
                    <Show
                      when={hasV6(node())}
                      fallback={
                        <>
                          {t(`dhcp.leases.state.${entry.state}`)} <b>{formatNumber(entry.v4)}</b>
                        </>
                      }
                    >
                      <Show
                        when={entry.state === "active"}
                        fallback={
                          <span title={t("dhcp.leases6.strip_state_title", { v4: formatNumber(entry.v4), v6: formatNumber(entry.v6) })}>
                            {t(`dhcp.leases.state.${entry.state}`)} <b>{formatNumber(entry.v4 + entry.v6)}</b>
                          </span>
                        }
                      >
                        {t("dhcp.leases6.strip_active", { v4: formatNumber(entry.v4), v6: formatNumber(entry.v6) })}
                      </Show>
                    </Show>
                  </span>
                )}
              </For>
              <Show when={node().last_commit_ms !== null && node().last_commit_ms !== undefined}>
                <span class="dhcp-fact" data-testid="strip-commit">
                  {t("dhcp.strip.commit", { ms: formatNumber(node().last_commit_ms ?? 0, { maximumFractionDigits: 1 }) })}
                </span>
              </Show>
              <Show when={node().server_duid}>
                {(duid) => (
                  <span class="dhcp-fact mono" data-testid="strip-server-duid" title={t("dhcp.strip.server_duid_title", { duid: colons(duid()) })}>
                    {t("dhcp.strip.server_duid", { duid: shortDuid(duid()) })}
                  </span>
                )}
              </Show>
              <span class="dhcp-fact" data-testid="strip-revision">
                {t("dhcp.strip.revision", { revision: formatNumber(node().revision) })}
              </span>
            </div>
          )}
        </Match>
      </Switch>
      <Show when={shown()}>
        {(node) => (
          <>
            {/* Why a new device gets no address, and why the role answers nobody, or not a family that has active scopes, as the page of a scope says it. */}
            <Show when={limited() || deaf().length > 0}>
              <div class="dhcp-strip-note">
                <Show when={limited()}>
                  <Notice kind="warn" testid="strip-limited">
                    {unreachable()
                      ? tx("dhcp.strip.unreachable", { settings: settingsLink() })
                      : tx("dhcp.strip.limited", { start: <A href={paths.dashboard()}>{t("shell.nav.dashboard")}</A> })}
                  </Notice>
                </Show>
                <Index each={deaf()}>{(found) => <DeafNotice why={found().why} node={node()} v6={found().v6} all />}</Index>
                {/* A scope that nothing reaches lacks a listener too: a direct one. */}
                <WhereListener why={unreachable() ? "no_listener" : deaf()[0]?.why} />
              </div>
            </Show>
            <RaPanel node={node()} />
          </>
        )}
      </Show>
    </>
  );
}
