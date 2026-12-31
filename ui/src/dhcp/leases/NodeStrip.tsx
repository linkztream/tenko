// The status strip of the leases page (WP7.5): what this server's `dhcp` role does now: serving,
// accepting lease writes, conflict detection, listeners, scopes, leases by state, the last commit
// and the revision of the configuration image. A node that does not run the role says so; any other
// failure (no node, no permission, an older server) hides the strip, the page works without it.
// A node that serves DHCPv6 (WP9.4) counts both families: the listeners, the scopes and the leases
// ("12 DHCPv4 and 3 DHCPv6 active leases"); a node without it keeps the plain counts. The strip also
// shows the DHCPv6 server DUID and, below it, the router advertisement panel (WP9.4).
import { A } from "@solidjs/router";
import { For, Match, Show, Switch } from "solid-js";
import { paths } from "../../app/paths";
import { Notice } from "../../components/Notice";
import { formatNumber, t, tx } from "../../i18n";
import { DeafNotice, NotDhcp, WhereListener, createNodeWatch, settingsLink } from "../heard/Heard";
import { deafTo, roleState } from "../heard/model";
import { RaPanel } from "../v6/RaPanel";
import { colons, shortDuid } from "./model";
import { hasV6, leaseTotals } from "./overview";

// A limited role still renews: the word stays, without the green, and why stands below.
const STATE_WORD = { serving: "dhcp.strip.serving", limited: "dhcp.strip.serving", inactive: "dhcp.scope.disabled", not_serving: "dhcp.strip.not_serving" } as const;
const STATE_TAG = { serving: "tag ok", limited: "tag discrepancy", inactive: "tag", not_serving: "tag conflict" } as const;

/** `version` changes when the strip is to be read again at once (the page's live refresh); a scope switched off is no change of a lease, and shows with the next read. */
export function NodeStrip(props: { version: () => number }) {
  const { node, lost } = createNodeWatch(() => props.version());
  const shown = () => {
    const read = node();
    return read === "not_dhcp" || lost() ? undefined : read;
  };
  return (
    <>
      <Switch>
        <Match when={node() === "not_dhcp"}>
          <div class="dhcp-strip-note">
            <NotDhcp testid="dhcp-strip-not-dhcp" />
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
            {/* Why the role answers nobody, as the page of a scope says it: a family alone when the active scopes are of that one. */}
            <Show when={roleState(node()) === "not_serving" && deafTo(node(), node().scopes === 0)}>
              {(why) => (
                <div class="dhcp-strip-note">
                  <DeafNotice why={why()} node={node()} v6={node().scopes === 0} all />
                  <WhereListener why={why()} />
                </div>
              )}
            </Show>
            <Show when={roleState(node()) === "limited"}>
              <div class="dhcp-strip-note">
                <Notice kind="warn" testid="strip-limited">
                  {node().unready === "dhcp_scope_unreachable"
                    ? tx("dhcp.strip.unreachable", { settings: settingsLink() })
                    : tx("dhcp.strip.limited", { start: <A href={paths.dashboard()}>{t("shell.nav.dashboard")}</A> })}
                </Notice>
              </div>
            </Show>
            <RaPanel node={node()} />
          </>
        )}
      </Show>
    </>
  );
}
