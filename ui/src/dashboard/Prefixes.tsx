// The fullest prefixes of the start page (U3, ui-plan section 5.1): per tenant and VRF a header
// line with the addresses in use and the network counts per family, then the fullest networks,
// one 28 px row each with the prefix, its description, a meter with the alarm line at the
// network's warning threshold and the share in use. Each row is a link to the network; the
// selector narrows the panel to one tenant and VRF, and "All N prefixes" opens IPAM. The
// threshold is said once in the panel's header when every row shares it (principle 7). A VRF
// without a network, and a zero in a header line, are left out while that may only be what the
// account does not read.
//
// Test ids: `dashboard-utilization`, `dashboard-vrf-select`, `dashboard-prefixes-all`,
// `dashboard-vrf` per VRF (`data-vrf`), `dashboard-prefix` per row (`data-key` the prefix,
// `data-level`, `data-percent`).
import { A } from "@solidjs/router";
import { createMemo, createSignal, createUniqueId, For, Show } from "solid-js";
import type { TreeNode } from "../api/types";
import { paths } from "../app/paths";
import { formatNumber, t } from "../i18n";
import { siCount } from "../ipam/words";
import type { Reading } from "../shell/known";
import type { VrfUse } from "./utilization";

/** Networks shown per VRF, the fullest first. */
export const NETWORKS_SHOWN = 6;

const ALL = "";

const FAMILIES = [
  ["v4", "IPv4"],
  ["v6", "IPv6"],
] as const;

function vrfName(v: VrfUse): string {
  return t("dashboard.prefixes.vrf", { tenant: v.tenant?.name ?? t("dashboard.prefixes.no_tenant"), vrf: v.vrf.name });
}

function share(value: number): string {
  return formatNumber(Number.isFinite(value) ? value : 0, { maximumFractionDigits: 1 });
}

/** The warning threshold of a network, when it has an alarm. */
function threshold(node: TreeNode): number | null {
  return node.alarm?.warn_pct ?? null;
}

export function Prefixes(props: { use: Reading<VrfUse[]>; vrfs: readonly VrfUse[] }) {
  const selectId = createUniqueId();
  const [chosen, setChosen] = createSignal(ALL);
  const vrfs = createMemo(() => props.use.known() ?? props.vrfs.filter((v) => v.networks.length > 0));
  // Every VRF while the chosen one is not drawn: the selector has no option for it then.
  const shown = createMemo(() => {
    const one = vrfs().filter((v) => v.vrf.id === chosen());
    return one.length > 0 ? one : vrfs();
  });
  const total = () => props.use.some((all) => all.reduce((n, v) => n + v.networks.length, 0));
  // The totals of a VRF, one text per number, and a family without one left out.
  const totals = (v: VrfUse) =>
    FAMILIES.flatMap(([family, name]) => {
      const { used, networks } = v.families[family];
      const zeros = props.use.known() !== undefined;
      const parts: string[] = [];
      if (used > 0n || zeros) parts.push(t("dashboard.prefixes.in_use", { used: siCount(String(used)) }));
      if (networks > 0 || zeros) parts.push(t("dashboard.health.prefixes", { count: networks }));
      return parts.length > 0 ? `${name} ${parts.join(" · ")}` : [];
    }).join(" · ");
  // The one threshold every drawn row shares, said once in the header.
  const common = createMemo(() => {
    const values = new Set(shown().flatMap((v) => v.networks.slice(0, NETWORKS_SHOWN).map(threshold)));
    return values.size === 1 ? [...values][0] : null;
  });

  return (
    <article class="dpanel dash-prefixes" aria-labelledby={`${selectId}-title`} data-testid="dashboard-utilization">
      <div class="dpanel-head">
        <h2 id={`${selectId}-title`}>{t("dashboard.prefixes.title")}</h2>
        <Show when={common() != null}>
          <span class="dpanel-note">{t("dashboard.prefixes.alarm_at", { percent: common()! })}</span>
        </Show>
        <Show when={vrfs().length > 1}>
          <label class="dpanel-select" for={selectId}>
            {t("dashboard.prefixes.choose")}
            <select id={selectId} data-testid="dashboard-vrf-select" onChange={(e) => setChosen(e.currentTarget.value)}>
              <option value={ALL}>{t("dashboard.prefixes.all_vrfs", { count: vrfs().length })}</option>
              <For each={vrfs()}>{(v) => <option value={v.vrf.id} selected={v.vrf.id === chosen()}>{vrfName(v)}</option>}</For>
            </select>
          </label>
        </Show>
        <Show when={total() !== undefined}>
          <A class="dpanel-link" href={paths.ipam()} data-testid="dashboard-prefixes-all">
            {t("dashboard.prefixes.all", { count: total()! })}
          </A>
        </Show>
      </div>
      <For each={shown()}>
        {(v) => (
          <section class="dash-vrf" aria-label={vrfName(v)} data-testid="dashboard-vrf" data-vrf={v.vrf.id}>
            <h3 class="dash-vrf-head">
              <span class="dash-vrf-name">{vrfName(v)}</span>
              <span class="dash-vrf-totals">{totals(v)}</span>
            </h3>
            <Show when={v.networks.length > 0} fallback={<p class="muted dash-vrf-empty">{t("dashboard.prefixes.empty")}</p>}>
              <ul class="dash-prefix-list">
                <For each={v.networks.slice(0, NETWORKS_SHOWN)}>
                  {(n) => (
                    <li>
                      <A
                        class="dash-prefix"
                        href={paths.prefix(n.cidr, v.vrf.id)}
                        data-testid="dashboard-prefix"
                        data-key={n.cidr}
                        data-level={n.level}
                        data-percent={n.utilization.percent}
                        title={t("dashboard.prefixes.meter_title", { used: siCount(n.utilization.in_use), capacity: siCount(n.utilization.capacity) })}
                      >
                        <span class="mono dash-prefix-cidr">{n.cidr}</span>
                        <span class="dash-prefix-desc">{n.description || "—"}</span>
                        <span
                          class="dash-meter"
                          classList={{ over: n.level !== "normal" }}
                          style={{
                            "--v": `${Math.min(100, Math.max(0, n.utilization.percent))}%`,
                            "--alarm": threshold(n) != null ? `${threshold(n)}%` : undefined,
                          }}
                          aria-hidden="true"
                        >
                          <i />
                          <Show when={threshold(n) != null}>
                            <b />
                          </Show>
                        </span>
                        <span class="dash-prefix-pct">
                          {t("dashboard.prefixes.percent", { percent: share(n.utilization.percent) })}
                          <Show when={n.level !== "normal"}>
                            <span class="sr-only"> {t(n.level === "critical" ? "dashboard.prefixes.critical" : "dashboard.prefixes.warning")}</span>
                          </Show>
                        </span>
                      </A>
                    </li>
                  )}
                </For>
              </ul>
            </Show>
          </section>
        )}
      </For>
    </article>
  );
}
