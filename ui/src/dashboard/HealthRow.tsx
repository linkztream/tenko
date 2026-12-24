// The health row of the start page (U3, ui-plan section 5.1): metric blocks in one row, each a
// link to where its number is explained. IPv4 and IPv6 addresses in use (with the network count
// and, for IPv4, the fullest network), the findings to act on (with those to review and the
// information), the jobs running (with those waiting for you) and the connectors healthy (n of m,
// their names) under Standard and Hardened, and the utilization alarms. The findings and the jobs
// waiting for you are the counts of the one findings store, so they equal the strip, the rail and
// the status bar. A zero that is not known to be one is a dash, and so are the healthy connectors
// (shell/known.ts); a line of context leaves such a part out.
//
// Test ids: `dashboard-health`; `dashboard-health-v4`, `-v6`, `-findings`, `-jobs`, `-alarms` and
// `dashboard-connectors` (each with `data-value`); `dashboard-connectors-hint` (`data-total`,
// `data-failing`, absent until the connectors were read).
import { createMemo, Show } from "solid-js";
import type { JobSummary, Page } from "../api/types";
import { paths } from "../app/paths";
import { Metric } from "../components/Metric";
import { listConnectors, type ConnectorView } from "../connectors/api";
import { connectorHealth } from "../connectors/model";
import { formatList, formatNumber, t } from "../i18n";
import type { FindingCounts } from "../shell/findings";
import { createReading, type Reading } from "../shell/known";
import { inState } from "../shell/status";
import { moduleRunning } from "../updates/modules";
import type { VrfUse } from "./utilization";

/** Names of connectors the block lists before "and N more". */
const NAMES = 3;

/** A count of addresses: a bigint beyond the safe integers reads as the largest, which SI shows as such. */
function count(value: bigint): number {
  return value > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(value);
}

/** The connectors healthy, of the enabled ones. A component of its own: they are read only while the block is drawn. */
function Connectors() {
  const names = (all: string[]) => {
    if (all.length === 0) return t("dashboard.health.connectors_none");
    const shown = all.slice(0, NAMES);
    return all.length > NAMES ? t("dashboard.health.connectors_more", { names: formatList(shown), count: all.length - NAMES }) : formatList(shown);
  };
  const [connectors] = createReading<ConnectorView[]>({ topics: ["connectors"], pause: 500, read: listConnectors, good: Array.isArray });
  const health = createMemo(() => {
    const list = connectors.known()?.filter((c) => c.enabled);
    if (!list) return undefined;
    const healthy = list.filter((c) => connectorHealth(c) === "healthy").length;
    return { healthy, total: list.length, failing: list.length - healthy, of: `${healthy}/${list.length}`, names: names(list.map((c) => c.name)) };
  });
  return (
    <Metric
      testid="dashboard-connectors"
      label={t("dashboard.health.connectors")}
      value={health()?.of}
      data={health()?.healthy}
      unit={t("dashboard.health.healthy")}
      href={paths.connectors()}
      context={
        <span
          data-testid="dashboard-connectors-hint"
          data-total={health()?.total}
          data-failing={health()?.failing}
        >
          {health()?.names}
        </span>
      }
    />
  );
}

export function HealthRow(props: {
  use: Reading<VrfUse[]>;
  findings: Reading<FindingCounts>;
  jobs: Reading<Page<JobSummary>>;
  /** The Jobs and Connectors blocks (Standard and Hardened, or Show all). */
  operations: boolean;
}) {
  const ipam = () => moduleRunning("ipam");
  /** A number over the networks of every VRF. */
  const total = (pick: (v: VrfUse) => number) => props.use.some((all) => all.reduce((n, v) => n + pick(v), 0));
  const used = (family: "v4" | "v6") => props.use.some((all) => count(all.reduce((n, v) => n + v.families[family].used, 0n)));
  const networks = (family: "v4" | "v6") => total((v) => v.families[family].networks);
  const fullest = () =>
    props.use.some((all) =>
      all
        .flatMap((v) => v.networks)
        .filter((n) => !n.cidr.includes(":"))
        .reduce((max, n) => Math.max(max, n.utilization.percent), 0),
    );
  const alarms = createMemo(() => total((v) => v.networks.filter((n) => n.level !== "normal").length));
  const critical = createMemo(() => total((v) => v.networks.filter((n) => n.level === "critical").length));

  const act = () => props.findings.some((all) => all.total.act);
  const waiting = () => props.findings.some((all) => all.areas.jobs.act);

  /** One text per part of a line of context, without the parts that are not known. */
  const line = (...parts: (string | undefined)[]) => parts.filter((part) => part !== undefined).join(" · ");
  const prefixes = (family: "v4" | "v6") => {
    const n = networks(family);
    return n === undefined ? undefined : t("dashboard.health.prefixes", { count: n });
  };
  const fullestText = () => {
    const percent = fullest();
    return percent === undefined ? undefined : t("dashboard.health.fullest", { percent: formatNumber(percent, { maximumFractionDigits: 1 }) });
  };
  const listed = (level: "review" | "info") => {
    const n = props.findings.some((all) => all.total[level]);
    return n === undefined ? undefined : t(`dashboard.health.${level}`, { count: n });
  };
  const alarmsText = () => {
    if (alarms() === undefined) return undefined;
    return alarms() === 0 ? t("dashboard.health.alarms_none") : t("dashboard.health.alarms_critical", { count: critical() ?? "–" });
  };

  return (
    <section class="metric-row health-row" aria-label={t("dashboard.health.label")} data-testid="dashboard-health">
      <Show when={ipam()}>
        <Metric
          testid="dashboard-health-v4"
          label={t("dashboard.health.v4")}
          value={used("v4")}
          unit={t("dashboard.health.in_use")}
          href={paths.ipam()}
          context={line(prefixes("v4"), fullestText())}
        />
        <Metric
          testid="dashboard-health-v6"
          label={t("dashboard.health.v6")}
          value={used("v6")}
          unit={t("dashboard.health.in_use")}
          href={paths.ipam()}
          context={prefixes("v6")}
        />
      </Show>
      <Metric
        testid="dashboard-health-findings"
        label={t("dashboard.health.findings")}
        value={act()}
        unit={t("dashboard.health.to_act_on")}
        href={paths.discovery({ severity: "act" })}
        tone={(act() ?? 0) > 0 ? "act" : undefined}
        context={line(listed("review"), listed("info"))}
      />
      <Show when={props.operations}>
        <Metric
          testid="dashboard-health-jobs"
          label={t("dashboard.health.jobs")}
          value={props.jobs.some(inState("running"))}
          unit={t("dashboard.health.running")}
          href={waiting() ? paths.jobs({ state: "waiting" }) : paths.jobs()}
          tone={waiting() ? "act" : undefined}
          context={t("dashboard.health.jobs_context", { count: waiting() ?? "–" })}
        />
        <Connectors />
      </Show>
      <Show when={ipam()}>
        <Metric
          testid="dashboard-health-alarms"
          label={t("dashboard.health.alarms")}
          value={alarms()}
          href={paths.ipam()}
          tone={critical() ? "act" : undefined}
          context={alarmsText()}
        />
      </Show>
    </section>
  );
}
