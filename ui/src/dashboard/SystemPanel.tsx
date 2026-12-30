// The system panel of the start page (U3, ui-plan sections 5.1 and 6): metric blocks for what
// the node and the cluster report, each drawn only while it has a source. The host's CPU and
// memory while the node reads them; the controller's metrics (commit p99, replication lag, node
// buffers, event-stream clients) under Lab or while the cluster has more than one node, otherwise
// they live on the Cluster page; the nodes connected of the enrolled while the cluster has more
// than one node. Without a block to draw the panel is not drawn. A figure whose measurements have
// stopped coming is a dash, and so are the nodes while the status is not known (shell/known.ts): "No cluster
// port" is said of a status that was read.
//
// Test ids: `dashboard-system`; `dashboard-host-cpu`, `-host-memory`, `-commit`, `-replication`,
// `-buffers`, `-clients` (each with `data-value`); `dashboard-nodes` with `dashboard-nodes-hint`
// (`data-total`, `data-mismatched`).
import { A } from "@solidjs/router";
import { createUniqueId, onCleanup, Show } from "solid-js";
import { events } from "../api/events";
import type { ClusterStatus } from "../api/nodes";
import type { SystemStatus } from "../api/types";
import { paths } from "../app/paths";
import { Metric } from "../components/Metric";
import { formatNumber, t } from "../i18n";
import type { Reading } from "../shell/known";
import type { LiveMetrics } from "./liveMetrics";
import { bufferedBatches, highestLag, memoryPercent } from "./metrics";
import { Unread } from "./Unread";

/** The cluster page, where the controller's metrics live while the cluster is one node. */
const CLUSTER_PATH = "/cluster";

function share(value: number): string {
  return formatNumber(value, { maximumFractionDigits: 0 });
}

/** Has the status read at an event of the `cluster` topic too (nodes enroll, connect and are revoked), not at the next sweep only. */
export function followCluster(status: Reading<SystemStatus>): void {
  let pause: ReturnType<typeof setTimeout> | undefined;
  const off = events.subscribe("cluster", () => {
    clearTimeout(pause);
    pause = setTimeout(status.again, 500);
  });
  onCleanup(() => {
    clearTimeout(pause);
    off();
  });
}

export function SystemPanel(props: {
  live: LiveMetrics | undefined;
  status: Reading<SystemStatus>;
  /** The cluster summary of the last status that was read. */
  nodes: ClusterStatus | null;
  /** The controller's metrics (Lab, more than one node, or Show all). */
  controller: boolean;
  /** The nodes connected (more than one node, or Show all). */
  cluster: boolean;
}) {
  const id = createUniqueId();
  const sample = () => props.live?.history().latest?.cluster;
  const cpu = () => sample()?.host?.cpu_percent ?? null;
  const memory = () => {
    const host = sample()?.host;
    return host ? memoryPercent(host) : null;
  };
  const controller = () => props.controller && !!sample();
  /** The cluster summary, null without a cluster port, undefined while it is not known. */
  const nodes = () => (props.status.known() ? props.nodes : undefined);
  const nodesText = () => {
    const n = nodes();
    if (n === undefined) return undefined;
    return n ? t("dashboard.system.nodes_context", { mismatched: n.mismatched }) : t("dashboard.system.nodes_none");
  };
  /** A figure of the measurements, a dash once they have stopped coming. */
  const now = <T,>(value: T): T | null => (props.live?.silent() ? null : value);

  const any = () => cpu() !== null || memory() !== null || controller() || props.cluster;
  return (
    <Show when={any()}>
      <article class="dpanel dash-system" aria-labelledby={id} data-testid="dashboard-system">
        <div class="dpanel-head">
          <h2 id={id}>{t("dashboard.system.title")}</h2>
          <A class="dpanel-link" href={CLUSTER_PATH} data-testid="dashboard-system-cluster">
            {t("dashboard.system.open_cluster")}
          </A>
        </div>
        <Show when={props.cluster}>
          <Unread reading={props.status} panel="system" />
        </Show>
        <div class="metric-row flat">
          <Show when={cpu() !== null}>
            <Metric testid="dashboard-host-cpu" label={t("dashboard.system.cpu")} value={now(cpu())} unit="%" context={t("dashboard.system.cpu_context")} />
          </Show>
          <Show when={memory() !== null}>
            <Metric
              testid="dashboard-host-memory"
              label={t("dashboard.system.memory")}
              value={now(Math.round(memory()!))}
              unit="%"
              context={now(t("dashboard.system.memory_context", { share: share(memory()!) }))}
            />
          </Show>
          <Show when={controller()}>
            <Metric
              testid="dashboard-commit"
              label={t("dashboard.system.commit")}
              value={now(sample()?.store.commit_p99_ms)}
              unit={t("dashboard.system.ms")}
              context={t("dashboard.system.commit_context")}
            />
            <Metric
              testid="dashboard-replication"
              label={t("dashboard.system.replication")}
              value={now(sample() && highestLag(sample()!))}
              unit={t("dashboard.system.entries")}
              href={CLUSTER_PATH}
              context={now(t("dashboard.system.replication_context", { term: sample()?.raft.term ?? 0 }))}
            />
            <Metric
              testid="dashboard-buffers"
              label={t("dashboard.system.buffers")}
              value={now(sample() && bufferedBatches(sample()!))}
              unit={t("dashboard.system.batches")}
              href={paths.nodes()}
              context={now(t("dashboard.system.buffers_context", { count: sample()?.nodes.length ?? 0 }))}
            />
            <Metric
              testid="dashboard-clients"
              label={t("dashboard.system.clients")}
              value={now(sample()?.sse.subscribers)}
              context={t("dashboard.system.clients_context")}
            />
          </Show>
          <Show when={props.cluster}>
            <Metric
              testid="dashboard-nodes"
              label={t("dashboard.system.nodes")}
              value={nodes() ? `${nodes()!.connected}/${nodes()!.nodes}` : null}
              data={nodes()?.connected}
              unit={t("dashboard.system.connected")}
              href={paths.nodes()}
              context={
                <span data-testid="dashboard-nodes-hint" data-total={nodes()?.nodes} data-mismatched={nodes()?.mismatched}>
                  {nodesText()}
                </span>
              }
            />
          </Show>
        </div>
      </article>
    </Show>
  );
}
