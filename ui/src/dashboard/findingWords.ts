// The words, glyphs and actions of the findings on the start page's needs-attention strip (U3):
// per finding the glyph of its kind, the kind in a word, the subject, one line of evidence (the two
// MACs of a conflict, the share of a network over its alarm, the step a job waits at) and the
// default action the finding names, as a link to where it is done. The server names the action
// (ui-plan section 2.6); the UI only maps it to a destination.
import type { components } from "../api/generated/schema";
import { paths } from "../app/paths";
import { dnsPaths } from "../dns/paths";
import type { IconName } from "../components/Icon";
import { formatDateTime, formatNumber, t, tDynamic } from "../i18n";
import { jobTitle } from "../jobs/words";
import { DISK_CODES, diskText } from "../nodes/format";
import { findingText } from "../nodes/roles";

export type Finding = components["schemas"]["Finding"];
export type FindingKind = components["schemas"]["FindingKind"];

/** The reconciliation view, where a conflict of the view (not of a proposal) is resolved. */
const RECONCILE_PATH = "/ipam/reconcile";

/** The glyph of a kind (the 16-unit sprite): the octagon of a conflict, the triangle of an alarm or a health condition. */
export function findingGlyph(kind: FindingKind): IconName {
  switch (kind) {
    case "conflict":
      return "conflict";
    case "job_waiting":
      return "jobs";
    case "utilization":
    case "health":
      return "alert";
    default:
      return "proposal";
  }
}

/** The kind in a word or two ("Conflict"). */
export function findingKindWord(kind: FindingKind): string {
  return t(`dashboard.finding.kind.${kind}`);
}

/** The subject in the data font (an address, a network), or the job's title; none for a health condition. */
export function findingSubject(finding: Finding): { text: string; mono: boolean } | null {
  switch (finding.kind) {
    case "health":
      return null;
    case "job_waiting":
      return {
        text: jobTitle({ title: finding.params?.title ?? finding.code, kind: finding.params?.job_kind ?? finding.code, targets: finding.subject.objects ?? [] }),
        mono: false,
      };
    default:
      return { text: finding.subject.label, mono: finding.subject.kind === "address" || finding.subject.kind === "prefix" || finding.subject.kind === "device" };
  }
}

/** A share in percent as the server writes it ("15.2"), in the language of the UI. */
function percent(text: string | undefined): string {
  const value = Number(text);
  return Number.isFinite(value) ? formatNumber(value, { maximumFractionDigits: 1 }) : (text ?? "");
}

/**
 * One line of evidence: the MACs of a conflict (in the data font), the share and threshold of an
 * alarm, the step a job waits at, a disk short of room and what to free; for anything else the server's
 * summary of the finding.
 */
export function findingEvidence(finding: Finding): { text: string; mono: boolean } {
  const params = finding.params ?? {};
  switch (finding.kind) {
    case "conflict":
      if (params.macs) return { text: params.macs.split(/,\s*/).join(" · "), mono: true };
      return { text: finding.summary, mono: false };
    case "utilization":
      return {
        text: params.threshold
          ? t("dashboard.finding.evidence.utilization", { percent: percent(params.percent), threshold: params.threshold })
          : t("dashboard.finding.evidence.utilization_bare", { percent: percent(params.percent) }),
        mono: false,
      };
    case "job_waiting": {
      const step = Number(params.step);
      return { text: t("dashboard.finding.evidence.job_step", { step: Number.isFinite(step) ? step + 1 : 1 }), mono: false };
    }
    case "health":
      if (DISK_CODES.includes(finding.code)) return { text: diskText(finding), mono: false };
      // In the words of the roles editor, which also say what a role serves once it starts again.
      if (finding.code === "node.roles.stopped_locally") return { text: findingText({ ...finding, detail: finding.summary }), mono: false };
      // One text per (code, case); the server sends the evidence "none" when no mirror is left,
      // and a finding without it reads "none" too, never an empty list.
      return {
        text: tDynamic(`dashboard.finding.health.${finding.code}${params.case ? `.${params.case}` : ""}`, { evidence: "none", ...laggingWords(clockWords(params)) }) ?? finding.summary,
        mono: false,
      };
    default:
      return { text: finding.summary, mono: false };
  }
}

/**
 * The cause of `dhcp.role.lagging` (docs/dhcp.md section 10.6): a change waited past its
 * threshold (`behind`; the server sends `behind_secs` 0 otherwise), the lease fence named
 * scopes (`fence`), or both; the scopes as a list.
 */
function laggingWords(params: Record<string, string>): Record<string, string> {
  if (params.behind_secs === undefined) return params;
  const waited = Number(params.behind_secs) > 0;
  if (!params.scopes) return { ...params, cause: "behind" };
  return { ...params, cause: waited ? "both" : "fence", scopes: params.scopes.split(",").join(", ") };
}

/** The node whose clock a confirm names: the name a person reads and the id the server compares. */
export interface ClockNode {
  node: string;
  id: string;
}

/** A duration as people say it: "17 h 17 min", "3 d 4 h", "5 min", "40 s". */
export function humanDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return t("dashboard.duration.days", { days: d, hours: h });
  if (h > 0) return t("dashboard.duration.hours", { hours: h, minutes: m });
  if (m > 0) return t("dashboard.duration.minutes", { minutes: m });
  return t("dashboard.duration.seconds", { seconds: s });
}

/** The words of a clock hold: its cause, the jump as a duration and the end of its wait as a time. */
function clockWords(params: Record<string, string>): Record<string, string> {
  if (params.jump_secs === undefined) return params;
  return { stage: "all", cause: "general", ...params, magnitude: humanDuration(Number(params.jump_secs)), until: params.until ? formatDateTime(params.until) : "" };
}

/**
 * The default action of a finding: its words and where it is done, or the node whose clock the
 * confirm dialog confirms; null for a finding without one.
 */
export function findingAction(finding: Finding): { label: string; href: string } | { label: string; href?: undefined; clock: ClockNode } | null {
  const fromProposal = finding.source === "proposal";
  const proposal = () => (fromProposal ? paths.proposal(finding.evidence.id) : RECONCILE_PATH);
  switch (finding.action) {
    case "resolve":
      return { label: t("dashboard.finding.action.resolve"), href: proposal() };
    case "open_manual_step":
      return { label: t("dashboard.finding.action.open_job"), href: paths.job(finding.evidence.id) };
    case "open_prefix":
      return {
        label: t("dashboard.finding.action.open_prefix"),
        href: finding.subject.cidr ? paths.prefix(finding.subject.cidr, finding.subject.vrf ?? undefined) : paths.ipam(),
      };
    case "adopt":
    case "decide":
    case "delete_record":
    case "fix_ptr":
      return { label: t("dashboard.finding.action.review"), href: proposal() };
    case "open_host":
    case "decommission":
      return {
        label: t(finding.action === "decommission" ? "dashboard.finding.action.decommission" : "dashboard.finding.action.open_host"),
        href: finding.subject.kind === "host" ? paths.host(finding.subject.label) : proposal(),
      };
    case "open_status":
      return statusAction(finding);
    // U7: the root is chosen on the map, a WLAN finding is decided in the SSID view.
    case "use_root":
      return { label: t("dashboard.finding.action.open_topology"), href: paths.topology() };
    case "move_host":
      return { label: t("dashboard.finding.action.open_ssids"), href: `${paths.topology()}?view=ssids` };
    case "confirm_clock":
      return { label: t("dashboard.finding.action.confirm_clock"), clock: { node: finding.params?.node ?? "", id: finding.params?.node_id ?? "" } };
    case "none":
      return null;
  }
}

/** Where a health condition is looked at: the page of its area, or where the one finding of a zone is ended. */
function statusAction(finding: Finding): { label: string; href: string } {
  if (finding.code === "dns.zone.unclaimed" && finding.params?.zone_id) {
    return { label: t("dashboard.finding.action.make_static"), href: dnsPaths.zoneMakeStatic(finding.params.zone_id) };
  }
  switch (finding.area) {
    case "nodes":
      return { label: t("dashboard.finding.action.open_nodes"), href: paths.nodes() };
    case "connectors":
      return { label: t("dashboard.finding.action.open_connectors"), href: paths.connectors() };
    case "dns":
      return { label: t("dashboard.finding.action.open_dns"), href: paths.dns() };
    case "dhcp":
      return { label: t("dashboard.finding.action.open_dhcp"), href: paths.dhcp() };
    case "ipam":
      return { label: t("dashboard.finding.action.open_ipam"), href: paths.ipam() };
    default:
      return { label: t("dashboard.finding.action.open_settings"), href: paths.settings() };
  }
}
