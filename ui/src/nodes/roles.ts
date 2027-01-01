// The rules of the roles editor (docs/cluster.md, "Changing a node's roles"): the four roles in
// their order, which of them an administrator may switch on a node, the words of the findings
// of the server, and how the editor follows a node through its restart.
import { formatDateTime, tDynamic } from "../i18n";
import type { NodeRoles } from "../api/nodes";

type PreparedRoles = NonNullable<NodeRoles["prepared"]>;
export type RolePreparation = PreparedRoles["roles"][number];

/** The roles in canonical order, the order the server lists them in. */
export const ROLES = ["controller", "dns", "dhcp", "probe"] as const;
export type RoleName = (typeof ROLES)[number];

/** Why a role cannot be switched here, or undefined when it can. */
export type Locked = "pinned" | "membership" | "controller_only";

/**
 * Whether `role` can be switched on the node: never while `--roles` pins the roles; the
 * controller role follows the cluster membership; a node without the controller role runs the
 * probe role only until Phase 5.
 */
export function lockOf(role: RoleName, roles: Pick<NodeRoles, "pinned" | "controller">): Locked | undefined {
  if (roles.pinned) return "pinned";
  if (role === "controller") return "membership";
  if (!roles.controller && role !== "probe") return "controller_only";
  return undefined;
}

/** `roles` in canonical order, without duplicates and unknown names. */
export function canonical(roles: readonly string[]): RoleName[] {
  return ROLES.filter((role) => roles.includes(role));
}

export function sameRoles(a: readonly string[], b: readonly string[]): boolean {
  const left = canonical(a);
  const right = canonical(b);
  return left.length === right.length && left.every((role, i) => role === right[i]);
}

/** The roles switched on and off by a change from `from` to `to`. */
export function changeOf(from: readonly string[], to: readonly string[]): { on: RoleName[]; off: RoleName[] } {
  return {
    on: canonical(to).filter((role) => !from.includes(role)),
    off: canonical(from).filter((role) => !to.includes(role)),
  };
}

/** A finding of the server in words: `nodes.roles.finding.<last segment of the code>`, else its English detail. */
export function findingText(finding: { code: string; detail: string; params?: Record<string, string> | null }): string {
  const name = finding.code.split(".").pop() ?? finding.code;
  const params = finding.params ?? {};
  return tDynamic(`nodes.roles.finding.${name}`, params.since ? { ...params, since: formatDateTime(params.since) } : params) ?? finding.detail;
}

/** The findings of a stop that root made on the node's machine (docs/cluster.md section 13.6). */
export const LOCAL_STOP_CODES: readonly string[] = ["node.roles.stopped_locally", "node.roles.local_stop_unreadable"];

/** The stop that keeps `role` off on the node's machine, in words; undefined without one, and for a node that was not given the role. */
export function localStop(role: RoleName, roles: NodeRoles): string | undefined {
  // A pinned node does not use `configured`, and its roles are given on the machine too.
  if (!roles.stopped?.includes(role) || !(roles.pinned || roles.configured.includes(role))) return undefined;
  const stop = roles.findings.find((finding) => LOCAL_STOP_CODES.includes(finding.code));
  return stop && findingText(stop);
}

/** What the installer recorded for `role`, or undefined when the node reports no preparation. */
export function preparationOf(role: string, prepared: NodeRoles["prepared"]): RolePreparation | undefined {
  return prepared?.roles.find((r) => r.role === role);
}

/** The roles the draft switches on that the machine is not prepared for, in canonical order. */
export function unpreparedOn(draft: readonly string[], configured: readonly string[], prepared: NodeRoles["prepared"]): RolePreparation[] {
  return changeOf(configured, draft)
    .on.map((role) => preparationOf(role, prepared))
    .filter((p): p is RolePreparation => p !== undefined && !p.prepared);
}

/**
 * Where a restarting node is: `waiting` until it stops answering or answers with the new roles,
 * `down` while it does not answer, `back` once it runs the new roles, `late` after the deadline.
 */
export type RestartPhase = "waiting" | "down" | "back" | "late";

/**
 * The next phase after a poll: `answer` is the roles the node reported, or undefined when it did
 * not answer. A role the node's local stop keeps off is not waited for, and a restart the node
 * still has to make is.
 */
export function nextPhase(phase: RestartPhase, wanted: readonly string[], answer: Pick<NodeRoles, "running" | "stopped"> & Partial<Pick<NodeRoles, "restart">> | undefined, late: boolean): RestartPhase {
  if (phase === "back") return phase;
  if (answer?.running && answer.restart !== "scheduled" && sameRoles(answer.running, wanted.filter((role) => !answer.stopped?.includes(role)))) return "back";
  if (late) return "late";
  return answer ? phase : "down";
}
