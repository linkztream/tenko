// The DNSSEC requests of the zone page (WP6.3): the signing state of a zone, the start of a
// key rollover, the parent task of a rollover job, and signing switched on and off
// through the zone's `dnssec` policy (one PATCH with the zone's revision). The DS lines are what the operator copies to the parent zone.
import { api } from "../../api/client";
import type { components } from "../../api/generated/schema";
import { updateZone, type Zone } from "../api";

type S = components["schemas"];

export type DnssecStatus = S["DnssecStatus"];
export type DnssecKey = S["DnssecKeyItem"];
export type DnssecPolicy = S["DnssecPolicy"];
export type DnssecAlgorithm = S["DnssecAlgorithm"];
export type KeyRole = S["KeyRole"];
export type KeyState = S["KeyState"];

export const ALGORITHMS: readonly DnssecAlgorithm[] = ["ecdsa_p256_sha256", "ed25519"];

export function getDnssec(id: string, signal?: AbortSignal): Promise<DnssecStatus> {
  return api.get("/api/v1/dns/zones/{id}/dnssec", { path: { id }, signal });
}

export function startRollover(id: string, role: KeyRole): Promise<S["DnsJobStarted"]> {
  return api.post("/api/v1/dns/zones/{id}/dnssec/rollover", { path: { id }, body: { role } });
}

/** The job of a key rollover; canceling it needs `dns.keys`, as starting it does. */
export const ROLLOVER_JOB = "dns.dnssec.rollover";

/** The step of a KSK or CSK rollover that waits for the new DS at the parent. */
export const PARENT_STEP = "dns.dnssec.parent";

/**
 * The task of a rollover job that waits for a person at its parent step: the job, the index of
 * the step and the direction, `undo` while the job rolls back. The tab confirms exactly this
 * task through the jobs route (`completeStep`), which needs `dns.keys`.
 */
export interface ParentTask {
  job: string;
  index: number;
  direction: "confirm" | "undo";
}

/** The parent task the job waits for, or null. */
export function parentTask(job: S["JobDetail"] | null | undefined): ParentTask | null {
  const state = job?.job.state;
  if (!job || (state !== "waiting" && state !== "rolling_back")) return null;
  const step = job.job.steps.find((s) => s.kind === PARENT_STEP && s.state.state === "waiting_for_manual");
  if (!step) return null;
  return { job: job.job.id, index: step.index, direction: state === "waiting" ? "confirm" : "undo" };
}

/** Whether two parent tasks are the same job, step and direction. */
export function sameTask(a: ParentTask | null, b: ParentTask | null): boolean {
  return a !== null && b !== null && a.job === b.job && a.index === b.index && a.direction === b.direction;
}

/** The zone's policy with `change` applied, saved with the zone's revision. */
export function savePolicy(zone: Pick<Zone, "id" | "revision" | "dnssec">, change: Partial<DnssecPolicy>): Promise<Zone> {
  return updateZone(zone, { dnssec: { ...(zone.dnssec ?? {}), ...change } });
}

/** The DS records of the status in presentation form: `example.test. IN DS 12345 13 2 ABCD…`. */
export function dsLines(apex: string, status: Pick<DnssecStatus, "ds">): string[] {
  const out: string[] = [];
  for (const record of status.ds) {
    if (record.type !== "DS") continue;
    out.push(`${apex}. IN DS ${record.key_tag} ${record.algorithm} ${record.digest_type} ${record.digest.toUpperCase()}`);
  }
  return out;
}

/** Whether the zone uses a combined key (CSK). */
export function usesCsk(zone: Pick<Zone, "dnssec">): boolean {
  return Boolean(zone.dnssec?.csk);
}

/** Whether a policy denies with NSEC3. */
export function isNsec3(policy: DnssecPolicy | null | undefined): boolean {
  return policy?.denial?.kind === "nsec3";
}
