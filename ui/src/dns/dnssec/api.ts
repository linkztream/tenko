// The DNSSEC requests of the zone page (WP6.3): the signing state of a zone, the start of a
// key rollover, the confirmation of the DS at the parent, and signing switched on and off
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
 * Confirms the DS at the parent (or, in a rollback, the undo task: the new DS removed if the new
 * key is not active, else kept), with an optional note for the job's log and the audit trail;
 * needs `dns.keys`.
 */
export function confirmParent(id: string, note = ""): Promise<S["JobSummary"]> {
  const path = { id };
  if (note.trim() === "") return api.post("/api/v1/dns/zones/{id}/dnssec/rollover/confirm", { path });
  return api.post("/api/v1/dns/zones/{id}/dnssec/rollover/confirm", { path, body: { note } });
}

/** Whether the rollover job waits for a person at its parent step: `undo` while it rolls back. */
export function parentWaits(job: S["JobDetail"] | null | undefined): "confirm" | "undo" | null {
  const state = job?.job.state;
  if (state !== "waiting" && state !== "rolling_back") return null;
  const waiting = job?.job.steps.some((step) => step.kind === PARENT_STEP && step.state.state === "waiting_for_manual");
  if (!waiting) return null;
  return state === "waiting" ? "confirm" : "undo";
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
