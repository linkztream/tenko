// The one client store of the findings counts (docs/plans/ui-plan.md section 2.5): the rail
// badges, the status bar and every other surface read `GET /findings/counts` through it, so two
// screens can never show two numbers for one thing. When its numbers may be believed, and when it
// is read again, is decided in known.ts.
import type { Accessor } from "solid-js";
import { api } from "../api/client";
import type { EventStream } from "../api/events";
import type { components } from "../api/generated/schema";
import { createReading, shared } from "./known";

export type FindingCounts = components["schemas"]["FindingCounts"];
export type FindingLevel = components["schemas"]["FindingLevel"];
export type FindingArea = keyof FindingCounts["areas"];
export type LevelCounts = components["schemas"]["LevelCounts"];

/** The counts as a reading, and the last good ones: a known alarm stays when a read fails. */
export const useFindings = shared((stream) =>
  createReading<FindingCounts>({
    stream,
    topics: ["findings"],
    pause: 150,
    keeps: true,
    read: (signal) => api.get("/api/v1/findings/counts", { signal }),
    // An index that has not loaded answers zeros with revision 0.
    good: (counts) => counts.revision > 0,
    // An event never sets a number back; a sweep may, since the server may have been restored from a backup.
    takes: (next, held, byEvent) => !byEvent || next.revision >= (held?.revision ?? 0),
  }),
);

/**
 * The last good counts, kept current while the calling component is mounted; null before the first
 * and when the server does not give them to this account.
 */
export const useFindingCounts = (stream?: EventStream): Accessor<FindingCounts | null> => useFindings(stream)[1];

/** The counts of one area; zero for every severity while none were read. */
export function areaCounts(all: FindingCounts | null, area: FindingArea): LevelCounts {
  return all?.areas[area] ?? { act: 0, review: 0, info: 0 };
}

/** The worst severity that is counted (act, then review), or null when nothing is. */
export function worst(level: LevelCounts): "act" | "review" | null {
  return level.act > 0 ? "act" : level.review > 0 ? "review" : null;
}
