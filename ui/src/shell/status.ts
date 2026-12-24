// What the top bar and the status bar show: node and store status, running and waiting
// jobs, and the selection count of the current view. Views set the selection with
// setSelectionStatus(); the shell clears it on navigation.
import { createSignal } from "solid-js";
import { api } from "../api/client";
import type { JobState, JobSummary, Page, SystemStatus } from "../api/types";
import { ACTIVE_STATES } from "../jobs/model";
import { createReading, shared } from "./known";

export { now } from "./known";

export interface SelectionStatus {
  selected: number;
  total: number;
}

const [selection, setSelection] = createSignal<SelectionStatus | null>(null);

/** The selection count shown in the status bar, or null for none. */
export { selection };

export function setSelectionStatus(value: SelectionStatus | null): void {
  setSelection(value);
}

/** The jobs that run and that wait; undefined for a number that is not known. */
export interface JobCounts {
  running: number | undefined;
  waiting: number | undefined;
}

/** The status of the node. Its facts stay when a read fails; its standing says that it did. */
export const useSystemStatus = shared((stream) =>
  createReading<SystemStatus>({
    stream,
    topics: ["system"],
    alone: true,
    keeps: true,
    read: (signal) => api.get("/api/v1/system/status", { signal }),
    good: (status) => typeof status.version === "string",
  }),
);

/** The jobs that are not over, of every kind. */
export const useOpenJobs = shared((stream) =>
  createReading<Page<JobSummary>>({
    stream,
    topics: ["jobs"],
    pause: 250,
    read: (signal) => api.get("/api/v1/jobs", { query: { state: [...ACTIVE_STATES], limit: 1000 }, signal }),
    good: (page) => Array.isArray(page.items),
    cut: (page) => !!page.next_cursor,
  }),
);

/**
 * How many jobs of a page are in `state`; 0 for a page that has a next one, whose count may be too
 * low: `some` says no zero of it, since a cut answer is never known.
 */
export const inState = (state: JobState) => (page: Page<JobSummary>) => (page.next_cursor ? 0 : page.items.filter((job) => job.state === state).length);
