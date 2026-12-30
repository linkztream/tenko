// The scope a tab was filled from. A save compares with it and sends its revision, so a change that
// another person made meanwhile answers 412. An exclusion raises the revision of its scope and
// changes nothing in it: the form takes the newer revision along.
import { createEffect, createSignal, untrack } from "solid-js";
import type { Scope } from "./types";

/** What of a scope is no setting: its revision and stamp, and the counts of the node. */
const COUNTS: ReadonlySet<string> = new Set<keyof Scope>(["revision", "updated", "leases", "pools"]);
const settingsOf = (scope: Scope) => JSON.stringify(scope, (key, value: unknown) => (COUNTS.has(key) ? undefined : value));

export function createShownScope(current: () => Scope) {
  const [shown, setShown] = createSignal(untrack(current));
  createEffect(() => {
    const next = current();
    const was = untrack(shown);
    if (next.revision > was.revision && settingsOf(next) === settingsOf(was)) setShown(next);
  });
  return [shown, setShown] as const;
}
