// What the person sent for the DNS names of the address grid. The grid may trust the name that it
// shows for an address only when nothing was sent for that address at that revision: an answer can
// be lost or late, and the list can fail after a good one. So this outlives the grid. It lasts as
// long as the page and the person who is signed in.
import { createEffect, createMemo, createRoot, on } from "solid-js";
import type { Address } from "../../api/types";
import { session } from "../../auth/session";

/**
 * The names sent for an address at one revision: whether the server made each, or still can (false: it refused the
 * revision). One that it refused for another reason changed nothing and tells nothing of the address: it is not kept.
 */
export type SentNames = Map<string, boolean>;

let all: { id: string; revision: number; names: SentNames }[] = [];
/** The last edit of each address. */
// copy-lint: allow object-cache it keeps the order of writes, and no object
const last = new Map<string, Promise<unknown>>();

/** What was sent for an address at the revision that it has here, and will be: a field keeps it while it is open. */
export function sentFor({ id, meta: { revision = 0 } }: Address): SentNames {
  const sent = all.find((s) => s.id === id && s.revision === revision);
  if (sent) return sent.names;
  const names: SentNames = new Map();
  all.push({ id, revision, names });
  return names;
}

/** Drops what was sent for revisions that a list has passed: the server makes nothing of it any more. */
export function dropPassed(list: readonly Address[]): void {
  all = all.filter((s) => (list.find((a) => a.id === s.id)?.meta.revision ?? 0) <= s.revision);
}

/** Runs the edits of one address one after another, in the order of the person's acts. */
export function inTurn<R>(id: string, edit: () => Promise<R>): Promise<R> {
  const turn = (last.get(id) ?? Promise.resolve()).then(edit);
  last.set(id, turn.catch(() => undefined));
  return turn;
}

export function forgetSentNames(): void {
  all = [];
  last.clear();
}

// The next person sent none of it. The session of the same person is a new object now and then.
createRoot(() => createEffect(on(createMemo(() => session()?.user.id), forgetSentNames, { defer: true })));
