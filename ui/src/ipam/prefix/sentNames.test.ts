// How long the page remembers what was sent for an address; what it does with that is in IpamView.test.tsx.
import { expect, it } from "vitest";
import type { Address } from "../../api/types";
import { dropPassed, sentFor } from "./sentNames";

const at = (id: string, revision: number) => ({ id, meta: { revision } }) as Address;

it("what was sent for an address is dropped when a list has passed its revision, and no sooner", () => {
  for (const [id, revision] of [["passed", 5], ["listed", 5], ["not listed", 5]] as const) sentFor(at(id, revision)).set("a.example.test", true);
  dropPassed([at("passed", 6), at("listed", 5)]);
  expect(["passed", "listed", "not listed"].map((id) => sentFor(at(id, 5)).size)).toEqual([0, 1, 1]);
  expect(sentFor(at("listed", 6)).size).toBe(0);
});
