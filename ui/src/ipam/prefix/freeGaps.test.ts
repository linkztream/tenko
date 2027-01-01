// The gaps of an address list, cut at the ranges of its network.
import { describe, expect, it } from "vitest";
import type { RangeRole } from "../../api/types";
import { cutAtRanges } from "./freeGaps";

const gap = (first: string, last: string, size: string) => ({ type: "free" as const, data: { first, last, size } });
const range = (first: string, last: string, role: RangeRole = "dhcp_pool") => ({ first, last, role });
const cut = (row: ReturnType<typeof gap>, ...ranges: ReturnType<typeof range>[]) =>
  cutAtRanges([row], ranges).map((r) => r.type === "free" && [r.data.first, r.data.last, r.data.size, r.data.held ?? "free"]);

describe("the gaps of an address list", () => {
  const whole = gap("192.0.2.10", "192.0.2.20", "11");

  it("stay as they are outside the ranges", () => {
    for (const ranges of [[], [range("192.0.2.1", "192.0.2.9"), range("192.0.2.21", "192.0.2.30")]])
      expect(cut(whole, ...ranges)).toEqual([["192.0.2.10", "192.0.2.20", "11", "free"]]);
  });

  it("are held whole by a range that covers them, and only as far as the gap goes", () => {
    for (const r of [range("192.0.2.10", "192.0.2.20"), range("192.0.2.1", "192.0.2.254")])
      expect(cut(whole, r)).toEqual([["192.0.2.10", "192.0.2.20", "11", "dhcp_pool"]]);
  });

  it("are cut at both ends of each range, in address order", () => {
    expect(cut(whole, range("192.0.2.18", "192.0.2.30", "reserved"), range("192.0.2.1", "192.0.2.10", "infrastructure"), range("192.0.2.13", "192.0.2.14"), range("192.0.2.15", "192.0.2.15"))).toEqual([
      ["192.0.2.10", "192.0.2.10", "1", "infrastructure"],
      ["192.0.2.11", "192.0.2.12", "2", "free"],
      ["192.0.2.13", "192.0.2.14", "2", "dhcp_pool"],
      ["192.0.2.15", "192.0.2.15", "1", "dhcp_pool"],
      ["192.0.2.16", "192.0.2.17", "2", "free"],
      ["192.0.2.18", "192.0.2.20", "3", "reserved"],
    ]);
  });

  it("have exact sizes in IPv6, and end at the last address there is", () => {
    expect(cut(gap("2001:db8::1", "2001:db8::ffff:ffff:ffff:ffff", "18446744073709551615"), range("2001:db8::100", "2001:db8::1ff"))).toEqual([
      ["2001:db8::1", "2001:db8::ff", "255", "free"],
      ["2001:db8::100", "2001:db8::1ff", "256", "dhcp_pool"],
      ["2001:db8::200", "2001:db8::ffff:ffff:ffff:ffff", "18446744073709551104", "free"],
    ]);
  });
});
