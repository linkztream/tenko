// The gaps of a network's address list, which the server takes between the recorded addresses alone, cut where
// its ranges begin and end: an address in a range is not free, also without a record (docs/ipam.md section 1).
import type { Range, RangeRole } from "../../api/types";
import type { PrefixRow } from "../address/columns";
import { formatIp, parseIp } from "../ip";

/** A row of the list; a gap inside a range has the role of that range in `held`. */
export type PaneRow = PrefixRow & { data: { held?: RangeRole } };

export function cutAtRanges(rows: readonly PrefixRow[], ranges: readonly Pick<Range, "first" | "last" | "role">[]): PaneRow[] {
  const held = ranges
    .flatMap((r) => {
      const [first, last] = [parseIp(r.first), parseIp(r.last)];
      return first && last ? [{ first: first.value, last: last.value, role: r.role }] : [];
    })
    .sort((a, b) => (a.first < b.first ? -1 : 1));
  return rows.flatMap((row): PaneRow[] => {
    const first = row.type === "free" && parseIp(row.data.first);
    const last = row.type === "free" && parseIp(row.data.last);
    if (!first || !last) return [row];
    const parts: PaneRow[] = [];
    let at = first.value;
    const upTo = (end: bigint, role?: RangeRole) => {
      const to = end < last.value ? end : last.value;
      if (to < at) return;
      const ip = (value: bigint) => formatIp({ version: first.version, value });
      parts.push({ type: "free", data: { first: ip(at), last: ip(to), size: String(to - at + 1n), ...(role && { held: role }) } });
      at = to + 1n;
    };
    for (const range of held) {
      upTo(range.first - 1n);
      upTo(range.last, range.role);
    }
    upTo(last.value);
    return parts;
  });
}
