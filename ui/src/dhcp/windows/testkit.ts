// A good `tenko-prepare.json` for the tests of the page and of its reader.
import type { MoveFile } from "./file";

type Content = MoveFile & { format: string };

/** A network that the mock's IPAM does not have; the options are 3, 6, 15 and 42. */
export const CONTENT: Content = {
  format: "tenko-dhcp-move/1",
  made: "2026-12-31T18:00:00Z",
  network: "203.0.113.224/27",
  name: "Office",
  pool: { first: "203.0.113.240", last: "203.0.113.250" },
  lease_secs: 28_800,
  options: [
    { code: 3, data: "cb0071e1" },
    { code: 6, data: "c0000235c6336435" },
    { code: 15, data: "6578616d706c652e74657374" },
    { code: 42, data: "c000023c" },
  ],
  left: [],
};

export const moveFile = (change: Partial<Record<keyof Content, unknown>> | string = {}, name = "tenko-prepare.json"): File =>
  new File([typeof change === "string" ? change : JSON.stringify({ ...CONTENT, ...change })], name);
