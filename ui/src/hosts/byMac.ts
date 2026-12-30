// The hosts that have an interface with a MAC address, by the search of the server: one request for
// the address and one per host found, however many hosts there are.
import { api } from "../api/client";
import type { Host } from "../api/types";

/** The hosts with an interface of this MAC address, in its stored form. A host that cannot be read fails the call. */
export async function hostsWithMac(mac: string): Promise<Host[]> {
  const hits = await api.get("/api/v1/search", { query: { q: mac, limit: 50 } });
  const ids = hits.items.filter((h) => h.item.kind === "interface" && h.item.data.mac === mac).map((h) => (h.item.data as { host: string }).host);
  return Promise.all([...new Set(ids)].map((id) => api.get("/api/v1/hosts/{id}", { path: { id } })));
}
