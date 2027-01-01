// What the tests of several areas share about a node whose administrator stopped a role on its machine.
import { http, HttpResponse } from "msw";
import { server } from "../api/mock/node";

export const STOPPED_AT = "2026-12-31T22:10:00Z";

/** The finding of the stop as the server sends it, on Linux. */
export const stopFinding = (roles: string[]) => ({
  code: "node.roles.stopped_locally",
  detail: "the server's English words",
  params: { roles: roles.join(","), since: STOPPED_AT, command: roles.map((role) => `sudo /usr/local/sbin/tenko ${role} start`).join("; ") },
});

/** The answer of `GET /nodes/{id}/roles` of a node that was given `configured` and whose machine keeps `stopped` off. */
export function rolesAre(configured: string[], stopped: string[], more: Record<string, unknown> = {}): void {
  const running = configured.filter((role) => !stopped.includes(role));
  server.use(
    http.get("/api/v1/nodes/:id/roles", () =>
      HttpResponse.json({ node: 1, configured, running, stopped, stored: true, pinned: false, controller: true, restart: "none", findings: [stopFinding(stopped)], ...more }),
    ),
  );
}
