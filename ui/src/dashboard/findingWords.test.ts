import { afterEach, describe, expect, it } from "vitest";
import { paths } from "../app/paths";
import { setLocale } from "../i18n";
import { findingAction, findingEvidence, findingGlyph, findingKindWord, findingSubject, type Finding, type FindingKind } from "./findingWords";

afterEach(async () => {
  await setLocale("en");
});

function finding(part: Partial<Finding> & Pick<Finding, "kind">): Finding {
  return {
    id: "proposal:p-1",
    action: "none",
    area: "ipam",
    code: "ipam.reconcile.discovered_mac",
    evidence: { id: "p-1", path: "/proposals/p-1" },
    severity: "review",
    since: "2026-10-14T12:00:00Z",
    source: "proposal",
    subject: { kind: "address", label: "192.0.2.10" },
    summary: "the server's one-line summary",
    ...part,
  };
}

describe("findingGlyph", () => {
  it("gives the octagon to a conflict, the jobs glyph to a waiting job and the triangle to an alarm or a health condition", () => {
    expect(findingGlyph("conflict")).toBe("conflict");
    expect(findingGlyph("job_waiting")).toBe("jobs");
    expect(findingGlyph("utilization")).toBe("alert");
    expect(findingGlyph("health")).toBe("alert");
  });

  it("gives every other kind the proposal glyph", () => {
    const others: FindingKind[] = ["unknown_device", "orphaned_record", "orphaned_address", "ptr_mismatch", "intent_differs", "outside_prefixes", "vlan", "host_name", "dns", "ghost", "scan_artifact"];
    for (const kind of others) expect(findingGlyph(kind)).toBe("proposal");
  });
});

describe("findingKindWord", () => {
  it("names the kind in a word", () => {
    expect(findingKindWord("conflict")).toBe("Conflict");
    expect(findingKindWord("health")).toBe("Health");
  });
});

describe("findingSubject", () => {
  it("gives none for a health condition", () => {
    expect(findingSubject(finding({ kind: "health", subject: { kind: "node", label: "node.disk.low" } }))).toBeNull();
  });

  it("gives an address, a prefix and a device in the data font", () => {
    expect(findingSubject(finding({ kind: "conflict", subject: { kind: "address", label: "192.0.2.10" } }))).toEqual({ text: "192.0.2.10", mono: true });
    expect(findingSubject(finding({ kind: "utilization", subject: { kind: "prefix", label: "198.51.100.0/24" } }))).toEqual({ text: "198.51.100.0/24", mono: true });
    expect(findingSubject(finding({ kind: "unknown_device", subject: { kind: "device", label: "00:00:5e:00:53:01" } }))).toEqual({ text: "00:00:5e:00:53:01", mono: true });
  });

  it("gives a record or a host name in the text font", () => {
    expect(findingSubject(finding({ kind: "orphaned_record", subject: { kind: "record", label: "printer.example.test" } }))).toEqual({ text: "printer.example.test", mono: false });
    expect(findingSubject(finding({ kind: "intent_differs", subject: { kind: "host", label: "printer.example.test" } }))).toEqual({ text: "printer.example.test", mono: false });
  });

  it("gives a waiting job its title in the text font", () => {
    const job = finding({
      kind: "job_waiting",
      source: "job",
      code: "backup.create",
      subject: { kind: "job", label: "backup.create" },
      params: { job_kind: "backup.create", title: "jobs.title.backup.create", step: "2" },
    });
    expect(findingSubject(job)).toEqual({ text: "Create a backup", mono: false });
  });

  it("gives a waiting job with a title nobody translates the title as it is", () => {
    const job = finding({
      kind: "job_waiting",
      source: "job",
      code: "custom.kind",
      subject: { kind: "job", label: "custom.kind" },
      params: { job_kind: "custom.kind", title: "Move the printers", step: "0" },
    });
    expect(findingSubject(job)).toEqual({ text: "Move the printers", mono: false });
  });
});

describe("findingEvidence", () => {
  it("joins the MAC addresses of a conflict with a middle dot, in the data font", () => {
    const conflict = finding({ kind: "conflict", params: { macs: "00:00:5e:00:53:01, 00:00:5e:00:53:02" } });
    expect(findingEvidence(conflict)).toEqual({ text: "00:00:5e:00:53:01 · 00:00:5e:00:53:02", mono: true });
  });

  it("splits MAC addresses written without a space after the comma", () => {
    const conflict = finding({ kind: "conflict", params: { macs: "00:00:5e:00:53:01,00:00:5e:00:53:02,00:00:5e:00:53:03" } });
    expect(findingEvidence(conflict).text).toBe("00:00:5e:00:53:01 · 00:00:5e:00:53:02 · 00:00:5e:00:53:03");
  });

  it("falls back to the summary for a conflict without MAC addresses", () => {
    expect(findingEvidence(finding({ kind: "conflict" }))).toEqual({ text: "the server's one-line summary", mono: false });
  });

  it("names the share and the threshold of an alarm", () => {
    const alarm = finding({ kind: "utilization", source: "alarm", params: { percent: "92.4", threshold: "90" } });
    expect(findingEvidence(alarm)).toEqual({ text: "92.4 % in use, alarm at 90 %", mono: false });
  });

  it("names only the share of an alarm without a threshold", () => {
    const alarm = finding({ kind: "utilization", source: "alarm", params: { percent: "15.2" } });
    expect(findingEvidence(alarm).text).toBe("15.2 % in use");
  });

  it("rounds the share to one decimal in the language of the page", () => {
    const alarm = finding({ kind: "utilization", source: "alarm", params: { percent: "92.449", threshold: "90" } });
    expect(findingEvidence(alarm).text).toBe("92.4 % in use, alarm at 90 %");
  });

  it("says which step a job waits at, counting from one", () => {
    const job = finding({ kind: "job_waiting", source: "job", params: { step: "2" } });
    expect(findingEvidence(job)).toEqual({ text: "Step 3 waits for a person", mono: false });
  });

  it("says step 1 for a job whose step is missing", () => {
    expect(findingEvidence(finding({ kind: "job_waiting", source: "job" })).text).toBe("Step 1 waits for a person");
  });

  it("says when a disk fills, or how much room it has, and then what to free", () => {
    const next =
      "Free space outside Tenko's store: the system journal, backups (move them to another disk), and copies under upgrade-backups/ of versions you will not go back to. Never delete anything under store/.";
    const disk = (params: Record<string, string>, code = "node.disk.low") => findingEvidence(finding({ kind: "health", source: "health", code, params })).text;
    expect(disk({ cause: "hour", seconds_left: "6000", bytes: "3000000000", free: "9100000000" })).toBe(
      `At the last hour's rate, 3 GB an hour, changes are refused in about 100 min. 9.1 GB free. ${next}`,
    );
    expect(disk({ cause: "day", seconds_left: String(6 * 86_400 + 3_000), bytes: "1400000000", free: "9800000000" })).toBe(
      `At the last day's rate, 1.4 GB a day, changes are refused in about 6 days. 9.8 GB free. ${next}`,
    );
    const line = `Only 4.4 GB free, just above the 4.1 GB the store keeps free: below that line, changes are refused. ${next}`;
    expect(disk({ cause: "line", free: "4400000000", margin: "4100000000" })).toBe(line);
    // A rate that eased while its severity clears: the line near the margin, else the level.
    expect(disk({ cause: "hour", free: "4400000000", margin: "4100000000" })).toBe(line);
    expect(disk({ cause: "hour", free: "40000000000", margin: "2000000000", available: "40000000000", total: "120000000000" })).toBe(
      `The data directory has 40 GB of 120 GB free. ${next}`,
    );
    expect(disk({ cause: "line", free: "2600000000", margin: "2000000000", available: "2600000000", total: "120000000000" })).toBe(
      `The data directory has 2.6 GB of 120 GB free. ${next}`,
    );
    expect(disk({ cause: "level", available: "8000000000", total: "120000000000" })).toBe(`The data directory has 8 GB of 120 GB free. ${next}`);
    // Without its parameters, and for the store's own disk warning, the server's summary.
    expect(disk({})).toBe(`the server's one-line summary ${next}`);
    expect(disk({ free: "1" }, "sys.store.disk_reserve")).toBe(`the server's one-line summary ${next}`);
  });

  it("says in words that the forwarders of the configuration get no query", () => {
    const unused = finding({ kind: "health", source: "health", code: "dns.recursion.forwarders_unused", params: { node: "1", count: "2" } });
    expect(findingEvidence(unused).text).toBe(
      "Node 1 resolves names outside its zones itself, so the forwarders in [dns] forwarders of its tenko.toml (2) get no query. To send those names to them, set [dns.recursion] enabled = false there and restart the service.",
    );
  });

  it("says in words that the dhcp role decides on rows the store has left, and what to do", () => {
    const lagging = finding({ kind: "health", source: "health", code: "dhcp.role.lagging", params: { node: "1", behind_secs: "75" } });
    expect(findingEvidence(lagging).text).toBe(
      "The DHCP role on 1 decides on rows the store has left: the oldest change it has not applied waited 75 s. Scopes changed since then lease nothing new. Read the log for the dhcp role's lines, then restart the service.",
    );
  });

  it("names the scopes and no wait when only the lease fence raised dhcp.role.lagging", () => {
    const params = { node: "1", behind_secs: "0", scopes: "192.0.2.0/24,198.51.100.0/24" };
    const fenced = finding({ kind: "health", source: "health", code: "dhcp.role.lagging", params });
    expect(findingEvidence(fenced).text).toBe(
      "The DHCP role on 1 decides on rows the store has left: the lease fence refused leases of the scopes 192.0.2.0/24, 198.51.100.0/24 decided on an old row of each. These scopes changed since then and lease nothing new. Read the log for the dhcp role's lines, then restart the service.",
    );
  });

  it("says both causes of dhcp.role.lagging when a change waited and the fence named a scope", () => {
    const params = { node: "1", behind_secs: "75", scopes: "192.0.2.0/24" };
    const both = finding({ kind: "health", source: "health", code: "dhcp.role.lagging", params });
    expect(findingEvidence(both).text).toBe(
      "The DHCP role on 1 decides on rows the store has left: the oldest change it has not applied waited 75 s, and the lease fence refused leases of the scopes 192.0.2.0/24 decided on an old row of each. Scopes changed since then lease nothing new. Read the log for the dhcp role's lines, then restart the service.",
    );
  });

  it("words a clock hold with the size of the jump and the end of its wait", () => {
    const params = { node: "ns1", reason: "jump", direction: "forward", jump_secs: "3600", until: "2026-10-14T13:00:00Z" };
    const jumped = finding({ kind: "health", source: "health", code: "sys.clock.jumped", params });
    expect(findingEvidence(jumped).text).toMatch(/^The clock of ns1 jumped forward by 1 hr\. Tenko trusts it again to judge what has expired by itself at .+, or at once when you confirm the clock\.$/);
    const held = finding({ kind: "health", source: "health", code: "sys.clock.held", params: { ...params, reason: "start_gap", jump_secs: "172800" } });
    expect(findingEvidence(held).text).toBe("ns1 was off for 2 days. Tenko trusts it again only when you confirm the clock. Check the host's time first.");
    const expiry = finding({ kind: "health", source: "health", code: "sys.clock.held", params: { ...params, reason: "start_gap", jump_secs: "172800", stage: "expiry" } });
    expect(findingEvidence(expiry).text).toBe("ns1 was off for 2 days. Tenko trusts it again to judge what has expired only when you confirm the clock. Check the host's time first.");
    const issuing = finding({ kind: "health", source: "health", code: "sys.clock.held", params: { ...params, stage: "issuing" } });
    expect(findingEvidence(issuing).text).toBe(
      "The clock of ns1 jumped forward by 1 hr. Tenko trusts it again to judge what has expired, but not to issue what other machines check until you confirm the clock. Check the host's time first.",
    );
  });

  it("words a takeover finding by its code and case, and one without a case by its code", () => {
    const evidence = "dhcp1: push 2026-10-09T12:00:00Z seq 2, bindings not read";
    const window = finding({
      kind: "health",
      source: "health",
      code: "migrate.takeover.both_silent",
      params: { case: "window", silent_since: "2026-10-09T12:00:00Z", deadline: "2026-10-09T12:10:00Z", evidence },
    });
    expect(findingEvidence(window).text).toBe(
      `Tenko does not serve the scope, and it is not proven that Windows answers it, since 2026-10-09T12:00:00Z: the takeover window is open and rolls back at 2026-10-09T12:10:00Z unless it is committed. Pushes: ${evidence}.`,
    );
    // No mirror left: the server sends the evidence "none"; the time is the commit's.
    const gone = finding({ kind: "health", source: "health", code: "migrate.takeover.both_silent", params: { case: "scope_off", silent_since: "2026-10-09T12:00:00Z", evidence: "none" } });
    expect(findingEvidence(gone).text).toMatch(/^Tenko does not serve the scope, and it is not proven that Windows answers it/);
    expect(findingEvidence(gone).text).toContain("after the takeover committed at 2026-10-09T12:00:00Z");
    expect(findingEvidence(gone).text).toMatch(/ none\.$/);
    // One text whether a mirror is left or not: a finding groups scopes, so it names no act.
    const text = (rest: string) =>
      `Tenko does not serve the scope, or cannot read whether it does, and it is not proven that Windows answers it, after the takeover committed at 2026-10-09T12:00:00Z: a revert failed or was canceled. The takeover script's README says what to do in each state ("Going back by hand"); the revert of a committed takeover is sent only when Windows serves every scope of its window. Pushes: ${rest}.`;
    const failed = finding({ kind: "health", source: "health", code: "migrate.takeover.both_silent", params: { case: "revert_failed", silent_since: "2026-10-09T12:00:00Z", mirrors: "dhcp1 (0a792b05)", evidence } });
    expect(findingEvidence(failed).text).toBe(text(evidence));
    const stranded = finding({ kind: "health", source: "health", code: "migrate.takeover.both_silent", params: { case: "revert_failed", silent_since: "2026-10-09T12:00:00Z", evidence: "none" } });
    expect(findingEvidence(stranded).text).toBe(text("none"));
    const behind = finding({ kind: "health", source: "health", code: "migrate.takeover.both_silent", params: { case: "behind", silent_since: "2026-10-09T11:00:00Z", evidence } });
    expect(findingEvidence(behind).text).toMatch(
      /^Tenko's DHCP role has not loaded the scope's latest change, so it is not known whether Tenko serves the scope, and it is not proven that Windows answers it/,
    );
    expect(findingEvidence(behind).text).not.toContain("2026-10-09T11:00:00Z");
    expect(findingEvidence(behind).text).toContain(evidence);
    const answer = finding({ kind: "health", source: "health", code: "migrate.mirror.scope_active", params: { case: "two_answer", mirrors: "dhcp1 (0a792b05)", evidence } });
    expect(findingEvidence(answer).text).toMatch(/^Tenko serves the scope and the Windows servers dhcp1 \(0a792b05\) have an interface of it bound/);
    const older = finding({ kind: "health", source: "health", code: "migrate.mirror.scope_active", params: { mirrors: "dhcp1 (0a792b05)" } });
    expect(findingEvidence(older).text).toBe("A Windows server answers or may answer a scope Tenko took over: dhcp1 (0a792b05).");
    const stopped = finding({ kind: "health", source: "health", code: "migrate.takeover.not_stopped", params: { mirrors: "dhcp1 (0a792b05)", evidence } });
    expect(findingEvidence(stopped).text).toMatch(/^The Windows servers dhcp1 \(0a792b05\) pushed more than 600 s after the commit/);
    const newer = finding({ kind: "health", source: "health", code: "migrate.takeover.both_silent", params: { case: "unheard_of" } });
    expect(findingEvidence(newer).text).toBe("the server's one-line summary");
  });

  it("says in both languages that the takeover findings could not be read", async () => {
    const unread = finding({ kind: "health", source: "health", code: "migrate.findings.unread" });
    expect(findingEvidence(unread).text).toBe(
      "Tenko could not read its findings about the mirrored Windows servers and the takeovers. Alarms may be missing here. The node's log says why.",
    );
    await setLocale("sv");
    expect(findingEvidence(unread).text).toBe(
      "Tenko kunde inte läsa sina fynd om de speglade Windows-servrarna och övertagandena. Larm kan saknas här. Nodens logg säger varför.",
    );
  });

  it("says in both languages that not everything the findings come from could be read", async () => {
    const marker = finding({ kind: "health", source: "health", code: "sys.store.codec", severity: "act", area: "nodes", subject: { kind: "node", label: "sys.store.codec" } });
    const english = "Tenko could not read everything its findings come from. Findings may be missing or out of date here. The node's log says why.";
    expect(findingEvidence(marker)).toEqual({ text: english, mono: false });
    await setLocale("sv");
    const swedish = findingEvidence(marker).text;
    expect(swedish).toContain("Tenko");
    expect([english, marker.summary]).not.toContain(swedish);
  });

  it("falls back to the summary for a health code the page has no words for", () => {
    const unknown = finding({ kind: "health", source: "health", code: "sys.unheard.of", params: { detail: "x" } });
    expect(findingEvidence(unknown)).toEqual({ text: "the server's one-line summary", mono: false });
  });

  it("gives the summary for any other kind", () => {
    expect(findingEvidence(finding({ kind: "ghost" }))).toEqual({ text: "the server's one-line summary", mono: false });
  });
});

describe("findingAction", () => {
  it("resolves a conflict of a proposal in the discovery view of that proposal", () => {
    const action = findingAction(finding({ kind: "conflict", action: "resolve", source: "proposal", evidence: { id: "p-17", path: "/proposals/p-17" } }));
    expect(action).toEqual({ label: "Resolve conflict", href: "/discovery/p-17" });
    expect(action?.href).toBe(paths.proposal("p-17"));
  });

  it("resolves a conflict of the reconciliation view in the reconciliation view", () => {
    const action = findingAction(finding({ kind: "conflict", action: "resolve", source: "reconcile", evidence: { id: "r-1", path: "/reconcile/r-1" } }));
    expect(action?.href).toBe("/ipam/reconcile");
  });

  it("opens the manual step of a job in the job's page", () => {
    const action = findingAction(finding({ kind: "job_waiting", action: "open_manual_step", source: "job", evidence: { id: "job-9", path: "/jobs/job-9" } }));
    expect(action?.href).toBe("/jobs/job-9");
    expect(action?.href).toBe(paths.job("job-9"));
  });

  it("opens the prefix of an alarm at its path, with the VRF when there is one", () => {
    const subject = { kind: "prefix" as const, label: "198.51.100.0/24", cidr: "198.51.100.0/24" };
    const plain = findingAction(finding({ kind: "utilization", action: "open_prefix", source: "alarm", subject }));
    expect(plain?.href).toBe(paths.prefix("198.51.100.0/24"));
    const inVrf = findingAction(finding({ kind: "utilization", action: "open_prefix", source: "alarm", subject: { ...subject, vrf: "vrf-lab" } }));
    expect(inVrf?.href).toBe(paths.prefix("198.51.100.0/24", "vrf-lab"));
  });

  it("opens the address space for an alarm whose subject has no network", () => {
    const action = findingAction(finding({ kind: "utilization", action: "open_prefix", source: "alarm", subject: { kind: "prefix", label: "x" } }));
    expect(action?.href).toBe(paths.ipam());
  });

  it("reviews an adopt, a decision, a record deletion and a PTR fix in the proposal", () => {
    for (const kind of ["adopt", "decide", "delete_record", "fix_ptr"] as const) {
      const action = findingAction(finding({ kind: "unknown_device", action: kind, evidence: { id: "p-3", path: "/proposals/p-3" } }));
      expect(action).toEqual({ label: "Review", href: "/discovery/p-3" });
    }
  });

  it("opens the host of a host subject, and the proposal for any other subject", () => {
    const host = findingAction(finding({ kind: "intent_differs", action: "open_host", subject: { kind: "host", label: "printer.example.test" } }));
    expect(host?.href).toBe(paths.host("printer.example.test"));
    const other = findingAction(finding({ kind: "intent_differs", action: "open_host", evidence: { id: "p-4", path: "/proposals/p-4" } }));
    expect(other?.href).toBe("/discovery/p-4");
  });

  it("words decommissioning differently from opening a host", () => {
    const subject = { kind: "host" as const, label: "printer.example.test" };
    const open = findingAction(finding({ kind: "ghost", action: "open_host", subject }));
    const decommission = findingAction(finding({ kind: "ghost", action: "decommission", subject }));
    expect(decommission?.href).toBe(open?.href);
    expect(decommission?.label).not.toBe(open?.label);
  });

  it("opens the page of the area of a health condition", () => {
    const status = (area: Finding["area"]) => findingAction(finding({ kind: "health", source: "health", action: "open_status", area }));
    expect(status("nodes")?.href).toBe("/nodes");
    expect(status("connectors")?.href).toBe("/connectors");
    expect(status("dns")?.href).toBe("/dns");
    expect(status("dhcp")?.href).toBe("/dhcp");
    expect(status("ipam")?.href).toBe("/ipam");
    expect(status("settings")?.href).toBe("/settings");
    expect(status("jobs")?.href).toBe("/settings");
  });

  it("confirms the clock of the node of both clock codes", () => {
    for (const code of ["sys.clock.jumped", "sys.clock.held"]) {
      const action = findingAction(finding({ kind: "health", source: "health", code, action: "confirm_clock", params: { node: "ns1", node_id: "7" } }));
      expect(action).toEqual({ label: "Confirm the clock", clock: { node: "ns1", id: "7" } });
    }
  });

  it("gives no action for a finding that names none", () => {
    expect(findingAction(finding({ kind: "scan_artifact", action: "none" }))).toBeNull();
  });
});
