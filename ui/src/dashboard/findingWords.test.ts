import { afterEach, describe, expect, it, vi } from "vitest";
import { paths } from "../app/paths";
import { formatDateTime, setLocale } from "../i18n";
import { STOPPED_AT, stopFinding } from "../nodes/testkit";
import { findingAction, findingEvidence, findingGlyph, findingKindWord, findingSubject, humanDuration, type Finding, type FindingKind } from "./findingWords";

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
      "Free space outside Tenko's store: the system journal, backups (have Tenko's service account move them to another disk), and copies under upgrade-backups/ of versions you will not go back to (have it delete them). Never delete anything under store/. The commands are in docs/cluster.md, section 12.12.";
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

  it("says in words what the readiness probe of DHCP says with a code", () => {
    const words = (code: string) => findingEvidence(finding({ kind: "health", source: "health", code, params: { node: "1" } })).text;
    expect(words("dhcp.role.worker_ended")).toBe("A part of the DHCP role on 1 has stopped. Restart the service.");
    expect(words("dhcp.role.scope_unreachable")).toBe(
      "Node 1 has active scopes, but no listed relay agent and no direct listener reaches any of them. List the relay agent and its links, or add a direct listener.",
    );
  });

  it("says who can start a role that is stopped on its machine, and what the DHCP role then serves", async () => {
    const words = (...roles: string[]) => findingEvidence(finding({ kind: "health", source: "health", ...stopFinding(roles) })).text;
    const who = (roles: string, command: string) =>
      `The administrator of this machine stopped the role(s) ${roles} (last changed ${formatDateTime(STOPPED_AT)}). Nothing the controllers store or send lifts the stop; only the administrator of the machine can, there, with ${command} (on Windows in an elevated PowerShell).`;
    const scopes = "If the node has the DHCP role, every active DHCP scope then serves clients again: before that, untick Serve clients on the Settings tab of each scope that must not.";
    // The command is the server's: it alone knows the machine's own form.
    const [dns, dhcp] = ["sudo /usr/local/sbin/tenko dns start", "sudo /usr/local/sbin/tenko dhcp start"];
    expect(words("dns")).toBe(who("dns", dns));
    expect(words("dhcp")).toBe(`${who("dhcp", dhcp)} ${scopes}`);
    expect(words("dns", "dhcp")).toBe(`${who("dns,dhcp", `${dns}; ${dhcp}`)} ${scopes}`);
    await setLocale("sv");
    expect(words("dhcp")).toContain("Om noden har DHCP-rollen betjänar varje aktivt DHCP-omfång då klienter igen.");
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

  it("leads from names without an owner to the dialog of their zone that makes them static", () => {
    const params = { zone: "corp.example.test", zone_id: "z1", count: "8" };
    const open = finding({ kind: "health", source: "health", area: "dns", action: "open_status", code: "dns.zone.unclaimed", params });
    expect(findingAction(open)).toEqual({ label: "Make names static", href: "/dns/zones/z1?act=make-static" });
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

describe("humanDuration", () => {
  it("names durations as people say them", () => {
    expect(humanDuration(40)).toBe("40 s");
    expect(humanDuration(5 * 60 + 9)).toBe("5 min");
    expect(humanDuration(17 * 3600 + 17 * 60)).toBe("17 h 17 min");
    expect(humanDuration(3 * 86400 + 4 * 3600 + 59)).toBe("3 d 4 h");
  });
});

// The finding of a held clock, as crates/tenko/src/serve/clock/tests/rows.rs tells the same
// stories: the parameters of the server, and the words of the page.
describe("a held clock", () => {
  type Told = { cause: string; reason?: string; direction?: string; jump_secs: string; stage: string; until?: string };

  const clockFinding = (told: Partial<Told>) =>
    finding({
      kind: "health",
      source: "health",
      code: told.until ? "sys.clock.jumped" : "sys.clock.held",
      params: { node: "n1", node_id: "7", reason: "jump", direction: "forward", ...told },
    });
  const moment = (iso: string, locale: string, timeZone = "UTC") => new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone }).format(new Date(iso));

  const en = {
    moved: (way: string, size: string) => `The clock of n1 moved ${way} by ${size} against the time n1 has run.`,
    general: "The clock of n1 has not always agreed with the time n1 has run. A time when n1 was stopped, or ran without saving its state, counts as a difference.",
    end: (until: string, all: boolean) =>
      ` Tenko trusts it again to judge what has expired by itself once it shows ${until} in your time zone, or at once when you confirm the clock.${
        all ? " Until you confirm the clock, Tenko creates no API token and accepts no approval of a takeover script." : ""
      }`,
    issuing: " Tenko trusts it again to judge what has expired, but creates no API token and accepts no approval of a takeover script until you confirm the clock. Check the host's time first.",
    expiry: " Tenko trusts it again to judge what has expired only when you confirm the clock. Check the host's time first.",
    all: " Tenko trusts it again only when you confirm the clock. Check the host's time first.",
    unreadable: "n1 could not read its saved clock state. It does not trust its clock until a person has checked the host's time and confirmed it.",
  };
  const sv: typeof en = {
    moved: (way, size) => `Klockan på n1 flyttades ${way} med ${size} jämfört med den tid som n1 har varit igång.`,
    general: "Klockan på n1 har inte hela tiden stämt med den tid som n1 har varit igång. Tid då n1 var stoppad, eller var igång utan att spara sitt tillstånd, räknas som en skillnad.",
    end: (until, all) =>
      ` När klockan visar ${until} i din tidszon litar Tenko av sig själv på den igen för att avgöra vad som har gått ut, eller direkt när du bekräftar klockan.${
        all ? " Tills du bekräftar klockan skapar Tenko inget API-token och godtar inget godkännande av ett övertagandeskript." : ""
      }`,
    issuing: " Tenko litar på den igen för att avgöra vad som har gått ut, men skapar inget API-token och godtar inget godkännande av ett övertagandeskript förrän du bekräftar klockan. Kontrollera värdens tid först.",
    expiry: " Tenko litar på den igen för att avgöra vad som har gått ut först när du bekräftar klockan. Kontrollera värdens tid först.",
    all: " Tenko litar på den igen först när du bekräftar klockan. Kontrollera värdens tid först.",
    unreadable: "n1 kunde inte läsa sitt sparade klocktillstånd. Den litar inte på sin klocka förrän en person har kontrollerat värdens tid och bekräftat den.",
  };

  // Of the sixteen stories "off 14 h" and "v0.0.13 off 14 h, the new version" raise no finding.
  const stories: [name: string, told: Told, forward: [en: string, sv: string], size?: string][] = [
    ["+1 h", { cause: "stepped", jump_secs: "3600", stage: "all", until: "2023-11-15T00:14:21Z" }, ["forward", "framåt"], "1 h 0 min"],
    ["+10 h, 1 min, -4 h", { cause: "stepped", jump_secs: "21600", stage: "all", until: "2023-11-15T14:14:21Z" }, ["forward", "framåt"], "6 h 0 min"],
    ["+25 h, 1 s, -25 h", { cause: "general", jump_secs: "0", stage: "all" }, ["", ""]],
    ["+25 h and back, 10 min, a confirm, a crash before the next look", { cause: "general", jump_secs: "2", stage: "all" }, ["", ""]],
    ["+10 h, 10 min, a restart of 2 s, set right", { cause: "general", jump_secs: "2", stage: "all", until: "2023-11-15T08:14:25Z" }, ["", ""]],
    ["+10 h waited out", { cause: "general", jump_secs: "36000", stage: "issuing" }, ["", ""]],
    ["-1 h, 30 min, +1 h", { cause: "general", jump_secs: "0", stage: "expiry", until: "2023-11-14T23:44:22Z" }, ["", ""]],
    ["+3 h waited out, -4 h, 10 min, +1 h", { cause: "stepped", direction: "back", jump_secs: "10800", stage: "expiry", until: "2023-11-15T02:25:23Z" }, ["back", "bakåt"], "3 h 0 min"],
    ["off 14 h, 1 h, -3 h", { cause: "general", reason: "start_gap", jump_secs: "39600", stage: "all", until: "2023-11-15T23:14:20Z" }, ["", ""]],
    ["off 30 h", { cause: "general", reason: "start_gap", jump_secs: "108000", stage: "expiry" }, ["", ""]],
    ["the clock right, the disk full for 24 h 1 min, a restart", { cause: "general", reason: "start_gap", jump_secs: "86521", stage: "expiry" }, ["", ""]],
    ["off 23 h 50 min, then a crash every 9 s", { cause: "general", reason: "start_gap", jump_secs: "86403", stage: "expiry" }, ["", ""]],
    ["asleep for 3 h, the clock right", { cause: "stepped", jump_secs: "10800", stage: "all", until: "2023-11-15T04:14:21Z" }, ["forward", "framåt"], "3 h 0 min"],
    ["the file cannot be read", { cause: "general", reason: "unreadable", jump_secs: "0", stage: "all" }, ["", ""]],
  ];

  it.each(stories)("says in English and in Swedish what is held and what ends it: %s", async (_name, told, way, size) => {
    for (const [locale, words, direction] of [
      ["en", en, way[0]],
      ["sv", sv, way[1]],
    ] as const) {
      await setLocale(locale);
      const what = size ? words.moved(direction, size) : words.general;
      const next = told.until ? words.end(moment(told.until, locale), told.stage === "all") : words[told.stage as "issuing" | "expiry" | "all"];
      expect(findingEvidence(clockFinding(told)).text).toBe(told.reason === "unreadable" ? words.unreadable : what + next);
    }
  });

  it("claims no size for a server that sends no cause", () => {
    expect(findingEvidence(clockFinding({ jump_secs: "3600", stage: "expiry" })).text).toBe(en.general + en.expiry);
  });

  it("writes the end of the wait in the time zone of the browser", async () => {
    const until = "2023-11-15T00:14:21Z";
    const there = moment(until, "en", "Etc/GMT+5");
    expect(there).toContain("Nov 14, 2023");
    // A browser five hours behind UTC, and the page read again in it: the formatters are kept.
    const Formatter = Intl.DateTimeFormat;
    class BehindUtc extends Formatter {
      constructor(locale?: string, options?: Intl.DateTimeFormatOptions) {
        super(locale, { timeZone: "Etc/GMT+5", ...options });
      }
    }
    vi.stubGlobal("Intl", Object.create(Intl, { DateTimeFormat: { value: BehindUtc } }));
    vi.resetModules();
    try {
      const page = await import("./findingWords");
      const text = page.findingEvidence(clockFinding({ cause: "general", jump_secs: "0", stage: "expiry", until })).text;
      expect(text).toBe(en.general + en.end(there, false));
    } finally {
      vi.unstubAllGlobals();
      vi.resetModules();
    }
  });
});
