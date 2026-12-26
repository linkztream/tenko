// The DNSSEC tab of the zone page (WP6.3): signing switched on through the zone's policy, the
// DS records for the parent with the copy button, the keys with their states, the rollover with
// its job, the gating of the controls, signing switched off, and the notice of a server
// without the DNS service.
import { fireEvent, render, screen, waitFor, within } from "@solidjs/testing-library";
import { createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { api } from "../../api/client";
import { EventStream, events } from "../../api/events";
import { db, subscribeEvents } from "../../api/mock/db";
import { DNS_IDS } from "../../api/mock/dns-model";
import { dnssecState, dnsState } from "../../api/mock/routes-dns";
import type { JobDetail } from "../../api/types";
import { axeViolations } from "../../app/testing/axe";
import { renderRoute } from "../../app/testing/render";
import { bridgeMockEvents } from "../../audit/testkit";
import { signInAlex } from "../../auth/account/testkit";
import { signInWithRoles } from "../../auth/scope-testkit";
import { setSessionForTest } from "../../auth/session";
import { Toasts } from "../../components/toast";
import { setLocale } from "../../i18n";
import { dnsNotBuilt } from "../testkit";
import ZonePage from "../ZonePage";
import { dsLines, savePolicy, startRollover } from "./api";
import { ParentConfirm } from "./DnssecTab";

const ZONE = DNS_IDS.zone.example;
/** The toast that tells why the dialog closed without sending. */
const CHANGED = "The task changed before you confirmed. Look at the job again.";

beforeEach(async () => {
  await signInAlex();
});

afterEach(async () => {
  setSessionForTest(null);
  await setLocale("en");
  vi.restoreAllMocks();
});

function open() {
  return renderRoute(ZonePage, { url: `/dns/zones/${ZONE}/dnssec`, path: "/dns/zones/:id/:tab?", routes: { "/dns": () => <div data-testid="zones-page" /> } });
}

async function enable(options: { csk?: boolean; nsec3?: boolean } = {}) {
  const tab = await screen.findByTestId("dnssec-tab");
  await waitFor(() => expect(within(tab).getByTestId("dnssec-mode").textContent).toBe("Not signed"));
  fireEvent.click(screen.getByTestId("dnssec-mode-online"));
  if (options.nsec3) fireEvent.click(screen.getByTestId("dnssec-nsec3"));
  if (options.csk) fireEvent.click(screen.getByTestId("dnssec-csk"));
  fireEvent.click(screen.getByTestId("dnssec-save"));
  await waitFor(() => expect(screen.getByTestId("dnssec-mode").textContent).toBe("Signed by Tenko"));
}

const zone = () => dnsState().zones.find((z) => z.id === ZONE);

/** A KSK rollover of the zone, signed online first, whose job waits at its parent step, as loaded. */
async function waitingKskRollover(): Promise<JobDetail> {
  const stored = await api.get("/api/v1/dns/zones/{id}", { path: { id: ZONE } });
  if (stored.dnssec?.mode !== "online") await savePolicy(stored, { mode: "online" });
  const { job_id } = await startRollover(ZONE, "ksk");
  const detail = await api.get("/api/v1/jobs/{id}", { path: { id: job_id } });
  expect(detail.job.state).toBe("waiting");
  return detail;
}

/** The tab's confirmation of the parent step over a loaded job the test changes, with the toasts. */
function confirmPart(loaded: JobDetail) {
  const [job, setJob] = createSignal<JobDetail | null>(loaded);
  render(() => (
    <>
      <ParentConfirm job={job()} onDone={() => undefined} />
      <Toasts />
    </>
  ));
  return { job, setJob };
}

/**
 * Delivers the mock API's events to the views as production does: the tab's stream is a real
 * EventStream over a stand-in EventSource that carries each event with its revision, so a view
 * gets only the events after the revision it read at. Stopped when the test ends.
 */
function streamMockEvents() {
  let listeners = new Map<string, ((event: Event) => void)[]>();
  class Source {
    onopen: ((event: Event) => void) | null = null;
    onerror: ((event: Event) => void) | null = null;
    constructor() {
      listeners = new Map();
    }
    addEventListener(type: string, fn: (event: Event) => void) {
      listeners.set(type, [...(listeners.get(type) ?? []), fn]);
    }
    close() {
      return undefined;
    }
  }
  const stream = new EventStream({ createEventSource: () => new Source() as unknown as EventSource, sessionActs: () => Promise.resolve(true) });
  vi.spyOn(events, "subscribe").mockImplementation((topic, handler, since) => stream.subscribe(topic, handler, since));
  vi.spyOn(events, "onReset").mockImplementation((topic, handler) => stream.onReset(topic, handler));
  vi.spyOn(events, "resumeFrom").mockImplementation((revision) => stream.resumeFrom(revision));
  stream.start();
  const stop = subscribeEvents((mock) => {
    const event = new MessageEvent(mock.topic, { data: JSON.stringify(mock.data), lastEventId: mock.id === null ? "" : String(mock.id) });
    for (const fn of listeners.get(mock.topic) ?? []) fn(event);
  });
  onTestFinished(() => {
    stop();
    stream.stop();
  });
}

describe("the DNSSEC tab", () => {
  it("shows an unsigned zone and signs it through the policy", async () => {
    const view = open();
    await enable();
    expect(zone()?.dnssec?.mode).toBe("online");
    const keys = await screen.findAllByTestId("dnssec-key");
    expect(keys.map((k) => k.dataset.key?.split("-")[0])).toEqual(["ksk", "zsk"]);
    expect(keys.every((k) => k.dataset.state === "active")).toBe(true);
    const lines = screen.getByTestId("dnssec-ds-lines").textContent ?? "";
    expect(lines).toMatch(/^example\.test\. IN DS \d+ 13 2 [0-9A-F]{64}$/);
    expect(screen.getByTestId("dnssec-signed-serial").textContent).not.toBe("–");
    expect(await axeViolations(view.container)).toEqual([]);
  });

  it("copies the DS records for the parent", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    open();
    await enable();
    fireEvent.click(await screen.findByTestId("dnssec-ds-copy"));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(writeText.mock.calls[0]?.[0]).toBe(screen.getByTestId("dnssec-ds-lines").textContent);
  });

  it("signs with one combined key and NSEC3 when asked", async () => {
    open();
    await enable({ csk: true, nsec3: true });
    expect(zone()?.dnssec?.csk).toBe(true);
    expect(zone()?.dnssec?.denial).toEqual({ kind: "nsec3", iterations: 0, salt: "" });
    const keys = await screen.findAllByTestId("dnssec-key");
    expect(keys.map((k) => k.dataset.key?.split("-")[0])).toEqual(["csk"]);
    expect(screen.getByTestId("dnssec-roll-csk")).toBeTruthy();
    expect(screen.queryByTestId("dnssec-roll-zsk")).toBeNull();
  });

  it("starts a ZSK rollover and shows the new key", async () => {
    open();
    await enable();
    const before = (await screen.findAllByTestId("dnssec-key")).find((k) => k.dataset.key?.startsWith("zsk"))?.dataset.key;
    fireEvent.click(screen.getByTestId("dnssec-roll-zsk"));
    await waitFor(() => {
      const zsk = screen.getAllByTestId("dnssec-key").filter((k) => k.dataset.key?.startsWith("zsk"));
      expect(zsk).toHaveLength(1);
      expect(zsk[0]?.dataset.key).not.toBe(before);
    });
    const entry = dnssecState().get(ZONE);
    expect(entry?.keys.filter((k) => k.state === "removed").map((k) => `zsk-${k.key_tag}`)).toEqual([before]);
  });

  it("shows the running rollover with its job", async () => {
    open();
    await enable();
    const entry = dnssecState().get(ZONE);
    if (entry) entry.rollover_job = "0192a000-0000-7000-8000-000000000001";
    fireEvent.click(screen.getByTestId("zone-tab-records"));
    fireEvent.click(await screen.findByTestId("zone-tab-dnssec"));
    const link = await screen.findByTestId("dnssec-rollover-job");
    expect(link.getAttribute("href")).toBe("/jobs/0192a000-0000-7000-8000-000000000001");
    expect(screen.queryByTestId("dnssec-roll-zsk")).toBeNull();
  });

  it("waits for the DS at the parent in a KSK rollover until an administrator confirms it", async () => {
    open();
    await enable();
    fireEvent.click(screen.getByTestId("dnssec-roll-ksk"));
    const confirm = await screen.findByTestId("dnssec-parent-confirm");
    expect(screen.getByTestId("dnssec-parent").dataset.waits).toBe("confirm");
    expect(screen.getByTestId("dnssec-parent").textContent).toContain(
      "then confirm when the parent has served them for at least the TTL of the old DS records.",
    );
    const job = dnssecState().get(ZONE)?.rollover_job;
    expect(job).toBeTruthy();
    fireEvent.input(screen.getByTestId("dnssec-parent-note"), { target: { value: "DS at the registrar" } });
    fireEvent.click(confirm);
    // Asked once more: nothing is sent before the second yes.
    const dialog = await screen.findByTestId("dialog-parent-ds");
    expect(dialog.textContent).toContain("Tenko has not checked the parent zone: it takes your word.");
    expect(dialog.textContent).toContain(
      "If the parent has not served the new DS records for at least the TTL of the old DS records, resolvers that validate can reject the zone as bogus",
    );
    expect(dnssecState().get(ZONE)?.rollover_job).toBe(job);
    fireEvent.click(within(dialog).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("dnssec-parent")).toBeNull());
    expect(dnssecState().get(ZONE)?.rollover_job).toBeNull();
    const detail = await api.get("/api/v1/jobs/{id}", { path: { id: job ?? "" } });
    expect(detail.transitions.some((row) => row.note === "DS at the registrar")).toBe(true);
  });

  it("confirms through the jobs route the job and the step it showed when the dialog opened", async () => {
    open();
    await enable();
    fireEvent.click(screen.getByTestId("dnssec-roll-ksk"));
    fireEvent.click(await screen.findByTestId("dnssec-parent-confirm"));
    const dialog = await screen.findByTestId("dialog-parent-ds");
    const job = dnssecState().get(ZONE)?.rollover_job ?? "";
    const post = vi.spyOn(api, "post");
    fireEvent.click(within(dialog).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("dnssec-parent")).toBeNull());
    // Publish, wait, parent: the parent step is the third.
    expect(post.mock.calls.map(([path, init]) => [path, (init as { path?: unknown }).path])).toEqual([
      ["/api/v1/jobs/{id}/steps/{index}/complete", { id: job, index: 2 }],
    ]);
  });

  it("reloads on a stream event and sends nothing when the shown rollover was canceled elsewhere", async () => {
    streamMockEvents();
    open();
    await enable();
    fireEvent.click(screen.getByTestId("dnssec-roll-ksk"));
    fireEvent.click(await screen.findByTestId("dnssec-parent-confirm"));
    const dialog = await screen.findByTestId("dialog-parent-ds");
    const job = dnssecState().get(ZONE)?.rollover_job ?? "";
    // Someone else cancels the rollover: the tab learns of it only from the `jobs` event.
    await api.post("/api/v1/jobs/{id}/cancel", { path: { id: job } });
    await waitFor(() => expect(screen.getByTestId("dnssec-parent").dataset.waits).toBe("undo"));
    const post = vi.spyOn(api, "post");
    fireEvent.click(within(dialog).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("dialog-parent-ds")).toBeNull());
    expect(post).not.toHaveBeenCalled();
    expect((await api.get("/api/v1/jobs/{id}", { path: { id: job } })).job.state).toBe("rolling_back");
  });

  it("sends nothing when the loaded job is another rollover by the time the person confirms", async () => {
    const first = await waitingKskRollover();
    const { job, setJob } = confirmPart(first);
    fireEvent.click(await screen.findByTestId("dnssec-parent-confirm"));
    const dialog = await screen.findByTestId("dialog-parent-ds");
    // The zone no longer names the first job and a second rollover waits at its parent: the tab loads it.
    const entry = dnssecState().get(ZONE);
    if (entry) entry.rollover_job = null;
    const second = await waitingKskRollover();
    setJob(second);
    expect(screen.getByTestId("dnssec-parent").dataset.waits).toBe("confirm");
    const post = vi.spyOn(api, "post");
    fireEvent.click(within(dialog).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("dialog-parent-ds")).toBeNull());
    expect(post).not.toHaveBeenCalled();
    expect(await screen.findByText(CHANGED)).toBeTruthy();
    for (const detail of [first, job()]) {
      expect((await api.get("/api/v1/jobs/{id}", { path: { id: detail?.job.id ?? "" } })).job.state).toBe("waiting");
    }
  });

  it("closes the dialog and sends nothing when the loaded job's parent step is done", async () => {
    const shown = await waitingKskRollover();
    const { setJob } = confirmPart(shown);
    fireEvent.click(await screen.findByTestId("dnssec-parent-confirm"));
    await screen.findByTestId("dialog-parent-ds");
    // Someone else confirms the step; the tab loads the job with the step done.
    await api.post("/api/v1/jobs/{id}/steps/{index}/complete", { path: { id: shown.job.id, index: 2 } });
    const post = vi.spyOn(api, "post");
    const done = await api.get("/api/v1/jobs/{id}", { path: { id: shown.job.id } });
    expect(done.job.steps[2]?.state.state).toBe("done");
    setJob(done);
    await waitFor(() => expect(screen.queryByTestId("dialog-parent-ds")).toBeNull());
    expect(post).not.toHaveBeenCalled();
  });

  it("does not reopen a dialog whose task went away when another task comes", async () => {
    const first = await waitingKskRollover();
    const { setJob } = confirmPart(first);
    fireEvent.click(await screen.findByTestId("dnssec-parent-confirm"));
    await screen.findByTestId("dialog-parent-ds");
    // The zone no longer names the job; later a second rollover waits at its parent.
    setJob(null);
    await waitFor(() => expect(screen.queryByTestId("dialog-parent-ds")).toBeNull());
    const entry = dnssecState().get(ZONE);
    if (entry) entry.rollover_job = null;
    setJob(await waitingKskRollover());
    await screen.findByTestId("dnssec-parent-confirm");
    expect(screen.queryByTestId("dialog-parent-ds")).toBeNull();
  });

  it("sends nothing when the loaded rollover rolls back by the time the person confirms", async () => {
    const shown = await waitingKskRollover();
    const { setJob } = confirmPart(shown);
    fireEvent.click(await screen.findByTestId("dnssec-parent-confirm"));
    const dialog = await screen.findByTestId("dialog-parent-ds");
    await api.post("/api/v1/jobs/{id}/cancel", { path: { id: shown.job.id } });
    setJob(await api.get("/api/v1/jobs/{id}", { path: { id: shown.job.id } }));
    expect(screen.getByTestId("dnssec-parent").dataset.waits).toBe("undo");
    // The open question stays the one the person was asked.
    expect(dialog.textContent).toContain("Does the parent zone serve the new DS?");
    const post = vi.spyOn(api, "post");
    fireEvent.click(within(dialog).getByTestId("confirm-ok"));
    await waitFor(() => expect(screen.queryByTestId("dialog-parent-ds")).toBeNull());
    expect(post).not.toHaveBeenCalled();
    expect(await screen.findByText(CHANGED)).toBeTruthy();
    expect((await api.get("/api/v1/jobs/{id}", { path: { id: shown.job.id } })).job.state).toBe("rolling_back");
  });

  it("shows an operator why the signing and the confirmation are not theirs", async () => {
    open();
    await enable();
    fireEvent.click(screen.getByTestId("dnssec-roll-ksk"));
    await screen.findByTestId("dnssec-parent-confirm");
    // The same person loses the administrator role; the rollover stays.
    const alex = db.users.find((u) => u.name === "alex");
    if (alex) alex.roles = ["operator"];
    setSessionForTest(await api.get("/api/v1/auth/session"));
    await waitFor(() => expect((screen.getByTestId("dnssec-parent-confirm") as HTMLButtonElement).disabled).toBe(true));
    expect(screen.getByTestId("dnssec-parent-no-right").textContent).toBe(
      "Only a person with the right to manage DNS keys, such as an administrator, can confirm this step.",
    );
    expect(screen.queryByTestId("dnssec-save")).toBeNull();
    expect((screen.getByTestId("dnssec-mode-off") as HTMLInputElement).closest("fieldset")?.disabled).toBe(true);
    expect(screen.getByTestId("dnssec-policy-no-right").textContent).toBe("Changing the signing needs the right to manage DNS keys, which administrators have.");
  });

  it("unsigns the zone and keeps the keys retired", async () => {
    open();
    await enable();
    fireEvent.click(screen.getByTestId("dnssec-mode-off"));
    fireEvent.click(screen.getByTestId("dnssec-save"));
    await waitFor(() => expect(screen.getByTestId("dnssec-mode").textContent).toBe("Not signed"));
    expect(screen.queryByTestId("dnssec-ds")).toBeNull();
    const keys = await screen.findAllByTestId("dnssec-key");
    expect(keys.every((k) => k.dataset.state === "retired")).toBe(true);
  });

  it("does not write back the policy that another administrator changed under the open tab", async () => {
    onTestFinished(bridgeMockEvents());
    const view = open();
    await waitFor(() => expect(screen.getByTestId("dnssec-mode").textContent).toBe("Not signed"));
    const stored = await api.get("/api/v1/dns/zones/{id}", { path: { id: ZONE } });
    await savePolicy(stored, { mode: "online" });
    await waitFor(() => expect(screen.getByTestId("dnssec-mode").textContent).toBe("Signed by Tenko"));
    const mode = (name: string) => screen.getByTestId(`dnssec-mode-${name}`) as HTMLInputElement;
    expect(mode("off").checked).toBe(true);
    fireEvent.click(screen.getByTestId("dnssec-save"));
    const refused = await screen.findByTestId("error-notice");
    expect(refused.dataset.code).toBe("sys.store.precondition_failed");
    expect(refused.textContent).toContain("Someone else changed this in the meantime. Reload and try again.");
    expect(zone()?.dnssec?.mode).toBe("online");

    // What the message says works: the page loaded again shows the policy as it is, and saves.
    view.unmount();
    open();
    await waitFor(() => expect(mode("online").checked).toBe(true));
    fireEvent.click(mode("off"));
    fireEvent.click(screen.getByTestId("dnssec-save"));
    await waitFor(() => expect(zone()?.dnssec?.mode).toBe("off"));
    // The form goes on from its own save, once that is answered.
    await waitFor(() => expect((screen.getByTestId("dnssec-save") as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(mode("online"));
    fireEvent.click(screen.getByTestId("dnssec-save"));
    await waitFor(() => expect(zone()?.dnssec?.mode).toBe("online"));
  });

  it("lets a viewer read the state and offers no controls", async () => {
    await signInWithRoles(["viewer"]);
    open();
    const tab = await screen.findByTestId("dnssec-tab");
    await waitFor(() => expect(within(tab).getByTestId("dnssec-mode").textContent).toBe("Not signed"));
    expect(screen.queryByTestId("dnssec-save")).toBeNull();
    expect((screen.getByTestId("dnssec-mode-online") as HTMLInputElement).closest("fieldset")?.disabled).toBe(true);
  });

  it("speaks Swedish", async () => {
    await setLocale("sv");
    open();
    const tab = await screen.findByTestId("dnssec-tab");
    await waitFor(() => expect(within(tab).getByTestId("dnssec-mode").textContent).toBe("Osignerad"));
    expect(screen.getByTestId("zone-tab-dnssec").textContent).toBe("DNSSEC");
  });

  it("shows the notice of a server without the DNS service", async () => {
    dnsNotBuilt();
    open();
    expect(await screen.findByTestId("dns-not-built")).toBeTruthy();
  });
});

describe("the DS lines", () => {
  it("are the parent's presentation form in upper-case hexadecimal", () => {
    expect(
      dsLines("example.test", {
        ds: [{ type: "DS", key_tag: 2371, algorithm: 13, digest_type: 2, digest: "ab01" }, { type: "A", address: "192.0.2.1" }],
      }),
    ).toEqual(["example.test. IN DS 2371 13 2 AB01"]);
  });
});
