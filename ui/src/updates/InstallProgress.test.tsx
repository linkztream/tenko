// The install progress when the job cannot be read: a lost connection before the switch, the
// server gone during the switch, an answer that is an error, and a server slower than the poll.
import { screen, within } from "@solidjs/testing-library";
import { delay, http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { events } from "../api/events";
import { server } from "../api/mock/node";
import { Problem } from "../api/mock/reply";
import type { JobDetail } from "../api/types";
import { renderRoute } from "../app/testing/render";
import { WAIT_LIMIT_MS } from "../app/testing/setup";
import { InstallProgress } from "./InstallProgress";
import { pageActions } from "./restart";

const JOB = "0b9d0c1e-0000-4000-8000-000000000001";
const KINDS = ["sys.update.fetch", "sys.update.verify", "sys.update.check", "sys.update.switch"] as const;
type StepWord = "pending" | "running" | "done";

/** The install job with the states of its four steps. */
function detail(state: JobDetail["job"]["state"], steps: readonly StepWord[]): JobDetail {
  const at = "2026-01-01T00:00:00Z";
  return {
    job: {
      id: JOB,
      created: { at, by: { kind: "user", id: "u1", session: "s1" } },
      spec: { kind: "sys.update", title: "jobs.title.update_install", timeout: 900, targets: [], steps: KINDS.map((kind) => ({ kind, params: "" })) },
      state,
      steps: KINDS.map((kind, index) => ({ kind, index, state: { state: steps[index] ?? "pending" } })),
    },
    revision: 1,
    transitions: [],
  } as unknown as JobDetail;
}

/** What the next reads of the job answer, in order; the last one repeats. */
type Answer = JobDetail | "network" | { status: number; code: string } | { slowMs: number | "infinite"; then: JobDetail };
let answers: Answer[] = [];
let reads = 0;
/** The signals of the reads, to see which were aborted. */
let signals: AbortSignal[] = [];

function answerJob(...next: Answer[]) {
  answers = next;
}

beforeEach(() => {
  vi.spyOn(pageActions, "reload").mockImplementation(() => undefined);
  reads = 0;
  signals = [];
  server.use(
    http.get("/api/v1/jobs/:id", async ({ request }) => {
      reads += 1;
      signals.push(request.signal);
      const answer = answers.length > 1 ? answers.shift() : answers[0];
      if (answer === undefined || answer === "network") return HttpResponse.error();
      if ("slowMs" in answer) {
        await delay(answer.slowMs);
        return HttpResponse.json(answer.then);
      }
      if ("status" in answer) {
        const reply = new Problem(answer.code, { status: answer.status }).reply;
        return HttpResponse.json(reply.body, { status: answer.status, headers: { "content-type": "application/problem+json" } });
      }
      return HttpResponse.json(answer);
    }),
    // The server is down while it restarts: the probe gets no answer.
    http.get("/api/v1/health", () => HttpResponse.error()),
  );
});

afterEach(() => {
  vi.useRealTimers();
});

/** `vi.waitFor` with the suite's wait limit (docs/testing/rules.md, rule 2). */
function wait<T>(check: () => T): Promise<T> {
  return vi.waitFor(check, { timeout: WAIT_LIMIT_MS });
}

async function mount() {
  vi.useFakeTimers();
  const view = renderRoute(() => <InstallProgress jobId={JOB} version="0.2.0" readyTimeoutSecs={120} />);
  const progress = await wait(() => screen.getByTestId("updates-progress"));
  return Object.assign(progress, { unmount: view.unmount });
}

function stepStates(progress: HTMLElement): (string | null)[] {
  return within(progress)
    .queryAllByTestId("updates-step")
    .map((s) => s.getAttribute("data-state"));
}

describe("the install progress when the job cannot be read", () => {
  it("says the connection is lost during fetch, keeps the steps and the job, and recovers", async () => {
    answerJob(detail("running", ["running"]), "network", detail("running", ["done", "running"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toEqual(["running", "pending", "pending", "pending"]));

    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    expect(progress.getAttribute("data-state")).toBe("job");
    expect(within(progress).queryByTestId("updates-restarting")).toBeNull();
    expect(within(progress).getByTestId("updates-lost").textContent).toContain("The server cannot be reached. Trying again");
    expect(stepStates(progress)).toEqual(["running", "pending", "pending", "pending"]);

    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
    expect(progress.getAttribute("data-state")).toBe("job");
  });

  it("shows the restart as before when the server goes away during the switch", async () => {
    answerJob(detail("running", ["done", "done", "done", "running"]), "network");
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toEqual(["done", "done", "done", "running"]));

    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
    expect(within(progress).getByTestId("updates-restarting")).toBeTruthy();
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
  });

  it("ends in the restart when the job is read again after the switch it missed", async () => {
    // The last read saw the check running; the server switched and restarted before the next.
    answerJob(detail("running", ["done", "done", "running"]), "network", "network", detail("succeeded", ["done", "done", "done", "done"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toEqual(["done", "done", "running", "pending"]));

    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    expect(progress.getAttribute("data-state")).toBe("job");

    await vi.advanceTimersByTimeAsync(6200);
    await wait(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
  });

  it("does not end in a false failure when the job succeeds after a lost connection", async () => {
    answerJob(detail("running", ["running"]), "network", detail("succeeded", ["done", "done", "done", "done"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());

    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
    // The restart wait starts from the read that saw the success, not from the lost connection.
    await vi.advanceTimersByTimeAsync(170_000);
    expect(progress.getAttribute("data-state")).toBe("restarting");
    expect(within(progress).queryByTestId("updates-timeout")).toBeNull();
  });

  it.each([
    [403, "auth.forbidden"],
    [500, "sys.internal"],
  ])("shows an answer %i (%s) with a way on, and keeps asking", async (status, code) => {
    answerJob(detail("running", ["running"]), { status, code }, detail("running", ["done", "running"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));

    await vi.advanceTimersByTimeAsync(3100);
    const notice = await wait(() => within(progress).getByTestId("error-notice"));
    expect(notice.getAttribute("data-code")).toBe(code);
    expect(notice.getAttribute("role")).toBe("alert");
    expect(within(progress).getByTestId("updates-read-failed").textContent).toContain("Trying again");
    expect(within(progress).getByTestId("updates-read-failed-link").getAttribute("href")).toBe(`/jobs/${JOB}`);
    expect(progress.getAttribute("data-state")).toBe("job");
    expect(stepStates(progress)).toEqual(["running", "pending", "pending", "pending"]);

    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(within(progress).queryByTestId("error-notice")).toBeNull();
  });

  it("counts a read that never ends as a lost connection once its time is up, and reads again", async () => {
    answerJob({ slowMs: "infinite", then: detail("running", ["running"]) }, detail("running", ["done", "running"]));
    const progress = await mount();
    await wait(() => expect(reads).toBe(1));
    await vi.advanceTimersByTimeAsync(9000);
    expect(reads).toBe(1);
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();

    await vi.advanceTimersByTimeAsync(1100);
    await wait(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
  });

  it.each([
    [502, "sys.bad_gateway"],
    [504, "sys.gateway_timeout"],
  ])("counts a gateway's %i as a lost connection", async (status, code) => {
    answerJob(detail("running", ["running"]), { status, code }, detail("running", ["done", "running"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(within(progress).getByTestId("updates-lost").textContent).toContain("The server cannot be reached"));
    expect(within(progress).queryByTestId("error-notice")).toBeNull();
    expect(progress.getAttribute("data-state")).toBe("job");
  });

  it("shows Tenko's own 503 as an error answer", async () => {
    answerJob(detail("running", ["running"]), { status: 503, code: "sys.unavailable" });
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(within(progress).getByTestId("error-notice").getAttribute("data-code")).toBe("sys.unavailable"));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
  });

  /** Lost reads until the advice shows: the restart's wait (180 s) in poll intervals (3 s). */
  const ADVICE_AFTER = 60;
  const lostReads = (n: number) => Array.from({ length: n }, () => "network" as const);

  it("adds the advice after that many reads without an answer, and keeps reading", async () => {
    // The last read saw the check running; the switch may have been missed.
    answerJob(detail("running", ["done", "done", "running"]), "network");
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toEqual(["done", "done", "running", "pending"]));
    await vi.advanceTimersByTimeAsync(3000 * (ADVICE_AFTER - 1) + 100);
    expect(reads).toBe(ADVICE_AFTER);
    expect(within(progress).getByTestId("updates-lost")).toBeTruthy();
    expect(within(progress).queryByTestId("updates-lost-advice")).toBeNull();

    await vi.advanceTimersByTimeAsync(3000);
    const advice = await wait(() => within(progress).getByTestId("updates-lost-advice"));
    expect(advice.textContent).toContain("The Tenko service is running");
    // It says nothing about the job or a version.
    expect(advice.textContent).not.toMatch(/version|job/i);
    expect(progress.getAttribute("data-state")).toBe("job");
    await vi.advanceTimersByTimeAsync(9000);
    expect(reads).toBe(ADVICE_AFTER + 4);
    expect(progress.getAttribute("data-state")).toBe("job");
    expect(within(progress).queryByTestId("updates-timeout")).toBeNull();
  });

  it("clears the line and the advice with the next good read, and shows its steps", async () => {
    answerJob(detail("running", ["done", "done", "running"]), ...lostReads(ADVICE_AFTER), detail("running", ["done", "done", "done", "running"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3000 * ADVICE_AFTER + 100);
    await wait(() => expect(within(progress).getByTestId("updates-lost-advice")).toBeTruthy());
    await vi.advanceTimersByTimeAsync(3000);
    await wait(() => expect(stepStates(progress)).toEqual(["done", "done", "done", "running"]));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
    expect(within(progress).queryByTestId("updates-lost-advice")).toBeNull();
  });

  it("neither advises nor ends when the clock jumps hours between two lost reads (a computer that slept)", async () => {
    answerJob(detail("running", ["running"]), "network", "network", detail("running", ["done", "running"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3100);
    await wait(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    vi.setSystemTime(Date.now() + 5 * 3_600_000);
    await vi.advanceTimersByTimeAsync(3000);
    expect(reads).toBe(3);
    expect(progress.getAttribute("data-state")).toBe("job");
    expect(within(progress).queryByTestId("updates-lost-advice")).toBeNull();
    await vi.advanceTimersByTimeAsync(3000);
    await wait(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
  });

  it("goes to the restart as usual when the job finishes after a long loss", async () => {
    answerJob(detail("running", ["done", "done", "running"]), ...lostReads(ADVICE_AFTER + 10), detail("succeeded", ["done", "done", "done", "done"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3000 * (ADVICE_AFTER + 11) + 100);
    await wait(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
    expect(within(progress).queryByTestId("updates-lost-advice")).toBeNull();
  });

  it("ends in the failure when the job failed while the connection was away", async () => {
    answerJob(detail("running", ["done", "running"]), "network", "network", detail("failed", ["done", "done"]));
    const progress = await mount();
    await wait(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(9300);
    await wait(() => expect(progress.getAttribute("data-state")).toBe("failed"));
    expect(within(progress).getByTestId("updates-failed")).toBeTruthy();
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
  });

  it("reads exactly once more for an event during a read, and keeps one poll", async () => {
    let onJobs: ((event: { objects: { kind: string; id: string }[] }) => void) | undefined;
    const subscribe = events.subscribe.bind(events);
    vi.spyOn(events, "subscribe").mockImplementation((topic, handler, since) => {
      if (topic === "jobs") onJobs = handler as never;
      return subscribe(topic, handler, since);
    });
    answerJob({ slowMs: 2000, then: detail("running", ["running"]) });
    await mount();
    await wait(() => expect(reads).toBe(1));
    await vi.advanceTimersByTimeAsync(500);
    // Two events while the first read runs: one more read after it, not two, and no abort.
    onJobs?.({ objects: [{ kind: "job", id: JOB }] });
    await vi.advanceTimersByTimeAsync(300);
    onJobs?.({ objects: [] });
    await vi.advanceTimersByTimeAsync(1300);
    expect(reads).toBe(2);
    expect(signals.map((x) => x.aborted)).toEqual([false, false]);
    // The second read ends at 4 s; the next poll starts 3 s later, and only one.
    await vi.advanceTimersByTimeAsync(2000);
    expect(reads).toBe(2);
    await vi.advanceTimersByTimeAsync(3100);
    expect(reads).toBe(3);
  });

  it("aborts the read in flight on unmount and starts no other", async () => {
    // The signal the page hands to fetch (msw gives its handler a copy of the request).
    const sent: (AbortSignal | null | undefined)[] = [];
    const fetchThrough = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      sent.push(init?.signal);
      return fetchThrough(input, init);
    });
    answerJob({ slowMs: "infinite", then: detail("running", ["running"]) });
    const progress = await mount();
    await wait(() => expect(reads).toBe(1));
    progress.unmount();
    expect(sent[0]?.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(reads).toBe(1);
  });

  it.each([
    ["this job's attempt", JOB, "rolled_back"],
    ["an earlier job's attempt", "0b9d0c1e-0000-4000-8000-0000000000aa", "timeout"],
  ])("after the restart wait, shows %s only when it is this job's", async (_name, jobId, state) => {
    answerJob(detail("succeeded", ["done", "done", "done", "done"]));
    server.use(
      http.get("/api/v1/system/updates", () =>
        HttpResponse.json({ attempt: { from: "0.1.0", to: "0.2.0", state: "rolled_back", at: "2026-01-01T00:00:00Z", job_id: jobId, reason: "update.not_ready" } }),
      ),
    );
    vi.useFakeTimers();
    renderRoute(() => <InstallProgress jobId={JOB} version="0.2.0" readyTimeoutSecs={120} restarting />);
    const progress = await wait(() => screen.getByTestId("updates-progress"));
    await vi.advanceTimersByTimeAsync(184_000);
    await wait(() => expect(progress.getAttribute("data-state")).toBe(state));
    if (state === "timeout") {
      expect(within(progress).getByTestId("updates-timeout")).toBeTruthy();
      expect(within(progress).queryByTestId("updates-outcome")).toBeNull();
    }
  });

  it("shows a read slower than the poll interval and starts the next one only after it", async () => {
    answerJob({ slowMs: 5000, then: detail("running", ["done", "running"]) });
    const progress = await mount();
    await vi.advanceTimersByTimeAsync(5100);
    await wait(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(reads).toBe(1);
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();

    await vi.advanceTimersByTimeAsync(3000);
    expect(reads).toBe(2);
  });
});
