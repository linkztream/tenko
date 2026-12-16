// The install progress when the job cannot be read: a lost connection before the switch, the
// server gone during the switch, an answer that is an error, and a server slower than the poll.
import { screen, within } from "@solidjs/testing-library";
import { delay, http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { server } from "../api/mock/node";
import { Problem } from "../api/mock/reply";
import type { JobDetail } from "../api/types";
import { renderRoute } from "../app/testing/render";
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

function answerJob(...next: Answer[]) {
  answers = next;
}

beforeEach(() => {
  vi.spyOn(pageActions, "reload").mockImplementation(() => undefined);
  reads = 0;
  server.use(
    http.get("/api/v1/jobs/:id", async () => {
      reads += 1;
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

async function mount() {
  vi.useFakeTimers();
  renderRoute(() => <InstallProgress jobId={JOB} version="0.2.0" readyTimeoutSecs={120} />);
  return vi.waitFor(() => screen.getByTestId("updates-progress"));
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
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["running", "pending", "pending", "pending"]));

    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    expect(progress.getAttribute("data-state")).toBe("job");
    expect(within(progress).queryByTestId("updates-restarting")).toBeNull();
    expect(within(progress).getByTestId("updates-lost").textContent).toContain("Trying again");
    expect(stepStates(progress)).toEqual(["running", "pending", "pending", "pending"]);

    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
    expect(progress.getAttribute("data-state")).toBe("job");
  });

  it("shows the restart as before when the server goes away during the switch", async () => {
    answerJob(detail("running", ["done", "done", "done", "running"]), "network");
    const progress = await mount();
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["done", "done", "done", "running"]));

    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
    expect(within(progress).getByTestId("updates-restarting")).toBeTruthy();
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
  });

  it("ends in the restart when the job is read again after the switch it missed", async () => {
    // The last read saw the check running; the server switched and restarted before the next.
    answerJob(detail("running", ["done", "done", "running"]), "network", "network", detail("succeeded", ["done", "done", "done", "done"]));
    const progress = await mount();
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["done", "done", "running", "pending"]));

    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    expect(progress.getAttribute("data-state")).toBe("job");

    await vi.advanceTimersByTimeAsync(6200);
    await vi.waitFor(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
  });

  it("does not end in a false failure when the job succeeds after a lost connection", async () => {
    answerJob(detail("running", ["running"]), "network", detail("succeeded", ["done", "done", "done", "done"]));
    const progress = await mount();
    await vi.waitFor(() => expect(stepStates(progress)).toHaveLength(4));
    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());

    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(progress.getAttribute("data-state")).toBe("restarting"));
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
    await vi.waitFor(() => expect(stepStates(progress)).toHaveLength(4));

    await vi.advanceTimersByTimeAsync(3100);
    const notice = await vi.waitFor(() => within(progress).getByTestId("error-notice"));
    expect(notice.getAttribute("data-code")).toBe(code);
    expect(notice.getAttribute("role")).toBe("alert");
    expect(within(progress).getByTestId("updates-read-failed").textContent).toContain("Trying again");
    expect(within(progress).getByTestId("updates-read-failed-link").getAttribute("href")).toBe(`/jobs/${JOB}`);
    expect(progress.getAttribute("data-state")).toBe("job");
    expect(stepStates(progress)).toEqual(["running", "pending", "pending", "pending"]);

    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(within(progress).queryByTestId("error-notice")).toBeNull();
  });

  it("counts a read that never ends as a lost connection once its time is up, and reads again", async () => {
    const timeouts: AbortController[] = [];
    vi.spyOn(AbortSignal, "timeout").mockImplementation(() => {
      const c = new AbortController();
      timeouts.push(c);
      return c.signal;
    });
    answerJob({ slowMs: "infinite", then: detail("running", ["running"]) }, detail("running", ["done", "running"]));
    const progress = await mount();
    await vi.waitFor(() => expect(reads).toBe(1));
    await vi.advanceTimersByTimeAsync(9000);
    expect(reads).toBe(1);

    timeouts[0]?.abort(new DOMException("The read took too long.", "TimeoutError"));
    await vi.waitFor(() => expect(within(progress).getByTestId("updates-lost")).toBeTruthy());
    await vi.advanceTimersByTimeAsync(3100);
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();
  });

  it("shows a read slower than the poll interval and starts the next one only after it", async () => {
    answerJob({ slowMs: 5000, then: detail("running", ["done", "running"]) });
    const progress = await mount();
    await vi.advanceTimersByTimeAsync(5100);
    await vi.waitFor(() => expect(stepStates(progress)).toEqual(["done", "running", "pending", "pending"]));
    expect(reads).toBe(1);
    expect(within(progress).queryByTestId("updates-lost")).toBeNull();

    await vi.advanceTimersByTimeAsync(3000);
    expect(reads).toBe(2);
  });
});
