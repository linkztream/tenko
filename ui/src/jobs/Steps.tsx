// The steps of a job, in order: what each does, its state in glyph and word, when it ran, and for
// a step that waits for a person the task, a note and "Mark done". The list keeps one element
// per step across refreshes (`Index`), so a note that is being typed survives a live update.
import { A } from "@solidjs/router";
import { createSignal, createUniqueId, Index, Match, Show, Switch } from "solid-js";
import { MOVE_CONTROLLER_STEP, MOVE_NUDGE_STEP } from "../api/moves";
import { mayKeys } from "../dns/access";
import { PARENT_STEP } from "../dns/dnssec/api";
import { ParentDialog } from "../dns/dnssec/ParentDialog";
import { dnsPaths } from "../dns/paths";
import type { JobDetail, ManualTask, StepRecord } from "../api/types";
import { Icon } from "../components/Icon";
import { toast } from "../components/toast";
import { TimeAgo } from "../grid/cells";
import { formatList, t, tx } from "../i18n";
import { completeStep } from "./data";
import { Deadline } from "./Deadline";
import { L2Step } from "./L2Step";
import { NudgeStep } from "./NudgeStep";
import { MAX_NOTE_BYTES, manualOf, noteBytes, observationOf, stepErrorOf } from "./model";
import { StepStateChip } from "./StateChip";
import { codedErrorDetail, codedErrorText, describeStep, problemText, stepName, taskText } from "./words";

/** What a step that waits for an observation waits for, as one sentence. */
function observationText(step: StepRecord): string {
  const data = observationOf(step);
  if (!data) return "";
  const parts = data.condition.any_of.map((predicate) => {
    if (predicate.type === "address_seen") {
      const { ip, mac } = predicate.data;
      return mac ? t("jobs.observe.address_seen_mac", { ip, mac }) : t("jobs.observe.address_seen", { ip });
    }
    if (predicate.type === "lease_in_prefix") return t("jobs.observe.lease", { mac: predicate.data.mac });
    return t("jobs.observe.other");
  });
  return t("jobs.observe.waiting", { what: formatList(parts, "disjunction") });
}

/**
 * The task of a step that waits for a person: its text, the deadline, an optional note and the
 * button that tells the job the task is done. The note is limited in bytes, like on the server,
 * and a note that is too long is refused here, before anything is sent.
 */
export function ManualStep(props: {
  jobId: string;
  index: number;
  task: ManualTask;
  deadline: string | null;
  /** The job rolls back: this is a task that undoes a step. */
  undo: boolean;
  canExecute: boolean;
  /**
   * The step of a key rollover that waits for the DS at the parent: it needs `dns.keys`, links
   * to the DNSSEC tab of the zone (its id, when the job names one) and asks once more.
   */
  parent?: { zone: string | null };
  onDone: () => void;
}) {
  const uid = createUniqueId();
  let area!: HTMLTextAreaElement;
  const [note, setNote] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<unknown>(undefined);
  const [asking, setAsking] = createSignal(false);
  const used = () => noteBytes(note());
  const may = () => props.canExecute && (!props.parent || mayKeys());
  const over = () => Math.max(0, used() - MAX_NOTE_BYTES);

  const submit = async () => {
    if (over() > 0) {
      area.focus();
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await completeStep(props.jobId, props.index, note());
      toast({ kind: "ok", title: t("jobs.complete.done", { n: props.index + 1 }) });
      setNote("");
      props.onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
      setAsking(false);
    }
  };

  return (
    <div class="step-task" data-testid="job-step-task">
      <p class="task-text">
        <Show when={props.undo}>
          <span class="tag">{t("jobs.tag.undo")}</span>{" "}
        </Show>
        {taskText(props.task)}
      </p>
      <Show when={props.deadline}>{(at) => <p class="step-deadline"><Deadline at={at()} /></p>}</Show>
      <Show when={props.parent}>
        {(parent) => (
          <p class="help" data-testid="job-step-parent">
            {t(props.undo ? "dns.dnssec.parent_on_zone_undo" : "dns.dnssec.parent_on_zone")}{" "}
            <Show when={parent().zone}>
              {(zone) => (
                <A href={dnsPaths.zone(zone(), "dnssec")} data-testid="job-step-parent-tab">
                  {t("dns.dnssec.parent_open_tab")}
                </A>
              )}
            </Show>
          </p>
        )}
      </Show>
      <div class="field">
        <label for={`note-${uid}`}>{t("jobs.note.label")}</label>
        <textarea
          ref={area}
          id={`note-${uid}`}
          class="input"
          rows={2}
          value={note()}
          disabled={!may()}
          aria-invalid={over() > 0 ? "true" : undefined}
          aria-describedby={`note-help-${uid} note-count-${uid}`}
          data-testid="job-step-note"
          onInput={(e) => setNote(e.currentTarget.value)}
        />
        <div class="note-meta">
          <span class="help" id={`note-help-${uid}`}>
            {t("jobs.note.help")}
          </span>
          <span class="help num" classList={{ bad: over() > 0 }} id={`note-count-${uid}`} data-testid="job-step-note-count">
            {t("jobs.note.counter", { used: used(), max: MAX_NOTE_BYTES })}
          </span>
        </div>
        <Show when={over() > 0}>
          <p class="help bad field-error" role="alert" data-testid="job-step-note-over">
            <Icon name="alert" size="sm" />
            <span>{t("jobs.note.over", { over: over() })}</span>
          </p>
        </Show>
      </div>
      <div class="form-row">
        <button
          type="button"
          class="btn primary"
          data-testid="job-step-complete"
          data-index={props.index}
          disabled={busy() || !may()}
          onClick={() => (props.parent && over() === 0 ? setAsking(true) : void submit())}
        >
          {t("jobs.complete.button")}
        </button>
        <Show when={!may()}>
          <span class="help">{props.canExecute ? t("dns.dnssec.parent_no_right") : t("jobs.no_right")}</span>
        </Show>
      </div>
      <Show when={asking()}>
        <ParentDialog undo={props.undo} busy={busy()} onConfirm={() => void submit()} onClose={() => setAsking(false)} />
      </Show>
      <Show when={error()}>
        {(err) => (
          <p class="help bad field-error" role="alert" data-testid="job-step-error">
            <Icon name="alert" size="sm" />
            <span>{problemText(err())}</span>
          </p>
        )}
      </Show>
    </div>
  );
}

function StepItem(props: {
  step: StepRecord;
  detail: JobDetail;
  canExecute: boolean;
  onChanged: () => void;
}) {
  const state = () => props.step.state.state;
  const manual = () => manualOf(props.step);
  // The summary of a manual step is the text of its task, which is shown below: the head then
  // names the step in a few words, so the sentence is not there twice.
  const summary = () => {
    const text = describeStep(props.step, props.detail.preview?.steps[props.step.index]);
    const task = manual();
    return task && taskText(task.task) === text ? stepName(props.step.kind) : text;
  };
  const error = () => stepErrorOf(props.step);
  const rollingBack = () => props.detail.job.state === "rolling_back";

  return (
    <li class="job-step" data-testid="job-step" data-index={props.step.index} data-state={state()}>
      <span class="step-no num" aria-hidden="true">
        {props.step.index + 1}
      </span>
      <div class="step-body">
        <div class="step-head">
          <span class="step-summary">{summary()}</span>
          <StepStateChip state={state()} />
        </div>
        <Show when={props.step.started || props.step.finished || (props.step.attempts ?? 0) > 0}>
          <p class="step-meta muted">
            <Show when={props.step.started}>
              {(at) => <span>{tx("jobs.stepmeta.started", { when: <TimeAgo at={at()} /> })}</span>}
            </Show>
            <Show when={props.step.finished}>
              {(at) => <span>{tx("jobs.stepmeta.finished", { when: <TimeAgo at={at()} /> })}</span>}
            </Show>
            <Show when={(props.step.attempts ?? 0) > 0}>
              <span>{t("jobs.stepmeta.attempts", { count: props.step.attempts ?? 0 })}</span>
            </Show>
          </p>
        </Show>
        <Show when={props.step.kind === MOVE_CONTROLLER_STEP}>
          <L2Step step={props.step} preview={props.detail.preview?.steps[props.step.index]} jobState={props.detail.job.state} />
        </Show>
        <Show when={props.step.kind === MOVE_NUDGE_STEP}>
          <NudgeStep step={props.step} preview={props.detail.preview?.steps[props.step.index]} />
        </Show>
        <Switch>
          <Match when={manual()}>
            {(m) => (
              <ManualStep
                jobId={props.detail.job.id}
                index={props.step.index}
                task={m().task}
                deadline={m().deadline}
                undo={rollingBack()}
                canExecute={props.canExecute}
                parent={props.step.kind === PARENT_STEP ? { zone: props.detail.job.spec.targets.find((o) => o.kind === "zone")?.id ?? null } : undefined}
                onDone={props.onChanged}
              />
            )}
          </Match>
          <Match when={observationOf(props.step)}>
            {(o) => (
              <div class="step-task">
                <p class="task-text">{observationText(props.step)}</p>
                <p class="step-deadline">
                  <Deadline at={o().deadline} />
                </p>
              </div>
            )}
          </Match>
          <Match when={error()}>
            {(e) => (
              <p class="step-error" data-testid="job-step-failure">
                <Icon name="alert" size="sm" />
                <span>
                  {codedErrorText(e())}
                  <Show when={codedErrorDetail(e())}>
                    {(detail) => (
                      <>
                        {" "}
                        <span class="muted">{t("jobs.problem.detail", { detail: detail() })}</span>
                      </>
                    )}
                  </Show>
                </span>
              </p>
            )}
          </Match>
        </Switch>
      </div>
    </li>
  );
}

/** The ordered list of steps of a job. */
export function StepList(props: { detail: JobDetail; canExecute: boolean; onChanged: () => void }) {
  return (
    <ol class="job-steps" aria-label={t("jobs.steps.label")} data-testid="job-steps">
      <Index each={props.detail.job.steps}>
        {(step) => <StepItem step={step()} detail={props.detail} canExecute={props.canExecute} onChanged={props.onChanged} />}
      </Index>
    </ol>
  );
}
