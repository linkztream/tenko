// The zone file import (/dns/import/:id), in the steps of the spreadsheet import
// (ui/src/import/**): choose or paste a zone file (RFC 1035, or the Windows DNS export), preview it (a dry run: RRsets
// added, replaced and removed, the records per type, and the loss report of what the file
// brings that the zone will not keep), then apply it as a job whose progress follows the
// `jobs` topic and whose last step keeps the final report.
import { A, useParams } from "@solidjs/router";
import { createEffect, createMemo, createSignal, For, Match, on, Show, Switch } from "solid-js";
import { api } from "../api/client";
import { createLiveQuery, latest } from "../api/live";
import { ApiError } from "../api/problem";
import { decodeSegment, paths } from "../app/paths";
import { Icon } from "../components/Icon";
import { ErrorNotice, Notice, ReadAgain } from "../components/Notice";
import { PageHead } from "../components/PageHead";
import { formatNumber, t, tDynamic } from "../i18n";
import { JobStateChip } from "../jobs/StateChip";
import { applyImport, getZone, importReportOf, previewImport, type ClaimableInput, type ClaimableName, type ImportReport, type ZoneFileDialect } from "./api";
import { DnsNav } from "./DnsNav";
import { ClaimableSection, entriesOf, HeldBack, type RuleText, type Stale } from "./ImportClaimable";
import { WINDOWS_REFUSES } from "./model";
import { DnsProblem, unavailable } from "./Parts";
import { dnsPaths } from "./paths";
import "../import/import.css";
import "./dns.css";

type Step = "upload" | "preview" | "apply" | "done";
const STEPS: readonly Step[] = ["upload", "preview", "apply", "done"];
const DIALECTS: readonly ZoneFileDialect[] = ["rfc1035", "windows"];
const FINAL = new Set(["succeeded", "failed", "canceled", "rolled_back"]);
/** The largest zone file the browser reads into the request (the server has its own limit). */
export const MAX_ZONE_FILE_BYTES = 64 * 1024 * 1024;

/** The page of the claimable list that "Show more" reads: the largest the server answers. */
const CLAIM_PAGE = 5000;

export default function ImportWizard() {
  const params = useParams<{ id: string }>();
  const id = () => decodeSegment(params.id);
  const zoneQuery = createLiveQuery({
    topics: ["dns"],
    relevant: (e) => e.objects.some((o) => o.kind === "zone" && o.id === id()),
    fetch: async (signal) => {
      const zone = await getZone(id(), signal);
      return { value: zone, revision: zone.revision };
    },
  });
  const zone = () => latest(zoneQuery);
  const zoneError = () => zoneQuery.value.error as unknown;
  const [step, setStep] = createSignal<Step>("upload");
  const [text, setText] = createSignal("");
  const [fileName, setFileName] = createSignal<string | null>(null);
  const [replace, setReplace] = createSignal(false);
  const [dialect, setDialect] = createSignal<ZoneFileDialect>("rfc1035");
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<unknown>();
  const [tooLarge, setTooLarge] = createSignal(false);
  const [preview, setPreview] = createSignal<ImportReport | null>(null);
  const [jobId, setJobId] = createSignal<string | null>(null);
  const [final, setFinal] = createSignal<ImportReport | null>(null);
  const [failed, setFailed] = createSignal(false);
  const [over, setOver] = createSignal(false);
  // The claimable names of a Windows file: the rule as typed, the rule the preview was made with
  // (an import sends this one, with the digest of that preview), the pages of the listing read so
  // far, the approval, and whether the listing or the approval went stale.
  const [rule, setRule] = createSignal<RuleText>({ under: "", within: "", except: "" });
  const [appliedRule, setAppliedRule] = createSignal<ClaimableInput>({});
  const [claimNames, setClaimNames] = createSignal<ClaimableName[]>([]);
  const [claimNext, setClaimNext] = createSignal<string | null>(null);
  const [stale, setStale] = createSignal<Stale | null>(null);
  const [approved, setApproved] = createSignal(false);
  let fileInput!: HTMLInputElement;

  // The approval is for the digest of the preview the person looked at: any change of the file,
  // the format, the scope or the rule takes it back.
  createEffect(on([text, dialect, replace, rule], () => setApproved(false), { defer: true }));

  const ruleOf = (): ClaimableInput => ({ under: entriesOf(rule().under), within: entriesOf(rule().within), except: entriesOf(rule().except) });
  const ruleDirty = () => JSON.stringify(ruleOf()) !== JSON.stringify({ under: [], within: [], except: [], ...appliedRule() });

  const read = async (file: File | undefined) => {
    if (!file) return;
    setTooLarge(file.size > MAX_ZONE_FILE_BYTES);
    if (file.size > MAX_ZONE_FILE_BYTES) return;
    setFileName(file.name);
    setText(await file.text());
  };

  const runPreview = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const claimable = ruleOf();
      const report = await previewImport(id(), { zoneFile: text(), replace: replace(), dialect: dialect(), claimable });
      setAppliedRule(claimable);
      setClaimNames(report.claimable_names ?? []);
      setClaimNext(report.claimable_next ?? null);
      setStale(null);
      setApproved(false);
      setPreview(report);
      setStep("preview");
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  /** The next page of the listing; a page with another digest than the first one discards the list. */
  const showMore = async () => {
    const after = claimNext();
    const first = preview();
    if (!after || !first) return;
    setBusy(true);
    setError(undefined);
    try {
      const page = await previewImport(id(), { zoneFile: text(), replace: replace(), dialect: dialect(), claimable: { ...appliedRule(), after, limit: CLAIM_PAGE } });
      if ((page.claimable_digest ?? null) !== (first.claimable_digest ?? null)) {
        setClaimNames([]);
        setClaimNext(null);
        setStale("list");
        setApproved(false);
      } else {
        setClaimNames((names) => [...names, ...(page.claimable_names ?? [])]);
        setClaimNext(page.claimable_next ?? null);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const runApply = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const digest = preview()?.claimable_digest;
      const claimable: ClaimableInput = { ...appliedRule(), ...(approved() && digest ? { approve: digest } : {}) };
      const answer = await applyImport(id(), { zoneFile: text(), replace: replace(), dialect: dialect(), claimable });
      if ("jobId" in answer) {
        setJobId(answer.jobId);
        setStep("apply");
      } else {
        setFinal(answer.report);
        setStep("done");
      }
    } catch (err) {
      setError(err);
      if (err instanceof ApiError && err.code === "dns.import.claimable_changed") {
        // The file, the zone, its records or a DHCID at a pointer's target give another set now:
        // the preview is out of date.
        setApproved(false);
        setClaimNames([]);
        setClaimNext(null);
        setStale("approval");
        setStep("preview");
      }
    } finally {
      setBusy(false);
    }
  };

  const job = createLiveQuery({
    topics: ["jobs"],
    relevant: (e) => e.objects.some((o) => o.kind === "job" && o.id === jobId()),
    fetch: async (signal) => {
      const jid = jobId();
      if (!jid) return { value: null };
      const detail = await api.get("/api/v1/jobs/{id}", { path: { id: jid }, signal });
      return { value: detail, revision: detail.revision };
    },
  });
  createEffect(on(jobId, () => job.refetch(), { defer: true }));
  createEffect(() => {
    const detail = latest(job);
    if (!detail || step() !== "apply" || !FINAL.has(detail.job.state)) return;
    setFailed(detail.job.state !== "succeeded");
    setFinal(importReportOf(detail.job) ?? null);
    setStep("done");
  });
  const jobDone = () => latest(job)?.job.steps.filter((s) => s.state.state === "done" || s.state.state === "skipped").length ?? 0;
  const jobTotal = () => latest(job)?.job.steps.length ?? 0;
  const pct = () => (jobTotal() ? Math.round((jobDone() / jobTotal()) * 100) : 0);

  const again = () => {
    setStep("upload");
    setText("");
    setFileName(null);
    setPreview(null);
    setFinal(null);
    setJobId(null);
    setFailed(false);
    setError(undefined);
    setRule({ under: "", within: "", except: "" });
    setAppliedRule({});
    setClaimNames([]);
    setClaimNext(null);
    setStale(null);
    setApproved(false);
  };

  const zoneFileError = () => {
    const err = error();
    return err instanceof ApiError && err.code === "dns.zonefile.invalid" ? err : null;
  };

  return (
    <div class="page import-page dns-page" data-testid="page-dns-import" data-id={id()}>
      <DnsNav />
      <PageHead
        crumbs={
          <Show when={zone()} fallback={<A href={dnsPaths.zones()}>{t("dns.zones.title")}</A>}>
            {(z) => (
              <>
                <A href={dnsPaths.zones()}>{t("dns.zones.title")}</A> / <A href={dnsPaths.zone(z().id)} class="mono">{z().name}</A>
              </>
            )}
          </Show>
        }
        title={t("dns.import.title")}
        sub={zone()?.name}
      />
      <Show when={!unavailable(zoneError())} fallback={<div class="page-body"><DnsProblem error={zoneError()} /></div>}>
        <ol class="import-steps" aria-label={t("dns.import.steps")} data-testid="import-steps">
          <For each={STEPS}>
            {(s, i) => (
              <li
                classList={{ done: STEPS.indexOf(step()) > i(), current: step() === s }}
                aria-current={step() === s ? "step" : undefined}
                data-testid="import-step"
                data-key={s}
              >
                <span class="n">{i() + 1}</span>
                {t(`dns.import.step.${s}`)}
              </li>
            )}
          </For>
        </ol>
        <div class="import-body">
          <ReadAgain error={zoneError()} busy={zoneQuery.value.loading} testid="import-zone-retry" onRetry={zoneQuery.refetch} />
          <Show when={zoneFileError()} fallback={<ErrorNotice error={error()} />}>
            {(err) => (
              <Notice kind="bad" role="alert" testid="error-notice" code={err().code}>
                {t("dns.import.parse_error", { line: err().params.line ?? "?" })}
              </Notice>
            )}
          </Show>
          <Switch>
            <Match when={step() === "upload"}>
              <section class="import-card" aria-labelledby="dns-import-upload" data-testid="import-upload">
                <h2 id="dns-import-upload">{t("dns.import.upload.title")}</h2>
                <p class="muted">{t("dns.import.upload.body")}</p>
                <div
                  class="dropzone"
                  classList={{ over: over() }}
                  data-testid="import-dropzone"
                  onDragOver={(e) => {
                    e.preventDefault();
                    setOver(true);
                  }}
                  onDragLeave={() => setOver(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setOver(false);
                    void read(e.dataTransfer?.files[0]);
                  }}
                >
                  <Icon name="export" />
                  <span>{t("dns.import.upload.drop")}</span>
                  <button type="button" class="btn" onClick={() => fileInput.click()} data-testid="import-choose">
                    {t("dns.import.upload.choose")}
                  </button>
                  <input
                    ref={fileInput}
                    type="file"
                    class="sr-only"
                    accept=".zone,.db,.txt,text/plain,text/dns"
                    aria-label={t("dns.import.upload.choose")}
                    data-testid="import-file-input"
                    onChange={(e) => {
                      void read(e.currentTarget.files?.[0]);
                      e.currentTarget.value = "";
                    }}
                  />
                </div>
                <Show when={fileName()}>
                  {(name) => (
                    <p data-testid="import-file" data-key={name()}>
                      <span class="mono">{name()}</span>{" "}
                      <span class="muted">{t("dns.import.upload.lines", { count: text().split("\n").length })}</span>
                    </p>
                  )}
                </Show>
                <Show when={tooLarge()}>
                  <Notice kind="bad">{t("dns.import.upload.too_large")}</Notice>
                </Show>
                <div class="field">
                  <label for="dns-f-zone_file">{t("dns.import.upload.paste")}</label>
                  <textarea
                    id="dns-f-zone_file"
                    class="input mono dns-zonefile"
                    rows={10}
                    value={text()}
                    spellcheck={false}
                    data-testid="field-zone_file"
                    onInput={(e) => {
                      setText(e.currentTarget.value);
                      setFileName(null);
                    }}
                  />
                </div>
                <fieldset class="dns-modes" data-testid="import-dialect">
                  <legend>{t("dns.import.dialect_label")}</legend>
                  <For each={DIALECTS}>
                    {(d) => (
                      <label class="ackrow">
                        <input
                          type="radio"
                          name="dns-import-dialect"
                          checked={dialect() === d}
                          data-testid={`field-dialect-${d}`}
                          onChange={() => setDialect(d)}
                        />
                        {t(`dns.import.dialect.${d}`)}
                      </label>
                    )}
                  </For>
                  <p class="muted" data-testid="import-dialect-help">
                    {t(`dns.import.dialect.${dialect()}_help`)}
                  </p>
                </fieldset>
                <label class="ackrow">
                  <input type="checkbox" class="cb" checked={replace()} data-testid="field-replace" onChange={(e) => setReplace(e.currentTarget.checked)} />
                  {t("dns.import.upload.replace")}
                </label>
                <p class="muted">{t("dns.import.upload.replace_help")}</p>
                <div class="import-actions">
                  <button type="button" class="btn primary" data-testid="import-preview" disabled={busy() || text().trim() === ""} onClick={() => void runPreview()}>
                    {t("dns.import.upload.preview")}
                  </button>
                </div>
              </section>
            </Match>
            <Match when={step() === "preview" && preview()}>
              {(report) => (
                <section class="import-card" aria-labelledby="dns-import-preview" data-testid="import-preview-report">
                  <h2 id="dns-import-preview">{t("dns.import.preview.title")}</h2>
                  <ReportFacts report={report()} />
                  <TypeCounts report={report()} />
                  <Show when={report().types.some((row) => WINDOWS_REFUSES.includes(row.rtype)) && zone()?.transfer?.allow?.length}>
                    <Notice kind="info" role="status" testid="import-windows-secondary">
                      {t("dns.transfer.windows_secondary")}
                    </Notice>
                  </Show>
                  <Show when={dialect() === "windows"}>
                    <ClaimableSection
                      report={report()}
                      names={claimNames()}
                      next={claimNext()}
                      stale={stale()}
                      approved={approved()}
                      onApprove={setApproved}
                      rule={rule()}
                      onRule={(field, value) => setRule((r) => ({ ...r, [field]: value }))}
                      dirty={ruleDirty()}
                      onPreview={() => void runPreview()}
                      onMore={() => void showMore()}
                      busy={busy()}
                    />
                  </Show>
                  <Losses report={report()} />
                  <div class="import-actions">
                    <button type="button" class="btn" data-testid="import-back" onClick={() => setStep("upload")}>
                      {t("dns.import.preview.back")}
                    </button>
                    <button type="button" class="btn primary" data-testid="import-apply" disabled={busy()} onClick={() => void runApply()}>
                      {t("dns.import.preview.apply")}
                    </button>
                  </div>
                </section>
              )}
            </Match>
            <Match when={step() === "apply"}>
              <section class="import-card import-result" data-testid="import-result" aria-live="polite">
                <h2>{t("dns.import.apply.running")}</h2>
                <div class="meter progress" aria-hidden="true">
                  <span class="bar">
                    <i style={{ "--v": `${pct()}%` }} />
                  </span>
                </div>
                <p class="muted" role="status">
                  {t("dns.import.apply.progress", { done: jobDone(), total: jobTotal() })}
                </p>
                <Show when={latest(job)}>{(d) => <JobStateChip state={d().job.state} />}</Show>
              </section>
            </Match>
            <Match when={step() === "done"}>
              <section class="import-card import-result" data-testid="import-result" data-state={failed() ? "failed" : "done"} aria-live="polite">
                <Show
                  when={!failed()}
                  fallback={
                    <Notice kind="bad" role="alert" title={t("dns.import.apply.failed")}>
                      {(() => {
                        const err = latest(job)?.job.error;
                        return err ? (tDynamic(`errors.${err.code}`, err.params ?? {}) ?? t("dns.import.apply.rolled_back")) : t("dns.import.apply.rolled_back");
                      })()}
                    </Notice>
                  }
                >
                  <h2>
                    <Icon name="check" /> {t("dns.import.apply.done")}
                  </h2>
                  <Show when={final()}>
                    {(report) => (
                      <>
                        <ReportFacts report={report()} result />
                        <HeldBack count={report().held_back ?? 0} names={report().held_back_names ?? []} />
                        <Show when={typeof report().serial === "number"}>
                          <p data-testid="import-serial" data-key={String(report().serial)}>
                            {t("dns.import.apply.serial", { serial: String(report().serial) })}
                          </p>
                        </Show>
                        <Losses report={report()} />
                      </>
                    )}
                  </Show>
                </Show>
                <div class="import-actions">
                  <Show when={jobId()}>
                    {(jid) => (
                      <A class="btn" href={paths.job(jid())} data-testid="import-open-job">
                        {t("dns.import.apply.open_job")}
                      </A>
                    )}
                  </Show>
                  <button type="button" class="btn" data-testid="import-again" onClick={again}>
                    {t("dns.import.apply.again")}
                  </button>
                  <A class="btn primary" href={dnsPaths.zone(id())} data-testid="import-open-zone">
                    {t("dns.import.apply.open_zone")}
                  </A>
                </div>
              </section>
            </Match>
          </Switch>
        </div>
      </Show>
    </div>
  );
}

function ReportFacts(props: { report: ImportReport; /** The report of a finished import: it says how many names were made claimable. */ result?: boolean }) {
  const facts = createMemo(() => [
    { key: "added", value: props.report.added },
    { key: "replaced", value: props.report.replaced },
    { key: "removed", value: props.report.removed },
  ] as const);
  return (
    <>
      <div class="import-facts" data-testid="import-facts">
        <For each={facts()}>
          {(f) => (
            <div data-testid="import-fact" data-key={f.key} data-count={f.value}>
              <div class="big num">{formatNumber(f.value)}</div>
              {t(`dns.import.fact.${f.key}`, { count: f.value })}
            </div>
          )}
        </For>
      </div>
      <Show when={props.result && (props.report.claimable ?? 0) > 0}>
        <p data-testid="import-claimable" data-count={props.report.claimable}>
          {t("dns.import.result.claimable", { count: props.report.claimable ?? 0 })}
        </p>
      </Show>
    </>
  );
}

function TypeCounts(props: { report: ImportReport }) {
  return (
    <Show when={props.report.types}>
      {(types) => (
        <div class="table-wrap import-counts">
          <table class="plain" data-testid="import-types">
            <caption class="sr-only">{t("dns.import.types.caption")}</caption>
            <thead>
              <tr>
                <th>{t("dns.col.type")}</th>
                <th class="r">{t("dns.import.types.records")}</th>
              </tr>
            </thead>
            <tbody>
              <For each={types()}>
                {(row) => (
                  <tr data-testid="import-type" data-key={row.rtype} data-count={row.records}>
                    <td class="mono">{row.rtype}</td>
                    <td class="r num">{formatNumber(row.records)}</td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      )}
    </Show>
  );
}

/** The message of a loss code: `dns.import.unsupported_type` is `dns.loss.unsupported_type` (and `dns.zonefile.wins` is `dns.loss.wins`). */
function lossKey(code: string): string {
  return `dns.loss.${code.replace(/^dns\.(import|zonefile)\./, "").replace(/\./g, "_")}`;
}

function Losses(props: { report: ImportReport }) {
  return (
    <Show
      when={props.report.losses.length > 0}
      fallback={
        <p class="muted" data-testid="import-no-losses">
          {t("dns.import.losses.none")}
        </p>
      }
    >
      <h3>{t("dns.import.losses.title", { count: props.report.losses.length })}</h3>
      <div class="table-wrap">
        <table class="plain" data-testid="import-losses">
          <thead>
            <tr>
              <th class="r">{t("dns.import.losses.line")}</th>
              <th>{t("dns.import.losses.what")}</th>
            </tr>
          </thead>
          <tbody>
            <For each={props.report.losses}>
              {(loss, i) => (
                <tr data-testid="import-loss" data-index={i()} data-code={loss.code}>
                  <td class="r num">{loss.line > 0 ? loss.line : "–"}</td>
                  <td>{tDynamic(lossKey(loss.code)) ?? <code>{loss.code}</code>}</td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </div>
    </Show>
  );
}
