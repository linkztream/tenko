// The needs-attention strip of the start page (U3, ui-plan section 5.1): the findings to act on,
// one row each (the glyph of the kind, the kind in a word, the subject, one line of evidence, since
// when, and the default action), the most urgent first as the index orders them; below them one
// line for the findings to review, counted per area, with its link to the list. When nothing is to
// act on the strip is one "All clear" line, never two empty cards. It says so only while both the
// rows and the counts are known (shell/known.ts). When one of them could not be read, a line says
// that and offers "Try again"; for an account that may not read every finding, or a server without
// them, a quiet line says that a part is missing. Both stand below the findings that were read.
// The counts come from the one findings store of the shell (U2), so the strip, the rail and the
// status bar never disagree; the rows are read from `GET /findings?severity=act` and follow the
// `findings` topic.
//
// Test ids: `dashboard-attention` (`data-state` attention or clear), `dashboard-finding` per row
// (`data-id`, `data-kind`), `dashboard-finding-action`, `dashboard-findings-more`, `dashboard-clear`,
// `dashboard-not-shown`, `dashboard-unread` (with "Try again"),
// `dashboard-proposals` (the review line, `data-count`) with `dashboard-proposals-link`.
import { A } from "@solidjs/router";
import { createSignal, For, Match, Show, Switch } from "solid-js";
import { api } from "../api/client";
import { paths } from "../app/paths";
import { isAdmin } from "../auth/session";
import { Icon } from "../components/Icon";
import { TimeAgo } from "../grid/cells";
import { formatList, t } from "../i18n";
import { ClockConfirm } from "../shell/ClockConfirm";
import type { FindingArea, FindingCounts } from "../shell/findings";
import { createReading, type Reading, type Standing } from "../shell/known";
import { findingAction, findingEvidence, findingGlyph, findingKindWord, findingSubject, type ClockNode, type Finding } from "./findingWords";

/** Rows the strip shows; the rest are one link to the list. */
const ROWS = 5;

/** The areas in the order of the rail, for the words of the review line. */
const AREAS: readonly FindingArea[] = ["ipam", "dns", "dhcp", "discovery", "topology", "jobs", "connectors", "nodes", "settings"];

export function Attention(props: { findings: Reading<FindingCounts>; counts: FindingCounts | null }) {
  const [act, last] = createReading<{ items: Finding[]; loaded: boolean }>({
    topics: ["findings"],
    pause: 300,
    keeps: true,
    read: async (signal) => {
      const { items, revision } = await api.get("/api/v1/findings", { query: { severity: "act", limit: 50 }, signal });
      // Every write moves the revision: held, it would have each read draw equal rows anew.
      return { items, loaded: revision > 0 };
    },
    good: (page) => page.loaded && Array.isArray(page.items),
  });
  const rows = () => last()?.items ?? [];
  const actCount = () => Math.max(props.counts?.total.act ?? 0, rows().length);
  const review = () => props.counts?.total.review ?? 0;
  const reviewAreas = () =>
    formatList(
      AREAS.filter((area) => (props.counts?.areas[area].review ?? 0) > 0).map((area) =>
        t("dashboard.attention.review_in", { count: props.counts!.areas[area].review, area: t(`shell.nav.${area}`) }),
      ),
    );
  const clear = () => actCount() === 0 && act.known() !== undefined && props.findings.known() !== undefined;
  const either = (standing: Standing) => [act.standing(), props.findings.standing()].includes(standing);
  const readAgain = () => {
    act.again();
    props.findings.again();
  };
  const [clock, setClock] = createSignal<ClockNode | null>(null);

  return (
    <section
      class="attention"
      aria-label={t("dashboard.attention.label")}
      data-testid="dashboard-attention"
      data-state={!last() ? undefined : actCount() > 0 ? "attention" : clear() ? "clear" : undefined}
    >
      <Show when={actCount() > 0}>
        <For each={rows().slice(0, ROWS)}>
          {(finding) => {
            const subject = () => findingSubject(finding);
            const evidence = () => findingEvidence(finding);
            // The confirm of a clock is offered to an administrator only; the server checks again.
            const action = () => {
              const plain = findingAction(finding);
              return plain && plain.href === undefined && !isAdmin() ? null : plain;
            };
            return (
              <div class="attention-row act" data-testid="dashboard-finding" data-id={finding.id} data-kind={finding.kind}>
                <Icon name={findingGlyph(finding.kind)} size="sm" class="act-glyph" />
                <strong class="act-word">{findingKindWord(finding.kind)}</strong>
                <Show when={subject()}>{(s) => <span classList={{ "attention-subject": true, mono: s().mono }}>{s().text}</span>}</Show>
                <span classList={{ "attention-evidence": true, mono: evidence().mono }}>{evidence().text}</span>
                <span class="attention-since">
                  <TimeAgo at={finding.since} />
                </span>
                <Show when={action()}>
                  {(a) => {
                    const now = a();
                    return now.href !== undefined ? (
                      <A class="btn sm act-action" href={now.href} data-testid="dashboard-finding-action">
                        {now.label}
                      </A>
                    ) : (
                      <button type="button" class="btn sm act-action" data-testid="dashboard-finding-action" onClick={() => setClock(now.clock)}>
                        {now.label}
                      </button>
                    );
                  }}
                </Show>
              </div>
            );
          }}
        </For>
        <Show when={actCount() > Math.min(ROWS, rows().length)}>
          <div class="attention-row more">
            <A href={paths.discovery({ severity: "act" })} data-testid="dashboard-findings-more">
              {t("dashboard.attention.more", { count: actCount() - Math.min(ROWS, rows().length) })}
            </A>
          </div>
        </Show>
      </Show>
      <Switch>
        <Match when={clear()}>
          <div class="attention-row clear" data-testid="dashboard-clear">
            <Icon name="check" size="sm" class="ok-glyph" />
            <strong class="ok-word">{t("dashboard.attention.clear")}</strong>
            <span class="attention-text">{t("dashboard.attention.clear_text")}</span>
          </div>
        </Match>
        <Match when={either("failed")}>
          <div class="attention-row" role="alert" data-testid="dashboard-unread">
            <Icon name="alert" size="sm" />
            <strong>{t("dashboard.attention.unread")}</strong>
            <span class="attention-text">{t("dashboard.attention.unread_text")}</span>
            <button type="button" class="btn sm attention-link" onClick={readAgain}>
              {t("common.action.retry")}
            </button>
          </div>
        </Match>
        <Match when={either("part")}>
          <div class="attention-row" data-testid="dashboard-not-shown">
            <Icon name="info" size="sm" />
            <strong>{t("dashboard.attention.not_shown")}</strong>
            <span class="attention-text">{t("dashboard.attention.not_shown_text")}</span>
          </div>
        </Match>
      </Switch>
      <Show when={clock()}>{(node) => <ClockConfirm node={node().node} nodeId={node().id} onClose={() => setClock(null)} onDone={act.again} />}</Show>
      <Show when={review() > 0}>
        <div class="attention-row review" data-testid="dashboard-proposals" data-count={review()}>
          <Icon name="proposal" size="sm" class="review-glyph" />
          <strong class="review-word">{t("dashboard.attention.review", { count: review() })}</strong>
          <span class="attention-text">{reviewAreas()}</span>
          <A class="attention-link" href={paths.discovery({ severity: "review" })} data-testid="dashboard-proposals-link">
            {t("dashboard.attention.review_link")}
          </A>
        </div>
      </Show>
    </section>
  );
}
