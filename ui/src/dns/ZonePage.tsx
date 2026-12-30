// One zone (/dns/zones/:id/:tab?): its name, kind and serving state and the serial it serves,
// the actions (import a zone file, export one, delete the zone; flip a secondary zone to primary,
// release the frozen names or make the open names of a primary zone static, which the finding
// about them opens with `?act=make-static`) and four tabs: the records,
// the settings (SOA, apex NS, serial policy), the history and DNSSEC (WP6.3), and for a primary
// zone the owners of its names (secure dynamic updates). The zone follows the `dns`
// topic; a 501 of the API (WP4.2 not landed) or the module switched off shows the notice.
import { A, useNavigate, useParams, useSearchParams } from "@solidjs/router";
import { createMemo, createSignal, For, Match, Show, Switch, untrack } from "solid-js";
import { createLiveQuery, latest } from "../api/live";
import { decodeSegment } from "../app/paths";
import { currentInView } from "../components/currentInView";
import { Icon } from "../components/Icon";
import { PageHead } from "../components/PageHead";
import { toast } from "../components/toast";
import { t } from "../i18n";
import { exportZoneFile, getZone, servedSerial, type Zone } from "./api";
import { mayWriteDns } from "./access";
import { DnsNav } from "./DnsNav";
import { DnsProblem, downloadText, ZoneChips } from "./Parts";
import { dnsPaths, type ZoneTab } from "./paths";
import { OwnersTab } from "./OwnersTab";
import { RecordsTab } from "./RecordsTab";
import { DeleteZoneDialog } from "./ZoneDialogs";
import { FlipZoneDialog, mayFlip, mayRelease, ReleaseZoneDialog } from "./ZoneFlip";
import { MakeStaticDialog, mayMakeStatic } from "./ZoneMakeStatic";
import { DnssecTab } from "./dnssec/DnssecTab";
import { HistoryTab, SettingsTab } from "./ZoneSettings";
import { errorMessage } from "../api/problem";
import "./dns.css";

const TABS: readonly ZoneTab[] = ["records", "owners", "settings", "history", "dnssec"];

export default function ZonePage() {
  const params = useParams<{ id: string; tab?: string }>();
  // The route starts the page over for another zone (App.tsx), with no edits that wait for the zone before.
  const id = untrack(() => decodeSegment(params.id));
  const navigate = useNavigate();
  const [search, setSearch] = useSearchParams<{ act?: string }>();
  const tab = (): ZoneTab => (TABS.includes(params.tab as ZoneTab) ? (params.tab as ZoneTab) : "records");
  const [deleting, setDeleting] = createSignal(false);
  const [exporting, setExporting] = createSignal(false);
  const [acting, setActing] = createSignal<"flip" | "release" | "make-static" | null>(null);

  const query = createLiveQuery({
    topics: ["dns"],
    // The event of a write of records or owners names no object: it can be about this zone.
    relevant: (e) => {
      const named = [...e.objects, ...e.deleted];
      return named.length === 0 || named.some((o) => o.kind === "zone" && o.id === id);
    },
    fetch: async (signal) => {
      const zone = await getZone(id, signal);
      return { value: zone, revision: zone.revision };
    },
  });
  // The zone last read stays while a later read fails: the records tab holds edits that nobody sent yet.
  const zone = createMemo<Zone | undefined>((last) => latest(query) ?? last);
  const [saved, setSaved] = createSignal<Zone | null>(null);
  // A save answers the new zone before the event arrives; show it at once. At the same revision the zone that
  // was read wins: records, their serial and their origins change without moving the zone's revision.
  const current = () => {
    const z = zone();
    const s = saved();
    return s && z && s.id === z.id && s.revision > z.revision ? s : z;
  };

  const doExport = async (z: Zone) => {
    setExporting(true);
    try {
      downloadText(`${z.name}.zone`, await exportZoneFile(z.id));
    } catch (err) {
      toast({ kind: "bad", title: t("dns.export.failed"), body: errorMessage(err) });
    } finally {
      setExporting(false);
    }
  };

  return (
    <div class="page dns-page" data-testid="page-dns-zone" data-id={id}>
      <DnsNav />
      <Show
        when={current()}
        fallback={
          <>
            <PageHead title={t("dns.zones.title")} />
            <div class="page-body">
              <Show when={query.value.error} fallback={<p class="muted">{t("common.loading")}</p>}>
                <DnsProblem error={query.value.error} />
              </Show>
            </div>
          </>
        }
      >
        {(z) => (
          <>
            <PageHead
              crumbs={<A href={dnsPaths.zones()}>{t("dns.zones.title")}</A>}
              title={<span class="mono" data-testid="zone-name">{z().name}</span>}
              sub={
                <>
                  <ZoneChips zone={z()} />{" "}
                  <span class="muted" data-testid="zone-header-serial" data-key={String(servedSerial(z()) ?? "")}>
                    {t("dns.zone.serial", { serial: String(servedSerial(z()) ?? "–") })}
                  </span>
                </>
              }
              actions={
                <>
                  <Show when={mayWriteDns()}>
                    <A class="btn" href={dnsPaths.zoneImport(z().id)} data-testid="dns-zone-import">
                      <Icon name="export" />
                      {t("dns.do.import")}
                    </A>
                  </Show>
                  <button type="button" class="btn" data-testid="dns-zone-export" disabled={exporting()} onClick={() => void doExport(z())}>
                    <Icon name="download" />
                    {t("dns.do.export")}
                  </button>
                  <Show when={mayWriteDns() && mayFlip(z())}>
                    <button type="button" class="btn" data-testid="dns-zone-flip" onClick={() => setActing("flip")}>
                      {t("dns.zone.flip.action")}
                    </button>
                  </Show>
                  <Show when={mayWriteDns() && mayRelease(z())}>
                    <button type="button" class="btn" data-testid="dns-zone-release" onClick={() => setActing("release")}>
                      {t("dns.zone.release.action")}
                    </button>
                  </Show>
                  <Show when={mayWriteDns() && mayMakeStatic(z())}>
                    <button type="button" class="btn" data-testid="dns-zone-make-static" onClick={() => setActing("make-static")}>
                      {t("dns.zone.make_static.action")}
                    </button>
                  </Show>
                  <Show when={mayWriteDns()}>
                    <button type="button" class="btn danger" data-testid="dns-zone-delete" onClick={() => setDeleting(true)}>
                      <Icon name="trash" />
                      {t("dns.do.delete")}
                    </button>
                  </Show>
                </>
              }
            />
            <div ref={currentInView} class="tabs" role="tablist" aria-label={t("dns.zone.tabs")}>
              <For each={TABS.filter((name) => name !== "owners" || z().kind === "primary")}>
                {(name) => (
                  <button
                    type="button"
                    role="tab"
                    aria-selected={tab() === name}
                    data-testid={`zone-tab-${name}`}
                    onClick={() => navigate(dnsPaths.zone(z().id, name))}
                  >
                    {t(`dns.zone.tab.${name}`)}
                  </button>
                )}
              </For>
            </div>
            <DnsProblem error={query.value.error} />
            <Switch>
              <Match when={tab() === "records"}>
                <RecordsTab zone={z()} onWritten={() => query.refetch()} />
              </Match>
              <Match when={tab() === "owners" && z().kind === "primary"}>
                <OwnersTab zone={z()} />
              </Match>
              <Match when={tab() === "settings"}>
                <SettingsTab
                  zone={z()}
                  onSaved={(next) => {
                    setSaved(next);
                    query.refetch();
                  }}
                />
              </Match>
              <Match when={tab() === "history"}>
                <HistoryTab zone={z()} />
              </Match>
              <Match when={tab() === "dnssec"}>
                <DnssecTab
                  zone={z()}
                  onSaved={(next) => {
                    setSaved(next);
                    query.refetch();
                  }}
                />
              </Match>
            </Switch>
            <Show when={acting() === "flip"}>
              <FlipZoneDialog zone={z()} onClose={() => setActing(null)} onDone={() => { setActing(null); query.refetch(); }} />
            </Show>
            <Show when={acting() === "release"}>
              <ReleaseZoneDialog zone={z()} onClose={() => setActing(null)} onDone={() => { setActing(null); query.refetch(); }} />
            </Show>
            <Show when={acting() === "make-static" || (search.act === "make-static" && mayWriteDns())}>
              <MakeStaticDialog
                zone={z()}
                onClose={() => {
                  setActing(null);
                  if (search.act) setSearch({ act: undefined }, { replace: true });
                }}
                onWritten={() => query.refetch()}
              />
            </Show>
            <Show when={deleting()}>
              <DeleteZoneDialog
                zone={z()}
                onClose={() => setDeleting(false)}
                onDone={() => {
                  setDeleting(false);
                  navigate(dnsPaths.zones());
                }}
              />
            </Show>
          </>
        )}
      </Show>
    </div>
  );
}
