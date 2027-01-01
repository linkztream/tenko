// The read-only "DNS records" block of the host and address pages (WP4.5): for each address, the
// A (IPv4) or AAAA (IPv6) records of its DNS name in the zone with the longest matching suffix,
// and the PTR of its reverse name in the reverse zone that holds it; "no zone in Tenko" where
// none matches. In a network smaller than /24 the reverse name is an alias, which IPAM writes for
// every address (RFC 2317): the block shows that.
// IPAM writes and removes its records some seconds after an address changes (WP4.4): until it has,
// the block reads again for a minute, and says "not yet" no longer than that, since something can
// keep IPAM from writing. A read that fails does not count. It does not follow the `dns` events,
// which name no zone and come with every dynamic update. Nothing shows while the DNS module is off,
// or when the server does not answer the DNS routes (501 until WP4.2, 403 without `dns.read`).
import { A } from "@solidjs/router";
import { createEffect, createMemo, createResource, createSignal, For, on, onCleanup, Show } from "solid-js";
import type { Address } from "../api/types";
import { listRecords, listZones, type RecordData, type RrSet, type Zone } from "../dns/api";
import { recordText, relativeName, reverseName, zoneFor } from "../dns/model";
import { dnsPaths } from "../dns/paths";
import { t } from "../i18n";
import { moduleRunning } from "../updates/modules";

export interface DnsAddress {
  ip: string;
  dns_name?: string | null | undefined;
  status?: Address["status"];
  meta?: Pick<Address["meta"], "deleted">;
}

interface Lookup {
  zone: Zone | undefined;
  /** The owner looked up: the DNS name, or the reverse name of the address. */
  owner: string | undefined;
  sets: RrSet[];
  /** IPAM has not written its record here yet, or not removed it. */
  waits: boolean;
}

interface Row {
  ip: string;
  forward: Lookup;
  reverse: Lookup;
}

const AGAIN_MS = 3_000;
const AGAIN_MAX = 20;

/** Whether IPAM publishes the address. */
const published = (a: DnsAddress) => !!a.dns_name && !a.meta?.deleted && a.status !== "planned";

/** `own`: whether a record is the one of this address. */
async function lookup(owner: string | undefined, zones: readonly Zone[], type: string, wanted: boolean, own: (r: RecordData) => boolean): Promise<Lookup> {
  const zone = owner ? zoneFor(owner, zones) : undefined;
  if (!zone || !owner) return { zone, owner, sets: [], waits: false };
  const sets = (await listRecords(zone.id, { name: relativeName(owner, zone.name) })).filter((s) => s.name === owner && (s.type === type || s.type === "CNAME"));
  const alias = sets.some((s) => s.type === "CNAME");
  const there = sets.some((s) => (wanted || s.origin === "ipam") && s.records.some(own));
  // IPAM writes in primary zones only, and nothing beside an alias.
  return { zone, owner, sets, waits: zone.kind === "primary" && !alias && there !== wanted };
}

async function load(addresses: readonly DnsAddress[]): Promise<Row[]> {
  const { items: zones } = await listZones();
  return Promise.all(
    addresses.map(async (a) => {
      const name = a.dns_name?.trim().toLowerCase().replace(/\.$/, "") || undefined;
      const [forward, reverse] = await Promise.all([
        lookup(name, zones, a.ip.includes(":") ? "AAAA" : "A", published(a), (r) => "address" in r && r.address === a.ip),
        lookup(reverseName(a.ip), zones, "PTR", published(a), (r) => !name || ("target" in r && r.target === name)),
      ]);
      return { ip: a.ip, forward, reverse };
    }),
  );
}

function Records(props: { lookup: Lookup; reading: boolean; kind: "forward" | "reverse" }) {
  return (
    <Show when={props.lookup.owner} fallback={<span class="muted">–</span>}>
    <Show
      when={props.lookup.zone}
      fallback={
        <span class="muted" data-testid="host-dns-none" data-kind={props.kind}>
          {t("hosts.dns.no_zone")}
        </span>
      }
    >
      {(zone) => (
        <Show
          when={props.lookup.sets.length > 0}
          fallback={
            <span class="muted" data-testid="host-dns-empty" data-kind={props.kind}>
              {props.reading && props.lookup.waits ? t("hosts.dns.no_records", { zone: zone().name }) : "–"}
            </span>
          }
        >
          <div>
            <For each={props.lookup.sets}>
              {(set) => (
                <For each={set.records}>
                  {(r) => (
                    <div data-testid="host-dns-record" data-kind={props.kind} data-key={`${set.type} ${recordText(r)}`}>
                      <span class="mono">{set.type}</span> <span class="mono">{recordText(r)}</span>{" "}
                      <span class="muted">{t(`hosts.dns.origin.${set.origin}`)}</span>
                    </div>
                  )}
                </For>
              )}
            </For>
          </div>
          <A href={dnsPaths.zone(zone().id)} class="mono" data-testid="host-dns-zone" data-kind={props.kind}>
            {zone().name}
          </A>
        </Show>
      )}
    </Show>
    </Show>
  );
}

/** The block: shown only when the zones could be read. */
export function DnsRecords(props: { addresses: readonly DnsAddress[] }) {
  const source = createMemo(() => moduleRunning("dns") && props.addresses.length > 0 && props.addresses.map((a) => `${a.ip} ${a.dns_name ?? ""} ${published(a)}`).join(","));
  /** The reads that may still come. */
  const [left, setLeft] = createSignal(AGAIN_MAX);
  const [rows, { refetch }] = createResource<Row[], string>(source, async (_, { value, refetching }) => {
    if (!refetching || !value) return load(props.addresses);
    // A read again that fails or says the same leaves the block as it is: a row drawn anew loses its focus.
    const again = await load(props.addresses).catch(() => undefined);
    if (!again) return value;
    setLeft(left() - 1);
    return JSON.stringify(again) === JSON.stringify(value) ? value : again;
  });
  createEffect(on(source, () => setLeft(AGAIN_MAX)));
  const timer = setInterval(() => {
    if (left() === 0 || document.hidden || rows.loading || rows.error) return;
    if (!rows.latest?.some((row) => row.forward.waits || row.reverse.waits)) return;
    void refetch();
  }, AGAIN_MS);
  onCleanup(() => clearInterval(timer));
  return (
    <Show when={source() !== false && !rows.error && rows.latest}>
      {(list) => (
        <section class="page-section" aria-labelledby="host-dns-title" data-testid="host-dns">
          <h2 id="host-dns-title">{t("hosts.dns.title")}</h2>
          <div class="table-wrap">
            <table class="plain">
              <thead>
                <tr>
                  <th>{t("hosts.dns.col.address")}</th>
                  <th>{t("hosts.dns.col.forward")}</th>
                  <th>{t("hosts.dns.col.reverse")}</th>
                </tr>
              </thead>
              <tbody>
                <For each={list()}>
                  {(row) => (
                    <tr data-testid="host-dns-row" data-key={row.ip}>
                      <td class="mono">{row.ip}</td>
                      <td>
                        <Records lookup={row.forward} reading={left() > 0} kind="forward" />
                      </td>
                      <td>
                        <Records lookup={row.reverse} reading={left() > 0} kind="reverse" />
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>
      )}
    </Show>
  );
}
