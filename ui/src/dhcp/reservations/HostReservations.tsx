// The DHCP reservations of a host of mode `reserved`, on the host page (docs/dhcp.md, section
// 12.1): one row per live address of the host on a live interface, with what the reservation is
// keyed by (DHCPv4: the interface's client identifier, else its MAC address, else the key a Windows
// DHCP server stored for an imported reservation; DHCPv6, WP9.4: its DUID, else its MAC address),
// the scope the address falls in, whether the reservation is served (the scope is enabled, the dhcp
// role of this server answers and the device has no other address there that it gets instead) and
// the lease on the address with its end, and a warning when another client holds it. A Windows key
// with the active lease of its client offers to reserve by the lease's own identifier instead,
// except while a mirror covers the scope: a takeover compares the reservation with the Windows
// server's until the cut-over. Each row opens the options of its interface, which all its
// reservations share. The block loads lazily with the dhcp words; it follows the `dhcp` topic and
// the addresses and interfaces of IPAM, and it hides itself for a principal who may not read DHCP
// and where the DHCP routes are not there.
import { A } from "@solidjs/router";
import { createEffect, createMemo, createSignal, For, lazy, on, Show } from "solid-js";
import { api } from "../../api/client";
import type { components } from "../../api/generated/schema";
import { createLiveQuery } from "../../api/live";
import { fetchAll } from "../../api/paginate";
import { ApiError } from "../../api/problem";
import type { Address, AddressRow, Host, Interface } from "../../api/types";
import { paths } from "../../app/paths";
import { may } from "../../auth/gate";
import { Addr, Mac } from "../../components/Addr";
import { ErrorNotice, Notice } from "../../components/Notice";
import { formatRelative, t } from "../../i18n";
import { listMirrors } from "../../migrate/api";
import { mayWriteDhcp } from "../access";
import { listScopes, type Scope } from "../api";
import { thisNodeDhcp } from "../leases/api";
import { colons, familyName, historyHref, holderOf, type Lease } from "../leases/model";
import { OptionSetDialog } from "../options/OptionSetDialog";
import { unavailable } from "../Parts";
import { dhcpPaths } from "../paths";
import { mayReserveIn } from "./gate";
import { hasLeaseToRead, heldByReserved, hexDigits, ofOneTakeover, optionSpaceOf, reservationRows, type Identity, type ReservationRow } from "./model";
import "./reservations.css";

// Lazy: the dialog shows this block after its save.
const ReserveDialog = lazy(() => import("./ReserveDialog"));

/** The lease on an address as the lookup found it: the lease, none, or a read that failed. */
type LeaseResult = { kind: "lease"; lease: Lease } | { kind: "none" } | { kind: "failed" };

interface Loaded {
  scopes: Scope[];
  /** Whether the dhcp role of this server answers. */
  serving: boolean;
  /** All interfaces and all addresses of the host; undefined when they could not be read. */
  interfaces: readonly Interface[] | undefined;
  addresses: readonly Address[] | undefined;
  /** By `<vrf>/<address>`. */
  leases: Map<string, LeaseResult>;
  /** The networks of the mirrors' latest snapshots, read only for a Windows key; undefined when they could not be read. */
  mirrored: Set<string> | undefined | null;
}

const keyOf = (address: Pick<Address, "ip" | "vrf">) => `${address.vrf}/${address.ip}`;

/** Whether the dhcp role of this server serves: a server without the role (409 `dhcp.node.not_dhcp`) or without a node (404 `cluster.node.not_found`) does not. */
export async function roleServes(signal: AbortSignal): Promise<boolean> {
  try {
    const node = await thisNodeDhcp(signal);
    return node?.serving ?? false;
  } catch (err) {
    if (err instanceof ApiError && (err.code === "dhcp.node.not_dhcp" || err.code === "cluster.node.not_found")) return false;
    throw err;
  }
}

/** The items of both lists; one that both have is taken from the second. */
const merged = <T extends { id: string }>(a: readonly T[] | undefined, b: readonly T[]) => [...new Map([...(a ?? []), ...b].map((x) => [x.id, x])).values()];

async function readLease(address: Address, signal: AbortSignal): Promise<LeaseResult> {
  try {
    const lease = await api.get("/api/v1/dhcp/leases/{addr}", { path: { addr: address.ip }, query: { vrf: address.vrf }, signal });
    return { kind: "lease", lease };
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    if (err.code === "dhcp.lease.not_found") return { kind: "none" };
    // A principal who may not read the leases, or a server without the routes, shows nothing of the block.
    if (err.status === 403 || unavailable(err)) throw err;
    return { kind: "failed" };
  }
}

/** The value of `data-lease`: the binding state of the lease, or `none`; `unknown` when it could not be read, `loading` while it is read. */
function leaseKind(row: ReservationRow, result: LeaseResult | undefined): string {
  if (!hasLeaseToRead(row.state)) return "none";
  if (!result) return "loading";
  return result.kind === "lease" ? result.lease.state : result.kind === "failed" ? "unknown" : "none";
}

/** Whether an active lease on the address is held by another client than the one the reservation is for. */
function heldByOther(row: ReservationRow, result: LeaseResult | undefined): Lease | undefined {
  if (result?.kind !== "lease" || result.lease.state !== "active" || !row.identity) return undefined;
  return heldByReserved(row.identity, row.iface, result.lease) ? undefined : result.lease;
}

/** The active lease of the client a Windows-keyed reservation is for: its own identifier can replace the key. */
function leaseToReplace(row: ReservationRow, result: LeaseResult | undefined): Lease | undefined {
  if (row.identity?.kind !== "windows" || result?.kind !== "lease" || result.lease.state !== "active" || !result.lease.client) return undefined;
  return heldByReserved(row.identity, row.iface, result.lease) ? result.lease : undefined;
}

/** A read the view can do without: undefined when it fails (an abort still throws). */
export async function optional<T>(read: Promise<T>): Promise<T | undefined> {
  try {
    return await read;
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    return undefined;
  }
}

/** The networks the mirrors cover. */
async function mirroredNetworks(signal: AbortSignal): Promise<Set<string>> {
  return new Set((await listMirrors(signal)).flatMap((m) => (m.scopes ?? []).map((s) => s.cidr)));
}

/** Who holds the lease that is not the reservation's client: the DUID when the reservation is keyed by one, else the MAC address (or the DUID of a client without one). */
function otherClient(row: ReservationRow, lease: Lease): string {
  return row.identity?.kind === "duid" && lease.duid ? colons(lease.duid) : holderOf(lease);
}

function noIdentity(row: ReservationRow): string {
  return row.family === "v6" ? t("dhcp.reservations.identity_none6") : t("dhcp.reservations.identity_none");
}

function identityWord(kind: Identity["kind"]): string {
  switch (kind) {
    case "client_id":
      return t("dhcp.reservations.identity_client_id");
    case "duid":
      return t("dhcp.reservations.identity_duid");
    case "windows":
      return t("dhcp.reservations.identity_windows");
    default:
      return t("dhcp.reservations.identity_mac");
  }
}

function IdentityCell(props: { row: ReservationRow }) {
  return (
    <Show
      when={props.row.identity}
      fallback={
        <span data-testid="host-reservation-identity" data-kind="none">
          {noIdentity(props.row)}
        </span>
      }
    >
      {(identity) => (
        <span data-testid="host-reservation-identity" data-kind={identity().kind}>
          <span class="muted">{identityWord(identity().kind)}</span>{" "}
          <Show when={identity().kind === "mac"} fallback={<span class="mono">{colons(hexDigits(identity().value))}</span>}>
            <Mac value={identity().value} />
          </Show>
        </span>
      )}
    </Show>
  );
}

function ScopeCell(props: { row: ReservationRow }) {
  return (
    <Show
      when={props.row.scope}
      fallback={
        <>
          <span>{t("dhcp.reservations.scope_none")}</span>
          <Show when={mayWriteDhcp()}>
            <div>
              <A href={dhcpPaths.scopes()} data-testid="host-reservation-scopes">
                {t("dhcp.reservations.scope_setup")}
              </A>
            </div>
          </Show>
        </>
      }
    >
      {(scope) => (
        <A class="mono" href={dhcpPaths.scope(scope().prefix)} data-testid="host-reservation-scope" data-key={scope().cidr}>
          {scope().cidr}
        </A>
      )}
    </Show>
  );
}

/** The word for a state that is read from the server: whether the reservation is served. */
function stateWord({ state, gets }: ReservationRow): string {
  switch (state) {
    case "duplicate":
      return t("dhcp.reservations.state_duplicate", { ip: gets ?? "" });
    case "served":
      return t("dhcp.reservations.state_served");
    case "unknown":
      return t("dhcp.reservations.state_unknown");
    case "scope_disabled":
      return t("dhcp.reservations.state_scope_disabled");
    case "not_serving":
      return t("dhcp.reservations.state_not_serving");
    default:
      return "";
  }
}

function ServedCell(props: { row: ReservationRow }) {
  return (
    <Show when={hasLeaseToRead(props.row.state)} fallback={<span class="muted">–</span>}>
      <span class={`tag reservation-state ${props.row.state}`} data-testid="host-reservation-state-tag">
        {stateWord(props.row)}
      </span>
    </Show>
  );
}

function LeaseCell(props: { row: ReservationRow; result: LeaseResult | undefined }) {
  const lease = () => (props.result?.kind === "lease" ? props.result.lease : undefined);
  return (
    <Show when={hasLeaseToRead(props.row.state)} fallback={<span class="muted">–</span>}>
      <Show when={props.result} fallback={<span class="muted">…</span>}>
        <Show when={props.result?.kind === "none"}>
          <span class="muted" data-testid="host-reservation-no-lease">
            {t("dhcp.reservations.lease_none")}
          </span>
        </Show>
        <Show when={props.result?.kind === "failed"}>
          <span class="muted" data-testid="host-reservation-lease-failed">
            {t("dhcp.reservations.lease_failed")}
          </span>
        </Show>
        <Show when={lease()}>
          {(held) => (
            <>
              <span class="tag" data-testid="host-reservation-lease-state" data-key={held().state}>
                {t(`dhcp.leases.state.${held().state}`)}
              </span>
              <Show when={held().state === "active"}>
                {" "}
                <span class="muted">{t("dhcp.reservations.lease_ends", { when: formatRelative(held().ends) })}</span>
              </Show>
            </>
          )}
        </Show>
        <Show when={heldByOther(props.row, props.result)}>
          {(other) => (
            <div class="note warn" role="status" data-testid="host-reservation-mismatch">
              {t("dhcp.reservations.lease_other", { client: otherClient(props.row, other()) })}
            </div>
          )}
        </Show>
      </Show>
    </Show>
  );
}

/** The options of an interface. They outlive its reservations, and the server checks the right on the interface, an IPAM one. */
function InterfaceOptions(props: { host: Host; iface: Interface; addresses: readonly Address[] | undefined; onClose: () => void }) {
  return (
    <OptionSetDialog
      owner={`host:${props.iface.id}`}
      name={`${props.host.name} (${props.iface.name})`}
      space={props.addresses ? optionSpaceOf(props.iface, props.addresses) : "both"}
      canWrite={mayWriteDhcp() && may.host(props.host)}
      onClose={props.onClose}
    >
      <p class="muted" data-testid="reservation-options-help">
        {t("dhcp.reservations.options_help")}
      </p>
      <Show when={ofOneTakeover(props.iface)}>
        <Notice kind="warn" testid="reservation-options-takeover">
          {t("dhcp.reservations.options_takeover")}
        </Notice>
      </Show>
    </OptionSetDialog>
  );
}

export default function HostReservations(props: { host: Host; interfaces: readonly Interface[]; addresses: readonly Address[] }) {
  // The page of one address gives the block that address alone, and its device can get another one of the host's.
  const shownRows = (d: Omit<Loaded, "leases" | "mirrored">) => {
    const shown = new Set(props.addresses.map((a) => a.id));
    const { rows } = reservationRows(merged(d.interfaces, props.interfaces), merged(d.addresses, props.addresses), d.scopes, d.serving);
    // Which address the device gets hangs on all the addresses of the host.
    if (!d.interfaces || !d.addresses) {
      for (const row of rows) if (row.state === "served" || row.state === "duplicate") row.state = "unknown";
    }
    return { rows: rows.filter((row) => shown.has(row.address.id)) };
  };
  const live = createLiveQuery<Loaded>({
    topics: ["dhcp", "ipam"],
    relevant: (e) => e.topic === "dhcp" || [...e.objects, ...e.deleted].some((o) => o.kind === "address" || o.kind === "interface"),
    fetch: async (signal) => {
      const id = props.host.id;
      const [scopes, serving, interfaces, addresses] = await Promise.all([
        listScopes(signal),
        roleServes(signal),
        optional(fetchAll<components["schemas"]["Interface"]>("/api/v1/hosts/{id}/interfaces", { path: { id }, signal })),
        optional(fetchAll<components["schemas"]["Address"]>("/api/v1/addresses", { query: { host: id }, signal })),
      ]);
      const read = { scopes: scopes.items, serving, interfaces: interfaces?.items, addresses: addresses?.items };
      const { rows } = shownRows(read);
      const wanted = rows.filter((r) => hasLeaseToRead(r.state));
      const results = await Promise.all(wanted.map((r) => readLease(r.address, signal)));
      const leases = new Map<string, LeaseResult>();
      wanted.forEach((r, i) => leases.set(keyOf(r.address), results[i] ?? { kind: "failed" }));
      // Only a principal who may reserve is offered the replace, so only such a one reads the mirrors.
      const mirrored = mayWriteDhcp() && rows.some((r) => r.identity?.kind === "windows") ? await optional(mirroredNetworks(signal)) : null;
      return { value: { ...read, leases, mirrored }, revision: scopes.revision };
    },
  });

  // What the rows are made of changes with the host's interfaces and addresses: the leases are read again.
  const signature = createMemo(() =>
    JSON.stringify([
      props.interfaces.map((i) => [i.id, i.mac, i.client_id, i.duid, i.windows_key, i.meta.deleted ? 1 : 0]),
      props.addresses.map((a) => [a.id, a.ip, a.vrf, a.interface, a.status, a.meta.deleted ? 1 : 0]),
    ]),
  );
  createEffect(on(signature, () => live.refetch(), { defer: true }));

  const data = () => live.latest();
  const hidden = () => {
    const err = live.value.error;
    return err instanceof ApiError && (err.status === 403 || unavailable(err));
  };
  const view = createMemo(() => {
    const d = data();
    return d ? shownRows(d) : undefined;
  });
  const scopeIndex = createMemo(() => new Map((data()?.scopes ?? []).map((s) => [s.prefix, s] as const)));
  // Mirrors not read (`null`: no Windows row or no right to reserve when the data was read) offer nothing yet.
  const replaceable = (row: ReservationRow, result: LeaseResult | undefined) =>
    data()?.mirrored !== null && mayReserveIn(row.address.prefix, scopeIndex()) ? leaseToReplace(row, result) : undefined;
  // Why the replace is not offered: a mirror covers the scope (a takeover compares the reservation
  // until the mirror is deleted), or the mirrors could not be read, so that cannot be checked.
  const mirrorNote = (row: ReservationRow) => {
    const mirrored = data()?.mirrored;
    if (!mirrored) return "dhcp.reservations.windows_mirrors_unreadable" as const;
    return row.scope && mirrored.has(row.scope.cidr) ? ("dhcp.reservations.windows_mirrored" as const) : undefined;
  };
  const [replacing, setReplacing] = createSignal<{ address: AddressRow; lease: Lease }>();
  const [optionsOf, setOptionsOf] = createSignal<Interface>();

  return (
    <Show when={!hidden() && (data() !== undefined || live.value.error !== undefined)}>
      <section class="page-section" aria-labelledby="host-reservations-title" data-testid="host-reservations" data-host={props.host.name} data-count={view()?.rows.length ?? 0}>
        <h2 id="host-reservations-title">{t("dhcp.reservations.title")}</h2>
        <ErrorNotice error={live.value.error} />
        <Show when={view()}>
          {(v) => (
            <>
              <p class="muted">{t("dhcp.reservations.help")}</p>
              <Show
                when={v().rows.length > 0}
                fallback={
                  <p class="muted" data-testid="host-reservations-empty">
                    {t("dhcp.reservations.empty")}
                  </p>
                }
              >
                <div class="table-wrap">
                  <table class="plain host-reservations">
                    <caption class="sr-only">{t("dhcp.reservations.title")}</caption>
                    <thead>
                      <tr>
                        <th scope="col">{t("dhcp.col.address")}</th>
                        <th scope="col">{t("dhcp.reservations.col_identity")}</th>
                        <th scope="col">{t("dhcp.col.scope")}</th>
                        <th scope="col">{t("dhcp.reservations.col_served")}</th>
                        <th scope="col">{t("dhcp.reservations.col_lease")}</th>
                        <th scope="col">
                          <span class="sr-only">{t("dhcp.optset.col.actions")}</span>
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={v().rows}>
                        {(row) => {
                          const result = () => data()?.leases.get(keyOf(row.address));
                          return (
                            <tr
                              data-testid="host-reservation"
                              data-key={row.address.ip}
                              data-state={row.state}
                              data-lease={leaseKind(row, result())}
                              data-mismatch={heldByOther(row, result()) ? "true" : undefined}
                            >
                              <td>
                                <A href={paths.address(row.address.ip, row.address.vrf)} class="addr-link">
                                  <Addr value={row.address.ip} />
                                </A>{" "}
                                <span class="tag" data-testid="host-reservation-family" data-key={row.family}>
                                  {familyName(row.family)}
                                </span>
                              </td>
                              <td>
                                <IdentityCell row={row} />
                                <Show when={row.identity?.kind === "windows"}>
                                  <div class="muted" data-testid="host-reservation-windows-hint">
                                    {t("dhcp.reservations.windows_hint")}
                                  </div>
                                </Show>
                                <Show when={replaceable(row, result()) && !mirrorNote(row)}>
                                  <div>
                                    <button
                                      type="button"
                                      class="btn sm"
                                      data-testid="host-reservation-windows-replace"
                                      onClick={() => {
                                        const lease = replaceable(row, result());
                                        if (lease) setReplacing({ address: { ...row.address, host: { id: props.host.id, name: props.host.name, mode: props.host.mode, lock: props.host.lock ?? false } }, lease });
                                      }}
                                    >
                                      {t("dhcp.reservations.windows_replace")}
                                    </button>
                                  </div>
                                </Show>
                                <Show when={replaceable(row, result()) && mirrorNote(row)}>
                                  {(note) => (
                                    <div class="muted" data-testid="host-reservation-windows-wait" data-key={note()}>
                                      {t(note())}
                                    </div>
                                  )}
                                </Show>
                              </td>
                              <td>
                                <ScopeCell row={row} />
                              </td>
                              <td>
                                <ServedCell row={row} />
                              </td>
                              <td>
                                <LeaseCell row={row} result={result()} />
                                <Show when={hasLeaseToRead(row.state)}>
                                  <div>
                                    <A href={historyHref(row.address.ip)} data-testid="host-reservation-history">
                                      {t("dhcp.lease.history_link")}
                                    </A>
                                  </div>
                                </Show>
                              </td>
                              <td class="r">
                                <button
                                  type="button"
                                  class="btn sm"
                                  aria-label={t("dhcp.optset.title", { name: `${props.host.name} (${row.iface.name})` })}
                                  data-testid="host-reservation-options"
                                  onClick={() => setOptionsOf(row.iface)}
                                >
                                  {t("dhcp.do.options")}
                                </button>
                              </td>
                            </tr>
                          );
                        }}
                      </For>
                    </tbody>
                  </table>
                </div>
              </Show>
            </>
          )}
        </Show>
        <Show when={optionsOf()}>{(iface) => <InterfaceOptions host={props.host} iface={iface()} addresses={data()?.addresses && merged(data()?.addresses, props.addresses)} onClose={() => setOptionsOf(undefined)} />}</Show>
        <Show when={replacing()}>{(source) => <ReserveDialog source={source()} onClose={() => setReplacing(undefined)} />}</Show>
      </section>
    </Show>
  );
}
