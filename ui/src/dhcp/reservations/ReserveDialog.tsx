// The dialog that reserves an address in DHCP (docs/dhcp.md, section 12.1), opened from the IPAM
// address page, the address list's row menu and the lease list. A reservation is derived from
// IPAM's rows, so the dialog collects them: the host (the address's, the lease's client's, one that
// the person finds by its name or MAC address, or a new one with a name prefilled from the address's
// DNS name, the lease's host name or what the observations saw), the interface (one of the host's,
// or a new one), the MAC address (prefilled from the interface, the lease the dialog was opened from
// or, where no lease is, the observations; a host that has it already is offered, never chosen)
// and an optional client identifier (what the dialog fills in belongs to one device and stays behind
// when another one is chosen), and the status (an active address stays active). Before the
// save it says in sentences what will change, and asks when another device or another host has the
// address or the device gets another reserved address in the network: the save is tried as a dry run first. An
// address inside a DHCP pool is reserved as any other: the pool keeps it for its client (IPAM-23).
// The save is one request (`POST /addresses/reserve`) that writes every row in one batch, so a refusal
// changes nothing. It says what the box showed, and the server refuses it when that is no longer so.
// Afterwards the dialog shows the reservation as the host page does, with the scope and the host.
// Callers show the dialog only to principals who may write IPAM in the address's prefix and DHCP,
// for an address in a prefix with a scope.
import { A } from "@solidjs/router";
import { createEffect, createMemo, createResource, createSignal, For, on, Show } from "solid-js";
import { api } from "../../api/client";
import { latest } from "../../api/live";
import { fetchAll } from "../../api/paginate";
import { ApiError, isApiError, isRefusal } from "../../api/problem";
import type { AddressRow, Host, Interface } from "../../api/types";
import { paths } from "../../app/paths";
import { Dialog } from "../../components/Dialog";
import { ErrorNotice, Notice, ReadAgain } from "../../components/Notice";
import { toast } from "../../components/toast";
import { getSubject } from "../../discovery/api";
import { hostsWithMac } from "../../hosts/byMac";
import { t, tDynamic } from "../../i18n";
import { containsIp, parseCidr, parseIp } from "../../ipam/ip";
import { warningText, writeQuery } from "../../ipam/plan/describe";
import { PlanDialog, type SendOptions } from "../../ipam/plan/PlanDialog";
import { listScopes, type Scope } from "../api";
import { deviceOf, leaseAt } from "../leases/api";
import { TextFilter } from "../leases/Filters";
import { clientIdOf, colons, holds, macOf, type Lease } from "../leases/model";
import { checkMac } from "../model";
import { describedBy, Field } from "../Parts";
import { dhcpPaths } from "../paths";
import HostReservations, { optional, roleServes } from "./HostReservations";
import {
  DEFAULT_INTERFACE,
  draftProblems,
  identityFields,
  macPrefill,
  namePrefill,
  preview,
  reserveRequest,
  statusChoices,
  statusPrefill,
  type Device,
  type HostChoice,
  type InterfaceChoice,
  type ReserveContext,
  type ReserveDraft,
  type ReserveInput,
  type ReserveResponse,
  type ReserveStatus,
  windowsSame,
} from "./reserve";
import "../dhcp.css";
import "./reservations.css";

/** Where the dialog was opened: an IPAM address (read with `expand=host`), a lease, or an address IPAM does not hold. */
export interface ReserveSource {
  address?: AddressRow | undefined;
  lease?: Lease | undefined;
  at?: { ip: string; vrf: string; prefix: string } | undefined;
}

/** The address a source names. */
const placeOf = (s: ReserveSource) => s.address ?? s.at ?? { ip: s.lease?.addr ?? "", vrf: s.lease?.vrf ?? "", prefix: s.lease?.scope ?? "" };

/** The dialog asks before it writes when another device has the address. */
const HELD: readonly string[] = ["dhcp.reservation.leased", "ipam.address.abandoned"];
/** It asks also when DHCP gives the device another reserved address of the network, or another host has the address. */
const ASKED: readonly string[] = [...HELD, "dhcp.reservation.duplicate", "dhcp.reservation.other_host"];

/** Which client has the address, as a request says it: empty for an abandoned address, null when no lease holds it, undefined when that is not known. */
const leasedTo = (lease: Lease | null | undefined) => {
  if (lease?.state === "active") return lease.client?.client_id ?? lease.client?.chaddr ?? lease.duid;
  return lease && (holds(lease) ? "" : null);
};

/** Which reserved host has the address, as a request says it: null when none has it, undefined when the row shows no host for its interface. */
const reservedFor = (row: AddressRow | undefined) => {
  if (row?.interface && !row.host) return undefined;
  return row?.host?.mode === "reserved" ? row.host.id : null;
};

/** What the dialog reads once when it opens. */
interface Loaded {
  ip: string;
  vrf: string;
  /** The IPAM address, when IPAM holds the address. */
  address: AddressRow | undefined;
  scope: Scope | undefined;
  serving: boolean;
  hosts: HostChoice[];
  /** The device the dialog was opened for: the lease's client, else what the observations saw at the address. */
  device: Device;
  /** The hosts that IPAM knows the device as, by its MAC address or its reservation; undefined when that is not known. */
  deviceHosts: readonly string[] | undefined;
  /** Whether the lease's client identity is a guess of a takeover: it is not filled in as the device's own. */
  guessed: boolean;
  leaseHostname: string | undefined;
  observedName: string | undefined;
}

/** The arguments of a preview sentence with the status and the mode in words. */
function localized(args: Readonly<Record<string, string>> | undefined): Record<string, string> {
  const out: Record<string, string> = { ...args };
  if (out.status) out.status = tDynamic(`dhcp.reserve.status.${out.status}`) ?? out.status;
  if (out.mode) out.mode = tDynamic(`dhcp.reserve.mode.${out.mode}`) ?? out.mode;
  return out;
}

const hostWords = (h: HostChoice) => t("dhcp.reserve.host_option", { name: h.name, mode: tDynamic(`dhcp.reserve.mode.${h.mode}`) ?? h.mode });

/** The IPAM address with this value in the VRF, with its host. */
async function findAddress(ip: string, vrf: string): Promise<AddressRow | undefined> {
  // Not `q`: a text search also finds the addresses that name this one, a page or more of them.
  return (await api.get("/api/v1/addresses", { query: { within: ip, vrf, expand: "host" } })).items[0];
}

/** How many hosts the search shows: enough to choose from, and never the whole list. */
const FOUND_LIMIT = 8;

/** Whether a reservation can go to the host. */
const inUse = (h: Host) => !h.meta.deleted && !h.decommissioned;

/** The hosts whose name holds the text, or that have it as a MAC address; `retired` is a decommissioned one when no other has it. */
async function findHosts(text: string): Promise<{ hosts: readonly HostChoice[]; more: boolean; mac?: string; retired?: string | undefined }> {
  const mac = checkMac(text);
  if (mac) {
    const all = await hostsWithMac(mac);
    const hosts = all.filter(inUse);
    return { hosts, more: false, mac, retired: hosts.length === 0 ? all.find((h) => !h.meta.deleted)?.name : undefined };
  }
  const page = await api.get("/api/v1/hosts", { query: { q: text, limit: FOUND_LIMIT } });
  return { hosts: page.items, more: !!page.next_cursor };
}

/** What is gone, or what this account may not read, is left out; a read that failed goes through. */
const unlessRefused = (err: unknown): undefined => {
  if (!isRefusal(err)) throw err;
};

async function load(source: ReserveSource): Promise<Loaded> {
  const lease = source.lease;
  const { ip, vrf, ...place } = placeOf(source);
  const address = source.address ?? (await findAddress(ip, vrf));
  const prefix = address?.prefix ?? place.prefix;
  const signal = new AbortController().signal;
  const [scopes, serving, held, observed, leaseHost] = await Promise.all([
    listScopes(),
    roleServes(signal).catch(unlessRefused),
    // A lease that could not be read may hold the address.
    lease ? true : api.get("/api/v1/dhcp/leases/{addr}", { path: { addr: ip }, query: { vrf } }).then(holds, (err: unknown) => !isApiError(err, "dhcp.lease.not_found")),
    optional(getSubject(ip)),
    lease?.host ? api.get("/api/v1/hosts/{id}", { path: { id: lease.host } }).catch(unlessRefused) : undefined,
  ]);
  const hosts: HostChoice[] = [];
  const own = address?.host;
  if (own) hosts.push({ id: own.id, name: own.name, mode: own.mode });
  if (leaseHost && !leaseHost.meta.deleted && !hosts.some((h) => h.id === leaseHost.id)) hosts.push({ id: leaseHost.id, name: leaseHost.name, mode: leaseHost.mode });
  // Never the device that has the address: a quick yes would reserve it for the old one.
  const guessed = lease?.adopted?.guessed ?? false;
  // The guess is 01 and what the old server stored, which is the MAC address when it is six octets.
  const stored = guessed ? /^01([0-9a-f]{12})$/i.exec(lease?.client?.client_id ?? "")?.[1] : undefined;
  const seen = lease || (!held && !address?.interface) ? observed?.summary : undefined;
  const mac = macPrefill({ leaseMac: macOf(lease?.client), observedMac: seen?.macs[0] ?? (stored && colons(stored)) });
  // The lease names a host only when the client has a reservation in the scope, so IPAM is asked for the MAC address.
  const withMac = checkMac(mac) ? (await optional(hostsWithMac(mac)))?.map((h) => h.id) : undefined;
  return {
    ip,
    vrf,
    address,
    scope: scopes.items.find((s) => s.prefix === prefix),
    serving: serving ?? false,
    hosts,
    device: { mac, clientId: (guessed ? undefined : clientIdOf(lease?.client)) ?? "" },
    deviceHosts: lease?.host ? [lease.host, ...(withMac ?? [])] : withMac,
    guessed,
    leaseHostname: lease?.hostname ?? undefined,
    observedName: seen?.names[0],
  };
}

export default function ReserveDialog(props: { source: ReserveSource; onClose: () => void; onDone?: (result: ReserveResponse) => void }) {
  const [loaded, { refetch }] = createResource(() => load(props.source));
  const [done, setDone] = createSignal<ReserveResponse>();
  // What was reserved, which can be another address than the one the dialog was opened from.
  const ip = () => done()?.address?.ip ?? placeOf(props.source).ip;
  return (
    <Dialog label={t("dhcp.reserve.title", { ip: ip() })} onClose={props.onClose} class="dialog wide dhcp-dialog" testid="dialog-reserve">
      <h2 class="dialog-title">{t("dhcp.reserve.title", { ip: ip() })}</h2>
      <Show
        when={done()}
        fallback={
          <>
            <Show when={loaded.error}>
              <div class="dialog-body">
                <ReadAgain error={loaded.error} busy={loaded.loading} testid="reserve-retry" onRetry={() => void refetch()} />
              </div>
            </Show>
            <Show when={loaded.loading}>
              <div class="dialog-body">
                <p class="muted">{t("dhcp.reserve.loading")}</p>
              </div>
            </Show>
            <Show when={latest(loaded)} keyed>
              {(data) => (
                <ReserveForm
                  data={data}
                  fromLease={!props.source.address && !props.source.at}
                  onClose={props.onClose}
                  onSaved={(result) => {
                    setDone(result);
                    props.onDone?.(result);
                  }}
                />
              )}
            </Show>
          </>
        }
      >
        {(result) => <Reserved result={result()} onClose={props.onClose} />}
      </Show>
    </Dialog>
  );
}

/** After the save: the reservation as the host page shows it, the scope and the host. */
function Reserved(props: { result: ReserveResponse; onClose: () => void }) {
  const host = () => props.result.host as Host | null | undefined;
  const iface = () => props.result.interface as Interface | null | undefined;
  return (
    <div class="dialog-body" data-testid="reserve-done">
      <Notice kind="ok" role="status" testid="reserve-saved">
        {props.result.unchanged
          ? t("dhcp.reserve.saved_unchanged", { ip: props.result.address?.ip ?? "", host: host()?.name ?? "" })
          : t("dhcp.reserve.saved", { ip: props.result.address?.ip ?? "", host: host()?.name ?? "" })}
      </Notice>
      <For each={props.result.warnings}>
        {(w) => (
          <Notice kind="warn" role="status" testid="reserve-warning">
            {warningText(w)}
          </Notice>
        )}
      </For>
      <Show when={host() && iface() && props.result.address}>
        <HostReservations host={host() as Host} interfaces={[iface() as Interface]} addresses={[props.result.address as NonNullable<ReserveResponse["address"]>]} />
      </Show>
      <div class="dialog-actions">
        <Show when={host()}>
          {(h) => (
            <A class="btn" href={paths.host(h().name)} data-testid="reserve-open-host" onClick={() => props.onClose()}>
              {t("dhcp.reserve.open_host", { host: h().name })}
            </A>
          )}
        </Show>
        <button type="button" class="btn primary" data-testid="reserve-close" onClick={() => props.onClose()}>
          {t("common.action.close")}
        </button>
      </div>
    </div>
  );
}

function ReserveForm(props: { data: Loaded; fromLease: boolean; onClose: () => void; onSaved: (result: ReserveResponse) => void }) {
  // eslint-disable-next-line solid/reactivity -- read once: the parent mounts the form anew (keyed) for new data
  const data = props.data;
  const opened = data.hosts[0]?.id ?? "new";
  const device = data.device;
  /** What the person chose and typed; `iface` is empty until the interfaces of the host are read. */
  const [form, setForm] = createSignal<Omit<ReserveDraft, "mac" | "clientId"> & { mac: string | undefined; clientId: string | undefined }>({
    ip: data.ip,
    host: opened,
    newHost: namePrefill({ dnsName: data.address?.dns_name, leaseHostname: data.leaseHostname, observedName: data.observedName }),
    iface: "",
    newInterface: DEFAULT_INTERFACE,
    mac: undefined,
    clientId: undefined,
    status: statusPrefill(data.address?.status),
  });
  const set = <K extends keyof ReserveDraft>(key: K, value: ReserveDraft[K]) => setForm((f) => ({ ...f, [key]: value }));

  // A memo of the host alone, so that typing in the other fields keeps the interface options as they are.
  const hostId = createMemo(() => form().host);
  const [interfaces, { refetch: readInterfaces }] = createResource(
    () => (hostId() !== "new" ? hostId() : undefined),
    async (host) => (await fetchAll<Interface>("/api/v1/hosts/{id}/interfaces", { path: { id: host } })).items.filter((i) => !i.meta.deleted),
  );
  const choices = createMemo((): InterfaceChoice[] =>
    hostId() === "new" ? [] : (latest(interfaces) ?? []).map((i) => ({ id: i.id, name: i.name, mac: i.mac ?? null, client_id: i.client_id ?? null, windows_key: i.windows_key ?? null })),
  );
  /** The interface chosen; until the interfaces are read, the one the address is on. */
  const chosen = createMemo((): InterfaceChoice | undefined => {
    const own = data.address?.interface_detail;
    if (form().iface === "" && own && form().host === data.address?.host?.id) return { id: own.id, name: own.name, mac: own.mac ?? null, client_id: null };
    return choices().find((i) => i.id === form().iface);
  });
  const draft = createMemo((): ReserveDraft => {
    const f = form();
    // The device can be a new host, and the host that IPAM knows it as. When IPAM knows none, it can be the
    // interface chosen, or the first one of its host. Else the person says which device it is.
    const free = f.host === "new" || !!data.deviceHosts?.includes(f.host) || (data.deviceHosts?.length === 0 && (!!chosen() || (f.iface === "new" && choices().length === 0)));
    return { ...f, ...identityFields(f, chosen(), device, free) };
  });
  const [checked, setChecked] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<unknown>();

  // The hosts on offer: those with the MAC address of the field first, then the address's, the lease's and those found.
  const [known, setKnown] = createSignal<readonly HostChoice[]>(data.hosts);
  const mac = createMemo(() => checkMac(draft().mac));
  const [owners] = createResource(mac, async (value) => ({ mac: value, hosts: (await optional(hostsWithMac(value)))?.filter(inUse) }));
  /** The answer for the MAC address of the field; its hosts are undefined when they could not be read. */
  const owned = () => (owners.latest?.mac === mac() ? owners.latest : undefined);
  const macHosts = createMemo((): readonly HostChoice[] => owned()?.hosts ?? []);
  const hosts = createMemo(() => [...new Map([...macHosts(), ...known()].map((h) => [h.id, h])).values()]);

  const [search, setSearch] = createSignal("");
  const [found] = createResource(() => search() || undefined, findHosts);
  let hostSelect!: HTMLSelectElement;
  /** Chooses a host: what the person typed stays; an empty field, and the device's own MAC address typed again, does not count as typed. */
  const choose = (host: HostChoice | undefined, withMac?: string) => {
    if (host) setKnown((list) => (list.some((h) => h.id === host.id) ? list : [...list, host]));
    setForm((f) => ({ ...f, host: host?.id ?? "new", iface: "", mac: withMac ?? (f.mac && checkMac(f.mac) !== device.mac ? f.mac : undefined), clientId: f.clientId || undefined }));
  };
  /** Chooses an interface: its own values take the place of an empty field, and of a MAC address that is the same. */
  const chooseInterface = (pick: InterfaceChoice | undefined) => {
    setForm((f) => ({
      ...f,
      iface: pick?.id ?? "new",
      mac: pick?.mac && (!f.mac || checkMac(f.mac) === pick.mac) ? undefined : f.mac,
      clientId: pick?.client_id && !f.clientId ? undefined : f.clientId,
    }));
  };
  const chooseFound = (host: HostChoice, withMac?: string) => {
    // The host that is chosen already stays as it is; the MAC address it was found by says which interface.
    const iface = host.id === form().host && withMac ? choices().find((i) => i.mac === withMac) : undefined;
    if (host.id !== form().host) choose(host, withMac);
    else if (iface) {
      set("mac", iface.mac ?? "");
      chooseInterface(iface);
    }
    setSearch("");
    hostSelect.focus();
  };

  // From a lease the address may change: the IPAM address of what is typed, read when the field is left.
  const [committedIp, setCommittedIp] = createSignal(data.ip);
  const [typed, { refetch: readTyped }] = createResource(
    () => (props.fromLease && committedIp() !== data.ip ? committedIp() : undefined),
    (value) => (parseIp(value) ? findAddress(value, data.vrf) : Promise.resolve(undefined)),
  );
  /** Nobody knows whether IPAM has the address typed: `latest` still holds the one before, or throws. */
  const unread = () => typed.loading || !!typed.error;
  const address = () => (props.fromLease && committedIp() !== data.ip ? (unread() ? undefined : typed.latest) : data.address);

  // The interface the dialog starts with for a host: the one with the MAC address of the field, or of the device
  // when nothing is typed, else the address's on that host, else its only one, else a new one.
  createEffect(
    on(choices, (list) => {
      const current = draft().iface;
      if (current !== "" && (current === "new" || list.some((i) => i.id === current))) return;
      if (draft().host !== "new" && interfaces.state !== "ready") return;
      const wanted = mac() ?? checkMac(device.mac);
      const pick = list.find((i) => wanted !== null && i.mac === wanted) ?? list.find((i) => i.id === address()?.interface) ?? (list.length === 1 ? list[0] : undefined);
      chooseInterface(pick);
    }),
  );

  const scope = () => data.scope;
  const ctx = createMemo((): ReserveContext | undefined => {
    const s = scope();
    if (!s) return undefined;
    const a = address();
    return {
      address: a ? { ip: a.ip, vrf: a.vrf, status: a.status, interface: a.interface } : undefined,
      vrf: data.vrf,
      hosts: hosts(),
      interfaces: choices(),
      scope: { cidr: s.cidr, enabled: s.enabled !== false },
      serving: data.serving,
    };
  });
  const ipNow = () => address()?.ip ?? draft().ip.trim();
  const outside = () => {
    const s = scope();
    const net = s ? parseCidr(s.cidr) : null;
    const at = parseIp(ipNow());
    return !!net && !!at && !containsIp(net, at);
  };
  const problems = createMemo(() => {
    const c = ctx();
    return c ? draftProblems(draft(), c) : {};
  });
  const shown = (field: keyof ReturnType<typeof problems>) => (checked() ? problems()[field] : undefined);
  const word = (key: string | undefined) => (key ? (tDynamic(key) ?? key) : undefined);
  const sentences = createMemo(() => {
    const c = ctx();
    const all = c ? preview(draft(), c) : [];
    return unread() ? all.filter((s) => s.key !== "dhcp.reserve.will.address_new") : all;
  });
  const blocked = () => !ctx() || outside() || unread() || (draft().host !== "new" && (interfaces.loading || !!interfaces.error));

  /** Whether the box asks, and the device that has the address, when it is known. */
  const [asking, setAsking] = createSignal(false);
  const [holder, setHolder] = createSignal<string>();
  /** The address as the last preview read it, when it is taken from another host. */
  const [taken, setTaken] = createSignal<AddressRow>();
  /** The address, its reserved host and its lease as the last preview showed them: the server refuses a yes to anything else. */
  let seen: ReserveInput["expect"];
  const send = async (o: SendOptions, again = o.dryRun): Promise<ReserveResponse> => {
    try {
      const [row, lease] = o.dryRun ? await Promise.all([findAddress(ipNow(), data.vrf), leaseAt(ipNow(), data.vrf)]) : [];
      if (o.dryRun) seen = { address: row?.ip ?? null, interface: row?.interface ?? null, leased_to: leasedTo(lease), reserved_for: reservedFor(row) };
      const result = await api.post("/api/v1/addresses/reserve", { query: writeQuery(o.dryRun, o.acknowledge), body: { ...reserveRequest(draft(), ctx()!), expect: seen } });
      if (o.dryRun) {
        setHolder(result.warnings.some((w) => HELD.includes(w.code)) ? deviceOf(lease) : undefined);
        setTaken(result.warnings.some((w) => w.code === "dhcp.reservation.other_host") ? row : undefined);
      }
      return result;
    } catch (err) {
      // Something changed between the reads and the preview.
      if (again && isApiError(err, "ipam.plan.stale")) return send(o, false);
      if (o.dryRun) {
        // A preview that fails confirms nothing of what the last one showed.
        setHolder(undefined);
        setTaken(undefined);
      }
      throw err;
    }
  };
  const saved = (result: ReserveResponse) => {
    toast({ kind: "ok", title: t("dhcp.reserve.saved", { ip: result.address?.ip ?? ipNow(), host: result.host?.name ?? "" }) });
    props.onSaved(result);
  };

  /** Saves, or opens the box when there is something to ask. */
  const attempt = async () => {
    const tried = await send({ dryRun: true, acknowledge: [] });
    if (tried.warnings.some((w) => ASKED.includes(w.code))) setAsking(true);
    else saved(await send({ dryRun: false, acknowledge: [] }));
  };

  const save = async (event: Event) => {
    event.preventDefault();
    setChecked(true);
    if (busy() || blocked() || Object.keys(problems()).length > 0) return;
    setBusy(true);
    setError(undefined);
    try {
      // The address changed after the preview: there can be something to ask now.
      await attempt().catch((err: unknown) => (isApiError(err, "ipam.plan.stale") ? attempt() : Promise.reject(err)));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="dialog-body dhcp-form" onSubmit={(e) => void save(e)} novalidate data-testid="reserve-form">
      <Show when={!scope()}>
        <Notice kind="warn" role="status" testid="reserve-no-scope">
          {t("dhcp.reserve.no_scope", { ip: ipNow() })}
        </Notice>
      </Show>
      <Show when={scope()}>
        {(s) => (
          <p data-testid="reserve-scope" data-state={s().enabled === false ? "disabled" : data.serving ? "served" : "not_serving"}>
            {t(s().enabled === false ? "dhcp.reserve.scope_disabled" : data.serving ? "dhcp.reserve.scope_served" : "dhcp.reserve.scope_not_serving", { cidr: s().cidr })}{" "}
            <A href={dhcpPaths.scope(s().prefix)} data-testid="reserve-scope-link">
              {t("dhcp.reserve.scope_link")}
            </A>
          </p>
        )}
      </Show>
      <Show
        when={props.fromLease}
        fallback={
          <p>
            <span class="muted">{t("dhcp.reserve.field.address")}</span> <span class="mono" data-testid="reserve-address">{data.ip}</span>
          </p>
        }
      >
        <Field id="reserve-ip" label={t("dhcp.reserve.field.address")} error={word(shown("ip"))} help={t("dhcp.reserve.field.address_help")}>
          <input
            id="dhcp-f-reserve-ip"
            class="input mono"
            value={draft().ip}
            spellcheck={false}
            autocomplete="off"
            aria-describedby={describedBy("reserve-ip", word(shown("ip")), "help")}
            data-testid="field-reserve-ip"
            onInput={(e) => set("ip", e.currentTarget.value)}
            onChange={(e) => setCommittedIp(e.currentTarget.value.trim())}
          />
        </Field>
        <ReadAgain error={typed.error} busy={typed.loading} testid="reserve-ip-retry" onRetry={() => void readTyped()} />
      </Show>
      <Show when={outside() && scope()}>
        <Notice kind="warn" role="status" testid="reserve-outside">
          {t("dhcp.reserve.outside", { ip: ipNow(), cidr: scope()?.cidr ?? "" })}
        </Notice>
      </Show>

      <Field id="reserve-host" label={t("dhcp.reserve.field.host")}>
        <select ref={hostSelect} id="dhcp-f-reserve-host" class="select" data-testid="field-reserve-host" onChange={(e) => choose(hosts().find((h) => h.id === e.currentTarget.value))}>
          <For each={hosts()}>
            {(h) => (
              <option value={h.id} selected={draft().host === h.id}>
                {hostWords(h)}
              </option>
            )}
          </For>
          <option value="new" selected={draft().host === "new"}>
            {t("dhcp.reserve.host_new")}
          </option>
        </select>
      </Field>
      <div>
        {/* Enter searches; it does not send the form. */}
        <div onKeyDown={(e) => e.key === "Enter" && e.preventDefault()}>
          <TextFilter id="reserve-find" label={t("dhcp.reserve.find")} help={t("dhcp.reserve.find_help")} value={search()} onCommit={setSearch} />
        </div>
        <ErrorNotice error={found.error} />
        <div class="reserve-found" role="status">
          <Show when={search() !== "" && latest(found)}>
            {(result) => (
              <>
                <For each={result().hosts}>
                  {(h) => (
                    <button type="button" class="btn sm" data-testid="reserve-found" data-key={h.name} onClick={() => chooseFound(h, result().mac)}>
                      {hostWords(h)}
                    </button>
                  )}
                </For>
                <Show when={result().hosts.length === 0}>
                  <span class="muted" data-testid={result().retired ? "reserve-find-retired" : "reserve-find-none"}>
                    {result().retired ? t("dhcp.reserve.find_retired", { host: result().retired! }) : t("dhcp.reserve.find_none")}
                  </span>
                </Show>
                <Show when={result().more}>
                  <span class="muted" data-testid="reserve-find-more">
                    {t("dhcp.reserve.find_more")}
                  </span>
                </Show>
              </>
            )}
          </Show>
        </div>
      </div>
      <Show when={draft().host === "new"}>
        <Field id="reserve-new-host" label={t("dhcp.reserve.field.new_host")} error={word(shown("host_name"))}>
          <input
            id="dhcp-f-reserve-new-host"
            class="input"
            value={draft().newHost}
            spellcheck={false}
            autocomplete="off"
            aria-invalid={shown("host_name") ? "true" : undefined}
            aria-describedby={describedBy("reserve-new-host", word(shown("host_name")))}
            data-testid="field-reserve-new-host"
            onInput={(e) => set("newHost", e.currentTarget.value)}
          />
        </Field>
      </Show>
      <Field id="reserve-iface" label={t("dhcp.reserve.field.interface")}>
        <select id="dhcp-f-reserve-iface" class="select" disabled={draft().host === "new"} data-testid="field-reserve-iface" onChange={(e) => chooseInterface(choices().find((i) => i.id === e.currentTarget.value))}>
          <For each={choices()}>
            {(i) => (
              <option value={i.id} selected={draft().iface === i.id}>
                {i.mac ? `${i.name} (${i.mac})` : i.name}
              </option>
            )}
          </For>
          <option value="new" selected={draft().iface === "new"}>
            {t("dhcp.reserve.interface_new")}
          </option>
        </select>
      </Field>
      <ReadAgain error={draft().host !== "new" && interfaces.error} busy={interfaces.loading} testid="reserve-iface-retry" onRetry={() => void readInterfaces()} />
      <Show when={draft().iface === "new" || draft().host === "new"}>
        <Field id="reserve-new-iface" label={t("dhcp.reserve.field.new_interface")} error={word(shown("interface_name"))}>
          <input
            id="dhcp-f-reserve-new-iface"
            class="input"
            value={draft().newInterface}
            spellcheck={false}
            autocomplete="off"
            data-testid="field-reserve-new-iface"
            onInput={(e) => set("newInterface", e.currentTarget.value)}
          />
        </Field>
      </Show>
      <Show when={data.guessed}>
        <Notice kind="info" testid="reserve-guessed">
          {t("dhcp.reserve.guessed")}
        </Notice>
      </Show>
      <Field id="reserve-mac" label={t("dhcp.reserve.field.mac")} error={word(shown("mac") ?? shown("identity"))} help={t("dhcp.reserve.field.mac_help")}>
        <input
          id="dhcp-f-reserve-mac"
          class="input mono"
          value={draft().mac}
          spellcheck={false}
          autocomplete="off"
          placeholder={t("dhcp.example.mac")}
          aria-invalid={shown("mac") || shown("identity") ? "true" : undefined}
          aria-describedby={describedBy("reserve-mac", word(shown("mac") ?? shown("identity")), "help")}
          data-testid="field-reserve-mac"
          onInput={(e) => set("mac", e.currentTarget.value)}
        />
      </Field>
      <Show when={owned() && !owned()?.hosts}>
        <p class="muted" role="status" data-testid="reserve-mac-unread">
          {t("dhcp.reserve.mac_unread")}
        </p>
      </Show>
      <For each={macHosts().filter((h) => h.id !== draft().host)}>
        {(h) => (
          <Notice kind="info" role="status" testid="reserve-mac-host">
            {t("dhcp.reserve.mac_on_host", { host: h.name })}{" "}
            <button type="button" class="btn sm" onClick={() => chooseFound(h, mac() ?? undefined)}>
              {t("dhcp.reserve.use_host", { host: h.name })}
            </button>
          </Notice>
        )}
      </For>
      <Field id="reserve-client-id" label={t("dhcp.reserve.field.client_id")} error={word(shown("client_id"))} help={t("dhcp.reserve.field.client_id_help")}>
        <input
          id="dhcp-f-reserve-client-id"
          class="input mono"
          value={draft().clientId}
          spellcheck={false}
          autocomplete="off"
          aria-invalid={shown("client_id") ? "true" : undefined}
          aria-describedby={describedBy("reserve-client-id", word(shown("client_id")), "help")}
          data-testid="field-reserve-client-id"
          onInput={(e) => set("clientId", e.currentTarget.value)}
        />
      </Field>
      <Show when={ctx() && windowsSame(draft(), ctx()!)}>
        <Notice kind="warn" role="status" testid="reserve-windows-same">
          {t("dhcp.reserve.check.windows_same")}
        </Notice>
      </Show>
      <fieldset class="field" data-testid="field-reserve-status">
        <legend>{t("dhcp.reserve.field.status")}</legend>
        <For each={statusChoices(address()?.status)}>
          {(status: ReserveStatus) => (
            <label class="choice">
              <input type="radio" name="reserve-status" value={status} checked={draft().status === status} onChange={() => set("status", status)} />{" "}
              <span>{tDynamic(`dhcp.reserve.status.${status}`) ?? status}</span>
            </label>
          )}
        </For>
      </fieldset>

      <section class="reserve-preview" aria-labelledby="reserve-preview-title" data-testid="reserve-preview">
        <h3 id="reserve-preview-title">{t("dhcp.reserve.preview")}</h3>
        <ul>
          <For each={sentences()}>
            {(s) => (
              <li data-testid="reserve-sentence" data-key={s.key}>
                {tDynamic(s.key, localized(s.args)) ?? s.key}
              </li>
            )}
          </For>
        </ul>
      </section>

      <Show when={asking()}>
        <PlanDialog
          title={t("dhcp.reserve.title", { ip: ipNow() })}
          confirmLabel={t("dhcp.reserve.anyway")}
          intro={
            <>
              <Show when={holder()}>{(device) => <p data-testid="reserve-holder">{t("dhcp.reserve.holder", { device: device() })}</p>}</Show>
              <Show when={reservedFor(taken()) ? taken()?.host : undefined}>{(old) => <p data-testid="reserve-old-host">{t("dhcp.reserve.old_host", { ip: ipNow(), host: old().name })}</p>}</Show>
              <Show when={taken()?.dns_name}>{(name) => <p data-testid="reserve-dns-name">{t("dhcp.reserve.dns_name", { ip: ipNow(), name: name() })}</p>}</Show>
            </>
          }
          send={send}
          onDone={saved}
          onClose={() => setAsking(false)}
        />
      </Show>
      <ErrorNotice error={error()} />
      <Show when={error() instanceof ApiError && (error() as ApiError).status === 412}>
        <p class="muted">{t("dhcp.reserve.stale")}</p>
      </Show>
      <div class="dialog-actions">
        <button type="button" class="btn ghost" data-testid="form-cancel" onClick={() => props.onClose()}>
          {t("common.action.cancel")}
        </button>
        <button type="submit" class="btn primary" data-testid="form-submit" disabled={busy() || blocked()}>
          {t("dhcp.reserve.save")}
        </button>
      </div>
    </form>
  );
}
