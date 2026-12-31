// The settings tab of a scope: enabled, the lease times with "use the server's", authoritative,
// the server identifier, the shared network, restricted, the classes the scope admits and the
// description, saved with the scope's revision; DDNS as read-only text; and how full the scope is.
// A DHCPv6 scope (WP9.4) has neither a server identifier nor admitted classes (both are DHCPv4
// only; a line says so) and shows a pool of 2^32 addresses or more as a power of two.
// Only what changed is sent. The server cannot take back an authoritative setting or a server
// identifier once the scope has one, so the form does not offer to.
import { A } from "@solidjs/router";
import { createResource, createSignal, For, Show, untrack } from "solid-js";
import { createLiveQuery, kept } from "../api/live";
import { ErrorNotice, ReadAgain } from "../components/Notice";
import { toast } from "../components/toast";
import { formatDateTime, formatNumber, t } from "../i18n";
import { parseIp } from "../ipam/ip";
import { mayWriteDhcp } from "./access";
import { getUtilization, listClasses, listSharedNetworks, updateScope, type Scope, type ScopePatch } from "./api";
import { createLeaseDraft, LeaseChoice, leaseProblem, PreferredCut } from "./LeaseFields";
import { draftOfLease, isV6, leaseOfDraft, percentOf, sameLease, secsOf, type LeaseField } from "./model";
import { Check, describedBy, errorFor, Field, fieldErrors, hasField } from "./Parts";
import { dhcpPaths } from "./paths";
import { boolOf, triOf, TriSelect, type Tri } from "./ScopeDialogs";
import { createShownScope } from "./shownScope";
import { NIL_ID } from "./types";
import { V4Only } from "./v6/V4Only";
import { leaseWords, poolCountWords } from "./words";

function Utilization(props: { prefix: string }) {
  const query = createLiveQuery({
    topics: ["dhcp"],
    fetch: async (signal) => ({ value: await getUtilization(props.prefix, signal) }),
  });
  const figures = kept(query);
  return (
    <section class="page-section" aria-labelledby="dhcp-util-title" data-testid="scope-utilization">
      <h2 id="dhcp-util-title">{t("dhcp.util.title")}</h2>
      <ReadAgain error={query.value.error} busy={query.value.loading} onRetry={query.refetch} />
      <Show when={figures()}>
        {(u) => (
          <>
            <dl class="kv dhcp-kv">
              <For each={[["pool_size", u().pool_size, u().pool_bits], ["leased", u().leased], ["reserved", u().reserved], ["abandoned", u().abandoned], ["free", u().free, u().pool_bits]] as const}>
                {([key, value, bits]) => (
                  <>
                    <dt>{t(`dhcp.util.${key}`)}</dt>
                    <dd class="num" data-testid={`util-${key}`} data-value={String(value)} data-bits={bits === null || bits === undefined ? undefined : String(bits)}>
                      {poolCountWords(value, bits)}
                    </dd>
                  </>
                )}
              </For>
              <dt>{t("dhcp.util.percent")}</dt>
              <dd class="num" data-testid="util-percent" data-value={String(percentOf(u().utilization))}>
                {formatNumber(u().utilization, { style: "percent" })}
              </dd>
              {/* WP9.2: the delegation pools of a DHCPv6 scope count prefixes, not addresses. */}
              <Show when={u().pd}>
                {(pd) => (
                  <>
                    <dt>{t("dhcp.util.pd")}</dt>
                    <dd class="num" data-testid="util-pd" data-leased={String(pd().leased)} data-size={String(pd().pool_size)} data-value={String(percentOf(pd().utilization))}>
                      {t("dhcp.util.pd_words", { leased: formatNumber(pd().leased), size: formatNumber(pd().pool_size) })}
                    </dd>
                  </>
                )}
              </Show>
            </dl>
            <p class="muted">{t("dhcp.util.at", { time: formatDateTime(u().at) })}</p>
          </>
        )}
      </Show>
    </section>
  );
}

export function SettingsTab(props: { scope: Scope; onSaved: (scope: Scope) => void }) {
  const [shown, setShown] = createShownScope(() => props.scope);
  const initial = untrack(shown);
  const writable = () => mayWriteDhcp();
  const [shared, { refetch: readShared }] = createResource(() => listSharedNetworks());
  const [classes, { refetch: readClasses }] = createResource(() => listClasses());
  const networks = kept(shared);
  const classList = kept(classes);
  const { settings, read: server, readAgain, server: serverLease, lease, setLease } = createLeaseDraft(initial.lease);

  const [enabled, setEnabled] = createSignal(initial.enabled ?? true);
  const [inherit, setInherit] = createSignal(!initial.lease);
  const [authoritative, setAuthoritative] = createSignal<Tri>(triOf(initial.authoritative));
  const [serverId, setServerId] = createSignal(initial.server_id ?? "");
  const [network, setNetwork] = createSignal(initial.shared_network ?? "");
  const [restricted, setRestricted] = createSignal(initial.restricted ?? false);
  const [admitted, setAdmitted] = createSignal<string[]>([...(initial.classes ?? [])]);
  const [description, setDescription] = createSignal(initial.description ?? "");
  const [errors, setErrors] = createSignal<Record<string, string>>({});
  const [leaseErrors, setLeaseErrors] = createSignal<Partial<Record<LeaseField, string>>>({});
  const [error, setError] = createSignal<unknown>();
  const [busy, setBusy] = createSignal(false);

  const toggleInherit = (on: boolean) => {
    setInherit(on);
    const base = serverLease();
    if (!on && !shown().lease && base) setLease(draftOfLease(base));
  };
  const toggleClass = (id: string, on: boolean) => setAdmitted((list) => (on ? [...list, id] : list.filter((x) => x !== id)));

  /** What the form would send, and what is wrong with it. */
  const drafted = () => {
    const scope = shown();
    const e: Record<string, string> = {};
    const le: Partial<Record<LeaseField, string>> = {};
    const patch: ScopePatch = {};
    if (enabled() !== (scope.enabled ?? true)) patch.enabled = enabled();
    if (inherit()) {
      if (scope.lease) patch.clear_lease = true;
    } else {
      const parsed = leaseOfDraft(lease(), scope.lease);
      if (!parsed.ok) le[parsed.field] = leaseProblem(parsed.problem);
      else if (!sameLease(parsed.lease, scope.lease)) patch.lease = parsed.lease;
    }
    const auth = boolOf(authoritative());
    if (auth !== undefined && auth !== scope.authoritative) patch.authoritative = auth;
    const id = serverId().trim();
    if (id !== (scope.server_id ?? "")) {
      const ip = parseIp(id);
      if (id === "") e.server_id = t("dhcp.check.server_id_clear");
      else if (!ip || ip.version !== 4) e.server_id = t("dhcp.check.server_id");
      else patch.server_id = id;
    }
    if (network() !== (scope.shared_network ?? "")) patch.shared_network = network() === "" ? NIL_ID : network();
    if (restricted() !== (scope.restricted ?? false)) patch.restricted = restricted();
    const was = [...(scope.classes ?? [])].sort().join(",");
    if ([...admitted()].sort().join(",") !== was) patch.classes = admitted();
    if (description().trim() !== (scope.description ?? "")) patch.description = description().trim();
    return { patch, e, le };
  };
  const unsaved = () => Object.values(drafted()).some((part) => Object.keys(part).length > 0);

  let form!: HTMLFormElement;
  /** Save is in view when the field it refuses may not be. */
  const toInvalid = () => form.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();

  const save = async (event: Event) => {
    event.preventDefault();
    if (busy() || !writable()) return;
    const { patch, e, le } = drafted();
    setErrors(e);
    setLeaseErrors(le);
    setError(undefined);
    if (Object.keys(e).length > 0 || Object.keys(le).length > 0) return toInvalid();
    if (Object.keys(patch).length === 0) {
      toast({ kind: "info", title: t("dhcp.scope.unchanged") });
      return;
    }
    setBusy(true);
    try {
      const next = await updateScope(shown(), patch);
      setShown(next);
      toast({ kind: "ok", title: t("dhcp.scope.saved", { network: next.cidr }) });
      props.onSaved(next);
    } catch (err) {
      const fields = fieldErrors(err);
      if (hasField(fields, ["server_id", "shared_network", "description", "lease"])) {
        setErrors(fields);
        toInvalid();
      } else setError(err);
    } finally {
      setBusy(false);
    }
  };

  const lockedAuth = () => shown().authoritative !== undefined && shown().authoritative !== null;
  return (
    <>
      <form ref={form} class="page-body dhcp-form" data-testid="scope-settings" onSubmit={(ev) => void save(ev)} novalidate>
        <section class="page-section" aria-labelledby="dhcp-scope-title">
          <h2 id="dhcp-scope-title">{t("dhcp.scope.settings")}</h2>
          <Check id="enabled" label={t("dhcp.scope.field.enabled")} checked={enabled()} onChange={setEnabled} disabled={!writable()} help={t("dhcp.scope.field.enabled_help")} />
          <LeaseChoice
            id="lease"
            inherit={inherit()}
            onInherit={toggleInherit}
            value={lease()}
            onChange={setLease}
            keep={shown().lease}
            disabled={!writable()}
            errors={{ ...leaseErrors(), ...(errorFor(errors(), "lease") && !leaseErrors().default ? { default: errorFor(errors(), "lease") } : {}) }}
            serverWords={serverLease() && t("dhcp.lease.server_now", { lease: leaseWords(serverLease()!) })}
          />
          <ReadAgain error={settings.error} busy={settings.loading} testid="scope-lease-retry" onRetry={readAgain} />
          <PreferredCut preferred={props.scope.v6?.preferred_secs} valid={inherit() ? serverLease()?.default_secs : secsOf(lease().default)} />
          <Show when={isV6(props.scope)}>
            <p class="muted" data-testid="scope-v6-lease-note">
              {t("dhcp.v6.lease_note")}{" "}
              <A href={dhcpPaths.scope(props.scope.prefix, "v6")} data-testid="scope-v6-link">
                {t("dhcp.v6.lease_link")}
              </A>
            </p>
          </Show>
          <TriSelect
            id="authoritative"
            label={t("dhcp.scope.field.authoritative")}
            value={authoritative()}
            onChange={setAuthoritative}
            server={server()?.authoritative}
            lockInherit={lockedAuth()}
            disabled={!writable()}
            help={t("dhcp.scope.field.authoritative_help")}
          />
          <Show when={!isV6(props.scope)} fallback={<V4Only part="server_id" text={t("dhcp.v6.no_server_id")} />}>
            <Field id="server_id" label={t("dhcp.scope.field.server_id")} error={errorFor(errors(), "server_id")} help={t("dhcp.scope.field.server_id_help")}>
              <input
                id="dhcp-f-server_id"
                class="input mono"
                value={serverId()}
                disabled={!writable()}
                spellcheck={false}
                autocomplete="off"
                aria-invalid={errors().server_id ? "true" : undefined}
                aria-describedby={describedBy("server_id", errors().server_id, "help")}
                data-testid="field-server_id"
                onInput={(ev) => setServerId(ev.currentTarget.value)}
              />
            </Field>
          </Show>
          <Field id="shared_network" label={t("dhcp.scope.field.shared_network")} error={errorFor(errors(), "shared_network")}>
            <select
              id="dhcp-f-shared_network"
              class="select"
              disabled={!writable()}
              aria-invalid={errorFor(errors(), "shared_network") ? "true" : undefined}
              aria-describedby={describedBy("shared_network", errorFor(errors(), "shared_network"))}
              data-testid="field-shared_network"
              onChange={(ev) => setNetwork(ev.currentTarget.value)}
            >
              <option value="" selected={network() === ""}>
                {t("dhcp.scope.shared_none")}
              </option>
              {/* The network that the scope is in, also while its name is not known: the select would show "none". */}
              <Show when={network() !== "" && !networks()?.items.some((n) => n.id === network())}>
                <option value={network()} selected>
                  {network().slice(0, 8)}
                </option>
              </Show>
              <For each={networks()?.items ?? []}>
                {(n) => (
                  <option value={n.id} selected={n.id === network()}>
                    {n.name}
                  </option>
                )}
              </For>
            </select>
            <ReadAgain error={shared.error} busy={shared.loading} testid="scope-networks-retry" onRetry={() => void readShared()} />
          </Field>
          <Check id="restricted" label={t("dhcp.scope.field.restricted")} checked={restricted()} onChange={setRestricted} disabled={!writable()} help={t("dhcp.scope.field.restricted_help")} />
          <Show when={!isV6(props.scope)} fallback={<V4Only part="classes" />}>
            <fieldset class="dhcp-classes" data-testid="scope-classes">
              <legend>{t("dhcp.scope.field.classes")}</legend>
              <ReadAgain error={classes.error} busy={classes.loading} testid="scope-classes-retry" onRetry={() => void readClasses()} />
              <Show when={(classList()?.items.length ?? 0) > 0} fallback={<Show when={classList()}><p class="muted">{t("dhcp.scope.no_classes")}</p></Show>}>
                <For each={classList()?.items ?? []}>
                  {(c) => (
                    <label class="choice">
                      <input
                        type="checkbox"
                        checked={admitted().includes(c.id)}
                        disabled={!writable()}
                        data-testid="scope-class"
                        data-key={c.name}
                        onChange={(ev) => toggleClass(c.id, ev.currentTarget.checked)}
                      />{" "}
                      <span class="mono">{c.name}</span>
                    </label>
                  )}
                </For>
                <span class="help">{t("dhcp.scope.field.classes_help")}</span>
              </Show>
            </fieldset>
          </Show>
          <Field id="description" label={t("dhcp.field.description")} error={errorFor(errors(), "description")}>
            <input
              id="dhcp-f-description"
              class="input"
              value={description()}
              disabled={!writable()}
              aria-invalid={errorFor(errors(), "description") ? "true" : undefined}
              aria-describedby={describedBy("description", errorFor(errors(), "description"))}
              data-testid="field-description"
              onInput={(ev) => setDescription(ev.currentTarget.value)}
            />
          </Field>
          {/* WP8.6: the DDNS settings have their own tab. */}
          <p class="muted" data-testid="scope-ddns" data-key={props.scope.ddns?.enabled ? "on" : "off"}>
            {props.scope.ddns?.enabled ? t("dhcp.scope.ddns_line_on") : t("dhcp.scope.ddns_line_off")}{" "}
            <A href={dhcpPaths.scope(props.scope.prefix, "ddns")} data-testid="scope-ddns-link">
              {t("dhcp.scope.ddns_link")}
            </A>
          </p>
          <Show when={writable()}>
            <div class="dhcp-actions" classList={{ unsaved: unsaved() }}>
              <ErrorNotice error={error()} />
              <button type="submit" class="btn primary" disabled={busy()} data-testid="scope-save">
                {t("dhcp.scope.save")}
              </button>
              <span role="status" data-testid="scope-unsaved">
                {unsaved() ? t("dhcp.scope.unsaved") : ""}
              </span>
            </div>
          </Show>
        </section>
      </form>
      <div class="page-body">
        <Utilization prefix={props.scope.prefix} />
      </div>
    </>
  );
}
