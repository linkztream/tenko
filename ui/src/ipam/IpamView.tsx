// The IPAM view (/ipam and /ipam/prefixes/<network>/<length>): the prefix tree of the VRF in
// view on the left, the selected prefix on the right (design: shell-and-ipam mockup).
// `[` focuses the tree and `]` the grid. A prefix in the URL is looked up in the VRF in view
// (or the `vrf` of the link); when it exists in other VRFs only, the view switches to it, unless
// the link names a VRF, and when several VRFs have it, it asks which one.
import { useNavigate, useParams, useSearchParams } from "@solidjs/router";
import { createEffect, createMemo, createResource, createSignal, For, on, onCleanup, onMount, Show, untrack } from "solid-js";
import { api } from "../api/client";
import { events } from "../api/events";
import { may } from "../auth/gate";
import { createLiveQuery, kept, latest } from "../api/live";
import { fetchAll } from "../api/paginate";
import type { Prefix, TreeNode, Vlan, Vrf } from "../api/types";
import { decodeSegment, paths } from "../app/paths";
import { Icon } from "../components/Icon";
import { ReadAgain } from "../components/Notice";
import { t } from "../i18n";
import { isTyping } from "../shell/keyboard";
import { useCommands } from "../shell/commands";
import { IpamNav } from "./IpamNav";
import { PrefixForm } from "./prefix/PrefixForm";
import { PrefixPane } from "./prefix/PrefixPane";
import { VrfOverview } from "./prefix/VrfOverview";
import { useScope } from "./scope";
import { ScopeSwitcher } from "./ScopeSwitcher";
import { PrefixTree, useTree } from "./tree/PrefixTree";
import { createVlanStyles } from "./vlan/palette";
import "./ipam.css";

/** VLANs by id with their colors, for the chips of the tree and the prefix pane. */
export function useVlans() {
  const live = createLiveQuery<Vlan[]>({
    topics: ["ipam"],
    relevant: (e) => [...e.objects, ...e.deleted].some((o) => o.kind === "vlan"),
    fetch: async (signal) => {
      const all = await fetchAll<Vlan>("/api/v1/vlans", { signal });
      return { value: all.items, revision: all.revision as number };
    },
  });
  const read = kept(live);
  const list = () => read() ?? [];
  const styles = createVlanStyles(() => list().map((v) => v.vid));
  const byId = createMemo(() => new Map(list().map((v) => [v.id, v])));
  return {
    list,
    error: () => live.value.error as unknown,
    refetch: live.refetch,
    vlanOf: (id: string) => {
      const v = byId().get(id);
      return v ? { vid: v.vid, name: v.name, style: styles().get(v.vid) } : undefined;
    },
  };
}

export default function IpamView() {
  const params = useParams();
  const [search, setSearch] = useSearchParams();
  const navigate = useNavigate();
  const scope = useScope();
  const vlans = useVlans();
  const [filter, setFilter] = createSignal("");
  /** The VRF the open form for a new network was opened in; it stays when the address changes. */
  const [creating, setCreating] = createSignal<Vrf>();
  let treeList: HTMLUListElement | undefined;
  /** The part of the pane before that had the focus. */
  let hadFocus: string | undefined;

  const cidr = () => (params.network ? `${decodeSegment(params.network)}/${decodeSegment(params.length)}` : null);
  const linkVrf = () => (typeof search.vrf === "string" ? search.vrf : undefined);

  // A `vrf` in the link selects that VRF once.
  createEffect(() => {
    const id = linkVrf();
    if (id && scope.vrfById(id) && untrack(scope.vrf)?.id !== id) scope.choose(id);
  });

  // The VRFs that cannot be read again take nothing off the page.
  const vrfId = createMemo<string | undefined>((last) => scope.vrf()?.id ?? last);
  const tree = useTree(vrfId);
  /** The VRF that the prefix of the URL is read in: the one that the link names, also when the view cannot switch to it. */
  const wanted = () => linkVrf() ?? vrfId();
  const noSuchVrf = () => !!linkVrf() && !!scope.data() && !scope.vrfById(linkVrf());

  /** The prefix of the URL in that VRF, or the VRFs that have it. */
  const [found, { refetch }] = createResource(
    () => {
      const c = cidr();
      const v = vrfId() && wanted();
      return c && v ? ([c, v] as const) : false;
    },
    async ([c, v]) => {
      const here = await api.get("/api/v1/prefixes", { query: { vrf: v, within: c, limit: 50 } });
      const exact = here.items.find((p) => p.cidr === c);
      if (exact) return { cidr: c, vrf: v, prefix: exact as Prefix, elsewhere: [] as Prefix[] };
      const all = await api.get("/api/v1/prefixes", { query: { within: c, limit: 200 } });
      return { cidr: c, vrf: v, prefix: null, elsewhere: all.items.filter((p) => p.cidr === c) as Prefix[] };
    },
  );
  /** What was read for the address in view, undefined until it is: a read that fails later keeps it, another address does not. */
  const answer = createMemo<ReturnType<typeof found>>((last) => {
    const f = latest(found) ?? last;
    return f?.cidr === cidr() && f?.vrf === wanted() ? f : undefined;
  });
  /** Why the address in view, or the VRFs, could not be read. */
  const failed = (): unknown => (found.state === "errored" ? found.error : scope.error());

  // Exactly one other VRF has it: show it there. A link that names its VRF names no other network.
  createEffect(() => {
    const f = answer();
    if (f && !f.prefix && !linkVrf() && f.elsewhere.length === 1) scope.choose(f.elsewhere[0]!.vrf);
  });

  // Keep the prefix current: an event that touches it reads it again.
  const off = events.subscribe("ipam", (e) => {
    const id = selected()?.id;
    if (id && [...e.objects, ...e.deleted].some((o) => o.kind === "prefix" && o.id === id)) void refetch();
  });
  onCleanup(off);
  // The network in view is as old as the tree, which says so for the page: it is read again after it.
  createEffect(on(tree.old, (old, was) => void (was && !old && refetch())));

  const selected = () => answer()?.prefix ?? null;
  const node = () => tree.tree()?.nodes.find((n) => n.id === selected()?.id);
  // A new prefix is offered where one could be created; inside a supernet in view, as its child,
  // only when the supernet itself may be written.
  const canAdd = () => {
    if (!may.create("prefix")) return false;
    const current = selected();
    return current?.role === "supernet" ? may.prefix(current.id) : true;
  };

  const open = (n: TreeNode) => navigate(paths.prefix(n.cidr));

  onMount(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || isTyping(e) || e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector("[aria-modal='true']")) return;
      if (e.key === "[") {
        e.preventDefault();
        treeList?.focus();
      } else if (e.key === "]") {
        e.preventDefault();
        document.querySelector<HTMLElement>(".ipam-main table.grid")?.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => document.removeEventListener("keydown", onKey));
  });

  useCommands(() => [
    {
      id: "ipam.new_prefix",
      group: "actions",
      icon: "plus",
      label: () => t("ipam.tree.add"),
      when: canAdd,
      run: () => setCreating(scope.vrf()),
    },
    {
      id: "ipam.focus_tree",
      group: "actions",
      icon: "layers",
      label: () => t("ipam.command.focus_tree"),
      keys: ["["],
      run: () => treeList?.focus(),
    },
  ]);

  return (
    <div class="page ipam-page" data-testid="page-ipam">
      <IpamNav />
      <div class="ipam">
        <aside class="tree-pane" aria-label={t("ipam.tree.label")}>
          <div class="tree-head">
            <ScopeSwitcher scope={scope} onChange={() => navigate(paths.ipam())} />
          </div>
          <div class="tree-head">
            <label class="query tree-filter">
              <Icon name="filter" size="sm" />
              <input
                value={filter()}
                placeholder={t("ipam.tree.filter")}
                aria-label={t("ipam.tree.filter")}
                data-testid="tree-filter"
                spellcheck={false}
                onInput={(e) => setFilter(e.currentTarget.value)}
              />
            </label>
            <Show when={canAdd()}>
              <button
                type="button"
                class="icon-btn"
                aria-label={t("ipam.tree.add")}
                title={t("ipam.tree.add")}
                data-testid="ipam-add-prefix"
                disabled={!scope.vrf()}
                onClick={() => setCreating(scope.vrf())}
              >
                <Icon name="plus" />
              </button>
            </Show>
          </div>
          <PrefixTree
            tree={tree.tree()}
            known={tree.known()}
            error={tree.error() ?? vlans.error()}
            old={tree.old()}
            onRetry={() => {
              if (tree.error() || tree.old()) tree.refetch();
              if (vlans.error()) vlans.refetch();
            }}
            selectedId={selected()?.id}
            filter={filter()}
            onOpen={open}
            onDrop={(n, items) => navigate(paths.move(n.id, items.map((i) => ({ kind: i.kind, id: i.id }))))}
            vlanOf={vlans.vlanOf}
            ref={(el) => (treeList = el)}
          />
          <div class="tree-foot">
            <span class="kbd">[</span> {t("ipam.tree.key_tree")} <span class="kbd">]</span> {t("ipam.tree.key_grid")}
            <span class="grow">{t("ipam.tree.drag_hint")}</span>
          </div>
        </aside>
        <section class="ipam-main" aria-label={cidr() ?? t("ipam.overview.label")}>
          <Show when={failed()}>
            <div class="page-body">
              <ReadAgain error={failed()} busy={found.loading} onRetry={() => void (found.state === "errored" ? refetch() : scope.refetch())} />
            </div>
          </Show>
          <Show
            when={selected()?.id}
            keyed
            fallback={
              <Show when={cidr()} fallback={<VrfOverview scope={scope} tree={tree.tree()} known={tree.known()} failed={!!tree.error()} vlanOf={vlans.vlanOf} onOpen={open} />}>
                <div class="page-body">
                  <Show
                    when={(answer()?.elsewhere.length ?? 0) > 1}
                    fallback={
                      <Show when={!failed()}>
                        <p class="muted" role="status">
                          {answer() || scope.data()?.vrfs.length === 0 ? t(noSuchVrf() ? "ipam.prefix.no_vrf" : "ipam.prefix.not_found", { cidr: cidr() ?? "" }) : t("common.loading")}
                        </p>
                      </Show>
                    }
                  >
                    <p>{t("ipam.prefix.in_several", { cidr: cidr() ?? "" })}</p>
                    <ul class="list">
                      <For each={answer()?.elsewhere ?? []}>
                        {(p) => (
                          <li>
                            <button
                              type="button"
                              class="btn sm"
                              onClick={() => {
                                scope.choose(p.vrf);
                                setSearch({ vrf: p.vrf });
                              }}
                            >
                              {(() => {
                                const v = scope.vrfById(p.vrf);
                                return t("ipam.scope.option", { tenant: scope.tenantOf(v)?.name ?? "", vrf: v?.name ?? p.vrf });
                              })()}
                            </button>
                          </li>
                        )}
                      </For>
                    </ul>
                  </Show>
                </div>
              </Show>
            }
          >
            {(id) => {
              // This network and no other, also for what outlives the pane: a write on its way, an Undo in a toast.
              const prefix = createMemo<Prefix>((last) => (selected()?.id === id ? selected()! : last!));
              // The keys of a person who was in its list, or in the filter of that, go on in the next pane.
              onCleanup(() => {
                const at = document.activeElement;
                const list = at?.closest(".ipam-main table")?.id;
                hadFocus = list ? `#${list}` : at?.closest(".ipam-main .filterbar") ? ".ipam-main .filterbar input" : undefined;
              });
              onMount(() => {
                if (hadFocus && document.activeElement === document.body) document.querySelector<HTMLElement>(hadFocus)?.focus({ preventScroll: true });
              });
              const vrf = () => scope.vrfById(prefix().vrf);
              return (
                <PrefixPane
                  prefix={prefix()}
                  node={node()}
                  tree={tree.tree()}
                  treeKnown={tree.known()}
                  vrf={vrf()}
                  tenant={scope.tenantOf(vrf())?.name}
                  vlanOf={vlans.vlanOf}
                  onChanged={() => {
                    void refetch();
                    tree.refetch();
                  }}
                />
              );
            }}
          </Show>
        </section>
      </div>
      <Show when={creating()} keyed>
        {(vrf) => (
          <PrefixForm
            vrf={vrf}
            parentCidr={selected()?.role === "supernet" ? selected()?.cidr : undefined}
            onClose={() => setCreating(undefined)}
            onDone={(p) => {
              setCreating(undefined);
              tree.refetch();
              // The network that was created, also when the page shows another VRF by now.
              navigate(paths.prefix(p.cidr, p.vrf === vrfId() ? undefined : p.vrf));
            }}
          />
        )}
      </Show>
    </div>
  );
}
