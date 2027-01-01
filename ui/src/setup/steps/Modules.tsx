// Step 6, "What is this installation for?" (OPS-25): the product modules this installation runs.
// All four are selected until the operator clears one, and at least one stays selected. The
// choice is sent after setup, with the session it creates. The roles are not a choice of setup:
// the node has those of its `tenko.toml`, and the step says where they are changed.
import { For } from "solid-js";
import { t } from "../../i18n";
import { MODULE_NAMES, type ModuleName } from "../../updates/modules";
import { MODULES_FOCUS } from "../../updates/wizardModules";
import { ProblemNotice } from "../parts";
import { useWizard } from "../controller";

const NAME = {
  ipam: "setup.modules.ipam.name",
  dns: "setup.modules.dns.name",
  dhcp: "setup.modules.dhcp.name",
  discovery: "setup.modules.discovery.name",
} as const satisfies Record<ModuleName, string>;

const DESCRIPTION = {
  ipam: "setup.modules.ipam.description",
  dns: "setup.modules.dns.description",
  dhcp: "setup.modules.dhcp.description",
  discovery: "setup.modules.discovery.description",
} as const satisfies Record<ModuleName, string>;

export function Modules() {
  const w = useWizard();
  return (
    <div>
      <ProblemNotice step={5} />

      <div class="wz-blk tight">
        <h2>
          <span id="wz-modules-title">{t("setup.modules.title")}</span>
          <span class="aside">{t("setup.modules.aside")}</span>
        </h2>
        <div role="group" aria-labelledby="wz-modules-title">
          <For each={MODULE_NAMES}>
            {(module) => (
              <label class="wz-choice multi">
                <input
                  id={module === "ipam" ? MODULES_FOCUS : undefined}
                  data-testid="setup-module"
                  data-key={module}
                  class="cb"
                  type="checkbox"
                  checked={w.state.modules[module]}
                  onChange={(e) => w.setModule(module, e.currentTarget.checked)}
                />
                <span>
                  <span class="t">{t(NAME[module])}</span>
                  <span class="d">{t(DESCRIPTION[module])}</span>
                </span>
              </label>
            )}
          </For>
        </div>
        <p class="wz-help gap" data-testid="setup-roles-where">
          {t("setup.roles.where")}
        </p>
      </div>

      <div class="wz-blk">
        <h2 id="wz-cluster-title">{t("setup.cluster.title")}</h2>
        <div role="radiogroup" aria-labelledby="wz-cluster-title">
          <label class="wz-choice">
            <input class="wz-rd" type="radio" name="wz-cluster" value="new" checked />
            <span>
              <span class="t">{t("setup.cluster.new")}</span>
              <span class="d">{t("setup.cluster.new_description")}</span>
            </span>
            <span />
          </label>
          <label class="wz-choice">
            <input class="wz-rd" type="radio" name="wz-cluster" value="join" disabled />
            <span>
              <span class="t">
                {t("setup.cluster.join")}
                <span class="tag">{t("setup.cluster.later")}</span>
              </span>
              <span class="d">{t("setup.cluster.join_description")}</span>
            </span>
            <span />
          </label>
        </div>
      </div>
    </div>
  );
}
