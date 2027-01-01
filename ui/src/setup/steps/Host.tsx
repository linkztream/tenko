import { Icon } from "../../components/Icon";
import { t } from "../../i18n";
import { FOCUS } from "../gates";
import { ProblemNotice } from "../parts";
import { validateHostName, type HostNameProblem } from "../validate";
import { useWizard } from "../controller";

const PROBLEM = {
  empty: "setup.host.error.empty",
  address: "setup.host.error.address",
  chars: "setup.host.error.chars",
  length: "setup.host.error.length",
} as const satisfies Record<HostNameProblem, string>;

/** Step 4: the host name (certificate name and passkey relying party), and where TLS is set. */
export function Host() {
  const w = useWizard();
  const check = () => validateHostName(w.state.hostName);
  const problem = () => {
    const c = check();
    return w.state.hostName.trim() !== "" && !c.ok ? c.problem : null;
  };
  const helpText = (): string => {
    const p = problem();
    return p === null ? t("setup.host.help") : t(PROBLEM[p]);
  };

  return (
    <div>
      <p class="wz-lede">{t("setup.host.lede")}</p>
      <ProblemNotice step={3} />

      <div class="wz-blk tight">
        <div class="field wz-host">
          <label for={FOCUS.hostName}>{t("setup.host.label")}</label>
          <input
            id={FOCUS.hostName}
            data-testid="field-host-name"
            class="input mono"
            classList={{ bad: problem() !== null }}
            value={w.state.hostName}
            placeholder={t("setup.host.placeholder", { name: w.node()?.name ?? "tenko" })}
            onInput={(e) => w.setState("hostName", e.currentTarget.value)}
            autocomplete="off"
            autocapitalize="off"
            spellcheck={false}
            aria-required="true"
            aria-invalid={problem() !== null ? "true" : undefined}
            aria-describedby="wz-host-help"
          />
          <span class="help" classList={{ bad: problem() !== null }} id="wz-host-help">
            {helpText()}
          </span>
        </div>
      </div>

      <div class="wz-blk">
        <h2>{t("setup.tls.title")}</h2>
        <p class="wz-help ink" data-testid="setup-tls-where">
          {t("setup.tls.where")}
        </p>
      </div>

      <div class="wz-blk after">
        <div class="note">
          <Icon name="lock" size="sm" />
          <div class="grow">{t("setup.tls.passkey_note")}</div>
        </div>
      </div>
    </div>
  );
}
