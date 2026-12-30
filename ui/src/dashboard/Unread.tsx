// The line of a panel whose answer could not be read or is too old to be believed (shell/known.ts), with
// "Try again". It stands above what the panel read before. Test id `dashboard-unread-<panel>`.
import { Show } from "solid-js";
import { Icon } from "../components/Icon";
import { t } from "../i18n";
import type { Reading } from "../shell/known";

export function Unread(props: { reading: Reading<unknown>; panel: string }) {
  return (
    <Show when={props.reading.standing() === "failed"}>
      <p class="dash-unread" role="status" data-testid={`dashboard-unread-${props.panel}`}>
        <Icon name="alert" size="sm" />
        <span>{t("dashboard.unread")}</span>
        <button type="button" class="btn sm" onClick={() => props.reading.again()}>
          {t("common.action.retry")}
        </button>
      </p>
    </Show>
  );
}
