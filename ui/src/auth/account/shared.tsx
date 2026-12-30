// Pieces the account pages share: error wording, reading live lists, copying a secret and
// the dialog that shows recovery codes exactly once.
import { createSignal, Show } from "solid-js";
import { api } from "../../api/client";
import type { LiveQuery } from "../../api/live";
import { errorMessage, isApiError } from "../../api/problem";
import { paths } from "../../app/paths";
import { Dialog } from "../../components/Dialog";
import { Notice } from "../../components/Notice";
import { RecoveryCodes } from "../../components/RecoveryCodes";
import { toast } from "../../components/toast";
import { t } from "../../i18n";
import { establish } from "../session";
import { SignInAgain } from "../SignInAgain";
import { CeremonyError } from "../webauthn";

/** The translated message of any error of the account pages, including passkey ceremonies; a text is one already. */
export function describeError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof CeremonyError) return t(`auth.signin.ceremony.${err.reason}`);
  return errorMessage(err);
}

/**
 * Why an act on the sign-in methods was refused. A sign-in that is too old for the act comes
 * with the button that renews it.
 */
export function Refused(props: { error: unknown }) {
  return (
    <Show when={props.error}>
      <Show
        when={isApiError(props.error, "auth.step_up_required")}
        fallback={
          <Notice kind="bad" role="alert" testid="error-notice" code={isApiError(props.error) ? props.error.code : undefined}>
            {describeError(props.error)}
          </Notice>
        }
      >
        <SignInAgain
          back={paths.account("security")}
          title={t("account.step_up.title")}
          body={t("account.step_up.body")}
          button={t("account.step_up.button")}
          testid="account-step-up"
          buttonTestid="account-sign-in-again"
        />
      </Show>
    </Show>
  );
}

/**
 * The newest value of a live query without suspending the page on a refetch;
 * undefined during the first load and after a failed load.
 */
export function latest<T>(query: LiveQuery<T>): T | undefined {
  return query.value.error ? undefined : query.value.latest;
}

/** Copies a secret to the clipboard and says whether it worked. */
export async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    toast({ title: t("common.action.copied"), kind: "ok" });
  } catch {
    toast({ title: t("common.copy_failed"), kind: "bad" });
  }
}

/**
 * Reads the session again so the flags and the banner follow a change made here (a new
 * password clears `password_change_required`). Best effort: the page works without it.
 */
export async function refreshSession(): Promise<void> {
  try {
    await establish(await api.get("/api/v1/auth/session"));
  } catch {
    // The next navigation reads the session again.
  }
}

/**
 * Recovery codes, shown once (IAM-06). The dialog does not close, not even with Esc, until
 * the person confirms the codes are saved.
 */
export function CodesDialog(props: { codes: readonly string[]; fileBase: string; onClose: () => void }) {
  const [saved, setSaved] = createSignal(false);
  const close = () => {
    if (saved()) props.onClose();
  };
  return (
    <Dialog label={t("account.codes.title")} onClose={close} class="dialog wide" testid="dialog-recovery-codes">
      <h2 class="dialog-title">{t("account.codes.title")}</h2>
      <div class="dialog-body">
        <p>{t("account.codes.lede")}</p>
        <RecoveryCodes codes={props.codes} fileBase={props.fileBase} saved={saved()} onSavedChange={setSaved} />
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn primary" disabled={!saved()} onClick={close} data-testid="recovery-close">
          {t("common.action.close")}
        </button>
      </div>
    </Dialog>
  );
}
