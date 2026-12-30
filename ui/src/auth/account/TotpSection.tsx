import { createSignal, Show } from "solid-js";
import { api } from "../../api/client";
import { isApiError } from "../../api/problem";
import type { FactorEnrolled, TotpEnrollment } from "../../api/types";
import { ConfirmDialog } from "../../components/Dialog";
import { Icon } from "../../components/Icon";
import { QrCode } from "../../components/QrCode";
import { toast } from "../../components/toast";
import { formatNumber, t } from "../../i18n";
import { session } from "../session";
import type { MethodsData } from "./data";
import { copyText, describeError, Refused } from "./shared";

/** The secret in blocks of four characters, easier to read and to type. */
export function groupSecret(secret: string): string {
  return (secret.replace(/\s+/g, "").match(/.{1,4}/g) ?? []).join(" ");
}

/** Only an `otpauth:` link is offered to the device; anything else is not a provisioning URI. */
function provisioningLink(uri: string): string | undefined {
  return uri.startsWith("otpauth://") ? uri : undefined;
}

/** The authenticator app (TOTP): status, set-up with the key and a first code, removal, replacement (IAM-06). */
export function TotpSection(props: {
  data: MethodsData;
  onCodes: (codes: string[]) => void;
  onReauthenticate: () => void;
  /** Leads to the change of the password that also removes the app. */
  onReplaceWithPassword: () => void;
}) {
  const [enrollment, setEnrollment] = createSignal<TotpEnrollment | null>(null);
  const [code, setCode] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<unknown>(null);
  // What the open dialog is about.
  const [asking, setAsking] = createSignal<"remove" | "replace" | null>(null);
  const [removeError, setRemoveError] = createSignal<unknown>(null);
  const [refusedLast, setRefusedLast] = createSignal(false);
  let codeInput: HTMLInputElement | undefined;
  let startButton: HTMLButtonElement | undefined;

  const start = async () => {
    setError(null);
    setBusy(true);
    try {
      setEnrollment(await api.post("/api/v1/auth/totp/enroll/start"));
      setCode("");
    } catch (err) {
      if (isApiError(err, "auth.totp.already_enrolled")) props.data.setTotp(true);
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const cancel = () => {
    setEnrollment(null);
    setError(null);
    setCode("");
    queueMicrotask(() => startButton?.focus());
  };

  const verify = async (e: Event) => {
    e.preventDefault();
    const current = enrollment();
    if (!current) return;
    const digits = code().replace(/\s+/g, "");
    if (!digits) {
      codeInput?.focus();
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const res: FactorEnrolled = await api.post("/api/v1/auth/totp/enroll/finish", {
        body: { enrollment_id: current.enrollment_id, code: digits },
      });
      setEnrollment(null);
      setCode("");
      props.data.setTotp(true);
      toast({ title: t("account.totp.enabled"), kind: "ok" });
      if (res.recovery_codes?.length) props.onCodes(res.recovery_codes);
      if (res.reauthenticate) props.onReauthenticate();
    } catch (err) {
      if (isApiError(err, "auth.challenge_invalid")) {
        setEnrollment(null);
        setError(t("account.totp.expired"));
      } else if (isApiError(err, "auth.step_up_required")) {
        // No code finishes this set-up any more, only a new sign-in.
        setEnrollment(null);
        setError(err);
      } else {
        setError(err);
        setCode("");
        codeInput?.focus();
      }
    } finally {
      setBusy(false);
    }
  };

  const ask = (what: "remove" | "replace") => {
    setRemoveError(null);
    setRefusedLast(false);
    setAsking(what);
  };

  /** Removes the app, and says whether it is gone. */
  const remove = async (): Promise<boolean> => {
    setRemoveError(null);
    setBusy(true);
    try {
      await api.delete("/api/v1/auth/totp");
      setAsking(null);
      props.data.setTotp(false);
      toast({ title: t("account.totp.removed"), kind: "ok" });
      return true;
    } catch (err) {
      if (isApiError(err, "auth.totp.not_enrolled")) props.data.setTotp(false);
      setRefusedLast(isApiError(err, "auth.factor.last_required"));
      if (!refusedLast()) setRemoveError(err);
      else if (asking() === "remove") setRemoveError(t("account.totp.remove_refused"));
      return false;
    } finally {
      setBusy(false);
    }
  };

  /**
   * The server neither removes the last factor that the profile needs nor enrolls a second app
   * beside the first, so the only way to a new app is the password change that removes the factors.
   */
  const needsPassword = () =>
    asking() === "replace" &&
    (refusedLast() ||
      (props.data.keys()?.length === 0 && !["pin", "password"].includes(session()?.required_strength ?? "password")));

  const confirm = async () => {
    if (needsPassword()) {
      setAsking(null);
      props.onReplaceWithPassword();
      return;
    }
    const replacing = asking() === "replace";
    if ((await remove()) && replacing) await start();
  };

  return (
    <section class="page-section" aria-label={t("account.totp.title")}>
      <div class="factor">
        <div class="info">
          <h2>
            {t("account.totp.name")}
            <Show when={props.data.totp() !== undefined}>
              <span
                classList={{ tag: true, ok: props.data.totp() === true }}
                data-testid="account-totp-status"
                data-key={props.data.totp() ? "on" : "off"}
              >
                <Icon name={props.data.totp() ? "check" : "x"} size="xs" />
                {props.data.totp() ? t("account.totp.status_on") : t("account.totp.status_off")}
              </span>
            </Show>
          </h2>
          <p class="help12">{t("account.totp.lede")}</p>
        </div>
        <div class="act">
          <Show
            when={props.data.totp() === true}
            fallback={
              <Show when={enrollment() === null}>
                <button
                  ref={startButton}
                  data-testid="account-totp-setup"
                  type="button"
                  class="btn"
                  disabled={busy()}
                  onClick={() => void start()}
                >
                  {t("account.totp.setup")}
                </button>
              </Show>
            }
          >
            <button type="button" class="btn sm" onClick={() => ask("replace")} data-testid="account-totp-replace">
              {t("account.totp.replace")}
            </button>
            <button type="button" class="btn sm" onClick={() => ask("remove")} data-testid="account-totp-remove">
              {t("common.action.remove")}
            </button>
          </Show>
        </div>
      </div>

      <Refused error={enrollment() === null ? error() : null} />

      <Show when={enrollment()}>
        {(enroll) => (
          <div class="acct-panel" role="group" aria-labelledby="acct-totp-setup">
            <h3 id="acct-totp-setup">{t("account.totp.setup_title")}</h3>
            <p>{t("account.totp.scan_or_key")}</p>
            <div class="acct-qr">
              <QrCode text={enroll().otpauth_uri} label={t("account.totp.qr_label")} />
            </div>

            <div class="field">
              <span class="label" id="acct-totp-key-label">
                {t("account.totp.key")}
              </span>
              <div class="form-row" role="group" aria-labelledby="acct-totp-key-label">
                <code class="secret acct-secret" data-testid="account-totp-secret">
                  {groupSecret(enroll().secret)}
                </code>
                <button type="button" class="btn sm" onClick={() => void copyText(enroll().secret)}>
                  <Icon name="copy" size="sm" />
                  {t("common.action.copy")}
                </button>
              </div>
              <span class="help">
                {t("account.totp.params", {
                  digits: formatNumber(enroll().params.digits),
                  period: formatNumber(enroll().params.period),
                  algorithm: enroll().params.algorithm.toUpperCase(),
                })}
              </span>
            </div>

            <Show when={provisioningLink(enroll().otpauth_uri)}>
              {(link) => (
                <p>
                  <a class="acct-link" href={link()}>
                    <Icon name="link" size="sm" />
                    {t("account.totp.open_link")}
                  </a>
                </p>
              )}
            </Show>

            <form class="form" onSubmit={(e) => void verify(e)} novalidate>
              <div class="field">
                <label for="acct-totp-code">{t("account.totp.code")}</label>
                <input
                  ref={codeInput}
                  id="acct-totp-code"
                  data-testid="field-totp-code"
                  class="input mono acct-code"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  spellcheck={false}
                  aria-invalid={error() ? "true" : undefined}
                  aria-describedby={error() ? "acct-totp-error" : undefined}
                  value={code()}
                  onInput={(e) => setCode(e.currentTarget.value)}
                />
              </div>
              <Show when={error()}>
                <div class="note bad" role="alert" id="acct-totp-error" data-testid="account-totp-error">
                  <Icon name="alert" size="sm" />
                  <span class="grow">{describeError(error())}</span>
                </div>
              </Show>
              <div class="form-row">
                <button type="submit" class="btn primary" disabled={busy()} data-testid="account-totp-verify">
                  {t("account.totp.verify")}
                </button>
                <button type="button" class="btn ghost" onClick={cancel}>
                  {t("common.action.cancel")}
                </button>
              </div>
            </form>
          </div>
        )}
      </Show>

      <Show when={asking()}>
        {(what) => (
          <ConfirmDialog
            title={what() === "replace" ? t("account.totp.replace_title") : t("account.totp.remove_title")}
            body={
              <>
                <Show
                  when={needsPassword()}
                  fallback={<p>{what() === "replace" ? t("account.totp.replace_body") : t("account.totp.remove_body")}</p>}
                >
                  <p>{t("account.totp.replace_last")}</p>
                  <ol>
                    <li>{t("account.totp.replace_step_password")}</li>
                    <li>{t("account.totp.replace_step_setup")}</li>
                  </ol>
                  <p>{t("account.totp.replace_ends")}</p>
                </Show>
                <Refused error={removeError()} />
              </>
            }
            confirmLabel={
              needsPassword()
                ? t("account.totp.replace_go")
                : what() === "replace"
                  ? t("account.totp.replace")
                  : t("common.action.remove")
            }
            cancelLabel={t("common.action.cancel")}
            danger={!needsPassword()}
            busy={busy()}
            onConfirm={() => void confirm()}
            onClose={() => setAsking(null)}
          />
        )}
      </Show>
    </section>
  );
}
