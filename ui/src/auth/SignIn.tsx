import { useNavigate, useSearchParams } from "@solidjs/router";
import { createSignal, For, Match, onCleanup, Show, Switch } from "solid-js";
import { api } from "../api/client";
import { errorMessage, isApiError } from "../api/problem";
import type { SecondFactorMethod } from "../api/types";
import { paths } from "../app/paths";
import { cycleTheme, theme } from "../app/prefs";
import { Icon } from "../components/Icon";
import { Mark, Wordmark } from "../components/Mark";
import { toast } from "../components/toast";
import { availableLocales, locale, setLocale, storeLocale, t } from "../i18n";
import { themeLabel } from "../shell/TopBar";
import { acceptLogin } from "./session";
import { CeremonyError, passkeyBlocker, signInWithPasskey, webauthnAvailable } from "./webauthn";
import "./auth.css";

/** The command for the one administrator of a server who is locked out; it is not translated. */
const UNLOCK_COMMAND = "tenko user unlock <name>";

type Stage = "passkey" | "password" | "second" | "break-glass";

/** The second factors, strongest first: a recovery code is the last resort. */
const PREFERENCE: SecondFactorMethod[] = ["webauthn", "totp", "recovery"];
/** After a passkey failed on this page: the authenticator code first, a recovery code still last. */
const AFTER_PASSKEY_FAILED: SecondFactorMethod[] = ["totp", "webauthn", "recovery"];

/**
 * Sign-in, passkey first (design/mockups/signin.html). A password sign-in continues with
 * the strongest second factor the server lists that works on this page: a passkey, an
 * authenticator code, then a recovery code. Break-glass access (IAM-09) sits behind a link
 * at the bottom.
 */
export default function SignIn() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [stage, setStage] = createSignal<Stage>("passkey");
  const [busy, setBusy] = createSignal(false);
  const [waiting, setWaiting] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [userName, setUserName] = createSignal(typeof params.user === "string" ? params.user : "");
  const [password, setPassword] = createSignal("");
  const [code, setCode] = createSignal("");
  const [challenge, setChallenge] = createSignal<{ id: string; methods: SecondFactorMethod[] } | null>(null);
  // null when no listed factor works here (a passkey alone, on an address it cannot use).
  const [method, setMethod] = createSignal<SecondFactorMethod | null>(null);
  const [retryIn, setRetryIn] = createSignal(0);
  let passwordInput!: HTMLInputElement;
  let userInput!: HTMLInputElement;
  let codeInput!: HTMLInputElement;
  let codeSubmit!: HTMLButtonElement;
  let startOver!: HTMLButtonElement;
  let controller: AbortController | undefined;
  let countdown: ReturnType<typeof setInterval> | undefined;

  onCleanup(() => {
    controller?.abort();
    clearInterval(countdown);
  });

  // Why a passkey cannot work here: known from the page, or learned from a refused ceremony.
  const [blocker, setBlocker] = createSignal(passkeyBlocker());
  const [passkeyFailed, setPasskeyFailed] = createSignal(false);
  /** The listed factors that work on this page, in the order of preference. */
  const usable = () =>
    (passkeyFailed() ? AFTER_PASSKEY_FAILED : PREFERENCE).filter(
      (m) => challenge()?.methods.includes(m) && (m !== "webauthn" || !blocker()),
    );
  /** A recovery code is all that is left: the listed passkey does not work here. */
  const recoveryOnly = () => method() === "recovery" && usable().length === 1;
  const passkeyBlocked = () =>
    blocker() === "unsupported" ? t("auth.signin.second_passkey_unsupported") : t("auth.signin.second_passkey_address");
  /** The step's lead; with no usable factor it says why the passkey cannot work here. */
  const secondLead = (): string => {
    switch (method()) {
      case "totp":
        return t("auth.signin.second_lead_totp");
      case "recovery":
        return recoveryOnly() ? t("auth.signin.second_lead_recovery_only") : t("auth.signin.second_lead_recovery");
      case "webauthn":
        return t("auth.signin.second_lead_passkey");
      default:
        return passkeyBlocked();
    }
  };

  const describe = (err: unknown): string => {
    if (err instanceof CeremonyError) return t(`auth.signin.ceremony.${err.reason}`);
    return errorMessage(err);
  };

  const startCountdown = (seconds: number) => {
    clearInterval(countdown);
    setRetryIn(Math.max(1, Math.ceil(seconds)));
    countdown = setInterval(() => {
      setRetryIn((s) => {
        if (s <= 1) {
          clearInterval(countdown);
          return 0;
        }
        return s - 1;
      });
    }, 1000);
  };

  /** The wait in plain units: minutes from one minute on, seconds below. */
  const retryText = (): string =>
    retryIn() >= 60
      ? t("auth.signin.retry_in_minutes", { minutes: Math.ceil(retryIn() / 60) })
      : t("auth.signin.retry_in", { seconds: retryIn() });

  /** The static help for a locked-out account; it says nothing about any account. */
  const unlockParts = (): string[] => t("auth.signin.locked_host", { command: "" }).split("");

  const fail = (err: unknown) => {
    if (isApiError(err, "auth.throttled")) {
      const fromParams = Number(err.params.retry_after);
      startCountdown(err.retryAfter ?? (Number.isFinite(fromParams) ? fromParams : 20));
      setError(null);
      return;
    }
    if (isApiError(err, "auth.challenge_invalid")) {
      setChallenge(null);
      setStage("password");
    }
    setError(describe(err));
  };

  const passkey = async (breakGlass = false) => {
    setError(null);
    setBusy(true);
    setWaiting(true);
    const ac = (controller = new AbortController());
    const ch = challenge();
    try {
      await acceptLogin(
        await signInWithPasskey({
          signal: ac.signal,
          ...(breakGlass ? { break_glass: true } : {}),
          ...(ch ? { challenge_id: ch.id } : {}),
        }),
      );
    } catch (err) {
      // The page ended the ceremony itself: the user went elsewhere, nothing was refused.
      if (ac.signal.aborted) return;
      if (err instanceof CeremonyError) {
        if (err.reason === "insecure" || err.reason === "unsupported") setBlocker(err.reason);
        setPasskeyFailed(true);
      }
      // A passkey step spends the password's challenge on the server: no code can finish it now.
      if (ch) {
        setChallenge(null);
        setStage("password");
        queueMicrotask(() => passwordInput?.focus());
      }
      fail(err);
    } finally {
      setBusy(false);
      setWaiting(false);
    }
  };

  const submitPassword = async (e: Event) => {
    e.preventDefault();
    if (!userName().trim()) {
      userInput.focus();
      return;
    }
    if (!password()) {
      passwordInput.focus();
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const res = await acceptLogin(
        await api.post("/api/v1/auth/login/password", { body: { user_name: userName().trim(), password: password() } }),
      );
      if (res.status === "second_factor") {
        setChallenge({ id: res.challenge_id, methods: res.methods });
        const first = usable()[0] ?? null;
        setMethod(first);
        setPassword("");
        setStage("second");
        queueMicrotask(() => (first === "webauthn" ? codeSubmit : first ? codeInput : startOver)?.focus());
      }
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  /** Who has an app and still spends a recovery code has perhaps lost it. */
  const offerNewApp = () =>
    toast({
      title: t("auth.signin.recovery_used"),
      body: t("auth.signin.recovery_lost_app"),
      sticky: true,
      actions: [{ label: t("shell.banner.fix"), run: () => navigate(paths.account("security")) }],
    });

  const submitCode = async (e: Event) => {
    e.preventDefault();
    const ch = challenge();
    if (!ch) return;
    if (method() === "webauthn") return void passkey();
    if (!code().trim()) {
      codeInput.focus();
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const path = method() === "totp" ? "/api/v1/auth/login/totp" : "/api/v1/auth/login/recovery";
      await acceptLogin(await api.post(path, { body: { challenge_id: ch.id, code: code().trim() } }));
      if (method() === "recovery" && ch.methods.includes("totp")) offerNewApp();
    } catch (err) {
      setCode("");
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const go = (next: Stage) => {
    controller?.abort();
    setError(null);
    setStage(next);
    if (next !== "second") setChallenge(null);
    if (next === "password") {
      const target = userName() ? passwordInput : userInput;
      queueMicrotask(() => target?.focus());
    }
  };

  const pickLanguage = async (code: string) => {
    storeLocale(code);
    await setLocale(code);
  };

  const secure = () => typeof location === "undefined" || location.protocol === "https:" || location.hostname === "localhost";
  const icon = () => (theme() === "system" ? "system" : theme() === "light" ? "sun" : "moon");

  return (
    <div class="focus-page" data-testid="page-signin">
      <div class="focus-top">
        <button type="button" class="icon-btn" onClick={() => cycleTheme()} aria-label={themeLabel()} title={themeLabel()}>
          <Icon name={icon()} />
        </button>
      </div>
      <main class="focus-center">
        <div class="signin-box">
          <div class="lockup">
            <Mark duo class="mark" label={t("auth.signin.product")} />
            <Wordmark />
          </div>

          <section class="card signin-card" aria-labelledby="signin-title">
            <div>
              <h1 id="signin-title">
                {stage() === "second"
                  ? t("auth.signin.second_title")
                  : stage() === "break-glass"
                    ? t("auth.signin.break_glass_title")
                    : t("auth.signin.title")}
              </h1>
              <p class="lead">
                {stage() === "second"
                  ? secondLead()
                  : stage() === "break-glass"
                    ? t("auth.signin.break_glass_lead")
                    : t("auth.signin.lead")}
              </p>
            </div>

            <Show when={error()}>
              <div class="note bad" role="alert" data-testid="signin-error">
                <Icon name="alert" size="sm" />
                <span class="grow">{error()}</span>
              </div>
            </Show>

            <Switch>
              <Match when={stage() === "passkey"}>
                <div class="fields">
                  <button
                    type="button"
                    class="btn primary wide"
                    disabled={busy()}
                    onClick={() => void passkey()}
                    data-testid="signin-passkey"
                  >
                    <Icon name="key" />
                    {t("auth.signin.passkey")}
                  </button>
                  <Show when={waiting()}>
                    <div class="wait" role="status">
                      <span class="jstate waiting">{t("auth.signin.waiting")}</span>
                    </div>
                  </Show>
                  <Show when={!webauthnAvailable()}>
                    <p class="help">{secure() ? t("auth.signin.passkey_unsupported") : t("auth.signin.passkey_insecure")}</p>
                  </Show>
                  <div class="or">{t("auth.signin.or")}</div>
                  <button type="button" class="btn wide" onClick={() => go("password")} data-testid="signin-use-password">
                    {t("auth.signin.use_password")}
                  </button>
                </div>
              </Match>

              <Match when={stage() === "password"}>
                <form class="fields" onSubmit={(e) => void submitPassword(e)} novalidate data-testid="signin-password-form">
                  <div class="field">
                    <label for="signin-user">{t("auth.signin.user_name")}</label>
                    <input
                      ref={userInput}
                      id="signin-user"
                      data-testid="field-user-name"
                      class="input"
                      autocomplete="username"
                      autocapitalize="off"
                      spellcheck={false}
                      value={userName()}
                      onInput={(e) => setUserName(e.currentTarget.value)}
                    />
                  </div>
                  <div class="field">
                    <label for="signin-password">{t("auth.signin.password")}</label>
                    <input
                      ref={passwordInput}
                      id="signin-password"
                      data-testid="field-password"
                      class="input"
                      type="password"
                      autocomplete="current-password"
                      value={password()}
                      onInput={(e) => setPassword(e.currentTarget.value)}
                    />
                  </div>
                  <Show when={retryIn() > 0}>
                    <div class="note warn" role="status">
                      <Icon name="clock" size="sm" />
                      <span class="grow">
                        <strong>{retryText()}</strong>{" "}
                        {t("auth.signin.throttle_explain")}
                      </span>
                    </div>
                  </Show>
                  <button type="submit" class="btn primary wide" disabled={busy() || retryIn() > 0} data-testid="form-submit">
                    {t("auth.signin.submit")}
                  </button>
                  <div class="links">
                    <button type="button" class="linkbtn" onClick={() => go("passkey")}>
                      {t("auth.signin.use_passkey")}
                    </button>
                  </div>
                </form>
              </Match>

              <Match when={stage() === "second"}>
                <form class="fields" onSubmit={(e) => void submitCode(e)} novalidate data-testid="signin-code-form">
                  <Show when={method() === "totp" || method() === "recovery"}>
                    <div class="field">
                      <label for="signin-code">
                        {method() === "totp" ? t("auth.signin.totp_code") : t("auth.signin.recovery_code")}
                      </label>
                      {/* Only the authenticator code invites a password manager's stored one-time code. */}
                      <input
                        ref={codeInput}
                        id="signin-code"
                        data-testid="field-code"
                        class="input mono"
                        autocomplete={method() === "totp" ? "one-time-code" : "off"}
                        inputmode={method() === "totp" ? "numeric" : "text"}
                        autocapitalize={method() === "totp" ? "off" : "characters"}
                        spellcheck={false}
                        value={code()}
                        onInput={(e) => setCode(e.currentTarget.value)}
                      />
                    </div>
                  </Show>
                  <Show when={blocker() && method() && challenge()?.methods.includes("webauthn")}>
                    <p class="help" data-testid="signin-passkey-blocked">
                      {passkeyBlocked()}
                    </p>
                  </Show>
                  <Show when={recoveryOnly()}>
                    <p class="help">{t("auth.signin.second_recovery_advice")}</p>
                  </Show>
                  <Show when={retryIn() > 0}>
                    <div class="note warn" role="status">
                      <Icon name="clock" size="sm" />
                      <span class="grow">
                        <strong>{retryText()}</strong>
                        {" "}
                        {t("auth.signin.throttle_explain")}
                      </span>
                    </div>
                  </Show>
                  <Show when={method()}>
                    <button
                      ref={codeSubmit}
                      type="submit"
                      class="btn primary wide"
                      disabled={busy() || retryIn() > 0}
                      data-testid="form-submit"
                    >
                      <Show when={method() === "webauthn"} fallback={t("auth.signin.verify")}>
                        <Icon name="key" />
                        {t("auth.signin.passkey")}
                      </Show>
                    </button>
                  </Show>
                  <div class="links">
                    <For each={usable()}>
                      {(m) => (
                        <Show when={m !== method()}>
                          <button
                            type="button"
                            class="linkbtn"
                            data-testid="signin-method"
                            data-key={m}
                            onClick={() => {
                              if (m === "webauthn") return void passkey();
                              setMethod(m);
                              setCode("");
                              setError(null);
                              queueMicrotask(() => codeInput?.focus());
                            }}
                          >
                            {m === "totp"
                              ? t("auth.signin.use_totp")
                              : m === "recovery"
                                ? t("auth.signin.use_recovery")
                                : t("auth.signin.use_passkey")}
                          </button>
                        </Show>
                      )}
                    </For>
                    <button ref={startOver} type="button" class="linkbtn" onClick={() => go("password")}>
                      {t("auth.signin.start_over")}
                    </button>
                  </div>
                  <Show when={waiting()}>
                    <div class="wait" role="status">
                      <span class="jstate waiting">{t("auth.signin.waiting")}</span>
                    </div>
                  </Show>
                </form>
              </Match>

              <Match when={stage() === "break-glass"}>
                <div class="fields">
                  <div class="note warn">
                    <Icon name="alert" size="sm" />
                    <span class="grow">{t("auth.signin.break_glass_warning")}</span>
                  </div>
                  <button type="button" class="btn danger wide" disabled={busy()} onClick={() => void passkey(true)}>
                    <Icon name="key" />
                    {t("auth.signin.break_glass_button")}
                  </button>
                  <Show when={waiting()}>
                    <div class="wait" role="status">
                      <span class="jstate waiting">{t("auth.signin.waiting_key")}</span>
                    </div>
                  </Show>
                  <div class="links">
                    <button type="button" class="linkbtn" onClick={() => go("passkey")}>
                      {t("auth.signin.back_to_sign_in")}
                    </button>
                  </div>
                </div>
              </Match>
            </Switch>
          </section>

          <p class="help signin-locked" data-testid="signin-locked-help">
            {t("auth.signin.locked_help")} {unlockParts()[0]}
            <code class="mono">{UNLOCK_COMMAND}</code>
            {unlockParts()[1]}
          </p>

          <Show when={stage() !== "break-glass"}>
            <p class="break-glass-link">
              <button type="button" class="linkbtn subtle" onClick={() => go("break-glass")}>
                {t("auth.signin.break_glass_link")}
              </button>
            </p>
          </Show>
        </div>
      </main>
      <footer class="focus-foot">
        <span class={secure() ? undefined : "insecure"}>
          <Icon name={secure() ? "shield" : "alert"} size="sm" />
          {secure() ? t("auth.signin.secure") : t("auth.signin.insecure")}
        </span>
        <label class="lang">
          <Icon name="globe" size="sm" />
          <span class="sr-only">{t("shell.account.language")}</span>
          <select
            class="select"
            value={locale()}
            onChange={(e) => void pickLanguage(e.currentTarget.value)}
            data-testid="field-language"
          >
            <For each={availableLocales()}>{(l) => <option value={l.code}>{l.name}</option>}</For>
          </select>
        </label>
      </footer>
    </div>
  );
}
