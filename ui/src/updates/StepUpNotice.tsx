// The answer to `auth.step_up_required`: installing needs a fresh sign-in with a stronger
// method. "Sign in again" comes back to the updates page.
import { SignInAgain } from "../auth/SignInAgain";
import { t } from "../i18n";
import { UPDATES_PATH } from "./paths";

export function StepUpNotice(props: { body?: string }) {
  return (
    <SignInAgain
      back={UPDATES_PATH}
      title={t("updates.stepup.title")}
      body={props.body ?? t("updates.stepup.body")}
      button={t("updates.stepup.button")}
      testid="updates-stepup"
      buttonTestid="updates-signin-again"
    />
  );
}
