// The dialogs on the page of a user when the account changed under them, and the first sign-in of
// a second administrator, against the real server: what it answers to a stale revision, and what
// it refuses until the password is changed and a second factor exists, is the point here
// (`src/settings/Users.test.tsx` and `src/auth/account/Methods.test.tsx` have the rest against
// the mock). No fakes.

import type { Schemas } from "./support/api";
import { expect, test } from "./support/fixtures";
import { expectRendered } from "./support/i18n";
import { Authenticator } from "./support/totp";
import { acknowledgeRecoveryCodes, signOut, withKey } from "./support/ui";

type UserInfo = Schemas["UserInfo"];

test("refuses stale roles, and lets nothing that the account does keep it from being disabled or deleted", async ({ page, api, signedIn }) => {
  void signedIn;
  const { id } = await api.post<UserInfo>("/users", { name: "sam", roles: ["viewer"] });
  const sam = () => api.get<UserInfo>(`/users/${id}`);
  await page.goto(`/settings/users/${id}`);

  // Another administrator changes the roles while the dialog is open.
  await page.getByTestId("user-roles").click();
  const roles = page.getByTestId("dialog-user-roles");
  await expect(roles.getByTestId("field-role-viewer")).toBeChecked();
  await api.put(`/users/${id}/roles`, { roles: ["auditor"] });
  await roles.getByTestId("field-role-operator").check();
  await roles.getByTestId("form-submit").click();
  const refused = roles.getByTestId("error-notice");
  await expect(refused).toHaveAttribute("data-code", "auth.conflict");
  await expect(refused).toHaveText("This user has changed since the dialog was opened. Close the dialog and open it again.");
  expect((await sam()).roles).toEqual(["auditor"]);
  // What the sentence says works.
  await roles.getByTestId("form-cancel").click();
  await page.getByTestId("user-roles").click();
  await expect(roles.getByTestId("field-role-auditor")).toBeChecked();
  await roles.getByTestId("field-role-operator").check();
  await roles.getByTestId("form-submit").click();
  await expect(roles).toHaveCount(0);
  expect((await sam()).roles).toEqual(["operator", "auditor"]);

  // The account's row moves under the open dialog, as the account's own acts can make it.
  const confirm = page.getByTestId("dialog-confirm");
  await page.getByTestId("user-disable").click();
  await expect(confirm).toBeVisible();
  await api.patch(`/users/${id}`, { display_name: "Sam Moved" });
  await confirm.getByTestId("confirm-ok").click();
  await expect(confirm).toHaveCount(0);
  expect((await sam()).disabled).toBe(true);

  await page.getByTestId("user-delete").click();
  await expect(confirm).toBeVisible();
  await api.patch(`/users/${id}`, { display_name: "Sam Again" });
  await confirm.getByTestId("confirm-ok").click();
  await expect(confirm).toHaveCount(0);
  await expect(sam()).rejects.toMatchObject({ status: 404 });
});

test.describe("in Swedish", () => {
  test.use({ locale: "sv-SE" });

  test("a second administrator gets from the first password to recovery codes", async ({ page, api, signedIn }, testInfo) => {
    void signedIn;
    const first = "cobalt-heron-lattice-41";
    const own = "amber-window-thistle-86";
    await api.post<UserInfo>("/users", { name: "sam", roles: ["admin"], password: first });
    await api.patch("/settings/security", { mfa: "administrators" });
    await page.goto("/");
    await signOut(page);
    await page.getByTestId("signin-use-password").click();
    await page.getByTestId("field-user-name").fill("sam");
    await page.getByTestId("field-password").fill(first);
    await page.getByTestId("form-submit").click();
    await expect(page.getByTestId("signin-password-form")).toHaveCount(0);

    // Only the change of the password, and no refusal of what the server does not answer yet.
    await page.goto("/account");
    await expect(page.getByTestId("field-current-password")).toBeVisible();
    await expect(page.getByTestId("account-totp-setup")).toHaveCount(0);
    await expect(page.getByTestId("page-account").getByRole("alert")).toHaveCount(0);
    await expectRendered(page, page.locator("body"), "sv", testInfo, "first-password");
    await page.getByTestId("field-current-password").fill(first);
    await page.getByTestId("field-new-password").fill(own);
    await page.getByTestId("field-confirm-password").fill(own);
    await page.getByTestId("account-password-submit").click();

    // Codes without a second factor: the refusal is the reason in words, and it closes the button.
    const generate = page.getByTestId("account-recovery-generate");
    await generate.click();
    const confirm = page.getByTestId("dialog-confirm");
    await confirm.getByTestId("confirm-ok").click();
    await expect(confirm.getByTestId("error-notice")).toBeVisible();
    await expect(confirm.getByTestId("error-notice")).not.toContainText("Bad Request");
    await expectRendered(page, confirm, "sv", testInfo, "codes-refused");
    await confirm.getByTestId("confirm-cancel").click();
    await expect(generate).toBeDisabled();

    // The app brings the codes, and then new ones can be made.
    await page.getByTestId("account-totp-setup").click();
    const app = new Authenticator((await page.getByTestId("account-totp-secret").innerText()).replace(/\s+/g, ""));
    await page.getByTestId("field-totp-code").fill(app.code());
    await page.getByTestId("account-totp-verify").click();
    const codes = await acknowledgeRecoveryCodes(page);
    expect(codes.length).toBeGreaterThanOrEqual(8);
    await expect(withKey(page, "account-totp-status", "on")).toBeVisible();
    await expect(generate).toBeEnabled();
    await generate.click();
    await confirm.getByTestId("confirm-ok").click();
    expect(await acknowledgeRecoveryCodes(page)).not.toEqual(codes);
  });
});
