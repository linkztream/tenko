// The dialogs on the page of a user when the account changed under them, against the real server:
// what it answers to a stale revision is the point here (`src/settings/Users.test.tsx` has the rest
// against the mock). No fakes.

import type { Schemas } from "./support/api";
import { expect, test } from "./support/fixtures";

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
