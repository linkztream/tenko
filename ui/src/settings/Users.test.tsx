import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, describe, expect, it } from "vitest";
import { api } from "../api/client";
import { db } from "../api/mock/db";
import { MOCK_USER_IDS } from "../api/mock/fixtures";
import { axeViolations } from "../app/testing/axe";
import { bridgeMockEvents } from "../audit/testkit";
import { renderRoute } from "../app/testing/render";
import { setSessionForTest } from "../auth/session";
import Settings from "./Settings";
import { SETTINGS_PATH, signInAs } from "./testkit";

let stopEvents: (() => void) | undefined;
afterEach(() => {
  stopEvents?.();
  stopEvents = undefined;
  setSessionForTest(null);
});

async function openUsers() {
  const view = renderRoute(Settings, { url: "/settings/users", path: SETTINGS_PATH });
  const table = await screen.findByRole("table", { name: "Users" });
  await within(table).findByText("sam");
  return { ...view, table };
}

function rowOf(table: HTMLElement, name: string): HTMLElement {
  const cell = within(table).getByText(name);
  const row = cell.closest("tr");
  if (!row) throw new Error(`no row for ${name}`);
  return row;
}

async function openDetail(name: keyof typeof MOCK_USER_IDS) {
  const view = renderRoute(Settings, { url: `/settings/users/${MOCK_USER_IDS[name]}`, path: SETTINGS_PATH });
  await screen.findByRole("navigation", { name: "Breadcrumb" });
  return view;
}

describe("user administration", () => {
  it("lists the users with their roles, methods and status in words", async () => {
    await signInAs();
    const { table } = await openUsers();
    expect(within(rowOf(table, "alex")).getByText("You")).toBeTruthy();
    expect(within(rowOf(table, "alex")).getByText(/Administrator/)).toBeTruthy();
    expect(within(rowOf(table, "sam")).getByText(/Locked until/)).toBeTruthy();
    expect(within(rowOf(table, "robin")).getByText("Disabled")).toBeTruthy();
    expect(within(rowOf(table, "breakglass")).getAllByText("Break-glass account").length).toBeGreaterThan(0);
  });

  it("opens a user from the list", async () => {
    await signInAs();
    const view = await openUsers();
    fireEvent.click(within(rowOf(view.table, "sam")).getByRole("link", { name: /sam/ }));
    await waitFor(() => expect(view.location()).toBe(`/settings/users/${MOCK_USER_IDS.sam}`));
    expect(await screen.findByRole("button", { name: "Unlock" })).toBeTruthy();
  });

  it("unlocks a locked user and says so", async () => {
    await signInAs();
    await openDetail("sam");
    fireEvent.click(await screen.findByRole("button", { name: "Unlock" }));
    expect(await screen.findByText("Unlocked sam")).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("button", { name: "Unlock" })).toBeNull());
    expect(db.users.find((u) => u.name === "sam")?.lock ?? null).toBeNull();
  });

  it("shows a taken user name on the field when adding a user", async () => {
    await signInAs();
    await openUsers();
    fireEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog", { name: "Add user" });
    fireEvent.input(within(dialog).getByLabelText("User name"), { target: { value: "sam" } });
    // Viewer is preselected.
    expect((within(dialog).getByRole("checkbox", { name: /Viewer/ }) as HTMLInputElement).checked).toBe(true);
    fireEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    expect(await within(dialog).findByText("That user name is taken.")).toBeTruthy();
  });

  it("says beside the first password what follows from leaving it empty", async () => {
    await signInAs();
    await openUsers();
    fireEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog", { name: "Add user" });
    const help = document.getElementById(within(dialog).getByLabelText("Initial password").getAttribute("aria-describedby") ?? "");
    expect(help?.textContent).toContain("Left empty, the account cannot sign in until you set a password on its page.");
  });

  it("adds a user who then appears in the list", async () => {
    await signInAs();
    const { table } = await openUsers();
    fireEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog", { name: "Add user" });
    fireEvent.input(within(dialog).getByLabelText("User name"), { target: { value: "kim" } });
    fireEvent.input(within(dialog).getByLabelText("Display name"), { target: { value: "Kim Example" } });
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Operator/ }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Add user" })).toBeNull());
    expect(await within(table).findByText("kim")).toBeTruthy();
    expect(db.users.some((u) => u.name === "kim" && u.roles.includes("operator"))).toBe(true);
  });

  it("shows the administrator rule when the admin role is chosen and the refusal of a PIN on the password", async () => {
    await signInAs();
    await openUsers();
    fireEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog", { name: "Add user" });
    const rule =
      "An administrator signs in with a password of at least 12 characters that is not digits only, never with a PIN.";
    expect(within(dialog).queryByText(rule)).toBeNull();
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Administrator/ }));
    expect(within(dialog).getByText(rule)).toBeTruthy();
    fireEvent.input(within(dialog).getByLabelText("User name"), { target: { value: "kim" } });
    fireEvent.input(within(dialog).getByLabelText("Initial password"), { target: { value: "481273905162" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add user" }));
    expect(
      await within(dialog).findByText("Use letters as well as digits; an administrator never signs in with a PIN."),
    ).toBeTruthy();
    expect(db.users.some((u) => u.name === "kim")).toBe(false);
  });

  it("shows the server's refusal to make an account with a PIN an administrator, as it comes", async () => {
    await signInAs();
    const sam = db.users.find((u) => u.name === "sam");
    if (!sam) throw new Error("no sam");
    sam.password = "593618";
    await openDetail("sam");
    fireEvent.click(await screen.findByRole("button", { name: "Change roles" }));
    const dialog = await screen.findByRole("dialog", { name: "Change roles" });
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Administrator/ }));
    expect(within(dialog).getByText(/^An administrator signs in with a password of at least 12 characters/)).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "Save roles" }));
    expect(await within(dialog).findByText(/this account signs in with a PIN; give it a password of at least 12 characters/)).toBeTruthy();
    expect(db.users.find((u) => u.name === "sam")?.roles).not.toContain("admin");
  });

  it("marks a PIN that no sign-in has confirmed with its remaining days or as expired", async () => {
    await signInAs();
    const sam = db.users.find((u) => u.name === "sam");
    const robin = db.users.find((u) => u.name === "robin");
    if (!sam || !robin) throw new Error("no seed users");
    sam.pin_expires_at = new Date(Date.now() + 9.5 * 86_400_000).toISOString();
    sam.password_change_required = true;
    robin.pin_expires_at = new Date(Date.now() - 86_400_000).toISOString();
    const { table } = await openUsers();
    const soon = within(rowOf(table, "sam")).getByText("PIN stops working in 10 days");
    expect(soon.closest("[title]")?.getAttribute("title")).toMatch(/^The PIN stops working on .* unless a sign-in confirms it\.$/);
    expect(within(rowOf(table, "sam")).getByText("Password change required")).toBeTruthy();
    expect(within(rowOf(table, "robin")).getByText("PIN expired")).toBeTruthy();
  });

  it("keeps the last administrator", async () => {
    await signInAs();
    await openDetail("alex");
    fireEvent.click(await screen.findByRole("button", { name: "Change roles" }));
    const dialog = await screen.findByRole("dialog", { name: "Change roles" });
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Administrator/ }));
    const viewer = within(dialog).getByRole("checkbox", { name: /Viewer/ }) as HTMLInputElement;
    if (!viewer.checked) fireEvent.click(viewer);
    fireEvent.click(within(dialog).getByRole("button", { name: "Save roles" }));
    expect(await within(dialog).findByText("At least one active administrator must remain.")).toBeTruthy();
    expect(db.users.find((u) => u.name === "alex")?.roles).toContain("admin");
  });

  // A dialog replaces what it showed when it was opened. A change of the user meanwhile, which
  // the page behind it shows at once, makes its answer stale.
  it.each([
    [
      "Change roles",
      "Change roles",
      (dialog: HTMLElement) => fireEvent.click(within(dialog).getByRole("checkbox", { name: /Operator/ })),
      "Save roles",
    ],
    [
      "Edit details",
      "Edit details",
      (dialog: HTMLElement) =>
        fireEvent.input(within(dialog).getByLabelText("Display name"), { target: { value: "Sam Changed" } }),
      "Save details",
    ],
    [
      "Set a new password",
      "Set a new password",
      (dialog: HTMLElement) =>
        fireEvent.input(within(dialog).getByLabelText("New password"), { target: { value: "correct horse battery 9" } }),
      "Set password",
    ],
  ])("refuses %s after another administrator changed the user", async (action, title, fill, confirm) => {
    await signInAs();
    const sam = () => db.users.find((u) => u.name === "sam");
    sam()?.roles.push("admin");
    stopEvents = bridgeMockEvents();
    await openDetail("sam");
    const openDialog = async () => {
      fireEvent.click(await screen.findByRole("button", { name: action }));
      return screen.findByRole("dialog", { name: title });
    };
    const answer = (dialog: HTMLElement) => {
      fill(dialog);
      fireEvent.click(within(dialog).getByRole("button", { name: confirm }));
    };
    const dialog = await openDialog();
    await api.put("/api/v1/users/{id}/roles", {
      path: { id: MOCK_USER_IDS.sam },
      body: { roles: ["viewer"] },
      ifMatch: sam()?.revision,
    });
    await screen.findByText("Roles decide what the account may do. Now: Viewer.");
    const changed = structuredClone(sam());
    answer(dialog);
    const refused = await within(dialog).findByTestId("error-notice");
    expect(refused.dataset.code).toBe("auth.conflict");
    expect(refused.textContent).toBe("This user has changed since the dialog was opened. Close the dialog and open it again.");
    // The dialog keeps the user it was opened with: it does not tell to try again in it.
    expect(dialog.textContent).not.toContain("try again");
    expect(sam()).toEqual(changed);
    // Opened again, the dialog has the user as he is now.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    answer(await openDialog());
    await waitFor(() => expect(sam()).not.toEqual(changed));
    expect(sam()?.roles ?? []).not.toContain("admin");
  });

  // These two replace nothing that the dialog showed. The user's own acts, such as a sign-in with a
  // code, move the row too, and must not keep an administrator from ending the user's access.
  it.each([
    ["Disable", "Disable sam?", "Disable sam", "Disabled sam"],
    ["Delete user", "Delete sam?", "Delete sam", "Deleted sam"],
  ])("carries out %s although the user changed under the open dialog", async (action, title, confirm, done) => {
    await signInAs();
    const sam = () => db.users.find((u) => u.name === "sam");
    stopEvents = bridgeMockEvents();
    await openDetail("sam");
    fireEvent.click(await screen.findByRole("button", { name: action }));
    const dialog = await screen.findByRole("dialog", { name: title });
    const before = sam()?.revision;
    await api.patch("/api/v1/users/{id}", { path: { id: MOCK_USER_IDS.sam }, body: { display_name: "Sam Moved" } });
    await screen.findByRole("heading", { name: "Sam Moved" });
    expect(sam()?.revision).not.toBe(before);
    fireEvent.click(within(dialog).getByRole("button", { name: confirm }));
    expect(await screen.findByText(done)).toBeTruthy();
    expect(sam()?.disabled ?? true).toBe(true);
  });

  it("does not let you disable or delete your own account, and says why", async () => {
    await signInAs();
    await openDetail("alex");
    await screen.findByRole("button", { name: "Change roles" });
    expect((screen.getByRole("button", { name: "Disable" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Delete user" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/You cannot disable your own account here/)).toBeTruthy();
    expect(screen.getByText(/You cannot delete your own account/)).toBeTruthy();
  });

  it("asks before signing a user out everywhere, naming the user", async () => {
    await signInAs();
    await openDetail("sam");
    fireEvent.click(await screen.findByRole("button", { name: "Sign out everywhere" }));
    const dialog = await screen.findByRole("dialog", { name: "Sign sam out everywhere?" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Sign sam out everywhere" }));
    expect(await screen.findByText("Signed sam out everywhere")).toBeTruthy();
  });

  it("says that signing out everywhere also forgets the known devices", async () => {
    await signInAs();
    await openDetail("sam");
    const button = await screen.findByRole("button", { name: "Sign out everywhere" });
    expect(screen.getByText(/forgets the known devices of sam/)).toBeTruthy();
    fireEvent.click(button);
    const dialog = await screen.findByRole("dialog", { name: "Sign sam out everywhere?" });
    expect(dialog.textContent).toContain("the known devices of sam are forgotten");
    fireEvent.click(within(dialog).getByRole("button", { name: "Sign sam out everywhere" }));
    await waitFor(() => expect(db.knownDevices.some((d) => d.user_id === MOCK_USER_IDS.sam)).toBe(false));
    expect(await screen.findByText("No known devices")).toBeTruthy();
  });

  it("shows the known devices of the account, counted and without the badge", async () => {
    await signInAs();
    await openDetail("sam");
    const section = await screen.findByTestId("user-known-devices");
    expect(await within(section).findByText("1 known device")).toBeTruthy();
    const table = within(section).getByTestId("known-devices");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    expect(within(section).queryByText("This browser")).toBeNull();
    expect(within(section).getByText(/pass the delay of the sign-in lock/)).toBeTruthy();
  });

  it("shows no list and a disabled button for an account without known devices", async () => {
    await signInAs();
    db.knownDevices = db.knownDevices.filter((d) => d.user_id !== MOCK_USER_IDS.sam);
    await openDetail("sam");
    const section = await screen.findByTestId("user-known-devices");
    expect(await within(section).findByText("No known devices")).toBeTruthy();
    expect(within(section).queryByTestId("known-devices")).toBeNull();
    expect((within(section).getByRole("button", { name: "Forget all" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("forgets one known device after a confirmation that names the user", async () => {
    await signInAs();
    await openDetail("sam");
    const section = await screen.findByTestId("user-known-devices");
    fireEvent.click(await within(section).findByRole("button", { name: /^Forget the device that last signed in / }));
    const dialog = await screen.findByRole("dialog", { name: "Forget this device of sam?" });
    expect(db.knownDevices.some((d) => d.user_id === MOCK_USER_IDS.sam)).toBe(true);
    fireEvent.click(within(dialog).getByRole("button", { name: "Forget the device of sam" }));
    expect(await screen.findByText("Forgot a known device of sam")).toBeTruthy();
    expect(db.knownDevices.some((d) => d.user_id === MOCK_USER_IDS.sam)).toBe(false);
    expect(await within(section).findByText("No known devices")).toBeTruthy();
  });

  it("forgets all known devices of the account after a confirmation, and leaves other accounts alone", async () => {
    await signInAs();
    await openDetail("sam");
    const section = await screen.findByTestId("user-known-devices");
    await within(section).findByText("1 known device");
    fireEvent.click(within(section).getByRole("button", { name: "Forget all" }));
    const dialog = await screen.findByRole("dialog", { name: "Forget the known devices of sam?" });
    expect(dialog.textContent).toContain("The 1 known device of sam is forgotten.");
    fireEvent.click(within(dialog).getByRole("button", { name: "Forget the known devices of sam" }));
    expect(await screen.findByText("Forgot the known devices of sam")).toBeTruthy();
    expect(db.knownDevices.some((d) => d.user_id === MOCK_USER_IDS.sam)).toBe(false);
    expect(db.knownDevices.some((d) => d.user_id === MOCK_USER_IDS.alex)).toBe(true);
  });

  it("has no accessibility violations on the list, the detail and a dialog", async () => {
    await signInAs();
    const list = await openUsers();
    expect(await axeViolations(list.container)).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Add user" }));
    const dialog = await screen.findByRole("dialog", { name: "Add user" });
    expect(await axeViolations(dialog)).toEqual([]);
    list.unmount();
    const detail = await openDetail("sam");
    await screen.findByTestId("known-devices");
    expect(await axeViolations(detail.container)).toEqual([]);
  });
});
