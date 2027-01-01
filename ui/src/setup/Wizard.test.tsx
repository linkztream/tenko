import { fireEvent, screen, waitFor, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { db, resetMockDb, type MockScenario } from "../api/mock/db";
import { MOCK_SETUP_TOKEN } from "../api/mock/fixtures";
import { axeViolations } from "../app/testing/axe";
import { renderRoute } from "../app/testing/render";
import { authState, setSessionForTest } from "../auth/session";
import { recordWrites } from "../dhcp/testkit";
import { setLocale } from "../i18n";
import Wizard from "./Wizard";

const GOOD_PASSWORD = "quiet-orchard-ember-17";

beforeEach(async () => {
  await setLocale("en");
});

afterEach(() => {
  setSessionForTest(null, "loading");
  vi.unstubAllGlobals();
});

function bytes(...values: number[]): ArrayBuffer {
  return new Uint8Array(values).buffer;
}

/** A stand-in for navigator.credentials.create() returning an attestation-shaped object. */
function stubPasskeyCreation() {
  const create = vi.fn(async () => ({
    id: "bmV3LWtleQ",
    rawId: bytes(110, 101, 119),
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      clientDataJSON: bytes(1, 2, 3),
      attestationObject: bytes(4, 5, 6),
      getTransports: () => ["internal"],
    },
  }));
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  Object.defineProperty(navigator, "credentials", { value: { create, get: vi.fn() }, configurable: true });
  return create;
}

async function start(scenario: MockScenario = "setup") {
  resetMockDb(scenario);
  setSessionForTest(null, "setup");
  const view = renderRoute(Wizard, {
    url: "/setup",
    path: "/setup",
    routes: { "/": () => <div data-testid="dashboard" /> },
  });
  await screen.findByRole("heading", { name: "Welcome to Tenko DDI" });
  await screen.findByLabelText("Setup token");
  return view;
}

function next() {
  fireEvent.click(screen.getByRole("button", { name: /^(Continue|Finish setup)/ }));
}

function blocker(): string {
  return document.querySelector(".wz-blocker")?.textContent?.trim() ?? "";
}

async function heading(name: string | RegExp) {
  return screen.findByRole("heading", { level: 1, name });
}

// WP8.6: the DHCP step follows the DNS step; these tests set the first scope up later.
async function passDhcpLater() {
  await heading("The first DHCP scope");
  const later = document.querySelector<HTMLInputElement>('[data-testid="setup-dhcp-mode"][data-key="later"]');
  if (later) fireEvent.click(later);
  next();
  await heading("Review and finish");
}

function type(label: string | RegExp, value: string) {
  fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

async function passWelcome(token = MOCK_SETUP_TOKEN) {
  type("Setup token", token);
  next();
  await heading("Security profile");
}

async function passAdmin(password = GOOD_PASSWORD) {
  type("User name", "admin1");
  type("Display name", "Admin One");
  type(/^(Password|PIN|Passphrase)$/, password);
  await waitFor(() => expect(blocker()).toBe(""), { timeout: 3000 });
  next();
  await heading("Host name and TLS");
}

async function passHost(name = "tenko1.example.test") {
  type("Host name", name);
  next();
  await heading("Data directory");
}

describe("first-run wizard", () => {
  it("needs the setup token before anything else", async () => {
    await start();
    next();
    expect(blocker()).toBe("Enter the setup token to continue.");
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Welcome to Tenko DDI");
    await passWelcome();
  });

  it("makes Lab loud and blocks until the operator acknowledges it", async () => {
    await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Lab/ }));
    const banner = await screen.findByRole("alert");
    expect(banner.textContent).toContain("Lab profile selected.");
    const table = screen.getByRole("table", { name: "Key settings for the selected profile" });
    expect(within(table).getAllByText("Weaker than Home").length).toBeGreaterThan(0);
    next();
    expect(blocker()).toBe("Tick the confirmation to continue with Lab.");
    fireEvent.click(screen.getByRole("checkbox", { name: "I understand this node must not serve a production network" }));
    next();
    await heading("Administrator");
  });

  it("shows no weaker setting for Standard", async () => {
    await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    const table = screen.getByRole("table", { name: "Key settings for the selected profile" });
    expect(within(table).queryByText("Weaker than Home")).toBeNull();
  });

  it("checks the administrator's password live against the profile and known breaches", async () => {
    await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    type("User name", "admin1");
    type("Display name", "Admin One");
    type("Password", "password1234");
    await waitFor(() => expect(blocker()).toBe("The password does not meet every item on the checklist yet."), {
      timeout: 3000,
    });
    expect(screen.getByText(/known breaches/i)).toBeTruthy();
    type("Password", GOOD_PASSWORD);
    await waitFor(() => expect(blocker()).toBe(""), { timeout: 3000 });
  });

  it("states the administrator rule before anything is typed and refuses a PIN in every profile", async () => {
    await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Home/ }));
    next();
    await heading("Administrator");
    expect(
      screen.getByText(
        "The administrator signs in with a password of at least 12 characters that is not digits only, in every profile. A PIN is not accepted.",
      ),
    ).toBeTruthy();
    // Home's preset is the PIN preset, but the first administrator never gets a PIN.
    expect(screen.getByLabelText("Password")).toBeTruthy();
    type("User name", "admin1");
    type("Display name", "Admin One");
    type("Password", "481273");
    await waitFor(() => expect(blocker()).toBe("The password does not meet every item on the checklist yet."), {
      timeout: 3000,
    });
    type("Password", "481273905162");
    await waitFor(() => expect(screen.getByText("Use letters as well as digits; an administrator never signs in with a PIN.")).toBeTruthy(), {
      timeout: 3000,
    });
    expect(blocker()).toBe("The password does not meet every item on the checklist yet.");
    type("Password", GOOD_PASSWORD);
    await waitFor(() => expect(blocker()).toBe(""), { timeout: 3000 });
  });

  it("generates a password that meets the policy", async () => {
    await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    type("User name", "admin1");
    type("Display name", "Admin One");
    fireEvent.click(screen.getByRole("button", { name: "Generate" }));
    const field = screen.getByLabelText("Password") as HTMLInputElement;
    expect(field.value.length).toBe(16);
    await waitFor(() => expect(blocker()).toBe(""), { timeout: 3000 });
  });

  it("refuses an IP address as host name", async () => {
    await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    await passAdmin();
    for (const bad of ["192.0.2.13", "2001:db8::1"]) {
      type("Host name", bad);
      next();
      expect(blocker()).toBe("Enter a valid DNS host name, not an IP address.");
    }
    await passHost();
  });

  // The server takes five things and ignores the rest: what it ignores is not offered as a choice.
  it("offers no roles, probe networks or TLS mode, says where they are set, and sends only what the server takes", async () => {
    await start();
    await passWelcome();
    next();
    await heading("Administrator");
    await passAdmin();
    expect(screen.queryAllByTestId("setup-tls")).toHaveLength(0);
    expect(screen.getByTestId("setup-tls-where").textContent).toContain("[tls]");
    await passHost();
    next();
    await heading("Modules");
    expect(screen.queryAllByTestId("setup-role")).toHaveLength(0);
    expect(screen.queryByText("Probe networks")).toBeNull();
    // Nor the cluster, a choice of one: a controller joins with a command before its first start.
    expect(screen.queryAllByRole("radio")).toHaveLength(0);
    expect(screen.getByTestId("setup-roles-where").textContent).toContain("Nodes page");
    // A Home node passes the step as it stands.
    expect(blocker()).toBe("");
    next();
    await heading("Where DNS asks next");
    next();
    await passDhcpLater();
    expect(screen.getByTestId("setup-review-modules").textContent).toBe("IPAM, DNS, DHCP, and Discovery");
    const writes = recordWrites();
    next();
    await heading("Setup complete");
    const setup = writes().find((w) => w.url === "/api/v1/setup");
    expect(Object.keys((setup?.body ?? {}) as object).sort()).toEqual(["admin", "host_name", "language", "profile", "setup_token"]);
  });

  it("says how a backup is restored, without a promise of a later build", async () => {
    await start();
    const restore = screen.getByTestId("setup-restore").textContent ?? "";
    expect(restore).toContain("docs/backup.md, section 6");
    expect(restore).toContain("aside");
    expect(restore).not.toContain("later");
  });

  it("links to the connectors page for UniFi and Proxmox", async () => {
    const view = await start();
    await passWelcome();
    next();
    await heading("Administrator");
    await passAdmin();
    await passHost();
    next();
    await heading("Modules");
    next();
    await heading("Where DNS asks next");
    next();
    await passDhcpLater();
    next();
    await heading("Setup complete");
    await screen.findByText(/Recovery codes are created together with your first passkey/);
    expect(screen.getByRole("link", { name: /^Connect UniFi/ }).getAttribute("href")).toBe("/connectors");
    fireEvent.click(screen.getByRole("link", { name: /^Connect Proxmox/ }));
    await waitFor(() => expect(view.location()).toBe("/connectors"));
  });

  it("blocks a rotating disk until the override is ticked", async () => {
    await start("setup-slow-disk");
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    await passAdmin();
    await passHost();
    expect(screen.getByText("This disk is not supported.")).toBeTruthy();
    next();
    expect(blocker()).toBe("Move the data directory to an SSD, or tick the override.");
    fireEvent.click(screen.getByRole("checkbox", { name: /Use it anyway for a short test/ }));
    next();
    await heading("Modules");
  });

  it("completes setup, adds the first passkey, shows the recovery codes once and opens Tenko after they are saved", async () => {
    const create = stubPasskeyCreation();
    const view = await start();
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    await passAdmin();
    await passHost();
    next();
    await heading("Modules");
    next();
    await heading("Where DNS asks next");
    next();
    await passDhcpLater();
    next();
    await heading("Setup complete");
    await waitFor(() => expect(authState()).toBe("signed-in"));
    expect(db.setupOpen).toBe(false);
    // A password-only account has no recovery codes yet: they come with the first passkey.
    expect(await screen.findByText(/Recovery codes are created together with your first passkey/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Add a passkey" }));
    const codes = await screen.findByRole("list", { name: "Recovery codes" });
    expect(create).toHaveBeenCalledTimes(1);
    expect(within(codes).getAllByRole("listitem")).toHaveLength(10);
    const open = screen.getByRole("button", { name: /^Open Tenko/ });
    expect(open.getAttribute("aria-disabled")).toBe("true");
    fireEvent.click(open);
    expect(blocker()).toBe("Confirm that you have saved the recovery codes.");
    fireEvent.click(screen.getByRole("checkbox", { name: "I have saved the recovery codes" }));
    fireEvent.click(screen.getByRole("button", { name: /^Open Tenko/ }));
    await waitFor(() => expect(view.location()).toBe("/"));
  });

  it("returns to the first step with the reason when the setup token is wrong", async () => {
    await start();
    await passWelcome("0000-0000-0000-0000");
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    await passAdmin();
    await passHost();
    next();
    await heading("Modules");
    next();
    await heading("Where DNS asks next");
    next();
    await passDhcpLater();
    next();
    await heading("Welcome to Tenko DDI");
    expect((await screen.findByRole("alert")).textContent).toContain("The setup token is wrong.");
    expect(db.setupOpen).toBe(true);
  });

  it("goes back with Alt+Left and from the step list", async () => {
    await start();
    await passWelcome();
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "ArrowLeft", altKey: true });
    await heading("Welcome to Tenko DDI");
    next();
    await heading("Security profile");
    const steps = screen.getByRole("navigation", { name: "Setup steps" });
    fireEvent.click(within(steps).getByRole("button", { name: /Welcome/ }));
    await heading("Welcome to Tenko DDI");
  });

  it("has no accessibility violations on the steps", async () => {
    const { container } = await start();
    expect(await axeViolations(container)).toEqual([]);
    await passWelcome();
    fireEvent.click(screen.getByRole("radio", { name: /^Lab/ }));
    expect(await axeViolations(container)).toEqual([]);
    fireEvent.click(screen.getByRole("radio", { name: /^Standard/ }));
    next();
    await heading("Administrator");
    expect(await axeViolations(container)).toEqual([]);
    await passAdmin();
    expect(await axeViolations(container)).toEqual([]);
    await passHost();
    expect(await axeViolations(container)).toEqual([]);
    next();
    await heading("Modules");
    expect(await axeViolations(container)).toEqual([]);
    next();
    await heading("Where DNS asks next");
    expect(await axeViolations(container)).toEqual([]);
    next();
    await passDhcpLater();
    expect(await axeViolations(container)).toEqual([]);
    next();
    await heading("Setup complete");
    await screen.findByText(/Recovery codes are created together with your first passkey/);
    expect(await axeViolations(container)).toEqual([]);
  });
});
