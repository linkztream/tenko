// Users, roles and the security settings (administrators only, apart from reading settings).
import type { HttpHandler } from "msw";
import type { components } from "../generated/schema";
import type {
  BreachMode,
  LockoutMode,
  LockPolicy,
  MfaRequirement,
  PasswordPolicy,
  Profile,
  RoleInfo,
  RoleName,
  SecuritySettings,
  SessionLifetime,
} from "../types";
import { parseCidr } from "../../ipam/ip";
import { PROFILES } from "../types";
import { forgetUser, isServiceAccount, problem, unboundServiceTokens, userInfoOf } from "./access-store";
import { clearThrottle, forgetKnownDevices, requireAdmin, requireSession, revokeUserSessions } from "./auth";
import {
  commit,
  db,
  findUser,
  findUserByName,
  isAdmin,
  otherActiveAdmins,
  settingsView,
  toKnownDeviceInfo,
  userChange,
  type MockUser,
} from "./db";
import { ROLE_DESCRIPTIONS } from "./fixtures";
import { checkPassword, isPinLike, normalizePassword } from "./policy";
import { AUDIT_EXPORT_VALUES, integrationsOf, profileSettings } from "./profiles";
import { created, fail, noContent, ok } from "./reply";
import { paginate, route, wholePage } from "./route";
import { iso, randomId, uuidHandle } from "./util";
import {
  failPolicy,
  invalid,
  isRecord,
  oneOf,
  optBool,
  optInt,
  optString,
  reqString,
  ROLE_NAMES,
  validDisplayName,
  validLanguage,
  validRoles,
  validUserName,
} from "./validate";

function etag(revision: number): Record<string, string> {
  return { ETag: `"${revision}"` };
}

function userOr404(id: string): MockUser {
  const user = findUser(id);
  if (!user) return fail("users.not_found", { params: { kind: "user" } });
  return user;
}

/** `If-Match` against the current revision: as on the server a different one is 409 `auth.conflict`, here and for the settings. */
function checkRevision(expected: number | "*" | null, actual: number): void {
  if (typeof expected === "number" && expected !== actual) {
    fail("auth.conflict", { detail: "the object was changed concurrently; reload and retry" });
  }
}

// ---------------------------------------------------------------------------------
// Users

const listUsers = route("get", "/api/v1/users", (ctx) => {
  requireAdmin();
  const q = ctx.query("q")?.trim().toLowerCase();
  const users = [...db.users]
    .filter((u) => !q || u.name.toLowerCase().includes(q) || u.display_name.toLowerCase().includes(q))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return ok(paginate(users.map((u) => userInfoOf(u)), ctx.url, db.revision));
});

const createUser = route("post", "/api/v1/users", async (ctx) => {
  requireAdmin();
  const body = await ctx.body();
  const name = validUserName(reqString(body, "name"));
  if (findUserByName(name)) return fail("users.name_taken", { params: { name } });
  const displayName = validDisplayName(optString(body, "display_name"), name);
  const roles = validRoles(body.roles);
  const language = optString(body, "language");
  if (language !== undefined && language !== "") validLanguage(language);
  const password = optString(body, "password");
  if (password !== undefined && password !== "") {
    const result = checkPassword(password, {
      policy: db.settings.password_policy,
      breach: db.settings.breach_check,
      userName: name,
      displayName,
      hostName: db.installation.host_name ?? db.node.name,
      administers: roles.includes("admin"),
    });
    if (!result.acceptable) failPolicy("password", result.violations);
  }

  const id = randomId();
  const user: MockUser = {
    id,
    name,
    display_name: displayName,
    roles,
    disabled: false,
    break_glass: false,
    lock: null,
    password: password ? password : null,
    totp: false,
    credentials: [],
    recovery_codes: [],
    // An initial password is for the first login only.
    password_change_required: Boolean(password),
    language: language ? language : null,
    created_at: iso(Date.now()),
    last_login_at: null,
    revision: db.revision,
    handle: uuidHandle(id),
  };
  db.users.push(user);
  commit("admin", userChange(user), [user]);
  return created(userInfoOf(user), etag(user.revision));
});

const getUser = route("get", "/api/v1/users/{id}", (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  return ok(userInfoOf(user), etag(user.revision));
});

const updateUser = route("patch", "/api/v1/users/{id}", async (ctx) => {
  const { user: caller } = requireAdmin();
  const user = userOr404(ctx.params.id);
  checkRevision(ctx.ifMatch(), user.revision);
  const body = await ctx.body();

  // Check everything first so a refused change leaves the user as it was.
  const displayName = optString(body, "display_name");
  const nextDisplay = displayName === undefined ? undefined : validDisplayName(displayName, user.name);
  const disabled = optBool(body, "disabled");
  if (disabled === true) {
    if (caller.id === user.id) invalid("disabled", "you cannot disable your own account");
    if (isAdmin(user) && !user.break_glass && otherActiveAdmins(user.id).length === 0) {
      return fail("users.last_administrator");
    }
  }
  const language = optString(body, "language");
  if (language !== undefined && language !== "") validLanguage(language);
  const password = optString(body, "password");
  if (password !== undefined) {
    if (user.break_glass) return fail("auth.break_glass.hardware_key_only");
    if (isServiceAccount(user.id)) {
      return problem("auth.service_account.no_login", 409, {
        detail: "a service account has no password, second factor or session",
      });
    }
    const result = checkPassword(password, {
      policy: db.settings.password_policy,
      breach: db.settings.breach_check,
      userName: user.name,
      displayName: nextDisplay ?? user.display_name,
      hostName: db.installation.host_name ?? db.node.name,
      administers: user.roles.includes("admin"),
    });
    if (!result.acceptable) failPolicy("password", result.violations);
  }

  if (nextDisplay !== undefined) user.display_name = nextDisplay;
  if (language !== undefined) user.language = language === "" ? null : language;
  if (disabled !== undefined) user.disabled = disabled;
  if (password !== undefined) {
    // An administrator's password is temporary: the user changes it at the next login.
    user.password = password;
    user.password_change_required = true;
    user.pin_expires_at = null;
  }
  if (disabled === true || password !== undefined) revokeUserSessions(user.id);
  commit("admin", userChange(user), [user]);
  return ok(userInfoOf(user), etag(user.revision));
});

// The server reads no `If-Match` here: a deletion is made at any revision.
const deleteUser = route("delete", "/api/v1/users/{id}", (ctx) => {
  const { user: caller } = requireAdmin();
  const user = userOr404(ctx.params.id);
  if (caller.id === user.id) invalid("id", "you cannot delete your own account");
  if (isAdmin(user) && !user.break_glass && otherActiveAdmins(user.id).length === 0) {
    return fail("users.last_administrator");
  }
  revokeUserSessions(user.id);
  db.users = db.users.filter((u) => u.id !== user.id);
  forgetUser(user.id);
  db.tokens = db.tokens.filter((t) => t.user_id !== user.id);
  clearThrottle(user.name);
  commit("admin", { deleted: [{ kind: "user", id: user.id }], tables: ["auth.users"] });
  return noContent();
});

const setUserRoles = route("put", "/api/v1/users/{id}/roles", async (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  checkRevision(ctx.ifMatch(), user.revision);
  const body = await ctx.body();
  const roles: RoleName[] = validRoles(body.roles);
  if (user.break_glass) invalid("roles", "the break-glass account is always admin");
  if (isAdmin(user) && !roles.includes("admin") && !user.disabled && otherActiveAdmins(user.id).length === 0) {
    return fail("users.last_administrator");
  }
  // An account that signs in with a PIN cannot be given the admin role (an administrator never has a PIN).
  if (
    roles.includes("admin") &&
    !user.roles.includes("admin") &&
    user.password !== null &&
    isPinLike(normalizePassword(user.password))
  ) {
    invalid(
      "roles",
      "this account signs in with a PIN; give it a password of at least 12 characters that is not digits only before making it an administrator",
    );
  }
  user.roles = roles;
  commit("admin", userChange(user), [user]);
  return ok(userInfoOf(user), etag(user.revision));
});

const unlockUser = route("post", "/api/v1/users/{id}/unlock", (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  clearThrottle(user.name);
  if (user.lock) {
    user.lock = null;
    commit("admin", userChange(user), [user]);
  }
  return ok(userInfoOf(user), etag(user.revision));
});

const revokeSessionsOfUser = route("delete", "/api/v1/users/{id}/sessions", (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  revokeUserSessions(user.id);
  return noContent();
});

const listKnownDevicesOfUser = route("get", "/api/v1/users/{id}/known-devices", (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  const devices = db.knownDevices
    .filter((d) => d.user_id === user.id)
    .sort((a, b) => b.last_sign_in - a.last_sign_in)
    .map((d) => toKnownDeviceInfo(d, false));
  return ok(wholePage(devices, db.revision));
});

const forgetKnownDevicesOfUser = route("delete", "/api/v1/users/{id}/known-devices", (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  forgetKnownDevices(user.id);
  return noContent();
});

const forgetKnownDeviceOfUser = route("delete", "/api/v1/users/{id}/known-devices/{device}", (ctx) => {
  requireAdmin();
  const user = userOr404(ctx.params.id);
  if (forgetKnownDevices(user.id, ctx.params.device) === 0) return fail("auth.known_device.not_found");
  return noContent();
});

const listRoles = route("get", "/api/v1/roles", () => {
  requireAdmin();
  const roles: RoleInfo[] = ROLE_NAMES.map((name) => ({
    name,
    description: ROLE_DESCRIPTIONS[name],
  }));
  return ok(wholePage(roles, db.revision));
});

// ---------------------------------------------------------------------------------
// Security settings

const MFA: readonly MfaRequirement[] = ["optional", "administrators", "everyone"];
const BREACH: readonly BreachMode[] = ["off", "online", "offline", "offline_preferred"];
const LOCKOUT: readonly LockoutMode[] = ["off", "progressive_delay", "delay_then_temporary_lock", "lock_until_unlock"];

function parsePolicy(value: unknown): PasswordPolicy {
  if (!isRecord(value)) return invalid("password_policy", "an object with a preset is required");
  const preset = oneOf(value.preset, ["pin", "standard", "hardened", "custom"] as const, "password_policy");
  if (preset !== "custom") return { preset };
  const min = optInt(value, "min_length", "password_policy");
  const max = optInt(value, "max_length", "password_policy");
  const pattern = value.pattern;
  if (min === undefined) return invalid("password_policy", "min_length is required");
  if (min < 4) invalid("password_policy", "min_length must be at least 4");
  if (max !== undefined && max < 64) invalid("password_policy", "max_length must be at least 64");
  if (max !== undefined && max > 1024) invalid("password_policy", "max_length must not exceed 1024");
  if (min > (max ?? 256)) invalid("password_policy", "min_length must not exceed max_length");
  const policy: PasswordPolicy = { preset: "custom", min_length: min };
  if (max !== undefined) policy.max_length = max;
  if (pattern !== undefined && pattern !== null) {
    if (typeof pattern !== "string" || pattern === "") invalid("password_policy", "pattern must not be empty");
    try {
      new RegExp(`^(?:${pattern as string})$`, "u");
    } catch {
      invalid("password_policy", "pattern is not a valid regular expression");
    }
    policy.pattern = pattern as string;
  }
  return policy;
}

/** The lock policy of a PATCH (lockout_policy), checked against the bounds of the server. */
function parseLockPolicy(value: unknown): LockPolicy {
  if (!isRecord(value)) return invalid("lockout_policy", "an object is required");
  const int = (key: string, min: number, max: number): number => {
    const n = value[key];
    if (typeof n !== "number" || !Number.isInteger(n) || n < min || n > max) {
      return invalid("lockout_policy", `${key} must be a whole number from ${min} to ${max}`);
    }
    return n;
  };
  const attempts = int("attempts", 1, 20);
  const waits = value.waits_secs;
  if (!Array.isArray(waits) || waits.length < 1 || waits.length > 10) {
    return invalid("lockout_policy", "waits_secs needs 1 to 10 entries");
  }
  for (const w of waits) {
    if (typeof w !== "number" || !Number.isInteger(w) || w < 1 || w > 86_400) {
      return invalid("lockout_policy", "each wait must be from 1 to 86400 seconds");
    }
  }
  const lock = int("lock_secs", 60, 86_400);
  const account = int("account_max_delay_secs", 0, 600);
  const alarm = value.alarm_after_failures === undefined ? 5 : int("alarm_after_failures", 1, 100);
  if (typeof value.passkey_holds_lock !== "boolean") return invalid("lockout_policy", "passkey_holds_lock is required");
  return {
    attempts,
    waits_secs: waits as number[],
    lock_secs: lock,
    account_max_delay_secs: account,
    passkey_holds_lock: value.passkey_holds_lock,
    alarm_after_failures: alarm,
  };
}

function parseSession(value: unknown): SessionLifetime {
  if (!isRecord(value)) return invalid("session", "an object with absolute_secs and idle_secs is required");
  const absolute = optInt(value, "absolute_secs", "session");
  const idle = optInt(value, "idle_secs", "session");
  if (absolute === undefined || idle === undefined) return invalid("session", "absolute_secs and idle_secs are required");
  if (absolute < 1 || idle < 1 || idle > absolute) {
    return invalid("session", "lifetimes must be positive and idle must not exceed absolute");
  }
  return { absolute_secs: absolute, idle_secs: idle };
}

/** The new `token_max_days`: a number of days, or null for `unlimited`. */
function parseTokenLifetime(value: unknown): number | null {
  if (value === "unlimited") return null;
  if (isRecord(value) && typeof value.days === "number" && Number.isInteger(value.days) && value.days >= 1) {
    return value.days;
  }
  return invalid("token_max_lifetime", "unlimited or a number of days of at least 1 is required");
}

type S = components["schemas"];

/** The view as the document types it: toggle values are JSON values there. */
function wire(view: ReturnType<typeof settingsView>): S["SecuritySettingsView"] {
  return view as unknown as S["SecuritySettingsView"];
}

const getSecuritySettings = route("get", "/api/v1/settings/security", () => {
  const { user } = requireSession();
  if (!user.roles.includes("admin") && !user.roles.includes("operator")) {
    return fail("auth.forbidden", { detail: "this needs the admin or operator role" });
  }
  return ok(wire(settingsView()), etag(db.settingsRevision));
});

/** Digits-only secrets shorter than this count as PINs whatever the preset (`PIN_LIKE_BELOW` on the server). */
const PIN_LIKE_BELOW = 12;
const PROBE = "73915862407391586240";

/** The server's `admits_pin`: the PIN preset, or a Custom preset that accepts a digits-only secret of its length. */
function admitsPin(policy: PasswordPolicy): boolean {
  if (policy.preset === "pin") return true;
  if (policy.preset !== "custom") return false;
  const length = Math.max(policy.min_length, 4);
  if (length >= PIN_LIKE_BELOW || length > (policy.max_length ?? 256)) return false;
  if (policy.pattern === undefined || policy.pattern === null) return true;
  // The server tries a non-trivial digit string of that length; a pattern was checked when it was saved.
  return new RegExp(`^(?:${policy.pattern})$`, "u").test(PROBE.slice(0, length));
}

/** Whether two policies are equal for the server, which stores an absent maximum as 256. */
function samePolicy(a: PasswordPolicy, b: PasswordPolicy): boolean {
  if (a.preset !== "custom" || b.preset !== "custom") return a.preset === b.preset;
  return (
    a.min_length === b.min_length &&
    (a.max_length ?? 256) === (b.max_length ?? 256) &&
    (a.pattern ?? null) === (b.pattern ?? null)
  );
}

const updateSecuritySettings = route("patch", "/api/v1/settings/security", async (ctx) => {
  requireAdmin();
  checkRevision(ctx.ifMatch(), db.settingsRevision);
  const body = await ctx.body();

  // A profile switch resets every toggle to the profile first; explicit toggles apply on top.
  const profile = body.profile === undefined ? undefined : oneOf<Profile>(body.profile, PROFILES, "profile");
  const next: SecuritySettings = profile ? profileSettings(profile) : structuredClone(db.settings);
  if (body.password_policy !== undefined) next.password_policy = parsePolicy(body.password_policy);
  if (body.mfa !== undefined) next.mfa = oneOf(body.mfa, MFA, "mfa");
  const passkey = optBool(body, "passkey_for_admins");
  if (passkey !== undefined) next.passkey_for_admins = passkey;
  if (body.session !== undefined) next.session = parseSession(body.session);
  if (body.token_max_lifetime !== undefined) next.token_max_days = parseTokenLifetime(body.token_max_lifetime);
  if (body.breach_check !== undefined) next.breach_check = oneOf(body.breach_check, BREACH, "breach_check");
  if (body.lockout !== undefined && body.lockout !== null) next.lockout = oneOf(body.lockout, LOCKOUT, "lockout");
  if (body.lockout_policy !== undefined && body.lockout_policy !== null) {
    next.lockout_policy = parseLockPolicy(body.lockout_policy);
  }
  if (body.unconfirmed_pin_days !== undefined && body.unconfirmed_pin_days !== null) {
    const days = body.unconfirmed_pin_days;
    if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 365) {
      invalid("unconfirmed_pin_days", "a whole number of days from 1 to 365 is required");
    }
    next.unconfirmed_pin_days = days as number;
  }
  // TGL-10: the networks of the site; null means "no change", an empty list is allowed.
  if (body.transfer_site !== undefined && body.transfer_site !== null) {
    const list = body.transfer_site;
    if (!Array.isArray(list) || list.length > 256) {
      invalid("transfer_site", "a list of at most 256 networks is required");
    }
    for (const entry of list as unknown[]) {
      if (typeof entry !== "string" || !entry.includes("/") || parseCidr(entry, { strict: false }) === null) {
        invalid("transfer_site", "each entry must be a network in CIDR notation");
      }
    }
    next.transfer_site = list as string[];
  }
  // TGL-21; null means "no change", as on the server.
  if (body.audit_export !== undefined && body.audit_export !== null) {
    next.audit_export = oneOf(body.audit_export, AUDIT_EXPORT_VALUES, "audit_export");
  }
  const prereleases = optBool(body, "update_prereleases");
  if (prereleases !== undefined) next.update_prereleases = prereleases;
  const renewal = optBool(body, "token_self_renewal");
  if (renewal !== undefined) next.token_self_renewal = renewal;
  // TGL-47; null means "no change".
  if (body.integrations !== undefined && body.integrations !== null) {
    const v = body.integrations as Record<string, unknown>;
    const days = v.lifetime_days;
    if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 365) {
      invalid("integrations", "the certificate lifetime is a whole number of days from 1 to 365");
    }
    if (typeof v.require_binding !== "boolean" || typeof v.allow_tls12 !== "boolean") {
      invalid("integrations", "require_binding and allow_tls12 are true or false");
    }
    next.integrations = { lifetime_days: days as number, require_binding: v.require_binding as boolean, allow_tls12: v.allow_tls12 as boolean };
  }
  if (next.profile === "hardened" && integrationsOf(next).allow_tls12) {
    invalid("integrations", "the Hardened profile does not allow TLS 1.2 on the integration listener");
  }

  // The server's rule (`update_security_settings` in crates/tenko-auth/src/service/admin.rs, IAM-07): a change is
  // refused when the vault holds an operator secret, the result lets a PIN stand alone (a policy that admits a
  // PIN and MFA optional) and the change alters the password policy or MFA; any other change passes.
  const pinStandsAlone = admitsPin(next.password_policy) && next.mfa === "optional";
  const touchesIt = !samePolicy(next.password_policy, db.settings.password_policy) || next.mfa !== db.settings.mfa;
  if (db.vaultHasOperatorSecrets && pinStandsAlone && touchesIt) return fail("settings.pin_coupling");

  // TGL-47: starting to require bound tokens removes the unbound ones of service accounts; a dry
  // run names them and writes nothing.
  const dryRun = ctx.url.searchParams.get("dry_run") === "true";
  const removes = integrationsOf(next).require_binding && !integrationsOf(db.settings).require_binding;
  const removed = removes ? unboundServiceTokens(!dryRun) : undefined;
  if (dryRun) return ok(wire({ ...settingsView(), unbound_tokens_removed: removed }), etag(db.settingsRevision));
  db.settings = next;
  commit("admin", { tables: removed && removed.count > 0 ? ["auth.settings", "auth.scoped_tokens"] : ["auth.settings"] });
  db.settingsRevision = db.revision;
  return ok(wire({ ...settingsView(), unbound_tokens_removed: removed }), etag(db.settingsRevision));
});

export const adminRoutes: HttpHandler[] = [
  listUsers,
  createUser,
  getUser,
  updateUser,
  deleteUser,
  setUserRoles,
  unlockUser,
  revokeSessionsOfUser,
  listKnownDevicesOfUser,
  forgetKnownDevicesOfUser,
  forgetKnownDeviceOfUser,
  listRoles,
  getSecuritySettings,
  updateSecuritySettings,
];
