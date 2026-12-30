// The words of the updates area as functions over `t`: why an install is not possible, why
// the check is off, what a failed check or a switched-back install says. Codes come from
// the server; a code this UI has no words for is shown as it is, which is readable enough
// to report.
import { formatDate, formatDateTime, formatNumber, t, tDynamic } from "../i18n";
import type { InstallBlock, UpdateCheck, UpdateStatus } from "./api";

/** Why an install cannot start from here, in a sentence. */
export function blockedText(reason: InstallBlock | string, platform?: string): string {
  switch (reason) {
    case "container":
      return t("updates.blocked.container");
    case "cluster":
      return t("updates.blocked.cluster");
    case "layout_missing":
      return t("updates.blocked.layout_missing");
    case "unsupervised":
      return t("updates.blocked.unsupervised");
    case "unsupported_platform":
      return t("updates.blocked.unsupported_platform", { platform: platform ?? "" });
    case "upload_only":
      return t("updates.blocked.upload_only");
    case "air_gapped":
      return t("updates.blocked.air_gapped");
    case "not_fetched":
      return t("updates.blocked.not_fetched");
    case "no_asset":
      return t("updates.blocked.no_asset");
    case "up_to_date":
      return t("updates.blocked.up_to_date");
    case "in_progress":
      return t("updates.blocked.in_progress");
    case "takeover":
      return t("updates.blocked.takeover");
    default:
      return t("updates.blocked.other", { reason });
  }
}

/** Why the scheduled check does not run. */
export function offReasonText(reason: NonNullable<UpdateCheck["off_reason"]> | null | undefined): string {
  return reason === "air_gapped" ? t("updates.check.off_air_gapped") : t("updates.check.off_setting");
}

/** Why a node on the pre-release `version` is offered no later one, by what is off (`check.prerelease_notice`). */
export function prereleaseNoticeText(turnOn: string | undefined, version: string): string {
  switch (turnOn) {
    case "config":
      return t("updates.prerelease.running_config", { version });
    case "both":
      return t("updates.prerelease.running_both", { version });
    default:
      return t("updates.prerelease.running_switch", { version });
  }
}

/** A server code in words: the translation of `errors.<code>`, else the code itself. */
export function codeText(code: string): string {
  return tDynamic(`errors.${code}`) ?? t("updates.code_unknown", { code });
}

/** The size of a file in the largest fitting unit, for the upload section. */
export function formatFileSize(bytes: number): string {
  const units: readonly [string, number][] = [
    ["gigabyte", 1024 ** 3],
    ["megabyte", 1024 ** 2],
    ["kilobyte", 1024],
  ];
  for (const [unit, size] of units) {
    if (bytes >= size) {
      return formatNumber(bytes / size, { style: "unit", unit, unitDisplay: "short", maximumFractionDigits: 1 });
    }
  }
  return formatNumber(bytes, { style: "unit", unit: "byte", unitDisplay: "short" });
}

/** A date and time from the server, or a dash for none. */
export function whenText(at: string | null | undefined): string {
  return at ? formatDateTime(at) : "–";
}

/**
 * From when the release list is, as a sentence; undefined without a list. The server stores the
 * time of the list, which moves only when its content does, and keeps the time of its last check
 * until it restarts: the newer of the two counts, unless that check failed.
 */
export function listReadText(status: UpdateStatus): string | undefined {
  const { manifest, check } = status;
  if (!manifest) return undefined;
  const checked = check.last_error ? null : check.last_checked;
  const when = checked && Date.parse(checked) > Date.parse(manifest.at) ? checked : manifest.at;
  return t("updates.check.list_read", { when: whenText(when) });
}

/** The release date `YYYY-MM-DD` as a date in the current language. */
export function releaseDate(date: string): string {
  const parsed = new Date(`${date}T00:00:00Z`);
  return Number.isNaN(parsed.getTime()) ? date : formatDate(parsed, { dateStyle: "medium", timeZone: "UTC" });
}
