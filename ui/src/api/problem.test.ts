// The arguments of a server error: a time in local time, numbers as numbers, and what the server
// leaves out.
import { describe, expect, it } from "vitest";
import { formatDateTime } from "../i18n";
import { codedErrorText } from "../jobs/words";
import { ApiError, errorMessage, messageArgs } from "./problem";

const until = "2026-12-28T12:00:00Z";
const leased = (params: Record<string, string>) => ({ status: 409, code: "ipam.address.leased", title: "", detail: "the server's words", params: { until, ...params } });

describe("the arguments of a server message", () => {
  it("says until when in local time, and how many addresses the list leaves out", () => {
    const at = formatDateTime(until);
    const one = errorMessage(new ApiError(leased({ ip: "192.0.2.7" })));
    expect(one).toContain(`Taken by another device, until ${at} at the latest: 192.0.2.7. Reserve`);
    const many = leased({ ip: "192.0.2.7, 192.0.2.8", more: "2" });
    expect(errorMessage(new ApiError(many))).toContain("192.0.2.7, 192.0.2.8 and 2 more. Reserve");
    // The import's job stores the error; it reads the same there.
    expect(codedErrorText(many)).toBe(errorMessage(new ApiError(many)));
  });

  it("leaves an until that is no time as it is", () => {
    expect(messageArgs({ until: "unlock", count: "3" })).toMatchObject({ until: "unlock", count: 3 });
  });

  it("says that the limit is the account's own rights, not the word of the HTTP status", () => {
    const outside = { status: 403, code: "auth.out_of_scope", title: "Forbidden", detail: "", params: {} };
    expect(errorMessage(new ApiError(outside))).toBe("This is outside what your account has rights to.");
  });
});
