import { describe, expect, it } from "vitest";
import { isIPv4, isValidUserName, validateHostName } from "./validate";

describe("isIPv4", () => {
  it("accepts dotted quads of the documentation ranges", () => {
    expect(isIPv4("192.0.2.13")).toBe(true);
    expect(isIPv4("198.51.100.0")).toBe(true);
    expect(isIPv4("203.0.113.255")).toBe(true);
  });

  it("rejects out-of-range octets, leading zeros and short forms", () => {
    expect(isIPv4("192.0.2.256")).toBe(false);
    expect(isIPv4("192.0.02.1")).toBe(false);
    expect(isIPv4("192.0.2")).toBe(false);
    expect(isIPv4("192.0.2.1.5")).toBe(false);
    expect(isIPv4("tenko1.example.test")).toBe(false);
  });
});

describe("validateHostName", () => {
  it("accepts DNS names and returns them normalized", () => {
    expect(validateHostName("tenko1.example.test")).toEqual({ ok: true, name: "tenko1.example.test" });
    expect(validateHostName("  Tenko1.Example.TEST.  ")).toEqual({ ok: true, name: "tenko1.example.test" });
    expect(validateHostName("localhost")).toEqual({ ok: true, name: "localhost" });
    expect(validateHostName("a-b.c1.example.test")).toEqual({ ok: true, name: "a-b.c1.example.test" });
  });

  it("rejects IPv4 and IPv6 addresses", () => {
    expect(validateHostName("192.0.2.13")).toEqual({ ok: false, problem: "address" });
    expect(validateHostName("2001:db8::1")).toEqual({ ok: false, problem: "address" });
    expect(validateHostName("[2001:db8::1]")).toEqual({ ok: false, problem: "address" });
    expect(validateHostName("203.0.113.9.")).toEqual({ ok: false, problem: "address" });
  });

  it("rejects names that are numbers only", () => {
    expect(validateHostName("1234")).toEqual({ ok: false, problem: "address" });
  });

  it("rejects bad characters and labels", () => {
    expect(validateHostName("tenko_1.example.test")).toEqual({ ok: false, problem: "chars" });
    expect(validateHostName("-tenko.example.test")).toEqual({ ok: false, problem: "chars" });
    expect(validateHostName("tenko-.example.test")).toEqual({ ok: false, problem: "chars" });
    expect(validateHostName("tenko..example.test")).toEqual({ ok: false, problem: "chars" });
    expect(validateHostName("tenko 1.example.test")).toEqual({ ok: false, problem: "chars" });
    expect(validateHostName("tenko.example.test/path")).toEqual({ ok: false, problem: "chars" });
  });

  it("rejects empty and too long names", () => {
    expect(validateHostName("")).toEqual({ ok: false, problem: "empty" });
    expect(validateHostName("   ")).toEqual({ ok: false, problem: "empty" });
    expect(validateHostName(".")).toEqual({ ok: false, problem: "empty" });
    expect(validateHostName(`${"a".repeat(64)}.example.test`)).toEqual({ ok: false, problem: "length" });
    expect(validateHostName(`${Array.from({ length: 30 }, () => "abcdefgh").join(".")}.example.test`)).toEqual({
      ok: false,
      problem: "length",
    });
  });
});

describe("isValidUserName", () => {
  it("follows the rule of the mockup: 3 to 31 characters, lowercase letter first", () => {
    expect(isValidUserName("alex")).toBe(true);
    expect(isValidUserName(" alex ")).toBe(true);
    expect(isValidUserName("a.b-c_d9")).toBe(true);
    expect(isValidUserName("al")).toBe(false);
    expect(isValidUserName("Alex")).toBe(false);
    expect(isValidUserName("1alex")).toBe(false);
    expect(isValidUserName("alex smith")).toBe(false);
    expect(isValidUserName("a".repeat(32))).toBe(false);
    expect(isValidUserName("a".repeat(31))).toBe(true);
  });
});
