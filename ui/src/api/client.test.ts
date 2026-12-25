import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ANY_REVISION, api, buildPath, outcomeUnknown, queryString, rawRequest, setUnauthorizedHandler, withOutcomeUnknown } from "./client";
import { setLocale } from "../i18n";
import { fetchAll, fetchPage, pages } from "./paginate";
import { ApiError, CLIENT_CODES, errorMessage, fieldErrorMessage, isApiError, toProblem } from "./problem";

type Call = { url: string; init: RequestInit };

function stubFetch(respond: (call: Call) => Response | Promise<Response>) {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit) => {
      const call = { url, init };
      calls.push(call);
      return respond(call);
    }),
  );
  return calls;
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function problem(status: number, code: string, params: Record<string, string> = {}, extra: object = {}): Response {
  return new Response(JSON.stringify({ type: "about:blank", status, code, title: "English title", detail: "English detail", params, ...extra }), {
    status,
    headers: { "content-type": "application/problem+json" },
  });
}

function header(call: Call | undefined, name: string): string | undefined {
  return (call?.init.headers as Record<string, string> | undefined)?.[name];
}

beforeEach(() => {
  setUnauthorizedHandler(undefined);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("paths and queries", () => {
  it("fills path parameters as single segments", () => {
    expect(buildPath("/api/v1/users/{id}", { id: "a/b c" })).toBe("/api/v1/users/a%2Fb%20c");
    expect(buildPath("/api/v1/jobs/{id}/steps/{index}/complete", { id: "j1", index: 3 })).toBe("/api/v1/jobs/j1/steps/3/complete");
    expect(() => buildPath("/api/v1/users/{id}", {})).toThrow(/missing path parameter id/);
  });

  it("skips empty query values and joins lists with commas", () => {
    expect(queryString({ q: "192.0.2.41", limit: 10, cursor: undefined, none: null, state: ["running", "waiting"], empty: [] })).toBe(
      "q=192.0.2.41&limit=10&state=running%2Cwaiting",
    );
  });
});

describe("requests", () => {
  it("sends JSON with an Idempotency-Key on POST and reads the JSON answer", async () => {
    const calls = stubFetch(() => json({ status: "authenticated", session: { session_id: "s1" } }, 200));
    const res = await api.post("/api/v1/auth/login/password", { body: { user_name: "sam", password: "x" } });
    expect(res.status).toBe("authenticated");
    const call = calls[0];
    expect(call?.url).toBe("/api/v1/auth/login/password");
    expect(call?.init.method).toBe("POST");
    expect(call?.init.credentials).toBe("same-origin");
    expect(header(call, "Content-Type")).toBe("application/json");
    expect(header(call, "Idempotency-Key")).toMatch(/^[0-9a-f-]{32,36}$/);
    expect(JSON.parse(String(call?.init.body))).toEqual({ user_name: "sam", password: "x" });
  });

  it("getWithEtag returns the body and the ETag without its quotes, null when absent", async () => {
    const calls = stubFetch((c) =>
      json({ max_parallel: 10, protected: [] }, 200, c.url.includes("guardrails") ? { etag: '"7"' } : {}),
    );
    const read = await api.getWithEtag("/api/v1/settings/guardrails");
    expect(read.value).toEqual({ max_parallel: 10, protected: [] });
    expect(read.etag).toBe("7");
    expect(header(calls[0], "Idempotency-Key")).toBeUndefined();
    const none = await api.getWithEtag("/api/v1/settings/reconciler");
    expect(none.etag).toBeNull();
  });

  it("reuses a given Idempotency-Key and makes a new one otherwise", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    await api.post("/api/v1/auth/logout", { idempotencyKey: "retry-1" });
    await api.post("/api/v1/auth/logout", { idempotencyKey: "retry-1" });
    await api.post("/api/v1/auth/logout");
    expect(header(calls[0], "Idempotency-Key")).toBe("retry-1");
    expect(header(calls[1], "Idempotency-Key")).toBe("retry-1");
    expect(header(calls[2], "Idempotency-Key")).not.toBe("retry-1");
  });

  it("sends the key again for an unchanged POST after an unknown outcome, and a new one after an answer or a change", async () => {
    const answers: Array<() => Response> = [
      () => problem(503, "sys.store.timeout"),
      () => json({ id: "z1" }, 201),
      () => json({ id: "z2" }, 201),
      () => {
        throw new TypeError("Failed to fetch");
      },
      () => problem(409, "sys.idempotency_in_flight"),
      () => problem(503, "sys.store.no_quorum"),
      () => problem(422, "dns.zone.invalid"),
      () => json({ id: "z3" }, 201),
    ];
    const calls = stubFetch(() => (answers.shift() ?? (() => json({}, 201)))());
    const zone = { name: "lab.example.test" };
    const send = (body: object) => api.post("/api/v1/dns/zones", { body: body as never }).catch(() => undefined);
    await send(zone);
    await send(zone);
    await send(zone);
    await send(zone);
    await send(zone);
    await send(zone);
    await send({ name: "other.example.test" });
    await send({ name: "other.example.test" });
    const keys = calls.map((call) => header(call, "Idempotency-Key"));
    expect(keys[1]).toBe(keys[0]);
    expect(keys[2]).not.toBe(keys[1]);
    expect(keys[4]).toBe(keys[3]);
    expect(keys[5]).toBe(keys[3]);
    expect(keys[6]).not.toBe(keys[5]);
    expect(keys[7]).not.toBe(keys[6]);
    expect(new Set([keys[0], keys[2], keys[3], keys[6], keys[7]]).size).toBe(5);
  });

  it("sends the key of an unknown outcome again also when the same address was read since", async () => {
    const answers = [() => problem(503, "sys.store.timeout"), () => json({ items: [] }), () => json({}, 201)];
    const calls = stubFetch(() => (answers.shift() as () => Response)());
    const send = () => api.post("/api/v1/dns/zones", { body: { name: "read-since.example.test" } as never });
    await send().catch(() => undefined);
    await api.get("/api/v1/dns/zones");
    await send();
    expect(header(calls[2], "Idempotency-Key")).toBe(header(calls[0], "Idempotency-Key"));
  });

  it("does not send the key of an unknown outcome again once another POST with its own key was made", async () => {
    const answers = [() => problem(503, "sys.store.timeout"), () => json({}, 200), () => json({}, 200)];
    const calls = stubFetch(() => (answers.shift() as () => Response)());
    const path = { path: { id: "z1" } };
    const add = { changes: [{ op: "add", name: "www.example.test", type: "A", records: [{ type: "A", address: "192.0.2.82" }] }] } as const;
    const change = { changes: [{ ...add.changes[0], records: [{ type: "A", address: "192.0.2.83" }] }] } as const;
    await api.post("/api/v1/dns/zones/{id}/records/batch", { ...path, body: add as never }).catch(() => undefined);
    await api.post("/api/v1/dns/zones/{id}/records/batch", { ...path, body: change as never, idempotencyKey: "edit-1" });
    await api.post("/api/v1/dns/zones/{id}/records/batch", { ...path, body: add as never });
    const keys = calls.map((call) => header(call, "Idempotency-Key"));
    expect(keys[1]).toBe("edit-1");
    expect(keys[2]).not.toBe(keys[0]);
  });

  it("sends no Idempotency-Key when the caller passes null (large uploads)", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    const form = new FormData();
    form.append("files", new Blob(["address\n192.0.2.10\n"]), "plan.csv");
    await api.post("/api/v1/imports", { body: form, idempotencyKey: null });
    expect(header(calls[0], "Idempotency-Key")).toBeUndefined();
    expect(calls[0]?.init.body).toBe(form);
    expect(header(calls[0], "Content-Type")).toBeUndefined();
  });

  it("sends If-Match with the quoted revision on PATCH and DELETE, and no Idempotency-Key", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    await api.patch("/api/v1/users/{id}", { path: { id: "u1" }, body: { display_name: "Sam" }, ifMatch: 4712 });
    await api.delete("/api/v1/users/{id}", { path: { id: "u1" }, ifMatch: ANY_REVISION });
    expect(header(calls[0], "If-Match")).toBe('"4712"');
    expect(header(calls[0], "Idempotency-Key")).toBeUndefined();
    expect(header(calls[1], "If-Match")).toBe("*");
    expect(calls[1]?.url).toBe("/api/v1/users/u1");
  });

  it("sends a Blob as it is with its own type, and never as JSON", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    const blob = new Blob(["backup bytes"], { type: "application/x-tenko-backup" });
    await api.post("/api/v1/imports", { body: blob, idempotencyKey: null });
    expect(calls[0]?.init.body).toBe(blob);
    expect(header(calls[0], "Content-Type")).toBe("application/x-tenko-backup");
    expect(header(calls[0], "Idempotency-Key")).toBeUndefined();
    expect(header(calls[0], "Accept")).toBe("application/json");
  });

  it("falls back to application/octet-stream for a Blob without a type", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    const blob = new Blob(["bytes"]);
    expect(blob.type).toBe("");
    await api.post("/api/v1/imports", { body: blob });
    expect(calls[0]?.init.body).toBe(blob);
    expect(header(calls[0], "Content-Type")).toBe("application/octet-stream");
    // A Blob upload keeps the Idempotency-Key unless the caller opts out.
    expect(header(calls[0], "Idempotency-Key")).toMatch(/^[0-9a-f-]{32,36}$/);
  });

  it("sends a File like a Blob: its bytes and its type, not a JSON object", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    const file = new File(["<xliff/>"], "fr.xlf", { type: "application/xliff+xml" });
    await api.post("/api/v1/imports", { body: file, idempotencyKey: null });
    expect(calls[0]?.init.body).toBe(file);
    expect(header(calls[0], "Content-Type")).toBe("application/xliff+xml");
    const bare = new File(["x"], "pack.bin");
    await api.post("/api/v1/imports", { body: bare, idempotencyKey: null });
    expect(calls[1]?.init.body).toBe(bare);
    expect(header(calls[1], "Content-Type")).toBe("application/octet-stream");
  });

  it("still sends a FormData as it is, with no Content-Type of its own and a File inside left alone", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    const form = new FormData();
    form.append("file", new File(["address,note"], "plan.csv", { type: "text/csv" }));
    await api.post("/api/v1/imports", { body: form });
    expect(calls[0]?.init.body).toBe(form);
    expect(header(calls[0], "Content-Type")).toBeUndefined();
    expect(header(calls[0], "Idempotency-Key")).toMatch(/^[0-9a-f-]{32,36}$/);
  });

  it("encodes every other body as JSON, an empty object and a list included", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    await rawRequest("post", "/api/v1/anything", { body: {} });
    await rawRequest("post", "/api/v1/anything", { body: [1, 2] });
    await rawRequest("post", "/api/v1/anything", { body: "text" });
    expect(calls.map((c) => header(c, "Content-Type"))).toEqual(["application/json", "application/json", "application/json"]);
    expect(calls.map((c) => c.init.body)).toEqual(["{}", "[1,2]", '"text"']);
  });

  it("sends If-Match on POST as well, next to the Idempotency-Key", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    await api.post("/api/v1/auth/logout", { ifMatch: 12, idempotencyKey: "activate-1" });
    await api.post("/api/v1/auth/logout", { ifMatch: ANY_REVISION });
    await api.post("/api/v1/auth/logout");
    expect(header(calls[0], "If-Match")).toBe('"12"');
    expect(header(calls[0], "Idempotency-Key")).toBe("activate-1");
    expect(header(calls[1], "If-Match")).toBe("*");
    expect(header(calls[1], "Idempotency-Key")).toBeDefined();
    expect(header(calls[2], "If-Match")).toBeUndefined();
  });

  it("sends If-Match on PUT too and never on GET", async () => {
    const calls = stubFetch(() => new Response(null, { status: 204 }));
    await rawRequest("put", "/api/v1/anything", { ifMatch: 3, body: {} });
    await rawRequest("get", "/api/v1/anything", { ifMatch: 3 });
    expect(header(calls[0], "If-Match")).toBe('"3"');
    expect(header(calls[0], "Idempotency-Key")).toBeUndefined();
    expect(header(calls[1], "If-Match")).toBeUndefined();
  });

  it("returns undefined for 204", async () => {
    stubFetch(() => new Response(null, { status: 204 }));
    expect(await api.delete("/api/v1/auth/sessions/{id}", { path: { id: "s2" } })).toBeUndefined();
  });
});

describe("problem details", () => {
  it("throws an ApiError with the stable code, params and field errors", async () => {
    stubFetch(() =>
      problem(400, "auth.password.policy", {}, { errors: [{ field: "admin.password", code: "auth.password.too_short", params: { min: "12" } }] }),
    );
    const err = await api.post("/api/v1/setup", { body: {} as never }).catch((e: unknown) => e);
    expect(isApiError(err)).toBe(true);
    const e = err as ApiError;
    expect(e.status).toBe(400);
    expect(e.code).toBe("auth.password.policy");
    expect(e.is("auth.password")).toBe(true);
    expect(e.is("auth.pass")).toBe(false);
    expect(e.field("admin.password")?.code).toBe("auth.password.too_short");
    expect(errorMessage(e)).toBe("The password does not meet the policy.");
    expect(fieldErrorMessage(e.fieldErrors[0]!)).toBe("Use at least 12 characters.");
  });

  it("translates through the code with numeric params and reads Retry-After", async () => {
    stubFetch(() => {
      const r = problem(429, "auth.throttled", { retry_after: "20" });
      r.headers.set("retry-after", "20");
      return r;
    });
    const e = (await api.post("/api/v1/auth/login/password", { body: { user_name: "alex", password: "x" } }).catch((x: unknown) => x)) as ApiError;
    expect(e.retryAfter).toBe(20);
    expect(errorMessage(e)).toBe("Too many attempts. Try again in 20 s.");
  });

  it("says what holds a takeover refusal and the way out, by its reason", () => {
    const held = (reason: string) => errorMessage(new ApiError({ status: 409, code: "migrate.takeover.running", title: "Conflict", detail: "", params: { reason } }));
    expect(held("module")).toContain("complete the manual undo steps");
    expect(held("update")).toContain("then install");
    expect(held("role")).toContain("does not run both the DHCP and the DNS role");
    expect(held("role")).toContain("no IPv4 listener that gives addresses");
    expect(held("job")).toContain("holds this scope or zone");
    expect(held("done")).toBe('An earlier takeover of this network is committed. Go back by hand as the takeover script\'s README says ("Going back by hand"); the revert is its last step.');
    expect(held("something_new")).toBe("A DHCP takeover holds this change. Open the run to see its jobs.");
  });

  it("says what stands in the way of a takeover's revert and sends the reader to the README, with no act", async () => {
    const state = (reason: string) => ["migrate.takeover.state", { reason, scope: "192.0.2.0/24" }] as const;
    const refusals = [
      ...["reverted", "rolled_back", "window", "renumbered", "no_mirror", "moved"].map(state),
      ...["job", "silencing"].map((reason) => ["migrate.takeover.running", { reason }] as const),
      ["migrate.takeover.scope_enabled", { scope: "192.0.2.0/24" }] as const,
    ];
    const refused = ([code, params]: (typeof refusals)[number]) => errorMessage(new ApiError({ status: 409, code, title: "Conflict", detail: "", params: { ...params } }));
    // Which act is safe depends on who answers the scopes, which no refusal knows: the acts stand
    // in the README's section alone. Sent before Windows serves, a revert leaves the scopes without
    // a server. Without its first letter, which is small after "For a revert:".
    const says = {
      en: 'he takeover script\'s README says what to do in each state ("Going back by hand"); the revert of a committed takeover is sent only when Windows serves every scope of its window.',
      sv: 'vertagandeskriptets README säger vad som ska göras i varje läge ("Going back by hand"); återgången av ett bekräftat övertagande körs först när Windows svarar på alla omfång i dess fönster.',
    };
    // The orders the texts gave before, each of which was unsafe in some state.
    const orders = /change the prefix|switch the other|go back by hand|prepare every|close the run|wait until|open it|send the|ändra tillbaka|slå av det andra|gå tillbaka för hand|förbered|stäng körningen|vänta tills|öppna/i;
    try {
      for (const [language, words] of Object.entries(says)) {
        await setLocale(language);
        for (const refusal of refusals) {
          const text = refused(refusal);
          expect(text.endsWith(words), text).toBe(true);
          expect(text).not.toMatch(orders);
        }
      }
    } finally {
      await setLocale("en");
    }
    expect(refused(state("no_mirror"))).toContain("no longer knows the Windows server of the scope 192.0.2.0/24");
    // The takeover's own steps name the network in `item`, the revert in `scope`.
    const taken = errorMessage(new ApiError({ status: 409, code: "migrate.takeover.scope_enabled", title: "Conflict", detail: "", params: { item: "192.0.2.0/24" } }));
    expect(taken).toContain("For a takeover, it is the network's own scope or another one: switch it off, then try again.");
    expect(taken).toContain("never the network's own");
  });

  it("falls back to the English title for codes without a translation, and to generic words", async () => {
    expect(errorMessage(new ApiError({ status: 409, code: "ipam.some.new_code", title: "Server title", detail: "" }))).toBe("Server title");
    expect(errorMessage(new ApiError({ status: 503, code: "x.y", title: "", detail: "" }))).toBe(
      "The server could not complete the request. Try again in a moment.",
    );
    expect(errorMessage(new ApiError({ status: 501, code: "x.y", title: "", detail: "" }))).toBe("This function is not available on the server yet.");
    expect(errorMessage(new Error("boom"))).toBe("Something unexpected happened. Try again.");
  });

  it("makes a synthetic problem from a body that is not one", () => {
    expect(toProblem(500, "<html>")).toMatchObject({ status: 500, code: CLIENT_CODES.badResponse, params: { status: "500" } });
    expect(errorMessage(new ApiError(toProblem(500, null)))).toBe("The server answered with status 500 and no explanation.");
  });

  it("takes a proxy's own 502 or 504 for no answer, and sends the key again", async () => {
    for (const status of [502, 504]) {
      expect(toProblem(status, "<html>")).toMatchObject({ status, code: CLIENT_CODES.network });
      const answers = [() => new Response("<html>", { status }), () => json({ id: "z1" }, 201)];
      const calls = stubFetch(() => (answers.shift() as () => Response)());
      const send = () => api.post("/api/v1/dns/zones", { body: { name: `proxy-${status}.example.test` } as never }).catch(() => undefined);
      await send();
      await send();
      const keys = calls.map((call) => header(call, "Idempotency-Key"));
      expect(keys[1]).toBe(keys[0]);
    }
  });

  it("reports an unreachable server as client.network", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))));
    const e = (await api.get("/api/v1/health").catch((x: unknown) => x)) as ApiError;
    expect(e.code).toBe(CLIENT_CODES.network);
    expect(errorMessage(e)).toBe(
      "No answer from the server. If this was a change, it may have been saved: reload and check before you try again.",
    );
  });

  it.each<["get" | "post" | "patch" | "delete", string, () => Response, boolean]>([
    ["post", "gets no answer", () => { throw new TypeError("Failed to fetch"); }, true],
    ["patch", "gets a proxy's own 504", () => new Response("<h1>Gateway Timeout</h1>", { status: 504 }), true],
    ["delete", "runs out of time in the store", () => problem(503, "sys.store.timeout"), true],
    ["post", "is refused", () => problem(409, "dns.record.origin"), false],
    ["get", "gets no answer", () => { throw new TypeError("Failed to fetch"); }, false],
    ["get", "runs out of time in the store", () => problem(503, "sys.store.timeout"), false],
  ])("knows whether a change can have been made when a %s %s", async (method, _, answer, unknown) => {
    stubFetch(answer);
    expect(outcomeUnknown(await rawRequest(method, "/api/v1/dns/zones").catch((err: unknown) => err))).toBe(unknown);
  });

  it("knows it of an error of a caller who could not find out", () => {
    const refusal = new ApiError({ status: 409, code: "dns.record.changed", title: "", detail: "" });
    expect(outcomeUnknown(refusal)).toBe(false);
    expect(withOutcomeUnknown(refusal)).toBe(refusal);
    expect(outcomeUnknown(refusal)).toBe(true);
  });

  // The connection breaks after the headers, or a proxy ends the body early.
  describe.each<[string, () => BodyInit]>([
    ["breaks off", () => new ReadableStream({ pull: (body) => body.error(new TypeError("network error")) })],
    ["ends too early", () => '{"changes": ['],
    ["is empty", () => ""],
  ])("an answer whose JSON body %s", (_, body) => {
    const answer = () => new Response(body(), { status: 200, headers: { "content-type": "application/json" } });

    it.each(["post", "put", "patch", "delete"] as const)("does not tell whether a %s made its change", async (method) => {
      stubFetch(answer);
      const err = await rawRequest(method, "/api/v1/dns/zones").catch((e: unknown) => e);
      expect([isApiError(err, CLIENT_CODES.network), outcomeUnknown(err)]).toEqual([true, true]);
    });

    it("lets the same POST go again with its key", async () => {
      const calls = stubFetch(answer);
      const send = () => rawRequest("post", "/api/v1/dns/zones", { body: { name: "cut.example.test" } }).catch(() => undefined);
      await send();
      await send();
      expect(header(calls[1] as Call, "Idempotency-Key")).toBe(header(calls[0] as Call, "Idempotency-Key"));
    });

    it("is no value of a read", async () => {
      stubFetch(answer);
      expect(await rawRequest("get", "/api/v1/dns/zones")).toBeUndefined();
    });
  });

  it("says that a change may have been saved after a store error with an unknown outcome", () => {
    const tail = " If this was a change, it may have been saved: reload and check before you try again.";
    const words: Record<string, string> = {
      "sys.store.no_quorum": "Too few controllers answered.",
      "sys.store.timeout": "The store did not answer in time.",
      "sys.store.shutting_down": "The store is shutting down.",
      "sys.store.stopped": "The store stopped on a storage failure.",
      "sys.store.storage": "The store failed to read or write its disk.",
    };
    for (const [code, lead] of Object.entries(words)) {
      const status = code === "sys.store.storage" ? 500 : 503;
      expect(errorMessage(new ApiError({ status, code, title: "", detail: "" }))).toBe(lead + tail);
    }
  });

  it("has its own words in both languages for a record that cannot be read", async () => {
    const say = () => errorMessage(new ApiError({ status: 500, code: "sys.store.codec", title: "Internal Server Error", detail: "" }));
    const others = () => ["sys.store.storage", "sys.internal", "sys.unheard_of"].map((code) => errorMessage(new ApiError({ status: 500, code, title: "Internal Server Error", detail: "" })));
    const english = say();
    expect(others()).not.toContain(english);
    try {
      await setLocale("sv");
      expect([english, ...others()]).not.toContain(say());
    } finally {
      await setLocale("en");
    }
  });

  it("tells the session store about a missing session, not about a failed sign-in", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    stubFetch((call) =>
      call.url.endsWith("/auth/session") ? problem(401, "auth.unauthenticated") : problem(401, "auth.invalid_credentials"),
    );
    await api.get("/api/v1/auth/session").catch(() => undefined);
    await api.post("/api/v1/auth/login/password", { body: { user_name: "a", password: "b" } }).catch(() => undefined);
    expect(handler).toHaveBeenCalledTimes(1);
  });
});

describe("pagination", () => {
  const items = Array.from({ length: 5 }, (_, i) => ({ id: `u${i}` }));
  function pagedServer() {
    return stubFetch((call) => {
      const u = new URL(call.url, "http://localhost");
      const cursor = Number(u.searchParams.get("cursor") ?? "0");
      const limit = Number(u.searchParams.get("limit") ?? "2");
      const slice = items.slice(cursor, cursor + limit);
      const next = cursor + limit < items.length ? String(cursor + limit) : null;
      return json({ items: slice, next_cursor: next, revision: 100 + cursor });
    });
  }

  it("fetches one page with limit, cursor and at_least, capping the limit at 1000", async () => {
    const calls = pagedServer();
    const page = await fetchPage("/api/v1/users", { limit: 5000, cursor: "2", atLeast: 7 });
    expect(page.items).toHaveLength(3);
    expect(calls[0]?.url).toBe("/api/v1/users?limit=1000&cursor=2&at_least=7");
  });

  it("walks every page and keeps the first page's revision", async () => {
    pagedServer();
    const all = await fetchAll<{ id: string }>("/api/v1/users", { limit: 2 });
    expect(all.items.map((x) => x.id)).toEqual(["u0", "u1", "u2", "u3", "u4"]);
    expect(all.revision).toBe(100);
    expect(all.truncated).toBe(false);
  });

  it("stops at max and says so", async () => {
    pagedServer();
    const all = await fetchAll<{ id: string }>("/api/v1/users", { limit: 2, max: 3 });
    expect(all.items).toHaveLength(3);
    expect(all.truncated).toBe(true);
  });

  it("rejects with an abort when the caller aborts while the body is read, instead of answering an empty body", async () => {
    const control = new AbortController();
    stubFetch(() => {
      const body = new ReadableStream({
        pull: () => new Promise((_, reject) => control.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")))),
      });
      return new Response(body, { status: 200, headers: { "content-type": "application/json" } });
    });
    const read = rawRequest("get", "/api/v1/users", { signal: control.signal });
    const outcome = read.then(
      () => "resolved",
      (err: unknown) => (err instanceof DOMException ? err.name : String(err)),
    );
    await new Promise((resolve) => setTimeout(resolve, 10));
    control.abort();
    expect(await outcome).toBe("AbortError");
  });

  it.each([
    ["the headers", false, "TimeoutError"],
    ["the headers, in a browser that calls that an abort", false, "AbortError"],
    ["the end of the body", true, "TimeoutError"],
    ["the end of the body, in a browser that calls that an abort", true, "AbortError"],
  ])("a time limit of the caller that ends before %s is no answer, and a change can have been made", async (_, headers, name) => {
    for (const method of ["post", "get"] as const) {
      const control = new AbortController();
      let waits = () => undefined as void;
      const waiting = new Promise<void>((resolve) => (waits = resolve));
      const cut = () =>
        new Promise<never>((_, reject) => {
          control.signal.addEventListener("abort", () => reject(new DOMException("", name)));
          waits();
        });
      stubFetch(() => (headers ? new Response(new ReadableStream({ pull: cut }), { headers: { "content-type": "application/json" } }) : cut()));
      const outcome = rawRequest(method, "/api/v1/users", { signal: control.signal }).catch((err: unknown) => err);
      await waiting;
      control.abort(new DOMException("The time is up.", "TimeoutError"));
      const err = await outcome;
      expect(err).toMatchObject({ code: CLIENT_CODES.network });
      expect(outcomeUnknown(err)).toBe(method === "post");
    }
  });

  it.each([
    ["the page of a proxy", () => new Response("<!doctype html>", { headers: { "content-type": "text/html" } })],
    ["an empty answer", () => new Response(null, { status: 204 })],
    ["null", () => json(null)],
    ["an object without items", () => json({ revision: 1 })],
    ["items that are no list", () => json({ items: "u1", next_cursor: null, revision: 1 })],
  ])("takes %s in place of a page of a list for a bad answer, on the first page and on a later one", async (_, bad) => {
    stubFetch(bad);
    await expect(fetchPage("/api/v1/users")).rejects.toMatchObject({ code: CLIENT_CODES.badResponse });
    stubFetch((call) => (call.url.includes("cursor") ? bad() : json({ items: [], next_cursor: "2", revision: 1 })));
    await expect(fetchAll("/api/v1/users")).rejects.toMatchObject({ code: CLIENT_CODES.badResponse });
  });

  it("yields pages lazily", async () => {
    const calls = pagedServer();
    const it = pages<{ id: string }>("/api/v1/users", { limit: 2 });
    const first = await it.next();
    expect(first.value?.items).toHaveLength(2);
    expect(calls).toHaveLength(1);
    await it.return(undefined);
  });
});
