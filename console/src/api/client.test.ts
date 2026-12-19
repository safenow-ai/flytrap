import { describe, expect, it, vi } from "vitest";
import { ApiError, createClient, CSRF_HEADER, toQuery, type FetchLike } from "./client";
import { buildFixtures } from "./mock/fixtures";
import { createMockFetch } from "./mock/server";
import type { RulesResponse } from "./types";

function memoryStorage() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
}

function recordingFetch(responses: Record<string, () => Response>) {
  const calls: { url: string; init: RequestInit }[] = [];
  const f: FetchLike = async (url, init = {}) => {
    calls.push({ url, init });
    const key = `${init.method ?? "GET"} ${url.split("?")[0]}`;
    const r = responses[key];
    return r ? r() : new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  };
  return { f, calls };
}

const json = (status: number, body: unknown) => () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const session = { authenticated: true, method: "cookie", csrf_token: "tok-123", expires_at: null, version: "0.3.0" };

describe("toQuery", () => {
  it("keeps only set values", () => {
    expect(toQuery({ a: "1", b: "", c: undefined, d: null, e: 0, f: false })).toBe("?a=1&e=0&f=false");
    expect(toQuery({})).toBe("");
    expect(toQuery({ q: "a b&c" })).toBe("?q=a+b%26c");
  });
});

describe("api client", () => {
  it("signs in, keeps the CSRF token and sends it on writes only", async () => {
    const { f, calls } = recordingFetch({
      "POST /api/v1/session": json(200, session),
      "GET /api/v1/rules": json(200, { items: [], global_mode: "enforce", loaded: true, feed: null }),
      "PATCH /api/v1/rules/FT-1203": json(200, { id: "FT-1203" }),
    });
    const storage = memoryStorage();
    const api = createClient({ fetch: f, storage });
    await api.login("secret");
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({ token: "secret" });
    expect(api.csrfToken()).toBe("tok-123");
    expect(storage.getItem("flytrap.csrf")).toBe("tok-123");

    await api.rules();
    expect((calls[1]!.init.headers as Record<string, string>)[CSRF_HEADER]).toBeUndefined();
    expect(calls[1]!.init.credentials).toBe("same-origin");

    await api.patchRule("FT-1203", { mode: "enforce" });
    const h = calls[2]!.init.headers as Record<string, string>;
    expect(h[CSRF_HEADER]).toBe("tok-123");
    expect(h["Content-Type"]).toBe("application/json");
    expect(calls[2]!.init.method).toBe("PATCH");
    expect(JSON.parse(String(calls[2]!.init.body))).toEqual({ mode: "enforce" });
  });

  it("recovers the CSRF token from GET /session after a reload, but not for bearer auth", async () => {
    const storage = memoryStorage();
    const a = createClient({ fetch: recordingFetch({ "GET /api/v1/session": json(200, session) }).f, storage });
    await a.session();
    expect(a.csrfToken()).toBe("tok-123");
    const b = createClient({ fetch: recordingFetch({ "GET /api/v1/session": json(200, { ...session, method: "bearer", csrf_token: "" }) }).f, storage: memoryStorage() });
    await b.session();
    expect(b.csrfToken()).toBeNull();
  });

  it("reports 401 and turns error bodies into ApiError", async () => {
    const onUnauthorized = vi.fn();
    const api = createClient({ fetch: recordingFetch({ "GET /api/v1/overview": json(401, { error: "not authenticated" }), "GET /api/v1/gateway": json(503, { error: "gateway not running" }) }).f, onUnauthorized, storage: null });
    const e = await api.overview("24h").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).status).toBe(401);
    expect((e as ApiError).unauthorized).toBe(true);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    await expect(api.gateway()).rejects.toMatchObject({ status: 503, message: "gateway not running" });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("says so when the server cannot be reached", async () => {
    const api = createClient({ fetch: () => Promise.reject(new TypeError("Failed to fetch")), storage: null });
    await expect(api.settings()).rejects.toMatchObject({ status: 0, message: "Cannot reach the Flytrap server." });
  });

  it("encodes path segments and query parameters", async () => {
    const { f, calls } = recordingFetch({});
    const api = createClient({ fetch: f, storage: null });
    await api.incident("inc/../x").catch(() => {});
    await api.events({ kind: "rule-hit,virtual-decoy", q: "<script>", limit: 50 }).catch(() => {});
    expect(calls[0]!.url).toBe("/api/v1/incidents/inc%2F..%2Fx");
    expect(calls[1]!.url).toBe("/api/v1/events?kind=rule-hit%2Cvirtual-decoy&q=%3Cscript%3E&limit=50");
  });

  it("signs out and forgets the CSRF token even if the server errors", async () => {
    const storage = memoryStorage();
    const api = createClient({ fetch: recordingFetch({ "POST /api/v1/session": json(200, session), "DELETE /api/v1/session": json(500, { error: "boom" }) }).f, storage });
    await api.login("t");
    await api.logout().catch(() => {});
    expect(api.csrfToken()).toBeNull();
    expect(storage.getItem("flytrap.csrf")).toBeNull();
  });
});

describe("api client against the mock server", () => {
  const setup = () => {
    const mock = createMockFetch({ db: buildFixtures(Date.parse("2026-12-19T12:00:00Z")), latency: 0, storage: null, now: () => Date.parse("2026-12-19T12:00:00Z") });
    return createClient({ fetch: mock, storage: null });
  };

  it("needs a session, then a CSRF token for writes", async () => {
    const api = setup();
    await expect(api.rules()).rejects.toMatchObject({ status: 401 });
    await expect(api.login("bad")).rejects.toMatchObject({ status: 401 });
    await api.login("anything");
    const rules = await api.rules();
    expect(rules.items.length).toBeGreaterThan(5);
    api.setCsrf(null);
    await expect(api.patchRule("FT-1203", { mode: "log" })).rejects.toMatchObject({ status: 403 });
  });

  it("applies and clears rule overrides", async () => {
    const api = setup();
    await api.login("x");
    const r1 = await api.patchRule("FT-1203", { mode: "log", action: "tarpit" });
    expect(r1).toMatchObject({ mode: "log", action: "tarpit", default_action: "misdirect", override: { mode: "log", action: "tarpit", enabled: null } });
    const r2 = await api.patchRule("FT-1203", { mode: null, action: null });
    expect(r2.override).toBeNull();
    expect(r2.action).toBe(r2.default_action);
    await expect(api.patchRule("FT-1203", { action: "nuke" as never })).rejects.toMatchObject({ status: 400 });
    const all: RulesResponse = await api.rules();
    expect(all.items.find((r) => r.id === "FT-1203")?.override).toBeNull();
  });

  it("pages through events with opaque cursors", async () => {
    const api = setup();
    await api.login("x");
    const p1 = await api.events({ limit: 20 });
    expect(p1.items).toHaveLength(20);
    expect(p1.next_cursor).toBeTruthy();
    const p2 = await api.events({ limit: 20, cursor: p1.next_cursor! });
    expect(p2.items[0]!.id).not.toBe(p1.items[0]!.id);
    const hits = await api.events({ kind: "rule-hit", limit: 500 });
    expect(hits.items.every((e) => e.kind === "rule-hit")).toBe(true);
  });

  it("returns an overview with one bucket per interval", async () => {
    const api = setup();
    await api.login("x");
    const o = await api.overview("24h");
    expect(o.series).toHaveLength(24);
    expect(o.bucket_seconds).toBe(3600);
    const o2 = await api.overview("7d");
    expect(o2.series).toHaveLength(28);
  });
});
