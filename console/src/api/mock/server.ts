/**
 * An in-browser stand-in for the Flytrap admin API (docs/api.md), used by `npm run dev:mock` and the
 * tests. It is a `fetch` implementation, so the real API client runs unchanged on top of it. State
 * lives in memory for the page's lifetime; the signed-in flag lives in sessionStorage.
 */
import { CSRF_HEADER } from "../client";
import type {
  Event,
  Incident,
  IncidentDetail,
  IncidentRuleHit,
  IncidentSession,
  Overview,
  OverviewBucket,
  Range,
  RuleAction,
  RuleMode,
  RulePatch,
  SessionInfo,
  SessionSnapshot,
  Severity,
} from "../types";
import { buildFixtures, type MockDB } from "./fixtures";

const MOCK_CSRF = "mock-csrf-token";
const SESSION_KEY = "flytrap.mock.session";

/** Buckets per docs/api.md: 1h → 12 × 5 min, 24h → 24 × 1 h, 7d → 28 × 6 h, 30d → 30 × 1 day */
const BUCKETS: Record<Range, { n: number; s: number }> = { "1h": { n: 12, s: 300 }, "24h": { n: 24, s: 3600 }, "7d": { n: 28, s: 21600 }, "30d": { n: 30, s: 86400 } };

export interface MockOptions {
  db?: MockDB;
  /** Artificial latency in ms (default 120-320) */
  latency?: number | (() => number);
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem"> | null;
  now?: () => number;
}

function json(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: body === undefined ? {} : { "Content-Type": "application/json" } });
}

function paginate<T>(items: T[], cursor: string | null, limit: number) {
  let start = 0;
  if (cursor) {
    try {
      start = Math.max(0, parseInt(atob(cursor), 10) || 0);
    } catch {
      start = 0;
    }
  }
  const next = start + limit < items.length ? btoa(String(start + limit)) : null;
  return { items: items.slice(start, start + limit), next_cursor: next };
}

const ACTIONS: RuleAction[] = ["log", "misdirect", "tarpit", "block", "skip"];
const isAction = (x: unknown): x is RuleAction => typeof x === "string" && (ACTIONS as string[]).includes(x);
const isMode = (x: unknown): x is RuleMode => x === "log" || x === "enforce";

export function createMockFetch(opts: MockOptions = {}) {
  const db = opts.db ?? buildFixtures();
  const now = opts.now ?? (() => Date.now());
  const storage = opts.storage === undefined ? (typeof window !== "undefined" ? window.sessionStorage : null) : opts.storage;
  const memory = { signedIn: false };
  const signedIn = () => (storage ? storage.getItem(SESSION_KEY) === "1" : memory.signedIn);
  const setSignedIn = (v: boolean) => {
    memory.signedIn = v;
    if (v) storage?.setItem(SESSION_KEY, "1");
    else storage?.removeItem(SESSION_KEY);
  };
  const delay = () => (typeof opts.latency === "function" ? opts.latency() : (opts.latency ?? 120 + Math.random() * 200));
  const sessionInfo = (): SessionInfo => ({ authenticated: true, method: "cookie", csrf_token: MOCK_CSRF, expires_at: new Date(now() + 12 * 3600e3).toISOString(), version: db.settings.version });

  function overview(range: Range): Overview {
    const { n, s } = BUCKETS[range];
    const bucketMs = s * 1000;
    const end = Math.ceil(now() / bucketMs) * bucketMs;
    const start = end - n * bucketMs;
    const series: OverviewBucket[] = Array.from({ length: n }, (_, i) => ({ t: new Date(start + i * bucketMs).toISOString(), events: 0, decoy_touches: 0, rule_hits: 0, incidents: 0 }));
    const testIds = new Set(db.incidents.filter((i) => i.test).map((i) => i.id));
    const inRange = db.events.filter((e) => Date.parse(e.time) >= start && !testIds.has(e.incident_id));
    const sources = new Map<string, { events: number; decoys: number; last: string }>();
    const rules = new Map<string, { name: string; severity: Severity; hits: number }>();
    const decoys = new Map<string, { n: number; last: string }>();
    const totals = { events: 0, incidents: 0, ai_agent_incidents: 0, decoy_touches: 0, rule_hits: 0, blocked: 0, misdirected: 0 };
    for (const e of inRange) {
      const b = series[Math.min(n - 1, Math.floor((Date.parse(e.time) - start) / bucketMs))]!;
      totals.events++;
      b.events++;
      const src = sources.get(e.source_ip) ?? { events: 0, decoys: 0, last: e.time };
      src.events++;
      if (e.time > src.last) src.last = e.time;
      if (e.kind === "rule-hit") {
        totals.rule_hits++;
        b.rule_hits++;
        const d = e.detail;
        const rid = String(d.rule);
        const r = rules.get(rid) ?? { name: String(d.name ?? rid), severity: (d.severity as Severity) ?? "info", hits: 0 };
        r.hits++;
        rules.set(rid, r);
        if (!d.simulated && d.action === "block") totals.blocked++;
        if (!d.simulated && d.action === "misdirect") totals.misdirected++;
      }
      if (e.decoy_id) {
        totals.decoy_touches++;
        b.decoy_touches++;
        src.decoys++;
        const x = decoys.get(e.decoy_id) ?? { n: 0, last: e.time };
        x.n++;
        if (e.time > x.last) x.last = e.time;
        decoys.set(e.decoy_id, x);
      }
      sources.set(e.source_ip, src);
    }
    const incs = db.incidents.filter((i) => !i.test && Date.parse(i.last_seen) >= start);
    for (const i of incs) {
      const at = Math.max(start, Date.parse(i.first_seen));
      series[Math.min(n - 1, Math.floor((at - start) / bucketMs))]!.incidents++;
    }
    totals.incidents = incs.length;
    totals.ai_agent_incidents = incs.filter((i) => i.verdict.label === "ai_agent").length;
    const latestInc = (ip: string) => db.incidents.find((i) => i.source_ip === ip);
    return {
      range,
      from: new Date(start).toISOString(),
      to: new Date(end).toISOString(),
      bucket_seconds: s,
      totals,
      series,
      top_sources: [...sources.entries()]
        .sort((a, b) => b[1].events - a[1].events)
        .slice(0, 10)
        .map(([ip, x]) => ({ source_ip: ip, events: x.events, decoy_touches: x.decoys, label: latestInc(ip)?.verdict.label ?? "", incident_id: latestInc(ip)?.id ?? "", last_seen: x.last })),
      top_rules: [...rules.entries()]
        .sort((a, b) => b[1].hits - a[1].hits)
        .slice(0, 10)
        .map(([id, r]) => ({ rule: id, name: r.name, severity: r.severity, hits: r.hits })),
      top_decoys: [...decoys.entries()]
        .sort((a, b) => b[1].n - a[1].n)
        .slice(0, 10)
        .map(([id, x]) => {
          const d = db.decoys.find((y) => y.id === id);
          return { decoy_id: id, type: d?.type ?? "", location: d?.location ?? id, touches: x.n, last_touched: x.last };
        }),
      latest_incidents: db.incidents.filter((i) => !i.test).slice(0, 10),
    };
  }

  function incidentDetail(inc: Incident): IncidentDetail {
    const events = db.events.filter((e) => e.incident_id === inc.id).sort((a, b) => a.time.localeCompare(b.time) || a.id - b.id);
    const hits = new Map<string, IncidentRuleHit>();
    const sessions = new Map<string, IncidentSession>();
    for (const e of events) {
      const snap = e.detail.session as SessionSnapshot | undefined;
      if (snap) {
        const s = sessions.get(snap.id) ?? { id: snap.id, source_ip: e.source_ip, user_agent: e.user_agent, first_seen: e.time, last_seen: e.time, requests: 0, decoy_hits: 0, rule_hits: 0, action: "", gateway: String(e.detail.gateway ?? "") };
        s.last_seen = e.time;
        s.requests = Math.max(s.requests, snap.requests);
        s.decoy_hits = Math.max(s.decoy_hits, snap.decoy_hits);
        s.rule_hits = Math.max(s.rule_hits, snap.rule_hits);
        if (e.kind === "rule-hit" && !e.detail.simulated && e.detail.action !== "log") s.action = e.detail.action as RuleAction;
        sessions.set(snap.id, s);
      }
      if (e.kind !== "rule-hit") continue;
      const d = e.detail;
      const key = `${String(d.rule)}|${String(d.action)}|${String(!!d.simulated)}`;
      const h = hits.get(key) ?? { rule: String(d.rule), name: String(d.name ?? d.rule), severity: (d.severity as Severity) ?? "info", action: (d.action as RuleAction) ?? "log", simulated: !!d.simulated, count: 0, first_seen: e.time, last_seen: e.time };
      h.count++;
      h.last_seen = e.time;
      hits.set(key, h);
    }
    return {
      incident: inc,
      events: events.slice(0, 1000),
      events_truncated: events.length > 1000,
      decoys: db.decoys.filter((d) => inc.decoy_ids.includes(d.id)),
      rule_hits: [...hits.values()].sort((a, b) => b.count - a.count),
      verdict: inc.verdict,
      attribution: { self_reported: inc.attribution, verified: false },
      sessions: [...sessions.values()],
    };
  }

  const has = (hay: unknown, q: string) => (typeof hay === "string" ? hay : JSON.stringify(hay ?? "")).toLowerCase().includes(q.toLowerCase());

  async function handle(method: string, path: string, url: URL, body: unknown, headers: Headers): Promise<Response> {
    if (path === "/session") {
      if (method === "POST") {
        const token = (body as { token?: string } | null)?.token ?? "";
        if (token === "slow-down") return json(429, { error: "Too many login attempts. Wait a minute and try again." });
        if (!token || token === "bad") return json(401, { error: "invalid token" });
        setSignedIn(true);
        return json(200, sessionInfo());
      }
      if (method === "DELETE") {
        setSignedIn(false);
        return json(204);
      }
      return signedIn() ? json(200, sessionInfo()) : json(401, { error: "not authenticated" });
    }
    if (!signedIn()) return json(401, { error: "not authenticated" });
    if (method !== "GET" && headers.get(CSRF_HEADER) !== MOCK_CSRF) return json(403, { error: "missing or invalid CSRF token" });

    const p = url.searchParams;
    const limit = Math.min(500, Math.max(1, parseInt(p.get("limit") ?? "50", 10) || 50));
    let m: RegExpMatchArray | null;

    if (method === "GET" && path === "/overview") {
      const range = (p.get("range") || "24h") as Range;
      if (!(range in BUCKETS)) return json(400, { error: "range must be 1h, 24h, 7d or 30d" });
      return json(200, overview(range));
    }
    if (method === "GET" && path === "/events") {
      let xs: Event[] = db.events;
      const kinds = (p.get("kind") ?? "").split(",").filter(Boolean);
      if (kinds.length) xs = xs.filter((e) => kinds.includes(e.kind));
      const filters: [string, (e: Event, v: string) => boolean][] = [
        ["rule", (e, v) => e.detail.rule === v],
        ["decoy", (e, v) => e.decoy_id === v],
        ["source", (e, v) => e.source_ip === v],
        ["incident", (e, v) => e.incident_id === v],
        ["label", (e, v) => e.label === v],
        ["from", (e, v) => e.time >= v],
        ["to", (e, v) => e.time < v],
        ["q", (e, v) => [e.path, e.user_agent, e.source_ip, e.kind, e.decoy_id].some((x) => has(x, v)) || has(e.detail, v)],
      ];
      for (const [k, fn] of filters) {
        const v = p.get(k);
        if (v) xs = xs.filter((e) => fn(e, v));
      }
      return json(200, paginate(xs, p.get("cursor"), limit));
    }
    if (method === "GET" && path === "/incidents") {
      let xs = db.incidents;
      if (p.get("include_test") !== "true") xs = xs.filter((i) => !i.test);
      const label = p.get("label");
      if (label) xs = xs.filter((i) => i.verdict.label === label);
      const q = p.get("q");
      if (q) xs = xs.filter((i) => [i.id, i.source_ip, i.user_agent].some((x) => has(x, q)) || has(i.attribution, q));
      return json(200, paginate(xs, p.get("cursor"), limit));
    }
    if (method === "GET" && (m = path.match(/^\/incidents\/([^/]+)$/))) {
      const inc = db.incidents.find((i) => i.id === decodeURIComponent(m![1]!));
      return inc ? json(200, incidentDetail(inc)) : json(404, { error: "incident not found" });
    }
    if (method === "GET" && path === "/decoys") {
      let xs = db.decoys;
      const status = p.get("status");
      if (status) xs = xs.filter((d) => d.status === status);
      const source = p.get("source");
      if (source) xs = xs.filter((d) => d.source === source);
      return json(200, { items: xs });
    }
    if (method === "GET" && path === "/rules") return json(200, { items: db.rules, global_mode: db.globalMode, loaded: true, feed: db.feed });
    if (method === "PATCH" && (m = path.match(/^\/rules\/([^/]+)$/))) {
      const rule = db.rules.find((r) => r.id === decodeURIComponent(m![1]!));
      if (!rule) return json(404, { error: "rule not found" });
      const b = (body ?? {}) as RulePatch;
      if (b.action != null && !isAction(b.action)) return json(400, { error: "action must be one of log, misdirect, tarpit, block, skip" });
      if (b.mode != null && !isMode(b.mode)) return json(400, { error: "mode must be log or enforce" });
      if (b.enabled != null && typeof b.enabled !== "boolean") return json(400, { error: "enabled must be a boolean" });
      const o = rule.override ?? { enabled: null, action: null, mode: null };
      if (b.enabled !== undefined) o.enabled = b.enabled;
      if (b.action !== undefined) o.action = b.action;
      if (b.mode !== undefined) o.mode = b.mode;
      rule.override = o.enabled === null && o.action === null && o.mode === null ? null : o;
      rule.enabled = o.enabled ?? true;
      rule.action = o.action ?? rule.default_action;
      rule.mode = db.globalMode === "log" ? "log" : (o.mode ?? rule.default_mode);
      return json(200, rule);
    }
    if (method === "GET" && path === "/rules/feed") return json(200, db.feed);
    if (method === "POST" && path === "/rules/feed/update") {
      const f = db.feed;
      const t = new Date(now()).toISOString();
      f.last_check = t;
      f.next_check = new Date(now() + 24 * 3600e3).toISOString();
      // A newer bundle appears once, the first time someone checks
      const cur = f.history.find((h) => h.current);
      const newest = f.history[0]!;
      if (cur === newest && !f.pinned) {
        const d = new Date(now());
        const version = `${d.getUTCFullYear()}.${String(d.getUTCMonth() + 1).padStart(2, "0")}.${String(d.getUTCDate()).padStart(2, "0")}.1`;
        if (version !== f.version) {
          f.history.forEach((h) => (h.current = false));
          f.history.unshift({ version, released_at: new Date(now() - 3600e3).toISOString(), installed_at: t, current: true });
          f.version = version;
          f.released_at = f.history[0]!.released_at;
          f.changelog = "New: FT-1803 Prompt-injection canary in query strings (ships in log mode).\nFT-1203 also counts /.aws/credentials and /.npmrc.";
        }
      }
      return json(200, f);
    }
    if (method === "POST" && path === "/rules/feed/rollback") {
      const f = db.feed;
      const i = f.history.findIndex((h) => h.current);
      const prev = f.history.slice(i + 1).find((h) => h.installed_at);
      if (!prev) return json(409, { error: "no older version to roll back to" });
      f.history.forEach((h) => (h.current = h === prev));
      f.version = prev.version;
      f.released_at = prev.released_at;
      f.pinned = prev.version;
      f.changelog = "";
      return json(200, f);
    }
    if (method === "GET" && path === "/gateway") return json(200, db.gateway);
    if (method === "GET" && path === "/settings") return json(200, db.settings);
    if (method === "POST" && path === "/settings/test-alert") {
      const t = new Date(now()).toISOString();
      const channels = db.settings.alerts.map((c) => (c.name === "webhook" ? { name: c.name, ok: false, error: "503 Service Unavailable", ms: 2140 } : { name: c.name, ok: true, error: "", ms: 180 + Math.round(Math.random() * 200) }));
      for (const c of db.settings.alerts) {
        const r = channels.find((x) => x.name === c.name)!;
        if (r.ok) c.last_ok = t;
        else {
          c.last_error = r.error;
          c.last_error_at = t;
        }
      }
      return json(200, { incident_id: "inc_test" + Math.floor(now() / 1000).toString(36).toUpperCase(), channels });
    }
    return json(404, { error: `no route for ${method} ${path}` });
  }

  return async function mockFetch(input: string, init: RequestInit = {}): Promise<Response> {
    const url = new URL(input, "http://flytrap.mock");
    const method = (init.method ?? "GET").toUpperCase();
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const body: unknown = typeof init.body === "string" && init.body ? JSON.parse(init.body) : null;
    const ms = delay();
    if (ms > 0) await new Promise((r) => setTimeout(r, ms));
    if (init.signal?.aborted) throw new DOMException("Aborted", "AbortError");
    return handle(method, path, url, body, new Headers(init.headers));
  };
}

/** Fake live traffic for the mock stream: replays fixture events as new ones every few seconds */
export function mockStream(onMessage: (type: "event" | "rule-hit" | "incident" | "decoys", data: Event | Incident | Record<string, never>) => void, every = 2500): () => void {
  const db = buildFixtures();
  const pool = db.events.filter((e) => e.incident_id).slice(0, 60);
  let id = 900000;
  let i = 0;
  const timer = setInterval(() => {
    const base = pool[i++ % pool.length]!;
    const e: Event = { ...base, id: id++, time: new Date().toISOString() };
    onMessage(e.kind === "rule-hit" ? "rule-hit" : "event", e);
  }, every);
  return () => clearInterval(timer);
}
