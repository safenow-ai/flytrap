import type {
  ApiErrorBody,
  Decoy,
  DecoyQuery,
  Event,
  EventQuery,
  FeedStatus,
  GatewayStatus,
  Incident,
  IncidentDetail,
  IncidentQuery,
  Overview,
  Page,
  Range,
  Rule,
  RulePatch,
  RulesResponse,
  SessionInfo,
  Settings,
  TestAlertResult,
} from "./types";

export const API_BASE = "/api/v1";
/** Every cookie-session write carries the session's CSRF token in this header (docs/api.md) */
export const CSRF_HEADER = "X-Flytrap-CSRF";
const CSRF_STORAGE = "flytrap.csrf";

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
  get unauthorized() {
    return this.status === 401;
  }
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ClientOptions {
  fetch?: FetchLike;
  base?: string;
  /** Called on any 401: the session is gone, show the sign-in screen */
  onUnauthorized?: () => void;
  /** Keeps the CSRF token across reloads of this tab (default sessionStorage) */
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem"> | null;
}

/** Builds a query string from defined, non-empty values only */
export function toQuery(params: object): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

function safeStorage(): ClientOptions["storage"] {
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

export function createClient(opts: ClientOptions = {}) {
  const base = opts.base ?? API_BASE;
  const doFetch: FetchLike = opts.fetch ?? ((i, init) => fetch(i, init));
  const storage = opts.storage === undefined ? safeStorage() : opts.storage;
  let csrf: string | null = storage?.getItem(CSRF_STORAGE) ?? null;

  function setCsrf(token: string | null | undefined) {
    csrf = token || null;
    if (csrf) storage?.setItem(CSRF_STORAGE, csrf);
    else storage?.removeItem(CSRF_STORAGE);
  }
  const csrfToken = () => csrf;

  async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && method !== "HEAD") {
      const t = csrfToken();
      if (t) headers[CSRF_HEADER] = t;
    }
    let res: Response;
    try {
      res = await doFetch(base + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        signal,
      });
    } catch (e) {
      if ((e as Error)?.name === "AbortError") throw e;
      throw new ApiError(0, "Cannot reach the Flytrap server.");
    }
    if (res.status === 401) opts.onUnauthorized?.();
    if (!res.ok) {
      let msg = `${res.status} ${res.statusText}`.trim();
      try {
        const b = (await res.json()) as Partial<ApiErrorBody>;
        if (typeof b.error === "string" && b.error) msg = b.error;
      } catch {
        /* not JSON */
      }
      throw new ApiError(res.status, msg);
    }
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  const get = <T>(path: string, signal?: AbortSignal) => request<T>("GET", path, undefined, signal);

  return {
    request,
    setCsrf,
    csrfToken,

    /** POST /session: trades the admin token for a cookie session and its CSRF token */
    async login(token: string): Promise<SessionInfo> {
      const s = await request<SessionInfo>("POST", "/session", { token });
      setCsrf(s.csrf_token);
      return s;
    },
    /** GET /session: is there a session, and its CSRF token after a reload */
    async session(signal?: AbortSignal): Promise<SessionInfo> {
      const s = await get<SessionInfo>("/session", signal);
      if (s.method === "cookie") setCsrf(s.csrf_token);
      return s;
    },
    async logout(): Promise<void> {
      try {
        await request<void>("DELETE", "/session");
      } finally {
        setCsrf(null);
      }
    },

    overview: (range: Range, signal?: AbortSignal) => get<Overview>(`/overview${toQuery({ range })}`, signal),
    events: (q: EventQuery = {}, signal?: AbortSignal) => get<Page<Event>>(`/events${toQuery(q)}`, signal),
    incidents: (q: IncidentQuery = {}, signal?: AbortSignal) => get<Page<Incident>>(`/incidents${toQuery(q)}`, signal),
    incident: (id: string, signal?: AbortSignal) => get<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`, signal),
    decoys: (q: DecoyQuery = {}, signal?: AbortSignal) => get<{ items: Decoy[] }>(`/decoys${toQuery(q)}`, signal),
    rules: (signal?: AbortSignal) => get<RulesResponse>("/rules", signal),
    patchRule: (id: string, patch: RulePatch) => request<Rule>("PATCH", `/rules/${encodeURIComponent(id)}`, patch),
    feed: (signal?: AbortSignal) => get<FeedStatus>("/rules/feed", signal),
    feedUpdate: () => request<FeedStatus>("POST", "/rules/feed/update"),
    feedRollback: () => request<FeedStatus>("POST", "/rules/feed/rollback"),
    gateway: (signal?: AbortSignal) => get<GatewayStatus>("/gateway", signal),
    settings: (signal?: AbortSignal) => get<Settings>("/settings", signal),
    testAlert: () => request<TestAlertResult>("POST", "/settings/test-alert"),
  };
}

export type ApiClient = ReturnType<typeof createClient>;
