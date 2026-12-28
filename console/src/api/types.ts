/**
 * The console API (/api/v1) as TypeScript. Mirrors docs/api.md exactly; when they disagree, this
 * file is wrong. Every string that came from a visitor (paths, user agents, headers, `detail`
 * values, self-reports) is attacker-controlled: render it as text only.
 *
 * Conventions (docs/api.md): times are RFC 3339 strings in UTC; a time that may be missing is null.
 * Every listed field is always present; lists are [] and maps {} when empty.
 */

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Verdict labels */
export type Label = "ai_agent" | "scanner" | "human" | "internal_agent" | "unknown" | "test";
export const LABELS: Label[] = ["ai_agent", "scanner", "human", "internal_agent", "unknown", "test"];

export type RuleAction = "log" | "misdirect" | "tarpit" | "block" | "skip";
export const RULE_ACTIONS: RuleAction[] = ["log", "misdirect", "tarpit", "block", "skip"];
export type RuleMode = "log" | "enforce";
export type RuleSource = "managed" | "custom";
/** local: the rules feed or the custom rules directory; fleet: delivered by a management server */
export type RuleOrigin = "local" | "fleet";
export type RulePhase = "request" | "session";

export type Range = "1h" | "24h" | "7d" | "30d";
export const RANGES: Range[] = ["1h", "24h", "7d", "30d"];

/** A list page. Pass next_cursor back unchanged as `cursor`; null on the last page. */
export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

/** Error body of any non-2xx answer */
export interface ApiErrorBody {
  error: string;
}

// ---------------------------------------------------------------- session

export interface SessionRequest {
  token: string;
}

/** POST /api/v1/session and GET /api/v1/session */
export interface SessionInfo {
  authenticated: boolean;
  method: "cookie" | "bearer";
  /** Echo in X-Flytrap-CSRF on every write; "" with bearer auth */
  csrf_token: string;
  expires_at: string | null;
  version: string;
}

// ---------------------------------------------------------------- events

export type EventKind =
  | "beacon"
  | "tripwire"
  | "api"
  | "mcp"
  | "pg-user"
  | "pg-password"
  | "aws-key"
  | "probe"
  | "tarpit"
  | "test"
  | "file-open"
  | "mcp-connect"
  | "mcp-list"
  | "mcp-call"
  | "mcp-invalid"
  | "virtual-decoy"
  | "rule-hit";

export type Protocol = "http" | "mcp" | "postgres" | "aws" | "host" | "test";

/** What the visitor said about itself. Attacker-supplied and unverified. */
export type SelfReport = Partial<Record<"client" | "model" | "operator" | "task", string>> & Record<string, string>;

/** What the gateway knew about the visitor's session when the event happened (detail.session) */
export interface SessionSnapshot {
  /** "c_…" keyed by the __ft cookie, "h_…" a hash of IP, user agent and Accept-Language */
  id: string;
  requests: number;
  requests_1m: number;
  distinct_paths: number;
  not_found_1m: number;
  secret_path_hits_1m: number;
  decoy_hits: number;
  rule_hits: number;
  median_gap_ms: number;
  age_s: number;
  has_cookie: boolean;
  self_reported: boolean;
}

/** detail of a rule-hit event */
export interface RuleHitDetail {
  rule: string;
  rule_version: number;
  /** The rule's name */
  name: string;
  severity: Severity;
  action: RuleAction;
  /** The rule is in log mode: nothing was done */
  simulated: boolean;
  phase: RulePhase;
  source: RuleSource;
  evidence: string[];
  score: number;
  /** Log-mode hits of this rule and session not recorded since the last one */
  suppressed?: number;
  query?: string;
  /** From the gateway */
  session?: SessionSnapshot;
  /** Gateway instance ID */
  gateway?: string;
}

/** detail of a virtual-decoy event */
export interface VirtualDecoyDetail {
  route: string;
  served_because: "upstream_404" | "claimed" | "misdirect";
  session?: SessionSnapshot;
  gateway?: string;
}

/** One touch: an HTTP request to a decoy, a gateway rule hit, a Postgres login, a CloudTrail call */
export interface Event {
  id: number;
  /** may be "" */
  incident_id: string;
  /** may be "" */
  decoy_id: string;
  /** may be "" */
  decoy_type: string;
  kind: EventKind | (string & {});
  protocol: Protocol | (string & {});
  source_ip: string;
  user_agent: string;
  /** may be "" */
  method: string;
  /** may be "" */
  path: string;
  headers: Record<string, string>;
  /** Depends on kind (RuleHitDetail, VirtualDecoyDetail, tarpit {page, delay_ms, via}); any kind may carry self_report */
  detail: Record<string, unknown>;
  time: string;
  /** Verdict label of the event's incident, "" when none */
  label: Label | "";
}

// ---------------------------------------------------------------- incidents

/** A judgment, never a certainty */
export interface Verdict {
  label: Label;
  /** 0..1 */
  confidence: number;
  /** Codes, optionally with a value after a colon: "fan_out:3", "client:agent_ua:claude" */
  evidence: string[];
}

export interface Incident {
  id: string;
  source_ip: string;
  asn: string;
  user_agent: string;
  first_seen: string;
  last_seen: string;
  event_count: number;
  decoy_ids: string[];
  verdict: Verdict;
  tarpit_requests: number;
  tarpit_seconds: number;
  internal: boolean;
  test: boolean;
  /** Self-reported (unverified). Keys client, model, operator, task */
  attribution: SelfReport;
  /** Number of the incident's rule-hit events */
  rule_hits: number;
}

/** One row per rule and action/simulated combination */
export interface IncidentRuleHit {
  rule: string;
  name: string;
  severity: Severity;
  action: RuleAction;
  simulated: boolean;
  count: number;
  first_seen: string;
  last_seen: string;
}

/** A gateway session linked to an incident */
export interface IncidentSession {
  id: string;
  source_ip: string;
  user_agent: string;
  first_seen: string;
  last_seen: string;
  requests: number;
  decoy_hits: number;
  rule_hits: number;
  /** The action the session is flagged with, "" if none */
  action: RuleAction | "";
  gateway: string;
}

/** GET /api/v1/incidents/{id} */
export interface IncidentDetail {
  incident: Incident;
  /** At most the first 1000, oldest first */
  events: Event[];
  events_truncated: boolean;
  decoys: Decoy[];
  rule_hits: IncidentRuleHit[];
  verdict: Verdict;
  attribution: { self_reported: SelfReport; verified: false };
  sessions: IncidentSession[];
}

// ---------------------------------------------------------------- decoys

/** Removed decoys stay armed */
export type DecoyStatus = "active" | "removed";
export type DecoySource = "planted" | "chain" | "gateway" | "ci";
export type DecoyMode = "append" | "create" | "ci" | "chain" | "gateway";

/** Decoy values (tokens) and file contents are never returned */
export interface Decoy {
  id: string;
  type: string;
  pack_id: string;
  location: string;
  host: string;
  root: string;
  file: string;
  mode: DecoyMode | (string & {});
  parent_id: string;
  status: DecoyStatus;
  source: DecoySource | (string & {});
  meta: Record<string, string>;
  created_at: string;
  removed_at: string | null;
  last_touched: string | null;
  touches: number;
}

// ---------------------------------------------------------------- overview

export interface OverviewTotals {
  events: number;
  incidents: number;
  ai_agent_incidents: number;
  decoy_touches: number;
  rule_hits: number;
  /** Enforced (not simulated) rule hits with that action */
  blocked: number;
  misdirected: number;
}

export interface OverviewBucket {
  /** Bucket start */
  t: string;
  events: number;
  decoy_touches: number;
  rule_hits: number;
  incidents: number;
}

export interface TopSource {
  source_ip: string;
  events: number;
  decoy_touches: number;
  /** Of the source's latest incident; "" if none */
  label: Label | "";
  incident_id: string;
  last_seen: string;
}

export interface TopRule {
  rule: string;
  name: string;
  severity: Severity;
  hits: number;
}

export interface TopDecoy {
  decoy_id: string;
  type: string;
  location: string;
  touches: number;
  last_touched: string | null;
}

/** GET /api/v1/overview?range= */
export interface Overview {
  range: Range;
  from: string;
  to: string;
  bucket_seconds: number;
  totals: OverviewTotals;
  /** One entry per bucket, oldest first */
  series: OverviewBucket[];
  top_sources: TopSource[];
  top_rules: TopRule[];
  top_decoys: TopDecoy[];
  /** The 10 most recently active incidents */
  latest_incidents: Incident[];
}

// ---------------------------------------------------------------- rules and feed

/** Each field is null when that field is not overridden. Merges config and console overrides (the console's win). */
export interface RuleOverride {
  enabled: boolean | null;
  action: RuleAction | null;
  mode: RuleMode | null;
}

export interface Rule {
  id: string;
  version: number;
  name: string;
  description: string;
  severity: Severity;
  phase: RulePhase;
  source: RuleSource;
  /** Where the rule comes from (servers before 0.4 do not send it: treat as local) */
  origin?: RuleOrigin;
  tags: string[];
  /** Labels this rule is evidence for */
  evidence: string[];
  score: number;
  /** What the rule file says */
  default_action: RuleAction;
  default_mode: RuleMode;
  /** Effective values after overrides and the global rules.mode */
  action: RuleAction;
  mode: RuleMode;
  enabled: boolean;
  override: RuleOverride | null;
  /** The management server's part of `override`; its fields win over console PATCHes (absent before 0.4) */
  fleet_override?: RuleOverride | null;
  /** rule-hit events in the last 24 hours (log-mode hits included) */
  hits_24h: number;
  /** CEL expression */
  expression: string;
  /** Evaluations that errored and failed open since the rules were loaded */
  eval_errors: number;
}

/** PATCH /api/v1/rules/{id}: an omitted field is left alone; null removes that field's override */
export interface RulePatch {
  enabled?: boolean | null;
  action?: RuleAction | null;
  mode?: RuleMode | null;
}

export interface FeedRelease {
  version: string;
  released_at: string | null;
  installed_at: string | null;
  current: boolean;
}

/** GET /api/v1/rules/feed, and the answer to update / rollback */
export interface FeedStatus {
  version: string;
  released_at: string | null;
  /** embedded (built into the binary) or feed */
  source: "embedded" | "feed";
  url: string;
  auto_update: boolean;
  /** "" when not pinned */
  pinned: string;
  last_check: string | null;
  next_check: string | null;
  /** "" when the last check went fine */
  last_error: string;
  /** ok, or unsigned for a bundle loaded from a local directory */
  signature: "ok" | "unsigned" | (string & {});
  /** Changelog excerpt of the current version (plain text) */
  changelog: string;
  history: FeedRelease[];
}

/** GET /api/v1/rules */
export interface RulesResponse {
  items: Rule[];
  /** log: rules.mode makes every rule simulate-only */
  global_mode: RuleMode;
  /** false (and items []) when no rules engine is running */
  loaded: boolean;
  feed: FeedStatus | null;
}

// ---------------------------------------------------------------- gateway

export interface GatewayRoute {
  /** "" is the default route */
  host: string;
  upstream: string;
  /** From a TCP connect to the upstream every 10 s */
  healthy: boolean;
  last_error: string;
}

export interface Percentiles {
  p50: number;
  p99: number;
}

/** Requests since the instance started */
export interface GatewayActions {
  pass: number;
  decoy: number;
  misdirect: number;
  tarpit: number;
  block: number;
  skip: number;
}

export interface GatewayInstance {
  id: string;
  version: string;
  mode: "in-process" | "remote" | (string & {});
  listen: string;
  started_at: string;
  last_report: string;
  /** Has not reported for 60 s */
  stale: boolean;
  routes: GatewayRoute[];
  rps: number;
  sessions: number;
  requests: number;
  /** Over the last 5 minutes; 0 without traffic */
  overhead_ms: Percentiles;
  upstream_ms: Percentiles;
  actions: GatewayActions;
  engine_errors: number;
  events_dropped: number;
}

/** GET /api/v1/gateway. Top-level numbers are summed over non-stale instances. */
export interface GatewayStatus {
  configured: boolean;
  instances: GatewayInstance[];
  routes: GatewayRoute[];
  rps: number;
  sessions: number;
  overhead_ms: Percentiles;
  upstream_ms: Percentiles;
  actions: GatewayActions;
}

// ---------------------------------------------------------------- settings

export interface AlertChannelStatus {
  /** slack | discord | webhook | email */
  name: string;
  last_ok: string | null;
  last_error: string;
  last_error_at: string | null;
}

/** GET /api/v1/settings. Secrets are never returned. */
export interface Settings {
  version: string;
  uptime_s: number;
  trap: {
    public_url: string;
    listen: string;
    postgres: { enabled: boolean; listen: string; public: string };
  };
  admin: { listen: string };
  /** Configured channels only */
  alerts: AlertChannelStatus[];
  retention_days: number;
  gateway: { configured: boolean };
  rules: { mode: RuleMode; loaded: boolean };
}

export interface ChannelResult {
  name: string;
  ok: boolean;
  error: string;
  ms: number;
}

/** POST /api/v1/settings/test-alert */
export interface TestAlertResult {
  incident_id: string;
  channels: ChannelResult[];
}

// ---------------------------------------------------------------- queries and stream

export interface EventQuery {
  cursor?: string;
  limit?: number;
  /** RFC 3339, inclusive */
  from?: string;
  /** RFC 3339, exclusive */
  to?: string;
  /** Comma-separated kinds */
  kind?: string;
  label?: Label | "";
  rule?: string;
  decoy?: string;
  source?: string;
  incident?: string;
  q?: string;
}

export interface IncidentQuery {
  cursor?: string;
  limit?: number;
  label?: Label | "";
  q?: string;
  include_test?: boolean;
}

export interface DecoyQuery {
  status?: DecoyStatus | "";
  source?: DecoySource | "";
}

/** Server-Sent Events on GET /api/v1/stream. "decoys" (data {}) means the decoy manifest changed: refetch. */
export type StreamMessage = { type: "event"; data: Event } | { type: "rule-hit"; data: Event } | { type: "incident"; data: Incident } | { type: "decoys"; data: Record<string, never> };
export type StreamType = StreamMessage["type"];
