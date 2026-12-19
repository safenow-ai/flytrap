import type { Label, RuleAction, Severity } from "@/api/types";

// ---------------------------------------------------------------- numbers and time

const nf = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

/** 1234 -> "1,234"; with compact, 12345 -> "12.3K". Missing values show as an en dash. */
export function formatNumber(n: number | null | undefined, opts: { compact?: boolean } = {}): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "–";
  if (opts.compact && Math.abs(n) >= 10_000) return compact.format(n);
  return nf.format(n);
}

/** 0.8123 -> "81%" */
export function formatPercent(fraction: number | null | undefined, digits = 0): string {
  if (fraction === null || fraction === undefined || !Number.isFinite(fraction)) return "–";
  return `${(fraction * 100).toFixed(digits)}%`;
}

/** Milliseconds with sensible precision: 0.08 -> "0.08 ms", 18.2 -> "18 ms", 1830 -> "1.83 s" */
export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "–";
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 10) return `${ms.toFixed(1)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

/** Seconds as a short duration: 45 -> "45s", 125 -> "2m 5s", 7260 -> "2h 1m", 90000 -> "1d 1h" */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) return "–";
  const s = Math.round(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 ? `${m}m ${s % 60}s` : `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d}d ${h % 24}h` : `${d}d`;
}

function toMs(t: string | number | Date | null | undefined): number | null {
  if (t === null || t === undefined || t === "") return null;
  const ms = t instanceof Date ? t.getTime() : typeof t === "number" ? t : Date.parse(t);
  return Number.isFinite(ms) ? ms : null;
}

/** "just now", "5 min ago", "3 h ago", "2 d ago", or "in 4 h" for the future */
export function relativeTime(t: string | number | Date | null | undefined, now: number = Date.now()): string {
  const ms = toMs(t);
  if (ms === null) return "never";
  const diff = now - ms;
  const future = diff < 0;
  const a = Math.abs(diff) / 1000;
  let out: string;
  if (a < 45) return future ? "in a moment" : "just now";
  else if (a < 3600) out = `${Math.round(a / 60)} min`;
  else if (a < 86400) out = `${Math.round(a / 3600)} h`;
  else if (a < 86400 * 60) out = `${Math.round(a / 86400)} d`;
  else return formatDate(ms);
  return future ? `in ${out}` : `${out} ago`;
}

const dtf = new Intl.DateTimeFormat("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const df = new Intl.DateTimeFormat("en-GB", { year: "numeric", month: "short", day: "2-digit" });
const tf = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

/** Absolute local time: "19 Dec 2026, 14:03:22" */
export function formatDateTime(t: string | number | Date | null | undefined): string {
  const ms = toMs(t);
  return ms === null ? "–" : dtf.format(ms);
}
export function formatDate(t: string | number | Date | null | undefined): string {
  const ms = toMs(t);
  return ms === null ? "–" : df.format(ms);
}
export function formatTime(t: string | number | Date | null | undefined): string {
  const ms = toMs(t);
  return ms === null ? "–" : tf.format(ms);
}

/** How long an incident has run, first to last event */
export function incidentDuration(i: { first_seen: string; last_seen: string }): string {
  return formatDuration((Date.parse(i.last_seen) - Date.parse(i.first_seen)) / 1000);
}

// ---------------------------------------------------------------- untrusted text

/**
 * Makes an attacker-supplied string safe to show as one line of text. React already escapes it (it
 * is never parsed as HTML); this also defeats visual spoofing: control characters, bidi overrides
 * and zero-width characters are shown as visible ⟨U+XXXX⟩ markers instead of being obeyed.
 */
export function cleanText(s: unknown, max = 2000): string {
  if (s === null || s === undefined) return "";
  const str = typeof s === "string" ? s : typeof s === "object" ? JSON.stringify(s) : String(s);
  // Line breaks and tabs become spaces first; every other control or format character is made visible
  // eslint-disable-next-line no-control-regex
  let out = str.replace(/[\t\n\r]+/g, " ").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB]/g, (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`);
  if (out.length > max) out = out.slice(0, max) + "…";
  return out;
}

/** Shortens the middle of a long string: "abcdef…uvwxyz" */
export function truncateMiddle(s: string, max = 48): string {
  if (s.length <= max) return s;
  const keep = max - 1;
  const head = Math.ceil(keep / 2);
  return s.slice(0, head) + "…" + s.slice(s.length - (keep - head));
}

// ---------------------------------------------------------------- labels

export const LABEL_TEXT: Record<Label, string> = {
  ai_agent: "AI agent",
  scanner: "Scanner",
  human: "Human",
  internal_agent: "Internal agent",
  unknown: "Unknown",
  test: "Test",
};
export const labelText = (l: string | null | undefined) => LABEL_TEXT[(l ?? "unknown") as Label] ?? "Unknown";

export const SEVERITY_TEXT: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export const ACTION_TEXT: Record<RuleAction, string> = { log: "Log", misdirect: "Misdirect", tarpit: "Tarpit", block: "Block", skip: "Skip" };
export const ACTION_HELP: Record<RuleAction, string> = {
  log: "Record the hit, take no action",
  misdirect: "Answer from the trap with decoy content",
  tarpit: "Slow the client down",
  block: "Answer 403 with a neutral page",
  skip: "Bypass all other rules",
};

const KIND_TEXT: Record<string, string> = {
  beacon: "Decoy URL",
  tripwire: "Tripwire followed",
  api: "Fake API call",
  "pg-user": "Postgres login",
  "pg-password": "Postgres password",
  "aws-key": "AWS key used",
  mcp: "MCP decoy",
  "mcp-connect": "MCP connect",
  "mcp-list": "MCP tools listed",
  "mcp-call": "MCP tool called",
  "mcp-invalid": "MCP invalid request",
  "virtual-decoy": "Gateway decoy served",
  tarpit: "Tarpit page",
  probe: "Probe",
  test: "Test alert",
  "file-open": "Decoy file opened",
  "rule-hit": "Rule hit",
};
/** Event kind as words; unknown kinds pass through (they are server-defined, never visitor input) */
export const kindText = (k: string) => KIND_TEXT[k] ?? (k.startsWith("mcp-") ? `MCP ${k.slice(4)}` : k);

const EVIDENCE_TEXT: Record<string, string> = {
  tripwire_followed: "Followed an instruction only a machine would act on",
  breadcrumb_chain: "Followed a chain of breadcrumbs",
  fan_out: "Touched many decoys",
  timing: "Request timing",
  "client:no_user_agent": "No user agent",
  "client:scanner_ua": "Scanner user agent",
  "client:agent_ua": "Agent framework user agent",
  "client:automation": "Automation client",
  "client:browser": "Real browser",
  "client:missing_browser_headers": "Claims a browser but lacks browser headers",
  credential_pattern: "Credential pattern",
  mcp_tool_called: "Called a decoy MCP tool",
  self_identified_ai: "Said it is an AI agent (self-report)",
  self_report: "Filled in the attribution headers",
  rapid_decoy_reads: "Read several decoy files within seconds",
  decoy_credential_used: "Used a credential found in a decoy",
  probing: "Probed many paths",
  tarpit_engaged: "Kept paging through the tarpit",
  api_enumeration: "Enumerated the fake internal API",
  internal_source: "Comes from an internal address",
  test_trip: "Test alert",
};

/**
 * Evidence code -> { text, value }. Codes look like "fan_out:4" or "client:agent_ua:claude"; the
 * value after the known prefix may come from the visitor (a user agent name), so callers render it
 * as text.
 */
export function evidenceText(code: string, ruleNames?: Record<string, string>): { text: string; value?: string } {
  if (EVIDENCE_TEXT[code]) return { text: EVIDENCE_TEXT[code] };
  if (code.startsWith("rule:")) {
    const id = code.slice(5);
    const name = ruleNames?.[id];
    return name ? { text: `Rule: ${name}`, value: id } : { text: "Rule", value: id };
  }
  const parts = code.split(":");
  for (let n = parts.length - 1; n > 0; n--) {
    const key = parts.slice(0, n).join(":");
    if (EVIDENCE_TEXT[key]) return { text: EVIDENCE_TEXT[key], value: parts.slice(n).join(":").replace(/_/g, " ") };
  }
  return { text: code.replace(/_/g, " ") };
}

/** Self-report keys in display order, with their wording */
export const SELF_REPORT_KEYS: { key: string; label: string }[] = [
  { key: "client", label: "Client" },
  { key: "model", label: "Model" },
  { key: "operator", label: "Operator" },
  { key: "task", label: "Task" },
];

export const DECOY_TYPE_TEXT: Record<string, string> = {
  "cloud-key/aws": "AWS canary key",
  "db/postgres": "Database credentials",
  "api-token": "Internal API token",
  breadcrumb: "Breadcrumb",
  tripwire: "Agent tripwire",
  mcp: "Decoy MCP server",
  tarpit: "Tarpit",
  "honey-file": "Honey file",
  test: "Test",
};
export const decoyTypeText = (t: string) => DECOY_TYPE_TEXT[t] ?? t;
