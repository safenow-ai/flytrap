import { ShieldQuestion } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import type { Event, SelfReport, SessionSnapshot, VirtualDecoyDetail } from "@/api/types";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { cleanJSON, isRuleHit, selfReportOf } from "@/lib/events";
import { cleanText, decoyTypeText, formatDateTime, formatDuration, formatMs, kindText, SELF_REPORT_KEYS } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ActionBadge, Ago, CopyButton, KV, LabelBadge, Mono, Pill, SeverityBadge, Untrusted } from "./bits";

export function KindBadge({ kind }: { kind: string }) {
  const tone = kind === "rule-hit" ? "neutral" : kind === "test" ? "neutral" : kind === "tripwire" || kind === "mcp-call" ? "red" : "orange";
  return (
    <Pill tone={tone} className="rounded-md">
      {kindText(kind)}
    </Pill>
  );
}

/** What hit: the rule, or the decoy */
export function EventSubject({ e }: { e: Event }) {
  if (isRuleHit(e)) {
    const d = e.detail;
    return (
      <span className="flex min-w-0 items-center gap-1.5">
        <Mono className="shrink-0 text-muted-foreground">{String(d.rule ?? "")}</Mono>
        <span className="truncate">{String(d.name ?? "")}</span>
      </span>
    );
  }
  if (e.decoy_id) return <span className="truncate text-muted-foreground">{decoyTypeText(e.decoy_type)}</span>;
  return <span className="text-muted-foreground">–</span>;
}

/** "GET /.env" with the method muted; both visitor-controlled */
export function RequestLine({ e, max = 80, className }: { e: Event; max?: number; className?: string }) {
  if (!e.path && !e.method) {
    const sub = e.protocol === "postgres" ? `postgres login${e.detail.database ? ` · ${cleanText(e.detail.database, 60)}` : ""}` : e.protocol === "aws" ? `AWS ${cleanText(e.detail.event_name ?? "API call", 60)}` : e.protocol;
    return <span className={cn("text-muted-foreground", className)}>{sub}</span>;
  }
  return (
    <span className={cn("flex min-w-0 items-baseline gap-1.5", className)}>
      {e.method && <Mono className="shrink-0 text-muted-foreground">{cleanText(e.method, 10)}</Mono>}
      <Untrusted value={e.path} max={max} className="truncate" />
    </span>
  );
}

export function SelfReportBlock({ report, className }: { report: SelfReport | null | undefined; className?: string }) {
  const entries = report ? Object.entries(report).filter(([, v]) => !!v) : [];
  const ordered = [...SELF_REPORT_KEYS.filter((k) => report?.[k.key]).map((k) => [k.label, report![k.key]!] as const), ...entries.filter(([k]) => !SELF_REPORT_KEYS.some((s) => s.key === k)).map(([k, v]) => [cleanText(k, 40), v] as const)];
  return (
    <div className={cn("rounded-lg border border-dashed bg-subtle p-4", className)}>
      <div className="flex items-center gap-2">
        <ShieldQuestion className="size-4 text-muted-foreground" strokeWidth={1.8} />
        <span className="text-[13px] font-medium">Self-reported (unverified)</span>
      </div>
      <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">What the visitor said about itself when a decoy asked. It is evidence of what it is, not proof of who it is.</p>
      {ordered.length ? (
        <dl className="mt-3 grid gap-x-4 gap-y-2.5 text-[13px] sm:grid-cols-[110px_1fr]">
          {ordered.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="label pt-0.5">{k}</dt>
              <dd className="min-w-0">
                <Untrusted value={v} max={600} />
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="mt-3 text-[13px] text-muted-foreground">Nothing reported.</p>
      )}
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t px-5 py-4">
      <h3 className="mb-3 text-[13px] font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function SessionGrid({ s }: { s: SessionSnapshot }) {
  const rows: [string, ReactNode][] = [
    ["Session", <Mono key="id">{cleanText(s.id, 60)}</Mono>],
    ["Keyed by", s.has_cookie || s.id.startsWith("c_") ? "__ft cookie" : "IP, user agent, language"],
    ["Requests", `${s.requests} (${s.requests_1m} in the last minute)`],
    ["Distinct paths", s.distinct_paths],
    ["404s, last minute", s.not_found_1m],
    ["Secret paths, last minute", s.secret_path_hits_1m],
    ["Decoy hits", s.decoy_hits],
    ["Rule hits", s.rule_hits],
    ["Median gap", formatMs(s.median_gap_ms)],
    ["Age", formatDuration(s.age_s)],
    ["Self-reported", s.self_reported ? "Yes" : "No"],
  ];
  return (
    <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-1.5 text-[13px]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="tabular min-w-0">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Everything about one event, in a side drawer. Every visitor value is text. */
export function EventDrawer({ event, onOpenChange }: { event: Event | null; onOpenChange: (open: boolean) => void }) {
  const e = event;
  const rule = e && isRuleHit(e) ? e.detail : null;
  const vd = e && e.kind === "virtual-decoy" ? (e.detail as unknown as VirtualDecoyDetail) : null;
  const session = (e?.detail.session as SessionSnapshot | undefined) ?? null;
  const sr = e ? selfReportOf(e.detail) : null;
  const rest = e ? Object.fromEntries(Object.entries(e.detail).filter(([k]) => !["session", "self_report"].includes(k))) : {};
  const headers = e ? Object.entries(e.headers ?? {}) : [];

  return (
    <Sheet open={!!e} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full gap-0 overflow-y-auto p-0 sm:max-w-[560px]">
        {e && (
          <>
            <SheetHeader className="px-5 pt-5 pb-4">
              <div className="flex flex-wrap items-center gap-2 pr-8">
                <KindBadge kind={e.kind} />
                {rule && <SeverityBadge severity={rule.severity} />}
                {rule && <ActionBadge action={rule.action} simulated={rule.simulated} />}
                {e.label && <LabelBadge label={e.label} />}
              </div>
              <SheetTitle className="mt-2 text-[16px] leading-snug">{rule ? `${String(rule.rule)} · ${String(rule.name)}` : kindText(e.kind)}</SheetTitle>
              <SheetDescription className="text-[12.5px]">
                {formatDateTime(e.time)} · <Ago time={e.time} /> · event {e.id}
              </SheetDescription>
            </SheetHeader>

            <Section title="Request">
              <div className="grid gap-4 sm:grid-cols-2">
                <KV label="Source">
                  <span className="flex items-center gap-1">
                    <Mono>{e.source_ip}</Mono>
                    <CopyButton value={e.source_ip} label="Copy source IP" />
                  </span>
                </KV>
                <KV label="Protocol">{cleanText(e.protocol, 20)}</KV>
                <KV label="Request" className="sm:col-span-2">
                  {e.path || e.method ? (
                    <div className="rounded-md border bg-subtle px-3 py-2">
                      {e.method && <Mono className="mr-2 text-muted-foreground">{cleanText(e.method, 10)}</Mono>}
                      <Untrusted value={e.path} max={2000} />
                    </div>
                  ) : (
                    <RequestLine e={e} />
                  )}
                </KV>
                <KV label="User agent" className="sm:col-span-2">
                  <Untrusted value={e.user_agent} max={1000} />
                </KV>
                <KV label="Incident">
                  {e.incident_id ? (
                    <Link to={`/incidents/${encodeURIComponent(e.incident_id)}`} className="font-mono text-[12.5px] underline-offset-4 hover:underline" onClick={() => onOpenChange(false)}>
                      {cleanText(e.incident_id, 80)}
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">None</span>
                  )}
                </KV>
                <KV label="Decoy">
                  {e.decoy_id ? (
                    <span>
                      <Mono>{cleanText(e.decoy_id, 80)}</Mono>
                      <span className="ml-1.5 text-muted-foreground">{decoyTypeText(e.decoy_type)}</span>
                    </span>
                  ) : (
                    <span className="text-muted-foreground">None</span>
                  )}
                </KV>
              </div>
            </Section>

            {rule && (
              <Section title="Rule hit">
                <div className="grid gap-4 sm:grid-cols-2">
                  <KV label="Rule">
                    <Link to={`/rules?q=${encodeURIComponent(String(rule.rule))}`} className="font-mono text-[12.5px] underline-offset-4 hover:underline" onClick={() => onOpenChange(false)}>
                      {String(rule.rule)}
                    </Link>
                    <span className="ml-1.5 text-muted-foreground">v{String(rule.rule_version ?? 1)}</span>
                  </KV>
                  <KV label="Outcome">{rule.simulated ? "Simulated: the rule is in log mode, nothing was done" : `Enforced: ${String(rule.action)}`}</KV>
                  <KV label="Phase">{String(rule.phase ?? "–")}</KV>
                  <KV label="Evidence for">
                    {Array.isArray(rule.evidence) && rule.evidence.length ? rule.evidence.map((x) => cleanText(x, 40)).join(", ") : "–"}
                    {typeof rule.score === "number" && <span className="text-muted-foreground"> · score {rule.score}</span>}
                  </KV>
                  {rule.gateway && <KV label="Gateway">{cleanText(rule.gateway, 60)}</KV>}
                </div>
              </Section>
            )}

            {vd && (
              <Section title="Gateway decoy">
                <div className="grid gap-4 sm:grid-cols-2">
                  <KV label="Route">
                    <Mono>{cleanText(vd.route, 200)}</Mono>
                  </KV>
                  <KV label="Served because">{vd.served_because === "upstream_404" ? "The app answered 404" : vd.served_because === "claimed" ? "The path is claimed by Flytrap" : vd.served_because === "misdirect" ? "A rule misdirected the session" : cleanText(vd.served_because, 40)}</KV>
                </div>
              </Section>
            )}

            {sr && (
              <Section title="Attribution">
                <SelfReportBlock report={sr} />
              </Section>
            )}

            {session && (
              <Section title="Session at the time">
                <SessionGrid s={session} />
              </Section>
            )}

            {headers.length > 0 && (
              <Section title={`Headers (${headers.length})`}>
                <dl className="divide-y rounded-md border text-[12.5px]">
                  {headers.map(([k, v]) => (
                    <div key={k} className="grid grid-cols-[minmax(0,160px)_1fr] gap-3 px-3 py-1.5">
                      <dt className="truncate font-mono text-muted-foreground" title={cleanText(k, 200)}>
                        {cleanText(k, 80)}
                      </dt>
                      <dd className="min-w-0">
                        <Untrusted value={v} max={1000} />
                      </dd>
                    </div>
                  ))}
                </dl>
              </Section>
            )}

            {Object.keys(rest).length > 0 && (
              <Section title="Detail">
                {/* JSON as a text node: escaped by React like everything else */}
                <pre className="max-h-[320px] overflow-auto rounded-md border bg-subtle p-3 font-mono text-[12px] leading-relaxed break-all whitespace-pre-wrap">{cleanJSON(rest)}</pre>
              </Section>
            )}
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
