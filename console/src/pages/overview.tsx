import { Ban, Bot, Crosshair, ListChecks, Shuffle, Siren } from "lucide-react";
import { Link, useSearchParams } from "react-router";
import { useOverview } from "@/api/queries";
import { RANGES, type Range } from "@/api/types";
import { AttackTimeline } from "@/components/charts";
import { Ago, EmptyState, ErrorState, LabelBadge, Mono, Panel, PageHeader, PanelSkeleton, SeverityDot, Stat, StatsSkeleton, TableSkeleton } from "@/components/bits";
import { IncidentTable } from "@/components/incident-table";
import { decoyTypeText, formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";

const RANGE_TEXT: Record<Range, string> = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days" };

export function RangePicker({ value, onChange }: { value: Range; onChange: (r: Range) => void }) {
  return (
    <div role="radiogroup" aria-label="Time range" className="inline-flex h-8 items-center rounded-md border bg-background p-0.5">
      {RANGES.map((r) => (
        <button
          key={r}
          type="button"
          role="radio"
          aria-checked={value === r}
          title={RANGE_TEXT[r]}
          onClick={() => onChange(r)}
          onKeyDown={(e) => {
            const i = RANGES.indexOf(value);
            if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
              e.preventDefault();
              const next = RANGES[(i + (e.key === "ArrowRight" ? 1 : RANGES.length - 1)) % RANGES.length]!;
              onChange(next);
              (e.currentTarget.parentElement?.querySelector(`[data-range="${next}"]`) as HTMLElement | null)?.focus();
            }
          }}
          data-range={r}
          tabIndex={value === r ? 0 : -1}
          className={cn(
            "tabular h-full rounded-[5px] px-2.5 text-[12.5px] font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50",
            value === r ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {r}
        </button>
      ))}
    </div>
  );
}

function TopList({ children, empty }: { children: React.ReactNode[]; empty: string }) {
  if (!children.length) return <p className="px-5 py-8 text-center text-[13px] text-muted-foreground">{empty}</p>;
  return <ol className="divide-y">{children}</ol>;
}

function Bar({ value, max, className }: { value: number; max: number; className?: string }) {
  return (
    <div className="h-1 w-full overflow-hidden rounded-full bg-muted" aria-hidden>
      <div className={cn("h-full rounded-full bg-foreground/70", className)} style={{ width: `${max ? (value / max) * 100 : 0}%` }} />
    </div>
  );
}

export default function OverviewPage() {
  const [params, setParams] = useSearchParams();
  const range = (RANGES as string[]).includes(params.get("range") ?? "") ? (params.get("range") as Range) : "24h";
  const q = useOverview(range);
  const d = q.data;
  const setRange = (r: Range) =>
    setParams(
      (p) => {
        if (r === "24h") p.delete("range");
        else p.set("range", r);
        return p;
      },
      { replace: true },
    );

  return (
    <>
      <PageHeader title="Overview" description="What reached your decoys and gateway rules, and who it was." actions={<RangePicker value={range} onChange={setRange} />} />

      {q.isError && !d ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !d ? (
        <div className="space-y-5">
          <StatsSkeleton n={4} />
          <PanelSkeleton />
          <TableSkeleton rows={5} />
        </div>
      ) : (
        <div className={cn("space-y-5 transition-opacity", q.isPlaceholderData && "opacity-60")}>
          <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
            <Stat label="Incidents" value={formatNumber(d.totals.incidents)} icon={Siren} hint={`${formatNumber(d.totals.events, { compact: true })} events`} />
            <Stat label="AI-agent incidents" value={formatNumber(d.totals.ai_agent_incidents)} icon={Bot} tone={d.totals.ai_agent_incidents ? "critical" : undefined} hint={d.totals.incidents ? `${Math.round((d.totals.ai_agent_incidents / d.totals.incidents) * 100)}% of incidents` : "None"} />
            <Stat label="Decoy touches" value={formatNumber(d.totals.decoy_touches, { compact: true })} icon={Crosshair} hint="Requests that reached a decoy" />
            <Stat label="Rule hits" value={formatNumber(d.totals.rule_hits, { compact: true })} icon={ListChecks} hint="Log-mode hits included" />
            <Stat label="Misdirected" value={formatNumber(d.totals.misdirected, { compact: true })} icon={Shuffle} hint="Answered by the trap" />
            <Stat label="Blocked" value={formatNumber(d.totals.blocked, { compact: true })} icon={Ban} hint="Block is opt-in per rule" />
          </div>

          <Panel title="Attack timeline" description={`${RANGE_TEXT[range]}, per ${d.bucket_seconds >= 86400 ? "day" : d.bucket_seconds >= 3600 ? `${d.bucket_seconds / 3600} h` : `${d.bucket_seconds / 60} min`}`}>
            {d.totals.events === 0 ? <p className="py-16 text-center text-[13px] text-muted-foreground">No events in this period.</p> : <AttackTimeline series={d.series} range={range} />}
          </Panel>

          <div className="grid gap-5 lg:grid-cols-3">
            <Panel title="Top attackers" bodyClassName="p-0">
              <TopList empty="No sources in this period.">
                {d.top_sources.slice(0, 6).map((s) => (
                  <li key={s.source_ip} className="px-5 py-3">
                    <div className="flex items-center gap-2">
                      {s.incident_id ? (
                        <Link to={`/incidents/${encodeURIComponent(s.incident_id)}`} className="font-mono text-[12.5px] font-medium underline-offset-4 hover:underline">
                          {s.source_ip}
                        </Link>
                      ) : (
                        <Mono className="font-medium">{s.source_ip}</Mono>
                      )}
                      {s.label && <LabelBadge label={s.label} className="h-5 text-[11px]" />}
                      <span className="tabular ml-auto text-[13px] font-medium">{formatNumber(s.events)}</span>
                    </div>
                    <div className="mt-1.5 flex items-center gap-3 text-[12px] text-muted-foreground">
                      <span>{formatNumber(s.decoy_touches)} decoy touches</span>
                      <Ago time={s.last_seen} className="ml-auto" />
                    </div>
                  </li>
                ))}
              </TopList>
            </Panel>
            <Panel title="Top rules" bodyClassName="p-0" actions={<Link to="/rules" className="text-[12.5px] text-muted-foreground underline-offset-4 hover:text-foreground hover:underline">All rules</Link>}>
              <TopList empty="No rule hits in this period.">
                {d.top_rules.slice(0, 6).map((r) => (
                  <li key={r.rule}>
                    <Link to={`/events?rule=${encodeURIComponent(r.rule)}`} className="block px-5 py-3 outline-none hover:bg-accent/50 focus-visible:bg-accent">
                      <div className="flex items-center gap-2 text-[13px]">
                        <SeverityDot severity={r.severity} />
                        <Mono className="text-muted-foreground">{r.rule}</Mono>
                        <span className="truncate">{r.name}</span>
                        <span className="tabular ml-auto font-medium">{formatNumber(r.hits)}</span>
                      </div>
                      <Bar value={r.hits} max={d.top_rules[0]?.hits ?? 0} className="mt-2" />
                    </Link>
                  </li>
                ))}
              </TopList>
            </Panel>
            <Panel title="Top decoys" bodyClassName="p-0" actions={<Link to="/decoys" className="text-[12.5px] text-muted-foreground underline-offset-4 hover:text-foreground hover:underline">All decoys</Link>}>
              <TopList empty="No decoy was touched in this period.">
                {d.top_decoys.slice(0, 6).map((x) => (
                  <li key={x.decoy_id}>
                    <Link to={`/events?decoy=${encodeURIComponent(x.decoy_id)}`} className="block px-5 py-3 outline-none hover:bg-accent/50 focus-visible:bg-accent">
                      <div className="flex items-center gap-2 text-[13px]">
                        <Mono className="truncate">{x.location}</Mono>
                        <span className="tabular ml-auto font-medium">{formatNumber(x.touches)}</span>
                      </div>
                      <div className="mt-1 flex items-center gap-2 text-[12px] text-muted-foreground">
                        <span>{decoyTypeText(x.type)}</span>
                        <Ago time={x.last_touched} className="ml-auto" />
                      </div>
                    </Link>
                  </li>
                ))}
              </TopList>
            </Panel>
          </div>

          <Panel title="Latest incidents" bodyClassName="p-0" actions={<Link to="/incidents" className="text-[12.5px] text-muted-foreground underline-offset-4 hover:text-foreground hover:underline">All incidents</Link>}>
            {d.latest_incidents.length ? (
              <IncidentTable items={d.latest_incidents.slice(0, 8)} compact />
            ) : (
              <EmptyState icon={Siren} title="No incidents yet" description="When something touches a decoy or trips a rule, it shows up here." className="m-5 border-0" />
            )}
          </Panel>
        </div>
      )}
    </>
  );
}
