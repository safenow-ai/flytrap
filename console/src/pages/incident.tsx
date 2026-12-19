import { ArrowLeft, Crosshair, Hourglass, ListChecks, Route } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { useIncident, useRules } from "@/api/queries";
import type { Event } from "@/api/types";
import { ActionBadge, Ago, ConfidenceBar, CopyButton, EmptyState, ErrorState, KV, LabelBadge, Mono, PageHeader, Panel, PanelSkeleton, Pill, SeverityBadge, Untrusted } from "@/components/bits";
import { EventDrawer, EventSubject, KindBadge, RequestLine, SelfReportBlock } from "@/components/events";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cleanText, decoyTypeText, evidenceText, formatDateTime, formatDuration, formatNumber, formatTime, incidentDuration } from "@/lib/format";
import { isRuleHit } from "@/lib/events";
import { cn } from "@/lib/utils";

function Timeline({ events, onOpen }: { events: Event[]; onOpen: (e: Event) => void }) {
  const day = (t: string) => new Date(t).toDateString();
  return (
    <ol className="relative">
      {events.map((e, n) => {
        const showDay = n === 0 || day(e.time) !== day(events[n - 1]!.time);
        const rule = isRuleHit(e) ? e.detail : null;
        return (
          <li key={e.id}>
            {showDay && <div className="label px-5 pt-3 pb-1">{formatDateTime(e.time).split(",")[0]}</div>}
            <button type="button" onClick={() => onOpen(e)} className="group flex w-full items-start gap-3 px-5 py-2.5 text-left outline-none hover:bg-accent/50 focus-visible:bg-accent">
              <time dateTime={e.time} className="tabular w-[64px] shrink-0 pt-0.5 text-[12.5px] text-muted-foreground">
                {formatTime(e.time)}
              </time>
              <span className="relative mt-1.5 flex shrink-0 flex-col items-center">
                <span className={cn("size-2 rounded-full", rule ? (rule.simulated ? "border border-foreground/40" : "bg-foreground/70") : "bg-sev-high")} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-2">
                  <KindBadge kind={e.kind} />
                  {rule && <ActionBadge action={rule.action} simulated={rule.simulated} />}
                  <span className="min-w-0 text-[13px]">
                    <EventSubject e={e} />
                  </span>
                </span>
                <span className="mt-1 block text-[13px]">
                  <RequestLine e={e} max={160} />
                </span>
              </span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

export default function IncidentPage() {
  const { id = "" } = useParams();
  const q = useIncident(id);
  const rulesQ = useRules();
  const ruleNames = Object.fromEntries((rulesQ.data?.items ?? []).map((r) => [r.id, r.name]));
  const [selected, setSelected] = useState<Event | null>(null);
  const d = q.data;

  const back = (
    <Link to="/incidents" className="inline-flex items-center gap-1 text-muted-foreground underline-offset-4 hover:text-foreground hover:underline">
      <ArrowLeft className="size-3.5" /> Incidents
    </Link>
  );

  if (q.isError)
    return (
      <>
        <PageHeader eyebrow={back} title="Incident" />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </>
    );
  if (!d)
    return (
      <>
        <div className="page-head">
          <Skeleton className="h-4 w-24" />
          <Skeleton className="mt-3 h-8 w-64" />
          <Skeleton className="mt-2.5 h-4 w-full max-w-lg" />
        </div>
        <div className="grid gap-5 lg:grid-cols-3">
          <PanelSkeleton className="lg:col-span-2" height={160} />
          <PanelSkeleton height={160} />
        </div>
        <PanelSkeleton className="mt-5" height={320} />
      </>
    );

  const i = d.incident;
  const v = d.verdict;
  const hasSelfReport = Object.values(d.attribution.self_reported ?? {}).some(Boolean);

  return (
    <>
      <PageHeader
        eyebrow={back}
        title={
          <span className="flex flex-wrap items-center gap-3">
            <span className="font-mono text-[0.85em] tracking-normal">{i.source_ip}</span>
            <LabelBadge label={v.label} confidence={v.confidence} className="h-6 text-[12px]" />
            {i.internal && <Pill tone="violet">Internal</Pill>}
            {i.test && <Pill tone="neutral">Test</Pill>}
          </span>
        }
        description={
          <span className="block">
            <span className="flex items-center gap-1 text-[13px]">
              <Mono className="text-muted-foreground">{cleanText(i.id, 80)}</Mono>
              <CopyButton value={i.id} label="Copy incident ID" />
            </span>
            <span className="mt-1 block text-[13px]">
              <span className="text-muted-foreground">User agent </span>
              <Untrusted value={i.user_agent} max={400} />
            </span>
          </span>
        }
      />

      <div className="grid gap-5 lg:grid-cols-3">
        <Panel title="Verdict and evidence" description="Why Flytrap thinks this is what it is." className="lg:col-span-2">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
            <KV label="Verdict">
              <LabelBadge label={v.label} />
            </KV>
            <KV label="Confidence">
              <ConfidenceBar value={v.confidence} />
            </KV>
          </div>
          {v.evidence.length ? (
            <ul className="mt-5 divide-y rounded-lg border">
              {v.evidence.map((code) => {
                const ev = evidenceText(code, ruleNames);
                return (
                  <li key={code} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3.5 py-2.5 text-[13px]">
                    <span className="flex-1">{ev.text}</span>
                    {ev.value && <Untrusted value={ev.value} max={80} className="text-muted-foreground" />}
                    <Mono className="text-[11.5px] text-muted-foreground/80">{cleanText(code.split(":")[0], 40)}</Mono>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-5 text-[13px] text-muted-foreground">No evidence recorded.</p>
          )}
          {hasSelfReport && <SelfReportBlock report={d.attribution.self_reported} className="mt-5" />}
        </Panel>

        <Panel title="Summary">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-4">
            <KV label="First seen">
              <span title={formatDateTime(i.first_seen)}>{formatDateTime(i.first_seen)}</span>
            </KV>
            <KV label="Last seen">
              <Ago time={i.last_seen} />
            </KV>
            <KV label="Duration">{incidentDuration(i)}</KV>
            <KV label="Events">{formatNumber(i.event_count)}</KV>
            <KV label="Rule hits">{formatNumber(i.rule_hits)}</KV>
            <KV label="Decoys touched">{formatNumber(i.decoy_ids.length)}</KV>
            <KV label="Tarpit">
              {i.tarpit_requests ? `${formatNumber(i.tarpit_requests)} requests, ${formatDuration(i.tarpit_seconds)} held` : "Not engaged"}
            </KV>
            <KV label="Network">{i.asn ? cleanText(i.asn, 80) : <span className="text-muted-foreground">Unknown</span>}</KV>
          </dl>
          {!hasSelfReport && <SelfReportBlock report={null} className="mt-5" />}
        </Panel>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-3">
        <Panel title="Timeline" description={`${formatNumber(d.events.length)} events, oldest first${d.events_truncated ? ". Only the first 1,000 are shown." : ""}`} bodyClassName="p-0 pb-2" className="lg:col-span-2">
          {d.events.length ? <Timeline events={d.events} onOpen={setSelected} /> : <p className="px-5 py-8 text-center text-[13px] text-muted-foreground">No events.</p>}
          {d.events_truncated && (
            <div className="border-t px-5 pt-3 text-[12.5px]">
              <Link to={`/events?incident=${encodeURIComponent(i.id)}`} className="underline-offset-4 hover:underline">
                See all events for this incident
              </Link>
            </div>
          )}
        </Panel>

        <div className="space-y-5">
          <Panel title="Decoys touched" bodyClassName="p-0">
            {d.decoys.length ? (
              <ul className="divide-y">
                {d.decoys.map((x) => (
                  <li key={x.id} className="px-5 py-3">
                    <Link to={`/events?decoy=${encodeURIComponent(x.id)}&incident=${encodeURIComponent(i.id)}`} className="block outline-none hover:underline focus-visible:underline">
                      <Mono className="break-all">{cleanText(x.location, 200)}</Mono>
                    </Link>
                    <div className="mt-1 text-[12px] text-muted-foreground">
                      {decoyTypeText(x.type)} · {cleanText(x.host, 60)}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState icon={Crosshair} title="No decoys touched" description="Only gateway rules fired for this source." className="m-4 border-0 py-8" />
            )}
          </Panel>

          <Panel title="Gateway sessions" bodyClassName="p-0">
            {d.sessions.length ? (
              <ul className="divide-y">
                {d.sessions.map((s) => (
                  <li key={s.id} className="px-5 py-3 text-[13px]">
                    <div className="flex items-center gap-2">
                      <Route className="size-3.5 text-muted-foreground" />
                      <Mono className="truncate">{cleanText(s.id, 60)}</Mono>
                      {s.action && <ActionBadge action={s.action} className="ml-auto" />}
                    </div>
                    <div className="mt-1 text-[12px] text-muted-foreground">
                      {formatNumber(s.requests)} requests · {formatNumber(s.decoy_hits)} decoy hits · {formatNumber(s.rule_hits)} rule hits{s.gateway ? ` · ${cleanText(s.gateway, 40)}` : ""}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState icon={Hourglass} title="No gateway sessions" description="This source never passed through a gateway." className="m-4 border-0 py-8" />
            )}
          </Panel>
        </div>
      </div>

      <Panel title="Rule hits" bodyClassName="p-0" className="mt-5">
        {d.rule_hits.length ? (
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-5">Rule</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Action</TableHead>
                <TableHead className="text-right">Hits</TableHead>
                <TableHead className="hidden pr-5 text-right md:table-cell">First / last</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {d.rule_hits.map((h) => (
                <TableRow key={`${h.rule}|${h.action}|${h.simulated}`}>
                  <TableCell className="pl-5">
                    <Link to={`/events?rule=${encodeURIComponent(h.rule)}&incident=${encodeURIComponent(i.id)}`} className="underline-offset-4 hover:underline">
                      <Mono className="mr-2 text-muted-foreground">{h.rule}</Mono>
                      {h.name}
                    </Link>
                  </TableCell>
                  <TableCell>
                    <SeverityBadge severity={h.severity} />
                  </TableCell>
                  <TableCell>
                    <ActionBadge action={h.action} simulated={h.simulated} />
                  </TableCell>
                  <TableCell className="tabular text-right">{formatNumber(h.count)}</TableCell>
                  <TableCell className="tabular hidden pr-5 text-right text-[12.5px] text-muted-foreground md:table-cell">
                    {formatTime(h.first_seen)} – {formatTime(h.last_seen)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : (
          <EmptyState icon={ListChecks} title="No rule hits" description="No gateway rule matched this source." className="m-4 border-0 py-8" />
        )}
      </Panel>

      <EventDrawer event={selected} onOpenChange={(o) => !o && setSelected(null)} />
    </>
  );
}
