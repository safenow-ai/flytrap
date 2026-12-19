import { ChevronRight } from "lucide-react";
import { Link, useNavigate } from "react-router";
import type { Incident } from "@/api/types";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatNumber, incidentDuration } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Ago, LabelBadge, Untrusted } from "./bits";

/** The visitor's self-reported client name, marked as unverified */
export function SelfReportedClient({ incident, className }: { incident: Incident; className?: string }) {
  const a = incident.attribution ?? {};
  const v = a.client || a.model;
  if (!v) return <span className="text-muted-foreground">–</span>;
  return (
    <span className={cn("inline-flex max-w-full min-w-0 items-center gap-1.5", className)} title="Self-reported by the visitor (unverified)">
      <Untrusted value={v} max={60} title={false} className="truncate" />
      <span className="shrink-0 rounded border border-dashed px-1 text-[10.5px] text-muted-foreground">unverified</span>
    </span>
  );
}

/** Incidents as rows; each row is a link to the incident */
export function IncidentTable({ items, compact }: { items: Incident[]; compact?: boolean }) {
  const navigate = useNavigate();
  return (
    <Table>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className="pl-5">Last seen</TableHead>
          <TableHead>Source</TableHead>
          <TableHead>Verdict</TableHead>
          <TableHead className={cn(compact && "hidden xl:table-cell")}>Self-reported client</TableHead>
          <TableHead className="text-right">Events</TableHead>
          {!compact && <TableHead className="hidden text-right lg:table-cell">Rule hits</TableHead>}
          {!compact && <TableHead className="hidden text-right lg:table-cell">Decoys</TableHead>}
          {!compact && <TableHead className="hidden text-right xl:table-cell">Duration</TableHead>}
          <TableHead className="w-8 pr-4" />
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((i) => (
          <TableRow key={i.id} className="cursor-pointer" onClick={(e) => !(e.target as HTMLElement).closest("a") && navigate(`/incidents/${encodeURIComponent(i.id)}`)}>
            <TableCell className="pl-5">
              <Ago time={i.last_seen} className="text-[13px]" />
            </TableCell>
            <TableCell className="max-w-[260px]">
              <Link to={`/incidents/${encodeURIComponent(i.id)}`} className="font-mono text-[12.5px] font-medium underline-offset-4 outline-none hover:underline focus-visible:underline">
                {i.source_ip}
              </Link>
              {i.asn && <div className="truncate text-[12px] text-muted-foreground">{i.asn}</div>}
            </TableCell>
            <TableCell>
              <LabelBadge label={i.verdict.label} confidence={i.verdict.confidence} />
            </TableCell>
            <TableCell className={cn("max-w-[240px]", compact && "hidden xl:table-cell")}>
              <SelfReportedClient incident={i} />
            </TableCell>
            <TableCell className="tabular text-right">{formatNumber(i.event_count)}</TableCell>
            {!compact && <TableCell className="tabular hidden text-right lg:table-cell">{formatNumber(i.rule_hits)}</TableCell>}
            {!compact && <TableCell className="tabular hidden text-right lg:table-cell">{formatNumber(i.decoy_ids.length)}</TableCell>}
            {!compact && <TableCell className="tabular hidden text-right text-muted-foreground xl:table-cell">{incidentDuration(i)}</TableCell>}
            <TableCell className="pr-4">
              <ChevronRight className="size-4 text-muted-foreground/60" />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
