import { Crosshair, Search } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router";
import { useDecoys, useGateway } from "@/api/queries";
import { useLiveStream } from "@/api/stream";
import type { DecoySource, DecoyStatus } from "@/api/types";
import { Ago, EmptyState, ErrorState, Mono, PageHeader, Pill, Stat, StatsSkeleton, TableSkeleton } from "@/components/bits";
import { decoyHealth } from "@/lib/decoy-health";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cleanText, decoyTypeText, formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";

const ALL = "__all";
const SOURCE_TEXT: Record<string, string> = { planted: "Planted", chain: "Handed out", gateway: "Gateway route", ci: "CI variable" };
const DAY = 86400e3;
const DECOY_STREAM = ["decoys" as const];

export default function DecoysPage() {
  const [status, setStatus] = useState<DecoyStatus | "">("");
  const [source, setSource] = useState<DecoySource | "">("");
  const [search, setSearch] = useState("");
  const q = useDecoys({ status, source });
  const all = useDecoys({});
  const gw = useGateway();
  const [now] = useState(() => Date.now());
  // The server says when the manifest changes (planted, removed, a chained decoy handed out)
  const qc = useQueryClient();
  const onStream = useCallback(() => void qc.invalidateQueries({ queryKey: ["decoys"] }), [qc]);
  useLiveStream(!__MOCK__, onStream, DECOY_STREAM);
  const items = useMemo(() => {
    const s = search.trim().toLowerCase();
    const xs = q.data?.items ?? [];
    return s ? xs.filter((d) => [d.id, d.location, d.host, d.type, d.pack_id].some((x) => x.toLowerCase().includes(s))) : xs;
  }, [q.data, search]);

  const stats = useMemo(() => {
    const xs = all.data?.items ?? [];
    return {
      active: xs.filter((d) => d.status === "active").length,
      removed: xs.filter((d) => d.status === "removed").length,
      gateway: xs.filter((d) => d.source === "gateway").length,
      touched: xs.filter((d) => d.last_touched && now - Date.parse(d.last_touched) < DAY).length,
      total: xs.length,
    };
  }, [all.data, now]);

  return (
    <>
      <PageHeader title="Decoys" description="Everything Flytrap has planted or serves, and whether it is armed. Decoy values are never shown here." />

      {all.data ? (
        <div className="mb-5 grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Stat label="Active" value={formatNumber(stats.active)} hint={`${formatNumber(stats.total)} in all`} />
          <Stat label="Touched in 24 hours" value={formatNumber(stats.touched)} tone={stats.touched ? "critical" : undefined} hint={stats.touched ? "See events" : "Quiet"} />
          <Stat label="Gateway routes" value={formatNumber(stats.gateway)} hint="Served only where the app answers 404" />
          <Stat label="Removed, still armed" value={formatNumber(stats.removed)} hint="Any use still alerts" />
        </div>
      ) : all.isError ? null : (
        <div className="mb-5">
          <StatsSkeleton />
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[280px]">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Location, host, type…" className="h-8 bg-background pl-8 text-[13px]" aria-label="Search decoys" />
        </div>
        <Select value={status || ALL} onValueChange={(v) => setStatus(v === ALL ? "" : (v as DecoyStatus))}>
          <SelectTrigger size="sm" className="w-[150px] bg-background text-[13px]" aria-label="Status">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any status</SelectItem>
            <SelectItem value="active">Active</SelectItem>
            <SelectItem value="removed">Removed</SelectItem>
          </SelectContent>
        </Select>
        <Select value={source || ALL} onValueChange={(v) => setSource(v === ALL ? "" : (v as DecoySource))}>
          <SelectTrigger size="sm" className="w-[160px] bg-background text-[13px]" aria-label="Source">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any source</SelectItem>
            {Object.entries(SOURCE_TEXT).map(([k, v]) => (
              <SelectItem key={k} value={k}>
                {v}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {q.isError && !q.data ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <TableSkeleton rows={8} />
      ) : items.length === 0 ? (
        <EmptyState
          icon={Crosshair}
          title={q.data.items.length ? "No decoys match" : "No decoys yet"}
          description={
            q.data.items.length ? (
              "Try another filter."
            ) : (
              <>
                Plant some with <code className="font-mono text-[12px] text-foreground">flytrap plant</code>, or run a gateway to serve decoy routes.
              </>
            )
          }
        />
      ) : (
        <div className={cn("overflow-hidden rounded-xl border bg-card transition-opacity", q.isPlaceholderData && "opacity-60")}>
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-5">Location</TableHead>
                <TableHead>Type</TableHead>
                <TableHead className="hidden lg:table-cell">Source</TableHead>
                <TableHead>Health</TableHead>
                <TableHead className="text-right">Touches</TableHead>
                <TableHead className="hidden pr-5 md:table-cell">Last touched</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((d) => {
                const h = decoyHealth(d, gw.data, now);
                return (
                  <TableRow key={d.id}>
                    <TableCell className="max-w-[420px] pl-5">
                      <Mono className="block truncate" title={cleanText(d.location, 400)}>
                        {cleanText(d.location, 200)}
                      </Mono>
                      <div className="mt-0.5 truncate text-[12px] text-muted-foreground">
                        {cleanText(d.host, 60)} · <span className="font-mono">{cleanText(d.id, 60)}</span>
                        {d.pack_id && ` · ${cleanText(d.pack_id, 60)}`}
                      </div>
                    </TableCell>
                    <TableCell className="text-[13px]">{decoyTypeText(d.type)}</TableCell>
                    <TableCell className="hidden text-[13px] text-muted-foreground lg:table-cell">{SOURCE_TEXT[d.source] ?? cleanText(d.source, 30)}</TableCell>
                    <TableCell>
                      <Pill tone={h.tone} dot title={h.detail}>
                        {h.text}
                      </Pill>
                    </TableCell>
                    <TableCell className="tabular text-right">
                      {d.touches ? (
                        <Link to={`/events?decoy=${encodeURIComponent(d.id)}`} className="underline-offset-4 hover:underline">
                          {formatNumber(d.touches)}
                        </Link>
                      ) : (
                        <span className="text-muted-foreground">0</span>
                      )}
                    </TableCell>
                    <TableCell className="hidden pr-5 text-[13px] md:table-cell">
                      <Ago time={d.last_touched} />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}
