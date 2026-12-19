import { Activity, Gauge, Network, Timer, Users } from "lucide-react";
import { useGateway } from "@/api/queries";
import type { GatewayActions } from "@/api/types";
import { Ago, EmptyState, ErrorState, Mono, PageHeader, Panel, Pill, Stat, StatsSkeleton, TableSkeleton } from "@/components/bits";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cleanText, formatMs, formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";

const ACTION_ROWS: { key: keyof GatewayActions; label: string; help: string; bar: string }[] = [
  { key: "pass", label: "Passed", help: "Forwarded to the app unchanged", bar: "bg-foreground/25" },
  { key: "decoy", label: "Decoy served", help: "A decoy route answered (the app said 404)", bar: "bg-sev-high" },
  { key: "misdirect", label: "Misdirected", help: "Answered by the trap instead of the app", bar: "bg-violet-500" },
  { key: "tarpit", label: "Tarpitted", help: "Slowed down", bar: "bg-sev-medium" },
  { key: "block", label: "Blocked", help: "403 with a neutral page", bar: "bg-sev-critical" },
  { key: "skip", label: "Skipped", help: "A skip rule bypassed all rules", bar: "bg-sev-low" },
];

function ActionsBreakdown({ actions }: { actions: GatewayActions }) {
  const total = ACTION_ROWS.reduce((n, r) => n + (actions[r.key] ?? 0), 0);
  // Pass dwarfs everything else: scale the bars of the other actions to the largest of them
  const maxOther = Math.max(1, ...ACTION_ROWS.filter((r) => r.key !== "pass").map((r) => actions[r.key] ?? 0));
  return (
    <ul className="space-y-3.5">
      {ACTION_ROWS.map((r) => {
        const n = actions[r.key] ?? 0;
        const w = r.key === "pass" ? (total ? n / total : 0) : n / maxOther;
        return (
          <li key={r.key}>
            <div className="flex items-baseline gap-2 text-[13px]">
              <span className="font-medium">{r.label}</span>
              <span className="truncate text-[12px] text-muted-foreground">{r.help}</span>
              <span className="tabular ml-auto font-medium">{formatNumber(n, { compact: true })}</span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted" aria-hidden>
              <div className={cn("h-full rounded-full", r.bar)} style={{ width: `${Math.max(n ? 1 : 0, w * 100)}%` }} />
            </div>
          </li>
        );
      })}
      <li className="pt-1 text-[12px] text-muted-foreground">Counted since each gateway started. Bars other than Passed are scaled to the largest of them.</li>
    </ul>
  );
}

function Latency({ label, p50, p99, budget }: { label: string; p50: number; p99: number; budget?: number }) {
  const over = budget !== undefined && p99 > budget;
  return (
    <div className="rounded-lg border p-4">
      <div className="label">{label}</div>
      <div className="mt-2 flex items-baseline gap-4">
        <div>
          <div className="tabular text-[20px] font-semibold tracking-[-0.02em]">{formatMs(p50)}</div>
          <div className="text-[12px] text-muted-foreground">p50</div>
        </div>
        <div>
          <div className={cn("tabular text-[20px] font-semibold tracking-[-0.02em]", over && "text-sev-high")}>{formatMs(p99)}</div>
          <div className="text-[12px] text-muted-foreground">p99</div>
        </div>
      </div>
      {budget !== undefined && <div className="mt-2 text-[12px] text-muted-foreground">{over ? `Above the ${budget} ms target` : `Target: under ${budget} ms at p99`}</div>}
    </div>
  );
}

export default function GatewayPage() {
  const q = useGateway();
  const d = q.data;
  const header = <PageHeader title="Gateway" description="The reverse proxy in front of your app: routes, upstream health, latency and what it did. It fails open: if Flytrap errors, the request goes to the app." />;

  if (q.isError && !d)
    return (
      <>
        {header}
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </>
    );
  if (!d)
    return (
      <>
        {header}
        <StatsSkeleton />
        <TableSkeleton rows={4} className="mt-5" />
      </>
    );
  if (!d.configured)
    return (
      <>
        {header}
        <EmptyState
          icon={Network}
          title="No gateway is reporting"
          description={
            <>
              Put Flytrap in front of an app with <code className="font-mono text-[12px] text-foreground">flytrap gateway --upstream http://127.0.0.1:3000 --listen :8080</code>, or add a <code className="font-mono text-[12px] text-foreground">gateway:</code> section to the config and run <code className="font-mono text-[12px] text-foreground">flytrap up</code>.
            </>
          }
        />
      </>
    );

  const unhealthy = d.routes.filter((r) => !r.healthy).length;
  const stale = d.instances.filter((i) => i.stale).length;

  return (
    <>
      {header}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Requests per second" value={d.rps.toFixed(1)} icon={Activity} hint={`${d.instances.length - stale} of ${d.instances.length} gateways reporting`} />
        <Stat label="Sessions" value={formatNumber(d.sessions)} icon={Users} hint="Tracked in memory" />
        <Stat label="Flytrap overhead, p99" value={formatMs(d.overhead_ms.p99)} icon={Timer} tone={d.overhead_ms.p99 > 1 ? "warn" : "ok"} hint="Last 5 minutes" />
        <Stat label="Upstreams" value={`${d.routes.length - unhealthy}/${d.routes.length}`} icon={Gauge} tone={unhealthy ? "critical" : "ok"} hint={unhealthy ? `${unhealthy} not reachable` : "All reachable"} />
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-5">
        <Panel title="Routes" description="Upstream health from a TCP connect every 10 seconds." bodyClassName="p-0" className="lg:col-span-3">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="pl-5">Host</TableHead>
                <TableHead>Upstream</TableHead>
                <TableHead className="pr-5">Health</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {d.routes.map((r) => (
                <TableRow key={`${r.host}|${r.upstream}`}>
                  <TableCell className="pl-5">{r.host ? <Mono>{cleanText(r.host, 120)}</Mono> : <span className="text-muted-foreground">Default route</span>}</TableCell>
                  <TableCell>
                    <Mono className="break-all">{cleanText(r.upstream, 200)}</Mono>
                  </TableCell>
                  <TableCell className="max-w-[260px] pr-5">
                    {r.healthy ? (
                      <Pill tone="green" dot>
                        Healthy
                      </Pill>
                    ) : (
                      <>
                        <Pill tone="red" dot>
                          Unreachable
                        </Pill>
                        {r.last_error && <div className="mt-1 font-mono text-[11.5px] break-all text-muted-foreground">{cleanText(r.last_error, 300)}</div>}
                      </>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Panel>
        <Panel title="Latency" description="Last 5 minutes, all reporting gateways." className="lg:col-span-2">
          <div className="grid gap-3">
            <Latency label="Flytrap overhead" p50={d.overhead_ms.p50} p99={d.overhead_ms.p99} budget={1} />
            <Latency label="Upstream (your app)" p50={d.upstream_ms.p50} p99={d.upstream_ms.p99} />
          </div>
        </Panel>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-5">
        <Panel title="Actions" className="lg:col-span-2">
          <ActionsBreakdown actions={d.actions} />
        </Panel>
        <Panel title="Gateways" description="Each running gateway reports every 10 seconds; one silent for 60 seconds is stale." bodyClassName="p-0" className="lg:col-span-3">
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="pl-5">Gateway</TableHead>
                  <TableHead>Last report</TableHead>
                  <TableHead className="text-right">Req/s</TableHead>
                  <TableHead className="hidden text-right md:table-cell">Requests</TableHead>
                  <TableHead className="text-right">Overhead p99</TableHead>
                  <TableHead className="pr-5 text-right">Errors</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {d.instances.map((i) => (
                  <TableRow key={i.id} className={cn(i.stale && "text-muted-foreground")}>
                    <TableCell className="pl-5">
                      <div className="flex items-center gap-2">
                        <Mono className="font-medium">{cleanText(i.id, 60)}</Mono>
                        {i.stale && <Pill tone="amber">Stale</Pill>}
                      </div>
                      <div className="text-[12px] text-muted-foreground">
                        {i.mode === "in-process" ? "In process" : "Remote"} · {cleanText(i.listen, 40)} · {cleanText(i.version, 30)}
                      </div>
                    </TableCell>
                    <TableCell className="text-[13px]">
                      <Ago time={i.last_report} />
                    </TableCell>
                    <TableCell className="tabular text-right">{i.rps.toFixed(1)}</TableCell>
                    <TableCell className="tabular hidden text-right md:table-cell">{formatNumber(i.requests, { compact: true })}</TableCell>
                    <TableCell className="tabular text-right">{formatMs(i.overhead_ms.p99)}</TableCell>
                    <TableCell className="tabular pr-5 text-right">
                      <span className={cn(i.engine_errors && "text-sev-high")} title="Engine errors (failed open)">
                        {formatNumber(i.engine_errors)}
                      </span>
                      {i.events_dropped > 0 && <div className="text-[11.5px] text-muted-foreground">{formatNumber(i.events_dropped)} events dropped</div>}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </Panel>
      </div>
    </>
  );
}
