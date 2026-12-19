import { Bar, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis, type TooltipContentProps } from "recharts";
import type { OverviewBucket, Range } from "@/api/types";
import { formatNumber } from "@/lib/format";

const SERIES = [
  { key: "rule_hits", label: "Rule hits", color: "var(--faint)" },
  { key: "decoy_touches", label: "Decoy touches", color: "var(--sev-high)" },
  { key: "incidents", label: "New incidents", color: "var(--sev-critical)" },
] as const;

function tick(range: Range) {
  const f =
    range === "30d"
      ? new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" })
      : range === "7d"
        ? new Intl.DateTimeFormat("en-GB", { weekday: "short", hour: "2-digit", minute: "2-digit", hour12: false })
        : new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false });
  return (t: string) => f.format(Date.parse(t));
}

const full = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });

function ChartTooltip({ active, payload, label }: Partial<TooltipContentProps<number, string>>) {
  if (!active || !payload?.length) return null;
  return (
    <div className="min-w-[180px] rounded-lg border bg-popover px-3 py-2.5 text-[12.5px] text-popover-foreground shadow-[var(--shadow-pop)]">
      <div className="mb-1.5 font-medium">{typeof label === "string" ? full.format(Date.parse(label)) : ""}</div>
      {SERIES.map((s) => {
        const p = payload.find((x) => x.dataKey === s.key);
        return (
          <div key={s.key} className="flex items-center gap-2 py-0.5">
            <span className="size-2 rounded-sm" style={{ background: s.color }} />
            <span className="flex-1 text-muted-foreground">{s.label}</span>
            <span className="tabular font-medium">{formatNumber(Number(p?.value ?? 0))}</span>
          </div>
        );
      })}
    </div>
  );
}

/** Attack timeline: rule hits and decoy touches per bucket, new incidents as a line */
export function AttackTimeline({ series, range }: { series: OverviewBucket[]; range: Range }) {
  const fmt = tick(range);
  return (
    <div>
      <div className="h-[260px] w-full" role="img" aria-label="Attack timeline: rule hits, decoy touches and new incidents over time">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={series} margin={{ left: -14, right: 6, top: 8, bottom: 0 }} barCategoryGap="18%">
            <CartesianGrid vertical={false} strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis dataKey="t" tickFormatter={fmt} tickLine={false} axisLine={false} tickMargin={8} minTickGap={28} fontSize={11} stroke="var(--muted-foreground)" />
            <YAxis yAxisId="n" tickLine={false} axisLine={false} allowDecimals={false} fontSize={11} width={44} stroke="var(--muted-foreground)" />
            <YAxis yAxisId="i" orientation="right" hide allowDecimals={false} />
            <Tooltip cursor={{ fill: "var(--foreground)", fillOpacity: 0.04 }} content={<ChartTooltip />} isAnimationActive={false} />
            <Bar yAxisId="n" dataKey="rule_hits" stackId="a" fill="var(--faint)" fillOpacity={0.55} isAnimationActive={false} />
            <Bar yAxisId="n" dataKey="decoy_touches" stackId="a" fill="var(--sev-high)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
            <Line yAxisId="i" dataKey="incidents" type="linear" stroke="var(--sev-critical)" strokeWidth={1.6} dot={{ r: 2, fill: "var(--sev-critical)", strokeWidth: 0 }} activeDot={{ r: 3.5 }} isAnimationActive={false} />
          </ComposedChart>
        </ResponsiveContainer>
      </div>
      <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-[12px] text-muted-foreground">
        {SERIES.map((s) => (
          <span key={s.key} className="flex items-center gap-1.5">
            <span className={s.key === "incidents" ? "h-0.5 w-3 rounded" : "size-2.5 rounded-sm"} style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}
