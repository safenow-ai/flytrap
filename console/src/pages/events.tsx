import { Activity, Loader2, Radio, Search, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { useEvents } from "@/api/queries";
import { useLiveStream, type StreamStatus } from "@/api/stream";
import { LABELS, type Event, type EventQuery, type Label, type StreamMessage } from "@/api/types";
import { ActionBadge, EmptyState, ErrorState, LabelBadge, Mono, PageHeader, Pill, TableSkeleton } from "@/components/bits";
import { EventDrawer, EventSubject, KindBadge, RequestLine } from "@/components/events";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { matchesFilters } from "@/lib/event-filter";
import { cleanText, formatDateTime, formatNumber, formatTime, LABEL_TEXT, relativeTime } from "@/lib/format";
import { isRuleHit } from "@/lib/events";
import { cn } from "@/lib/utils";

const DECOY_KINDS = "beacon,tripwire,api,mcp,pg-user,pg-password,aws-key,file-open,mcp-connect,mcp-list,mcp-call,mcp-invalid,tarpit";
const KIND_OPTIONS = [
  { value: "rule-hit", label: "Rule hits" },
  { value: "virtual-decoy", label: "Gateway decoys served" },
  { value: DECOY_KINDS, label: "Decoy touches" },
  { value: "probe", label: "Probes" },
  { value: "test", label: "Test alerts" },
];
const SINCE: Record<string, { label: string; ms: number }> = {
  "1h": { label: "Last hour", ms: 3600e3 },
  "24h": { label: "Last 24 hours", ms: 86400e3 },
  "7d": { label: "Last 7 days", ms: 7 * 86400e3 },
  "30d": { label: "Last 30 days", ms: 30 * 86400e3 },
};
const CHIPS = [
  { key: "rule", label: "Rule" },
  { key: "decoy", label: "Decoy" },
  { key: "source", label: "Source" },
  { key: "incident", label: "Incident" },
] as const;
const ALL = "__all";
const TAIL_TYPES = ["event" as const, "rule-hit" as const];

function LiveStatus({ status }: { status: StreamStatus }) {
  if (status === "off") return null;
  return status === "live" ? (
    <Pill tone="green" dot pulse>
      Live
    </Pill>
  ) : status === "connecting" ? (
    <Pill tone="amber" dot>
      Connecting
    </Pill>
  ) : (
    <Pill tone="red" dot>
      Disconnected
    </Pill>
  );
}

export default function EventsPage() {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [live, setLive] = useState(false);
  const [buffer, setBuffer] = useState<Event[]>([]);
  const [selected, setSelected] = useState<Event | null>(null);

  const set = useCallback(
    (k: string, v: string | null) =>
      setParams(
        (p) => {
          if (v) p.set(k, v);
          else p.delete(k);
          return p;
        },
        { replace: true },
      ),
    [setParams],
  );

  // Debounced search
  useEffect(() => {
    const t = setTimeout(() => {
      if ((params.get("q") ?? "") !== search.trim()) set("q", search.trim() || null);
    }, 300);
    return () => clearTimeout(t);
  }, [search, params, set]);

  const since = params.get("since") ?? "";
  // "Last hour" means the hour before it was picked (or the page opened), so the query key stays put
  const [anchor, setAnchor] = useState(() => Date.now());
  const from = useMemo(() => (SINCE[since] ? new Date(anchor - SINCE[since].ms).toISOString() : undefined), [since, anchor]);
  const filters: Omit<EventQuery, "cursor" | "limit"> = useMemo(
    () => ({
      q: params.get("q") || undefined,
      kind: params.get("kind") || undefined,
      label: (params.get("label") as Label | null) || undefined,
      rule: params.get("rule") || undefined,
      decoy: params.get("decoy") || undefined,
      source: params.get("source") || undefined,
      incident: params.get("incident") || undefined,
      from,
    }),
    [params, from],
  );
  const q = useEvents(filters);
  const listed = useMemo(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data]);

  // New filters: the live buffer starts over
  const filterKey = JSON.stringify(filters);
  const [bufferKey, setBufferKey] = useState(filterKey);
  if (bufferKey !== filterKey) {
    setBufferKey(filterKey);
    setBuffer([]);
  }

  const onMessage = useCallback(
    (m: StreamMessage) => {
      if (m.type !== "event" && m.type !== "rule-hit") return;
      if (!matchesFilters(m.data, filters)) return;
      setBuffer((b) => (b.some((x) => x.id === m.data.id) ? b : [m.data, ...b].slice(0, 200)));
    },
    [filters],
  );
  const status = useLiveStream(live, onMessage, TAIL_TYPES);

  const toggleLive = () => {
    if (!live) {
      setBuffer([]);
      void q.refetch();
    }
    setLive(!live);
  };

  const seen = new Set(buffer.map((e) => e.id));
  const rows = [...buffer, ...listed.filter((e) => !seen.has(e.id))];
  const liveIds = new Set(buffer.map((e) => e.id));
  const filtered = Object.values(filters).some(Boolean);

  return (
    <>
      <PageHeader
        title="Events"
        description="Every decoy touch and gateway rule hit, newest first."
        actions={
          <>
            <LiveStatus status={status} />
            <Button variant={live ? "default" : "outline"} size="sm" onClick={toggleLive} aria-pressed={live}>
              <Radio /> {live ? "Stop live tail" : "Live tail"}
            </Button>
          </>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[280px]">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Path, user agent, IP, rule…" className="h-8 bg-background pl-8 text-[13px]" aria-label="Search events" />
        </div>
        <Select value={params.get("kind") || ALL} onValueChange={(v) => set("kind", v === ALL ? null : v)}>
          <SelectTrigger size="sm" className="w-[190px] bg-background text-[13px]" aria-label="Kind">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>All kinds</SelectItem>
            {KIND_OPTIONS.map((k) => (
              <SelectItem key={k.value} value={k.value}>
                {k.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={params.get("label") || ALL} onValueChange={(v) => set("label", v === ALL ? null : v)}>
          <SelectTrigger size="sm" className="w-[160px] bg-background text-[13px]" aria-label="Verdict">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any verdict</SelectItem>
            {LABELS.map((l) => (
              <SelectItem key={l} value={l}>
                {LABEL_TEXT[l]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={since || ALL}
          onValueChange={(v) => {
            setAnchor(Date.now());
            set("since", v === ALL ? null : v);
          }}
        >
          <SelectTrigger size="sm" className="w-[150px] bg-background text-[13px]" aria-label="Time">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any time</SelectItem>
            {Object.entries(SINCE).map(([k, v]) => (
              <SelectItem key={k} value={k}>
                {v.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {CHIPS.filter((c) => params.get(c.key)).map((c) => (
          <span key={c.key} className="inline-flex h-8 items-center gap-1 rounded-md border bg-background pr-1 pl-2.5 text-[12.5px]">
            <span className="text-muted-foreground">{c.label}</span>
            <Mono className="max-w-[200px] truncate">{cleanText(params.get(c.key), 80)}</Mono>
            <button type="button" onClick={() => set(c.key, null)} className="grid size-6 place-items-center rounded text-muted-foreground outline-none hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50" aria-label={`Clear ${c.label.toLowerCase()} filter`}>
              <X className="size-3.5" />
            </button>
          </span>
        ))}
        {filtered && (
          <Button
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            onClick={() => {
              setSearch("");
              setParams(new URLSearchParams(), { replace: true });
            }}
          >
            Clear filters
          </Button>
        )}
      </div>

      {q.isError && !q.data ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <TableSkeleton rows={10} />
      ) : rows.length === 0 ? (
        <EmptyState icon={Activity} title={filtered ? "No events match these filters" : "No events yet"} description={filtered ? "Try a wider time range or fewer filters." : "Events appear when something touches a decoy or trips a gateway rule."} />
      ) : (
        <div className={cn("overflow-hidden rounded-xl border bg-card transition-opacity", q.isPlaceholderData && "opacity-60")}>
          <Table className="table-fixed">
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="w-[104px] pl-5">Time</TableHead>
                <TableHead className="w-[170px]">Kind</TableHead>
                <TableHead className="w-[130px]">Source</TableHead>
                <TableHead>Request</TableHead>
                <TableHead className="hidden w-[240px] lg:table-cell">Rule or decoy</TableHead>
                <TableHead className="hidden w-[118px] md:table-cell">Action</TableHead>
                <TableHead className="hidden w-[130px] xl:table-cell">Verdict</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((e) => {
                const rule = isRuleHit(e) ? e.detail : null;
                return (
                  <TableRow
                    key={e.id}
                    tabIndex={0}
                    aria-label={`${e.kind} from ${e.source_ip} at ${formatDateTime(e.time)}. Open details.`}
                    onClick={() => setSelected(e)}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        setSelected(e);
                      }
                    }}
                    className={cn("cursor-pointer outline-none focus-visible:bg-accent", liveIds.has(e.id) && "animate-in fade-in bg-green-500/[0.04]")}
                  >
                    <TableCell className="pl-5">
                      <time dateTime={e.time} title={formatDateTime(e.time)} className="tabular block text-[13px]">
                        {formatTime(e.time)}
                      </time>
                      <span className="block text-[11.5px] text-muted-foreground">{relativeTime(e.time)}</span>
                    </TableCell>
                    <TableCell>
                      <KindBadge kind={e.kind} />
                    </TableCell>
                    <TableCell>
                      <Mono className="block truncate">{e.source_ip}</Mono>
                    </TableCell>
                    <TableCell>
                      <RequestLine e={e} max={140} />
                      <div className="mt-0.5 truncate text-[11.5px] text-muted-foreground" title={cleanText(e.user_agent, 400)}>
                        {cleanText(e.user_agent, 120) || "no user agent"}
                      </div>
                    </TableCell>
                    <TableCell className="hidden text-[13px] lg:table-cell">
                      <EventSubject e={e} />
                    </TableCell>
                    <TableCell className="hidden md:table-cell">{rule ? <ActionBadge action={rule.action} simulated={rule.simulated} /> : <span className="text-muted-foreground">–</span>}</TableCell>
                    <TableCell className="hidden xl:table-cell">{e.label ? <LabelBadge label={e.label} /> : <span className="text-muted-foreground">–</span>}</TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
          <div className="flex items-center justify-between gap-3 border-t px-5 py-3 text-[12.5px] text-muted-foreground">
            <span className="tabular">
              {formatNumber(rows.length)} shown{buffer.length ? `, ${formatNumber(buffer.length)} live` : ""}
            </span>
            {q.hasNextPage ? (
              <Button variant="outline" size="sm" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
                {q.isFetchingNextPage && <Loader2 className="animate-spin" />} Load more
              </Button>
            ) : (
              <span>End of the list</span>
            )}
          </div>
        </div>
      )}

      <EventDrawer event={selected} onOpenChange={(o) => !o && setSelected(null)} />
    </>
  );
}
