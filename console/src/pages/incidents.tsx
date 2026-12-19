import { Loader2, Search, Siren } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { useIncidents } from "@/api/queries";
import { LABELS, type Label } from "@/api/types";
import { EmptyState, ErrorState, PageHeader, TableSkeleton } from "@/components/bits";
import { IncidentTable } from "@/components/incident-table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label as FieldLabel } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { formatNumber, LABEL_TEXT } from "@/lib/format";
import { cn } from "@/lib/utils";

const ALL = "__all";

export default function IncidentsPage() {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get("q") ?? "");
  const set = (k: string, v: string | null) =>
    setParams(
      (p) => {
        if (v) p.set(k, v);
        else p.delete(k);
        return p;
      },
      { replace: true },
    );

  useEffect(() => {
    const t = setTimeout(() => {
      const cur = params.get("q") ?? "";
      if (cur !== search.trim())
        setParams(
          (p) => {
            if (search.trim()) p.set("q", search.trim());
            else p.delete("q");
            return p;
          },
          { replace: true },
        );
    }, 300);
    return () => clearTimeout(t);
  }, [search, params, setParams]);

  const filters = useMemo(
    () => ({ q: params.get("q") || undefined, label: (params.get("label") as Label | null) || undefined, include_test: params.get("test") === "1" || undefined }),
    [params],
  );
  const q = useIncidents(filters);
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  const filtered = !!(filters.q || filters.label);

  return (
    <>
      <PageHeader title="Incidents" description="Activity grouped by source. Each verdict is a judgment with its evidence, never a certainty." />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[300px]">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="ID, IP, user agent, self-report…" className="h-8 bg-background pl-8 text-[13px]" aria-label="Search incidents" />
        </div>
        <Select value={params.get("label") || ALL} onValueChange={(v) => set("label", v === ALL ? null : v)}>
          <SelectTrigger size="sm" className="w-[170px] bg-background text-[13px]" aria-label="Verdict">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any verdict</SelectItem>
            {LABELS.filter((l) => l !== "test").map((l) => (
              <SelectItem key={l} value={l}>
                {LABEL_TEXT[l]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <div className="ml-1 flex items-center gap-2">
          <Switch id="include-test" checked={params.get("test") === "1"} onCheckedChange={(c) => set("test", c ? "1" : null)} />
          <FieldLabel htmlFor="include-test" className="text-[13px] font-normal text-muted-foreground">
            Include test alerts
          </FieldLabel>
        </div>
      </div>

      {q.isError && !q.data ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !q.data ? (
        <TableSkeleton rows={10} />
      ) : items.length === 0 ? (
        <EmptyState icon={Siren} title={filtered ? "No incidents match" : "No incidents yet"} description={filtered ? "Try another verdict or search." : "An incident opens when a source touches a decoy or trips a rule."} />
      ) : (
        <div className={cn("overflow-hidden rounded-xl border bg-card transition-opacity", q.isPlaceholderData && "opacity-60")}>
          <IncidentTable items={items} />
          <div className="flex items-center justify-between gap-3 border-t px-5 py-3 text-[12.5px] text-muted-foreground">
            <span className="tabular">{formatNumber(items.length)} shown</span>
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
    </>
  );
}
