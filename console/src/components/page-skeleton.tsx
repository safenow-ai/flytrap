import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

/** What a page shows while its code or first data loads */
export function PageSkeleton({ header = true, className }: { header?: boolean; className?: string }) {
  return (
    <div role="status" aria-label="Loading" className={cn("animate-in fade-in duration-300", className)}>
      {header && (
        <div className="page-head">
          <Skeleton className="h-8 w-52" />
          <Skeleton className="mt-2.5 h-4 w-full max-w-md" />
        </div>
      )}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className={cn("rounded-xl border bg-card p-5", i > 1 && "hidden xl:block")}>
            <Skeleton className="h-3.5 w-24" />
            <Skeleton className="mt-4 h-8 w-20" />
            <Skeleton className="mt-4 h-3 w-full" />
          </div>
        ))}
      </div>
      <div className="mt-5 overflow-hidden rounded-xl border bg-card">
        <div className="border-b px-5 py-3.5">
          <Skeleton className="h-4 w-36" />
        </div>
        {[0, 1, 2, 3, 4, 5].map((i) => (
          <div key={i} className="flex items-center gap-4 border-b px-5 py-3.5 last:border-b-0">
            <Skeleton className="h-4 w-16 shrink-0" />
            <Skeleton className="h-4 flex-1" />
            <Skeleton className="hidden h-4 w-24 shrink-0 sm:block" />
            <Skeleton className="h-4 w-14 shrink-0" />
          </div>
        ))}
      </div>
    </div>
  );
}
