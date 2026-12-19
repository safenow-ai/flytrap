import { AlertTriangle, Check, Copy, RotateCw, type LucideIcon } from "lucide-react";
import { useState, type ReactNode } from "react";
import { ApiError } from "@/api/client";
import type { Label, RuleAction, RuleMode, Severity } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { ACTION_HELP, ACTION_TEXT, cleanText, formatDateTime, formatPercent, LABEL_TEXT, relativeTime, SEVERITY_TEXT } from "@/lib/format";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------- layout (as in SafeNow's components/app/bits.tsx)

export function PageHeader({ title, description, actions, eyebrow, className }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode; className?: string }) {
  return (
    <div className={cn("page-head flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between", className)}>
      <div className="min-w-0">
        {eyebrow && <div className="label mb-2">{eyebrow}</div>}
        <h1 className="page-title">{title}</h1>
        {description && <p className="mt-2 max-w-2xl text-[14.5px] leading-relaxed text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2 sm:pt-1">{actions}</div>}
    </div>
  );
}

export function Panel({
  title,
  description,
  actions,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={cn("rounded-xl border bg-card", className)}>
      {(title || actions) && (
        <div className="flex items-start justify-between gap-3 border-b px-5 py-4">
          <div className="min-w-0">
            {title && <h2 className="text-[14.5px] font-semibold tracking-[-0.01em]">{title}</h2>}
            {description && <p className="mt-0.5 text-[13px] text-muted-foreground">{description}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={cn("p-5", bodyClassName)}>{children}</div>
    </section>
  );
}

export function EmptyState({ icon: Icon, title, description, action, className }: { icon: LucideIcon; title: string; description?: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-col items-center justify-center rounded-xl border border-dashed bg-card px-6 py-16 text-center", className)}>
      <div className="mb-3 grid size-10 place-items-center rounded-lg border bg-subtle">
        <Icon className="size-5 text-muted-foreground" strokeWidth={1.8} />
      </div>
      <div className="text-[14px] font-medium">{title}</div>
      {description && <p className="mt-1 max-w-sm text-[13px] leading-relaxed text-muted-foreground">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

/** A failed query: what went wrong, and a way to try again */
export function ErrorState({ error, onRetry, className, compact }: { error: unknown; onRetry?: () => void; className?: string; compact?: boolean }) {
  const status = error instanceof ApiError ? error.status : 0;
  const title = status === 503 ? "Not running" : status === 404 ? "Not found" : status === 0 ? "Cannot reach Flytrap" : "Something went wrong";
  const message = error instanceof Error ? error.message : "Unknown error";
  return (
    <div role="alert" className={cn("flex flex-col items-center justify-center rounded-xl border border-dashed bg-card px-6 text-center", compact ? "py-8" : "py-16", className)}>
      <div className="mb-3 grid size-10 place-items-center rounded-lg border border-red-500/25 bg-red-500/[0.06]">
        <AlertTriangle className="size-5 text-sev-critical" strokeWidth={1.8} />
      </div>
      <div className="text-[14px] font-medium">{title}</div>
      <p className="mt-1 max-w-md text-[13px] leading-relaxed text-muted-foreground">{cleanText(message, 300)}</p>
      {onRetry && (
        <Button variant="outline" size="sm" className="mt-4" onClick={onRetry}>
          <RotateCw /> Try again
        </Button>
      )}
    </div>
  );
}

export function KV({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0", className)}>
      <div className="label mb-1.5">{label}</div>
      <div className="text-[13.5px]">{children}</div>
    </div>
  );
}

/** A big number with its name, as on the SafeNow overview */
export function Stat({ label, value, hint, icon: Icon, tone, className }: { label: string; value: ReactNode; hint?: ReactNode; icon?: LucideIcon; tone?: "critical" | "ok" | "warn"; className?: string }) {
  return (
    <div className={cn("rounded-xl border bg-card p-5", className)}>
      <div className="flex items-center justify-between gap-2">
        <span className="label">{label}</span>
        {Icon && <Icon className={cn("size-4 text-muted-foreground", tone === "critical" && "text-sev-critical", tone === "warn" && "text-warn", tone === "ok" && "text-ok")} strokeWidth={1.8} />}
      </div>
      <div className="tabular mt-3 text-[28px] leading-none font-semibold tracking-[-0.02em]">{value}</div>
      {hint && <div className="mt-2.5 text-[12.5px] text-muted-foreground">{hint}</div>}
    </div>
  );
}

// ---------------------------------------------------------------- untrusted text

/**
 * An attacker-controlled string (path, user agent, header, self-report). Always a text node: React
 * escapes it, and cleanText makes control and bidi characters visible. Never pass it to an HTML sink.
 */
export function Untrusted({ value, className, max, mono = true, title = true }: { value: unknown; className?: string; max?: number; mono?: boolean; title?: boolean }) {
  const text = cleanText(value, max);
  if (!text) return <span className="text-muted-foreground">–</span>;
  return (
    <span className={cn(mono && "font-mono text-[12.5px]", "[overflow-wrap:anywhere]", className)} title={title ? cleanText(value, 2000) : undefined}>
      {text}
    </span>
  );
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span className={cn("font-mono text-[12.5px]", className)} title={title}>
      {children}
    </span>
  );
}

export function CopyButton({ value, label = "Copy", className }: { value: string; label?: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-xs"
      className={cn("text-muted-foreground", className)}
      aria-label={label}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? <Check /> : <Copy />}
    </Button>
  );
}

/** "5 min ago", with the exact time on hover */
export function Ago({ time, className, prefix }: { time: string | null | undefined; className?: string; prefix?: string }) {
  if (!time) return <span className={cn("text-muted-foreground", className)}>never</span>;
  return (
    <time dateTime={time} title={formatDateTime(time)} className={cn("tabular whitespace-nowrap", className)}>
      {prefix}
      {relativeTime(time)}
    </time>
  );
}

// ---------------------------------------------------------------- severity

const SEV_TEXT: Record<Severity, string> = { critical: "text-sev-critical", high: "text-sev-high", medium: "text-sev-medium", low: "text-sev-low", info: "text-sev-info" };
const SEV_BG: Record<Severity, string> = { critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", info: "bg-sev-info" };
const sevKey = (s: string): Severity => (s in SEV_TEXT ? (s as Severity) : "info");

export function SeverityBadge({ severity, className }: { severity: Severity | string; className?: string }) {
  const s = sevKey(severity);
  return (
    <span
      className={cn(
        "inline-flex h-[22px] items-center gap-1.5 rounded-md border px-1.5 text-[11.5px] font-medium whitespace-nowrap",
        "border-[color-mix(in_oklab,currentColor_22%,transparent)] bg-[color-mix(in_oklab,currentColor_8%,transparent)]",
        SEV_TEXT[s],
        className,
      )}
    >
      <span className={cn("size-1.5 rounded-full", SEV_BG[s])} />
      {SEVERITY_TEXT[s]}
    </span>
  );
}

export function SeverityDot({ severity, className }: { severity: Severity | string; className?: string }) {
  return <span className={cn("inline-block size-2 shrink-0 rounded-full", SEV_BG[sevKey(severity)], className)} />;
}

// ---------------------------------------------------------------- pills

export type Tone = "neutral" | "blue" | "green" | "amber" | "red" | "violet" | "orange";

export function Pill({ children, tone, dot, pulse, className, title }: { children: ReactNode; tone: Tone; dot?: boolean; pulse?: boolean; className?: string; title?: string }) {
  const tones: Record<Tone, string> = {
    neutral: "text-muted-foreground bg-foreground/[0.05] border-foreground/[0.08]",
    blue: "text-blue-700 dark:text-blue-300 bg-blue-500/[0.08] border-blue-500/20",
    green: "text-green-700 dark:text-green-300 bg-green-500/[0.08] border-green-500/20",
    amber: "text-amber-700 dark:text-amber-300 bg-amber-500/[0.1] border-amber-500/25",
    orange: "text-orange-700 dark:text-orange-300 bg-orange-500/[0.08] border-orange-500/20",
    red: "text-red-700 dark:text-red-300 bg-red-500/[0.08] border-red-500/20",
    violet: "text-violet-700 dark:text-violet-300 bg-violet-500/[0.08] border-violet-500/20",
  };
  return (
    <span title={title} className={cn("inline-flex h-[22px] items-center gap-1.5 rounded-full border px-2 text-[11.5px] font-medium whitespace-nowrap", tones[tone], className)}>
      {dot && <span className={cn("size-1.5 rounded-full bg-current", pulse && "animate-pulse-dot")} />}
      {children}
    </span>
  );
}

const LABEL_TONE: Record<Label, Tone> = { ai_agent: "red", scanner: "amber", human: "blue", internal_agent: "violet", unknown: "neutral", test: "neutral" };

/** A verdict label, optionally with its confidence. A judgment, never a certainty. */
export function LabelBadge({ label, confidence, className }: { label: Label | "" | string; confidence?: number; className?: string }) {
  const l = (label in LABEL_TONE ? label : "unknown") as Label;
  return (
    <Pill tone={LABEL_TONE[l]} dot className={className}>
      {LABEL_TEXT[l]}
      {confidence !== undefined && <span className="tabular opacity-70">{formatPercent(confidence)}</span>}
    </Pill>
  );
}

const ACTION_TONE: Record<RuleAction, Tone> = { log: "neutral", misdirect: "violet", tarpit: "amber", block: "red", skip: "blue" };

/** A rule action; simulated (log-mode) hits are dashed: nothing was done */
export function ActionBadge({ action, simulated, className }: { action: RuleAction | string; simulated?: boolean; className?: string }) {
  const a = (action in ACTION_TONE ? action : "log") as RuleAction;
  return (
    <Pill tone={simulated ? "neutral" : ACTION_TONE[a]} className={cn(simulated && "border-dashed", className)} title={simulated ? `Simulated: the rule is in log mode, nothing was done. ${ACTION_HELP[a]}.` : ACTION_HELP[a]}>
      {ACTION_TEXT[a]}
      {simulated && <span className="opacity-70">sim</span>}
    </Pill>
  );
}

export function ModeBadge({ mode, className }: { mode: RuleMode; className?: string }) {
  return mode === "enforce" ? (
    <Pill tone="green" dot className={className}>
      Enforce
    </Pill>
  ) : (
    <Pill tone="neutral" dot className={cn("border-dashed", className)}>
      Log only
    </Pill>
  );
}

/** Confidence as a short bar */
export function ConfidenceBar({ value, className }: { value: number; className?: string }) {
  const v = Math.max(0, Math.min(1, value || 0));
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(v * 100)} aria-label="Confidence" className="h-1.5 w-20 overflow-hidden rounded-full bg-muted">
        <div className="h-full rounded-full bg-foreground" style={{ width: `${v * 100}%` }} />
      </div>
      <span className="tabular text-[12.5px] text-muted-foreground">{formatPercent(v)}</span>
    </div>
  );
}

export function HelpTip({ children, content }: { children: ReactNode; content: ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>{children}</TooltipTrigger>
      <TooltipContent className="max-w-xs">{content}</TooltipContent>
    </Tooltip>
  );
}

// ---------------------------------------------------------------- skeletons

export function TableSkeleton({ rows = 8, className }: { rows?: number; className?: string }) {
  return (
    <div role="status" aria-label="Loading" className={cn("overflow-hidden rounded-xl border bg-card", className)}>
      <div className="border-b px-5 py-3.5">
        <Skeleton className="h-4 w-36" />
      </div>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex items-center gap-4 border-b px-5 py-3.5 last:border-b-0">
          <Skeleton className="h-4 w-16 shrink-0" />
          <Skeleton className="h-4 flex-1" />
          <Skeleton className="hidden h-4 w-24 shrink-0 sm:block" />
          <Skeleton className="h-4 w-14 shrink-0" />
        </div>
      ))}
    </div>
  );
}

export function StatsSkeleton({ n = 4 }: { n?: number }) {
  return (
    <div role="status" aria-label="Loading" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: n }, (_, i) => (
        <div key={i} className="rounded-xl border bg-card p-5">
          <Skeleton className="h-3.5 w-24" />
          <Skeleton className="mt-4 h-7 w-20" />
          <Skeleton className="mt-3 h-3 w-full" />
        </div>
      ))}
    </div>
  );
}

export function PanelSkeleton({ className, height = 240 }: { className?: string; height?: number }) {
  return (
    <div role="status" aria-label="Loading" className={cn("rounded-xl border bg-card p-5", className)}>
      <Skeleton className="h-4 w-40" />
      <Skeleton className="mt-5 w-full" style={{ height }} />
    </div>
  );
}
