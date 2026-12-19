import { AlertTriangle, BadgeCheck, ChevronRight, CircleSlash, History, ListChecks, Loader2, RefreshCw, RotateCcw, Search, ShieldAlert, Undo2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { toast } from "sonner";
import { useFeedAction, usePatchRule, useRules } from "@/api/queries";
import { RULE_ACTIONS, SEVERITIES, type FeedStatus, type Rule, type RuleAction, type RuleMode, type RulePatch, type Severity } from "@/api/types";
import { Ago, EmptyState, ErrorState, HelpTip, KV, Mono, PageHeader, Panel, PanelSkeleton, Pill, SeverityBadge, TableSkeleton } from "@/components/bits";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ACTION_HELP, ACTION_TEXT, cleanText, formatDate, formatDateTime, formatNumber, SEVERITY_TEXT } from "@/lib/format";
import { cn } from "@/lib/utils";

const ALL = "__all";

function FeedCard({ feed }: { feed: FeedStatus }) {
  const action = useFeedAction();
  const [confirm, setConfirm] = useState(false);
  // History is newest first: an older installed version to go back to
  const canRollback = feed.history.slice(feed.history.findIndex((h) => h.current) + 1).some((h) => h.installed_at);

  const run = (what: "update" | "rollback") =>
    action.mutate(what, {
      onSuccess: (f) =>
        toast.success(what === "update" ? (f.version === feed.version ? "Rules are up to date." : `Updated to ${f.version}.`) : `Rolled back to ${f.version}. Automatic updates are pinned to it.`),
      onError: (e) => toast.error(e instanceof Error ? e.message : "The feed action failed."),
    });

  return (
    <Panel
      title="Managed rules feed"
      description="Signed rule bundles from safenow-ai/flytrap-rules. New rules arrive in log mode."
      actions={
        <>
          <Button variant="outline" size="sm" onClick={() => setConfirm(true)} disabled={action.isPending || !canRollback}>
            <RotateCcw /> Roll back
          </Button>
          <Button size="sm" onClick={() => run("update")} disabled={action.isPending}>
            {action.isPending && action.variables === "update" ? <Loader2 className="animate-spin" /> : <RefreshCw />} Check for updates
          </Button>
        </>
      }
    >
      <div className="grid gap-x-6 gap-y-5 sm:grid-cols-2 lg:grid-cols-4">
        <KV label="Version">
          <Mono className="text-[13.5px] font-medium">{cleanText(feed.version, 40)}</Mono>
          {feed.released_at && <div className="mt-0.5 text-[12px] text-muted-foreground">Released {formatDate(feed.released_at)}</div>}
        </KV>
        <KV label="Signature">
          {feed.signature === "ok" ? (
            <Pill tone="green" dot>
              <BadgeCheck className="size-3.5" /> Verified
            </Pill>
          ) : feed.signature === "unsigned" ? (
            <Pill tone="amber" dot title="Loaded from a local directory, not from the signed feed">
              Unsigned (local)
            </Pill>
          ) : (
            <Pill tone="red" dot>
              {cleanText(feed.signature, 30)}
            </Pill>
          )}
          <div className="mt-1 text-[12px] text-muted-foreground">{feed.source === "embedded" ? "Bundle built into this binary" : "From the feed"}</div>
        </KV>
        <KV label="Automatic updates">
          {feed.pinned ? (
            <Pill tone="amber">Pinned to {cleanText(feed.pinned, 40)}</Pill>
          ) : feed.auto_update ? (
            <span>On, daily</span>
          ) : (
            <span className="text-muted-foreground">Off</span>
          )}
          {feed.next_check && !feed.pinned && feed.auto_update && <div className="mt-0.5 text-[12px] text-muted-foreground">Next check <Ago time={feed.next_check} /></div>}
        </KV>
        <KV label="Last check">
          <Ago time={feed.last_check} />
          {feed.last_error ? (
            <div className="mt-1 flex items-start gap-1 text-[12px] text-sev-critical">
              <AlertTriangle className="mt-px size-3.5 shrink-0" /> {cleanText(feed.last_error, 200)}
            </div>
          ) : (
            feed.last_check && <div className="mt-0.5 text-[12px] text-muted-foreground">No errors</div>
          )}
        </KV>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <div>
          <div className="label mb-2">What changed in {cleanText(feed.version, 40)}</div>
          {feed.changelog ? <p className="prose-plain rounded-lg border bg-subtle px-3.5 py-3 text-[13px] leading-relaxed">{cleanTextLines(feed.changelog)}</p> : <p className="text-[13px] text-muted-foreground">No changelog for this version.</p>}
        </div>
        <div>
          <div className="label mb-2 flex items-center gap-1.5">
            <History className="size-3.5" /> Installed versions
          </div>
          {feed.history.length ? (
            <ol className="divide-y rounded-lg border text-[13px]">
              {feed.history.map((h) => (
                <li key={h.version} className="flex items-center gap-3 px-3.5 py-2">
                  <Mono className={cn(h.current && "font-medium")}>{cleanText(h.version, 40)}</Mono>
                  {h.current && <Pill tone="green">Current</Pill>}
                  <span className="ml-auto text-[12px] text-muted-foreground" title={h.installed_at ? formatDateTime(h.installed_at) : undefined}>
                    {h.installed_at ? `Installed ${formatDate(h.installed_at)}` : "Not installed"}
                  </span>
                </li>
              ))}
            </ol>
          ) : (
            <p className="text-[13px] text-muted-foreground">No history yet.</p>
          )}
        </div>
      </div>

      <AlertDialog open={confirm} onOpenChange={setConfirm}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Roll back the managed rules?</AlertDialogTitle>
            <AlertDialogDescription>Flytrap goes back to the previous installed version and pins it, so automatic updates stop until you check for updates again. Your overrides stay.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => run("rollback")}>Roll back</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Panel>
  );
}

/** Changelog text: each line cleaned, line breaks kept (rendered with pre-wrap) */
function cleanTextLines(s: string) {
  return s
    .split("\n")
    .map((l) => cleanText(l, 400))
    .join("\n");
}

function RuleRow({ rule, globalLog }: { rule: Rule; globalLog: boolean }) {
  const patch = usePatchRule();
  const [open, setOpen] = useState(false);
  const send = (p: RulePatch, what: string) =>
    patch.mutate(
      { id: rule.id, patch: p },
      {
        onSuccess: () => toast.success(`${rule.id}: ${what}.`),
        onError: (e) => toast.error(`${rule.id}: ${e instanceof Error ? e.message : "the change was not saved"}`),
      },
    );
  const o = rule.override;
  const overridden = !!o && (o.enabled !== null || o.action !== null || o.mode !== null);
  const detailsId = `rule-${rule.id}-details`;

  return (
    <>
      <TableRow className={cn(!rule.enabled && "text-muted-foreground", open && "border-b-0")}>
        <TableCell className="pl-5">
          <Switch checked={rule.enabled} onCheckedChange={(c) => send({ enabled: c }, c ? "enabled" : "disabled")} aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.id} ${rule.name}`} />
        </TableCell>
        <TableCell className="max-w-[460px] min-w-[260px]">
          <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} aria-controls={detailsId} className="group flex flex-wrap items-center gap-x-2 gap-y-1 rounded text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50">
            <ChevronRight className={cn("size-3.5 text-muted-foreground transition-transform", open && "rotate-90")} />
            <Mono className="text-muted-foreground">{rule.id}</Mono>
            <span className={cn("font-medium group-hover:underline group-hover:underline-offset-4", !rule.enabled && "line-through decoration-foreground/30")}>{rule.name}</span>
            <span className="text-[11.5px] text-muted-foreground">v{rule.version}</span>
          </button>
          <p className="mt-0.5 line-clamp-2 pl-5.5 text-[12.5px] text-muted-foreground">{rule.description}</p>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5 pl-5.5 text-[11.5px] text-muted-foreground">
            <span>{rule.phase === "session" ? "Per session" : "Per request"}</span>
            {rule.tags.map((t) => (
              <span key={t} className="rounded border px-1.5 leading-[18px]">
                {t}
              </span>
            ))}
            {overridden && (
              <HelpTip
                content={
                  <>
                    The rule file says {ACTION_TEXT[rule.default_action].toLowerCase()}, {rule.default_mode === "log" ? "log only" : "enforce"}. Overridden in config.yaml or here; changes made here win.
                  </>
                }
              >
                <span tabIndex={0} className="rounded border border-dashed border-amber-500/40 px-1.5 leading-[18px] text-amber-700 outline-none focus-visible:ring-2 focus-visible:ring-ring/50 dark:text-amber-300">
                  Overridden
                </span>
              </HelpTip>
            )}
            {rule.eval_errors > 0 && (
              <HelpTip content="Evaluations of this rule that errored since the rules were loaded. Each one failed open: the request went to the app.">
                <span tabIndex={0} className="rounded border border-red-500/30 px-1.5 leading-[18px] text-red-700 outline-none focus-visible:ring-2 focus-visible:ring-ring/50 dark:text-red-300">
                  {formatNumber(rule.eval_errors)} eval errors
                </span>
              </HelpTip>
            )}
          </div>
        </TableCell>
        <TableCell className="hidden md:table-cell">
          <SeverityBadge severity={rule.severity} />
        </TableCell>
        <TableCell>
          <Select value={rule.action} onValueChange={(v) => send({ action: v as RuleAction }, `action set to ${ACTION_TEXT[v as RuleAction].toLowerCase()}`)} disabled={!rule.enabled}>
            <SelectTrigger size="sm" className="w-[124px] bg-background text-[13px]" aria-label={`Action for ${rule.id}`}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {RULE_ACTIONS.map((a) => (
                <SelectItem key={a} value={a} title={ACTION_HELP[a]}>
                  {ACTION_TEXT[a]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </TableCell>
        <TableCell>
          <Select value={rule.mode} onValueChange={(v) => send({ mode: v as RuleMode }, v === "enforce" ? "now enforced" : "now in log mode")} disabled={!rule.enabled || globalLog}>
            <SelectTrigger size="sm" className="w-[112px] bg-background text-[13px]" aria-label={`Mode for ${rule.id}`} title={globalLog ? "rules.mode: log makes every rule log-only" : undefined}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="log">Log only</SelectItem>
              <SelectItem value="enforce">Enforce</SelectItem>
            </SelectContent>
          </Select>
        </TableCell>
        <TableCell className="tabular text-right">
          {rule.hits_24h ? (
            <Link to={`/events?rule=${encodeURIComponent(rule.id)}&since=24h`} className="underline-offset-4 hover:underline">
              {formatNumber(rule.hits_24h)}
            </Link>
          ) : (
            <span className="text-muted-foreground">0</span>
          )}
        </TableCell>
        <TableCell className="w-10 pr-4">
          {overridden && (
            <HelpTip content="Reset to the rule file's settings">
              <Button variant="ghost" size="icon-xs" aria-label={`Reset ${rule.id} to its defaults`} onClick={() => send({ enabled: null, action: null, mode: null }, "reset to defaults")}>
                <Undo2 />
              </Button>
            </HelpTip>
          )}
        </TableCell>
      </TableRow>
      {open && (
        <TableRow id={detailsId} className="hover:bg-transparent">
          <TableCell colSpan={7} className="px-5 pt-0 pb-4">
            <div className="grid gap-4 rounded-lg border bg-subtle p-4 pl-[3.25rem] text-[13px] md:grid-cols-[1fr_220px]">
              <div className="min-w-0">
                <div className="label mb-1.5">Expression (CEL)</div>
                <pre className="overflow-x-auto rounded-md border bg-background px-3 py-2 font-mono text-[12px] leading-relaxed whitespace-pre-wrap">{rule.expression || "–"}</pre>
              </div>
              <dl className="grid content-start gap-3">
                <KV label="Rule file default">
                  {ACTION_TEXT[rule.default_action]}, {rule.default_mode === "log" ? "log only" : "enforce"}
                </KV>
                <KV label="Evidence for">
                  {rule.evidence.length ? rule.evidence.map((e) => cleanText(e, 40).replace(/_/g, " ")).join(", ") : "–"}
                  <span className="text-muted-foreground"> · score {rule.score}</span>
                </KV>
                <KV label="Source">{rule.source === "managed" ? "Managed feed" : "Custom (rules/custom)"}</KV>
              </dl>
            </div>
          </TableCell>
        </TableRow>
      )}
    </>
  );
}

export default function RulesPage() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "custom" ? "custom" : "managed";
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [severity, setSeverity] = useState<Severity | "">("");
  const q = useRules();
  const d = q.data;

  const counts = useMemo(() => ({ managed: d?.items.filter((r) => r.source === "managed").length ?? 0, custom: d?.items.filter((r) => r.source === "custom").length ?? 0 }), [d]);
  const rules = useMemo(() => {
    const s = search.trim().toLowerCase();
    return (d?.items ?? [])
      .filter((r) => r.source === tab)
      .filter((r) => !severity || r.severity === severity)
      .filter((r) => !s || [r.id, r.name, r.description, ...r.tags].some((x) => x.toLowerCase().includes(s)));
  }, [d, tab, search, severity]);
  const setTab = (t: string) =>
    setParams(
      (p) => {
        if (t === "managed") p.delete("tab");
        else p.set("tab", t);
        return p;
      },
      { replace: true },
    );
  const globalLog = d?.global_mode === "log";

  return (
    <>
      <PageHeader title="Rules" description="What the gateway looks for and what it does. Only rules in enforce mode act; log-mode hits are recorded as simulated." />
      <div role="tablist" aria-label="Rule sources" className="page-tabs">
        {(["managed", "custom"] as const).map((t) => (
          <button
            key={t}
            type="button"
            role="tab"
            id={`tab-${t}`}
            aria-selected={tab === t}
            aria-controls="rules-panel"
            data-active={tab === t}
            className="page-tab"
            onClick={() => setTab(t)}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
                const next = t === "managed" ? "custom" : "managed";
                setTab(next);
                document.getElementById(`tab-${next}`)?.focus();
              }
            }}
            tabIndex={tab === t ? 0 : -1}
          >
            {t === "managed" ? "Managed" : "Custom"}
            {d && <span className="page-tab-count">{counts[t]}</span>}
          </button>
        ))}
      </div>

      <div id="rules-panel" role="tabpanel" aria-labelledby={`tab-${tab}`}>
        {globalLog && (
          <div className="mb-5 flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/[0.06] px-3.5 py-2.5 text-[13px]">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-warn" />
            <span>
              <span className="font-medium">Every rule is log-only.</span> <span className="text-muted-foreground">The config sets <code className="font-mono text-[12px]">rules.mode: log</code>, so no rule acts on traffic until it is set to enforce.</span>
            </span>
          </div>
        )}

        {q.isError && !d ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : !d ? (
          <div className="space-y-5">
            {tab === "managed" && <PanelSkeleton height={140} />}
            <TableSkeleton rows={8} />
          </div>
        ) : !d.loaded ? (
          <EmptyState icon={CircleSlash} title="The rules engine is not running" description="Rules run inside the gateway. Start one with flytrap gateway, or add a gateway section to the config." />
        ) : (
          <div className="space-y-5">
            {tab === "managed" && (d.feed ? <FeedCard feed={d.feed} /> : <ErrorState compact error={new Error("The feed client is not running, so managed rules do not update.")} />)}

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-[280px]">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="ID, name, tag…" className="h-8 bg-background pl-8 text-[13px]" aria-label="Search rules" />
              </div>
              <Select value={severity || ALL} onValueChange={(v) => setSeverity(v === ALL ? "" : (v as Severity))}>
                <SelectTrigger size="sm" className="w-[150px] bg-background text-[13px]" aria-label="Severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>Any severity</SelectItem>
                  {SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {SEVERITY_TEXT[s]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            {rules.length === 0 ? (
              <EmptyState
                icon={ListChecks}
                title={counts[tab] ? "No rules match" : tab === "custom" ? "No custom rules" : "No managed rules"}
                description={
                  counts[tab] ? (
                    "Try another search or severity."
                  ) : tab === "custom" ? (
                    <>
                      Add YAML files under <code className="font-mono text-[12px] text-foreground">rules/custom/</code>. Custom rule IDs start with <code className="font-mono text-[12px] text-foreground">C-</code>.
                    </>
                  ) : (
                    "The bundle has no rules. Check for updates."
                  )
                }
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border bg-card">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-14 pl-5">On</TableHead>
                      <TableHead>Rule</TableHead>
                      <TableHead className="hidden md:table-cell">Severity</TableHead>
                      <TableHead>
                        <HelpTip
                          content={
                            <ul className="space-y-1">
                              {RULE_ACTIONS.map((a) => (
                                <li key={a}>
                                  <span className="font-medium">{ACTION_TEXT[a]}</span>: {ACTION_HELP[a].toLowerCase()}
                                </li>
                              ))}
                            </ul>
                          }
                        >
                          <span tabIndex={0} className="cursor-help underline decoration-dotted underline-offset-4 outline-none focus-visible:ring-2 focus-visible:ring-ring/50">
                            Action
                          </span>
                        </HelpTip>
                      </TableHead>
                      <TableHead>Mode</TableHead>
                      <TableHead className="text-right">Hits, 24 h</TableHead>
                      <TableHead className="w-10 pr-4">
                        <span className="sr-only">Reset</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((r) => (
                      <RuleRow key={r.id} rule={r} globalLog={globalLog} />
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </div>
        )}
      </div>
    </>
  );
}
