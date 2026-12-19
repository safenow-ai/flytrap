import { BellRing, CheckCircle2, Loader2, Send, XCircle } from "lucide-react";
import { Link } from "react-router";
import { toast } from "sonner";
import { useSettings, useTestAlert } from "@/api/queries";
import type { AlertChannelStatus, TestAlertResult } from "@/api/types";
import { Ago, EmptyState, ErrorState, KV, Mono, PageHeader, Panel, PanelSkeleton, Pill } from "@/components/bits";
import { Button } from "@/components/ui/button";
import { cleanText, formatDuration, formatMs } from "@/lib/format";

const CHANNEL_TEXT: Record<string, string> = { slack: "Slack", discord: "Discord", webhook: "Webhook", email: "Email" };

function channelState(c: AlertChannelStatus) {
  const okAt = c.last_ok ? Date.parse(c.last_ok) : 0;
  const errAt = c.last_error_at ? Date.parse(c.last_error_at) : 0;
  if (!okAt && !errAt) return { tone: "neutral" as const, text: "Not used yet" };
  if (errAt > okAt) return { tone: "red" as const, text: "Last delivery failed" };
  return { tone: "green" as const, text: "Delivering" };
}

function TestResults({ result }: { result: TestAlertResult }) {
  return (
    <div className="mt-4 rounded-lg border bg-subtle p-4" aria-live="polite">
      <div className="text-[13px] font-medium">
        Test incident{" "}
        <Link to={`/incidents/${encodeURIComponent(result.incident_id)}`} className="font-mono text-[12.5px] underline-offset-4 hover:underline">
          {cleanText(result.incident_id, 80)}
        </Link>
      </div>
      {result.channels.length ? (
        <ul className="mt-2.5 space-y-1.5 text-[13px]">
          {result.channels.map((c) => (
            <li key={c.name} className="flex items-start gap-2">
              {c.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-sev-critical" />}
              <span className="font-medium">{CHANNEL_TEXT[c.name] ?? cleanText(c.name, 40)}</span>
              <span className="min-w-0 flex-1 text-muted-foreground">{c.ok ? "Delivered" : cleanText(c.error || "Failed", 300)}</span>
              <span className="tabular text-[12px] text-muted-foreground">{formatMs(c.ms)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-[13px] text-muted-foreground">Recorded, but no alert channel is configured to send it to.</p>
      )}
    </div>
  );
}

export default function SettingsPage() {
  const q = useSettings();
  const test = useTestAlert();
  const d = q.data;
  const header = <PageHeader title="Settings" description="Alert channels and how this Flytrap is set up. Change them in config.yaml; secrets are never shown here." />;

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
        <div className="grid gap-5 lg:grid-cols-2">
          <PanelSkeleton height={180} />
          <PanelSkeleton height={180} />
        </div>
      </>
    );

  const sendTest = () =>
    test.mutate(undefined, {
      onSuccess: (r) => {
        const failed = r.channels.filter((c) => !c.ok).length;
        if (failed) toast.error(`Test alert: ${failed} of ${r.channels.length} channels failed.`);
        else toast.success("Test alert sent.");
      },
      onError: (e) => toast.error(e instanceof Error ? e.message : "The test alert failed."),
    });

  return (
    <>
      {header}
      <div className="grid gap-5 lg:grid-cols-5 lg:items-start">
        <Panel
          title="Alert channels"
          description="Where incidents are sent."
          className="lg:col-span-3"
          actions={
            <Button size="sm" variant="outline" onClick={sendTest} disabled={test.isPending}>
              {test.isPending ? <Loader2 className="animate-spin" /> : <Send />} Send test alert
            </Button>
          }
        >
          {d.alerts.length ? (
            <ul className="divide-y rounded-lg border">
              {d.alerts.map((c) => {
                const s = channelState(c);
                return (
                  <li key={c.name} className="flex flex-wrap items-start gap-x-4 gap-y-1.5 px-4 py-3">
                    <div className="min-w-[120px]">
                      <div className="text-[13.5px] font-medium">{CHANNEL_TEXT[c.name] ?? cleanText(c.name, 40)}</div>
                      <Pill tone={s.tone} dot className="mt-1.5">
                        {s.text}
                      </Pill>
                    </div>
                    <div className="min-w-0 flex-1 text-[12.5px]">
                      <div>
                        <span className="text-muted-foreground">Last delivered </span>
                        <Ago time={c.last_ok} />
                      </div>
                      {c.last_error && (
                        <div className="mt-1 text-sev-critical">
                          <Ago time={c.last_error_at} className="text-muted-foreground" />: {cleanText(c.last_error, 300)}
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : (
            <EmptyState
              icon={BellRing}
              title="No alert channels"
              description={
                <>
                  Add Slack, Discord, a webhook or email under <code className="font-mono text-[12px] text-foreground">alerts:</code> in config.yaml. Incidents still show up here without them.
                </>
              }
              className="border-0 py-10"
            />
          )}
          {test.data && <TestResults result={test.data} />}
        </Panel>

        <Panel title="This Flytrap" className="lg:col-span-2">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-4">
            <KV label="Version">
              <Mono className="text-[13.5px]">{cleanText(d.version, 40)}</Mono>
            </KV>
            <KV label="Running for">{formatDuration(d.uptime_s)}</KV>
            <KV label="Trap public URL" className="col-span-2">
              <Mono className="break-all">{cleanText(d.trap.public_url, 200) || "–"}</Mono>
            </KV>
            <KV label="Trap listens on">
              <Mono>{cleanText(d.trap.listen, 60)}</Mono>
            </KV>
            <KV label="Console listens on">
              <Mono>{cleanText(d.admin.listen, 60)}</Mono>
            </KV>
            <KV label="Postgres decoy" className="col-span-2">
              {d.trap.postgres.enabled ? (
                <span>
                  <Mono>{cleanText(d.trap.postgres.listen, 60)}</Mono>
                  {d.trap.postgres.public && (
                    <span className="text-muted-foreground">
                      {" "}
                      as <Mono>{cleanText(d.trap.postgres.public, 100)}</Mono>
                    </span>
                  )}
                </span>
              ) : (
                <span className="text-muted-foreground">Off</span>
              )}
            </KV>
            <KV label="Keeps data for">{d.retention_days ? `${d.retention_days} days` : "Forever"}</KV>
            <KV label="Gateway">{d.gateway.configured ? "Configured" : <span className="text-muted-foreground">Not configured</span>}</KV>
            <KV label="Rules">
              {!d.rules.loaded ? (
                <span className="text-muted-foreground">Not loaded</span>
              ) : d.rules.mode === "log" ? (
                <Pill tone="amber">All log-only</Pill>
              ) : (
                "Enforcing"
              )}
            </KV>
          </dl>
        </Panel>
      </div>
    </>
  );
}
