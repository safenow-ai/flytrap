import type { Event, RuleHitDetail, SelfReport } from "@/api/types";
import { cleanText } from "./format";

export const isRuleHit = (e: Event): e is Event & { detail: RuleHitDetail & Record<string, unknown> } => e.kind === "rule-hit";

/** Self-report from any event's detail, if it is a non-empty string map */
export function selfReportOf(detail: Record<string, unknown>): SelfReport | null {
  const sr = detail.self_report;
  if (!sr || typeof sr !== "object") return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(sr as Record<string, unknown>)) if (typeof v === "string" && v) out[k] = v;
  return Object.keys(out).length ? out : null;
}

/** Pretty JSON with control and bidi characters made visible, line breaks kept */
export function cleanJSON(v: unknown): string {
  return JSON.stringify(v, null, 2)
    .split("\n")
    .map((l) => cleanText(l, 4000))
    .join("\n");
}
