import type { Event, EventQuery } from "@/api/types";

/** Whether a live event belongs in the current filtered view (the server applies the same filters to the list) */
export function matchesFilters(e: Event, f: EventQuery): boolean {
  if (f.kind && !f.kind.split(",").includes(e.kind)) return false;
  if (f.label && e.label !== f.label) return false;
  if (f.rule && (e.kind !== "rule-hit" || e.detail.rule !== f.rule)) return false;
  if (f.decoy && e.decoy_id !== f.decoy) return false;
  if (f.source && e.source_ip !== f.source) return false;
  if (f.incident && e.incident_id !== f.incident) return false;
  if (f.from && e.time < f.from) return false;
  if (f.q) {
    const q = f.q.toLowerCase();
    const hay = [e.path, e.user_agent, e.source_ip, e.kind, e.decoy_id, JSON.stringify(e.detail)].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}
