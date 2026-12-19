import type { Decoy, GatewayStatus } from "@/api/types";
import type { Tone } from "@/components/bits";

const DAY = 86400e3;

export type DecoyHealth = { tone: Tone; text: string; detail: string };

/**
 * Health of a decoy from what the console knows: removed decoys stay armed; gateway decoys need a
 * live gateway; a recent touch means it is doing its job.
 */
export function decoyHealth(d: Decoy, gw: GatewayStatus | undefined, now = Date.now()): DecoyHealth {
  if (d.status === "removed") return { tone: "neutral", text: "Removed, still armed", detail: "Taken out of its location; any use of it still trips an alert." };
  if (d.source === "gateway" && gw) {
    const live = gw.configured && gw.instances.some((i) => !i.stale);
    if (!live) return { tone: "amber", text: "No gateway", detail: "Gateway decoys are only served while a gateway reports in." };
  }
  if (d.last_touched && now - Date.parse(d.last_touched) < DAY) return { tone: "red", text: "Touched today", detail: "Something used this decoy in the last 24 hours." };
  return { tone: "green", text: "Armed", detail: "In place and waiting." };
}
