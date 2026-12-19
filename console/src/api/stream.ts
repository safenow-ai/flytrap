import { useEffect, useRef, useState } from "react";
import { API_BASE } from "./client";
import type { StreamMessage, StreamType } from "./types";

export type StreamStatus = "off" | "connecting" | "live" | "error";

const ALL_TYPES: StreamType[] = ["event", "rule-hit", "incident", "decoys"];

/**
 * Live tail over Server-Sent Events (GET /api/v1/stream). The browser reconnects on its own after a
 * drop; the status says so. Payloads are parsed as JSON and handed on; nothing in them is trusted.
 */
export function useLiveStream(enabled: boolean, onMessage: (m: StreamMessage) => void, types: StreamType[] = ALL_TYPES): StreamStatus {
  const typeKey = types.join(",");
  // Set from the connection's own callbacks; "connecting" again after every teardown
  const [raw, setStatus] = useState<Exclude<StreamStatus, "off">>("connecting");
  const handler = useRef(onMessage);
  useEffect(() => {
    handler.current = onMessage;
  }, [onMessage]);

  useEffect(() => {
    if (!enabled) return;
    if (__MOCK__) {
      let stop: (() => void) | undefined;
      let cancelled = false;
      void import("./mock/server").then((m) => {
        if (cancelled) return;
        setStatus("live");
        const wanted = typeKey.split(",");
        stop = m.mockStream((type, data) => {
          if (wanted.includes(type)) handler.current({ type, data } as StreamMessage);
        });
      });
      return () => {
        cancelled = true;
        stop?.();
        setStatus("connecting");
      };
    }
    if (typeof EventSource === "undefined") return;
    const wanted = typeKey.split(",") as StreamType[];
    const es = new EventSource(`${API_BASE}/stream${typeKey === ALL_TYPES.join(",") ? "" : `?types=${encodeURIComponent(typeKey)}`}`);
    es.onopen = () => setStatus("live");
    es.onerror = () => setStatus(es.readyState === EventSource.CLOSED ? "error" : "connecting");
    const listeners = wanted.map((type) => {
      const fn = (ev: MessageEvent<string>) => {
        try {
          const data: unknown = JSON.parse(ev.data);
          handler.current({ type, data } as StreamMessage);
        } catch {
          /* ignore malformed frames */
        }
      };
      es.addEventListener(type, fn);
      return [type, fn] as const;
    });
    return () => {
      listeners.forEach(([t, fn]) => es.removeEventListener(t, fn));
      es.close();
      setStatus("connecting");
    };
  }, [enabled, typeKey]);

  if (!enabled) return "off";
  if (!__MOCK__ && typeof EventSource === "undefined") return "error";
  return raw;
}
