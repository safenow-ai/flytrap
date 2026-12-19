import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useLiveStream } from "./stream";
import type { StreamMessage } from "./types";

class FakeEventSource {
  static CLOSED = 2;
  static last: FakeEventSource | null = null;
  readyState = 0;
  closed = false;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  listeners = new Map<string, (e: MessageEvent<string>) => void>();
  constructor(public url: string) {
    FakeEventSource.last = this;
  }
  addEventListener(t: string, fn: (e: MessageEvent<string>) => void) {
    this.listeners.set(t, fn);
  }
  removeEventListener(t: string) {
    this.listeners.delete(t);
  }
  close() {
    this.closed = true;
  }
  emit(t: string, data: string) {
    this.listeners.get(t)?.({ data } as MessageEvent<string>);
  }
}

describe("useLiveStream", () => {
  beforeEach(() => vi.stubGlobal("EventSource", FakeEventSource));
  afterEach(() => vi.unstubAllGlobals());

  it("connects only when enabled, parses messages, ignores bad frames and closes on stop", () => {
    const got: StreamMessage[] = [];
    const { result, rerender } = renderHook(({ on }) => useLiveStream(on, (m) => got.push(m), ["event", "rule-hit"]), { initialProps: { on: false } });
    expect(result.current).toBe("off");
    expect(FakeEventSource.last).toBeNull();

    rerender({ on: true });
    const es = FakeEventSource.last!;
    expect(es.url).toBe("/api/v1/stream?types=event%2Crule-hit");
    expect([...es.listeners.keys()]).toEqual(["event", "rule-hit"]);
    expect(result.current).toBe("connecting");
    act(() => es.onopen?.());
    expect(result.current).toBe("live");

    act(() => es.emit("rule-hit", JSON.stringify({ id: 7, kind: "rule-hit" })));
    act(() => es.emit("event", "{not json"));
    expect(got).toEqual([{ type: "rule-hit", data: { id: 7, kind: "rule-hit" } }]);

    rerender({ on: false });
    expect(es.closed).toBe(true);
    expect(result.current).toBe("off");
  });
});
