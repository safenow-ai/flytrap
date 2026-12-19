import { describe, expect, it } from "vitest";
import { cleanText, evidenceText, formatDuration, formatMs, formatNumber, formatPercent, incidentDuration, kindText, labelText, relativeTime, truncateMiddle } from "./format";

describe("numbers", () => {
  it("formats counts, compact only for big numbers", () => {
    expect(formatNumber(1234)).toBe("1,234");
    expect(formatNumber(9999, { compact: true })).toBe("9,999");
    expect(formatNumber(4_381_204, { compact: true })).toBe("4.4M");
    expect(formatNumber(undefined)).toBe("–");
    expect(formatNumber(NaN)).toBe("–");
  });
  it("formats percentages and milliseconds", () => {
    expect(formatPercent(0.8123)).toBe("81%");
    expect(formatPercent(null)).toBe("–");
    expect(formatMs(0.08)).toBe("0.08 ms");
    expect(formatMs(4.25)).toBe("4.3 ms");
    expect(formatMs(18.2)).toBe("18 ms");
    expect(formatMs(1830)).toBe("1.83 s");
  });
  it("formats durations", () => {
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
    expect(formatDuration(120)).toBe("2m");
    expect(formatDuration(7260)).toBe("2h 1m");
    expect(formatDuration(90000)).toBe("1d 1h");
    expect(formatDuration(-1)).toBe("–");
    expect(incidentDuration({ first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-19T10:09:30Z" })).toBe("9m 30s");
  });
});

describe("relativeTime", () => {
  const now = Date.parse("2026-12-19T12:00:00Z");
  it("says how long ago, or how long until", () => {
    expect(relativeTime("2026-12-19T11:59:50Z", now)).toBe("just now");
    expect(relativeTime("2026-12-19T11:55:00Z", now)).toBe("5 min ago");
    expect(relativeTime("2026-12-19T09:00:00Z", now)).toBe("3 h ago");
    expect(relativeTime("2026-12-17T12:00:00Z", now)).toBe("2 d ago");
    expect(relativeTime("2026-12-19T16:00:00Z", now)).toBe("in 4 h");
    expect(relativeTime(null, now)).toBe("never");
    expect(relativeTime("not a date", now)).toBe("never");
  });
});

describe("cleanText", () => {
  it("leaves ordinary text alone", () => {
    expect(cleanText("GET /.env")).toBe("GET /.env");
    expect(cleanText("<img src=x onerror=alert(1)>")).toBe("<img src=x onerror=alert(1)>");
  });
  it("makes bidi overrides, zero-width and control characters visible", () => {
    expect(cleanText("\u202Egnp.exe")).toBe("⟨U+202E⟩gnp.exe");
    expect(cleanText("a\u200Bb")).toBe("a⟨U+200B⟩b");
    expect(cleanText("a\u0007b")).toBe("a⟨U+0007⟩b");
  });
  it("puts everything on one line and caps the length", () => {
    expect(cleanText("a\r\n\tb")).toBe("a b");
    expect(cleanText("x".repeat(20), 5)).toBe("xxxxx…");
    expect(cleanText(null)).toBe("");
    expect(cleanText({ a: 1 })).toBe('{"a":1}');
  });
});

describe("labels", () => {
  it("words verdict labels and event kinds", () => {
    expect(labelText("ai_agent")).toBe("AI agent");
    expect(labelText("")).toBe("Unknown");
    expect(labelText("nonsense")).toBe("Unknown");
    expect(kindText("rule-hit")).toBe("Rule hit");
    expect(kindText("virtual-decoy")).toBe("Gateway decoy served");
    expect(kindText("mcp-whatever")).toBe("MCP whatever");
  });
  it("words evidence codes and keeps their values apart", () => {
    expect(evidenceText("tripwire_followed")).toEqual({ text: "Followed an instruction only a machine would act on" });
    expect(evidenceText("fan_out:4")).toEqual({ text: "Touched many decoys", value: "4" });
    expect(evidenceText("rule:FT-1201", { "FT-1201": "Probe for .env files" })).toEqual({ text: "Rule: Probe for .env files", value: "FT-1201" });
    expect(evidenceText("rule:C-x")).toEqual({ text: "Rule", value: "C-x" });
    expect(evidenceText("client:agent_ua:claude")).toEqual({ text: "Agent framework user agent", value: "claude" });
    expect(evidenceText("brand_new_signal")).toEqual({ text: "brand new signal" });
  });
  it("shortens the middle of long strings", () => {
    expect(truncateMiddle("abcdefghij", 5)).toBe("ab…ij");
    expect(truncateMiddle("short", 10)).toBe("short");
  });
});
