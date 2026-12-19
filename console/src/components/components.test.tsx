import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { auth } from "@/api";
import { buildFixtures, HOSTILE } from "@/api/mock/fixtures";
import { createMockFetch } from "@/api/mock/server";
import { applyPatch } from "@/api/queries";
import type { Event, Incident, Rule } from "@/api/types";
import { App } from "@/App";
import { LabelBadge, Untrusted } from "@/components/bits";
import { EventDrawer, SelfReportBlock } from "@/components/events";
import { IncidentTable } from "@/components/incident-table";
import { matchesFilters } from "@/lib/event-filter";
import { Providers } from "@/providers";

const wrap = (ui: React.ReactNode, path = "/") =>
  render(
    <Providers>
      <MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>
    </Providers>,
  );

/** Nothing a visitor sent may become markup */
function expectNoInjectedMarkup(root: HTMLElement) {
  expect(root.querySelector("img")).toBeNull();
  expect(root.querySelector("script")).toBeNull();
  expect(root.querySelector("[onerror]")).toBeNull();
}

const hostileEvent: Event = {
  id: 1,
  incident_id: "inc_1",
  decoy_id: "v-env",
  decoy_type: "breadcrumb",
  kind: "rule-hit",
  protocol: "http",
  source_ip: "203.0.113.7",
  user_agent: HOSTILE,
  method: "GET",
  path: "/.env?<script>alert(1)</script>",
  headers: { "x-client-name": HOSTILE, [`<b onclick=alert(1)>`]: "v" },
  detail: {
    rule: "FT-1001",
    rule_version: 1,
    name: "Decoy path requested",
    source: "managed",
    severity: "medium",
    action: "misdirect",
    simulated: false,
    phase: "request",
    evidence: ["scanner"],
    score: 1,
    note: "<svg onload=alert(1)>",
    self_report: { client: HOSTILE, task: "\u202Egnp.exe" },
  },
  time: "2026-12-19T10:00:00Z",
  label: "ai_agent",
};

describe("attacker-controlled strings render as text", () => {
  it("Untrusted shows the raw string and creates no element", () => {
    const { container } = render(<Untrusted value={HOSTILE} />);
    expect(screen.getByText(HOSTILE)).toBeInTheDocument();
    expectNoInjectedMarkup(container);
    expect(container.innerHTML).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });

  it("the self-report block marks itself unverified and shows bidi tricks", () => {
    const { container } = render(<SelfReportBlock report={{ client: HOSTILE, operator: "\u202Egnp.exe", model: "<script>alert(2)</script>" }} />);
    expect(screen.getByText("Self-reported (unverified)")).toBeInTheDocument();
    expect(screen.getByText(HOSTILE)).toBeInTheDocument();
    expect(screen.getByText("⟨U+202E⟩gnp.exe")).toBeInTheDocument();
    expect(screen.getByText("<script>alert(2)</script>")).toBeInTheDocument();
    expectNoInjectedMarkup(container);
  });

  it("the event drawer shows path, user agent, headers and detail as text", () => {
    wrap(<EventDrawer event={hostileEvent} onOpenChange={() => {}} />);
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("/.env?<script>alert(1)</script>")).toBeInTheDocument();
    expect(within(dialog).getAllByText(HOSTILE).length).toBeGreaterThanOrEqual(3);
    expect(within(dialog).getByText("<b onclick=alert(1)>")).toBeInTheDocument();
    expect(within(dialog).getByText(/<svg onload=alert\(1\)>/)).toBeInTheDocument();
    expectNoInjectedMarkup(dialog);
    expect(dialog.querySelector("b, svg[onload]")).toBeNull();
  });

  it("the incident table shows a hostile self-reported client as text", () => {
    const inc: Incident = buildFixtures(Date.parse("2026-12-19T12:00:00Z")).incidents.find((i) => i.user_agent === HOSTILE)!;
    const { container } = wrap(<IncidentTable items={[inc]} />);
    expect(screen.getByText(HOSTILE)).toBeInTheDocument();
    expect(screen.getByText("unverified")).toBeInTheDocument();
    expectNoInjectedMarkup(container);
  });
});

describe("small components and helpers", () => {
  it("labels verdicts with confidence", () => {
    render(<LabelBadge label="ai_agent" confidence={0.86} />);
    expect(screen.getByText("AI agent")).toBeInTheDocument();
    expect(screen.getByText("86%")).toBeInTheDocument();
  });

  it("predicts a rule after a patch, and clears overrides with null", () => {
    const r: Rule = buildFixtures().rules.find((x) => x.id === "FT-1203")!;
    const a = applyPatch(r, { mode: "log" }, "enforce");
    expect(a.mode).toBe("log");
    expect(a.override).toEqual({ enabled: null, action: null, mode: "log" });
    const b = applyPatch(a, { mode: null }, "enforce");
    expect(b.override).toBeNull();
    expect(b.mode).toBe(r.default_mode);
    expect(applyPatch(r, { mode: "enforce" }, "log").mode).toBe("log");
    expect(applyPatch(r, { enabled: false }, "enforce").enabled).toBe(false);
  });

  it("filters live events like the server does", () => {
    expect(matchesFilters(hostileEvent, {})).toBe(true);
    expect(matchesFilters(hostileEvent, { kind: "rule-hit,virtual-decoy" })).toBe(true);
    expect(matchesFilters(hostileEvent, { kind: "probe" })).toBe(false);
    expect(matchesFilters(hostileEvent, { rule: "FT-1001", label: "ai_agent" })).toBe(true);
    expect(matchesFilters(hostileEvent, { rule: "FT-9999" })).toBe(false);
    expect(matchesFilters(hostileEvent, { q: "ONERROR" })).toBe(true);
    expect(matchesFilters(hostileEvent, { from: "2026-12-19T11:00:00Z" })).toBe(false);
  });
});

describe("the app", () => {
  beforeEach(() => {
    sessionStorage.clear();
    auth.set("checking");
    vi.stubGlobal("fetch", createMockFetch({ latency: 0, storage: null }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it("asks for the admin token, rejects a wrong one, then opens the overview", { timeout: 20000 }, async () => {
    const user = userEvent.setup();
    wrap(<App />);
    const input = await screen.findByLabelText("Admin token");
    await user.type(input, "bad");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("That token is not valid.")).toBeInTheDocument();
    await user.clear(input);
    await user.type(input, "good-token");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    // The page is a lazy chunk: the first, cold transform can take a while
    expect(await screen.findByRole("heading", { name: "Overview" }, { timeout: 8000 })).toBeInTheDocument();
    expect(await screen.findByText("Attack timeline", {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Main" })).toBeInTheDocument();
  });
});
