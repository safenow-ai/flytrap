import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./index";
import type { DecoyQuery, EventQuery, FeedStatus, IncidentQuery, Range, Rule, RulePatch, RulesResponse } from "./types";

export const keys = {
  overview: (range: Range) => ["overview", range] as const,
  events: (q: EventQuery) => ["events", q] as const,
  incidents: (q: IncidentQuery) => ["incidents", q] as const,
  incident: (id: string) => ["incident", id] as const,
  decoys: (q: DecoyQuery) => ["decoys", q] as const,
  rules: ["rules"] as const,
  gateway: ["gateway"] as const,
  settings: ["settings"] as const,
};

const PAGE = 50;

/** The rule as it will look once the server applies the patch (null clears an override) */
export function applyPatch(r: Rule, patch: RulePatch, globalMode: RulesResponse["global_mode"]): Rule {
  const o = { ...(r.override ?? { enabled: null, action: null, mode: null }) };
  if (patch.enabled !== undefined) o.enabled = patch.enabled;
  if (patch.action !== undefined) o.action = patch.action;
  if (patch.mode !== undefined) o.mode = patch.mode;
  const empty = o.enabled === null && o.action === null && o.mode === null;
  return {
    ...r,
    // Rule files have no "enabled: false" default: a cleared enabled override means enabled
    enabled: patch.enabled !== undefined ? (patch.enabled ?? true) : r.enabled,
    action: patch.action !== undefined ? (patch.action ?? r.default_action) : r.action,
    mode: globalMode === "log" ? "log" : patch.mode !== undefined ? (patch.mode ?? r.default_mode) : r.mode,
    override: empty ? null : o,
  };
}

export function useOverview(range: Range) {
  return useQuery({ queryKey: keys.overview(range), queryFn: ({ signal }) => api.overview(range, signal), refetchInterval: 30_000, placeholderData: keepPreviousData });
}

export function useEvents(q: Omit<EventQuery, "cursor" | "limit">) {
  return useInfiniteQuery({
    queryKey: keys.events(q),
    queryFn: ({ pageParam, signal }) => api.events({ ...q, limit: PAGE, cursor: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor || undefined,
    placeholderData: keepPreviousData,
  });
}

export function useIncidents(q: Omit<IncidentQuery, "cursor" | "limit">) {
  return useInfiniteQuery({
    queryKey: keys.incidents(q),
    queryFn: ({ pageParam, signal }) => api.incidents({ ...q, limit: PAGE, cursor: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor || undefined,
    placeholderData: keepPreviousData,
  });
}

export function useIncident(id: string) {
  return useQuery({ queryKey: keys.incident(id), queryFn: ({ signal }) => api.incident(id, signal) });
}

export function useDecoys(q: DecoyQuery = {}) {
  return useQuery({ queryKey: keys.decoys(q), queryFn: ({ signal }) => api.decoys(q, signal), placeholderData: keepPreviousData });
}

export function useRules() {
  return useQuery({ queryKey: keys.rules, queryFn: ({ signal }) => api.rules(signal) });
}

/** Enabled / action / mode changes, shown at once and rolled back if the server refuses */
export function usePatchRule() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: RulePatch }) => api.patchRule(id, patch),
    onMutate: async ({ id, patch }) => {
      await qc.cancelQueries({ queryKey: keys.rules });
      const before = qc.getQueryData<RulesResponse>(keys.rules);
      if (before) {
        qc.setQueryData<RulesResponse>(keys.rules, {
          ...before,
          items: before.items.map((r) => (r.id === id ? applyPatch(r, patch, before.global_mode) : r)),
        });
      }
      return { before };
    },
    onError: (_e, _v, ctx) => {
      if (ctx?.before) qc.setQueryData(keys.rules, ctx.before);
    },
    onSuccess: (rule: Rule) => {
      qc.setQueryData<RulesResponse>(keys.rules, (cur) => (cur ? { ...cur, items: cur.items.map((r) => (r.id === rule.id ? rule : r)) } : cur));
    },
  });
}

export function useFeedAction() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (what: "update" | "rollback") => (what === "update" ? api.feedUpdate() : api.feedRollback()),
    onSuccess: (feed: FeedStatus) => {
      qc.setQueryData<RulesResponse>(keys.rules, (cur) => (cur ? { ...cur, feed } : cur));
      void qc.invalidateQueries({ queryKey: keys.rules });
    },
  });
}

export function useGateway() {
  return useQuery({ queryKey: keys.gateway, queryFn: ({ signal }) => api.gateway(signal), refetchInterval: 10_000 });
}

export function useSettings() {
  return useQuery({ queryKey: keys.settings, queryFn: ({ signal }) => api.settings(signal), staleTime: 60_000 });
}

export function useTestAlert() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: () => api.testAlert(), onSettled: () => void qc.invalidateQueries({ queryKey: keys.settings }) });
}
