import { useSyncExternalStore } from "react";
import { createClient, type FetchLike } from "./client";

/** Whether the browser holds a console session: unknown until the first answer */
export type AuthState = "checking" | "signed-in" | "signed-out";

let state: AuthState = "checking";
const listeners = new Set<() => void>();

export const auth = {
  get: () => state,
  set(next: AuthState) {
    if (next === state) return;
    state = next;
    listeners.forEach((l) => l());
  },
  subscribe(l: () => void) {
    listeners.add(l);
    return () => listeners.delete(l);
  },
};

export function useAuth(): AuthState {
  return useSyncExternalStore(auth.subscribe, auth.get, auth.get);
}

// In mock mode every call is answered in the browser from fixtures (src/api/mock). __MOCK__ is a
// build-time constant, so production builds drop the mock entirely.
let mockFetch: FetchLike | undefined;
const fetchImpl: FetchLike | undefined = __MOCK__
  ? async (input, init) => {
      if (!mockFetch) mockFetch = (await import("./mock/server")).createMockFetch();
      return mockFetch(input, init);
    }
  : undefined;

export const api = createClient({ fetch: fetchImpl, onUnauthorized: () => auth.set("signed-out") });

export { ApiError } from "./client";
