import { useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useEffect } from "react";
import { Route, Routes } from "react-router";
import { api, ApiError, auth, useAuth } from "@/api";
import { ErrorState } from "@/components/bits";
import { PageSkeleton } from "@/components/page-skeleton";
import { Shell } from "@/components/shell";
import { LoginPage } from "@/pages/login";

const OverviewPage = lazy(() => import("@/pages/overview"));
const EventsPage = lazy(() => import("@/pages/events"));
const IncidentsPage = lazy(() => import("@/pages/incidents"));
const IncidentPage = lazy(() => import("@/pages/incident"));
const DecoysPage = lazy(() => import("@/pages/decoys"));
const RulesPage = lazy(() => import("@/pages/rules"));
const GatewayPage = lazy(() => import("@/pages/gateway"));
const SettingsPage = lazy(() => import("@/pages/settings"));
const NotFoundPage = lazy(() => import("@/pages/not-found"));

export function App() {
  const state = useAuth();
  const qc = useQueryClient();
  // The SPA asks for its session on load: the login screen or the app, and the CSRF token
  const session = useQuery({ queryKey: ["session"], queryFn: ({ signal }) => api.session(signal), retry: false, staleTime: Infinity, refetchOnWindowFocus: false });

  useEffect(() => {
    if (session.isSuccess && session.data.authenticated) auth.set("signed-in");
    else if (session.error instanceof ApiError && session.error.status === 401) auth.set("signed-out");
  }, [session.isSuccess, session.data, session.error]);

  if (state === "signed-out") return <LoginPage />;
  if (state === "checking") {
    if (session.isError && !(session.error instanceof ApiError && session.error.status === 401))
      return (
        <div className="grid min-h-screen place-items-center bg-canvas p-6">
          <ErrorState error={session.error} onRetry={() => void session.refetch()} className="w-full max-w-md" />
        </div>
      );
    return <div className="min-h-screen bg-canvas" aria-busy="true" />;
  }

  const signOut = async () => {
    try {
      await api.logout();
    } catch {
      /* the session is gone either way */
    }
    auth.set("signed-out");
    qc.clear();
  };

  return (
    <Shell version={session.data?.version} onSignOut={() => void signOut()}>
      <Suspense fallback={<PageSkeleton />}>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/events" element={<EventsPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/incidents/:id" element={<IncidentPage />} />
          <Route path="/decoys" element={<DecoysPage />} />
          <Route path="/rules" element={<RulesPage />} />
          <Route path="/gateway" element={<GatewayPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </Suspense>
    </Shell>
  );
}
