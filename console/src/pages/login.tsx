import { useQueryClient } from "@tanstack/react-query";
import { KeyRound, Loader2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api, ApiError, auth } from "@/api";
import { LogoMark } from "@/components/logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function LoginPage() {
  const qc = useQueryClient();
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!token.trim()) {
      setError("Paste the admin token.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const s = await api.login(token.trim());
      setToken("");
      qc.setQueryData(["session"], s);
      await qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "session" });
      auth.set("signed-in");
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0;
      setError(
        status === 401
          ? "That token is not valid."
          : status === 429
            ? "Too many attempts. Wait a minute and try again."
            : status === 0
              ? "Cannot reach the Flytrap server."
              : err instanceof Error
                ? err.message
                : "Sign-in failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-canvas px-4 py-12">
      <div className="w-full max-w-[380px]">
        <div className="mb-8 flex flex-col items-center text-center">
          <LogoMark size={56} />
          <h1 className="wordmark mt-4 text-[24px]">Flytrap</h1>
          <p className="mt-2 text-[14px] text-muted-foreground">Security console</p>
        </div>
        <form onSubmit={submit} className="rounded-xl border bg-card p-6 shadow-[var(--shadow-card)]" noValidate>
          <Label htmlFor="token" className="text-[13px]">
            Admin token
          </Label>
          <div className="relative mt-2">
            <KeyRound className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              id="token"
              name="token"
              type="password"
              autoComplete="current-password"
              autoFocus
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              className="pl-9 font-mono"
              aria-invalid={!!error}
              aria-describedby={error ? "token-error token-help" : "token-help"}
            />
          </div>
          {error && (
            <p id="token-error" role="alert" className="mt-2 text-[13px] text-destructive">
              {error}
            </p>
          )}
          <Button type="submit" className="mt-4 w-full" disabled={busy}>
            {busy && <Loader2 className="animate-spin" />}
            Sign in
          </Button>
          <p id="token-help" className="mt-4 text-[12.5px] leading-relaxed text-muted-foreground">
            The token is in <code className="font-mono text-[12px] whitespace-nowrap text-foreground">$FLYTRAP_HOME/admin.token</code>. <code className="font-mono text-[12px] whitespace-nowrap text-foreground">flytrap up</code> also prints a one-click sign-in link.
          </p>
        </form>
        {__MOCK__ && <p className="mt-4 text-center text-[12.5px] text-muted-foreground">Mock mode: any token signs in (“bad” fails).</p>}
      </div>
    </div>
  );
}
