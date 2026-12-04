import { useState } from "react";
import { Navigate } from "react-router-dom";
import { Github, Lock, ShieldCheck } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { ErrorAlert, LoadingState } from "@/components/ui/StateViews";

export function LoginPage() {
  const { user, isLoading, sessionExpired, loginWithGitHub } = useAuth();
  const [loginError, setLoginError] = useState<unknown>(null);
  const [isRedirecting, setIsRedirecting] = useState(false);

  if (isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950">
        <LoadingState label="Checking session..." />
      </div>
    );
  }

  if (user) {
    return <Navigate to="/" replace />;
  }

  const handleLogin = async () => {
    setLoginError(null);
    setIsRedirecting(true);
    try {
      await loginWithGitHub("/");
    } catch (err) {
      setLoginError(err);
      setIsRedirecting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-4">
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10">
            <ShieldCheck className="h-6 w-6 text-indigo-400" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-white">
            Sign in to Sentinel
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Deterministic static analysis and evidence-grounded AI code review.
          </p>
        </div>

        {sessionExpired && (
          <div
            role="status"
            className="rounded-xl border border-amber-500/30 bg-amber-950/30 px-4 py-3 text-xs text-amber-200"
          >
            Your session expired or was revoked. Please sign in again to continue.
          </div>
        )}

        {loginError !== null && <ErrorAlert error={loginError} />}

        <Card>
          <CardHeader>
            <CardTitle>GitHub Authentication</CardTitle>
            <CardDescription>
              Sentinel uses GitHub OAuth and HttpOnly server-side sessions.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Button
              onClick={handleLogin}
              disabled={isRedirecting}
              className="w-full"
            >
              <Github className="h-4 w-4" />
              {isRedirecting ? "Redirecting to GitHub..." : "Continue with GitHub"}
            </Button>
            <div className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
              <span>
                Repository code is analyzed statically inside isolated, network-disabled
                containers and never executed.
              </span>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
