import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Github, LogOut, Shield, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { formatRelativeTime } from "@/lib/utils";
import { useAuth } from "@/context/AuthContext";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { ErrorAlert, LoadingState } from "@/components/ui/StateViews";

export function SettingsPage() {
  const { user, logout, logoutAll } = useAuth();
  const navigate = useNavigate();
  const [actionError, setActionError] = useState<unknown>(null);

  const installationsQuery = useQuery({
    queryKey: ["github", "installations"],
    queryFn: () => api.github.listInstallations(),
  });

  const handleLogout = async () => {
    setActionError(null);
    try {
      await logout();
      navigate("/login", { replace: true });
    } catch (err) {
      setActionError(err);
    }
  };

  const handleLogoutAll = async () => {
    setActionError(null);
    try {
      await logoutAll();
      navigate("/login", { replace: true });
    } catch (err) {
      setActionError(err);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-white">Settings</h1>
        <p className="text-xs text-slate-400">
          Session management, GitHub App installations, and platform security posture.
        </p>
      </div>

      {actionError !== null && <ErrorAlert error={actionError} />}

      {/* Account & Sessions */}
      <Card>
        <CardHeader>
          <CardTitle>Account &amp; Sessions</CardTitle>
          <CardDescription>
            Sessions are stored server-side as SHA-256 hashes and transmitted via HttpOnly cookies.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {user && (
            <div className="grid gap-3 text-xs sm:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-slate-400">GitHub Login</span>
                <p className="mt-1 font-mono text-sm font-medium text-white">
                  @{user.github_login}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-slate-400">GitHub User ID</span>
                <p className="mt-1 font-mono text-sm font-medium text-white">
                  {user.github_user_id}
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <span className="text-slate-400">Last Login</span>
                <p className="mt-1 font-mono text-sm font-medium text-white">
                  {formatRelativeTime(user.last_login_at)}
                </p>
              </div>
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={handleLogout}>
              <LogOut className="h-3.5 w-3.5" />
              Log out current session
            </Button>
            <Button variant="danger" size="sm" onClick={handleLogoutAll}>
              <ShieldAlert className="h-3.5 w-3.5" />
              Revoke all sessions
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* GitHub App Installations */}
      <Card>
        <CardHeader>
          <CardTitle>GitHub App Installations</CardTitle>
          <CardDescription>
            Installations linked to your Sentinel account.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {installationsQuery.isLoading ? (
            <LoadingState label="Loading installations..." />
          ) : installationsQuery.isError ? (
            <ErrorAlert
              error={installationsQuery.error}
              onRetry={() => void installationsQuery.refetch()}
            />
          ) : installationsQuery.data && installationsQuery.data.items.length === 0 ? (
            <p className="text-xs text-slate-400">No GitHub App installations connected.</p>
          ) : (
            <div className="divide-y divide-slate-800">
              {installationsQuery.data?.items.map((inst) => (
                <div
                  key={inst.id}
                  className="flex items-center justify-between py-2.5 text-xs"
                >
                  <div className="flex items-center gap-2.5">
                    <Github className="h-4 w-4 text-slate-400" />
                    <span className="font-medium text-white">{inst.account_login}</span>
                    <Badge variant="outline">{inst.account_type}</Badge>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="font-mono text-slate-500">#{inst.installation_id}</span>
                    <Badge variant={inst.status === "active" ? "success" : "warning"}>
                      {inst.status}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Safe Configuration Guidance */}
      <Card>
        <CardHeader>
          <CardTitle>Security &amp; Isolation Defaults</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs text-slate-400">
          <div className="flex items-start gap-2">
            <Shield className="mt-0.5 h-4 w-4 shrink-0 text-indigo-400" />
            <p>
              Static scanners run only inside isolated, network-disabled, non-root Docker
              containers (<code className="text-slate-200">SCANNER_EXECUTION_MODE=docker</code>)
              with read-only root filesystems and strict CPU/memory/PID caps. Host fallback is
              disabled by default (<code className="text-slate-200">SCANNER_EXECUTION_MODE=disabled</code>).
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
