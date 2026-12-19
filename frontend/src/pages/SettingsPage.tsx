import { useQuery } from "@tanstack/react-query";
import { Github, Lock, LogOut, Monitor, Moon, Shield, ShieldCheck, Sun } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { api } from "@/lib/api";
import { SegmentedControl, type SegmentedOption } from "@/design-system/SegmentedControl";
import { useTheme, type ThemePreference } from "@/design-system/ThemeContext";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";

const THEME_OPTIONS: SegmentedOption<ThemePreference>[] = [
  {
    value: "dark",
    label: "Moss & Ember Dark",
    hint: "Low-glare observatory palette",
    icon: <Moon className="h-3.5 w-3.5" />,
  },
  {
    value: "light",
    label: "Paper Light",
    hint: "Warm parchment high-contrast",
    icon: <Sun className="h-3.5 w-3.5" />,
  },
  {
    value: "system",
    label: "System Default",
    hint: "Follows OS color preference",
    icon: <Monitor className="h-3.5 w-3.5" />,
  },
];

export function SettingsPage() {
  const { user, logout, logoutAll } = useAuth();
  const { preference, setTheme } = useTheme();

  const installationsQuery = useQuery({
    queryKey: ["github", "installations"],
    queryFn: () => api.github.listInstallations(),
  });

  return (
    <PageTransition>
      <div className="space-y-6">
        <div>
          <h1 className="font-serif-display text-3xl text-[var(--text)]">Settings</h1>
          <p className="mt-0.5 text-xs text-[var(--text-muted)]">
            Account session controls, GitHub App installations, and isolation posture.
          </p>
        </div>

        {/* Account */}
        <Card>
          <CardHeader>
            <CardTitle>Account &amp; Sessions</CardTitle>
            <CardDescription>
              Sessions use HttpOnly cookies with SHA-256 hashed server-side tokens.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-[var(--border-strong)] bg-[var(--surface-2)] text-sm font-semibold text-[var(--text)]">
                {(user?.github_login ?? "S").slice(0, 1).toUpperCase()}
              </div>
              <div className="space-y-0.5">
                <div className="text-sm font-semibold text-[var(--text)]">
                  {user?.display_name || user?.github_login}
                </div>
                <div className="font-mono-code text-xs text-[var(--text-muted)]">
                  @{user?.github_login}
                </div>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" size="sm" onClick={() => void logout()}>
                <LogOut className="h-3.5 w-3.5" />
                Log out current session
              </Button>
              <Button variant="danger" size="sm" onClick={() => void logoutAll()}>
                Revoke all sessions
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Installations */}
        <Card>
          <CardHeader>
            <CardTitle>GitHub App Installations</CardTitle>
            <CardDescription>
              Connected GitHub accounts and organizations authorized for Sentinel PR scanning.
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
              <EmptyState
                title="No GitHub App installations"
                description="Install the Sentinel GitHub App from the Repositories page to enable automatic PR reviews."
                icon={<Github className="h-5 w-5" strokeWidth={1.5} />}
              />
            ) : (
              <div className="divide-y divide-[var(--border)]">
                {installationsQuery.data?.items.map((inst) => (
                  <div
                    key={inst.id}
                    className="flex items-center justify-between py-3 text-xs"
                  >
                    <div className="flex items-center gap-2.5">
                      <Github className="h-4 w-4 text-[var(--text-muted)]" />
                      <span className="font-medium text-[var(--text)]">{inst.account_login}</span>
                      <Badge variant="outline">{inst.account_type}</Badge>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="font-mono-code text-[var(--text-subtle)]">
                        #{inst.installation_id}
                      </span>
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

        {/* Appearance */}
        <Card>
          <CardHeader>
            <CardTitle>Appearance</CardTitle>
            <CardDescription>
              Choose between Moss &amp; Ember Dark, Paper Light, or your OS color preference.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <SegmentedControl
              label="Theme preference"
              options={THEME_OPTIONS}
              value={preference}
              onChange={setTheme}
              className="sm:grid-cols-3"
            />
          </CardContent>
        </Card>

        {/* Safe Configuration Guidance */}
        <Card>
          <CardHeader>
            <CardTitle>Security &amp; Isolation Defaults</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs text-[var(--text-muted)]">
            <div className="flex items-start gap-2.5">
              <Shield className="mt-0.5 h-4 w-4 shrink-0 text-[var(--primary)]" />
              <p className="leading-relaxed">
                Static scanners run only inside isolated, network-disabled (
                <code className="font-mono-code text-[var(--text)]">--network=none</code>), non-root
                Docker containers (
                <code className="font-mono-code text-[var(--text)]">SCANNER_EXECUTION_MODE=docker</code>
                ) with read-only root filesystems, dropped capabilities, and strict CPU/memory/PID
                caps. Host fallback is disabled by default (
                <code className="font-mono-code text-[var(--text)]">SCANNER_EXECUTION_MODE=disabled</code>
                ).
              </p>
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1 text-[11px] text-[var(--text-muted)]">
                <Lock className="h-3 w-3 text-[var(--primary)]" />
                Secrets auto-redacted before persistence
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1 text-[11px] text-[var(--text-muted)]">
                <ShieldCheck className="h-3 w-3 text-[var(--primary)]" />
                Evidence-grounded AI claims verified against source
              </span>
            </div>
          </CardContent>
        </Card>
      </div>
    </PageTransition>
  );
}
