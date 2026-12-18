import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity, ArrowRight, FolderGit2, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { formatDurationMs, formatRelativeTime } from "@/lib/utils";
import { FindingStatusBadge, ReportStatusBadge, ScanStatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";

const SEVERITY_BAR_ORDER = [
  { key: "critical", label: "Critical", color: "bg-rose-500", text: "text-rose-400" },
  { key: "high", label: "High", color: "bg-orange-500", text: "text-orange-400" },
  { key: "medium", label: "Medium", color: "bg-amber-400", text: "text-amber-300" },
  { key: "low", label: "Low", color: "bg-sky-400", text: "text-sky-300" },
  { key: "info", label: "Info", color: "bg-zinc-500", text: "text-zinc-400" },
] as const;

export function DashboardPage() {
  const summaryQuery = useQuery({
    queryKey: ["dashboard", "summary"],
    queryFn: ({ signal }) => api.dashboard.summary(signal),
  });

  if (summaryQuery.isLoading) {
    return <LoadingState label="Loading security overview..." />;
  }

  if (summaryQuery.isError) {
    return (
      <ErrorAlert error={summaryQuery.error} onRetry={() => void summaryQuery.refetch()} />
    );
  }

  const data = summaryQuery.data!;
  const sevTotal =
    data.severity_counts.critical +
    data.severity_counts.high +
    data.severity_counts.medium +
    data.severity_counts.low +
    data.severity_counts.info;

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-zinc-50">
              Security Overview
            </h1>
            <p className="text-xs text-zinc-400">
              Tenant-scoped repository coverage, scan runs, and open finding posture.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Link to="/projects">
              <Button variant="outline" size="sm">
                <FolderGit2 className="h-3.5 w-3.5" />
                Manage Repositories
              </Button>
            </Link>
          </div>
        </div>

        {/* Unified KPI Strip */}
        <Card className="overflow-hidden border-zinc-800/80 bg-zinc-900/50">
          <div className="grid divide-y divide-zinc-800/80 sm:grid-cols-3 sm:divide-x sm:divide-y-0">
            <div className="flex items-center justify-between px-5 py-4">
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Total Repositories
                </p>
                <p className="mt-1 text-2xl font-semibold tabular-nums text-zinc-50">
                  {data.total_projects}
                </p>
                <p className="mt-0.5 text-xs text-zinc-500">
                  {data.active_projects} active
                </p>
              </div>
              <FolderGit2 className="h-4 w-4 text-zinc-500" />
            </div>

            <div className="flex items-center justify-between px-5 py-4">
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Total Scans
                </p>
                <p className="mt-1 text-2xl font-semibold tabular-nums text-zinc-50">
                  {data.total_scans}
                </p>
                <p className="mt-0.5 text-xs text-zinc-500">
                  PR &amp; manual analyses
                </p>
              </div>
              <Activity className="h-4 w-4 text-zinc-500" />
            </div>

            <div className="flex items-center justify-between px-5 py-4">
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Open Findings
                </p>
                <p className="mt-1 text-2xl font-semibold tabular-nums text-zinc-50">
                  {data.open_findings}
                </p>
                <p className="mt-0.5 text-xs text-rose-400/90 tabular-nums">
                  {data.severity_counts.critical + data.severity_counts.high} critical/high
                </p>
              </div>
              <ShieldAlert className="h-4 w-4 text-rose-400/80" />
            </div>
          </div>
        </Card>

        {data.total_projects === 0 ? (
          <EmptyState
            title="No repositories connected yet"
            description="Connect a GitHub App installation or create a manual project to start scanning source code for vulnerabilities and hardcoded secrets."
            action={
              <Link to="/projects">
                <Button size="sm">
                  Get Started
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
            }
          />
        ) : (
          <>
            {/* Severity Distribution */}
            <Card className="border-zinc-800/80 bg-zinc-900/50">
              <CardHeader className="flex-row items-center justify-between">
                <div>
                  <CardTitle>Open Findings by Severity</CardTitle>
                  <CardDescription>
                    Distribution across latest scan observations for open findings.
                  </CardDescription>
                </div>
                <span className="font-mono text-xs tabular-nums text-zinc-400">
                  {sevTotal} total
                </span>
              </CardHeader>
              <CardContent className="space-y-3.5">
                {sevTotal === 0 ? (
                  <p className="text-xs text-zinc-400">
                    Zero open findings across your repositories.
                  </p>
                ) : (
                  <>
                    <div className="flex h-2 w-full overflow-hidden rounded-full bg-zinc-800">
                      {SEVERITY_BAR_ORDER.map(({ key, color }) => {
                        const val = data.severity_counts[key];
                        if (val === 0) return null;
                        const pct = (val / sevTotal) * 100;
                        return (
                          <div
                            key={key}
                            className={color}
                            style={{ width: `${pct}%` }}
                            title={`${key}: ${val}`}
                          />
                        );
                      })}
                    </div>
                    <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
                      {SEVERITY_BAR_ORDER.map(({ key, label, color, text }) => (
                        <div
                          key={key}
                          className="flex items-center justify-between rounded-md border border-zinc-800/80 bg-zinc-950/70 px-3 py-2"
                        >
                          <div className="flex items-center gap-2">
                            <span className={`h-2 w-2 rounded-full ${color}`} />
                            <span className="text-xs text-zinc-300">{label}</span>
                          </div>
                          <span className={`font-mono text-xs font-semibold tabular-nums ${text}`}>
                            {data.severity_counts[key]}
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </CardContent>
            </Card>

            <div className="grid gap-6 lg:grid-cols-2">
              {/* Recent Scans */}
              <Card className="border-zinc-800/80 bg-zinc-900/50">
                <CardHeader className="flex-row items-center justify-between">
                  <div>
                    <CardTitle>Recent Scans</CardTitle>
                    <CardDescription>Latest manual and pull-request runs</CardDescription>
                  </div>
                  <Link to="/scans" className="text-xs text-indigo-400 hover:text-indigo-300">
                    View all
                  </Link>
                </CardHeader>
                <CardContent className="p-0">
                  {data.recent_scans.length === 0 ? (
                    <p className="p-5 text-xs text-zinc-400">No scans recorded yet.</p>
                  ) : (
                    <div className="divide-y divide-zinc-800/70">
                      {data.recent_scans.map((scan) => (
                        <Link
                          key={scan.id}
                          to={`/scans/${scan.id}`}
                          className="flex items-center justify-between px-5 py-3 text-xs transition-colors hover:bg-zinc-800/40"
                        >
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <ScanStatusBadge status={scan.status} />
                              {scan.pr && <ReportStatusBadge status={scan.report_status} />}
                              <span className="font-mono text-zinc-200">
                                {scan.trigger === "pull_request" && scan.pr
                                  ? `PR #${scan.pr.number}`
                                  : scan.trigger}
                              </span>
                            </div>
                            <p className="font-mono text-[11px] text-zinc-500">
                              {scan.id.slice(0, 8)} · {formatRelativeTime(scan.created_at)}
                            </p>
                          </div>
                          <div className="text-right font-mono text-[11px] tabular-nums text-zinc-400">
                            <div className="text-zinc-200">
                              {scan.counts?.findings ?? 0} findings
                            </div>
                            <div className="text-zinc-500">
                              {formatDurationMs(scan.duration_ms)}
                            </div>
                          </div>
                        </Link>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Recent Security Activity */}
              <Card className="border-zinc-800/80 bg-zinc-900/50">
                <CardHeader>
                  <CardTitle>Recent Security Activity</CardTitle>
                  <CardDescription>Finding lifecycle triage and status updates</CardDescription>
                </CardHeader>
                <CardContent className="p-0">
                  {data.recent_activity.length === 0 ? (
                    <p className="p-5 text-xs text-zinc-400">
                      No finding triage activity yet.
                    </p>
                  ) : (
                    <div className="divide-y divide-zinc-800/70">
                      {data.recent_activity.map((act) => (
                        <Link
                          key={act.id}
                          to={`/findings/${act.finding_id}`}
                          className="block px-5 py-3 text-xs transition-colors hover:bg-zinc-800/40"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-medium text-zinc-100">
                              {act.finding_title}
                            </span>
                            <span className="shrink-0 text-[11px] text-zinc-500">
                              {formatRelativeTime(act.created_at)}
                            </span>
                          </div>
                          <div className="mt-1.5 flex min-w-0 flex-wrap items-center gap-1.5 text-[11px] text-zinc-400">
                            <FindingStatusBadge status={act.from_status} />
                            <span>→</span>
                            <FindingStatusBadge status={act.to_status} />
                            <span className="ml-1 min-w-0 truncate font-mono text-zinc-500">
                              {act.file_path}
                            </span>
                          </div>
                        </Link>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </>
        )}
      </div>
    </PageTransition>
  );
}
