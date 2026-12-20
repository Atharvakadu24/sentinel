import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Check,
  Copy,
  FolderGit2,
  Info,
  MinusCircle,
  ShieldAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { formatDurationMs, formatRelativeTime } from "@/lib/utils";
import type { FindingSeverity } from "@/types/api";
import { DURATION_SLOW, EASE_EMPHASIZED, StaggerItem } from "@/design-system/motion";
import { DashboardSkeleton } from "@/design-system/Skeleton";
import {
  FindingStatusBadge,
  ReportStatusBadge,
  ScanStatusBadge,
} from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle, StatCard } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { EmptyState, ErrorAlert } from "@/components/ui/StateViews";

const SEVERITY_META: Array<{
  key: FindingSeverity;
  label: string;
  colorVar: string;
  icon: typeof ShieldAlert;
}> = [
  { key: "critical", label: "Critical", colorVar: "var(--severity-critical)", icon: ShieldAlert },
  { key: "high", label: "High", colorVar: "var(--severity-high)", icon: AlertTriangle },
  { key: "medium", label: "Medium", colorVar: "var(--severity-medium)", icon: AlertCircle },
  { key: "low", label: "Low", colorVar: "var(--severity-low)", icon: Info },
  { key: "info", label: "Info", colorVar: "var(--severity-info)", icon: MinusCircle },
];

const WINDOW_OPTIONS = [7, 14, 30, 90] as const;
type WindowDays = (typeof WINDOW_OPTIONS)[number];

function formatDeltaSummary(current: number, previous: number, windowDays: number): string {
  const diff = current - previous;
  const prefix = diff > 0 ? `+${diff}` : `${diff}`;
  return `${current} in ${windowDays}d (${prefix} vs prior ${windowDays}d)`;
}

export function DashboardPage() {
  const reduce = useReducedMotion();
  const [days, setDays] = useState<WindowDays>(14);
  const [hoveredSev, setHoveredSev] = useState<FindingSeverity | null>(null);
  const [hoveredDayIdx, setHoveredDayIdx] = useState<number | null>(null);
  const [copiedScanId, setCopiedScanId] = useState<string | null>(null);

  const summaryQuery = useQuery({
    queryKey: ["dashboard", "summary", days],
    queryFn: ({ signal }) => api.dashboard.summary(days, signal),
  });

  if (summaryQuery.isLoading) {
    return <DashboardSkeleton />;
  }

  if (summaryQuery.isError) {
    return (
      <ErrorAlert error={summaryQuery.error} onRetry={() => void summaryQuery.refetch()} />
    );
  }

  const data = summaryQuery.data!;
  const critHigh = data.severity_counts.critical + data.severity_counts.high;
  const sevTotal =
    data.severity_counts.critical +
    data.severity_counts.high +
    data.severity_counts.medium +
    data.severity_counts.low +
    data.severity_counts.info;

  // Posture ratio: percentage of open findings that are NOT critical/high (100% when 0 open)
  const healthyRatio =
    data.open_findings > 0
      ? Math.max(0, Math.round(((data.open_findings - critHigh) / data.open_findings) * 100))
      : 100;
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference * (1 - healthyRatio / 100);

  const handleCopySha = async (scanId: string, sha: string) => {
    try {
      await navigator.clipboard.writeText(sha);
      setCopiedScanId(scanId);
      window.setTimeout(() => setCopiedScanId(null), 1500);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="font-serif-display text-3xl text-[var(--text)]">Security Overview</h1>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              Tenant-scoped repository coverage, scan runs, and open finding posture.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex items-center rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] p-0.5"
              role="group"
              aria-label="Analytics time window"
            >
              {WINDOW_OPTIONS.map((opt) => (
                <button
                  key={opt}
                  type="button"
                  aria-pressed={days === opt}
                  onClick={() => setDays(opt)}
                  className={`rounded-[6px] px-2.5 py-1 font-mono-code text-[11px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] ${
                    days === opt
                      ? "bg-[var(--surface-3)] font-medium text-[var(--text)]"
                      : "text-[var(--text-subtle)] hover:text-[var(--text)]"
                  }`}
                >
                  {opt}d
                </button>
              ))}
            </div>
            <Link to="/projects">
              <Button variant="outline" size="sm">
                <FolderGit2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                Manage Repositories
              </Button>
            </Link>
          </div>
        </div>

        {/* Hero Posture + KPI Strip */}
        <div className="grid gap-4 lg:grid-cols-4">
          <Card className="flex items-center gap-4 p-5">
            <div className="relative flex h-20 w-20 shrink-0 items-center justify-center">
              <svg
                className="h-20 w-20 -rotate-90"
                viewBox="0 0 80 80"
                role="img"
                aria-label={`Security posture ${healthyRatio}%: ${critHigh} critical or high of ${data.open_findings} open findings`}
              >
                <circle
                  cx="40"
                  cy="40"
                  r={radius}
                  fill="none"
                  stroke="var(--surface-3)"
                  strokeWidth="6"
                />
                <motion.circle
                  cx="40"
                  cy="40"
                  r={radius}
                  fill="none"
                  stroke={critHigh > 0 ? "var(--severity-high)" : "var(--primary)"}
                  strokeWidth="6"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  initial={reduce ? { strokeDashoffset } : { strokeDashoffset: circumference }}
                  animate={{ strokeDashoffset }}
                  transition={{ duration: DURATION_SLOW, ease: EASE_EMPHASIZED }}
                />
              </svg>
              <span className="absolute font-mono-code text-sm font-semibold tabular-nums text-[var(--text)]">
                {healthyRatio}%
              </span>
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                Security Posture
              </p>
              <p className="mt-1 text-xs font-medium text-[var(--text)]">
                {critHigh === 0
                  ? "No critical or high findings"
                  : `${critHigh} critical/high open`}
              </p>
              <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                Based on {data.open_findings} open finding(s)
              </p>
            </div>
          </Card>

          <StatCard
            label="Total Repositories"
            value={data.total_projects}
            subtitle={`${data.active_projects} active`}
            icon={<FolderGit2 className="h-4 w-4" strokeWidth={1.5} />}
          />

          <StatCard
            label="Total Scans"
            value={data.total_scans}
            subtitle={
              data.deltas
                ? formatDeltaSummary(
                    data.deltas.scans_current,
                    data.deltas.scans_previous,
                    data.deltas.window_days
                  )
                : "PR & manual analyses"
            }
            tone="sand"
            icon={<Activity className="h-4 w-4" strokeWidth={1.5} />}
          />

          <StatCard
            label="Open Findings"
            value={data.open_findings}
            subtitle={
              data.deltas
                ? `${critHigh} critical/high · ${data.deltas.resolved_current} triaged (${data.deltas.window_days}d)`
                : `${critHigh} critical/high`
            }
            tone={critHigh > 0 ? "danger" : "default"}
            icon={<ShieldAlert className="h-4 w-4" strokeWidth={1.5} />}
          />
        </div>

        {data.total_projects === 0 ? (
          <EmptyState
            title="Connect your first repository"
            description="Install the Sentinel GitHub App or create a manual project to run Semgrep, Gitleaks, and grounded AI reviews."
            icon={<FolderGit2 className="h-5 w-5" strokeWidth={1.5} />}
            action={
              <Link to="/projects">
                <Button size="sm">Connect Repository</Button>
              </Link>
            }
          />
        ) : (
          <>
            {/* Severity Distribution */}
            <Card>
              <CardHeader className="flex-row items-center justify-between">
                <div>
                  <CardTitle>Open Findings by Severity</CardTitle>
                  <CardDescription>
                    Distribution across latest scan observations for open findings.
                  </CardDescription>
                </div>
                <span className="font-mono-code text-xs tabular-nums text-[var(--text-muted)]">
                  {sevTotal} total
                </span>
              </CardHeader>
              <CardContent className="space-y-4">
                {sevTotal === 0 ? (
                  <p className="text-xs text-[var(--text-muted)]">
                    No open findings across your repositories.
                  </p>
                ) : (
                  <>
                    <div
                      className="flex h-2.5 w-full overflow-hidden rounded-full bg-[var(--surface-3)]"
                      role="img"
                      aria-label={`Severity distribution across ${sevTotal} open findings`}
                    >
                      {SEVERITY_META.map(({ key, colorVar }) => {
                        const count = data.severity_counts[key];
                        if (count === 0) return null;
                        const pct = (count / sevTotal) * 100;
                        const dimmed = hoveredSev !== null && hoveredSev !== key;
                        return (
                          <motion.div
                            key={key}
                            initial={reduce ? false : { scaleX: 0 }}
                            animate={{ scaleX: 1, opacity: dimmed ? 0.35 : 1 }}
                            transition={{ duration: DURATION_SLOW, ease: EASE_EMPHASIZED }}
                            style={{
                              width: `${pct}%`,
                              backgroundColor: colorVar,
                              transformOrigin: "left center",
                            }}
                            onMouseEnter={() => setHoveredSev(key)}
                            onMouseLeave={() => setHoveredSev(null)}
                            className="h-full transition-opacity"
                            title={`${key}: ${count} (${Math.round(pct)}%)`}
                          />
                        );
                      })}
                    </div>
                    <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
                      {SEVERITY_META.map(({ key, label, colorVar, icon: Icon }) => {
                        const count = data.severity_counts[key];
                        const pct = sevTotal > 0 ? Math.round((count / sevTotal) * 100) : 0;
                        const isMuted = count === 0;
                        return (
                          <div
                            key={key}
                            tabIndex={0}
                            onMouseEnter={() => setHoveredSev(key)}
                            onMouseLeave={() => setHoveredSev(null)}
                            onFocus={() => setHoveredSev(key)}
                            onBlur={() => setHoveredSev(null)}
                            className="flex items-center justify-between rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] px-3 py-2 transition-colors hover:border-[var(--border-strong)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
                            style={{ opacity: isMuted ? 0.55 : 1 }}
                          >
                            <div className="flex items-center gap-1.5">
                              <Icon
                                className="h-3.5 w-3.5 shrink-0"
                                style={{ color: colorVar }}
                                strokeWidth={1.6}
                                aria-hidden="true"
                              />
                              <span className="text-xs text-[var(--text)]">{label}</span>
                            </div>
                            <span
                              className="font-mono-code text-xs font-semibold tabular-nums"
                              style={{ color: isMuted ? "var(--text-subtle)" : colorVar }}
                            >
                              {count}{" "}
                              <span className="text-[10px] font-normal text-[var(--text-subtle)]">
                                ({pct}%)
                              </span>
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </>
                )}
              </CardContent>
            </Card>

            {/* Historical Scan & Observation Trends */}
            {data.trends && data.trends.length > 0 && (
              <Card>
                <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <CardTitle>Scan Observations Over Time ({days}d)</CardTitle>
                    <CardDescription>
                      Completed scan runs and detector observations per UTC day (not unique findings
                      or historical open-finding snapshots).
                    </CardDescription>
                  </div>
                  {data.deltas && (
                    <div className="flex flex-wrap gap-3 font-mono-code text-[11px] text-[var(--text-muted)]">
                      <span>
                        Detected:{" "}
                        <strong className="text-[var(--text)]">
                          {data.deltas.findings_detected_current}
                        </strong>{" "}
                        (prior {data.deltas.findings_detected_previous})
                      </span>
                      <span>
                        Resolved:{" "}
                        <strong className="text-[var(--primary)]">
                          {data.deltas.resolved_current}
                        </strong>{" "}
                        (prior {data.deltas.resolved_previous})
                      </span>
                    </div>
                  )}
                </CardHeader>
                <CardContent className="space-y-3">
                  {(() => {
                    const trends = data.trends!;
                    const totals = trends.map(
                      (t) => t.critical + t.high + t.medium + t.low + t.info
                    );
                    const maxObs = Math.max(1, ...totals);
                    const activePt =
                      hoveredDayIdx !== null && trends[hoveredDayIdx]
                        ? trends[hoveredDayIdx]
                        : null;
                    return (
                      <>
                        <div className="relative h-28 w-full">
                          <div className="flex h-full items-end gap-1">
                            {trends.map((pt, idx) => {
                              const obsTotal =
                                pt.critical + pt.high + pt.medium + pt.low + pt.info;
                              const heightPct = Math.max(
                                obsTotal > 0 ? 8 : pt.scans > 0 ? 4 : 2,
                                Math.round((obsTotal / maxObs) * 100)
                              );
                              const critHighObs = pt.critical + pt.high;
                              return (
                                <button
                                  key={pt.date}
                                  type="button"
                                  onMouseEnter={() => setHoveredDayIdx(idx)}
                                  onMouseLeave={() => setHoveredDayIdx(null)}
                                  onFocus={() => setHoveredDayIdx(idx)}
                                  onBlur={() => setHoveredDayIdx(null)}
                                  aria-label={`${pt.date}: ${pt.scans} scans, ${obsTotal} observations`}
                                  className="group flex h-full flex-1 flex-col justify-end rounded-t focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[var(--primary)]"
                                >
                                  <div
                                    className="w-full rounded-t-[3px] transition-opacity group-hover:opacity-90"
                                    style={{
                                      height: `${heightPct}%`,
                                      backgroundColor:
                                        critHighObs > 0
                                          ? "var(--severity-high)"
                                          : obsTotal > 0
                                            ? "var(--severity-medium)"
                                            : pt.scans > 0
                                              ? "var(--primary)"
                                              : "var(--surface-3)",
                                      opacity:
                                        hoveredDayIdx === null || hoveredDayIdx === idx ? 1 : 0.45,
                                    }}
                                  />
                                </button>
                              );
                            })}
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-2 text-[11px] text-[var(--text-subtle)]">
                          <span className="font-mono-code">
                            {trends[0]?.date} — {trends[trends.length - 1]?.date} (UTC)
                          </span>
                          {activePt ? (
                            <span className="font-mono-code text-[var(--text)]">
                              {activePt.date}: {activePt.scans} scans · C:{activePt.critical} H:
                              {activePt.high} M:{activePt.medium} L:{activePt.low} I:{activePt.info}
                            </span>
                          ) : (
                            <span>Hover or focus a day bar to inspect breakdown</span>
                          )}
                        </div>
                      </>
                    );
                  })()}
                </CardContent>
              </Card>
            )}

            <div className="grid gap-6 lg:grid-cols-2">
              {/* Recent Scans */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <div>
                    <CardTitle>Recent Scans</CardTitle>
                    <CardDescription>Latest manual and pull-request runs</CardDescription>
                  </div>
                  <Link
                    to="/scans"
                    className="text-xs font-medium text-[var(--primary)] hover:underline"
                  >
                    View all
                  </Link>
                </CardHeader>
                <CardContent className="p-0">
                  {data.recent_scans.length === 0 ? (
                    <p className="p-5 text-xs text-[var(--text-muted)]">No scans recorded yet.</p>
                  ) : (
                    <div className="divide-y divide-[var(--border)]">
                      {data.recent_scans.map((scan, idx) => (
                        <StaggerItem key={scan.id} index={idx}>
                          <Link
                            to={`/scans/${scan.id}`}
                            className="flex items-center justify-between gap-3 px-5 py-3 text-xs transition-colors hover:bg-[var(--surface-2)]"
                          >
                            <div className="min-w-0 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <ScanStatusBadge status={scan.status} />
                                {scan.pr && <ReportStatusBadge status={scan.report_status} />}
                                <span className="font-mono-code text-[var(--text)]">
                                  {scan.trigger === "pull_request" && scan.pr
                                    ? `PR #${scan.pr.number}`
                                    : scan.trigger}
                                </span>
                                {scan.pr?.head_sha && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.preventDefault();
                                      void handleCopySha(scan.id, scan.pr!.head_sha!);
                                    }}
                                    className="inline-flex items-center gap-1 rounded border border-[var(--border)] bg-[var(--surface-2)] px-1.5 py-0.5 font-mono-code text-[10px] text-[var(--text-muted)] hover:text-[var(--text)]"
                                    title="Copy commit SHA"
                                  >
                                    <span>{scan.pr.head_sha.slice(0, 7)}</span>
                                    {copiedScanId === scan.id ? (
                                      <Check className="h-2.5 w-2.5 text-[var(--success)]" />
                                    ) : (
                                      <Copy className="h-2.5 w-2.5" />
                                    )}
                                  </button>
                                )}
                              </div>
                              <p className="font-mono-code text-[11px] text-[var(--text-subtle)]">
                                {scan.id.slice(0, 8)} · {formatRelativeTime(scan.created_at)}
                              </p>
                            </div>
                            <div className="shrink-0 text-right font-mono-code text-[11px] tabular-nums">
                              <div className="text-[var(--text)]">
                                {scan.counts?.findings ?? 0} findings
                              </div>
                              <div className="text-[var(--text-subtle)]">
                                {formatDurationMs(scan.duration_ms)}
                              </div>
                            </div>
                          </Link>
                        </StaggerItem>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Recent Security Activity */}
              <Card>
                <CardHeader>
                  <CardTitle>Recent Security Activity</CardTitle>
                  <CardDescription>Finding lifecycle triage and status updates</CardDescription>
                </CardHeader>
                <CardContent>
                  {data.recent_activity.length === 0 ? (
                    <p className="text-xs text-[var(--text-muted)]">
                      No finding triage activity yet.
                    </p>
                  ) : (
                    <ol className="relative space-y-4 border-l border-[var(--border)] pl-4 text-xs">
                      {data.recent_activity.map((act) => (
                        <li key={act.id} className="relative">
                          <span
                            aria-hidden="true"
                            className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-[var(--border-strong)] bg-[var(--surface-2)]"
                          />
                          <Link
                            to={`/findings/${act.finding_id}`}
                            className="block rounded-[6px] p-1.5 -m-1.5 transition-colors hover:bg-[var(--surface-2)]"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate font-medium text-[var(--text)]">
                                {act.finding_title}
                              </span>
                              <span className="shrink-0 text-[11px] text-[var(--text-subtle)]">
                                {formatRelativeTime(act.created_at)}
                              </span>
                            </div>
                            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                              <FindingStatusBadge status={act.from_status} />
                              <span className="text-[var(--text-subtle)]">&rarr;</span>
                              <FindingStatusBadge status={act.to_status} />
                              <span className="truncate font-mono-code text-[11px] text-[var(--text-muted)]">
                                {act.file_path}
                              </span>
                            </div>
                          </Link>
                        </li>
                      ))}
                    </ol>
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
