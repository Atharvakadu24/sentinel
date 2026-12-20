import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { motion } from "framer-motion";
import {
  Activity,
  ArrowLeft,
  GitBranch,
  GitMerge,
  GitPullRequest,
  GitPullRequestClosed,
  Play,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { cn, formatDurationMs, formatRelativeTime } from "@/lib/utils";
import type {
  FindingSeverity,
  FindingSource,
  FindingStatus,
  UserPreferencesResponse,
} from "@/types/api";
import {
  Badge,
  FindingStatusBadge,
  ReportStatusBadge,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";
import { useToast } from "@/components/ui/Toast";
import { SPRING_LAYOUT } from "@/design-system/motion";

type ProjectTab = "findings" | "scans" | "pulls" | "manual";

export function ProjectDetailPage() {
  const { projectId = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { notify } = useToast();

  const [tab, setTab] = useState<ProjectTab>("findings");
  const [statusFilter, setStatusFilter] = useState<FindingStatus | "">("");
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "">("");
  const [sourceFilter, setSourceFilter] = useState<FindingSource | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [prState, setPrState] = useState<"open" | "closed" | "all">("open");
  const limit = 25;

  const cachedPrefs = queryClient.getQueryData<UserPreferencesResponse>(["me", "preferences"]);
  const [filePath, setFilePath] = useState("src/example.py");
  const [fileContent, setFileContent] = useState("");
  const [runAi, setRunAi] = useState(cachedPrefs?.default_run_ai ?? false);

  const projectQuery = useQuery({
    queryKey: ["project", projectId],
    queryFn: () => api.projects.get(projectId),
    enabled: Boolean(projectId),
  });

  const findingsQuery = useQuery({
    queryKey: [
      "project-findings",
      projectId,
      statusFilter,
      severityFilter,
      sourceFilter,
      searchQuery,
      offset,
    ],
    queryFn: () =>
      api.findings.listForProject(projectId, {
        status: statusFilter ? [statusFilter] : undefined,
        severity: severityFilter ? [severityFilter] : undefined,
        source: sourceFilter ? [sourceFilter] : undefined,
        q: searchQuery.trim() || undefined,
        limit,
        offset,
      }),
    enabled: Boolean(projectId) && tab === "findings",
  });

  const scansQuery = useQuery({
    queryKey: ["project-scans", projectId],
    queryFn: () => api.scans.listForProject(projectId, { limit: 30 }),
    enabled: Boolean(projectId) && tab === "scans",
  });

  const pullsQuery = useQuery({
    queryKey: ["project-pulls", projectId, prState],
    queryFn: () => api.projects.listPulls(projectId, { state: prState }),
    enabled: Boolean(projectId) && projectQuery.data?.kind === "github" && tab === "pulls",
  });

  const manualScanMutation = useMutation({
    mutationFn: () =>
      api.scans.createManual(projectId, {
        files: [{ path: filePath.trim(), content: fileContent }],
        run_ai: runAi,
      }),
    onSuccess: async (scan) => {
      notify("Manual scan queued.");
      await queryClient.invalidateQueries({ queryKey: ["project-scans", projectId] });
      navigate(`/scans/${scan.id}`);
    },
  });

  const prScanMutation = useMutation({
    mutationFn: (prNumber: number) => api.scans.createPrScan(projectId, { pr_number: prNumber }),
    onSuccess: async (scan) => {
      notify("Pull request scan queued.");
      await queryClient.invalidateQueries({ queryKey: ["project-scans", projectId] });
      navigate(`/scans/${scan.id}`);
    },
  });

  const handleManualSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!filePath.trim() || !fileContent.trim()) return;
    manualScanMutation.mutate();
  };

  if (projectQuery.isLoading) return <LoadingState label="Loading project..." />;
  if (projectQuery.isError) {
    return (
      <ErrorAlert error={projectQuery.error} onRetry={() => void projectQuery.refetch()} />
    );
  }

  const project = projectQuery.data;
  if (!project) return null;

  const tabs: { id: ProjectTab; label: string; icon: typeof ShieldAlert }[] = [
    { id: "findings", label: "Findings", icon: ShieldAlert },
    { id: "scans", label: "Scan History", icon: Activity },
    ...(project.kind === "github"
      ? [{ id: "pulls" as const, label: "Pull Requests", icon: GitPullRequest }]
      : []),
    { id: "manual", label: "Manual Scan", icon: Play },
  ];

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="space-y-3">
          <Link
            to="/projects"
            className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Repositories
          </Link>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="font-serif-display text-3xl text-[var(--text)]">{project.name}</h1>
                <Badge variant={project.status === "active" ? "success" : "warning"}>
                  {project.status}
                </Badge>
                <Badge variant="outline">{project.kind}</Badge>
              </div>
              <p className="mt-1 flex flex-wrap items-center gap-2 font-mono-code text-xs text-[var(--text-muted)]">
                <span>{project.full_name || "Manual project"}</span>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1">
                  <GitBranch className="h-3 w-3" />
                  {project.default_branch || "main"}
                </span>
              </p>
            </div>
            <Button size="sm" onClick={() => setTab("manual")}>
              <Play className="h-3.5 w-3.5" />
              Run Manual Scan
            </Button>
          </div>
        </div>

        {/* Sliding Tab Bar */}
        <div className="flex flex-wrap gap-1 border-b border-[var(--border)]">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                aria-pressed={active}
                onClick={() => setTab(t.id)}
                className={cn(
                  "relative inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]",
                  active
                    ? "text-[var(--text)]"
                    : "text-[var(--text-muted)] hover:text-[var(--text)]"
                )}
              >
                <Icon className="h-3.5 w-3.5" strokeWidth={1.6} />
                {t.label}
                {active && (
                  <motion.span
                    layoutId="project-detail-tab"
                    transition={SPRING_LAYOUT}
                    className="absolute inset-x-1 -bottom-px h-0.5 rounded-full bg-[var(--primary)]"
                  />
                )}
              </button>
            );
          })}
        </div>

        {/* Findings Tab */}
        {tab === "findings" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[200px] flex-1">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[var(--text-subtle)]" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setOffset(0);
                  }}
                  placeholder="Search title, file path, or rule ID..."
                  className="h-8 w-full rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] pl-8 pr-3 text-xs text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:border-[var(--primary)] focus:outline-none"
                />
              </div>

              <select
                aria-label="Filter by status"
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value as FindingStatus | "");
                  setOffset(0);
                }}
                className="h-8 rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2.5 text-xs text-[var(--text)] focus:border-[var(--primary)] focus:outline-none"
              >
                <option value="">All statuses</option>
                <option value="open">Open</option>
                <option value="accepted">Accepted</option>
                <option value="dismissed">Dismissed</option>
                <option value="false_positive">False positive</option>
                <option value="fixed">Fixed</option>
              </select>

              <select
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value as FindingSeverity | "");
                  setOffset(0);
                }}
                className="h-8 rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2.5 text-xs text-[var(--text)] focus:border-[var(--primary)] focus:outline-none"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>

              <select
                aria-label="Filter by source"
                value={sourceFilter}
                onChange={(e) => {
                  setSourceFilter(e.target.value as FindingSource | "");
                  setOffset(0);
                }}
                className="h-8 rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2.5 text-xs text-[var(--text)] focus:border-[var(--primary)] focus:outline-none"
              >
                <option value="">All scanners</option>
                <option value="semgrep">Semgrep</option>
                <option value="gitleaks">Gitleaks</option>
                <option value="ai">AI Review</option>
              </select>
            </div>

            {findingsQuery.isLoading ? (
              <LoadingState label="Loading project findings..." />
            ) : findingsQuery.isError ? (
              <ErrorAlert
                error={findingsQuery.error}
                onRetry={() => void findingsQuery.refetch()}
              />
            ) : findingsQuery.data && findingsQuery.data.items.length === 0 ? (
              <EmptyState
                title="No findings match these filters"
                description="Try clearing filters or running a new scan against this project."
                icon={<ShieldAlert className="h-5 w-5" strokeWidth={1.5} />}
              />
            ) : (
              <Card>
                <div className="divide-y divide-[var(--border)]">
                  {findingsQuery.data?.items.map((finding) => (
                    <Link
                      key={finding.id}
                      to={`/findings/${finding.id}`}
                      className="flex flex-col gap-2 px-5 py-3.5 transition-colors hover:bg-[var(--surface-2)] sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={finding.severity} />
                          <FindingStatusBadge status={finding.status} />
                          <Badge variant="outline">{finding.source}</Badge>
                          <span className="truncate text-sm font-medium text-[var(--text)]">
                            {finding.title}
                          </span>
                        </div>
                        <p className="truncate font-mono-code text-xs text-[var(--text-muted)]">
                          {finding.file_path} · {finding.rule_id}
                        </p>
                      </div>
                      <span className="shrink-0 text-xs text-[var(--text-subtle)]">
                        {formatRelativeTime(finding.last_seen_at)}
                      </span>
                    </Link>
                  ))}
                </div>
                {findingsQuery.data && findingsQuery.data.total > limit && (
                  <div className="flex items-center justify-between border-t border-[var(--border)] px-5 py-3 text-xs text-[var(--text-muted)]">
                    <span>
                      Showing {offset + 1}–{Math.min(offset + limit, findingsQuery.data.total)} of{" "}
                      {findingsQuery.data.total}
                    </span>
                    <div className="flex gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={offset === 0}
                        onClick={() => setOffset(Math.max(0, offset - limit))}
                      >
                        Previous
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={offset + limit >= findingsQuery.data.total}
                        onClick={() => setOffset(offset + limit)}
                      >
                        Next
                      </Button>
                    </div>
                  </div>
                )}
              </Card>
            )}
          </div>
        )}

        {/* Scan History Tab */}
        {tab === "scans" && (
          <div>
            {scansQuery.isLoading ? (
              <LoadingState label="Loading scan history..." />
            ) : scansQuery.isError ? (
              <ErrorAlert error={scansQuery.error} onRetry={() => void scansQuery.refetch()} />
            ) : scansQuery.data && scansQuery.data.items.length === 0 ? (
              <EmptyState
                title="No scans yet"
                description="Run a manual scan or trigger a pull request scan to inspect results here."
                icon={<Activity className="h-5 w-5" strokeWidth={1.5} />}
              />
            ) : (
              <Card>
                <div className="divide-y divide-[var(--border)]">
                  {scansQuery.data?.items.map((scan) => (
                    <Link
                      key={scan.id}
                      to={`/scans/${scan.id}`}
                      className="flex items-center justify-between px-5 py-3.5 text-xs transition-colors hover:bg-[var(--surface-2)]"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <ScanStatusBadge status={scan.status} />
                          {scan.pr && <ReportStatusBadge status={scan.report_status} />}
                          <span className="font-mono-code text-[var(--text)]">
                            {scan.trigger === "pull_request" && scan.pr
                              ? `PR #${scan.pr.number}${scan.pr.title ? ` — ${scan.pr.title}` : ""}`
                              : scan.trigger}
                          </span>
                        </div>
                        <p className="font-mono-code text-[11px] text-[var(--text-subtle)]">
                          {scan.id} · {formatRelativeTime(scan.created_at)}
                        </p>
                      </div>
                      <div className="text-right font-mono-code text-[var(--text-muted)]">
                        <div className="text-[var(--text)]">{scan.counts?.findings ?? 0} findings</div>
                        <div className="text-[11px] text-[var(--text-subtle)]">
                          {formatDurationMs(scan.duration_ms)}
                        </div>
                      </div>
                    </Link>
                  ))}
                </div>
              </Card>
            )}
          </div>
        )}

        {/* Pull Requests Tab */}
        {tab === "pulls" && project.kind === "github" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {(["open", "closed", "all"] as const).map((s) => (
                  <Button
                    key={s}
                    size="sm"
                    variant={prState === s ? "secondary" : "ghost"}
                    onClick={() => setPrState(s)}
                  >
                    {s.charAt(0).toUpperCase() + s.slice(1)}
                  </Button>
                ))}
              </div>
              {pullsQuery.data && (
                <span className="font-mono-code text-[11px] text-[var(--text-subtle)]">
                  {pullsQuery.data.items.length}{" "}
                  {pullsQuery.data.items.length === 1 ? "pull request" : "pull requests"}
                </span>
              )}
            </div>
            {prScanMutation.isError && <ErrorAlert error={prScanMutation.error} />}
            {pullsQuery.isLoading ? (
              <LoadingState label="Loading pull requests from GitHub..." />
            ) : pullsQuery.isError ? (
              <ErrorAlert error={pullsQuery.error} onRetry={() => void pullsQuery.refetch()} />
            ) : pullsQuery.data && pullsQuery.data.items.length === 0 ? (
              <EmptyState
                title="No open pull requests"
                description="Open pull requests on the connected GitHub repository will appear here."
                icon={<GitPullRequest className="h-5 w-5" strokeWidth={1.5} />}
              />
            ) : (
              <Card>
                <div className="divide-y divide-[var(--border)]">
                  {pullsQuery.data?.items.map((pr) => {
                    const prStateLower = pr.state.toLowerCase();
                    const StateIcon =
                      prStateLower === "merged"
                        ? GitMerge
                        : prStateLower === "closed"
                          ? GitPullRequestClosed
                          : GitPullRequest;
                    const stateColor =
                      prStateLower === "merged"
                        ? "text-[var(--accent-sand)]"
                        : prStateLower === "closed"
                          ? "text-[var(--text-subtle)]"
                          : "text-[var(--primary)]";
                    return (
                    <div
                      key={pr.number}
                      className="flex flex-col gap-3 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <StateIcon
                            className={cn("h-3.5 w-3.5 shrink-0", stateColor)}
                            strokeWidth={1.75}
                            aria-label={`Pull request ${prStateLower}`}
                          />
                          <span className="font-mono-code text-xs font-medium text-[var(--accent)]">
                            #{pr.number}
                          </span>
                          <span className="truncate text-sm font-medium text-[var(--text)]">
                            {pr.title}
                          </span>
                          {pr.draft && <Badge variant="muted">draft</Badge>}
                        </div>
                        <p className="flex flex-wrap items-center gap-2 font-mono-code text-xs text-[var(--text-muted)]">
                          <span className="rounded bg-[var(--surface-2)] px-1.5 py-0.5 text-[11px]">
                            {pr.head_ref || "head"} → {pr.base_ref || "base"}
                          </span>
                          <span className="text-[var(--text-subtle)]">{pr.head_sha.slice(0, 7)}</span>
                          {pr.author_login && <span>@{pr.author_login}</span>}
                        </p>
                      </div>
                      <Button
                        size="sm"
                        disabled={prScanMutation.isPending}
                        onClick={() => prScanMutation.mutate(pr.number)}
                      >
                        <Play className="h-3.5 w-3.5" />
                        Scan PR
                      </Button>
                    </div>
                    );
                  })}
                </div>
              </Card>
            )}
          </div>
        )}

        {/* Manual Scan Tab */}
        {tab === "manual" && (
          <Card>
            <CardHeader>
              <CardTitle>Submit Manual Scan</CardTitle>
              <CardDescription>
                Files are validated synchronously and enqueued to the background JobWorker.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {manualScanMutation.isError && (
                <div className="mb-4">
                  <ErrorAlert error={manualScanMutation.error} />
                </div>
              )}
              <form onSubmit={handleManualSubmit} className="space-y-4">
                <div className="space-y-1">
                  <label
                    htmlFor="scan-file-path"
                    className="text-xs font-medium text-[var(--text-muted)]"
                  >
                    Relative File Path
                  </label>
                  <input
                    id="scan-file-path"
                    type="text"
                    required
                    value={filePath}
                    onChange={(e) => setFilePath(e.target.value)}
                    className="h-9 w-full rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] px-3 font-mono-code text-xs text-[var(--text)] focus:border-[var(--primary)] focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="scan-file-content"
                    className="text-xs font-medium text-[var(--text-muted)]"
                  >
                    Source Content
                  </label>
                  <textarea
                    id="scan-file-content"
                    rows={10}
                    required
                    value={fileContent}
                    onChange={(e) => setFileContent(e.target.value)}
                    placeholder="Paste source code to analyze..."
                    className="w-full rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] p-3 font-mono-code text-xs text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:border-[var(--primary)] focus:outline-none"
                  />
                </div>
                <label className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                  <input
                    type="checkbox"
                    checked={runAi}
                    onChange={(e) => setRunAi(e.target.checked)}
                    className="rounded border-[var(--border)] bg-[var(--surface-2)] accent-[var(--primary)]"
                  />
                  Run grounded AI second review (when AI_ENABLED=true)
                </label>
                <Button type="submit" disabled={manualScanMutation.isPending}>
                  <Play className="h-3.5 w-3.5" />
                  {manualScanMutation.isPending ? "Enqueueing..." : "Enqueue Scan"}
                </Button>
              </form>
            </CardContent>
          </Card>
        )}
      </div>
    </PageTransition>
  );
}
