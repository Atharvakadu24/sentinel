import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ArrowLeft,
  GitPullRequest,
  Play,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { formatDurationMs, formatRelativeTime } from "@/lib/utils";
import type { FindingSeverity, FindingSource, FindingStatus } from "@/types/api";
import {
  Badge,
  FindingStatusBadge,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";

type ProjectTab = "findings" | "scans" | "pulls" | "manual";

export function ProjectDetailPage() {
  const { projectId = "" } = useParams<{ projectId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [tab, setTab] = useState<ProjectTab>("findings");
  const [statusFilter, setStatusFilter] = useState<FindingStatus | "">("open");
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "">("");
  const [sourceFilter, setSourceFilter] = useState<FindingSource | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [prState, setPrState] = useState<"open" | "closed" | "all">("open");
  const [offset, setOffset] = useState(0);
  const limit = 20;

  // Manual scan form state
  const [filePath, setFilePath] = useState("app/main.py");
  const [fileContent, setFileContent] = useState("");
  const [runAi, setRunAi] = useState(false);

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
    enabled: Boolean(projectId) && tab === "pulls" && projectQuery.data?.kind === "github",
  });

  const manualScanMutation = useMutation({
    mutationFn: () =>
      api.scans.createManual(projectId, {
        files: [{ path: filePath.trim(), content: fileContent }],
        run_ai: runAi,
      }),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: ["project-scans", projectId] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      navigate(`/scans/${created.id}`);
    },
  });

  const prScanMutation = useMutation({
    mutationFn: (prNumber: number) =>
      api.scans.createPrScan(projectId, { pr_number: prNumber, run_ai: false }),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: ["project-scans", projectId] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      navigate(`/scans/${created.id}`);
    },
  });

  if (projectQuery.isLoading) {
    return <LoadingState label="Loading project..." />;
  }

  if (projectQuery.isError) {
    return (
      <ErrorAlert error={projectQuery.error} onRetry={() => void projectQuery.refetch()} />
    );
  }

  const project = projectQuery.data!;

  const handleManualSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!filePath.trim() || !fileContent.trim()) return;
    manualScanMutation.mutate();
  };

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Link
          to="/projects"
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Repositories
        </Link>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-lg font-semibold tracking-tight text-white">
                {project.name}
              </h1>
              <Badge variant={project.status === "active" ? "success" : "warning"}>
                {project.status}
              </Badge>
              <Badge variant="outline">{project.kind}</Badge>
            </div>
            <p className="mt-0.5 font-mono text-xs text-slate-400">
              {project.full_name || "Manual project"} · branch{" "}
              {project.default_branch || "main"}
            </p>
          </div>
          <Button size="sm" onClick={() => setTab("manual")}>
            <Play className="h-3.5 w-3.5" />
            Run Manual Scan
          </Button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-800 pb-2">
        <Button
          size="sm"
          variant={tab === "findings" ? "secondary" : "ghost"}
          onClick={() => setTab("findings")}
        >
          <ShieldAlert className="h-3.5 w-3.5" />
          Findings
        </Button>
        <Button
          size="sm"
          variant={tab === "scans" ? "secondary" : "ghost"}
          onClick={() => setTab("scans")}
        >
          <Activity className="h-3.5 w-3.5" />
          Scan History
        </Button>
        {project.kind === "github" && (
          <Button
            size="sm"
            variant={tab === "pulls" ? "secondary" : "ghost"}
            onClick={() => setTab("pulls")}
          >
            <GitPullRequest className="h-3.5 w-3.5" />
            Pull Requests
          </Button>
        )}
        <Button
          size="sm"
          variant={tab === "manual" ? "secondary" : "ghost"}
          onClick={() => setTab("manual")}
        >
          <Play className="h-3.5 w-3.5" />
          Manual Scan
        </Button>
      </div>

      {/* Findings Tab */}
      {tab === "findings" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setOffset(0);
                }}
                placeholder="Search title, file path, or rule ID..."
                className="h-8 w-full rounded-lg border border-slate-700 bg-slate-900 pl-8 pr-3 text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <select
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as FindingStatus | "");
                setOffset(0);
              }}
              className="h-8 rounded-lg border border-slate-700 bg-slate-900 px-2.5 text-xs text-slate-200"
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
              className="h-8 rounded-lg border border-slate-700 bg-slate-900 px-2.5 text-xs text-slate-200"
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
              className="h-8 rounded-lg border border-slate-700 bg-slate-900 px-2.5 text-xs text-slate-200"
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
            />
          ) : (
            <Card>
              <div className="divide-y divide-slate-800/80">
                {findingsQuery.data?.items.map((finding) => (
                  <Link
                    key={finding.id}
                    to={`/findings/${finding.id}`}
                    className="flex flex-col gap-2 px-5 py-3.5 transition-colors hover:bg-slate-800/30 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <FindingStatusBadge status={finding.status} />
                        <Badge variant="outline">{finding.source}</Badge>
                        <span className="truncate text-sm font-medium text-white">
                          {finding.title}
                        </span>
                      </div>
                      <p className="truncate font-mono text-xs text-slate-400">
                        {finding.file_path} · {finding.rule_id}
                      </p>
                    </div>
                    <span className="shrink-0 text-xs text-slate-500">
                      {formatRelativeTime(finding.last_seen_at)}
                    </span>
                  </Link>
                ))}
              </div>
              {findingsQuery.data && findingsQuery.data.total > limit && (
                <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-400">
                  <span>
                    Showing {offset + 1}–
                    {Math.min(offset + limit, findingsQuery.data.total)} of{" "}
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
            />
          ) : (
            <Card>
              <div className="divide-y divide-slate-800/80">
                {scansQuery.data?.items.map((scan) => (
                  <Link
                    key={scan.id}
                    to={`/scans/${scan.id}`}
                    className="flex items-center justify-between px-5 py-3.5 text-xs transition-colors hover:bg-slate-800/30"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <ScanStatusBadge status={scan.status} />
                        <span className="font-mono text-slate-200">
                          {scan.trigger === "pull_request" && scan.pr
                            ? `PR #${scan.pr.number}${scan.pr.title ? ` — ${scan.pr.title}` : ""}`
                            : scan.trigger}
                        </span>
                      </div>
                      <p className="font-mono text-[11px] text-slate-500">
                        {scan.id} · {formatRelativeTime(scan.created_at)}
                      </p>
                    </div>
                    <div className="text-right font-mono text-slate-400">
                      <div>{scan.counts?.findings ?? 0} findings</div>
                      <div className="text-[11px] text-slate-500">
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
          {prScanMutation.isError && <ErrorAlert error={prScanMutation.error} />}
          {pullsQuery.isLoading ? (
            <LoadingState label="Loading pull requests from GitHub..." />
          ) : pullsQuery.isError ? (
            <ErrorAlert error={pullsQuery.error} onRetry={() => void pullsQuery.refetch()} />
          ) : pullsQuery.data && pullsQuery.data.items.length === 0 ? (
            <EmptyState
              title="No open pull requests"
              description="Open pull requests on the connected GitHub repository will appear here."
            />
          ) : (
            <Card>
              <div className="divide-y divide-slate-800/80">
                {pullsQuery.data?.items.map((pr) => (
                  <div
                    key={pr.number}
                    className="flex flex-col gap-3 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs text-indigo-400">#{pr.number}</span>
                        <span className="truncate text-sm font-medium text-white">
                          {pr.title}
                        </span>
                        {pr.draft && <Badge variant="muted">draft</Badge>}
                      </div>
                      <p className="font-mono text-xs text-slate-400">
                        {pr.head_ref || "head"} → {pr.base_ref || "base"} ·{" "}
                        {pr.head_sha.slice(0, 7)}
                        {pr.author_login ? ` · @${pr.author_login}` : ""}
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
                ))}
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
                <label htmlFor="scan-file-path" className="text-xs font-medium text-slate-300">
                  Relative File Path
                </label>
                <input
                  id="scan-file-path"
                  type="text"
                  required
                  value={filePath}
                  onChange={(e) => setFilePath(e.target.value)}
                  className="h-9 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 font-mono text-xs text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="scan-file-content" className="text-xs font-medium text-slate-300">
                  Source Content
                </label>
                <textarea
                  id="scan-file-content"
                  rows={10}
                  required
                  value={fileContent}
                  onChange={(e) => setFileContent(e.target.value)}
                  placeholder="Paste source code to analyze..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={runAi}
                  onChange={(e) => setRunAi(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950"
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
  );
}
