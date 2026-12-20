import { useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  FolderGit2,
  GitBranch,
  Github,
  LayoutGrid,
  List,
  Plus,
  RefreshCw,
  Search,
} from "lucide-react";
import { api } from "@/lib/api";
import { cn, formatRelativeTime } from "@/lib/utils";
import { Badge, ScanStatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { PageTransition, StaggerItem } from "@/components/ui/Motion";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";
import { useToast } from "@/components/ui/Toast";

const LANGUAGE_DOT_COLORS: Record<string, string> = {
  Python: "#6FA9A3",
  TypeScript: "#8CBF9B",
  JavaScript: "#D9B04A",
  Go: "#7BC68F",
  Rust: "#E58A4A",
};

function ProjectLanguageBadge({ language }: { language?: string | null }) {
  if (!language) {
    return (
      <span className="inline-flex items-center gap-1.5 text-[11px] text-[var(--text-subtle)]">
        <span className="h-2 w-2 rounded-full bg-[var(--border-strong)]" aria-hidden="true" />
        Unknown language
      </span>
    );
  }
  const color = LANGUAGE_DOT_COLORS[language] ?? "var(--accent-sand)";
  return (
    <span className="inline-flex items-center gap-1.5 font-mono-code text-[11px] text-[var(--text-muted)]">
      <span
        className="h-2 w-2 rounded-full"
        style={{ backgroundColor: color }}
        aria-hidden="true"
      />
      {language}
    </span>
  );
}

function ProjectLastScanBadge({ project }: { project: { last_scan?: import("@/types/api").ProjectLastScanSummary | null } }) {
  const ls = project.last_scan;
  if (!ls) {
    return <span className="text-[11px] text-[var(--text-subtle)]">No scans yet</span>;
  }
  const counts = ls.counts ?? {};
  const crit = counts.critical ?? 0;
  const high = counts.high ?? 0;
  const med = counts.medium ?? 0;
  const low = counts.low ?? 0;
  const info = counts.info ?? 0;
  const sevTotal = crit + high + med + low + info;
  const totalFindings = counts.findings ?? sevTotal;

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <ScanStatusBadge status={ls.status} />
        <span className="font-mono-code text-[11px] tabular-nums text-[var(--text-muted)]">
          {totalFindings} {totalFindings === 1 ? "finding" : "findings"} ·{" "}
          {formatRelativeTime(ls.created_at)}
        </span>
      </div>
      {sevTotal > 0 && (
        <div
          className="flex h-1.5 w-full overflow-hidden rounded-full bg-[var(--surface-3)]"
          title={`critical: ${crit}, high: ${high}, medium: ${med}, low: ${low}, info: ${info}`}
        >
          {crit > 0 && (
            <div style={{ width: `${(crit / sevTotal) * 100}%`, backgroundColor: "var(--severity-critical)" }} />
          )}
          {high > 0 && (
            <div style={{ width: `${(high / sevTotal) * 100}%`, backgroundColor: "var(--severity-high)" }} />
          )}
          {med > 0 && (
            <div style={{ width: `${(med / sevTotal) * 100}%`, backgroundColor: "var(--severity-medium)" }} />
          )}
          {low > 0 && (
            <div style={{ width: `${(low / sevTotal) * 100}%`, backgroundColor: "var(--severity-low)" }} />
          )}
          {info > 0 && (
            <div style={{ width: `${(info / sevTotal) * 100}%`, backgroundColor: "var(--severity-info)" }} />
          )}
        </div>
      )}
    </div>
  );
}

export function ProjectsPage() {
  const queryClient = useQueryClient();
  const { notify } = useToast();

  const [kindFilter, setKindFilter] = useState<"all" | "github" | "manual">("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [viewMode, setViewMode] = useState<"grid" | "table">("grid");
  const [showCreateManual, setShowCreateManual] = useState(false);
  const [manualName, setManualName] = useState("");
  const [manualBranch, setManualBranch] = useState("main");
  const [selectedInstallId, setSelectedInstallId] = useState<string>("");

  const projectsQuery = useQuery({
    queryKey: ["projects", kindFilter],
    queryFn: () =>
      api.projects.list({
        kind: kindFilter === "all" ? undefined : [kindFilter],
        limit: 100,
      }),
  });

  const installationsQuery = useQuery({
    queryKey: ["github", "installations"],
    queryFn: () => api.github.listInstallations(),
  });

  const installReposQuery = useQuery({
    queryKey: ["github", "repositories", selectedInstallId],
    queryFn: () => api.github.listRepositories(Number(selectedInstallId)),
    enabled: Boolean(selectedInstallId),
  });

  const createManualMutation = useMutation({
    mutationFn: () =>
      api.projects.createManual({
        name: manualName.trim(),
        default_branch: manualBranch.trim() || "main",
      }),
    onSuccess: async (project) => {
      notify(`Created manual project "${project.name}".`);
      setManualName("");
      setShowCreateManual(false);
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const connectRepoMutation = useMutation({
    mutationFn: ({ installationId, githubRepoId }: { installationId: string; githubRepoId: number }) =>
      api.github.connectRepository(Number(installationId), { github_repo_id: githubRepoId }),
    onSuccess: async (project) => {
      notify(`Connected ${project.full_name || project.name}.`);
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
      await queryClient.invalidateQueries({ queryKey: ["github", "repositories"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const installAppMutation = useMutation({
    mutationFn: () => api.github.getInstallUrl(),
    onSuccess: (data) => {
      window.location.assign(data.install_url);
    },
  });

  const handleManualSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!manualName.trim()) return;
    createManualMutation.mutate();
  };

  const installations = installationsQuery.data?.items ?? [];

  const filteredProjects = useMemo(() => {
    const items = projectsQuery.data?.items ?? [];
    const q = searchTerm.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.full_name?.toLowerCase().includes(q) ?? false) ||
        (p.default_branch?.toLowerCase().includes(q) ?? false)
    );
  }, [projectsQuery.data?.items, searchTerm]);

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="font-serif-display text-3xl text-[var(--text)]">Repositories</h1>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              Connect GitHub App repositories or manage manual security scan workspaces.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => installAppMutation.mutate()}
              disabled={installAppMutation.isPending}
            >
              <Github className="h-3.5 w-3.5" />
              {installAppMutation.isPending ? "Redirecting..." : "Install GitHub App"}
            </Button>
            <Button size="sm" onClick={() => setShowCreateManual((v) => !v)}>
              <Plus className="h-3.5 w-3.5" />
              New Manual Project
            </Button>
          </div>
        </div>

        {installAppMutation.isError && <ErrorAlert error={installAppMutation.error} />}
        {connectRepoMutation.isError && <ErrorAlert error={connectRepoMutation.error} />}

        {/* Create Manual Project Form */}
        {showCreateManual && (
          <Card>
            <CardHeader>
              <CardTitle>Create Manual Workspace</CardTitle>
              <CardDescription>
                Upload or paste source files directly for on-demand Semgrep, Gitleaks, and AI review.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {createManualMutation.isError && (
                <div className="mb-4">
                  <ErrorAlert error={createManualMutation.error} />
                </div>
              )}
              <form onSubmit={handleManualSubmit} className="flex flex-col gap-3 sm:flex-row sm:items-end">
                <div className="flex-1 space-y-1">
                  <label htmlFor="manual-name" className="text-xs font-medium text-[var(--text-muted)]">
                    Project Name
                  </label>
                  <input
                    id="manual-name"
                    type="text"
                    required
                    value={manualName}
                    onChange={(e) => setManualName(e.target.value)}
                    placeholder="payments-service"
                    className="h-9 w-full rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] px-3 text-sm text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:border-[var(--primary)] focus:outline-none"
                  />
                </div>
                <div className="w-full space-y-1 sm:w-44">
                  <label htmlFor="manual-branch" className="text-xs font-medium text-[var(--text-muted)]">
                    Default Branch
                  </label>
                  <input
                    id="manual-branch"
                    type="text"
                    value={manualBranch}
                    onChange={(e) => setManualBranch(e.target.value)}
                    placeholder="main"
                    className="h-9 w-full rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] px-3 font-mono-code text-sm text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:border-[var(--primary)] focus:outline-none"
                  />
                </div>
                <div className="flex gap-2">
                  <Button type="submit" size="md" disabled={createManualMutation.isPending}>
                    {createManualMutation.isPending ? "Creating..." : "Create"}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="md"
                    onClick={() => setShowCreateManual(false)}
                  >
                    Cancel
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>
        )}

        {/* GitHub App Repository Browser */}
        {installations.length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle>Connect from GitHub App Installation</CardTitle>
              <CardDescription>
                Select an installation to browse and connect available repositories.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                {installations.map((inst) => {
                  const idStr = String(inst.installation_id);
                  const active = selectedInstallId === idStr;
                  return (
                    <Button
                      key={inst.id}
                      size="sm"
                      variant={active ? "secondary" : "outline"}
                      onClick={() => setSelectedInstallId(idStr)}
                    >
                      <Github className="h-3.5 w-3.5" />
                      {inst.account_login} ({inst.account_type})
                    </Button>
                  );
                })}
                {selectedInstallId && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void installReposQuery.refetch()}
                    disabled={installReposQuery.isFetching}
                  >
                    <RefreshCw
                      className={cn("h-3.5 w-3.5", installReposQuery.isFetching && "animate-spin")}
                    />
                    Refresh
                  </Button>
                )}
              </div>

              {selectedInstallId && (
                <div>
                  {installReposQuery.isLoading ? (
                    <LoadingState label="Loading installation repositories..." />
                  ) : installReposQuery.isError ? (
                    <ErrorAlert
                      error={installReposQuery.error}
                      onRetry={() => void installReposQuery.refetch()}
                    />
                  ) : installReposQuery.data && installReposQuery.data.items.length === 0 ? (
                    <EmptyState
                      title="No repositories visible"
                      description="Grant repository access to the Sentinel GitHub App on GitHub, then refresh."
                    />
                  ) : (
                    <div className="divide-y divide-[var(--border)] rounded-[10px] border border-[var(--border)] bg-[var(--surface-2)]">
                      {installReposQuery.data?.items.map((repo) => (
                        <div
                          key={repo.id}
                          className="flex items-center justify-between gap-4 px-4 py-2.5 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="truncate font-mono-code font-medium text-[var(--text)]">
                                {repo.full_name}
                              </span>
                              {repo.private && <Badge variant="muted">private</Badge>}
                              {repo.language && <Badge variant="outline">{repo.language}</Badge>}
                            </div>
                            <span className="text-[11px] text-[var(--text-subtle)]">
                              default branch: {repo.default_branch}
                            </span>
                          </div>
                          {repo.connected && repo.project_id ? (
                            <Link to={`/projects/${repo.project_id}`}>
                              <Button variant="outline" size="sm">
                                Open Project
                              </Button>
                            </Link>
                          ) : (
                            <Button
                              size="sm"
                              disabled={connectRepoMutation.isPending}
                              onClick={() =>
                                connectRepoMutation.mutate({
                                  installationId: selectedInstallId,
                                  githubRepoId: repo.id,
                                })
                              }
                            >
                              Connect
                            </Button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* Filter & Search Bar */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            {(["all", "github", "manual"] as const).map((k) => (
              <Button
                key={k}
                size="sm"
                variant={kindFilter === k ? "secondary" : "ghost"}
                onClick={() => setKindFilter(k)}
              >
                {k === "all" ? "All" : k === "github" ? "GitHub" : "Manual"}
              </Button>
            ))}
            {projectsQuery.data && (
              <span className="ml-1 font-mono-code text-[11px] text-[var(--text-subtle)]">
                {filteredProjects.length}{" "}
                {filteredProjects.length === 1 ? "repository" : "repositories"}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <div className="relative min-w-[200px] flex-1 sm:w-64">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[var(--text-subtle)]" />
              <input
                type="search"
                aria-label="Search repositories"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search repositories..."
                className="h-8 w-full rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] pl-8 pr-3 text-xs text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:border-[var(--primary)] focus:outline-none"
              />
            </div>
            <div className="flex items-center rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] p-0.5">
              <button
                type="button"
                aria-label="Grid view"
                aria-pressed={viewMode === "grid"}
                onClick={() => setViewMode("grid")}
                className={cn(
                  "rounded-[6px] p-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]",
                  viewMode === "grid"
                    ? "bg-[var(--surface-3)] text-[var(--text)]"
                    : "text-[var(--text-subtle)] hover:text-[var(--text)]"
                )}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                aria-label="Table view"
                aria-pressed={viewMode === "table"}
                onClick={() => setViewMode("table")}
                className={cn(
                  "rounded-[6px] p-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]",
                  viewMode === "table"
                    ? "bg-[var(--surface-3)] text-[var(--text)]"
                    : "text-[var(--text-subtle)] hover:text-[var(--text)]"
                )}
              >
                <List className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* Projects List */}
        {projectsQuery.isLoading ? (
          <LoadingState label="Loading repositories..." />
        ) : projectsQuery.isError ? (
          <ErrorAlert error={projectsQuery.error} onRetry={() => void projectsQuery.refetch()} />
        ) : filteredProjects.length === 0 ? (
          <EmptyState
            title="No projects match this filter"
            description="Create a manual project or install the Sentinel GitHub App to connect a repository."
            icon={<FolderGit2 className="h-5 w-5" strokeWidth={1.5} />}
          />
        ) : viewMode === "grid" ? (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {filteredProjects.map((project, idx) => (
              <StaggerItem key={project.id} index={idx}>
                <Link to={`/projects/${project.id}`} className="block h-full">
                  <Card className="h-full transition-all duration-150 hover:-translate-y-0.5 hover:border-[var(--border-strong)] hover:bg-[var(--surface-2)]">
                    <CardContent className="flex h-full flex-col justify-between gap-4 p-5">
                      <div className="space-y-2">
                        <div className="flex items-start justify-between gap-2">
                          <h2 className="truncate text-sm font-semibold text-[var(--text)]">
                            {project.name}
                          </h2>
                          <Badge variant={project.status === "active" ? "success" : "warning"}>
                            {project.status}
                          </Badge>
                        </div>
                        <p className="truncate font-mono-code text-xs text-[var(--text-muted)]">
                          {project.full_name || "Manual workspace"}
                        </p>
                        <ProjectLanguageBadge language={project.primary_language} />
                      </div>
                      <div className="space-y-3 border-t border-[var(--border)] pt-3">
                        <ProjectLastScanBadge project={project} />
                        <div className="flex items-center justify-between text-[11px] text-[var(--text-subtle)]">
                          <span className="inline-flex items-center gap-1 rounded bg-[var(--surface-2)] px-1.5 py-0.5 font-mono-code text-[var(--text-muted)]">
                            <GitBranch className="h-3 w-3" />
                            {project.default_branch || "main"}
                          </span>
                          <span className="uppercase tracking-wider">{project.kind}</span>
                          <span>{formatRelativeTime(project.updated_at)}</span>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                </Link>
              </StaggerItem>
            ))}
          </div>
        ) : (
          <Card className="overflow-hidden">
            <div className="divide-y divide-[var(--border)]">
              {filteredProjects.map((project) => (
                <Link
                  key={project.id}
                  to={`/projects/${project.id}`}
                  className="flex flex-col gap-2 px-5 py-3.5 text-xs transition-colors hover:bg-[var(--surface-2)] sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium text-[var(--text)]">
                        {project.name}
                      </span>
                      <Badge variant={project.status === "active" ? "success" : "warning"}>
                        {project.status}
                      </Badge>
                      <Badge variant="outline">{project.kind}</Badge>
                    </div>
                    <p className="truncate font-mono-code text-[var(--text-muted)]">
                      {project.full_name || "Manual workspace"}
                    </p>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-4 text-[var(--text-subtle)]">
                    <ProjectLanguageBadge language={project.primary_language} />
                    {project.last_scan ? (
                      <ScanStatusBadge status={project.last_scan.status} />
                    ) : (
                      <span>No scans</span>
                    )}
                    <span className="inline-flex items-center gap-1 font-mono-code text-[var(--text-muted)]">
                      <GitBranch className="h-3 w-3" />
                      {project.default_branch || "main"}
                    </span>
                    <span>{formatRelativeTime(project.updated_at)}</span>
                  </div>
                </Link>
              ))}
            </div>
          </Card>
        )}
      </div>
    </PageTransition>
  );
}
