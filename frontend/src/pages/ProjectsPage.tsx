import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderGit2, GitBranch, Github, Plus } from "lucide-react";
import { api } from "@/lib/api";
import { formatRelativeTime } from "@/lib/utils";
import type { ProjectKind } from "@/types/api";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";

export function ProjectsPage() {
  const queryClient = useQueryClient();
  const [kindFilter, setKindFilter] = useState<ProjectKind | "all">("all");
  const [manualName, setManualName] = useState("");
  const [manualBranch, setManualBranch] = useState("main");
  const [selectedInstallId, setSelectedInstallId] = useState<number | null>(null);
  const [showCreateManual, setShowCreateManual] = useState(false);

  const projectsQuery = useQuery({
    queryKey: ["projects", kindFilter],
    queryFn: () =>
      api.projects.list({
        kind: kindFilter === "all" ? undefined : [kindFilter],
        limit: 50,
      }),
  });

  const installationsQuery = useQuery({
    queryKey: ["github", "installations"],
    queryFn: () => api.github.listInstallations(),
  });

  const reposQuery = useQuery({
    queryKey: ["github", "repositories", selectedInstallId],
    queryFn: () => api.github.listRepositories(selectedInstallId!),
    enabled: selectedInstallId !== null,
  });

  const createManualMutation = useMutation({
    mutationFn: () =>
      api.projects.createManual({
        name: manualName.trim(),
        default_branch: manualBranch.trim() || "main",
      }),
    onSuccess: () => {
      setManualName("");
      setShowCreateManual(false);
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const connectRepoMutation = useMutation({
    mutationFn: (vars: { installationId: number; githubRepoId: number }) =>
      api.github.connectRepository(vars.installationId, {
        github_repo_id: vars.githubRepoId,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      void queryClient.invalidateQueries({ queryKey: ["github", "repositories"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const installAppMutation = useMutation({
    mutationFn: () => api.github.getInstallUrl(),
    onSuccess: (res) => {
      window.location.assign(res.install_url);
    },
  });

  const handleManualSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!manualName.trim()) return;
    createManualMutation.mutate();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-white">Repositories</h1>
          <p className="text-xs text-slate-400">
            Connect GitHub App repositories or create manual projects for batch analysis.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => installAppMutation.mutate()}
            disabled={installAppMutation.isPending}
          >
            <Github className="h-3.5 w-3.5" />
            {installAppMutation.isPending ? "Opening GitHub..." : "Install GitHub App"}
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
            <CardTitle>Create Manual Project</CardTitle>
            <CardDescription>
              Submit code batches directly through the UI or API without a GitHub repository.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {createManualMutation.isError && (
              <div className="mb-3">
                <ErrorAlert error={createManualMutation.error} />
              </div>
            )}
            <form onSubmit={handleManualSubmit} className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <div className="flex-1 space-y-1">
                <label htmlFor="manual-name" className="text-xs font-medium text-slate-300">
                  Project Name
                </label>
                <input
                  id="manual-name"
                  type="text"
                  required
                  value={manualName}
                  onChange={(e) => setManualName(e.target.value)}
                  placeholder="payments-service"
                  className="h-9 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div className="w-full space-y-1 sm:w-44">
                <label htmlFor="manual-branch" className="text-xs font-medium text-slate-300">
                  Default Branch
                </label>
                <input
                  id="manual-branch"
                  type="text"
                  value={manualBranch}
                  onChange={(e) => setManualBranch(e.target.value)}
                  placeholder="main"
                  className="h-9 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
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

      {/* GitHub Installations & Repository Picker */}
      {installationsQuery.data && installationsQuery.data.items.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Connected GitHub Installations</CardTitle>
            <CardDescription>
              Select an installation to browse and connect accessible repositories.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap gap-2">
              {installationsQuery.data.items.map((inst) => (
                <Button
                  key={inst.id}
                  variant={selectedInstallId === inst.installation_id ? "primary" : "outline"}
                  size="sm"
                  onClick={() =>
                    setSelectedInstallId(
                      selectedInstallId === inst.installation_id ? null : inst.installation_id
                    )
                  }
                >
                  <Github className="h-3.5 w-3.5" />
                  {inst.account_login}
                  <Badge variant={inst.status === "active" ? "success" : "warning"}>
                    {inst.status}
                  </Badge>
                </Button>
              ))}
            </div>

            {selectedInstallId !== null && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                {reposQuery.isLoading ? (
                  <LoadingState label="Fetching installation repositories..." />
                ) : reposQuery.isError ? (
                  <ErrorAlert error={reposQuery.error} onRetry={() => void reposQuery.refetch()} />
                ) : reposQuery.data && reposQuery.data.items.length === 0 ? (
                  <p className="text-xs text-slate-400">
                    No repositories accessible under this installation.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-800">
                    {reposQuery.data?.items.map((repo) => (
                      <div
                        key={repo.id}
                        className="flex items-center justify-between gap-3 py-2.5 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="truncate font-mono font-medium text-slate-200">
                              {repo.full_name}
                            </span>
                            {repo.private && <Badge variant="muted">private</Badge>}
                          </div>
                          <span className="text-[11px] text-slate-500">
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

      {/* Filter Bar */}
      <div className="flex items-center gap-2">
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
      </div>

      {/* Projects List */}
      {projectsQuery.isLoading ? (
        <LoadingState label="Loading repositories..." />
      ) : projectsQuery.isError ? (
        <ErrorAlert
          error={projectsQuery.error}
          onRetry={() => void projectsQuery.refetch()}
        />
      ) : projectsQuery.data && projectsQuery.data.items.length === 0 ? (
        <EmptyState
          title="No projects match this filter"
          description="Create a manual project or install the Sentinel GitHub App to connect a repository."
          icon={<FolderGit2 className="h-5 w-5" />}
        />
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {projectsQuery.data?.items.map((project) => (
            <Link key={project.id} to={`/projects/${project.id}`}>
              <Card className="h-full transition-colors hover:border-indigo-500/50">
                <CardContent className="flex h-full flex-col justify-between gap-4 p-5">
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <h2 className="truncate text-sm font-semibold text-white">
                        {project.name}
                      </h2>
                      <Badge variant={project.status === "active" ? "success" : "warning"}>
                        {project.status}
                      </Badge>
                    </div>
                    <p className="truncate font-mono text-xs text-slate-400">
                      {project.full_name || "Manual workspace"}
                    </p>
                  </div>
                  <div className="flex items-center justify-between border-t border-slate-800/80 pt-3 text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1">
                      <GitBranch className="h-3 w-3" />
                      {project.default_branch || "main"}
                    </span>
                    <span className="uppercase">{project.kind}</span>
                    <span>{formatRelativeTime(project.updated_at)}</span>
                  </div>
                </CardContent>
              </Card>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
