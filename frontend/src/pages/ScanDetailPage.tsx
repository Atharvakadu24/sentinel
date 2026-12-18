import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { motion } from "framer-motion";
import { ArrowLeft, RefreshCw, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { formatDurationMs, formatRelativeTime } from "@/lib/utils";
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

export function ScanDetailPage() {
  const { scanId = "" } = useParams<{ scanId: string }>();
  const queryClient = useQueryClient();
  const [inDiffOnly, setInDiffOnly] = useState(false);

  const scanQuery = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.scans.get(scanId),
    enabled: Boolean(scanId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "queued" || status === "running" ? 2000 : false;
    },
  });

  const findingsQuery = useQuery({
    queryKey: ["scan-findings", scanId, inDiffOnly],
    queryFn: () =>
      api.scans.listFindings(scanId, {
        in_diff: inDiffOnly ? true : undefined,
        limit: 50,
      }),
    enabled: Boolean(scanId),
  });

  useEffect(() => {
    const status = scanQuery.data?.status;
    if (status === "succeeded" || status === "partial") {
      void queryClient.invalidateQueries({ queryKey: ["scan-findings", scanId] });
    }
  }, [queryClient, scanId, scanQuery.data?.status]);

  const cancelMutation = useMutation({
    mutationFn: () => api.scans.cancel(scanId),
    onSuccess: (updated) => {
      queryClient.setQueryData(["scan", scanId], updated);
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  if (scanQuery.isLoading) {
    return <LoadingState label="Loading scan details..." />;
  }

  if (scanQuery.isError) {
    return <ErrorAlert error={scanQuery.error} onRetry={() => void scanQuery.refetch()} />;
  }

  const scan = scanQuery.data!;
  const isActive = scan.status === "queued" || scan.status === "running";

  return (
    <PageTransition>
      <div className="space-y-6">
        {isActive && (
          <div className="overflow-hidden rounded-full bg-zinc-800/80">
            <motion.div
              className="h-1 w-1/3 rounded-full bg-indigo-500"
              animate={{ x: ["-100%", "300%"] }}
              transition={{ duration: 1.4, repeat: Infinity, ease: "easeInOut" }}
            />
          </div>
        )}
      <div className="space-y-2">
        <Link
          to={`/projects/${scan.project_id}`}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Project
        </Link>

        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="font-mono text-base font-semibold text-white">
                Scan {scan.id.slice(0, 8)}
              </h1>
              <ScanStatusBadge status={scan.status} />
              <Badge variant="outline">{scan.trigger}</Badge>
              {scan.pr && (
                <>
                  <Badge variant="default">
                    PR #{scan.pr.number}
                    {scan.pr.head_sha ? ` · ${scan.pr.head_sha.slice(0, 7)}` : ""}
                  </Badge>
                  <ReportStatusBadge status={scan.report_status} />
                </>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Queued {formatRelativeTime(scan.queued_at)} · Duration{" "}
              {formatDurationMs(scan.duration_ms)}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                void scanQuery.refetch();
                void findingsQuery.refetch();
              }}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
            {isActive && (
              <Button
                variant="danger"
                size="sm"
                disabled={cancelMutation.isPending}
                onClick={() => cancelMutation.mutate()}
              >
                <XCircle className="h-3.5 w-3.5" />
                {cancelMutation.isPending ? "Canceling..." : "Cancel Scan"}
              </Button>
            )}
          </div>
        </div>
      </div>

      {cancelMutation.isError && <ErrorAlert error={cancelMutation.error} />}

      {scan.status === "partial" && (
        <div
          role="status"
          className="rounded-lg border border-amber-500/30 bg-amber-950/25 p-4 text-xs text-amber-200"
        >
          <p className="font-semibold text-amber-100">Partial Analysis</p>
          <p className="mt-1 text-amber-300/90">
            One or more scanner or AI review components were incomplete. Findings below reflect completed components only.
          </p>
        </div>
      )}

      {scan.error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-950/30 p-4 text-xs text-rose-200">
          <p className="font-mono font-semibold text-rose-100">{scan.error.code}</p>
          <p className="mt-1 text-rose-300">{scan.error.message}</p>
        </div>
      )}

      {/* Summary Cards */}
      <div className="grid gap-4 sm:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-slate-400">Findings</p>
            <p className="mt-1 font-mono text-xl font-semibold text-white">
              {scan.counts?.findings ?? 0}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-slate-400">Critical / High</p>
            <p className="mt-1 font-mono text-xl font-semibold text-rose-300">
              {(scan.counts?.critical ?? 0) + (scan.counts?.high ?? 0)}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-slate-400">Files Submitted</p>
            <p className="mt-1 font-mono text-xl font-semibold text-white">
              {scan.files_summary?.length ?? 0}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs text-zinc-400">PR Report Status</p>
            <div className="mt-2">
              <ReportStatusBadge status={scan.report_status} />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Files Summary */}
      {scan.files_summary && scan.files_summary.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Submitted Files</CardTitle>
            <CardDescription>
              Files staged for static analysis and any deterministic skip reasons.
            </CardDescription>
          </CardHeader>
          <CardContent className="divide-y divide-slate-800/80 p-0">
            {scan.files_summary.map((file) => (
              <div
                key={file.path}
                className="flex items-center justify-between px-5 py-2.5 text-xs"
              >
                <span className="font-mono text-slate-200">{file.path}</span>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-slate-500">{file.byte_size} B</span>
                  {file.scanned ? (
                    <Badge variant="success">scanned</Badge>
                  ) : (
                    <Badge variant="warning">{file.skip_reason || "skipped"}</Badge>
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Findings List */}
      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <div>
            <CardTitle>Scan Findings</CardTitle>
            <CardDescription>
              Findings observed during this scan run.
            </CardDescription>
          </div>
          {scan.trigger === "pull_request" && (
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={inDiffOnly}
                onChange={(e) => setInDiffOnly(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950"
              />
              In-diff only
            </label>
          )}
        </CardHeader>
        <CardContent className="p-0">
          {findingsQuery.isLoading ? (
            <LoadingState label="Loading scan findings..." />
          ) : findingsQuery.isError ? (
            <div className="p-4">
              <ErrorAlert
                error={findingsQuery.error}
                onRetry={() => void findingsQuery.refetch()}
              />
            </div>
          ) : findingsQuery.data && findingsQuery.data.items.length === 0 ? (
            <div className="p-6">
              <EmptyState
                title={isActive ? "Scan in progress" : "No findings detected"}
                description={
                  isActive
                    ? "Results will appear automatically once the isolated container finishes."
                    : "Zero findings matched the current filter."
                }
              />
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {findingsQuery.data?.items.map((f) => (
                <Link
                  key={f.id}
                  to={`/findings/${f.id}`}
                  className="flex flex-col gap-1.5 px-5 py-3.5 transition-colors hover:bg-slate-800/30 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <FindingStatusBadge status={f.status} />
                      <Badge variant="outline">{f.source}</Badge>
                      <span className="truncate text-sm font-medium text-white">
                        {f.title}
                      </span>
                    </div>
                    <p className="truncate font-mono text-xs text-slate-400">
                      {f.file_path} · {f.rule_id}
                    </p>
                  </div>
                  <span className="shrink-0 font-mono text-xs text-slate-500">
                    {f.confidence || "medium"} confidence
                  </span>
                </Link>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
    </PageTransition>
  );
}
