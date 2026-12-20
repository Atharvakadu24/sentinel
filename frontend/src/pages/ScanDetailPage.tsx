import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { motion, useReducedMotion } from "framer-motion";
import { ArrowLeft, RefreshCw, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { cn, formatDurationMs, formatRelativeTime } from "@/lib/utils";
import type { FindingSeverity } from "@/types/api";
import { StaggerItem } from "@/design-system/motion";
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

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function ScanDetailPage() {
  const { scanId = "" } = useParams<{ scanId: string }>();
  const queryClient = useQueryClient();
  const reduce = useReducedMotion();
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

  const sortedFindings = useMemo(() => {
    const items = [...(findingsQuery.data?.items ?? [])];
    items.sort((a, b) => {
      const ra = SEVERITY_ORDER[a.severity ?? "info"] ?? 99;
      const rb = SEVERITY_ORDER[b.severity ?? "info"] ?? 99;
      return ra - rb;
    });
    return items;
  }, [findingsQuery.data?.items]);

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
        {isActive && !reduce && (
          <div className="overflow-hidden rounded-full bg-[var(--surface-3)]">
            <motion.div
              className="h-1 w-1/3 rounded-full bg-[var(--primary)]"
              animate={{ x: ["-100%", "300%"] }}
              transition={{ duration: 1.4, repeat: Infinity, ease: "easeInOut" }}
            />
          </div>
        )}

        <div className="space-y-2.5">
          <Link
            to={`/projects/${scan.project_id}`}
            className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
          >
            <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.5} />
            Back to Project
          </Link>

          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="font-serif-display text-3xl text-[var(--text)]">
                  Scan <span className="font-mono-code text-xl">{scan.id.slice(0, 8)}</span>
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
              <p className="mt-1 text-xs text-[var(--text-muted)]">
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
                <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
                Refresh
              </Button>
              {isActive && (
                <Button
                  variant="danger"
                  size="sm"
                  disabled={cancelMutation.isPending}
                  onClick={() => cancelMutation.mutate()}
                >
                  <XCircle className="h-3.5 w-3.5" strokeWidth={1.5} />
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
            className="rounded-[10px] border border-[color-mix(in_srgb,var(--warning)_35%,transparent)] bg-[color-mix(in_srgb,var(--warning)_10%,transparent)] p-4 text-xs"
          >
            <p className="font-semibold text-[var(--warning)]">Partial Analysis</p>
            <p className="mt-1 text-[var(--text-muted)]">
              One or more scanner or AI review components were incomplete. Findings below reflect
              completed components only.
            </p>
          </div>
        )}

        {scan.error && (
          <div className="rounded-[10px] border border-[color-mix(in_srgb,var(--danger)_35%,transparent)] bg-[color-mix(in_srgb,var(--danger)_10%,transparent)] p-4 text-xs">
            <p className="font-mono-code font-semibold text-[var(--danger)]">{scan.error.code}</p>
            <p className="mt-1 text-[var(--text)]">{scan.error.message}</p>
          </div>
        )}

        {/* Summary Cards */}
        <div className="grid gap-4 sm:grid-cols-4">
          <Card>
            <CardContent className="p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                Findings
              </p>
              <p className="mt-1 font-mono-code text-2xl font-semibold tabular-nums text-[var(--text)]">
                {scan.counts?.findings ?? 0}
              </p>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                Critical / High
              </p>
              <p className="mt-1 font-mono-code text-2xl font-semibold tabular-nums text-[var(--severity-critical)]">
                {(scan.counts?.critical ?? 0) + (scan.counts?.high ?? 0)}
              </p>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                Files Submitted
              </p>
              <p className="mt-1 font-mono-code text-2xl font-semibold tabular-nums text-[var(--text)]">
                {scan.files_summary?.length ?? 0}
              </p>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <p className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                PR Report Status
              </p>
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
            <CardContent className="divide-y divide-[var(--border)] p-0">
              {scan.files_summary.map((file) => (
                <div
                  key={file.path}
                  className="flex items-center justify-between px-5 py-2.5 text-xs"
                >
                  <span className="font-mono-code text-[var(--text)]">{file.path}</span>
                  <div className="flex items-center gap-3">
                    <span className="font-mono-code text-[var(--text-subtle)]">
                      {file.byte_size} B
                    </span>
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
                Findings observed during this scan run, ordered by severity.
              </CardDescription>
            </div>
            {scan.trigger === "pull_request" && (
              <label className="flex items-center gap-2 text-xs text-[var(--text)]">
                <input
                  type="checkbox"
                  checked={inDiffOnly}
                  onChange={(e) => setInDiffOnly(e.target.checked)}
                  className="rounded border-[var(--border-strong)] bg-[var(--canvas)] accent-[var(--primary)]"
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
            ) : sortedFindings.length === 0 ? (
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
              <div className="divide-y divide-[var(--border)]">
                {sortedFindings.map((f, idx) => (
                  <StaggerItem key={f.id} index={idx}>
                    <Link
                      to={`/findings/${f.id}`}
                      className={cn(
                        "flex flex-col gap-1.5 px-5 py-3.5 transition-colors hover:bg-[var(--surface-2)] sm:flex-row sm:items-center sm:justify-between",
                        f.in_diff === true && "border-l-2 border-[var(--severity-high)]"
                      )}
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <FindingStatusBadge status={f.status} />
                          <Badge variant="outline">{f.source}</Badge>
                          {f.in_diff === true ? (
                            <Badge variant="default">in_diff</Badge>
                          ) : f.in_diff === false ? (
                            <Badge variant="muted">pre-existing</Badge>
                          ) : (
                            <Badge variant="outline">diff unknown</Badge>
                          )}
                          <span className="truncate text-sm font-medium text-[var(--text)]">
                            {f.title}
                          </span>
                        </div>
                        <p className="truncate font-mono-code text-xs text-[var(--text-muted)]">
                          {f.file_path} · {f.rule_id}
                        </p>
                      </div>
                      <span className="shrink-0 font-mono-code text-[11px] text-[var(--text-subtle)]">
                        {f.confidence ? `${f.confidence} confidence` : ""}
                      </span>
                    </Link>
                  </StaggerItem>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </PageTransition>
  );
}
