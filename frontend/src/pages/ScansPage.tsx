import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity } from "lucide-react";
import { api } from "@/lib/api";
import { formatDurationMs, formatRelativeTime } from "@/lib/utils";
import type { ScanStatus, ScanTrigger } from "@/types/api";
import { ScanStatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";

export function ScansPage() {
  const [statusFilter, setStatusFilter] = useState<ScanStatus | "">("");
  const [triggerFilter, setTriggerFilter] = useState<ScanTrigger | "">("");
  const [offset, setOffset] = useState(0);
  const limit = 20;

  const scansQuery = useQuery({
    queryKey: ["scans", statusFilter, triggerFilter, offset],
    queryFn: () =>
      api.scans.listAll({
        status: statusFilter ? [statusFilter] : undefined,
        trigger: triggerFilter ? [triggerFilter] : undefined,
        limit,
        offset,
      }),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-white">Scans</h1>
        <p className="text-xs text-slate-400">
          All manual and pull-request security scans across your repositories.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Filter scans by status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as ScanStatus | "");
            setOffset(0);
          }}
          className="h-8 rounded-lg border border-slate-700 bg-slate-900 px-2.5 text-xs text-slate-200"
        >
          <option value="">All statuses</option>
          <option value="queued">Queued</option>
          <option value="running">Running</option>
          <option value="succeeded">Succeeded</option>
          <option value="partial">Partial</option>
          <option value="failed">Failed</option>
          <option value="canceled">Canceled</option>
          <option value="superseded">Superseded</option>
        </select>

        <select
          aria-label="Filter scans by trigger"
          value={triggerFilter}
          onChange={(e) => {
            setTriggerFilter(e.target.value as ScanTrigger | "");
            setOffset(0);
          }}
          className="h-8 rounded-lg border border-slate-700 bg-slate-900 px-2.5 text-xs text-slate-200"
        >
          <option value="">All triggers</option>
          <option value="manual">Manual</option>
          <option value="pull_request">Pull request</option>
          <option value="rerun">Rerun</option>
        </select>
      </div>

      {scansQuery.isLoading ? (
        <LoadingState label="Loading scans..." />
      ) : scansQuery.isError ? (
        <ErrorAlert error={scansQuery.error} onRetry={() => void scansQuery.refetch()} />
      ) : scansQuery.data && scansQuery.data.items.length === 0 ? (
        <EmptyState
          title="No scans found"
          description="Submit a manual scan or trigger a PR scan from a repository page."
          icon={<Activity className="h-5 w-5" />}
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
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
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
                <div className="shrink-0 text-right font-mono text-slate-400">
                  <div>{scan.counts?.findings ?? 0} findings</div>
                  <div className="text-[11px] text-slate-500">
                    {formatDurationMs(scan.duration_ms)}
                  </div>
                </div>
              </Link>
            ))}
          </div>

          {scansQuery.data && scansQuery.data.total > limit && (
            <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3 text-xs text-slate-400">
              <span>
                Showing {offset + 1}–{Math.min(offset + limit, scansQuery.data.total)} of{" "}
                {scansQuery.data.total}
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
                  disabled={offset + limit >= scansQuery.data.total}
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
  );
}
