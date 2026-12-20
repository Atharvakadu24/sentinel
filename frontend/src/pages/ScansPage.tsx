import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { flexRender, type SortingState } from "@tanstack/react-table";
import {
  getCoreRowModel,
  getSortedRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from "@tanstack/react-table/legacy";
import { Activity, ArrowUpDown } from "lucide-react";
import { api } from "@/lib/api";
import { cn, formatDurationMs, formatRelativeTime } from "@/lib/utils";
import type { ScanListItem, ScanStatus, ScanTrigger, UserPreferencesResponse } from "@/types/api";
import { ReportStatusBadge, ScanStatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { EmptyState, ErrorAlert, LoadingState } from "@/components/ui/StateViews";

function useIsDesktop(): boolean {
  const [isDesktop, setIsDesktop] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(min-width: 768px)").matches
      : true
  );
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia("(min-width: 768px)");
    const onChange = () => setIsDesktop(mql.matches);
    mql.addEventListener("change", onChange);
    return () => mql.removeEventListener("change", onChange);
  }, []);
  return isDesktop;
}

export function ScansPage() {
  const isDesktop = useIsDesktop();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const cachedPrefs = queryClient.getQueryData<UserPreferencesResponse>(["me", "preferences"]);
  const [statusFilter, setStatusFilter] = useState<ScanStatus | "">("");
  const [triggerFilter, setTriggerFilter] = useState<ScanTrigger | "">("");
  const [offset, setOffset] = useState(0);
  const [dense, setDense] = useState(cachedPrefs?.dense_tables ?? false);
  const [sorting, setSorting] = useState<SortingState>([]);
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

  const columns = useMemo<LegacyColumnDef<ScanListItem>[]>(
    () => [
      {
        accessorKey: "status",
        header: "Status",
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <ScanStatusBadge status={row.original.status} />
            {row.original.pr && <ReportStatusBadge status={row.original.report_status} />}
          </div>
        ),
      },
      {
        id: "target",
        accessorFn: (row) =>
          row.trigger === "pull_request" && row.pr
            ? `PR #${row.pr.number}${row.pr.title ? ` — ${row.pr.title}` : ""}`
            : row.trigger,
        header: "Target / Trigger",
        cell: ({ row }) => (
          <div>
            <div className="font-mono-code text-xs text-[var(--text)]">
              {row.original.trigger === "pull_request" && row.original.pr
                ? `PR #${row.original.pr.number}${
                    row.original.pr.title ? ` — ${row.original.pr.title}` : ""
                  }`
                : row.original.trigger}
            </div>
            <div className="font-mono-code text-[11px] text-[var(--text-subtle)]">
              {row.original.id.slice(0, 8)}
            </div>
          </div>
        ),
      },
      {
        id: "findings",
        accessorFn: (row) => row.counts?.findings ?? 0,
        header: "Findings",
        cell: ({ row }) => (
          <span className="font-mono-code text-xs tabular-nums text-[var(--text)]">
            {row.original.counts?.findings ?? 0} findings
          </span>
        ),
      },
      {
        accessorKey: "duration_ms",
        header: "Duration",
        cell: ({ row }) => (
          <span className="font-mono-code text-xs tabular-nums text-[var(--text-muted)]">
            {formatDurationMs(row.original.duration_ms)}
          </span>
        ),
      },
      {
        accessorKey: "created_at",
        header: "Queued",
        cell: ({ row }) => (
          <span className="text-xs text-[var(--text-subtle)]">
            {formatRelativeTime(row.original.created_at)}
          </span>
        ),
      },
    ],
    []
  );

  const table = useLegacyTable({
    data: scansQuery.data?.items ?? [],
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="font-serif-display text-3xl text-[var(--text)]">Scans</h1>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              All manual and pull-request security scans across your repositories.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => setDense((d) => !d)}
            aria-pressed={dense}
          >
            {dense ? "Comfortable rows" : "Compact rows"}
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter scans by status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as ScanStatus | "");
              setOffset(0);
            }}
            className="h-8 rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2.5 text-xs text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
          >
            <option value="">All statuses</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="succeeded">Succeeded</option>
            <option value="partial">Partial</option>
            <option value="failed">Failed</option>
            <option value="canceled">Canceled</option>
            <option value="superseded">Superseded</option>
            <option value="skipped">Skipped</option>
          </select>

          <select
            aria-label="Filter scans by trigger"
            value={triggerFilter}
            onChange={(e) => {
              setTriggerFilter(e.target.value as ScanTrigger | "");
              setOffset(0);
            }}
            className="h-8 rounded-[8px] border border-[var(--border)] bg-[var(--surface-1)] px-2.5 text-xs text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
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
            icon={<Activity className="h-5 w-5" strokeWidth={1.5} />}
          />
        ) : (
          <Card className="overflow-hidden">
            {isDesktop ? (
              /* Desktop TanStack Table */
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead className="sticky top-0 border-b border-[var(--border)] bg-[var(--surface-2)] text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                    {table.getHeaderGroups().map((hg) => (
                      <tr key={hg.id}>
                        {hg.headers.map((header) => (
                          <th key={header.id} className="px-4 py-2.5">
                            <button
                              type="button"
                              onClick={header.column.getToggleSortingHandler()}
                              className="inline-flex items-center gap-1 hover:text-[var(--text)]"
                            >
                              {flexRender(header.column.columnDef.header, header.getContext())}
                              <ArrowUpDown className="h-3 w-3 opacity-60" />
                            </button>
                          </th>
                        ))}
                      </tr>
                    ))}
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {table.getRowModel().rows.map((row) => (
                      <tr
                        key={row.id}
                        onClick={() => navigate(`/scans/${row.original.id}`)}
                        className="cursor-pointer transition-colors hover:bg-[var(--surface-2)]"
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td
                            key={cell.id}
                            className={cn("px-4", dense ? "py-2" : "py-3.5")}
                          >
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              /* Mobile Stacked Cards */
              <div className="divide-y divide-[var(--border)]">
                {scansQuery.data?.items.map((scan) => (
                  <Link
                    key={scan.id}
                    to={`/scans/${scan.id}`}
                    className="flex items-center justify-between gap-3 px-4 py-3.5 text-xs transition-colors hover:bg-[var(--surface-2)]"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <ScanStatusBadge status={scan.status} />
                        {scan.pr && <ReportStatusBadge status={scan.report_status} />}
                      </div>
                      <p className="truncate font-mono-code text-[var(--text)]">
                        {scan.trigger === "pull_request" && scan.pr
                          ? `PR #${scan.pr.number}${scan.pr.title ? ` — ${scan.pr.title}` : ""}`
                          : scan.trigger}
                      </p>
                      <p className="font-mono-code text-[11px] text-[var(--text-subtle)]">
                        {scan.id.slice(0, 8)} · {formatRelativeTime(scan.created_at)}
                      </p>
                    </div>
                    <div className="shrink-0 text-right font-mono-code text-[var(--text-muted)]">
                      <div className="text-[var(--text)]">{scan.counts?.findings ?? 0} findings</div>
                      <div className="text-[11px]">{formatDurationMs(scan.duration_ms)}</div>
                    </div>
                  </Link>
                ))}
              </div>
            )}

            {scansQuery.data && scansQuery.data.total > limit && (
              <div className="flex items-center justify-between border-t border-[var(--border)] px-5 py-3 text-xs text-[var(--text-muted)]">
                <span>
                  Showing {offset + 1}–{Math.min(offset + limit, scansQuery.data.total)} of{" "}
                  {scansQuery.data.total}
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={offset === 0}
                    onClick={() => setOffset((o) => Math.max(0, o - limit))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={offset + limit >= scansQuery.data.total}
                    onClick={() => setOffset((o) => o + limit)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            )}
          </Card>
        )}
      </div>
    </PageTransition>
  );
}
