import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, Copy, ExternalLink } from "lucide-react";
import { api } from "@/lib/api";
import { cn, formatRelativeTime } from "@/lib/utils";
import type { FindingStatus } from "@/types/api";
import { Badge, FindingStatusBadge, SeverityBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { ErrorAlert, LoadingState } from "@/components/ui/StateViews";
import { useToast } from "@/components/ui/Toast";

const STATUS_ACTIONS: { value: FindingStatus; label: string; requiresReason: boolean }[] = [
  { value: "accepted", label: "Accept Risk", requiresReason: true },
  { value: "dismissed", label: "Dismiss", requiresReason: true },
  { value: "false_positive", label: "False Positive", requiresReason: true },
  { value: "fixed", label: "Mark Fixed", requiresReason: false },
  { value: "open", label: "Reopen", requiresReason: false },
];

export function FindingDetailPage() {
  const { findingId = "" } = useParams<{ findingId: string }>();
  const queryClient = useQueryClient();
  const { notify } = useToast();

  const [targetStatus, setTargetStatus] = useState<FindingStatus>("accepted");
  const [reason, setReason] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const findingQuery = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.findings.get(findingId),
    enabled: Boolean(findingId),
  });

  useEffect(() => {
    const currentStatus = findingQuery.data?.status;
    if (!currentStatus) return;
    if (targetStatus === currentStatus) {
      const next = STATUS_ACTIONS.find((a) => a.value !== currentStatus);
      if (next) setTargetStatus(next.value);
    }
  }, [findingQuery.data?.status, targetStatus]);

  const historyQuery = useQuery({
    queryKey: ["finding-history", findingId],
    queryFn: () => api.findings.history(findingId, { limit: 20 }),
    enabled: Boolean(findingId),
  });

  const updateStatusMutation = useMutation({
    mutationFn: (vars: { nextStatus: FindingStatus; expectedStatus: FindingStatus }) =>
      api.findings.updateStatus(findingId, {
        status: vars.nextStatus,
        expected_status: vars.expectedStatus,
        reason: reason.trim() || undefined,
      }),
    onSuccess: (updated) => {
      setReason("");
      const msg = `Updated status to "${updated.status}".`;
      setSavedNotice(msg);
      notify(msg, "success");
      queryClient.setQueryData(["finding", findingId], updated);
      void queryClient.invalidateQueries({ queryKey: ["finding-history", findingId] });
      void queryClient.invalidateQueries({ queryKey: ["project-findings"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  if (findingQuery.isLoading) {
    return <LoadingState label="Loading finding details..." />;
  }

  if (findingQuery.isError) {
    return (
      <ErrorAlert error={findingQuery.error} onRetry={() => void findingQuery.refetch()} />
    );
  }

  const finding = findingQuery.data!;
  const availableActions = STATUS_ACTIONS.filter((a) => a.value !== finding.status);
  const selectedAction = availableActions.find((a) => a.value === targetStatus);

  const handleStatusSubmit = (e: FormEvent) => {
    e.preventDefault();
    setSavedNotice(null);
    setValidationError(null);
    const trimmedReason = reason.trim();
    if (selectedAction?.requiresReason && trimmedReason.length < 3) {
      setValidationError("Please provide a reason of at least 3 characters for this status.");
      return;
    }
    updateStatusMutation.mutate({
      nextStatus: targetStatus,
      expectedStatus: finding.status,
    });
  };

  const handleCopy = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      notify(`Copied ${label} to clipboard`, "info");
    } catch {
      // Clipboard unavailable in restricted contexts
    }
  };

  const snippetLines = finding.snippet ? finding.snippet.split("\n") : [];
  const baseLine = finding.snippet_start_line ?? finding.start_line ?? 1;

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="space-y-2.5">
          <Link
            to={`/projects/${finding.project_id}`}
            className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Project
          </Link>

          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <FindingStatusBadge status={finding.status} />
            <Badge variant="outline">{finding.source}</Badge>
            {finding.confidence && (
              <Badge variant="muted">{finding.confidence} confidence</Badge>
            )}
            {finding.in_diff !== null && (
              <Badge variant={finding.in_diff ? "default" : "muted"}>
                {finding.in_diff ? "in_diff" : "pre-existing"}
              </Badge>
            )}
          </div>

          <h1 className="text-lg font-semibold tracking-tight text-zinc-50">
            {finding.title}
          </h1>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-zinc-400">
            <span>
              {finding.file_path}
              {finding.start_line
                ? `:${finding.start_line}${
                    finding.end_line && finding.end_line !== finding.start_line
                      ? `-${finding.end_line}`
                      : ""
                  }`
                : ""}
            </span>
            <span className="text-zinc-600">·</span>
            <button
              type="button"
              onClick={() => void handleCopy("rule ID", finding.rule_id)}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-zinc-300 hover:bg-zinc-800"
              title="Copy rule ID"
            >
              <span>{finding.rule_id}</span>
              <Copy className="h-3 w-3 text-zinc-500" />
            </button>
            <span className="text-zinc-600">·</span>
            <button
              type="button"
              onClick={() => void handleCopy("fingerprint", finding.fingerprint)}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-300"
              title="Copy v1 fingerprint"
            >
              <span>fp:{finding.fingerprint.slice(0, 10)}</span>
              <Copy className="h-3 w-3" />
            </button>
          </div>
        </div>

        <div className="grid gap-6 lg:grid-cols-3">
          {/* Main Evidence Column */}
          <div className="space-y-6 lg:col-span-2">
            {finding.snippet && (
              <Card className="overflow-hidden border-zinc-800/80 bg-zinc-900/50">
                <CardHeader className="flex-row items-center justify-between">
                  <div>
                    <CardTitle>Code Evidence</CardTitle>
                    <CardDescription>
                      Sanitized source window (secrets are automatically redacted).
                    </CardDescription>
                  </div>
                  <span className="font-mono text-[11px] text-zinc-500">
                    {finding.file_path}
                  </span>
                </CardHeader>
                <div className="overflow-x-auto bg-zinc-950 py-2 font-mono text-xs leading-5">
                  {snippetLines.map((lineText, idx) => {
                    const lineNum = baseLine + idx;
                    const isHighlighted =
                      finding.start_line !== null &&
                      lineNum >= finding.start_line &&
                      lineNum <= (finding.end_line ?? finding.start_line);
                    return (
                      <div
                        key={lineNum}
                        className={cn(
                          "flex min-w-max px-4",
                          isHighlighted
                            ? "border-l-2 border-rose-500 bg-rose-500/10 text-zinc-100"
                            : "border-l-2 border-transparent text-zinc-400"
                        )}
                      >
                        <span
                          className={cn(
                            "mr-4 w-8 select-none text-right tabular-nums",
                            isHighlighted ? "text-rose-400" : "text-zinc-600"
                          )}
                        >
                          {lineNum}
                        </span>
                        <span className="whitespace-pre">{lineText || " "}</span>
                      </div>
                    );
                  })}
                </div>
              </Card>
            )}

            <Card className="border-zinc-800/80 bg-zinc-900/50">
              <CardHeader>
                <CardTitle>Analysis &amp; Remediation</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4 text-sm text-zinc-300">
                {finding.description && (
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                      Description
                    </h3>
                    <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-zinc-200">
                      {finding.description}
                    </p>
                  </div>
                )}
                {finding.remediation && (
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                      Remediation Guidance
                    </h3>
                    <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-zinc-200">
                      {finding.remediation}
                    </p>
                  </div>
                )}
                {finding.ai_assessment && (
                  <div className="rounded-lg border border-indigo-500/30 bg-indigo-950/20 p-3">
                    <h3 className="text-xs font-semibold text-indigo-300">
                      AI Grounded Assessment
                    </h3>
                    <p className="mt-1 text-xs text-zinc-300">
                      {String(
                        finding.ai_assessment.rationale || finding.ai_assessment.verdict || ""
                      )}
                    </p>
                  </div>
                )}
                {finding.references && finding.references.length > 0 && (
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                      References
                    </h3>
                    <div className="mt-1.5 flex flex-wrap gap-2">
                      {finding.references.map((ref, idx) =>
                        ref.url ? (
                          <a
                            key={idx}
                            href={ref.url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-indigo-300 hover:border-indigo-500"
                          >
                            {ref.id || ref.title || ref.type}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        ) : (
                          <Badge key={idx} variant="outline">
                            {ref.id || ref.title || ref.type}
                          </Badge>
                        )
                      )}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Triage & Audit Trail Column */}
          <div className="space-y-6">
            <Card className="border-zinc-800/80 bg-zinc-900/50">
              <CardHeader>
                <CardTitle>Lifecycle Triage</CardTitle>
                <CardDescription>
                  Optimistic concurrency (<code className="text-zinc-300">expected_status</code>)
                  and append-only audit logging.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {validationError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-xs text-amber-200"
                  >
                    {validationError}
                  </div>
                )}
                {updateStatusMutation.isError && (
                  <ErrorAlert error={updateStatusMutation.error} />
                )}
                {savedNotice && (
                  <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                    <span>{savedNotice}</span>
                  </div>
                )}
                <form onSubmit={handleStatusSubmit} className="space-y-3">
                  <div className="space-y-1">
                    <label
                      htmlFor="target-status"
                      className="text-xs font-medium text-zinc-300"
                    >
                      Transition Status
                    </label>
                    <select
                      id="target-status"
                      value={targetStatus}
                      onChange={(e) => setTargetStatus(e.target.value as FindingStatus)}
                      className="h-9 w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 text-xs text-white focus:border-indigo-500 focus:outline-none"
                    >
                      {availableActions.map((act) => (
                        <option key={act.value} value={act.value}>
                          {act.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="status-reason"
                      className="text-xs font-medium text-zinc-300"
                    >
                      Reason / Justification
                    </label>
                    <textarea
                      id="status-reason"
                      rows={3}
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder="Provide context (required for accept, dismiss, false positive)..."
                      className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-2.5 text-xs text-white placeholder:text-zinc-500 focus:border-indigo-500 focus:outline-none"
                    />
                  </div>
                  <Button
                    type="submit"
                    className="w-full"
                    disabled={updateStatusMutation.isPending}
                  >
                    {updateStatusMutation.isPending ? "Updating..." : "Apply Status"}
                  </Button>
                </form>
              </CardContent>
            </Card>

            <Card className="border-zinc-800/80 bg-zinc-900/50">
              <CardHeader>
                <CardTitle>Status History</CardTitle>
              </CardHeader>
              <CardContent>
                {historyQuery.isLoading ? (
                  <LoadingState label="Loading history..." />
                ) : historyQuery.data && historyQuery.data.items.length === 0 ? (
                  <p className="text-xs text-zinc-400">No transitions recorded yet.</p>
                ) : (
                  <div className="space-y-2.5">
                    {historyQuery.data?.items.map((h) => (
                      <div
                        key={h.id}
                        className="rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <FindingStatusBadge status={h.from_status} />
                            <span>→</span>
                            <FindingStatusBadge status={h.to_status} />
                          </div>
                          <span className="text-[11px] text-zinc-500">
                            {formatRelativeTime(h.created_at)}
                          </span>
                        </div>
                        {h.reason && <p className="mt-1.5 text-zinc-300">{h.reason}</p>}
                        <p className="mt-1 font-mono text-[10px] text-zinc-500">
                          actor: {h.actor_type}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </PageTransition>
  );
}
