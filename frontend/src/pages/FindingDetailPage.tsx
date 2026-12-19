import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  ArrowLeft,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { api } from "@/lib/api";
import { formatRelativeTime } from "@/lib/utils";
import type { FindingStatus } from "@/types/api";
import { CodeWindow } from "@/design-system/CodeWindow";
import { DURATION_FAST, EASE_STANDARD } from "@/design-system/motion";
import { SegmentedControl, type SegmentedOption } from "@/design-system/SegmentedControl";
import { Badge, FindingStatusBadge, SeverityBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/Card";
import { PageTransition } from "@/components/ui/Motion";
import { ErrorAlert, LoadingState } from "@/components/ui/StateViews";
import { useToast } from "@/components/ui/Toast";

const STATUS_ACTIONS: (SegmentedOption<FindingStatus> & { requiresReason: boolean })[] = [
  {
    value: "accepted",
    label: "Accept Risk",
    hint: "Controlled or mitigated",
    icon: <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.5} />,
    requiresReason: true,
  },
  {
    value: "dismissed",
    label: "Dismiss",
    hint: "Not applicable here",
    icon: <Ban className="h-3.5 w-3.5" strokeWidth={1.5} />,
    requiresReason: true,
  },
  {
    value: "false_positive",
    label: "False Positive",
    hint: "Incorrect detection",
    icon: <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.5} />,
    requiresReason: true,
  },
  {
    value: "fixed",
    label: "Mark Fixed",
    hint: "Remediated in code",
    icon: <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.5} />,
    requiresReason: false,
  },
  {
    value: "open",
    label: "Reopen",
    hint: "Return to active queue",
    icon: <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.5} />,
    requiresReason: false,
  },
];

export function FindingDetailPage() {
  const { findingId = "" } = useParams<{ findingId: string }>();
  const queryClient = useQueryClient();
  const { notify } = useToast();
  const reduce = useReducedMotion();

  const [targetStatus, setTargetStatus] = useState<FindingStatus>("accepted");
  const [reason, setReason] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [remediationCopied, setRemediationCopied] = useState(false);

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
  const showReasonField =
    selectedAction?.requiresReason || (finding.status !== "open" && targetStatus === "open");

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
      // Clipboard unavailable
    }
  };

  const handleCopyRemediation = async () => {
    if (!finding.remediation) return;
    try {
      await navigator.clipboard.writeText(finding.remediation);
      setRemediationCopied(true);
      window.setTimeout(() => setRemediationCopied(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const fileLoc = `${finding.file_path}${
    finding.start_line
      ? `:${finding.start_line}${
          finding.end_line && finding.end_line !== finding.start_line ? `-${finding.end_line}` : ""
        }`
      : ""
  }`;
  const isAiGrounded =
    finding.source === "ai" ||
    finding.verification_status === "ai_grounded" ||
    finding.verification_status === "ai_corroborated";

  return (
    <PageTransition>
      <div className="space-y-6">
        <div className="space-y-3">
          <Link
            to={`/projects/${finding.project_id}`}
            className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
          >
            <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.5} />
            Back to Project
          </Link>

          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <FindingStatusBadge status={finding.status} />
            <Badge variant="outline">{finding.source}</Badge>
            {finding.confidence && <Badge variant="muted">{finding.confidence} confidence</Badge>}
            {finding.in_diff !== null && (
              <Badge variant={finding.in_diff ? "default" : "muted"}>
                {finding.in_diff ? "in_diff" : "pre-existing"}
              </Badge>
            )}
          </div>

          <h1
            title={finding.title}
            className="line-clamp-2 font-serif-display text-2xl leading-snug text-[var(--text)] sm:text-[28px]"
          >
            {finding.title}
          </h1>

          <div className="flex flex-wrap items-center gap-2 font-mono-code text-xs text-[var(--text-muted)]">
            <button
              type="button"
              onClick={() => void handleCopy("file location", fileLoc)}
              className="inline-flex items-center gap-1.5 rounded-[6px] border border-[var(--border)] bg-[var(--surface-1)] px-2 py-0.5 text-[var(--text)] transition-colors hover:border-[var(--border-strong)]"
              title="Copy file path and line"
            >
              <span>{fileLoc}</span>
              <Copy className="h-3 w-3 text-[var(--text-subtle)]" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              onClick={() => void handleCopy("rule ID", finding.rule_id)}
              className="inline-flex items-center gap-1 rounded-[6px] px-1.5 py-0.5 text-[var(--text-muted)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
              title="Copy rule ID"
            >
              <span>{finding.rule_id}</span>
              <Copy className="h-3 w-3 text-[var(--text-subtle)]" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              onClick={() => void handleCopy("fingerprint", finding.fingerprint)}
              className="inline-flex items-center gap-1 rounded-[6px] px-1.5 py-0.5 text-[var(--text-subtle)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
              title="Copy v1 fingerprint"
            >
              <span>fp:{finding.fingerprint.slice(0, 10)}</span>
              <Copy className="h-3 w-3" strokeWidth={1.5} />
            </button>
          </div>
        </div>

        <div className="grid gap-6 lg:grid-cols-3">
          {/* Main Evidence Column */}
          <div className="space-y-6 lg:col-span-2">
            {finding.snippet && (
              <div className="space-y-2">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-subtle)]">
                  Code Evidence
                </h2>
                <CodeWindow
                  code={finding.snippet}
                  filePath={finding.file_path}
                  baseLine={finding.snippet_start_line ?? finding.start_line ?? 1}
                  highlightStart={finding.start_line}
                  highlightEnd={finding.end_line}
                  isAiGrounded={isAiGrounded}
                />
              </div>
            )}

            <Card>
              <CardHeader>
                <CardTitle>Analysis &amp; Remediation</CardTitle>
              </CardHeader>
              <CardContent className="space-y-5 text-xs leading-relaxed text-[var(--text-muted)]">
                <div>
                  <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-subtle)]">
                    Description
                  </h3>
                  <p className="text-[13px] text-[var(--text)]">
                    {finding.description || finding.title}
                  </p>
                </div>

                {finding.remediation && (
                  <div className="rounded-[8px] border border-[color-mix(in_srgb,var(--primary)_28%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,transparent)] p-4">
                    <div className="mb-1.5 flex items-center justify-between gap-2">
                      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--primary)]">
                        Remediation Guidance
                      </h3>
                      <button
                        type="button"
                        onClick={() => void handleCopyRemediation()}
                        aria-live="polite"
                        className="inline-flex items-center gap-1 rounded-[6px] px-1.5 py-0.5 text-[11px] font-medium text-[var(--primary)] hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
                      >
                        {remediationCopied ? (
                          <>
                            <Check className="h-3 w-3" />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>
                    <p className="text-[13px] text-[var(--text)]">{finding.remediation}</p>
                  </div>
                )}

                {finding.ai_assessment && (
                  <div className="rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] p-4">
                    <div className="mb-1.5 flex items-center gap-2">
                      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--accent-sand)]">
                        AI Second-Reviewer Assessment
                      </h3>
                      {finding.verification_status && (
                        <Badge variant="outline">{finding.verification_status}</Badge>
                      )}
                    </div>
                    <p className="text-xs text-[var(--text)]">
                      {finding.ai_assessment.rationale ||
                        finding.ai_assessment.verdict ||
                        "AI assessment attached."}
                    </p>
                  </div>
                )}

                {finding.references && finding.references.length > 0 && (
                  <div>
                    <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-subtle)]">
                      References
                    </h3>
                    <div className="flex flex-wrap gap-2">
                      {finding.references.map((ref, idx) => (
                        <a
                          key={idx}
                          href={ref.url ?? "#"}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded-[6px] border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1 font-mono-code text-[11px] text-[var(--text)] transition-colors hover:border-[var(--border-strong)]"
                        >
                          <span>{ref.id || ref.title || ref.type}</span>
                          {ref.url && <ExternalLink className="h-3 w-3" strokeWidth={1.5} />}
                        </a>
                      ))}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Triage Sidebar */}
          <div className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Lifecycle Triage</CardTitle>
                <CardDescription>
                  Optimistic concurrency (<code className="font-mono-code">expected_status</code>)
                  and audit-logged transitions.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleStatusSubmit} className="space-y-4">
                  <SegmentedControl
                    label="Transition Status"
                    options={availableActions}
                    value={targetStatus}
                    onChange={(next) => {
                      setTargetStatus(next);
                      setValidationError(null);
                      setSavedNotice(null);
                    }}
                    disabled={updateStatusMutation.isPending}
                  />

                  <AnimatePresence initial={false}>
                    {showReasonField && (
                      <motion.div
                        initial={reduce ? { opacity: 0 } : { opacity: 0, height: 0 }}
                        animate={reduce ? { opacity: 1 } : { opacity: 1, height: "auto" }}
                        exit={reduce ? { opacity: 0 } : { opacity: 0, height: 0 }}
                        transition={{ duration: DURATION_FAST, ease: EASE_STANDARD }}
                        className="overflow-hidden"
                      >
                        <label
                          htmlFor="triage-reason"
                          className="block text-xs font-medium text-[var(--text-muted)]"
                        >
                          Reason / Justification
                        </label>
                        <textarea
                          id="triage-reason"
                          rows={3}
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder="Provide context (required for accept, dismiss, false positive)..."
                          className="mt-1.5 w-full rounded-[8px] border border-[var(--border)] bg-[var(--canvas)] px-3 py-2 text-xs text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:border-[var(--primary)] focus:outline-none focus:ring-2 focus:ring-[color-mix(in_srgb,var(--primary)_30%,transparent)]"
                        />
                      </motion.div>
                    )}
                  </AnimatePresence>

                  {validationError && (
                    <p role="alert" className="text-xs text-[var(--danger)]">
                      {validationError}
                    </p>
                  )}

                  {savedNotice && (
                    <div
                      role="status"
                      className="flex items-center gap-2 rounded-[8px] border border-[color-mix(in_srgb,var(--success)_35%,transparent)] bg-[color-mix(in_srgb,var(--success)_10%,transparent)] px-3 py-2 text-xs text-[var(--success)]"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                      <span>{savedNotice}</span>
                    </div>
                  )}

                  {updateStatusMutation.isError && <ErrorAlert error={updateStatusMutation.error} />}

                  <Button
                    type="submit"
                    size="sm"
                    disabled={updateStatusMutation.isPending}
                    className="w-full"
                  >
                    {updateStatusMutation.isPending ? "Updating..." : "Apply Status"}
                  </Button>
                </form>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Status History</CardTitle>
              </CardHeader>
              <CardContent>
                {historyQuery.isLoading ? (
                  <LoadingState label="Loading history..." />
                ) : historyQuery.isError ? (
                  <ErrorAlert
                    error={historyQuery.error}
                    onRetry={() => void historyQuery.refetch()}
                  />
                ) : historyQuery.data && historyQuery.data.items.length === 0 ? (
                  <p className="text-xs text-[var(--text-muted)]">No status transitions recorded.</p>
                ) : (
                  <ol className="relative space-y-4 border-l border-[var(--border)] pl-4 text-xs">
                    {historyQuery.data?.items.map((item) => (
                      <motion.li
                        key={item.id}
                        layout={!reduce}
                        initial={reduce ? { opacity: 0 } : { opacity: 0, y: 4 }}
                        animate={reduce ? { opacity: 1 } : { opacity: 1, y: 0 }}
                        transition={{ duration: DURATION_FAST, ease: EASE_STANDARD }}
                        className="relative"
                      >
                        <span
                          aria-hidden="true"
                          className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-[var(--border-strong)] bg-[var(--surface-2)]"
                        />
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <FindingStatusBadge status={item.from_status} />
                            <span className="text-[var(--text-subtle)]">&rarr;</span>
                            <FindingStatusBadge status={item.to_status} />
                          </div>
                          <span className="text-[11px] text-[var(--text-subtle)]">
                            {formatRelativeTime(item.created_at)}
                          </span>
                        </div>
                        {item.reason && (
                          <p className="mt-1.5 text-[var(--text)]">{item.reason}</p>
                        )}
                        <p className="mt-1 font-mono-code text-[10px] text-[var(--text-subtle)]">
                          actor: {item.actor_type}
                        </p>
                      </motion.li>
                    ))}
                  </ol>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </PageTransition>
  );
}
