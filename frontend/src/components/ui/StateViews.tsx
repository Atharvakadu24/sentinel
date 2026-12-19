import type { ReactNode } from "react";
import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";
import { ApiError } from "@/lib/api";
import { Button } from "./Button";

export function LoadingState({ label = "Loading..." }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col items-center justify-center gap-3 py-14 text-sm text-[var(--text-muted)]"
    >
      <Loader2 className="h-5 w-5 animate-spin text-[var(--primary)]" strokeWidth={1.6} />
      <span>{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
}: {
  title: string;
  description: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-[10px] border border-dashed border-[var(--border-strong)] bg-[var(--surface-1)] px-6 py-12 text-center">
      <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--primary)_25%,transparent)] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] text-[var(--primary)]">
        {icon ?? <Inbox className="h-5 w-5" strokeWidth={1.5} />}
      </div>
      <h3 className="text-sm font-medium text-[var(--text)]">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-[var(--text-muted)]">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorAlert({
  error,
  onRetry,
}: {
  error: unknown;
  onRetry?: () => void;
}) {
  const apiErr = error instanceof ApiError ? error : null;
  const message =
    error instanceof Error ? error.message : "An unexpected error occurred.";

  return (
    <div
      role="alert"
      className="flex flex-col gap-3 rounded-[10px] border border-[color-mix(in_srgb,var(--danger)_35%,transparent)] bg-[color-mix(in_srgb,var(--danger)_9%,transparent)] p-4 text-xs"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle
          className="mt-0.5 h-4 w-4 shrink-0 text-[var(--danger)]"
          strokeWidth={1.6}
        />
        <div className="min-w-0 flex-1 space-y-1">
          <p className="font-medium text-[var(--text)]">{message}</p>
          {apiErr && (apiErr.errorCode || apiErr.requestId) && (
            <p className="font-mono-code text-[11px] text-[var(--text-muted)]">
              {apiErr.errorCode ? `code=${apiErr.errorCode} ` : ""}
              {apiErr.requestId ? `request_id=${apiErr.requestId}` : ""}
            </p>
          )}
        </div>
        {onRetry && (
          <Button variant="outline" size="sm" onClick={onRetry}>
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.5} />
            Retry
          </Button>
        )}
      </div>
    </div>
  );
}
