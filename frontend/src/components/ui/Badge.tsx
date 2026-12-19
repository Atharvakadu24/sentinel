import type { ReactNode } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Info,
  MinusCircle,
  ShieldAlert,
} from "lucide-react";
import { cn } from "@/lib/utils";
import type { FindingSeverity, FindingStatus, ScanStatus } from "@/types/api";

export interface BadgeProps {
  children: ReactNode;
  variant?:
    | "default"
    | "outline"
    | "critical"
    | "high"
    | "medium"
    | "low"
    | "info"
    | "success"
    | "warning"
    | "danger"
    | "muted";
  className?: string;
}

const VARIANT_CLASSES: Record<NonNullable<BadgeProps["variant"]>, string> = {
  default:
    "bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-[var(--primary)] border-[color-mix(in_srgb,var(--primary)_28%,transparent)]",
  outline: "bg-transparent text-[var(--text-muted)] border-[var(--border-strong)]",
  critical:
    "bg-[color-mix(in_srgb,var(--severity-critical)_13%,transparent)] text-[var(--severity-critical)] border-[color-mix(in_srgb,var(--severity-critical)_28%,transparent)]",
  high: "bg-[color-mix(in_srgb,var(--severity-high)_13%,transparent)] text-[var(--severity-high)] border-[color-mix(in_srgb,var(--severity-high)_28%,transparent)]",
  medium:
    "bg-[color-mix(in_srgb,var(--severity-medium)_13%,transparent)] text-[var(--severity-medium)] border-[color-mix(in_srgb,var(--severity-medium)_28%,transparent)]",
  low: "bg-[color-mix(in_srgb,var(--severity-low)_13%,transparent)] text-[var(--severity-low)] border-[color-mix(in_srgb,var(--severity-low)_28%,transparent)]",
  info: "bg-[color-mix(in_srgb,var(--severity-info)_13%,transparent)] text-[var(--severity-info)] border-[color-mix(in_srgb,var(--severity-info)_28%,transparent)]",
  success:
    "bg-[color-mix(in_srgb,var(--success)_13%,transparent)] text-[var(--success)] border-[color-mix(in_srgb,var(--success)_28%,transparent)]",
  warning:
    "bg-[color-mix(in_srgb,var(--warning)_13%,transparent)] text-[var(--warning)] border-[color-mix(in_srgb,var(--warning)_28%,transparent)]",
  danger:
    "bg-[color-mix(in_srgb,var(--danger)_13%,transparent)] text-[var(--danger)] border-[color-mix(in_srgb,var(--danger)_28%,transparent)]",
  muted: "bg-[var(--surface-2)] text-[var(--text-muted)] border-[var(--border)]",
};

export function Badge({ children, variant = "default", className }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium tracking-tight",
        VARIANT_CLASSES[variant],
        className
      )}
    >
      {children}
    </span>
  );
}

const SEVERITY_ICONS: Record<FindingSeverity, typeof ShieldAlert> = {
  critical: ShieldAlert,
  high: AlertTriangle,
  medium: AlertCircle,
  low: Info,
  info: MinusCircle,
};

export function SeverityBadge({ severity }: { severity: FindingSeverity | null | undefined }) {
  const sev: FindingSeverity = severity ?? "info";
  const Icon = SEVERITY_ICONS[sev] ?? MinusCircle;
  return (
    <Badge variant={sev}>
      <Icon className="h-3 w-3 shrink-0" strokeWidth={1.6} aria-hidden="true" />
      <span>{sev.toUpperCase()}</span>
    </Badge>
  );
}

export function ScanStatusBadge({ status }: { status: ScanStatus | string }) {
  const isLive = status === "running" || status === "queued";
  const variant =
    status === "succeeded"
      ? "success"
      : status === "partial" || isLive
        ? "warning"
        : status === "failed"
          ? "danger"
          : "muted";
  return (
    <Badge variant={variant}>
      {isLive && (
        <span className="relative flex h-1.5 w-1.5" aria-hidden="true">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-current opacity-75" />
          <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-current" />
        </span>
      )}
      <span>{status}</span>
    </Badge>
  );
}

export function FindingStatusBadge({ status }: { status: FindingStatus | string }) {
  const variant =
    status === "open"
      ? "danger"
      : status === "fixed"
        ? "success"
        : status === "accepted"
          ? "warning"
          : "muted";
  return <Badge variant={variant}>{status.replace("_", " ")}</Badge>;
}

export function ReportStatusBadge({ status }: { status: string }) {
  const normalized = status || "not_applicable";
  const variant =
    normalized === "published" || normalized === "posted"
      ? "success"
      : normalized === "pending"
        ? "warning"
        : normalized === "failed"
          ? "danger"
          : "muted";
  const label = normalized === "not_applicable" ? "PR report: n/a" : `PR report: ${normalized}`;
  return <Badge variant={variant}>{label}</Badge>;
}
