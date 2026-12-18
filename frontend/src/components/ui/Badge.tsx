import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import type { FindingSeverity, FindingStatus, ScanStatus } from "@/types/api";

interface BadgeProps {
  children: ReactNode;
  variant?: "default" | "outline" | "critical" | "high" | "medium" | "low" | "info" | "success" | "warning" | "danger" | "muted";
  className?: string;
}

const VARIANT_CLASSES: Record<NonNullable<BadgeProps["variant"]>, string> = {
  default: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  outline: "bg-transparent text-zinc-300 border-zinc-700",
  critical: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  info: "bg-zinc-500/15 text-zinc-300 border-zinc-600/50",
  success: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  warning: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  danger: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  muted: "bg-zinc-800/80 text-zinc-400 border-zinc-700",
};

export function Badge({ children, variant = "default", className }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium tracking-tight",
        VARIANT_CLASSES[variant],
        className
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: FindingSeverity | null | undefined }) {
  const sev = severity ?? "info";
  return <Badge variant={sev}>{sev.toUpperCase()}</Badge>;
}

export function ScanStatusBadge({ status }: { status: ScanStatus | string }) {
  const variant =
    status === "succeeded"
      ? "success"
      : status === "partial" || status === "queued" || status === "running"
        ? "warning"
        : status === "failed"
          ? "danger"
          : "muted";
  return <Badge variant={variant}>{status}</Badge>;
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
