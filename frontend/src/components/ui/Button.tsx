import type { ButtonHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "ghost" | "danger";
  size?: "sm" | "md";
}

const VARIANT_MAP: Record<NonNullable<ButtonProps["variant"]>, string> = {
  primary:
    "bg-[var(--primary)] text-[var(--on-primary)] hover:bg-[var(--primary-hover)] border-transparent shadow-sm disabled:opacity-45",
  secondary:
    "bg-[var(--surface-2)] text-[var(--text)] hover:bg-[var(--surface-3)] border-[var(--border)] disabled:opacity-45",
  outline:
    "bg-transparent text-[var(--text)] hover:bg-[var(--surface-2)] border-[var(--border-strong)] disabled:opacity-45",
  ghost:
    "bg-transparent text-[var(--text-muted)] hover:bg-[var(--surface-2)] hover:text-[var(--text)] border-transparent disabled:opacity-45",
  danger:
    "bg-[var(--danger)] text-white hover:opacity-90 border-transparent disabled:opacity-45",
};

const SIZE_MAP: Record<NonNullable<ButtonProps["size"]>, string> = {
  sm: "h-8 px-3 text-xs",
  md: "h-9 px-4 text-sm",
};

export function Button({
  variant = "primary",
  size = "md",
  className,
  type = "button",
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-[8px] border font-medium transition-all active:scale-[0.98]",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--canvas)]",
        "disabled:cursor-not-allowed disabled:active:scale-100",
        VARIANT_MAP[variant],
        SIZE_MAP[size],
        className
      )}
      {...props}
    />
  );
}
