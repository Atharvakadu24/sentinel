import type { ButtonHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "ghost" | "danger";
  size?: "sm" | "md";
}

const VARIANT_MAP: Record<NonNullable<ButtonProps["variant"]>, string> = {
  primary:
    "bg-indigo-600 text-white hover:bg-indigo-500 border-indigo-500 shadow-sm disabled:bg-indigo-600/40",
  secondary:
    "bg-slate-800 text-slate-100 hover:bg-slate-700 border-slate-700 disabled:opacity-50",
  outline:
    "bg-transparent text-slate-200 hover:bg-slate-800/80 border-slate-700 disabled:opacity-50",
  ghost:
    "bg-transparent text-slate-300 hover:bg-slate-800/70 hover:text-white border-transparent disabled:opacity-50",
  danger:
    "bg-rose-600/90 text-white hover:bg-rose-500 border-rose-500 disabled:opacity-50",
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
        "inline-flex items-center justify-center gap-2 rounded-lg border font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:cursor-not-allowed",
        VARIANT_MAP[variant],
        SIZE_MAP[size],
        className
      )}
      {...props}
    />
  );
}
