import type { HTMLAttributes, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { NumberTicker } from "@/design-system/motion";

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("sentinel-surface-1 rounded-[10px] transition-colors", className)}
      {...props}
    />
  );
}

export function CardHeader({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "flex flex-col gap-1 border-b border-[var(--border)] px-5 py-4",
        className
      )}
      {...props}
    />
  );
}

export function CardTitle({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <h2 className={cn("text-sm font-semibold tracking-tight text-[var(--text)]", className)}>
      {children}
    </h2>
  );
}

export function CardDescription({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return <p className={cn("text-xs text-[var(--text-muted)]", className)}>{children}</p>;
}

export function CardContent({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-5", className)} {...props} />;
}

export function StatCard({
  label,
  value,
  subtitle,
  icon,
  tone = "default",
  className,
}: {
  label: string;
  value: number;
  subtitle: string;
  icon: ReactNode;
  tone?: "default" | "sand" | "danger";
  className?: string;
}) {
  const valueColor =
    tone === "danger"
      ? "text-[var(--severity-critical)]"
      : tone === "sand"
        ? "text-[var(--accent-sand)]"
        : "text-[var(--text)]";

  return (
    <Card
      className={cn(
        "flex flex-col justify-between p-5 transition-transform duration-200 hover:-translate-y-0.5 hover:border-[var(--border-strong)]",
        className
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-subtle)]">
          {label}
        </span>
        <span className="text-[var(--text-subtle)]">{icon}</span>
      </div>
      <div className="mt-3">
        <p className={cn("font-mono-code text-3xl font-semibold tabular-nums", valueColor)}>
          <NumberTicker value={value} />
        </p>
        <p className="mt-1 text-xs text-[var(--text-muted)]">{subtitle}</p>
      </div>
    </Card>
  );
}
