import { cn } from "@/lib/utils";

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      aria-hidden="true"
      className={cn(
        "animate-pulse rounded-[8px] bg-[var(--surface-3)]/80",
        className
      )}
    />
  );
}

export function DashboardSkeleton() {
  return (
    <div className="space-y-6" role="status" aria-label="Loading security overview">
      <div className="flex items-center justify-between">
        <div className="space-y-2">
          <Skeleton className="h-8 w-52" />
          <Skeleton className="h-3.5 w-80" />
        </div>
        <Skeleton className="h-8 w-36" />
      </div>
      <div className="grid gap-4 lg:grid-cols-4">
        <Skeleton className="h-32 rounded-[10px]" />
        <Skeleton className="h-32 rounded-[10px]" />
        <Skeleton className="h-32 rounded-[10px]" />
        <Skeleton className="h-32 rounded-[10px]" />
      </div>
      <Skeleton className="h-32 rounded-[10px]" />
      <div className="grid gap-6 lg:grid-cols-2">
        <Skeleton className="h-64 rounded-[10px]" />
        <Skeleton className="h-64 rounded-[10px]" />
      </div>
    </div>
  );
}
