import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Command } from "cmdk";
import {
  Activity,
  FolderGit2,
  LayoutDashboard,
  Search,
  Settings,
  SunMoon,
} from "lucide-react";
import { api } from "@/lib/api";
import { useTheme } from "@/design-system/ThemeContext";

export function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const navigate = useNavigate();
  const { cycleTheme, preference } = useTheme();
  const [search, setSearch] = useState("");
  const panelRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      if (document.activeElement instanceof HTMLElement) {
        previousFocusRef.current = document.activeElement;
      }
      inputRef.current?.focus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      previousFocusRef.current?.focus();
      previousFocusRef.current = null;
    }
  }, [open]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      } else if (e.key === "Escape" && open) {
        e.preventDefault();
        onOpenChange(false);
      } else if (e.key === "Tab" && open && panelRef.current) {
        const focusables = panelRef.current.querySelectorAll<HTMLElement>(
          'input, button:not([disabled]), [tabindex]:not([tabindex="-1"])'
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onOpenChange]);

  const projectsQuery = useQuery({
    queryKey: ["projects", "cmdk"],
    queryFn: () => api.projects.list({ limit: 15 }),
    enabled: open,
    staleTime: 30_000,
  });

  if (!open) return null;

  const go = (path: string) => {
    onOpenChange(false);
    setSearch("");
    navigate(path);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-[14vh] backdrop-blur-sm"
      onClick={() => onOpenChange(false)}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        ref={panelRef}
        className="w-full max-w-lg overflow-hidden rounded-[10px] border border-[var(--border-strong)] bg-[var(--surface-1)] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <Command label="Sentinel quick navigation">
          <div className="flex items-center gap-2.5 border-b border-[var(--border)] px-3.5 py-2.5">
            <Search className="h-4 w-4 shrink-0 text-[var(--text-subtle)]" strokeWidth={1.5} />
            <Command.Input
              ref={inputRef}
              value={search}
              onValueChange={setSearch}
              placeholder="Jump to repository, screen, or action..."
              className="w-full bg-transparent text-sm text-[var(--text)] placeholder:text-[var(--text-subtle)] focus:outline-none"
            />
            <kbd className="rounded border border-[var(--border)] bg-[var(--surface-2)] px-1.5 py-0.5 font-mono-code text-[10px] text-[var(--text-subtle)]">
              ESC
            </kbd>
          </div>

          <Command.List className="max-h-72 overflow-y-auto p-2 text-xs">
            <Command.Empty className="py-6 text-center text-xs text-[var(--text-muted)]">
              No matching commands or repositories.
            </Command.Empty>

            <Command.Group
              heading="Navigation"
              className="px-2 py-1.5 text-[10px] font-medium uppercase tracking-wider text-[var(--text-subtle)]"
            >
              <Command.Item
                onSelect={() => go("/")}
                className="flex cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-2 text-[var(--text)] aria-selected:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] aria-selected:text-[var(--primary)]"
              >
                <LayoutDashboard className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>Dashboard — Security Overview</span>
              </Command.Item>
              <Command.Item
                onSelect={() => go("/projects")}
                className="flex cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-2 text-[var(--text)] aria-selected:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] aria-selected:text-[var(--primary)]"
              >
                <FolderGit2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>Repositories</span>
              </Command.Item>
              <Command.Item
                onSelect={() => go("/scans")}
                className="flex cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-2 text-[var(--text)] aria-selected:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] aria-selected:text-[var(--primary)]"
              >
                <Activity className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>Scans History</span>
              </Command.Item>
              <Command.Item
                onSelect={() => go("/settings")}
                className="flex cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-2 text-[var(--text)] aria-selected:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] aria-selected:text-[var(--primary)]"
              >
                <Settings className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>Settings &amp; Sessions</span>
              </Command.Item>
            </Command.Group>

            {projectsQuery.data && projectsQuery.data.items.length > 0 && (
              <Command.Group
                heading="Repositories"
                className="mt-1 px-2 py-1.5 text-[10px] font-medium uppercase tracking-wider text-[var(--text-subtle)]"
              >
                {projectsQuery.data.items.map((proj) => (
                  <Command.Item
                    key={proj.id}
                    value={`${proj.name} ${proj.full_name ?? ""}`}
                    onSelect={() => go(`/projects/${proj.id}`)}
                    className="flex cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-2 text-[var(--text)] aria-selected:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] aria-selected:text-[var(--primary)]"
                  >
                    <span className="truncate font-medium">{proj.name}</span>
                    <span className="font-mono-code text-[11px] text-[var(--text-subtle)]">
                      {proj.kind}
                    </span>
                  </Command.Item>
                ))}
              </Command.Group>
            )}

            <Command.Group
              heading="Preferences"
              className="mt-1 px-2 py-1.5 text-[10px] font-medium uppercase tracking-wider text-[var(--text-subtle)]"
            >
              <Command.Item
                onSelect={() => {
                  cycleTheme();
                  onOpenChange(false);
                }}
                className="flex cursor-pointer items-center justify-between gap-2.5 rounded-[6px] px-2.5 py-2 text-[var(--text)] aria-selected:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] aria-selected:text-[var(--primary)]"
              >
                <span className="flex items-center gap-2.5">
                  <SunMoon className="h-3.5 w-3.5" strokeWidth={1.5} />
                  <span>Cycle theme (currently: {preference})</span>
                </span>
              </Command.Item>
            </Command.Group>
          </Command.List>
        </Command>
      </div>
    </div>
  );
}
