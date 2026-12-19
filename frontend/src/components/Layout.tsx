import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  FolderGit2,
  LayoutDashboard,
  LogOut,
  Menu,
  Monitor,
  Moon,
  Search,
  Settings,
  Sun,
  X,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useTheme } from "@/design-system/ThemeContext";
import { DURATION_FAST, EASE_STANDARD, SPRING_LAYOUT, SentinelMark } from "@/design-system/motion";
import { CommandPalette } from "@/components/CommandPalette";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/projects", label: "Repositories", icon: FolderGit2, end: false },
  { to: "/scans", label: "Scans", icon: Activity, end: false },
  { to: "/settings", label: "Settings", icon: Settings, end: false },
];

const SIDEBAR_STORAGE_KEY = "sentinel-sidebar-collapsed";

function resolveBreadcrumb(pathname: string): string {
  if (pathname === "/") return "Dashboard";
  if (pathname === "/projects") return "Repositories";
  if (pathname.startsWith("/projects/")) return "Repository";
  if (pathname === "/scans") return "Scans";
  if (pathname.startsWith("/scans/")) return "Scan Detail";
  if (pathname.startsWith("/findings/")) return "Finding Detail";
  if (pathname === "/settings") return "Settings";
  if (pathname.startsWith("/integrations/")) return "GitHub Integration";
  return "Overview";
}

export function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const { preference, cycleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const reduce = useReducedMotion();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const openNavBtnRef = useRef<HTMLButtonElement | null>(null);
  const closeNavBtnRef = useRef<HTMLButtonElement | null>(null);
  const mobileDrawerRef = useRef<HTMLElement | null>(null);
  const wasMobileOpenRef = useRef(false);

  useEffect(() => {
    if (mobileOpen) {
      wasMobileOpenRef.current = true;
      const focusTimer = window.setTimeout(() => {
        closeNavBtnRef.current?.focus();
      }, 0);
      const onKeyDown = (e: KeyboardEvent) => {
        if (e.key === "Escape") {
          e.preventDefault();
          setMobileOpen(false);
          return;
        }
        if (e.key === "Tab" && mobileDrawerRef.current) {
          const focusables = mobileDrawerRef.current.querySelectorAll<HTMLElement>(
            'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'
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
      return () => {
        window.clearTimeout(focusTimer);
        window.removeEventListener("keydown", onKeyDown);
      };
    } else if (wasMobileOpenRef.current) {
      wasMobileOpenRef.current = false;
      openNavBtnRef.current?.focus();
    }
  }, [mobileOpen]);
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1";
    } catch {
      return false;
    }
  });

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "1" : "0");
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const handleLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  const ThemeIcon = preference === "light" ? Sun : preference === "dark" ? Moon : Monitor;

  const renderNavLinks = (isCollapsed: boolean, layoutScope: string) => (
    <nav className="flex flex-col gap-1 px-2.5 py-3" aria-label="Main navigation">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            title={isCollapsed ? item.label : undefined}
            onClick={() => setMobileOpen(false)}
            className={({ isActive }) =>
              cn(
                "group relative flex items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-[13px] font-medium transition-colors",
                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]",
                isCollapsed && "justify-center px-2",
                isActive
                  ? "text-[var(--text)]"
                  : "text-[var(--text-muted)] hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
              )
            }
          >
            {({ isActive }) => (
              <>
                {isActive && (
                  <motion.span
                    layoutId={reduce ? undefined : `nav-pill-${layoutScope}`}
                    transition={SPRING_LAYOUT}
                    aria-hidden="true"
                    className="absolute inset-0 rounded-[8px] border border-[color-mix(in_srgb,var(--primary)_28%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)]"
                  />
                )}
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full bg-[var(--primary)]"
                  />
                )}
                <Icon
                  className={cn(
                    "relative z-10 h-4 w-4 shrink-0 transition-colors",
                    isActive
                      ? "text-[var(--primary)]"
                      : "text-[var(--text-subtle)] group-hover:text-[var(--text)]"
                  )}
                  strokeWidth={1.5}
                />
                {!isCollapsed && <span className="relative z-10">{item.label}</span>}
              </>
            )}
          </NavLink>
        );
      })}
    </nav>
  );

  const userFooter = (isCollapsed: boolean) => (
    <div className="mt-auto border-t border-[var(--border)] p-3">
      {user && (
        <div
          className={cn(
            "flex items-center justify-between gap-2 rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-2",
            isCollapsed && "flex-col px-1.5 py-2"
          )}
        >
          {!isCollapsed && (
            <div className="min-w-0">
              <p className="truncate text-xs font-medium text-[var(--text)]">
                {user.display_name || user.github_login}
              </p>
              <p className="truncate font-mono-code text-[11px] text-[var(--text-subtle)]">
                @{user.github_login}
              </p>
            </div>
          )}
          <button
            type="button"
            onClick={handleLogout}
            title="Sign out"
            aria-label="Sign out"
            className="rounded-[6px] p-1.5 text-[var(--text-muted)] transition-colors hover:bg-[var(--surface-3)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
          >
            <LogOut className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
      )}
    </div>
  );

  return (
    <div className="sentinel-atmosphere flex min-h-screen overflow-x-hidden text-[var(--text)]">
      <div className="sentinel-grain" aria-hidden="true" />
      <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} />

      {/* Desktop Sidebar */}
      <aside
        className={cn(
          "hidden shrink-0 flex-col border-r border-[var(--border)] bg-[var(--surface-1)] transition-[width] duration-200 lg:flex",
          collapsed ? "w-16" : "w-60"
        )}
      >
        <div
          className={cn(
            "flex h-13 items-center gap-2.5 border-b border-[var(--border)] px-3.5",
            collapsed && "justify-center px-2"
          )}
        >
          <Link
            to="/"
            className="flex items-center gap-2.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] rounded-[6px]"
          >
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] border border-[color-mix(in_srgb,var(--primary)_32%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-[var(--primary)]">
              <SentinelMark className="h-4 w-4" />
            </div>
            {!collapsed && (
              <span className="font-serif-display text-lg tracking-tight text-[var(--text)]">
                Sentinel
              </span>
            )}
          </Link>
          {!collapsed && (
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="ml-auto rounded-[6px] p-1 text-[var(--text-subtle)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
            >
              <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          )}
        </div>

        {collapsed && (
          <div className="flex justify-center border-b border-[var(--border)] py-1.5">
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label="Expand sidebar"
              title="Expand sidebar"
              className="rounded-[6px] p-1 text-[var(--text-subtle)] transition-colors hover:bg-[var(--surface-2)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
            >
              <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          </div>
        )}

        <div className="flex-1 overflow-y-auto">{renderNavLinks(collapsed, "desktop")}</div>
        {userFooter(collapsed)}
      </aside>

      {/* Mobile Drawer Overlay */}
      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: DURATION_FAST, ease: EASE_STANDARD }}
            className="fixed inset-0 z-40 flex lg:hidden"
          >
            <div
              className="fixed inset-0 bg-black/60 backdrop-blur-xs"
              onClick={() => setMobileOpen(false)}
              aria-hidden="true"
            />
            <motion.aside
              ref={mobileDrawerRef}
              role="dialog"
              aria-modal="true"
              aria-label="Navigation menu"
              initial={reduce ? { opacity: 0 } : { x: "-100%" }}
              animate={reduce ? { opacity: 1 } : { x: 0 }}
              exit={reduce ? { opacity: 0 } : { x: "-100%" }}
              transition={{ duration: 0.2, ease: EASE_STANDARD }}
              className="relative z-50 flex w-64 flex-col border-r border-[var(--border)] bg-[var(--surface-1)]"
            >
              <div className="flex h-13 items-center justify-between border-b border-[var(--border)] px-4">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-7 w-7 items-center justify-center rounded-[8px] border border-[color-mix(in_srgb,var(--primary)_32%,transparent)] bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-[var(--primary)]">
                    <SentinelMark className="h-4 w-4" />
                  </div>
                  <span className="font-serif-display text-lg text-[var(--text)]">Sentinel</span>
                </div>
                <button
                  ref={closeNavBtnRef}
                  type="button"
                  onClick={() => setMobileOpen(false)}
                  aria-label="Close navigation"
                  className="rounded-[6px] p-1 text-[var(--text-muted)] hover:bg-[var(--surface-2)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]"
                >
                  <X className="h-4 w-4" strokeWidth={1.5} />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto">{renderNavLinks(false, "mobile")}</div>
              {userFooter(false)}
            </motion.aside>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-13 items-center justify-between gap-3 border-b border-[var(--border)] bg-[color-mix(in_srgb,var(--surface-1)_84%,transparent)] px-4 backdrop-blur-md sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              ref={openNavBtnRef}
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
              aria-expanded={mobileOpen}
              className="rounded-[6px] p-1.5 text-[var(--text-muted)] hover:bg-[var(--surface-2)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] lg:hidden"
            >
              <Menu className="h-4 w-4" strokeWidth={1.5} />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs">
              <Link to="/" className="text-[var(--text-subtle)] hover:text-[var(--text)]">
                Sentinel
              </Link>
              <span className="text-[var(--text-subtle)]">/</span>
              <span className="truncate font-medium text-[var(--text)]">
                {resolveBreadcrumb(location.pathname)}
              </span>
            </nav>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden items-center gap-2 rounded-[8px] border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1 text-xs text-[var(--text-muted)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] sm:inline-flex"
              aria-label="Open command palette"
            >
              <Search className="h-3.5 w-3.5" strokeWidth={1.5} />
              <span>Quick jump</span>
              <kbd className="rounded border border-[var(--border)] bg-[var(--surface-1)] px-1 font-mono-code text-[10px] text-[var(--text-subtle)]">
                ⌘K
              </kbd>
            </button>

            <Button
              variant="outline"
              size="sm"
              onClick={cycleTheme}
              aria-label={`Theme: ${preference}. Click to switch`}
              title={`Theme: ${preference} (click to switch)`}
              className="h-8 px-2.5 text-xs"
            >
              <ThemeIcon className="h-3.5 w-3.5" strokeWidth={1.5} />
              <span className="hidden capitalize sm:inline">{preference}</span>
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
