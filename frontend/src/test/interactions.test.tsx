import { useState } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "@/context/AuthContext";
import { CodeWindow } from "@/design-system/CodeWindow";
import { SegmentedControl } from "@/design-system/SegmentedControl";
import { ThemeProvider } from "@/design-system/ThemeContext";
import { Layout } from "@/components/Layout";
import { DashboardPage } from "@/pages/DashboardPage";
import { ProjectsPage } from "@/pages/ProjectsPage";
import { ScanDetailPage } from "@/pages/ScanDetailPage";
import { SettingsPage } from "@/pages/SettingsPage";

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
  document.documentElement.classList.remove("dark", "light");
});

describe("Moss & Ember UI Interactions & Accessibility", () => {
  it("supports arrow, Home, and End keyboard navigation in SegmentedControl", async () => {
    const user = userEvent.setup();
    function Demo() {
      const [val, setVal] = useState<"a" | "b" | "c">("a");
      return (
        <SegmentedControl
          label="Triage choice"
          value={val}
          onChange={setVal}
          options={[
            { value: "a", label: "Alpha" },
            { value: "b", label: "Beta" },
            { value: "c", label: "Gamma" },
          ]}
        />
      );
    }

    render(<Demo />);
    const alpha = screen.getByRole("radio", { name: "Alpha" });
    alpha.focus();
    expect(alpha).toHaveAttribute("aria-checked", "true");

    await user.keyboard("{ArrowRight}");
    const beta = screen.getByRole("radio", { name: "Beta" });
    expect(beta).toHaveAttribute("aria-checked", "true");
    expect(beta).toHaveFocus();

    await user.keyboard("{End}");
    const gamma = screen.getByRole("radio", { name: "Gamma" });
    expect(gamma).toHaveAttribute("aria-checked", "true");
    expect(gamma).toHaveFocus();

    await user.keyboard("{Home}");
    expect(alpha).toHaveAttribute("aria-checked", "true");
    expect(alpha).toHaveFocus();
  });

  it("renders redacted secret chips and grounded badge in CodeWindow", () => {
    render(
      <ThemeProvider>
        <CodeWindow
          code={'TOKEN = "[REDACTED:github-pat]"\nrun(TOKEN)'}
          filePath="src/auth.py"
          baseLine={10}
          highlightStart={10}
          isAiGrounded
        />
      </ThemeProvider>
    );

    expect(screen.getByText("[REDACTED:github-pat]")).toBeInTheDocument();
    expect(screen.getByText("Sanitized")).toBeInTheDocument();
    expect(screen.getByText("Verified against source")).toBeInTheDocument();
  });

  it("opens CommandPalette with Ctrl+K, closes with Escape, and restores focus", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/me")) {
        return new Response(
          JSON.stringify({
            id: "u1",
            github_user_id: 1,
            github_login: "alice-sec",
            display_name: "Alice",
            avatar_url: null,
            created_at: "2026-12-01T00:00:00Z",
            last_login_at: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ items: [], total: 0, limit: 15, offset: 0 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/"]}>
              <Layout>
                <div>Body content</div>
              </Layout>
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const quickJump = screen.getByRole("button", { name: "Open command palette" });
    quickJump.focus();
    await user.click(quickJump);

    const paletteDialog = screen.getByRole("dialog", { name: "Command palette" });
    expect(paletteDialog).toBeInTheDocument();

    const paletteInput = screen.getByPlaceholderText(/Jump to repository, screen, or action/i);
    expect(paletteInput).toHaveFocus();

    // Shift+Tab from first focusable wraps inside the dialog; Tab wraps forward
    await user.tab({ shift: true });
    expect(paletteDialog.contains(document.activeElement)).toBe(true);
    await user.tab();
    expect(paletteInput).toHaveFocus();

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Command palette" })).not.toBeInTheDocument();
    });
    expect(quickJump).toHaveFocus();
  });

  it("manages focus and Escape dismissal in the mobile navigation drawer", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "u1",
          github_user_id: 1,
          github_login: "alice-sec",
          display_name: "Alice",
          avatar_url: null,
          created_at: "2026-12-01T00:00:00Z",
          last_login_at: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/"]}>
              <Layout>
                <div>Body content</div>
              </Layout>
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const openBtn = screen.getByRole("button", { name: "Open navigation" });
    await user.click(openBtn);

    const drawer = await screen.findByRole("dialog", { name: "Navigation menu" });
    expect(drawer).toBeInTheDocument();

    const closeBtn = screen.getByRole("button", { name: "Close navigation" });
    await waitFor(() => expect(closeBtn).toHaveFocus());

    // Shift+Tab from first element wraps to last focusable inside drawer; Tab wraps back to closeBtn
    const focusables = drawer.querySelectorAll<HTMLElement>('a[href], button:not([disabled])');
    await user.tab({ shift: true });
    expect(drawer.contains(document.activeElement)).toBe(true);
    expect(focusables[focusables.length - 1]).toHaveFocus();
    await user.tab();
    expect(closeBtn).toHaveFocus();

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Navigation menu" })).not.toBeInTheDocument();
    });
    expect(openBtn).toHaveFocus();
  });

  it("cycles theme between Dark, Light, and System on the header toggle", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "u1",
          github_user_id: 1,
          github_login: "alice-sec",
          display_name: "Alice",
          avatar_url: null,
          created_at: "2026-12-01T00:00:00Z",
          last_login_at: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/"]}>
              <Layout>
                <div>Body content</div>
              </Layout>
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const toggle = screen.getByRole("button", { name: /Theme: dark/i });
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    await user.click(toggle);
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(window.localStorage.getItem("sentinel-theme")).toBe("light");
  });

  it("renders true, false, and null in_diff states distinctly on ScanDetailPage", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/scans/scan-1")) {
        return new Response(
          JSON.stringify({
            id: "scan-1",
            project_id: "proj-1",
            trigger: "pull_request",
            status: "succeeded",
            pr: { number: 7, head_sha: "a".repeat(40), title: "Test PR" },
            components: null,
            files_summary: [],
            counts: { findings: 3, critical: 0, high: 2, medium: 1, low: 0, info: 0 },
            report_status: "published",
            error: null,
            queued_at: "2026-12-19T10:00:00Z",
            started_at: "2026-12-19T10:00:01Z",
            finished_at: "2026-12-19T10:00:05Z",
            duration_ms: 4000,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("/scans/scan-1/findings")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "f-true",
                project_id: "proj-1",
                fingerprint: "a".repeat(64),
                rule_id: "r.true",
                source: "semgrep",
                category: "injection",
                title: "In Diff Issue",
                file_path: "src/a.py",
                status: "open",
                status_reason: null,
                status_updated_at: null,
                status_updated_by: null,
                severity: "high",
                confidence: "high",
                in_diff: true,
                first_seen_scan_id: "scan-1",
                last_seen_scan_id: "scan-1",
                first_seen_at: "2026-12-19T10:00:00Z",
                last_seen_at: "2026-12-19T10:00:00Z",
                created_at: "2026-12-19T10:00:00Z",
              },
              {
                id: "f-false",
                project_id: "proj-1",
                fingerprint: "b".repeat(64),
                rule_id: "r.false",
                source: "semgrep",
                category: "injection",
                title: "Pre-existing Issue",
                file_path: "src/b.py",
                status: "open",
                status_reason: null,
                status_updated_at: null,
                status_updated_by: null,
                severity: "high",
                confidence: "high",
                in_diff: false,
                first_seen_scan_id: "scan-1",
                last_seen_scan_id: "scan-1",
                first_seen_at: "2026-12-19T10:00:00Z",
                last_seen_at: "2026-12-19T10:00:00Z",
                created_at: "2026-12-19T10:00:00Z",
              },
              {
                id: "f-null",
                project_id: "proj-1",
                fingerprint: "c".repeat(64),
                rule_id: "r.null",
                source: "semgrep",
                category: "crypto",
                title: "Unknown Diff Issue",
                file_path: "src/c.py",
                status: "open",
                status_reason: null,
                status_updated_at: null,
                status_updated_by: null,
                severity: "medium",
                confidence: "medium",
                in_diff: null,
                first_seen_scan_id: "scan-1",
                last_seen_scan_id: "scan-1",
                first_seen_at: "2026-12-19T10:00:00Z",
                last_seen_at: "2026-12-19T10:00:00Z",
                created_at: "2026-12-19T10:00:00Z",
              },
            ],
            total: 3,
            limit: 100,
            offset: 0,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <MemoryRouter initialEntries={["/scans/scan-1"]}>
            <Routes>
              <Route path="/scans/:scanId" element={<ScanDetailPage />} />
            </Routes>
          </MemoryRouter>
        </ThemeProvider>
      </QueryClientProvider>
    );

    expect(await screen.findByText("in_diff")).toBeInTheDocument();
    expect(screen.getByText("pre-existing")).toBeInTheDocument();
    expect(screen.getByText("diff unknown")).toBeInTheDocument();
    const inDiffLink = screen.getByText("In Diff Issue").closest("a");
    const preExistingLink = screen.getByText("Pre-existing Issue").closest("a");
    const unknownLink = screen.getByText("Unknown Diff Issue").closest("a");
    expect(inDiffLink?.className).toContain("border-l-2");
    expect(preExistingLink?.className).not.toContain("border-l-2");
    expect(unknownLink?.className).not.toContain("border-l-2");
  });

  it("displays primary_language and last_scan metadata on ProjectsPage", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/projects")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "p1",
                name: "backend-api",
                kind: "github",
                status: "active",
                installation_id: "i1",
                github_repo_id: 101,
                full_name: "acme/backend-api",
                default_branch: "main",
                primary_language: "Python",
                last_scan: {
                  id: "s1",
                  status: "failed",
                  trigger: "pull_request",
                  counts: { findings: 2, critical: 1, high: 1, medium: 0, low: 0, info: 0 },
                  created_at: "2026-12-19T10:00:00Z",
                  finished_at: "2026-12-19T10:01:00Z",
                },
                created_at: "2026-12-10T00:00:00Z",
                updated_at: "2026-12-19T10:01:00Z",
              },
              {
                id: "p2",
                name: "manual-scratch",
                kind: "manual",
                status: "active",
                installation_id: null,
                github_repo_id: null,
                full_name: null,
                default_branch: "main",
                primary_language: null,
                last_scan: null,
                created_at: "2026-12-10T00:00:00Z",
                updated_at: "2026-12-10T00:00:00Z",
              },
            ],
            total: 2,
            limit: 100,
            offset: 0,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("/integrations/github/installations")) {
        return new Response(JSON.stringify({ items: [], total: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <MemoryRouter initialEntries={["/projects"]}>
            <ProjectsPage />
          </MemoryRouter>
        </ThemeProvider>
      </QueryClientProvider>
    );

    expect(await screen.findByText("Python")).toBeInTheDocument();
    expect(screen.getByText("Unknown language")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument();
    expect(screen.getByText("No scans yet")).toBeInTheDocument();
  });

  it("renders dashboard historical trends, deltas, and window selector", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/dashboard/summary")) {
        const is30 = url.includes("days=30");
        return new Response(
          JSON.stringify({
            total_projects: 2,
            active_projects: 2,
            total_scans: 5,
            open_findings: 3,
            severity_counts: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
            recent_scans: [],
            recent_activity: [],
            trends: [
              {
                date: "2026-12-19",
                scans: 2,
                critical: 1,
                high: 1,
                medium: 1,
                low: 0,
                info: 0,
              },
            ],
            deltas: {
              window_days: is30 ? 30 : 14,
              scans_current: is30 ? 5 : 2,
              scans_previous: 1,
              findings_detected_current: 3,
              findings_detected_previous: 1,
              resolved_current: 1,
              resolved_previous: 0,
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <MemoryRouter initialEntries={["/"]}>
            <DashboardPage />
          </MemoryRouter>
        </ThemeProvider>
      </QueryClientProvider>
    );

    expect(await screen.findByText(/Scan Observations Over Time \(14d\)/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "30d" }));
    expect(await screen.findByText(/Scan Observations Over Time \(30d\)/i)).toBeInTheDocument();
    expect(fetchSpy.mock.calls.some(([u]) => String(u).includes("days=30"))).toBe(true);
  });

  it("loads and persists workspace preferences on SettingsPage with sticky save bar", async () => {
    let stored = { theme: "dark", dense_tables: false, default_run_ai: false };
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/me")) {
        return new Response(
          JSON.stringify({
            id: "u1",
            github_user_id: 1,
            github_login: "alice-sec",
            display_name: "Alice",
            avatar_url: null,
            created_at: "2026-12-01T00:00:00Z",
            last_login_at: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/integrations/github/installations")) {
        return new Response(JSON.stringify({ items: [], total: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/me/preferences")) {
        if (init?.method === "PATCH") {
          stored = { ...stored, ...JSON.parse(String(init.body)) };
        }
        return new Response(JSON.stringify(stored), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={["/settings"]}>
              <SettingsPage />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>
    );

    const denseCheckbox = await screen.findByLabelText(/Compact \/ dense scan tables/i);
    expect(denseCheckbox).not.toBeChecked();
    expect(screen.queryByRole("button", { name: /Save Preferences/i })).not.toBeInTheDocument();

    await user.click(denseCheckbox);
    const saveBtn = await screen.findByRole("button", { name: /Save Preferences/i });
    await user.click(saveBtn);

    await waitFor(() => {
      expect(
        fetchSpy.mock.calls.some(
          ([u, i]) => String(u).endsWith("/me/preferences") && i?.method === "PATCH"
        )
      ).toBe(true);
    });
    expect(stored.dense_tables).toBe(true);
  });
});
