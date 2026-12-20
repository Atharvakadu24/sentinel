import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "@/App";
import { AuthProvider } from "@/context/AuthContext";
import { api, ApiError } from "@/lib/api";

function jsonResponse(body: unknown, status = 200, requestId = "req-test-1"): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "X-Request-ID": requestId,
    },
  });
}

function renderApp(initialEntries: string[] = ["/"]) {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={initialEntries}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const TEST_USER = {
  id: "11111111-1111-1111-1111-111111111111",
  github_user_id: 4242,
  github_login: "alice-sec",
  display_name: "Alice Security",
  avatar_url: null,
  created_at: "2026-12-01T10:00:00Z",
  last_login_at: "2026-12-03T10:00:00Z",
};

describe("Sentinel Frontend & API Integration", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends credentialed requests with X-Request-ID and parses ApiError", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        jsonResponse(
          { detail: "Validation failed", error_code: "VALIDATION_ERROR" },
          422,
          "req-server-422"
        )
      );

    await expect(api.projects.createManual({ name: "" })).rejects.toMatchObject({
      name: "ApiError",
      status: 422,
      errorCode: "VALIDATION_ERROR",
      requestId: "req-server-422",
      message: "Validation failed",
    } satisfies Partial<ApiError>);

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [, init] = fetchSpy.mock.calls[0];
    expect(init?.credentials).toBe("include");
    const headers = init?.headers as Headers;
    expect(headers.get("X-Request-ID")).toBeTruthy();
  });

  it("redirects unauthenticated users to /login", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      jsonResponse({ detail: "Authentication required" }, 401)
    );

    renderApp(["/"]);

    expect(await screen.findByText("Sign in to Sentinel")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Continue with GitHub/i })).toBeInTheDocument();
  });

  it("renders dashboard metrics from backend summary API", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/me")) return jsonResponse(TEST_USER);
      if (url.endsWith("/dashboard/summary")) {
        return jsonResponse({
          total_projects: 2,
          active_projects: 2,
          total_scans: 5,
          open_findings: 3,
          severity_counts: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
          recent_scans: [
            {
              id: "22222222-2222-2222-2222-222222222222",
              project_id: "33333333-3333-3333-3333-333333333333",
              trigger: "pull_request",
              status: "succeeded",
              pr: { number: 12, head_sha: "a".repeat(40), title: "Add auth" },
              counts: { findings: 2 },
              report_status: "posted",
              error: null,
              queued_at: "2026-12-03T10:00:00Z",
              started_at: "2026-12-03T10:00:01Z",
              finished_at: "2026-12-03T10:00:05Z",
              duration_ms: 4000,
              created_at: "2026-12-03T10:00:00Z",
            },
          ],
          recent_activity: [],
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    renderApp(["/"]);

    expect(await screen.findByText("Security Overview")).toBeInTheDocument();
    expect(screen.getByText("PR #12")).toBeInTheDocument();
    expect(screen.getByText("2 findings")).toBeInTheDocument();
    expect(screen.getByText("3 critical/high")).toBeInTheDocument();
  });

  it("cancels an active scan from ScanDetailPage", async () => {
    const scanId = "44444444-4444-4444-4444-444444444444";
    const projectId = "33333333-3333-3333-3333-333333333333";

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/me")) return jsonResponse(TEST_USER);
      if (url.endsWith(`/scans/${scanId}/cancel`) && init?.method === "POST") {
        return jsonResponse({
          id: scanId,
          project_id: projectId,
          trigger: "manual",
          status: "canceled",
          pr: null,
          components: null,
          files_summary: [],
          counts: null,
          report_status: "not_applicable",
          error: { code: "SCAN_CANCELED", message: "Scan canceled by user." },
          queued_at: "2026-12-03T10:00:00Z",
          started_at: null,
          finished_at: "2026-12-03T10:00:02Z",
          duration_ms: null,
        });
      }
      if (url.endsWith(`/scans/${scanId}`)) {
        return jsonResponse({
          id: scanId,
          project_id: projectId,
          trigger: "manual",
          status: "queued",
          pr: null,
          components: null,
          files_summary: [],
          counts: null,
          report_status: "not_applicable",
          error: null,
          queued_at: "2026-12-03T10:00:00Z",
          started_at: null,
          finished_at: null,
          duration_ms: null,
        });
      }
      if (url.includes(`/scans/${scanId}/findings`)) {
        return jsonResponse({ items: [], total: 0, limit: 50, offset: 0 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    renderApp([`/scans/${scanId}`]);

    const cancelBtn = await screen.findByRole("button", { name: /Cancel Scan/i });
    await user.click(cancelBtn);

    expect(await screen.findByText("SCAN_CANCELED")).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledWith(
      expect.stringContaining(`/scans/${scanId}/cancel`),
      expect.objectContaining({ method: "POST", credentials: "include" })
    );
  });

  it("submits finding lifecycle transition with expected_status", async () => {
    const findingId = "55555555-5555-5555-5555-555555555555";
    const projectId = "33333333-3333-3333-3333-333333333333";

    const baseFinding = {
      id: findingId,
      project_id: projectId,
      fingerprint: "a".repeat(64),
      rule_id: "sentinel.python.injection.eval-exec",
      source: "semgrep",
      category: "injection",
      title: "Dynamic code execution via eval()",
      file_path: "app/main.py",
      status: "open",
      status_reason: null,
      status_updated_at: null,
      status_updated_by: null,
      severity: "high",
      confidence: "high",
      first_seen_scan_id: null,
      last_seen_scan_id: null,
      first_seen_at: "2026-12-03T10:00:00Z",
      last_seen_at: "2026-12-03T10:00:00Z",
      created_at: "2026-12-03T10:00:00Z",
      verification_status: "scanner_detected",
      start_line: 10,
      end_line: 10,
      snippet: "return eval(user_input)",
      snippet_start_line: 9,
      in_diff: true,
      description: "Avoid eval on untrusted input.",
      remediation: "Use ast.literal_eval or explicit parsing.",
      references: [],
      sources: [],
      ai_assessment: null,
    };

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/me")) return jsonResponse(TEST_USER);
      if (url.endsWith(`/findings/${findingId}/status`) && init?.method === "PATCH") {
        return jsonResponse({ ...baseFinding, status: "accepted", status_reason: "Controlled internal input" });
      }
      if (url.endsWith(`/findings/${findingId}`)) {
        return jsonResponse(baseFinding);
      }
      if (url.includes(`/findings/${findingId}/history`)) {
        return jsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    renderApp([`/findings/${findingId}`]);

    expect(await screen.findByText("Dynamic code execution via eval()")).toBeInTheDocument();
    expect(screen.getByText("in_diff")).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Reason/i), "Controlled internal input");
    await user.click(screen.getByRole("button", { name: /Apply Status/i }));

    await waitFor(() => {
      expect(screen.getByText('Updated status to "accepted".')).toBeInTheDocument();
    });

    const patchCall = fetchSpy.mock.calls.find(
      ([u, i]) => String(u).endsWith(`/findings/${findingId}/status`) && i?.method === "PATCH"
    );
    expect(patchCall).toBeDefined();
    expect(JSON.parse(String(patchCall![1]!.body))).toEqual({
      status: "accepted",
      expected_status: "open",
      reason: "Controlled internal input",
    });
  });

  it("renders partial-analysis notice, PR report badge, and cancels active scans", async () => {
    const scanId = "55555555-5555-5555-5555-555555555555";
    const projectId = "33333333-3333-3333-3333-333333333333";
    const baseScan = {
      id: scanId,
      project_id: projectId,
      trigger: "pull_request",
      status: "running",
      pr: { number: 19, head_sha: "b".repeat(40), title: "Update auth" },
      components: null,
      files_summary: [{ path: "app/auth.py", byte_size: 120, scanned: true, skip_reason: null }],
      counts: { findings: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      report_status: "pending",
      error: null,
      queued_at: "2026-12-03T10:00:00Z",
      started_at: "2026-12-03T10:00:01Z",
      finished_at: null,
      duration_ms: null,
    };

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/me")) return jsonResponse(TEST_USER);
      if (url.endsWith(`/scans/${scanId}/cancel`) && init?.method === "POST") {
        return jsonResponse({ ...baseScan, status: "canceled", report_status: "not_applicable" });
      }
      if (url.endsWith(`/scans/${scanId}`)) {
        return jsonResponse(baseScan);
      }
      if (url.includes(`/scans/${scanId}/findings`)) {
        return jsonResponse({ items: [], total: 0, limit: 50, offset: 0 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    renderApp([`/scans/${scanId}`]);

    expect(await screen.findByText(/PR #19/)).toBeInTheDocument();
    expect(screen.getAllByText("PR report: pending").length).toBeGreaterThanOrEqual(1);
    const cancelBtn = screen.getByRole("button", { name: /Cancel Scan/i });
    await user.click(cancelBtn);

    await waitFor(() => {
      expect(screen.getByText("canceled")).toBeInTheDocument();
    });
    expect(
      fetchSpy.mock.calls.some(([u, i]) => String(u).endsWith(`/scans/${scanId}/cancel`) && i?.method === "POST")
    ).toBe(true);
  });

  it("filters scans and displays PR report status on ScansPage", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/me")) return jsonResponse(TEST_USER);
      if (url.includes("/scans?")) {
        if (url.includes("status=partial")) {
          return jsonResponse({
            items: [
              {
                id: "66666666-6666-6666-6666-666666666666",
                project_id: "33333333-3333-3333-3333-333333333333",
                trigger: "pull_request",
                status: "partial",
                pr: { number: 21, head_sha: "c".repeat(40), title: "Partial check" },
                counts: { findings: 2 },
                report_status: "published",
                error: null,
                queued_at: "2026-12-03T10:00:00Z",
                started_at: "2026-12-03T10:00:01Z",
                finished_at: "2026-12-03T10:00:04Z",
                duration_ms: 3000,
                created_at: "2026-12-03T10:00:00Z",
              },
            ],
            total: 1,
            limit: 20,
            offset: 0,
          });
        }
        return jsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    renderApp(["/scans"]);

    expect(await screen.findByText("No scans found")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Filter scans by status/i), "partial");
    expect(await screen.findByText("PR report: published")).toBeInTheDocument();
    expect(screen.getByText(/PR #21/)).toBeInTheDocument();
  });

  it("displays account details and revokes all sessions on SettingsPage", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/me")) return jsonResponse(TEST_USER);
      if (url.endsWith("/me/preferences")) {
        return jsonResponse({ theme: "dark", dense_tables: false, default_run_ai: false });
      }
      if (url.endsWith("/integrations/github/installations")) {
        return jsonResponse({ items: [], total: 0 });
      }
      if (url.endsWith("/logout-all") && init?.method === "POST") {
        return new Response(null, { status: 204 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const user = userEvent.setup();
    renderApp(["/settings"]);

    const matches = await screen.findAllByText("@alice-sec");
    expect(matches.length).toBeGreaterThanOrEqual(1);
    await user.click(screen.getByRole("button", { name: /Revoke all sessions/i }));

    await waitFor(() => {
      expect(
        fetchSpy.mock.calls.some(([u, i]) => String(u).endsWith("/logout-all") && i?.method === "POST")
      ).toBe(true);
    });
  });
});
