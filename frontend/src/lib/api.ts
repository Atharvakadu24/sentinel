import type {
  DashboardSummaryResponse,
  FindingDetailResponse,
  FindingListItem,
  FindingSeverity,
  FindingSource,
  FindingStatus,
  FindingStatusHistoryItem,
  GitHubAuthUrlResponse,
  GitHubInstallationListResponse,
  GitHubInstallationResponse,
  GitHubInstallUrlResponse,
  GitHubPullRequestListResponse,
  GitHubRepositoryListResponse,
  PaginatedResponse,
  ProjectDetailResponse,
  ProjectKind,
  ProjectListItem,
  ProjectStatus,
  ScanCreateResponse,
  ScanDetailResponse,
  ScanListItem,
  ScanStatus,
  ScanTrigger,
  UserPreferencesResponse,
  UserPreferencesUpdateRequest,
  UserResponse,
} from "@/types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") || "/api/v1";

export class ApiError extends Error {
  status: number;
  errorCode: string | null;
  requestId: string | null;
  details: unknown;

  constructor(
    message: string,
    options: {
      status: number;
      errorCode?: string | null;
      requestId?: string | null;
      details?: unknown;
    }
  ) {
    super(message);
    this.name = "ApiError";
    this.status = options.status;
    this.errorCode = options.errorCode ?? null;
    this.requestId = options.requestId ?? null;
    this.details = options.details;
  }
}

let onUnauthorizedHandler: (() => void) | null = null;

export function registerUnauthorizedHandler(handler: () => void): void {
  onUnauthorizedHandler = handler;
}

function generateRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `req-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

function buildQuery(params: Record<string, string | number | boolean | string[] | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val === undefined || val === null || val === "") continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item !== "") sp.append(key, item);
      }
    } else {
      sp.set(key, String(val));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  options: { skipUnauthorizedHook?: boolean } = {}
): Promise<T> {
  const reqId = generateRequestId();
  const headers = new Headers(init.headers);
  headers.set("X-Request-ID", reqId);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers,
      credentials: "include",
    });
  } catch (err) {
    throw new ApiError("Network error: unable to reach Sentinel API", {
      status: 0,
      errorCode: "NETWORK_ERROR",
      requestId: reqId,
      details: err,
    });
  }

  const respRequestId = response.headers.get("X-Request-ID") ?? reqId;

  if (!response.ok) {
    let detailMessage = `Request failed with status ${response.status}`;
    let errorCode: string | null = null;
    let parsedBody: unknown = null;

    try {
      parsedBody = await response.json();
      if (parsedBody && typeof parsedBody === "object") {
        const obj = parsedBody as Record<string, unknown>;
        if (typeof obj.error_code === "string") errorCode = obj.error_code;
        if (typeof obj.detail === "string") {
          detailMessage = obj.detail;
        } else if (Array.isArray(obj.detail) && obj.detail.length > 0) {
          detailMessage = obj.detail
            .map((d) =>
              typeof d === "object" && d !== null && "msg" in d
                ? String((d as Record<string, unknown>).msg)
                : String(d)
            )
            .join("; ");
        }
      }
    } catch {
      // Non-JSON error body
    }

    if (response.status === 401 && !options.skipUnauthorizedHook && onUnauthorizedHandler) {
      onUnauthorizedHandler();
    }

    throw new ApiError(detailMessage, {
      status: response.status,
      errorCode,
      requestId: respRequestId,
      details: parsedBody,
    });
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export const api = {
  auth: {
    me: () => request<UserResponse>("/me", {}, { skipUnauthorizedHook: true }),
    getGitHubLoginUrl: (nextPath = "/") =>
      request<GitHubAuthUrlResponse>(
        `/auth/github/login${buildQuery({ next: nextPath })}`,
        {},
        { skipUnauthorizedHook: true }
      ),
    logout: () => request<void>("/logout", { method: "POST" }),
    logoutAll: () => request<void>("/logout-all", { method: "POST" }),
    getPreferences: () => request<UserPreferencesResponse>("/me/preferences"),
    updatePreferences: (body: UserPreferencesUpdateRequest) =>
      request<UserPreferencesResponse>("/me/preferences", {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
  },

  dashboard: {
    summary: (days?: number, signal?: AbortSignal) =>
      request<DashboardSummaryResponse>(
        days && days !== 14 ? `/dashboard/summary?days=${days}` : "/dashboard/summary",
        { signal }
      ),
  },

  projects: {
    list: (
      params?: {
        kind?: ProjectKind[];
        status?: ProjectStatus[];
        limit?: number;
        offset?: number;
      },
      signal?: AbortSignal
    ) =>
      request<PaginatedResponse<ProjectListItem>>(
        `/projects${buildQuery({
          kind: params?.kind,
          status: params?.status,
          limit: params?.limit ?? 20,
          offset: params?.offset ?? 0,
        })}`,
        { signal }
      ),
    get: (projectId: string, signal?: AbortSignal) =>
      request<ProjectDetailResponse>(`/projects/${projectId}`, { signal }),
    createManual: (body: { name: string; default_branch?: string }) =>
      request<ProjectDetailResponse>("/projects", {
        method: "POST",
        body: JSON.stringify({ ...body, kind: "manual" }),
      }),
    update: (
      projectId: string,
      body: { name?: string; status?: ProjectStatus; default_branch?: string }
    ) =>
      request<ProjectDetailResponse>(`/projects/${projectId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    delete: (projectId: string) =>
      request<void>(`/projects/${projectId}`, { method: "DELETE" }),
    listPulls: (
      projectId: string,
      params?: { state?: "open" | "closed" | "all"; page?: number; per_page?: number }
    ) =>
      request<GitHubPullRequestListResponse>(
        `/projects/${projectId}/pulls${buildQuery({
          state: params?.state ?? "open",
          page: params?.page ?? 1,
          per_page: params?.per_page ?? 30,
        })}`
      ),
  },

  github: {
    getInstallUrl: () => request<GitHubInstallUrlResponse>("/integrations/github/install"),
    completeInstallCallback: (params: {
      state: string;
      installation_id: number;
      setup_action?: string;
    }) =>
      request<GitHubInstallationResponse>(
        `/integrations/github/callback${buildQuery({
          state: params.state,
          installation_id: params.installation_id,
          setup_action: params.setup_action,
        })}`
      ),
    listInstallations: () =>
      request<GitHubInstallationListResponse>("/integrations/github/installations"),
    listRepositories: (installationId: number) =>
      request<GitHubRepositoryListResponse>(
        `/integrations/github/installations/${installationId}/repositories`
      ),
    connectRepository: (
      installationId: number,
      body: { github_repo_id: number; name?: string }
    ) =>
      request<ProjectDetailResponse>(
        `/integrations/github/installations/${installationId}/repositories/connect`,
        {
          method: "POST",
          body: JSON.stringify(body),
        }
      ),
  },

  scans: {
    listAll: (params?: {
      status?: ScanStatus[];
      trigger?: ScanTrigger[];
      limit?: number;
      offset?: number;
    }) =>
      request<PaginatedResponse<ScanListItem>>(
        `/scans${buildQuery({
          status: params?.status,
          trigger: params?.trigger,
          limit: params?.limit ?? 20,
          offset: params?.offset ?? 0,
        })}`
      ),
    listForProject: (
      projectId: string,
      params?: {
        status?: ScanStatus[];
        trigger?: ScanTrigger[];
        pr_number?: number;
        limit?: number;
        offset?: number;
      }
    ) =>
      request<PaginatedResponse<ScanListItem>>(
        `/projects/${projectId}/scans${buildQuery({
          status: params?.status,
          trigger: params?.trigger,
          pr_number: params?.pr_number,
          limit: params?.limit ?? 20,
          offset: params?.offset ?? 0,
        })}`
      ),
    get: (scanId: string) => request<ScanDetailResponse>(`/scans/${scanId}`),
    createManual: (
      projectId: string,
      body: {
        files: { path: string; content: string }[];
        run_ai?: boolean;
      }
    ) =>
      request<ScanCreateResponse>(`/projects/${projectId}/scans/manual`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    createPrScan: (
      projectId: string,
      body: { pr_number: number; run_ai?: boolean }
    ) =>
      request<ScanCreateResponse>(`/projects/${projectId}/scans/pr`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    cancel: (scanId: string) =>
      request<ScanDetailResponse>(`/scans/${scanId}/cancel`, { method: "POST" }),
    listFindings: (
      scanId: string,
      params?: {
        status?: FindingStatus[];
        severity?: FindingSeverity[];
        source?: FindingSource[];
        in_diff?: boolean;
        limit?: number;
        offset?: number;
      }
    ) =>
      request<PaginatedResponse<FindingListItem>>(
        `/scans/${scanId}/findings${buildQuery({
          status: params?.status,
          severity: params?.severity,
          source: params?.source,
          in_diff: params?.in_diff,
          limit: params?.limit ?? 20,
          offset: params?.offset ?? 0,
        })}`
      ),
  },

  findings: {
    listForProject: (
      projectId: string,
      params?: {
        status?: FindingStatus[];
        severity?: FindingSeverity[];
        source?: FindingSource[];
        q?: string;
        limit?: number;
        offset?: number;
      }
    ) =>
      request<PaginatedResponse<FindingListItem>>(
        `/projects/${projectId}/findings${buildQuery({
          status: params?.status,
          severity: params?.severity,
          source: params?.source,
          q: params?.q,
          limit: params?.limit ?? 20,
          offset: params?.offset ?? 0,
        })}`
      ),
    get: (findingId: string) => request<FindingDetailResponse>(`/findings/${findingId}`),
    updateStatus: (
      findingId: string,
      body: {
        status: FindingStatus;
        expected_status: FindingStatus;
        reason?: string;
      }
    ) =>
      request<FindingDetailResponse>(`/findings/${findingId}/status`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    history: (findingId: string, params?: { limit?: number; offset?: number }) =>
      request<PaginatedResponse<FindingStatusHistoryItem>>(
        `/findings/${findingId}/history${buildQuery({
          limit: params?.limit ?? 20,
          offset: params?.offset ?? 0,
        })}`
      ),
  },
};
