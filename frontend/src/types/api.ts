export type ProjectKind = "github" | "manual";
export type ProjectStatus = "active" | "access_lost" | "archived";

export type ScanTrigger = "manual" | "pull_request" | "rerun";
export type ScanStatus =
  | "queued"
  | "running"
  | "succeeded"
  | "partial"
  | "failed"
  | "canceled"
  | "superseded";

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type FindingConfidence = "high" | "medium" | "low";
export type FindingSource = "semgrep" | "gitleaks" | "ai";
export type FindingStatus =
  | "open"
  | "fixed"
  | "accepted"
  | "dismissed"
  | "false_positive";

export interface UserResponse {
  id: string;
  github_user_id: number;
  github_login: string;
  display_name: string | null;
  avatar_url: string | null;
  created_at: string;
  last_login_at: string | null;
}

export interface GitHubAuthUrlResponse {
  authorize_url: string;
  expires_at: string;
}

export interface GitHubInstallationResponse {
  id: string;
  installation_id: number;
  account_login: string;
  account_type: "User" | "Organization";
  status: "active" | "suspended" | "deleted";
  permissions: Record<string, string> | null;
  created_at: string;
  updated_at: string;
}

export interface GitHubInstallationListResponse {
  items: GitHubInstallationResponse[];
  total: number;
}

export interface GitHubInstallUrlResponse {
  install_url: string;
  expires_at: string;
}

export interface GitHubRepositoryItem {
  id: number;
  name: string;
  full_name: string;
  default_branch: string;
  private: boolean;
  archived: boolean;
  html_url: string | null;
  language?: string | null;
  connected: boolean;
  project_id: string | null;
}

export interface GitHubRepositoryListResponse {
  installation_id: number;
  items: GitHubRepositoryItem[];
  total: number;
}

export interface GitHubPullRequestItem {
  number: number;
  title: string;
  state: string;
  head_sha: string;
  head_ref: string | null;
  base_ref: string | null;
  author_login: string | null;
  draft: boolean;
  html_url: string | null;
  updated_at: string | null;
}

export interface GitHubPullRequestListResponse {
  project_id: string;
  items: GitHubPullRequestItem[];
  state: "open" | "closed" | "all";
  page: number;
  per_page: number;
}

export interface ProjectLastScanSummary {
  id: string;
  status: ScanStatus;
  trigger: ScanTrigger;
  counts: Record<string, number> | null;
  created_at: string;
  finished_at: string | null;
}

export interface ProjectListItem {
  id: string;
  name: string;
  kind: ProjectKind;
  status: ProjectStatus;
  installation_id: string | null;
  github_repo_id: number | null;
  full_name: string | null;
  default_branch: string | null;
  primary_language?: string | null;
  last_scan?: ProjectLastScanSummary | null;
  created_at: string;
  updated_at: string;
}

export interface ProjectDetailResponse extends ProjectListItem {
  settings: Record<string, unknown> | null;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScanPRDetail {
  number: number;
  head_sha: string | null;
  title: string | null;
}

export interface ScanErrorDetail {
  code: string;
  message: string;
}

export interface FileSummaryItem {
  path: string;
  byte_size: number;
  scanned: boolean;
  skip_reason: string | null;
}

export interface ScanListItem {
  id: string;
  project_id: string;
  trigger: ScanTrigger;
  status: ScanStatus;
  pr: ScanPRDetail | null;
  counts: Record<string, number> | null;
  report_status: string;
  error: ScanErrorDetail | null;
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  created_at: string;
}

export interface ScanDetailResponse {
  id: string;
  project_id: string;
  trigger: ScanTrigger;
  status: ScanStatus;
  pr: ScanPRDetail | null;
  components: Record<string, unknown> | null;
  files_summary: FileSummaryItem[] | null;
  counts: Record<string, number> | null;
  report_status: string;
  error: ScanErrorDetail | null;
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
}

export interface ScanCreateResponse {
  id: string;
  status: string;
  status_url: string;
}

export interface FindingListItem {
  id: string;
  project_id: string;
  fingerprint: string;
  rule_id: string;
  source: FindingSource;
  category: string;
  title: string;
  file_path: string;
  status: FindingStatus;
  status_reason: string | null;
  status_updated_at: string | null;
  status_updated_by: string | null;
  severity: FindingSeverity | null;
  confidence: FindingConfidence | null;
  in_diff?: boolean | null;
  first_seen_scan_id: string | null;
  last_seen_scan_id: string | null;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
}

export interface FindingReference {
  type: string;
  id?: string | null;
  url?: string | null;
  title?: string | null;
}

export interface FindingSourceRef {
  source: FindingSource;
  rule_id: string;
  confidence?: FindingConfidence | null;
}

export interface AIAssessment {
  verdict?: string;
  rationale?: string;
  [key: string]: unknown;
}

export interface FindingDetailResponse extends FindingListItem {
  verification_status: string | null;
  start_line: number | null;
  end_line: number | null;
  snippet: string | null;
  snippet_start_line: number | null;
  in_diff: boolean | null;
  description: string | null;
  remediation: string | null;
  references: FindingReference[] | null;
  sources: FindingSourceRef[] | null;
  ai_assessment: AIAssessment | null;
}

export interface FindingStatusHistoryItem {
  id: string;
  finding_id: string;
  from_status: string;
  to_status: string;
  actor_type: string;
  actor_user_id: string | null;
  reason: string | null;
  scan_id: string | null;
  created_at: string;
}

export interface SeverityDistribution {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface DashboardActivityItem {
  id: string;
  finding_id: string;
  project_id: string;
  finding_title: string;
  file_path: string;
  from_status: string;
  to_status: string;
  actor_type: string;
  reason: string | null;
  created_at: string;
}

export interface DashboardTrendPoint {
  date: string;
  scans: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface DashboardDeltas {
  window_days: number;
  scans_current: number;
  scans_previous: number;
  findings_detected_current: number;
  findings_detected_previous: number;
  resolved_current: number;
  resolved_previous: number;
}

export interface DashboardSummaryResponse {
  total_projects: number;
  active_projects: number;
  total_scans: number;
  open_findings: number;
  severity_counts: SeverityDistribution;
  recent_scans: ScanListItem[];
  recent_activity: DashboardActivityItem[];
  trends?: DashboardTrendPoint[];
  deltas?: DashboardDeltas;
}

export type ThemePreference = "dark" | "light" | "system";

export interface UserPreferencesResponse {
  theme: ThemePreference;
  dense_tables: boolean;
  default_run_ai: boolean;
}

export interface UserPreferencesUpdateRequest {
  theme?: ThemePreference;
  dense_tables?: boolean;
  default_run_ai?: boolean;
}
