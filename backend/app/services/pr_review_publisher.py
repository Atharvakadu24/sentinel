"""Idempotent GitHub Pull Request review summary formatter and publisher.

Implements Milestone 2 (GitHub PR Review Experience):
- Builds evidence-grounded, secret-redacted Markdown review summaries from persisted Scan/Finding data.
- Coordinates multi-process publishing per (project_id, pr_number) via PostgreSQL advisory locks + local thread locks.
- Verifies comment ownership against the authenticated GitHub App bot identity before updating or deleting.
- Supports bounded durable retry recovery for transient publishing failures without re-running completed scans.
"""

from __future__ import annotations

import hashlib
import logging
import re
import struct
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db.base import utc_now
from app.db.models.finding import Finding
from app.db.models.observability import AIReview
from app.db.models.project import GitHubInstallation, Project
from app.db.models.scan import Scan, ScanFinding
from app.db.session import session_scope
from app.services.github_client import (
    MAX_PR_COMMENT_BODY_CHARS,
    GitHubAppClient,
    GitHubAuthenticationError,
    GitHubClientError,
    GitHubIssueCommentInfo,
    GitHubNotFoundError,
    GitHubPermissionError,
    GitHubValidationError,
    redact_github_secrets,
)
from app.services.job_service import sanitize_failure_message

logger = logging.getLogger("sentinel.pr_publisher")

MAX_FINDINGS_IN_COMMENT = 15
MAX_PR_PUBLISH_ATTEMPTS = 5
PR_PUBLISH_RETRY_BASE_SEC = 15
PR_PUBLISH_RETRY_MAX_SEC = 300

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_SEVERITY_LABELS: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

_STATUS_LABELS: dict[str, str] = {
    "open": "Open",
    "fixed": "Fixed",
    "accepted": "Accepted Risk",
    "dismissed": "Dismissed",
    "false_positive": "False Positive",
}

_PR_LOCKS_GUARD = threading.Lock()
_PR_LOCKS: dict[tuple[uuid.UUID, int], threading.Lock] = {}


def _get_pr_publish_lock(project_id: uuid.UUID, pr_number: int) -> threading.Lock:
    key = (project_id, pr_number)
    with _PR_LOCKS_GUARD:
        lock = _PR_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PR_LOCKS[key] = lock
        return lock


def compute_pr_advisory_lock_keys(project_id: uuid.UUID, pr_number: int) -> tuple[int, int]:
    """Derive deterministic signed 32-bit advisory lock keys scoped to (project_id, pr_number)."""
    digest = hashlib.sha256(f"sentinel:pr-publish:{project_id}:{pr_number}".encode()).digest()
    k1, k2 = struct.unpack(">ii", digest[:8])
    return k1, k2


@contextmanager
def _pr_publish_coordination_lock(
    session_factory: sessionmaker[Session],
    project_id: uuid.UUID,
    pr_number: int,
) -> Iterator[None]:
    """Serialize PR summary publishing across threads and PostgreSQL worker processes.

    On PostgreSQL, acquires a dedicated session-level advisory lock on a separate connection
    without holding ORM transactions or Scan/Job row locks open during GitHub API calls.
    """
    thread_lock = _get_pr_publish_lock(project_id, pr_number)
    with thread_lock:
        engine = session_factory.kw.get("bind")
        if engine is not None and engine.dialect.name == "postgresql":
            k1, k2 = compute_pr_advisory_lock_keys(project_id, pr_number)
            with engine.connect() as lock_conn:
                lock_conn.execute(
                    text("SELECT pg_advisory_lock(:k1, :k2)"),
                    {"k1": k1, "k2": k2},
                )
                lock_conn.commit()
                try:
                    yield
                finally:
                    try:
                        lock_conn.execute(
                            text("SELECT pg_advisory_unlock(:k1, :k2)"),
                            {"k1": k1, "k2": k2},
                        )
                        lock_conn.commit()
                    except Exception as unlock_exc:  # noqa: BLE001 - connection close also releases session lock
                        logger.debug(
                            "pg_advisory_unlock failed cleanly on close: %s",
                            type(unlock_exc).__name__,
                        )
        else:
            yield


@dataclass(frozen=True, slots=True)
class PRPublishResult:
    """Structured outcome of publishing a PR summary comment."""

    status: str  # "published" | "failed" | "skipped"
    comment_id: int | None = None
    action: str | None = None  # "created" | "updated" | "recreated" | None
    duplicates_deleted: int = 0
    retryable: bool = False
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class PRFindingSummaryItem:
    """Persisted finding item formatted for the PR summary."""

    finding_id: uuid.UUID
    rule_id: str
    source: str
    severity: str
    title: str
    file_path: str
    line_start: int
    line_end: int
    in_diff: bool
    status: str
    newly_introduced: bool


@dataclass(frozen=True, slots=True)
class PRReviewSummaryData:
    """Complete verified data extracted from the database for PR summary rendering."""

    scan_id: uuid.UUID
    project_id: uuid.UUID
    repo_full_name: str
    installation_id: int
    pr_number: int
    head_sha: str | None
    scan_status: str
    error_code: str | None
    files_scanned_count: int | None
    ai_status: str | None
    severity_counts: dict[str, int]
    total_findings: int
    in_diff_count: int
    pre_existing_count: int
    newly_introduced_count: int
    resolved_count: int | None
    findings: list[PRFindingSummaryItem]


def build_pr_summary_marker(project_id: uuid.UUID, pr_number: int) -> str:
    """Return the stable HTML comment marker identifying Sentinel's PR summary comment."""
    return f"<!-- sentinel:pr-summary:project={project_id}:pr={pr_number} -->"


def _has_sentinel_marker(body: str, project_id: uuid.UUID, pr_number: int) -> bool:
    marker_prefix = f"<!-- sentinel:pr-summary:project={project_id}:pr={pr_number}"
    return marker_prefix in body


def _is_owned_sentinel_comment(
    comment: GitHubIssueCommentInfo,
    *,
    project_id: uuid.UUID,
    pr_number: int,
    expected_bot_login: str | None,
) -> bool:
    """Verify both Sentinel's HTML marker AND comment author ownership before mutating/deleting."""
    if not _has_sentinel_marker(comment.body, project_id, pr_number):
        return False
    if not expected_bot_login or not comment.user_login:
        return False
    if comment.user_type != "Bot":
        return False
    return comment.user_login.strip().casefold() == expected_bot_login.strip().casefold()


def _resolve_expected_bot_login(client: GitHubAppClient, settings: Settings) -> str | None:
    if settings.GITHUB_APP_SLUG and settings.GITHUB_APP_SLUG.strip():
        return f"{settings.GITHUB_APP_SLUG.strip()}[bot]"
    try:
        return client.get_authenticated_app_bot_login()
    except GitHubClientError as exc:
        logger.warning(
            "Unable to resolve GitHub App bot identity via GET /app: %s",
            redact_github_secrets(str(exc)),
        )
        return None


def _escape_markdown_cell(text_val: str, *, max_len: int = 120) -> str:
    """Sanitize and escape untrusted text for safe single-line Markdown table rendering."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", text_val).strip()
    cleaned = redact_github_secrets(cleaned)
    for ch in ("\\", "`", "*", "_", "[", "]", "<", ">", "|"):
        cleaned = cleaned.replace(ch, f"\\{ch}")
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip("\\") + "..."
    return cleaned


def _safe_frontend_base_url(settings: Settings) -> str | None:
    raw = settings.FRONTEND_ORIGIN.strip().rstrip("/")
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc}"


def render_pr_summary_markdown(
    summary: PRReviewSummaryData,
    *,
    settings: Settings | None = None,
) -> str:
    """Render an evidence-grounded, secret-redacted Markdown summary for a GitHub PR."""
    cfg = settings or get_settings()
    base_url = _safe_frontend_base_url(cfg)
    marker = build_pr_summary_marker(summary.project_id, summary.pr_number)

    is_partial = summary.scan_status == "partial"
    if is_partial:
        heading = "### Sentinel Security & Code Review — Partial Analysis"
    elif summary.total_findings == 0:
        heading = "### Sentinel Security & Code Review — No Findings Detected"
    else:
        heading = "### Sentinel Security & Code Review — Findings Detected"

    lines: list[str] = [marker, heading, ""]

    if is_partial:
        reason_suffix = (
            f" (`{_escape_markdown_cell(summary.error_code, max_len=60)}`)"
            if summary.error_code
            else ""
        )
        lines.append(
            f"> **Partial Analysis Notice:** One or more scanner or AI review components were incomplete{reason_suffix}. "
            "Results below reflect completed components only."
        )
        lines.append("")

    # Metadata strip
    meta_parts: list[str] = [
        f"**Status:** `{summary.scan_status}`",
        f"**PR:** `#{summary.pr_number}`",
    ]
    if summary.head_sha:
        meta_parts.append(f"**Commit:** `{summary.head_sha[:7]}`")
    if summary.files_scanned_count is not None:
        meta_parts.append(f"**Files Scanned:** `{summary.files_scanned_count}`")
    if summary.ai_status:
        meta_parts.append(f"**AI Review:** `{summary.ai_status}`")
    lines.append(" | ".join(meta_parts))
    lines.append("")

    # Explanation
    if summary.total_findings == 0:
        explanation = (
            "Static analysis completed with zero findings in the analyzed files."
            if not is_partial
            else "Completed analysis components found zero issues in the analyzed files, though coverage is partial."
        )
    else:
        explanation = (
            f"Detected **{summary.total_findings}** finding(s) "
            f"(**{summary.in_diff_count}** in PR diff, **{summary.pre_existing_count}** pre-existing"
        )
        if summary.newly_introduced_count > 0:
            explanation += f", **{summary.newly_introduced_count}** newly introduced in this scan"
        explanation += ")."
        if summary.resolved_count is not None and summary.resolved_count > 0:
            explanation += (
                f" **{summary.resolved_count}** prior finding(s) from the previous PR scan "
                "are no longer present."
            )
    lines.append(explanation)
    lines.append("")

    # Severity & summary metrics table
    sev = summary.severity_counts
    lines.append("| Metric | Count |")
    lines.append("| --- | ---: |")
    lines.append(f"| Total Findings | {summary.total_findings} |")
    lines.append(f"| In PR Diff | {summary.in_diff_count} |")
    lines.append(f"| Pre-Existing | {summary.pre_existing_count} |")
    lines.append(f"| Newly Introduced | {summary.newly_introduced_count} |")
    if summary.resolved_count is not None:
        lines.append(f"| Resolved Since Previous PR Scan | {summary.resolved_count} |")
    lines.append(
        f"| Severity Breakdown | Critical: {sev.get('critical', 0)}, "
        f"High: {sev.get('high', 0)}, Medium: {sev.get('medium', 0)}, "
        f"Low: {sev.get('low', 0)}, Info: {sev.get('info', 0)} |"
    )
    lines.append("")

    if summary.findings:
        lines.append("#### Findings")
        lines.append("")
        lines.append("| Severity | Finding | Location | Scope | Source | Status |")
        lines.append("| --- | --- | --- | --- | --- | --- |")

        for item in summary.findings[:MAX_FINDINGS_IN_COMMENT]:
            sev_label = _SEVERITY_LABELS.get(item.severity, item.severity)
            safe_title = _escape_markdown_cell(item.title, max_len=90)
            safe_rule = _escape_markdown_cell(item.rule_id, max_len=50)
            if base_url is not None:
                title_cell = (
                    f"[{safe_title}]({base_url}/findings/{item.finding_id}) (`{safe_rule}`)"
                )
            else:
                title_cell = f"{safe_title} (`{safe_rule}`)"

            safe_path = _escape_markdown_cell(item.file_path, max_len=80)
            loc = (
                f"`{safe_path}:{item.line_start}`"
                if item.line_start == item.line_end
                else f"`{safe_path}:{item.line_start}-{item.line_end}`"
            )
            scope = "In diff" if item.in_diff else "Pre-existing"
            status_label = _STATUS_LABELS.get(item.status, item.status)
            lines.append(
                f"| {sev_label} | {title_cell} | {loc} | {scope} | `{item.source}` | {status_label} |"
            )

        remaining = len(summary.findings) - MAX_FINDINGS_IN_COMMENT
        if remaining > 0:
            lines.append("")
            lines.append(
                f"*Showing top {MAX_FINDINGS_IN_COMMENT} of {len(summary.findings)} findings. "
                f"{remaining} additional finding(s) omitted for brevity.*"
            )
        lines.append("")

    if base_url is not None:
        lines.append(f"[View full scan details in Sentinel]({base_url}/scans/{summary.scan_id})")

    body = redact_github_secrets("\n".join(lines).strip())
    if len(body) > MAX_PR_COMMENT_BODY_CHARS:
        suffix = "\n\n*(Summary truncated due to GitHub comment size limits.)*"
        body = body[: MAX_PR_COMMENT_BODY_CHARS - len(suffix)].rstrip() + suffix
    return body


def _load_pr_summary_data(session: Session, scan_id: uuid.UUID) -> PRReviewSummaryData | None:
    """Load verified scan, project, installation, and finding data for PR publishing."""
    scan = session.get(Scan, scan_id)
    if scan is None or scan.pr_number is None:
        return None
    if scan.status not in ("succeeded", "partial"):
        return None

    project = session.get(Project, scan.project_id)
    if (
        project is None
        or project.deleted_at is not None
        or project.kind != "github"
        or not project.full_name
        or project.installation_id is None
    ):
        return None

    installation = session.get(GitHubInstallation, project.installation_id)
    if installation is None or installation.status != "active":
        return None

    rows = session.execute(
        select(ScanFinding, Finding)
        .join(Finding, ScanFinding.finding_id == Finding.id)
        .where(ScanFinding.scan_id == scan.id)
    ).all()

    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    in_diff_count = 0
    pre_existing_count = 0
    newly_introduced_count = 0
    current_finding_ids: set[uuid.UUID] = set()
    items: list[PRFindingSummaryItem] = []

    for sf, finding in rows:
        current_finding_ids.add(finding.id)
        if sf.severity in sev_counts:
            sev_counts[sf.severity] += 1
        if sf.in_diff:
            in_diff_count += 1
        else:
            pre_existing_count += 1
        is_new = finding.first_seen_scan_id == scan.id
        if is_new:
            newly_introduced_count += 1

        items.append(
            PRFindingSummaryItem(
                finding_id=finding.id,
                rule_id=finding.rule_id,
                source=finding.source,
                severity=sf.severity,
                title=finding.title,
                file_path=finding.file_path,
                line_start=sf.start_line,
                line_end=sf.end_line,
                in_diff=bool(sf.in_diff),
                status=finding.status,
                newly_introduced=is_new,
            )
        )

    items.sort(
        key=lambda x: (
            0 if x.in_diff else 1,
            _SEVERITY_RANK.get(x.severity, 99),
            x.file_path,
            x.line_start,
        )
    )

    prev_scan = session.scalars(
        select(Scan)
        .where(
            Scan.project_id == scan.project_id,
            Scan.pr_number == scan.pr_number,
            Scan.id != scan.id,
            Scan.status.in_(("succeeded", "partial")),
            Scan.created_at <= scan.created_at,
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    ).first()

    resolved_count: int | None = None
    if prev_scan is not None:
        prev_finding_ids = set(
            session.scalars(
                select(ScanFinding.finding_id).where(ScanFinding.scan_id == prev_scan.id)
            ).all()
        )
        resolved_count = len(prev_finding_ids - current_finding_ids)

    ai_status: str | None = None
    ai_row = session.scalars(select(AIReview).where(AIReview.scan_id == scan.id)).first()
    if ai_row is not None:
        ai_status = ai_row.status
    elif isinstance(scan.components, dict) and isinstance(scan.components.get("ai_review"), dict):
        raw_ai_status = scan.components["ai_review"].get("status")
        if isinstance(raw_ai_status, str):
            ai_status = raw_ai_status

    files_scanned_count: int | None = (
        len(scan.files_summary) if isinstance(scan.files_summary, list) else None
    )

    return PRReviewSummaryData(
        scan_id=scan.id,
        project_id=project.id,
        repo_full_name=project.full_name,
        installation_id=installation.installation_id,
        pr_number=scan.pr_number,
        head_sha=scan.head_sha,
        scan_status=scan.status,
        error_code=scan.error_code,
        files_scanned_count=files_scanned_count,
        ai_status=ai_status,
        severity_counts=sev_counts,
        total_findings=len(items),
        in_diff_count=in_diff_count,
        pre_existing_count=pre_existing_count,
        newly_introduced_count=newly_introduced_count,
        resolved_count=resolved_count,
        findings=items,
    )


def _upsert_idempotent_pr_comment(
    client: GitHubAppClient,
    *,
    installation_id: int,
    repo_full_name: str,
    pr_number: int,
    project_id: uuid.UUID,
    expected_bot_login: str | None,
    body: str,
) -> tuple[GitHubIssueCommentInfo, str, int]:
    """Find, update/create, and deduplicate Sentinel-owned PR summary comments."""
    existing = client.list_issue_comments(installation_id, repo_full_name, pr_number)
    matches = [
        c
        for c in existing
        if _is_owned_sentinel_comment(
            c,
            project_id=project_id,
            pr_number=pr_number,
            expected_bot_login=expected_bot_login,
        )
    ]

    if not matches:
        created = client.create_issue_comment(
            installation_id,
            repo_full_name,
            pr_number,
            body=body,
        )
        return created, "created", 0

    canonical = matches[0]
    duplicates = matches[1:]
    duplicates_deleted = 0

    try:
        updated = client.update_issue_comment(
            installation_id,
            repo_full_name,
            canonical.id,
            body=body,
        )
        action = "updated"
    except GitHubNotFoundError:
        updated = client.create_issue_comment(
            installation_id,
            repo_full_name,
            pr_number,
            body=body,
        )
        action = "recreated"

    for dup in duplicates:
        try:
            if client.delete_issue_comment(installation_id, repo_full_name, dup.id):
                duplicates_deleted += 1
        except GitHubClientError as exc:
            logger.warning(
                "Failed to clean up duplicate Sentinel PR comment id=%s on %s#%s: %s",
                dup.id,
                repo_full_name,
                pr_number,
                redact_github_secrets(str(exc)),
            )

    return updated, action, duplicates_deleted


def _is_retryable_publish_error(exc: Exception) -> bool:
    return not isinstance(
        exc,
        (
            GitHubAuthenticationError,
            GitHubPermissionError,
            GitHubNotFoundError,
            GitHubValidationError,
        ),
    )


def _record_report_outcome(
    session_factory: sessionmaker[Session],
    *,
    scan_id: uuid.UUID,
    report_status: str,
    report_error: str | None,
    retryable: bool | None = None,
    now: datetime | None = None,
) -> None:
    current_time = now or utc_now()
    with session_scope(session_factory) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            return
        scan.report_status = report_status
        scan.report_error = report_error

        if retryable is not None:
            components = dict(scan.components) if isinstance(scan.components, dict) else {}
            prev_meta = (
                dict(components["pr_report"])
                if isinstance(components.get("pr_report"), dict)
                else {}
            )
            prev_attempts = int(prev_meta.get("attempts", 0))
            attempts = prev_attempts + 1
            if report_status == "published":
                components["pr_report"] = {
                    "attempts": attempts,
                    "retryable": False,
                    "published_at": current_time.astimezone(UTC).isoformat(),
                }
            else:
                can_retry = retryable and attempts < MAX_PR_PUBLISH_ATTEMPTS
                delay_sec = min(
                    PR_PUBLISH_RETRY_MAX_SEC,
                    PR_PUBLISH_RETRY_BASE_SEC * (2 ** max(0, attempts - 1)),
                )
                next_retry = (
                    (current_time + timedelta(seconds=delay_sec)).astimezone(UTC).isoformat()
                    if can_retry
                    else None
                )
                components["pr_report"] = {
                    "attempts": attempts,
                    "retryable": can_retry,
                    "next_retry_at": next_retry,
                }
            scan.components = components

        session.commit()


def _has_newer_completed_pr_scan(
    session: Session,
    *,
    project_id: uuid.UUID,
    pr_number: int,
    scan: Scan,
) -> bool:
    newer = session.scalars(
        select(Scan.id)
        .where(
            Scan.project_id == project_id,
            Scan.pr_number == pr_number,
            Scan.id != scan.id,
            Scan.status.in_(("succeeded", "partial")),
            Scan.created_at > scan.created_at,
        )
        .limit(1)
    ).first()
    return newer is not None


def publish_pr_review_summary(
    *,
    session_factory: sessionmaker[Session],
    scan_id: uuid.UUID,
    github_client_factory: Callable[[], GitHubAppClient] | None = None,
    settings: Settings | None = None,
) -> PRPublishResult:
    """Publish or update Sentinel's PR review summary comment without failing completed scans."""
    cfg = settings or get_settings()

    with session_scope(session_factory) as session:
        scan = session.get(Scan, scan_id)
        if scan is None or scan.pr_number is None:
            return PRPublishResult(status="skipped")
        if scan.status not in ("succeeded", "partial"):
            return PRPublishResult(status="skipped")
        if scan.report_status == "published":
            return PRPublishResult(status="skipped")

        summary = _load_pr_summary_data(session, scan_id)
        if summary is None:
            _record_report_outcome(
                session_factory,
                scan_id=scan_id,
                report_status="failed",
                report_error="GitHub installation or repository metadata unavailable for PR comment publishing",
                retryable=False,
            )
            return PRPublishResult(
                status="failed",
                retryable=False,
                error_message="GitHub installation or repository metadata unavailable",
            )

    with _pr_publish_coordination_lock(session_factory, summary.project_id, summary.pr_number):
        with session_scope(session_factory) as session:
            locked_scan = session.get(Scan, scan_id)
            if locked_scan is None or locked_scan.report_status == "published":
                return PRPublishResult(status="skipped")
            if _has_newer_completed_pr_scan(
                session,
                project_id=summary.project_id,
                pr_number=summary.pr_number,
                scan=locked_scan,
            ):
                if locked_scan.report_status in ("pending", "failed"):
                    locked_scan.report_status = "not_applicable"
                    locked_scan.report_error = None
                    session.commit()
                return PRPublishResult(status="skipped")

        body = render_pr_summary_markdown(summary, settings=cfg)

        try:
            client = (
                github_client_factory()
                if github_client_factory is not None
                else GitHubAppClient.from_settings(cfg)
            )
            with client:
                expected_bot_login = _resolve_expected_bot_login(client, cfg)
                comment, action, duplicates_deleted = _upsert_idempotent_pr_comment(
                    client,
                    installation_id=summary.installation_id,
                    repo_full_name=summary.repo_full_name,
                    pr_number=summary.pr_number,
                    project_id=summary.project_id,
                    expected_bot_login=expected_bot_login,
                    body=body,
                )
        except Exception as exc:  # noqa: BLE001 - publishing failures must never corrupt scan completion
            retryable = _is_retryable_publish_error(exc)
            safe_err = sanitize_failure_message(redact_github_secrets(str(exc)))
            logger.warning(
                "PR summary publishing failed (retryable=%s) for scan=%s (%s#%s): %s",
                retryable,
                scan_id,
                summary.repo_full_name,
                summary.pr_number,
                safe_err,
            )
            _record_report_outcome(
                session_factory,
                scan_id=scan_id,
                report_status="failed",
                report_error=safe_err[:500],
                retryable=retryable,
            )
            return PRPublishResult(
                status="failed",
                retryable=retryable,
                error_message=safe_err,
            )

        _record_report_outcome(
            session_factory,
            scan_id=scan_id,
            report_status="published",
            report_error=None,
            retryable=False,
        )
        logger.info(
            "Published PR summary comment id=%s action=%s duplicates_deleted=%s scan=%s (%s#%s)",
            comment.id,
            action,
            duplicates_deleted,
            scan_id,
            summary.repo_full_name,
            summary.pr_number,
        )
        return PRPublishResult(
            status="published",
            comment_id=comment.id,
            action=action,
            duplicates_deleted=duplicates_deleted,
        )


def recover_pending_pr_reports(
    *,
    session_factory: sessionmaker[Session],
    github_client_factory: Callable[[], GitHubAppClient] | None = None,
    settings: Settings | None = None,
    limit: int = 10,
    now: datetime | None = None,
) -> list[PRPublishResult]:
    """Retry bounded transient PR comment publishing failures without re-running scans."""
    current_time = now or utc_now()
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)

    candidate_scan_ids: list[uuid.UUID] = []
    with session_scope(session_factory) as session:
        candidates = session.scalars(
            select(Scan)
            .where(
                Scan.pr_number.is_not(None),
                Scan.status.in_(("succeeded", "partial")),
                Scan.report_status.in_(("pending", "failed")),
            )
            .order_by(Scan.created_at.desc())
            .limit(limit * 3)
        ).all()

        for scan in candidates:
            if len(candidate_scan_ids) >= limit:
                break
            meta = (
                scan.components.get("pr_report")
                if isinstance(scan.components, dict)
                and isinstance(scan.components.get("pr_report"), dict)
                else None
            )
            if meta is not None:
                if meta.get("retryable") is False:
                    continue
                if int(meta.get("attempts", 0)) >= MAX_PR_PUBLISH_ATTEMPTS:
                    continue
                raw_next = meta.get("next_retry_at")
                if isinstance(raw_next, str):
                    try:
                        next_dt = datetime.fromisoformat(raw_next)
                        if next_dt.tzinfo is None:
                            next_dt = next_dt.replace(tzinfo=UTC)
                        if next_dt > current_time:
                            continue
                    except ValueError:
                        pass
            candidate_scan_ids.append(scan.id)

    results: list[PRPublishResult] = []
    for scan_id in candidate_scan_ids:
        results.append(
            publish_pr_review_summary(
                session_factory=session_factory,
                scan_id=scan_id,
                github_client_factory=github_client_factory,
                settings=settings,
            )
        )
    return results
