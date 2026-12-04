"""Application-layer service for transactional scan-job creation and query.

Implements Blueprint Section 7 (Workflow A: Manual code analysis), Section 8.1
(Database models and constraints), Section 9.3 (Scans API contracts), and Threat
Mitigations T8 (Path safety) & T9 (Size limits and minified-file checks).
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any

import sqlalchemy as sa
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import Job, Project, Scan, User
from app.domain.paths import normalize_and_validate_path
from app.schemas.scan import ManualFileInput, ScanStatus, ScanTrigger

# Size and quantity boundaries (Workflow A)
MAX_FILES_COUNT: int = 20
MAX_FILE_BYTES: int = 200 * 1024  # 200 KB = 204,800 bytes
MAX_TOTAL_BYTES: int = 1024 * 1024  # 1 MB = 1,048,576 bytes
MAX_LINE_LENGTH: int = 5000  # Lines > 5000 chars are skipped as minified/generated

# Supported extension sets (Workflow A)
SEMGREP_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
)
SECRET_ONLY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".env",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".properties",
        ".sh",
        ".txt",
    }
)
ALL_SUPPORTED_EXTENSIONS: frozenset[str] = SEMGREP_EXTENSIONS | SECRET_ONLY_EXTENSIONS


class ScanServiceError(Exception):
    """Base exception for scan service operations."""


class ScanValidationError(ScanServiceError):
    """Raised when scan request validation fails (maps to HTTP 422)."""


class ScanPayloadTooLargeError(ScanServiceError):
    """Raised when file or batch size exceeds maximum allowed limits (maps to HTTP 413)."""


class ScanCancellationConflictError(ScanServiceError):
    """Raised when a scan cannot be canceled in its current terminal state (maps to HTTP 409)."""


class ProjectNotFoundError(ScanServiceError):
    """Raised when referenced project does not exist (maps to HTTP 404)."""


class UserNotFoundError(ScanServiceError):
    """Raised when referenced user does not exist (maps to HTTP 404)."""


class ScanConflictError(ScanServiceError):
    """Raised when a uniqueness conflict occurs, e.g. duplicate trigger_key (maps to HTTP 409)."""


class ScanNotFoundError(ScanServiceError):
    """Raised when requested scan cannot be found (maps to HTTP 404)."""


def is_extension_supported(path: str) -> bool:
    """Check whether a relative file path has a supported extension for scanning.

    Supports Semgrep languages (.py, .js, .ts, etc.), secret scanning extensions
    (.json, .yaml, .toml, .txt, etc.), and dotfiles such as '.env' and '.env.*'.
    """
    p = PurePosixPath(path)
    name_lower = p.name.lower()
    suffix_lower = p.suffix.lower()

    return (
        suffix_lower in ALL_SUPPORTED_EXTENSIONS
        or name_lower == ".env"
        or name_lower.startswith(".env.")
    )


def is_minified_or_generated(content: str) -> bool:
    """Check if content has any single line exceeding the 5,000 character limit."""
    for line in content.splitlines():
        if len(line) > MAX_LINE_LENGTH:
            return True
    return False


def validate_manual_scan_files(
    files: list[ManualFileInput],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate and classify manual scan files according to Workflow A rules.

    Args:
        files: List of file objects containing 'path' and 'content'.

    Returns:
        Tuple of (files_summary, payload_files):
        - files_summary: List of metadata dicts for Scan.files_summary (path, byte_size, scanned, skip_reason).
        - payload_files: List of dicts for Job.payload (path, content, scanned, skip_reason).

    Raises:
        ScanValidationError: If file count, path safety, case-folded uniqueness, or NUL bytes are violated.
        ScanPayloadTooLargeError: If individual file > 200 KB or total payload > 1 MB.
    """
    if len(files) == 0:
        raise ScanValidationError("At least one file must be provided for manual analysis")

    if len(files) > MAX_FILES_COUNT:
        raise ScanValidationError(
            f"Cannot submit more than {MAX_FILES_COUNT} files in a single batch (got {len(files)})"
        )

    total_bytes = 0
    seen_casefold_paths: set[str] = set()
    files_summary: list[dict[str, Any]] = []
    payload_files: list[dict[str, Any]] = []

    for file_input in files:
        # 1. Reject NUL bytes in content
        if "\x00" in file_input.content:
            raise ScanValidationError(
                f"File content for '{file_input.path}' contains invalid NUL bytes"
            )

        # 2. Check individual file byte size
        encoded_bytes = file_input.content.encode("utf-8")
        byte_size = len(encoded_bytes)
        if byte_size > MAX_FILE_BYTES:
            raise ScanPayloadTooLargeError(
                f"File '{file_input.path}' exceeds maximum allowed size of 200 KB ({byte_size} bytes)"
            )
        total_bytes += byte_size

        # 3. Path normalization & safety checks
        try:
            normalized_path = normalize_and_validate_path(file_input.path)
        except (ValueError, TypeError) as exc:
            raise ScanValidationError(f"Invalid file path '{file_input.path}': {exc}") from exc

        # 4. Enforce case-folded path uniqueness within the batch
        casefold_path = normalized_path.casefold()
        if casefold_path in seen_casefold_paths:
            raise ScanValidationError(
                f"Duplicate file path '{file_input.path}' after case-folding normalization"
            )
        seen_casefold_paths.add(casefold_path)

        # 5. Extension allowlist and minification classification
        scanned: bool
        skip_reason: str | None

        if not is_extension_supported(normalized_path):
            scanned = False
            skip_reason = "unsupported_extension"
        elif is_minified_or_generated(file_input.content):
            scanned = False
            skip_reason = "minified_or_generated"
        else:
            scanned = True
            skip_reason = None

        summary_entry: dict[str, Any] = {
            "path": normalized_path,
            "byte_size": byte_size,
            "scanned": scanned,
            "skip_reason": skip_reason,
        }
        files_summary.append(summary_entry)

        payload_entry: dict[str, Any] = {
            "path": normalized_path,
            "content": file_input.content,
            "scanned": scanned,
            "skip_reason": skip_reason,
        }
        payload_files.append(payload_entry)

    # 6. Check total batch size limit
    if total_bytes > MAX_TOTAL_BYTES:
        raise ScanPayloadTooLargeError(
            f"Total payload size exceeds maximum limit of 1 MB ({total_bytes} bytes)"
        )

    return files_summary, payload_files


def _is_trigger_key_conflict(exc: IntegrityError) -> bool:
    """Determine whether an IntegrityError specifically stems from uq_scans_project_trigger."""
    err_msg = str(exc.orig if hasattr(exc, "orig") else exc).lower()
    if "uq_scans_project_trigger" in err_msg:
        return True
    return "unique" in err_msg and "trigger_key" in err_msg


def _is_foreign_key_violation(exc: IntegrityError) -> bool:
    """Determine whether an IntegrityError stems from a foreign key constraint failure."""
    err_msg = str(exc.orig if hasattr(exc, "orig") else exc).lower()
    return "foreign key" in err_msg or "foreignkey" in err_msg


def create_scan_and_job(
    session: Session,
    *,
    project_id: uuid.UUID,
    files_summary: list[dict[str, Any]],
    payload_files: list[dict[str, Any]],
    run_ai: bool = True,
    trigger: str = "manual",
    trigger_key: str | None = None,
    created_by_user_id: uuid.UUID | None = None,
    auto_commit: bool = False,
) -> tuple[Scan, Job]:
    """Atomically stage and flush a Scan and its associated persistent Job.

    When auto_commit=False (the default for route handlers managed by get_db_session
    or session_scope), stages both entities and flushes them to the session. If flush
    fails (e.g. uniqueness or foreign key conflict), this function rolls back the failed
    flush so the session returns to a safe, clean state. The outer caller owns final
    transaction commit or outer rollback.
    When auto_commit=True, this function commits the transaction immediately.

    Args:
        session: Active SQLAlchemy database session.
        project_id: UUID of the target project.
        files_summary: Metadata summary of files for Scan.files_summary.
        payload_files: Content payload to store in Job.payload.
        run_ai: Whether AI review is enabled.
        trigger: Trigger category ('manual', 'pull_request', 'rerun').
        trigger_key: Unique trigger key. If None, a new UUID-based key is generated.
        created_by_user_id: Optional UUID of user who initiated the scan.
        auto_commit: If True, commits the transaction before returning.

    Returns:
        Tuple of (scan, job) newly created instances.

    Raises:
        ProjectNotFoundError: If project_id does not exist.
        UserNotFoundError: If created_by_user_id is supplied but does not exist.
        ScanConflictError: If (project_id, trigger_key) violates unique constraint.
        ScanServiceError: If database integrity or unexpected error occurs.
    """
    # 1. Validate project existence
    project = session.get(Project, project_id)
    if project is None:
        raise ProjectNotFoundError(f"Project with ID '{project_id}' does not exist")

    # 2. Validate user existence if provided
    if created_by_user_id is not None:
        user = session.get(User, created_by_user_id)
        if user is None:
            raise UserNotFoundError(f"User with ID '{created_by_user_id}' does not exist")

    # 3. Determine unique trigger key
    effective_trigger_key = trigger_key or f"{trigger}-{uuid.uuid4()}"

    # 4. Instantiate Scan and Job entities
    scan = Scan(
        project_id=project_id,
        created_by_user_id=created_by_user_id,
        trigger=trigger,
        trigger_key=effective_trigger_key,
        status="queued",
        report_status="not_applicable",
        files_summary=files_summary,
    )

    job = Job(
        scan=scan,
        type="scan",
        status="queued",
        attempts=0,
        max_attempts=3,
        payload={
            "files": payload_files,
            "run_ai": run_ai,
        },
    )
    # 5. Atomically stage both entities and flush
    try:
        session.add(scan)
        session.add(job)
        session.flush()
        if auto_commit:
            session.commit()
    except IntegrityError as exc:
        session.rollback()
        if _is_trigger_key_conflict(exc):
            raise ScanConflictError(
                f"A scan with trigger key '{effective_trigger_key}' already exists for project '{project_id}'"
            ) from exc
        if _is_foreign_key_violation(exc):
            raise ScanValidationError(
                "Foreign key constraint violation: referenced project or user does not exist"
            ) from exc
        raise ScanServiceError("Database integrity error creating scan and job") from exc
    except Exception as exc:
        session.rollback()
        raise ScanServiceError("Unexpected database error creating scan and job") from exc

    return scan, job


def create_manual_scan(
    session: Session,
    *,
    project_id: uuid.UUID,
    files: list[ManualFileInput],
    run_ai: bool = True,
    trigger_key: str | None = None,
    created_by_user_id: uuid.UUID | None = None,
    auto_commit: bool = False,
) -> tuple[Scan, Job]:
    """Validate files and create a manual scan with an enqueued background job.

    Enforces all Workflow A validation rules and guarantees single-transaction
    persistence of the Scan and Job rows. Never invokes scanners directly.
    """
    files_summary, payload_files = validate_manual_scan_files(files)
    return create_scan_and_job(
        session=session,
        project_id=project_id,
        files_summary=files_summary,
        payload_files=payload_files,
        run_ai=run_ai,
        trigger="manual",
        trigger_key=trigger_key,
        created_by_user_id=created_by_user_id,
        auto_commit=auto_commit,
    )


_RE_GIT_SHA = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_RE_GITHUB_FULL_NAME = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def create_github_pr_scan(
    session: Session,
    *,
    project_id: uuid.UUID,
    installation_id: int,
    github_repo_id: int,
    full_name: str,
    pr_number: int,
    head_sha: str,
    base_sha: str | None = None,
    pr_title: str | None = None,
    trigger_key: str | None = None,
    run_ai: bool = True,
    now: datetime | None = None,
    auto_commit: bool = False,
) -> tuple[Scan, Job]:
    """Enqueue an asynchronous pull-request scan and supersede stale active PR scans."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        project = session.scalar(select(Project).where(Project.id == project_id).with_for_update())
    else:
        project = session.get(Project, project_id)

    if project is None:
        raise ProjectNotFoundError(f"Project with ID '{project_id}' does not exist")
    if project.kind != "github" or project.deleted_at is not None or project.status != "active":
        raise ScanValidationError("Target project is not an active GitHub-connected project")
    if (
        isinstance(installation_id, bool)
        or isinstance(github_repo_id, bool)
        or isinstance(pr_number, bool)
        or installation_id <= 0
        or github_repo_id <= 0
        or pr_number <= 0
    ):
        raise ScanValidationError("Invalid GitHub installation, repository, or pull request ID")
    if project.github_repo_id != github_repo_id:
        raise ScanValidationError("Target project github_repo_id does not match webhook repository")
    if (
        project.installation is None
        or project.installation.installation_id != installation_id
        or project.installation.status != "active"
    ):
        raise ScanValidationError(
            "Target project does not belong to the specified active GitHub installation"
        )

    cleaned_full_name = full_name.strip() if isinstance(full_name, str) else ""
    if not _RE_GITHUB_FULL_NAME.match(cleaned_full_name):
        raise ScanValidationError("Invalid pull request repository full_name")
    owner_seg, repo_seg = cleaned_full_name.split("/", 1)
    if owner_seg in (".", "..") or repo_seg in (".", ".."):
        raise ScanValidationError("Invalid pull request repository full_name segments")

    cleaned_head = head_sha.strip().lower()
    if not _RE_GIT_SHA.match(cleaned_head):
        raise ScanValidationError("Invalid pull request head_sha")
    cleaned_base = base_sha.strip().lower() if base_sha else None
    if cleaned_base is not None and not _RE_GIT_SHA.match(cleaned_base):
        raise ScanValidationError("Invalid pull request base_sha")

    effective_trigger_key = trigger_key or f"pr:{pr_number}:sha:{cleaned_head}"
    existing_id = session.scalar(
        select(Scan.id).where(
            Scan.project_id == project_id,
            Scan.trigger_key == effective_trigger_key,
        )
    )
    if existing_id is not None:
        raise ScanConflictError(
            f"A scan with trigger key '{effective_trigger_key}' already exists for project '{project_id}'"
        )

    current_time = now if now is not None else utc_now()
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)

    scan = Scan(
        project_id=project_id,
        created_by_user_id=None,
        trigger="pull_request",
        trigger_key=effective_trigger_key,
        pr_number=pr_number,
        head_sha=cleaned_head,
        base_sha=cleaned_base,
        pr_title=pr_title[:200] if pr_title else None,
        status="queued",
        report_status="pending",
        files_summary=[],
        queued_at=current_time,
        created_at=current_time,
    )
    job = Job(
        scan=scan,
        type="github_pr_scan",
        status="queued",
        attempts=0,
        max_attempts=3,
        run_after=current_time,
        payload={
            "installation_id": installation_id,
            "github_repo_id": github_repo_id,
            "full_name": cleaned_full_name,
            "pr_number": pr_number,
            "head_sha": cleaned_head,
            "base_sha": cleaned_base,
            "run_ai": bool(run_ai),
        },
        created_at=current_time,
        updated_at=current_time,
    )

    try:
        with session.begin_nested():
            # Supersede prior queued/running PR scans for the same PR with a different commit SHA
            stale_scan_ids = list(
                session.scalars(
                    select(Scan.id).where(
                        Scan.project_id == project_id,
                        Scan.trigger == "pull_request",
                        Scan.pr_number == pr_number,
                        Scan.status.in_(("queued", "running")),
                        sa.or_(Scan.head_sha.is_(None), Scan.head_sha != cleaned_head),
                    )
                ).all()
            )
            if stale_scan_ids:
                session.execute(
                    update(Job)
                    .where(Job.scan_id.in_(stale_scan_ids), Job.status == "queued")
                    .values(
                        status="failed",
                        last_error="Superseded by newer pull request commit",
                        payload=None,
                        updated_at=current_time,
                    )
                )
                session.execute(
                    update(Scan)
                    .where(Scan.id.in_(stale_scan_ids), Scan.status.in_(("queued", "running")))
                    .values(status="superseded", finished_at=current_time)
                )
            session.add(scan)
            session.add(job)
            session.flush()
        if auto_commit:
            session.commit()
    except IntegrityError as exc:
        if _is_trigger_key_conflict(exc):
            raise ScanConflictError(
                f"A scan with trigger key '{effective_trigger_key}' already exists for project '{project_id}'"
            ) from exc
        if _is_foreign_key_violation(exc):
            raise ScanValidationError(
                "Foreign key constraint violation: referenced project does not exist"
            ) from exc
        raise ScanServiceError(
            "Database integrity error creating pull request scan and job"
        ) from exc
    except Exception as exc:
        raise ScanServiceError(
            "Unexpected database error creating pull request scan and job"
        ) from exc

    return scan, job


def get_scan(session: Session, scan_id: uuid.UUID) -> Scan | None:
    """Retrieve an ORM Scan instance by its primary key ID."""
    return session.get(Scan, scan_id)


def list_scans(
    session: Session,
    *,
    user_id: uuid.UUID,
    project_id: uuid.UUID | None = None,
    status: Sequence[str | ScanStatus] | str | ScanStatus | None = None,
    trigger: Sequence[str | ScanTrigger] | str | ScanTrigger | None = None,
    pr_number: int | None = None,
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[Scan], int]:
    """Retrieve paginated scans belonging to projects owned by user_id with deterministic ordering.

    Implements:
    - Enforced tenant isolation in database query: joins Project and checks
      Project.owner_user_id == user_id and Project.deleted_at.is_(None).
    - Stable ordering: created_at DESC, id DESC.
    - Filters: status, trigger, pr_number, project_id.
    - Zero N+1 queries.
    """
    conditions: list[Any] = [
        Project.owner_user_id == user_id,
        Project.deleted_at.is_(None),
    ]

    if project_id is not None:
        conditions.append(Scan.project_id == project_id)

    if status is not None:
        if isinstance(status, (list, tuple, set)):
            status_vals = [s.value if hasattr(s, "value") else str(s) for s in status]
            conditions.append(Scan.status.in_(status_vals))
        else:
            status_val = status.value if hasattr(status, "value") else str(status)
            conditions.append(Scan.status == status_val)

    if trigger is not None:
        if isinstance(trigger, (list, tuple, set)):
            trigger_vals = [t.value if hasattr(t, "value") else str(t) for t in trigger]
            conditions.append(Scan.trigger.in_(trigger_vals))
        else:
            trigger_val = trigger.value if hasattr(trigger, "value") else str(trigger)
            conditions.append(Scan.trigger == trigger_val)

    if pr_number is not None:
        conditions.append(Scan.pr_number == pr_number)

    count_stmt = (
        select(sa.func.count(Scan.id))
        .select_from(Scan)
        .join(Project, Scan.project_id == Project.id)
        .where(*conditions)
    )
    total = session.scalar(count_stmt) or 0

    stmt = (
        select(Scan)
        .join(Project, Scan.project_id == Project.id)
        .where(*conditions)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .offset(offset)
        .limit(limit)
    )
    items = list(session.scalars(stmt).all())
    return items, total


def cancel_scan(
    session: Session,
    *,
    scan_id: uuid.UUID,
    user_id: uuid.UUID,
    auto_commit: bool = True,
) -> Scan:
    """Cancel a queued or running scan owned by `user_id` atomically.

    - Fails with ScanNotFoundError (404) if missing or owned by another user.
    - Fails with ScanCancellationConflictError (409) if scan is already terminal.
    - Marks queued jobs as failed so they are never claimed; running jobs are
      stopped asynchronously by JobHeartbeat observing scan.status == 'canceled'.
    """
    stmt = (
        select(Scan)
        .join(Project, Scan.project_id == Project.id)
        .where(
            Scan.id == scan_id,
            Project.owner_user_id == user_id,
            Project.deleted_at.is_(None),
        )
        .with_for_update()
    )
    scan = session.scalars(stmt).first()
    if scan is None:
        raise ScanNotFoundError(f"Scan with ID '{scan_id}' not found")

    if scan.status not in (ScanStatus.QUEUED.value, ScanStatus.RUNNING.value):
        raise ScanCancellationConflictError(
            f"Scan '{scan_id}' cannot be canceled in status '{scan.status}'"
        )

    now = utc_now()
    scan.status = ScanStatus.CANCELED.value
    scan.error_code = "SCAN_CANCELED"
    scan.error_message = "Scan canceled by user."
    if scan.finished_at is None:
        scan.finished_at = now

    session.execute(
        update(Job)
        .where(Job.scan_id == scan.id, Job.status == "queued")
        .values(
            status="failed",
            locked_by=None,
            locked_until=None,
            last_error="Scan canceled by user.",
            updated_at=now,
        )
    )

    session.flush()
    if auto_commit:
        session.commit()
        session.refresh(scan)

    return scan
