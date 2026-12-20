"""API route for tenant-scoped security dashboard summary."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select

from app.api.deps import CurrentUser, DbSession, require_user_rate_limit
from app.db.base import utc_now
from app.db.models.finding import Finding, FindingStatusHistory
from app.db.models.project import Project
from app.db.models.scan import Scan, ScanFinding
from app.schemas.dashboard import (
    DashboardActivityItem,
    DashboardDeltas,
    DashboardSummaryResponse,
    DashboardTrendPoint,
    SeverityDistribution,
)
from app.schemas.scan import ScanListItem

router = APIRouter(tags=["dashboard"], dependencies=[Depends(require_user_rate_limit("api"))])

_ELIGIBLE_SCAN_STATUSES = ("succeeded", "partial")
_RESOLVED_TO_STATUSES = ("fixed", "accepted", "dismissed", "false_positive")


def _utc_day_expr(session: DbSession, col: Any) -> Any:
    """Return a SQL expression bucketing a timezone-aware timestamp to a UTC date."""
    bind = session.get_bind()
    dialect_name = getattr(bind.dialect, "name", "") if bind is not None else ""
    if dialect_name == "postgresql":
        return func.date(func.timezone("UTC", col))
    return func.date(col)


def _coerce_date(value: Any) -> date:
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    return date.fromisoformat(str(value))


@router.get(
    "/dashboard/summary",
    response_model=DashboardSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get dashboard summary",
    description="Retrieve tenant-scoped repository, scan, open finding, severity distribution, and recent security activity metrics.",
)
def get_dashboard_summary_endpoint(
    session: DbSession,
    user: CurrentUser,
    days: Annotated[
        int,
        Query(
            ge=7,
            le=90,
            description="Number of UTC calendar days in the trend and delta windows (7 to 90).",
        ),
    ] = 14,
) -> DashboardSummaryResponse:
    """Compute real-time tenant-scoped dashboard summary from PostgreSQL/SQLite."""
    total_projects = (
        session.scalar(
            select(func.count(Project.id)).where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
            )
        )
        or 0
    )
    active_projects = (
        session.scalar(
            select(func.count(Project.id)).where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
                Project.status == "active",
            )
        )
        or 0
    )
    total_scans = (
        session.scalar(
            select(func.count(Scan.id))
            .select_from(Scan)
            .join(Project, Scan.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
            )
        )
        or 0
    )
    open_findings = (
        session.scalar(
            select(func.count(Finding.id))
            .select_from(Finding)
            .join(Project, Finding.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
                Finding.status == "open",
            )
        )
        or 0
    )

    sev_rows = session.execute(
        select(ScanFinding.severity, func.count(Finding.id))
        .select_from(Finding)
        .join(Project, Finding.project_id == Project.id)
        .join(
            ScanFinding,
            (ScanFinding.finding_id == Finding.id)
            & (ScanFinding.scan_id == Finding.last_seen_scan_id),
        )
        .where(
            Project.owner_user_id == user.id,
            Project.deleted_at.is_(None),
            Finding.status == "open",
        )
        .group_by(ScanFinding.severity)
    ).all()

    sev_map: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for sev, count in sev_rows:
        if sev in sev_map:
            sev_map[sev] = int(count)

    recent_scan_rows = list(
        session.scalars(
            select(Scan)
            .join(Project, Scan.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
            )
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(8)
        ).all()
    )

    activity_rows = session.execute(
        select(FindingStatusHistory, Finding.project_id, Finding.title, Finding.file_path)
        .join(Finding, FindingStatusHistory.finding_id == Finding.id)
        .join(Project, Finding.project_id == Project.id)
        .where(
            Project.owner_user_id == user.id,
            Project.deleted_at.is_(None),
        )
        .order_by(FindingStatusHistory.created_at.desc(), FindingStatusHistory.id.desc())
        .limit(8)
    ).all()

    recent_activity = [
        DashboardActivityItem(
            id=hist.id,
            finding_id=hist.finding_id,
            project_id=proj_id,
            finding_title=title,
            file_path=file_path,
            from_status=hist.from_status,
            to_status=hist.to_status,
            actor_type=hist.actor_type,
            reason=hist.reason,
            created_at=hist.created_at,
        )
        for hist, proj_id, title, file_path in activity_rows
    ]

    # Bounded UTC windows for historical trends and current-vs-previous deltas
    now_utc = utc_now()
    today_utc = now_utc.date()
    window_start_date = today_utc - timedelta(days=days - 1)
    current_start = datetime.combine(window_start_date, time.min, tzinfo=UTC)
    previous_start = current_start - timedelta(days=days)

    day_expr = _utc_day_expr(session, Scan.created_at)

    # 1. Daily eligible scan counts (queried separately from ScanFinding to avoid join multiplication)
    daily_scan_rows = session.execute(
        select(day_expr.label("scan_day"), func.count(Scan.id))
        .select_from(Scan)
        .join(Project, Scan.project_id == Project.id)
        .where(
            Project.owner_user_id == user.id,
            Project.deleted_at.is_(None),
            Scan.status.in_(_ELIGIBLE_SCAN_STATUSES),
            Scan.created_at >= current_start,
        )
        .group_by(day_expr)
    ).all()

    # 2. Daily observed ScanFinding counts grouped by UTC scan day and severity
    daily_finding_rows = session.execute(
        select(day_expr.label("scan_day"), ScanFinding.severity, func.count(ScanFinding.id))
        .select_from(ScanFinding)
        .join(Scan, ScanFinding.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .where(
            Project.owner_user_id == user.id,
            Project.deleted_at.is_(None),
            Scan.status.in_(_ELIGIBLE_SCAN_STATUSES),
            Scan.created_at >= current_start,
        )
        .group_by(day_expr, ScanFinding.severity)
    ).all()

    buckets: dict[date, dict[str, int]] = {}
    for i in range(days):
        d = window_start_date + timedelta(days=i)
        buckets[d] = {
            "scans": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

    scans_current = 0
    for raw_day, scan_count in daily_scan_rows:
        d = _coerce_date(raw_day)
        cnt = int(scan_count)
        scans_current += cnt
        if d in buckets:
            buckets[d]["scans"] = cnt

    findings_detected_current = 0
    for raw_day, sev, finding_count in daily_finding_rows:
        d = _coerce_date(raw_day)
        cnt = int(finding_count)
        findings_detected_current += cnt
        if d in buckets and sev in buckets[d]:
            buckets[d][sev] += cnt

    trends = [DashboardTrendPoint(date=d, **buckets[d]) for d in sorted(buckets.keys())]

    # 3. Previous equal-length window counts for deltas
    scans_previous = (
        session.scalar(
            select(func.count(Scan.id))
            .select_from(Scan)
            .join(Project, Scan.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
                Scan.status.in_(_ELIGIBLE_SCAN_STATUSES),
                Scan.created_at >= previous_start,
                Scan.created_at < current_start,
            )
        )
        or 0
    )

    findings_detected_previous = (
        session.scalar(
            select(func.count(ScanFinding.id))
            .select_from(ScanFinding)
            .join(Scan, ScanFinding.scan_id == Scan.id)
            .join(Project, Scan.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
                Scan.status.in_(_ELIGIBLE_SCAN_STATUSES),
                Scan.created_at >= previous_start,
                Scan.created_at < current_start,
            )
        )
        or 0
    )

    # 4. Resolved/triaged transitions from finding_status_history in current vs previous windows
    resolved_current = (
        session.scalar(
            select(func.count(FindingStatusHistory.id))
            .select_from(FindingStatusHistory)
            .join(Finding, FindingStatusHistory.finding_id == Finding.id)
            .join(Project, Finding.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
                FindingStatusHistory.to_status.in_(_RESOLVED_TO_STATUSES),
                FindingStatusHistory.from_status != FindingStatusHistory.to_status,
                FindingStatusHistory.created_at >= current_start,
            )
        )
        or 0
    )

    resolved_previous = (
        session.scalar(
            select(func.count(FindingStatusHistory.id))
            .select_from(FindingStatusHistory)
            .join(Finding, FindingStatusHistory.finding_id == Finding.id)
            .join(Project, Finding.project_id == Project.id)
            .where(
                Project.owner_user_id == user.id,
                Project.deleted_at.is_(None),
                FindingStatusHistory.to_status.in_(_RESOLVED_TO_STATUSES),
                FindingStatusHistory.from_status != FindingStatusHistory.to_status,
                FindingStatusHistory.created_at >= previous_start,
                FindingStatusHistory.created_at < current_start,
            )
        )
        or 0
    )

    deltas = DashboardDeltas(
        window_days=days,
        scans_current=int(scans_current),
        scans_previous=int(scans_previous),
        findings_detected_current=int(findings_detected_current),
        findings_detected_previous=int(findings_detected_previous),
        resolved_current=int(resolved_current),
        resolved_previous=int(resolved_previous),
    )

    return DashboardSummaryResponse(
        total_projects=int(total_projects),
        active_projects=int(active_projects),
        total_scans=int(total_scans),
        open_findings=int(open_findings),
        severity_counts=SeverityDistribution(**sev_map),
        recent_scans=[ScanListItem.from_orm_model(s) for s in recent_scan_rows],
        recent_activity=recent_activity,
        trends=trends,
        deltas=deltas,
    )
