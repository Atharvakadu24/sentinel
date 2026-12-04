"""API route for tenant-scoped security dashboard summary."""

from __future__ import annotations

from fastapi import APIRouter, status
from sqlalchemy import func, select

from app.api.deps import CurrentUser, DbSession
from app.db.models.finding import Finding, FindingStatusHistory
from app.db.models.project import Project
from app.db.models.scan import Scan, ScanFinding
from app.schemas.dashboard import (
    DashboardActivityItem,
    DashboardSummaryResponse,
    SeverityDistribution,
)
from app.schemas.scan import ScanListItem

router = APIRouter(tags=["dashboard"])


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

    return DashboardSummaryResponse(
        total_projects=int(total_projects),
        active_projects=int(active_projects),
        total_scans=int(total_scans),
        open_findings=int(open_findings),
        severity_counts=SeverityDistribution(**sev_map),
        recent_scans=[ScanListItem.from_orm_model(s) for s in recent_scan_rows],
        recent_activity=recent_activity,
    )
