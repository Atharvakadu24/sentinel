"""Pydantic schemas for authenticated tenant dashboard summary."""

from __future__ import annotations

import uuid
from datetime import date as dt_date
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.scan import ScanListItem


class SeverityDistribution(BaseModel):
    """Counts of open findings grouped by latest observed severity."""

    model_config = ConfigDict(extra="forbid")

    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)
    info: int = Field(default=0, ge=0)


class DashboardTrendPoint(BaseModel):
    """Daily completed-scan and observed-finding counts for one UTC calendar day."""

    model_config = ConfigDict(extra="forbid")

    date: dt_date
    scans: int = Field(default=0, ge=0)
    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)
    info: int = Field(default=0, ge=0)


class DashboardDeltas(BaseModel):
    """Comparison counts between the current N-day window and the preceding N-day window."""

    model_config = ConfigDict(extra="forbid")

    window_days: int = Field(..., ge=7, le=90)
    scans_current: int = Field(default=0, ge=0)
    scans_previous: int = Field(default=0, ge=0)
    findings_detected_current: int = Field(default=0, ge=0)
    findings_detected_previous: int = Field(default=0, ge=0)
    resolved_current: int = Field(default=0, ge=0)
    resolved_previous: int = Field(default=0, ge=0)


class DashboardActivityItem(BaseModel):
    """Recent finding status transition activity item."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    finding_id: uuid.UUID
    project_id: uuid.UUID
    finding_title: str
    file_path: str
    from_status: str
    to_status: str
    actor_type: str
    reason: str | None = None
    created_at: datetime


class DashboardSummaryResponse(BaseModel):
    """Tenant-scoped security dashboard summary."""

    model_config = ConfigDict(extra="forbid")

    total_projects: int = Field(..., ge=0)
    active_projects: int = Field(..., ge=0)
    total_scans: int = Field(..., ge=0)
    open_findings: int = Field(..., ge=0)
    severity_counts: SeverityDistribution
    recent_scans: list[ScanListItem]
    recent_activity: list[DashboardActivityItem]
    trends: list[DashboardTrendPoint]
    deltas: DashboardDeltas
