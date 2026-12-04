"""Pydantic schemas for authenticated tenant dashboard summary."""

from __future__ import annotations

import uuid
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
