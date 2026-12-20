"""SQLAlchemy ORM model for PostgreSQL/SQLite-backed rate-limit buckets."""

from __future__ import annotations

from datetime import datetime

import sqlalchemy as sa
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class RateLimitBucket(Base):
    """Fixed-window inbound HTTP rate-limit counter shared across API workers."""

    __tablename__ = "rate_limit_buckets"
    __table_args__ = (sa.Index("ix_rate_limit_buckets_expires_at", "expires_at"),)

    bucket_key: Mapped[str] = mapped_column(sa.String(160), primary_key=True)
    window_start: Mapped[int] = mapped_column(sa.BigInteger, primary_key=True)
    request_count: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    expires_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True),
        nullable=False,
    )
