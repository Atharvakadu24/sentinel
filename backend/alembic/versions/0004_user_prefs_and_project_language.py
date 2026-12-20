"""Add users.preferences and projects.primary_language nullable columns.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-20

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004"
down_revision: str | Sequence[str] | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable primary_language to projects and preferences to users."""
    op.add_column("projects", sa.Column("primary_language", sa.Text(), nullable=True))
    op.add_column(
        "users",
        sa.Column(
            "preferences",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=True,
        ),
    )


def downgrade() -> None:
    """Drop users.preferences and projects.primary_language."""
    op.drop_column("users", "preferences")
    op.drop_column("projects", "primary_language")
