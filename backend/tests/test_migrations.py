"""Unit tests for Alembic offline and disposable test migration infrastructure."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

import alembic.autogenerate as autogen
import sqlalchemy as sa
from alembic.config import Config
from alembic.migration import MigrationContext

from alembic import command
from app.db.base import Base


def _get_alembic_config() -> Config:
    backend_dir = Path(__file__).resolve().parent.parent
    ini_path = backend_dir / "alembic.ini"
    assert ini_path.is_file(), f"alembic.ini not found at {ini_path}"

    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    return cfg


def test_offline_migration_sql_generation() -> None:
    """Verify Alembic offline migration generates valid PostgreSQL DDL for all 11 tables."""
    cfg = _get_alembic_config()

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        command.upgrade(cfg, "head", sql=True)

    generated_sql = buffer.getvalue()
    assert len(generated_sql) > 0

    expected_tables = [
        "CREATE TABLE users",
        "CREATE TABLE user_sessions",
        "CREATE TABLE github_installations",
        "CREATE TABLE projects",
        "CREATE TABLE scans",
        "CREATE TABLE jobs",
        "CREATE TABLE findings",
        "CREATE TABLE scan_findings",
        "CREATE TABLE finding_status_history",
        "CREATE TABLE webhook_events",
        "CREATE TABLE ai_reviews",
        "CREATE TABLE github_install_states",
        "CREATE TABLE auth_login_states",
        "CREATE TABLE rate_limit_buckets",
    ]

    for expected in expected_tables:
        assert expected in generated_sql, f"Expected '{expected}' in generated SQL"


def test_offline_downgrade_sql_generation() -> None:
    """Verify Alembic offline downgrade generates valid DROP TABLE statements in dependency order."""
    cfg = _get_alembic_config()

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        command.downgrade(cfg, "head:base", sql=True)

    generated_sql = buffer.getvalue()
    assert len(generated_sql) > 0

    expected_drops = [
        "DROP TABLE auth_login_states;",
        "DROP TABLE github_install_states;",
        "DROP TABLE ai_reviews;",
        "DROP TABLE webhook_events;",
        "DROP TABLE finding_status_history;",
        "DROP TABLE scan_findings;",
        "DROP TABLE findings;",
        "DROP TABLE jobs;",
        "DROP TABLE scans;",
        "DROP TABLE projects;",
        "DROP TABLE github_installations;",
        "DROP TABLE user_sessions;",
        "DROP TABLE users;",
    ]

    for expected in expected_drops:
        assert expected in generated_sql, f"Expected '{expected}' in downgrade SQL"

    # Verify reverse dependency ordering (dependents dropped before dependencies)
    scans_drop_idx = generated_sql.index("DROP TABLE scans;")
    projects_drop_idx = generated_sql.index("DROP TABLE projects;")
    findings_drop_idx = generated_sql.index("DROP TABLE findings;")
    scan_findings_drop_idx = generated_sql.index("DROP TABLE scan_findings;")

    assert scan_findings_drop_idx < scans_drop_idx
    assert scan_findings_drop_idx < findings_drop_idx
    assert scans_drop_idx < projects_drop_idx
    assert findings_drop_idx < projects_drop_idx


def test_disposable_infrastructure_migration_lifecycle() -> None:
    """Test full upgrade, autogenerate drift check, and downgrade against disposable SQLite."""
    cfg = _get_alembic_config()
    engine = sa.create_engine("sqlite:///:memory:")

    @sa.event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    with engine.connect() as conn:
        cfg.attributes["connection"] = conn

        # 1. Upgrade to head
        command.upgrade(cfg, "head")

        inspector = sa.inspect(conn)
        tables = set(inspector.get_table_names())
        expected_tables = {
            "users",
            "user_sessions",
            "github_installations",
            "projects",
            "scans",
            "jobs",
            "findings",
            "scan_findings",
            "finding_status_history",
            "webhook_events",
            "ai_reviews",
            "github_install_states",
            "auth_login_states",
            "rate_limit_buckets",
            "alembic_version",
        }
        assert expected_tables.issubset(tables)

        # 2. Check schema drift between Base.metadata and migrated schema
        mc = MigrationContext.configure(conn)
        diff = autogen.compare_metadata(mc, Base.metadata)
        assert diff == [], f"Detected unexpected schema drift between migration and Base: {diff}"

        # 3. Downgrade to base
        command.downgrade(cfg, "base")

        inspector_after = sa.inspect(conn)
        remaining = set(inspector_after.get_table_names()) - {"alembic_version"}
        assert len(remaining) == 0, f"Tables still remaining after downgrade: {remaining}"


def test_injected_connection_is_used_without_network() -> None:
    """Verify that when config.attributes['connection'] is provided, no network/engine creation occurs."""
    cfg = _get_alembic_config()
    # Set an intentionally unreachable URL to prove it is NOT contacted when connection is injected
    cfg.set_main_option("sqlalchemy.url", "postgresql://unreachable-host:9999/dummy")
    engine = sa.create_engine("sqlite:///:memory:")

    with engine.connect() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")
        inspector = sa.inspect(conn)
        assert "scans" in inspector.get_table_names()
        command.downgrade(cfg, "base")


def test_drift_detection_identifies_deliberate_schema_mismatch() -> None:
    """Demonstrate that autogen.compare_metadata meaningfully detects discrepancies."""
    cfg = _get_alembic_config()
    engine = sa.create_engine("sqlite:///:memory:")

    with engine.connect() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")

        mc = MigrationContext.configure(conn)
        assert autogen.compare_metadata(mc, Base.metadata) == []

        # Create a clone of Base.metadata with an unmigrated table
        mismatched_metadata = sa.MetaData()
        for table in Base.metadata.tables.values():
            table.to_metadata(mismatched_metadata)
        sa.Table(
            "unmigrated_audit_log",
            mismatched_metadata,
            sa.Column("id", sa.Integer, primary_key=True),
        )

        diff = autogen.compare_metadata(mc, mismatched_metadata)
        assert len(diff) > 0, "compare_metadata failed to detect unmigrated table mismatch!"
        assert any(d[0] == "add_table" and d[1].name == "unmigrated_audit_log" for d in diff)


def test_upgrade_from_0003_to_0004_and_downgrade_cycle() -> None:
    """Verify upgrading from 0003 -> 0004 adds nullable columns and downgrade/re-upgrade works."""
    cfg = _get_alembic_config()
    engine = sa.create_engine("sqlite:///:memory:")

    with engine.connect() as conn:
        cfg.attributes["connection"] = conn

        command.upgrade(cfg, "0003")
        insp_0003 = sa.inspect(conn)
        assert "primary_language" not in {c["name"] for c in insp_0003.get_columns("projects")}
        assert "preferences" not in {c["name"] for c in insp_0003.get_columns("users")}

        command.upgrade(cfg, "head")
        insp_0004 = sa.inspect(conn)
        proj_cols = {c["name"]: c for c in insp_0004.get_columns("projects")}
        user_cols = {c["name"]: c for c in insp_0004.get_columns("users")}
        assert "primary_language" in proj_cols
        assert proj_cols["primary_language"]["nullable"] is True
        assert "preferences" in user_cols
        assert user_cols["preferences"]["nullable"] is True

        mc = MigrationContext.configure(conn)
        assert autogen.compare_metadata(mc, Base.metadata) == []

        command.downgrade(cfg, "0003")
        insp_down = sa.inspect(conn)
        assert "primary_language" not in {c["name"] for c in insp_down.get_columns("projects")}
        assert "preferences" not in {c["name"] for c in insp_down.get_columns("users")}

        command.upgrade(cfg, "0004")
        insp_reup = sa.inspect(conn)
        assert "primary_language" in {c["name"] for c in insp_reup.get_columns("projects")}
        assert "preferences" in {c["name"] for c in insp_reup.get_columns("users")}


def test_upgrade_from_0004_to_0005_and_downgrade_cycle() -> None:
    """Verify upgrading from 0004 -> 0005 creates rate_limit_buckets and downgrade/re-upgrade works."""
    cfg = _get_alembic_config()
    engine = sa.create_engine("sqlite:///:memory:")

    with engine.connect() as conn:
        cfg.attributes["connection"] = conn

        command.upgrade(cfg, "0004")
        insp_0004 = sa.inspect(conn)
        assert "rate_limit_buckets" not in set(insp_0004.get_table_names())

        command.upgrade(cfg, "0005")
        insp_0005 = sa.inspect(conn)
        assert "rate_limit_buckets" in set(insp_0005.get_table_names())
        idx_names = {idx["name"] for idx in insp_0005.get_indexes("rate_limit_buckets")}
        assert "ix_rate_limit_buckets_expires_at" in idx_names

        mc = MigrationContext.configure(conn)
        assert autogen.compare_metadata(mc, Base.metadata) == []

        command.downgrade(cfg, "0004")
        insp_down = sa.inspect(conn)
        assert "rate_limit_buckets" not in set(insp_down.get_table_names())

        command.upgrade(cfg, "0005")
        insp_reup = sa.inspect(conn)
        assert "rate_limit_buckets" in set(insp_reup.get_table_names())
