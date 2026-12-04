"""Tests for tenant-scoped dashboard summary API and evaluation harness CLI."""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from collections.abc import Generator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.models  # noqa: F401
from app.core.config import get_settings
from app.db.base import Base, utc_now
from app.db.models import (
    Finding,
    FindingStatusHistory,
    Project,
    Scan,
    ScanFinding,
    User,
    UserSession,
)
from app.db.session import get_db_session
from app.eval.__main__ import main as eval_cli_main
from app.main import create_app


@pytest.fixture(autouse=True)
def reset_settings_cache() -> Generator[None, None, None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def test_engine() -> Engine:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    return engine


@pytest.fixture
def session_factory(test_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=test_engine, expire_on_commit=False)


@pytest.fixture
def db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    with session_factory() as session:
        yield session


def _create_user_and_token(
    db_session: Session, *, github_user_id: int, login: str
) -> tuple[User, str]:
    user = User(github_user_id=github_user_id, github_login=login)
    db_session.add(user)
    db_session.flush()
    raw_token = secrets.token_urlsafe(32)
    now = utc_now()
    db_session.add(
        UserSession(
            user_id=user.id,
            token_hash=hashlib.sha256(raw_token.encode("utf-8")).digest(),
            expires_at=now + timedelta(hours=1),
            created_at=now,
            last_used_at=now,
        )
    )
    db_session.commit()
    db_session.refresh(user)
    return user, raw_token


def test_dashboard_summary_tenant_isolated_and_accurate(
    session_factory: sessionmaker[Session], db_session: Session
) -> None:
    user1, token1 = _create_user_and_token(db_session, github_user_id=2001, login="dash-user-1")
    user2, token2 = _create_user_and_token(db_session, github_user_id=2002, login="dash-user-2")

    p1 = Project(name="p1", owner_user_id=user1.id, kind="manual", status="active")
    p2 = Project(name="p2", owner_user_id=user2.id, kind="manual", status="active")
    db_session.add_all([p1, p2])
    db_session.flush()

    s1 = Scan(
        project_id=p1.id,
        trigger="manual",
        trigger_key=f"dash-{uuid.uuid4()}",
        status="succeeded",
        report_status="not_applicable",
    )
    s2 = Scan(
        project_id=p2.id,
        trigger="manual",
        trigger_key=f"dash-{uuid.uuid4()}",
        status="succeeded",
        report_status="not_applicable",
    )
    db_session.add_all([s1, s2])
    db_session.flush()

    f1 = Finding(
        project_id=p1.id,
        fingerprint="a" * 64,
        rule_id="sentinel.python.injection.eval-exec",
        source="semgrep",
        category="injection",
        title="Unsafe eval",
        file_path="app/main.py",
        status="open",
        first_seen_scan_id=s1.id,
        last_seen_scan_id=s1.id,
    )
    f2 = Finding(
        project_id=p2.id,
        fingerprint="b" * 64,
        rule_id="sentinel.python.crypto.weak-hash",
        source="semgrep",
        category="crypto",
        title="Weak hash",
        file_path="app/hash.py",
        status="open",
        first_seen_scan_id=s2.id,
        last_seen_scan_id=s2.id,
    )
    db_session.add_all([f1, f2])
    db_session.flush()

    db_session.add_all(
        [
            ScanFinding(
                scan_id=s1.id,
                finding_id=f1.id,
                severity="high",
                confidence="high",
                verification_status="scanner_detected",
                start_line=1,
                end_line=1,
                snippet="eval(x)",
                description="Unsafe eval",
                remediation="Avoid eval",
            ),
            ScanFinding(
                scan_id=s2.id,
                finding_id=f2.id,
                severity="critical",
                confidence="high",
                verification_status="scanner_detected",
                start_line=1,
                end_line=1,
                snippet="md5(x)",
                description="Weak hash",
                remediation="Use sha256",
            ),
            FindingStatusHistory(
                finding_id=f1.id,
                from_status="open",
                to_status="accepted",
                actor_type="user",
                actor_user_id=user1.id,
                reason="Test activity entry",
            ),
        ]
    )
    db_session.commit()

    app = create_app()

    def override_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db_session] = override_db
    with TestClient(app) as client:
        resp1 = client.get(
            "/api/v1/dashboard/summary",
            headers={"Authorization": f"Bearer {token1}"},
        )
        assert resp1.status_code == 200
        body1 = resp1.json()
        assert body1["total_projects"] == 1
        assert body1["active_projects"] == 1
        assert body1["total_scans"] == 1
        assert body1["open_findings"] == 1
        assert body1["severity_counts"] == {
            "critical": 0,
            "high": 1,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        assert len(body1["recent_scans"]) == 1
        assert body1["recent_scans"][0]["id"] == str(s1.id)
        assert len(body1["recent_activity"]) == 1
        assert body1["recent_activity"][0]["finding_id"] == str(f1.id)

        resp2 = client.get(
            "/api/v1/dashboard/summary",
            headers={"Authorization": f"Bearer {token2}"},
        )
        assert resp2.status_code == 200
        body2 = resp2.json()
        assert body2["severity_counts"]["critical"] == 1
        assert body2["severity_counts"]["high"] == 0
        assert body2["recent_activity"] == []


def test_eval_cli_grounding_only_reproducible(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_file = tmp_path / "eval_report.json"
    exit_code = eval_cli_main(["--mode", "grounding-only", "--json", "--output", str(out_file)])
    assert exit_code == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert out_file.is_file()
    assert parsed == json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["mode"] == "grounding-only"
    assert parsed["ai_claims_total"] == 6
    assert parsed["ai_claims_valid"] == 4
    assert parsed["ai_claims_rejected"] == 2
    assert parsed["ai_claim_validity_rate"] == 0.6667
    assert parsed["ai_schema_failures"] == 1
    assert parsed["ai_rejection_reasons"] == {
        "line_range_out_of_bounds": 1,
        "ungrounded": 1,
    }
