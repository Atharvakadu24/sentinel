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


def test_dashboard_historical_trends_deltas_and_validation(db_session: Session) -> None:
    """Verify zero-filled daily buckets, current vs previous windows, soft-delete, and days bounds."""
    session_factory = sessionmaker(bind=db_session.get_bind(), expire_on_commit=False)
    now = utc_now()
    today = now.date()

    user_a = User(github_user_id=71001, github_login="dash-a", display_name="Dash A")
    user_b = User(github_user_id=71002, github_login="dash-b", display_name="Dash B")
    user_empty = User(github_user_id=71003, github_login="dash-empty", display_name="Dash Empty")
    db_session.add_all([user_a, user_b, user_empty])
    db_session.flush()

    token_a = f"tok-{secrets.token_urlsafe(16)}"
    token_b = f"tok-{secrets.token_urlsafe(16)}"
    token_empty = f"tok-{secrets.token_urlsafe(16)}"
    for u, tok in ((user_a, token_a), (user_b, token_b), (user_empty, token_empty)):
        db_session.add(
            UserSession(
                user_id=u.id,
                token_hash=hashlib.sha256(tok.encode("utf-8")).digest(),
                expires_at=now + timedelta(hours=2),
            )
        )

    proj_a = Project(owner_user_id=user_a.id, kind="manual", name="a-repo", status="active")
    proj_a_deleted = Project(
        owner_user_id=user_a.id,
        kind="manual",
        name="a-deleted",
        status="active",
        deleted_at=now,
    )
    proj_b = Project(owner_user_id=user_b.id, kind="manual", name="b-repo", status="active")
    db_session.add_all([proj_a, proj_a_deleted, proj_b])
    db_session.flush()

    # Current 7d window (today - 2d and today):
    # - scan_cur_1 (succeeded, today - 2d): 2 observations (critical, medium)
    # - scan_cur_2 (partial, today): 1 observation (high)
    # - scan_failed (failed, today): ineligible, must NOT count in trends/deltas
    # - scan_deleted (succeeded, today, on soft-deleted project): must NOT count
    # - scan_foreign (succeeded, today, on user_b): must NOT leak to user_a
    scan_cur_1 = Scan(
        project_id=proj_a.id,
        trigger="manual",
        trigger_key=f"cur1-{uuid.uuid4()}",
        status="succeeded",
        created_at=now - timedelta(days=2),
    )
    scan_cur_2 = Scan(
        project_id=proj_a.id,
        trigger="manual",
        trigger_key=f"cur2-{uuid.uuid4()}",
        status="partial",
        created_at=now,
    )
    scan_failed = Scan(
        project_id=proj_a.id,
        trigger="manual",
        trigger_key=f"fail-{uuid.uuid4()}",
        status="failed",
        created_at=now,
    )
    scan_deleted = Scan(
        project_id=proj_a_deleted.id,
        trigger="manual",
        trigger_key=f"del-{uuid.uuid4()}",
        status="succeeded",
        created_at=now,
    )
    scan_foreign = Scan(
        project_id=proj_b.id,
        trigger="manual",
        trigger_key=f"for-{uuid.uuid4()}",
        status="succeeded",
        created_at=now,
    )
    # Previous 7d window (today - 10d): 1 scan, 1 observation (low)
    scan_prev = Scan(
        project_id=proj_a.id,
        trigger="manual",
        trigger_key=f"prev-{uuid.uuid4()}",
        status="succeeded",
        created_at=now - timedelta(days=10),
    )
    db_session.add_all([scan_cur_1, scan_cur_2, scan_failed, scan_deleted, scan_foreign, scan_prev])
    db_session.flush()

    f1 = Finding(
        project_id=proj_a.id,
        fingerprint=hashlib.sha256(b"dash-f1").hexdigest(),
        rule_id="r.crit",
        source="semgrep",
        category="injection",
        title="Crit finding",
        file_path="src/a.py",
        status="fixed",
        first_seen_scan_id=scan_cur_1.id,
        last_seen_scan_id=scan_cur_1.id,
    )
    f2 = Finding(
        project_id=proj_a.id,
        fingerprint=hashlib.sha256(b"dash-f2").hexdigest(),
        rule_id="r.med",
        source="semgrep",
        category="crypto",
        title="Med finding",
        file_path="src/b.py",
        status="open",
        first_seen_scan_id=scan_cur_1.id,
        last_seen_scan_id=scan_cur_2.id,
    )
    f_del = Finding(
        project_id=proj_a_deleted.id,
        fingerprint=hashlib.sha256(b"dash-del").hexdigest(),
        rule_id="r.del",
        source="semgrep",
        category="injection",
        title="Deleted proj finding",
        file_path="src/del.py",
        status="open",
        first_seen_scan_id=scan_deleted.id,
        last_seen_scan_id=scan_deleted.id,
    )
    db_session.add_all([f1, f2, f_del])
    db_session.flush()

    db_session.add_all(
        [
            ScanFinding(
                scan_id=scan_cur_1.id,
                finding_id=f1.id,
                severity="critical",
                confidence="high",
                verification_status="scanner_detected",
                start_line=1,
                end_line=1,
                snippet="eval(x)",
                description="Critical",
                remediation="Fix",
            ),
            ScanFinding(
                scan_id=scan_cur_1.id,
                finding_id=f2.id,
                severity="medium",
                confidence="medium",
                verification_status="scanner_detected",
                start_line=2,
                end_line=2,
                snippet="md5(x)",
                description="Medium",
                remediation="Fix",
            ),
            ScanFinding(
                scan_id=scan_cur_2.id,
                finding_id=f2.id,
                severity="high",
                confidence="high",
                verification_status="scanner_detected",
                start_line=2,
                end_line=2,
                snippet="md5(x)",
                description="High",
                remediation="Fix",
            ),
            ScanFinding(
                scan_id=scan_prev.id,
                finding_id=f2.id,
                severity="low",
                confidence="low",
                verification_status="scanner_detected",
                start_line=2,
                end_line=2,
                snippet="md5(x)",
                description="Low",
                remediation="Fix",
            ),
            ScanFinding(
                scan_id=scan_deleted.id,
                finding_id=f_del.id,
                severity="critical",
                confidence="high",
                verification_status="scanner_detected",
                start_line=1,
                end_line=1,
                snippet="exec(x)",
                description="Deleted",
                remediation="Fix",
            ),
            # Resolved transitions: 1 in current 7d, 1 in previous 7d, plus 1 reopen (not resolved)
            FindingStatusHistory(
                finding_id=f1.id,
                from_status="open",
                to_status="fixed",
                actor_type="user",
                actor_user_id=user_a.id,
                created_at=now - timedelta(days=1),
            ),
            FindingStatusHistory(
                finding_id=f2.id,
                from_status="open",
                to_status="dismissed",
                actor_type="user",
                actor_user_id=user_a.id,
                created_at=now - timedelta(days=9),
            ),
            FindingStatusHistory(
                finding_id=f2.id,
                from_status="dismissed",
                to_status="open",
                actor_type="system",
                created_at=now - timedelta(days=1),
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
        # 1. Validation bounds
        assert (
            client.get(
                "/api/v1/dashboard/summary?days=6",
                headers={"Authorization": f"Bearer {token_a}"},
            ).status_code
            == 422
        )
        assert (
            client.get(
                "/api/v1/dashboard/summary?days=91",
                headers={"Authorization": f"Bearer {token_a}"},
            ).status_code
            == 422
        )
        assert (
            client.get(
                "/api/v1/dashboard/summary?days=90",
                headers={"Authorization": f"Bearer {token_a}"},
            ).status_code
            == 200
        )

        # 2. 7-day window check
        resp = client.get(
            "/api/v1/dashboard/summary?days=7",
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert resp.status_code == 200
        data = resp.json()

        trends = data["trends"]
        assert len(trends) == 7
        assert trends[0]["date"] == (today - timedelta(days=6)).isoformat()
        assert trends[-1]["date"] == today.isoformat()

        by_date = {t["date"]: t for t in trends}
        assert by_date[(today - timedelta(days=2)).isoformat()] == {
            "date": (today - timedelta(days=2)).isoformat(),
            "scans": 1,
            "critical": 1,
            "high": 0,
            "medium": 1,
            "low": 0,
            "info": 0,
        }
        assert by_date[today.isoformat()] == {
            "date": today.isoformat(),
            "scans": 1,
            "critical": 0,
            "high": 1,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        # Zero-filled day check
        assert by_date[(today - timedelta(days=1)).isoformat()] == {
            "date": (today - timedelta(days=1)).isoformat(),
            "scans": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

        assert data["deltas"] == {
            "window_days": 7,
            "scans_current": 2,
            "scans_previous": 1,
            "findings_detected_current": 3,
            "findings_detected_previous": 1,
            "resolved_current": 1,
            "resolved_previous": 1,
        }

        # 3. Empty account check (default days=14)
        empty_resp = client.get(
            "/api/v1/dashboard/summary",
            headers={"Authorization": f"Bearer {token_empty}"},
        )
        assert empty_resp.status_code == 200
        empty_data = empty_resp.json()
        assert len(empty_data["trends"]) == 14
        assert all(
            t["scans"] == 0
            and t["critical"] == 0
            and t["high"] == 0
            and t["medium"] == 0
            and t["low"] == 0
            and t["info"] == 0
            for t in empty_data["trends"]
        )
        assert empty_data["deltas"] == {
            "window_days": 14,
            "scans_current": 0,
            "scans_previous": 0,
            "findings_detected_current": 0,
            "findings_detected_previous": 0,
            "resolved_current": 0,
            "resolved_previous": 0,
        }
