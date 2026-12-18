"""Integration tests for Sentinel application layer workflows and security controls.

Covers:
- FastAPI middleware (X-Request-ID, CORS, safe global error handling)
- Cookie CSRF Origin / Sec-Fetch-Site protection
- Multi-session revocation (POST /logout-all)
- Scan cancellation (POST /scans/{id}/cancel) + queued job suppression
- Project pull request listing (GET /projects/{id}/pulls) & on-demand PR scan (POST /projects/{id}/scans/pr)
- Tenant isolation (404 on cross-user access)
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.models  # noqa: F401
from app.api.github import get_github_client
from app.core.config import get_settings
from app.db.base import Base, utc_now
from app.db.models import GitHubInstallation, Job, Project, Scan, User, UserSession
from app.db.session import get_db_session
from app.main import create_app
from app.services.github_client import GitHubAppClient, GitHubNotFoundError
from app.services.github_crypto import RSAPrivateKey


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


def _create_user_and_session(
    db_session: Session,
    *,
    github_user_id: int,
    login: str,
) -> tuple[User, str, UserSession]:
    user = User(github_user_id=github_user_id, github_login=login)
    db_session.add(user)
    db_session.flush()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).digest()
    now = utc_now()
    user_session = UserSession(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=now + timedelta(hours=1),
        created_at=now,
        last_used_at=now,
    )
    db_session.add(user_session)
    db_session.commit()
    db_session.refresh(user)
    db_session.refresh(user_session)
    return user, raw_token, user_session


@pytest.fixture
def client(session_factory: sessionmaker[Session]) -> Generator[TestClient, None, None]:
    app = create_app()

    def override_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session
            session.commit()

    app.dependency_overrides[get_db_session] = override_db
    with TestClient(app) as test_client:
        yield test_client


class TestAppMiddlewareAndErrors:
    def test_request_id_and_cors_headers(self, client: TestClient) -> None:
        resp = client.get(
            "/healthz",
            headers={
                "X-Request-ID": "req-abc-123",
                "Origin": "http://localhost:5173",
            },
        )
        assert resp.status_code == 200
        assert resp.headers["X-Request-ID"] == "req-abc-123"
        assert resp.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
        assert resp.headers.get("Access-Control-Allow-Credentials") == "true"

        # Untrusted origin receives no CORS allow-origin header
        bad_cors = client.get("/healthz", headers={"Origin": "https://evil.example"})
        assert bad_cors.status_code == 200
        assert "Access-Control-Allow-Origin" not in bad_cors.headers

        # Invalid X-Request-ID is replaced with a generated UUID
        bad_req_id = client.get("/healthz", headers={"X-Request-ID": "bad id\nwith\rspaces"})
        assert bad_req_id.headers["X-Request-ID"] != "bad id\nwith\rspaces"
        uuid.UUID(bad_req_id.headers["X-Request-ID"])

    def test_validation_error_envelope(self, client: TestClient, db_session: Session) -> None:
        _, token, _ = _create_user_and_session(db_session, github_user_id=1001, login="val-user")
        resp = client.post(
            "/api/v1/projects",
            headers={"Authorization": f"Bearer {token}"},
            json={"unexpected_field": 123},
        )
        assert resp.status_code == 422
        body = resp.json()
        assert body["error_code"] == "VALIDATION_ERROR"
        assert "request_id" in body
        assert resp.headers["X-Request-ID"] == body["request_id"]

    def test_unhandled_exception_returns_safe_500_without_traceback(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        app = create_app()

        @app.get("/_test/boom")
        def boom_route() -> dict[str, str]:
            raise RuntimeError("SECRET_DB_PASSWORD=supersecret")

        with TestClient(app, raise_server_exceptions=False) as test_client:
            resp = test_client.get("/_test/boom")

        assert resp.status_code == 500
        body = resp.json()
        assert body["error_code"] == "INTERNAL_ERROR"
        assert "request_id" in body
        assert "supersecret" not in resp.text
        assert "Traceback" not in resp.text


class TestCsrfAndSessionRevocation:
    def test_cookie_mutation_blocks_cross_origin_and_cross_site(
        self, client: TestClient, db_session: Session
    ) -> None:
        _, token, _ = _create_user_and_session(db_session, github_user_id=1002, login="csrf-user")

        client.cookies.set("sentinel_session", token)
        try:
            # Untrusted Origin rejected
            resp_bad_origin = client.post(
                "/api/v1/projects",
                headers={"Origin": "https://attacker.example"},
                json={"name": "evil-proj"},
            )
            assert resp_bad_origin.status_code == 403

            # Sec-Fetch-Site: cross-site rejected
            resp_cross_site = client.post(
                "/api/v1/projects",
                headers={"Sec-Fetch-Site": "cross-site"},
                json={"name": "evil-proj"},
            )
            assert resp_cross_site.status_code == 403

            # Missing Origin, Referer, and Sec-Fetch-Site rejected (fail-closed)
            resp_missing_headers = client.post(
                "/api/v1/projects",
                json={"name": "evil-proj"},
            )
            assert resp_missing_headers.status_code == 403

            # Sec-Fetch-Site: same-site without Origin/Referer rejected
            resp_same_site = client.post(
                "/api/v1/projects",
                headers={"Sec-Fetch-Site": "same-site"},
                json={"name": "evil-proj"},
            )
            assert resp_same_site.status_code == 403

            # Invalid/null Origin rejected
            resp_null_origin = client.post(
                "/api/v1/projects",
                headers={"Origin": "null"},
                json={"name": "evil-proj"},
            )
            assert resp_null_origin.status_code == 403

            # Sec-Fetch-Site: same-origin without Origin/Referer succeeds
            resp_same_origin = client.post(
                "/api/v1/projects",
                headers={"Sec-Fetch-Site": "same-origin"},
                json={"name": "same-origin-proj"},
            )
            assert resp_same_origin.status_code == 201

            # Allowed Referer succeeds
            resp_referer_ok = client.post(
                "/api/v1/projects",
                headers={"Referer": "http://localhost:5173/projects"},
                json={"name": "referer-proj"},
            )
            assert resp_referer_ok.status_code == 201

            # Allowed FRONTEND_ORIGIN succeeds
            resp_ok = client.post(
                "/api/v1/projects",
                headers={"Origin": "http://localhost:5173"},
                json={"name": "good-proj"},
            )
            assert resp_ok.status_code == 201
        finally:
            client.cookies.clear()

    def test_logout_all_revokes_all_sessions_for_current_user_only(
        self, client: TestClient, db_session: Session
    ) -> None:
        user, token1, _ = _create_user_and_session(
            db_session, github_user_id=1003, login="multi-sess-user"
        )
        raw_token2 = secrets.token_urlsafe(32)
        now = utc_now()
        sess2 = UserSession(
            user_id=user.id,
            token_hash=hashlib.sha256(raw_token2.encode("utf-8")).digest(),
            expires_at=now + timedelta(hours=1),
            created_at=now,
            last_used_at=now,
        )
        db_session.add(sess2)
        db_session.commit()

        _, other_token, _ = _create_user_and_session(
            db_session, github_user_id=1004, login="other-user"
        )

        resp = client.post(
            "/api/v1/logout-all",
            headers={"Authorization": f"Bearer {token1}"},
        )
        assert resp.status_code == 204

        # Both sessions of user are revoked
        assert (
            client.get("/api/v1/me", headers={"Authorization": f"Bearer {token1}"}).status_code
            == 401
        )
        assert (
            client.get("/api/v1/me", headers={"Authorization": f"Bearer {raw_token2}"}).status_code
            == 401
        )
        # Other user's session remains valid
        assert (
            client.get("/api/v1/me", headers={"Authorization": f"Bearer {other_token}"}).status_code
            == 200
        )


class TestScanCancellation:
    def test_cancel_queued_scan_marks_scan_canceled_and_prevents_job_execution(
        self, client: TestClient, db_session: Session
    ) -> None:
        user, token, _ = _create_user_and_session(
            db_session, github_user_id=1005, login="cancel-user"
        )
        _, other_token, _ = _create_user_and_session(
            db_session, github_user_id=1006, login="cancel-other"
        )
        project = Project(
            name="cancel-repo",
            owner_user_id=user.id,
            kind="manual",
            status="active",
        )
        db_session.add(project)
        db_session.flush()

        scan = Scan(
            project_id=project.id,
            trigger="manual",
            trigger_key=f"cancel-test-{uuid.uuid4()}",
            status="queued",
            report_status="not_applicable",
        )
        db_session.add(scan)
        db_session.flush()
        job = Job(
            scan_id=scan.id,
            type="scan",
            status="queued",
            attempts=0,
            max_attempts=3,
            payload={"files": [{"path": "a.py", "content": "x=1", "scanned": True}]},
        )
        db_session.add(job)
        db_session.commit()

        # Cross-tenant cancellation fails closed with 404
        cross_resp = client.post(
            f"/api/v1/scans/{scan.id}/cancel",
            headers={"Authorization": f"Bearer {other_token}"},
        )
        assert cross_resp.status_code == 404

        # Owner cancels queued scan -> 200 OK
        resp = client.post(
            f"/api/v1/scans/{scan.id}/cancel",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "canceled"
        assert data["error"]["code"] == "SCAN_CANCELED"

        db_session.refresh(job)
        assert job.status == "failed"

        # Canceling again in terminal state -> 409 Conflict
        again = client.post(
            f"/api/v1/scans/{scan.id}/cancel",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert again.status_code == 409


class TestPullRequestsAndOnDemandPRScan:
    def test_list_pulls_and_trigger_pr_scan_end_to_end(
        self, session_factory: sessionmaker[Session], db_session: Session
    ) -> None:
        user, token, _ = _create_user_and_session(db_session, github_user_id=1007, login="pr-owner")
        _, other_token, _ = _create_user_and_session(
            db_session, github_user_id=1008, login="pr-other"
        )
        inst = GitHubInstallation(
            installation_id=77701,
            owner_user_id=user.id,
            account_login="pr-owner",
            account_type="User",
            status="active",
        )
        db_session.add(inst)
        db_session.flush()

        gh_project = Project(
            name="gh-pr-repo",
            owner_user_id=user.id,
            kind="github",
            installation_id=inst.id,
            github_repo_id=88801,
            full_name="pr-owner/gh-pr-repo",
            default_branch="main",
            status="active",
        )
        manual_project = Project(
            name="manual-repo",
            owner_user_id=user.id,
            kind="manual",
            status="active",
        )
        db_session.add_all([gh_project, manual_project])
        db_session.commit()

        head_sha = "a" * 40

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/app/installations/77701/access_tokens":
                return httpx.Response(
                    201,
                    json={
                        "token": "ghs_test_inst_token",
                        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    },
                )
            if path == "/repos/pr-owner/gh-pr-repo/pulls":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "number": 42,
                            "title": "Fix SQL injection",
                            "state": "open",
                            "draft": False,
                            "html_url": "https://github.com/pr-owner/gh-pr-repo/pull/42",
                            "updated_at": "2026-12-01T12:00:00Z",
                            "head": {"sha": head_sha, "ref": "fix/sql"},
                            "base": {"ref": "main"},
                            "user": {"login": "pr-owner"},
                        }
                    ],
                )
            if path == "/repos/pr-owner/gh-pr-repo/pulls/42":
                return httpx.Response(
                    200,
                    json={
                        "number": 42,
                        "title": "Fix SQL injection",
                        "state": "open",
                        "draft": False,
                        "html_url": "https://github.com/pr-owner/gh-pr-repo/pull/42",
                        "updated_at": "2026-12-01T12:00:00Z",
                        "head": {"sha": head_sha, "ref": "fix/sql"},
                        "base": {"ref": "main"},
                        "user": {"login": "pr-owner"},
                    },
                )
            if path == "/repos/pr-owner/gh-pr-repo/pulls/999":
                return httpx.Response(404, json={"message": "Not Found"})
            raise AssertionError(f"Unexpected GitHub API call: {request.method} {path}")

        transport = httpx.MockTransport(handler)
        dummy_key = RSAPrivateKey(n=1, e=65537, d=1, p=1, q=1, dp=1, dq=1, qinv=1)
        fake_gh = GitHubAppClient(
            app_id=12345,
            private_key=dummy_key,
            transport=transport,
        )
        fake_gh._create_app_jwt = lambda: "fake.jwt.token"  # type: ignore[method-assign]

        app = create_app()

        def override_db() -> Generator[Session, None, None]:
            with session_factory() as session:
                yield session
                session.commit()

        app.dependency_overrides[get_db_session] = override_db
        app.dependency_overrides[get_github_client] = lambda: fake_gh

        try:
            with TestClient(app) as test_client:
                # 1. Cross-tenant access fails closed with 404
                assert (
                    test_client.get(
                        f"/api/v1/projects/{gh_project.id}/pulls",
                        headers={"Authorization": f"Bearer {other_token}"},
                    ).status_code
                    == 404
                )

                # 2. Manual project returns 409 Conflict
                assert (
                    test_client.get(
                        f"/api/v1/projects/{manual_project.id}/pulls",
                        headers={"Authorization": f"Bearer {token}"},
                    ).status_code
                    == 409
                )

                # 3. List PRs succeeds
                pulls_resp = test_client.get(
                    f"/api/v1/projects/{gh_project.id}/pulls",
                    headers={"Authorization": f"Bearer {token}"},
                )
                assert pulls_resp.status_code == 200
                pulls_body = pulls_resp.json()
                assert len(pulls_body["items"]) == 1
                assert pulls_body["items"][0]["number"] == 42
                assert pulls_body["items"][0]["head_sha"] == head_sha

                # 4. Trigger PR scan for nonexistent PR returns 404
                missing_pr_resp = test_client.post(
                    f"/api/v1/projects/{gh_project.id}/scans/pr",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"pr_number": 999, "run_ai": False},
                )
                assert missing_pr_resp.status_code == 404

                # 5. Trigger PR scan for PR #42 enqueues scan + job (202 Accepted)
                scan_resp = test_client.post(
                    f"/api/v1/projects/{gh_project.id}/scans/pr",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"pr_number": 42, "run_ai": False},
                )
                assert scan_resp.status_code == 202
                scan_body = scan_resp.json()
                assert scan_body["status"] == "queued"

                # Verify scan + job persisted
                scan_detail = test_client.get(
                    scan_body["status_url"],
                    headers={"Authorization": f"Bearer {token}"},
                )
                assert scan_detail.status_code == 200
                assert scan_detail.json()["trigger"] == "pull_request"
                assert scan_detail.json()["pr"]["number"] == 42
                assert scan_detail.json()["pr"]["head_sha"] == head_sha
        finally:
            fake_gh.close()


def test_github_not_found_error_import_used() -> None:
    assert GitHubNotFoundError is not None
