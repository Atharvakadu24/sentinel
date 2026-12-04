"""Full-stack end-to-end integration and tenant-isolation verification.

Exercises the complete user journey through real FastAPI routes, cookie sessions,
SQLAlchemy DB, JobWorker.run_once(), and live DockerScannerRunner containers:
1. GitHub OAuth login -> cookie session -> GET /me
2. GitHub App install -> callback -> list repos -> connect repo
3. Project listing, PR listing, and queued PR scan cancellation
4. Manual scan -> JobWorker.run_once() -> real Semgrep & Gitleaks containers
5. Findings retrieval, secret redaction, lifecycle triage, optimistic concurrency, audit history
6. Dashboard summary accuracy
7. Exhaustive cross-tenant negative authorization across all endpoints
8. Logout and session invalidation
"""

from __future__ import annotations

import hashlib
import secrets
import subprocess
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.models  # noqa: F401
from app.api.auth import get_github_oauth_client
from app.api.github import get_github_client
from app.core.config import get_settings
from app.db.base import Base, utc_now
from app.db.models import User, UserSession
from app.db.session import get_db_session
from app.main import create_app
from app.services.github_client import GitHubAppClient, GitHubOAuthClient
from app.services.github_crypto import RSAPrivateKey
from app.worker.container_runner import DockerScannerRunner
from app.worker.runner import JobWorker
from app.worker.scanner import DefaultScannerEngine
from tests.test_github_client import _encode_rsa_pkcs1_pem, _generate_rsa_keypair

REPO_ROOT = Path(__file__).resolve().parents[2]


def _docker_scanner_ready() -> bool:
    return DockerScannerRunner().check_available(cwd=REPO_ROOT)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not _docker_scanner_ready(),
        reason="Docker daemon or sentinel-scanner:local image not available",
    ),
]


def _list_orphan_sentinel_containers() -> list[str]:
    proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=sentinel-scan-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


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


def _create_user_token(session: Session, *, github_user_id: int, login: str) -> str:
    user = User(github_user_id=github_user_id, github_login=login)
    session.add(user)
    session.flush()
    raw_token = secrets.token_urlsafe(32)
    now = utc_now()
    session.add(
        UserSession(
            user_id=user.id,
            token_hash=hashlib.sha256(raw_token.encode("utf-8")).digest(),
            expires_at=now + timedelta(hours=1),
            created_at=now,
            last_used_at=now,
        )
    )
    session.commit()
    return raw_token


def test_complete_fullstack_user_journey_and_tenant_isolation(
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ephemeral_key = _generate_rsa_keypair(2048)
    monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
    monkeypatch.setenv("FINGERPRINT_KEY", "0123456789abcdef" * 4)
    monkeypatch.setenv("GITHUB_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "test-client-secret-value-123456")
    monkeypatch.setenv("GITHUB_APP_ID", "54321")
    monkeypatch.setenv("GITHUB_APP_SLUG", "sentinel-test-app")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", _encode_rsa_pkcs1_pem(ephemeral_key))
    get_settings.cache_clear()

    head_sha = "b" * 40
    installation_id = 91001
    repo_id = 81001

    def oauth_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login/oauth/access_token":
            return httpx.Response(
                200,
                json={"access_token": "ghu_test_oauth_token", "token_type": "bearer"},
            )
        if request.url.path == "/user":
            return httpx.Response(
                200,
                json={
                    "id": 31001,
                    "login": "e2e-owner",
                    "name": "E2E Owner",
                    "avatar_url": "https://avatars.githubusercontent.com/u/31001",
                },
            )
        raise AssertionError(f"Unexpected OAuth call: {request.method} {request.url}")

    def app_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"/app/installations/{installation_id}":
            return httpx.Response(
                200,
                json={
                    "id": installation_id,
                    "account": {"login": "e2e-owner", "type": "User", "id": 31001},
                    "permissions": {"pull_requests": "write", "contents": "read"},
                    "repository_selection": "selected",
                },
            )
        if path == f"/app/installations/{installation_id}/access_tokens":
            return httpx.Response(
                201,
                json={
                    "token": "ghs_test_inst_token",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        if path == "/installation/repositories":
            return httpx.Response(
                200,
                json={
                    "total_count": 1,
                    "repositories": [
                        {
                            "id": repo_id,
                            "name": "secure-app",
                            "full_name": "e2e-owner/secure-app",
                            "default_branch": "main",
                            "private": True,
                            "archived": False,
                            "html_url": "https://github.com/e2e-owner/secure-app",
                        }
                    ],
                },
            )
        if path == "/repos/e2e-owner/secure-app/pulls":
            return httpx.Response(
                200,
                json=[
                    {
                        "number": 7,
                        "title": "Add auth middleware",
                        "state": "open",
                        "draft": False,
                        "html_url": "https://github.com/e2e-owner/secure-app/pull/7",
                        "updated_at": "2026-12-03T12:00:00Z",
                        "head": {"sha": head_sha, "ref": "feat/auth"},
                        "base": {"ref": "main"},
                        "user": {"login": "e2e-owner"},
                    }
                ],
            )
        if path == "/repos/e2e-owner/secure-app/pulls/7":
            return httpx.Response(
                200,
                json={
                    "number": 7,
                    "title": "Add auth middleware",
                    "state": "open",
                    "draft": False,
                    "html_url": "https://github.com/e2e-owner/secure-app/pull/7",
                    "updated_at": "2026-12-03T12:00:00Z",
                    "head": {"sha": head_sha, "ref": "feat/auth"},
                    "base": {"ref": "main"},
                    "user": {"login": "e2e-owner"},
                },
            )
        raise AssertionError(f"Unexpected GitHub App call: {request.method} {request.url}")

    oauth_client = GitHubOAuthClient(
        client_id="test-client-id",
        client_secret="test-client-secret-value-123456",
        transport=httpx.MockTransport(oauth_handler),
        sleep_fn=lambda _s: None,
    )
    dummy_key = RSAPrivateKey(n=1, e=65537, d=1, p=1, q=1, dp=1, dq=1, qinv=1)
    gh_client = GitHubAppClient(
        app_id=54321,
        private_key=dummy_key,
        transport=httpx.MockTransport(app_handler),
        sleep_fn=lambda _s: None,
    )
    gh_client._create_app_jwt = lambda: "fake.app.jwt"  # type: ignore[method-assign]

    app = create_app()

    def override_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session
            session.commit()

    app.dependency_overrides[get_db_session] = override_db
    app.dependency_overrides[get_github_oauth_client] = lambda: oauth_client
    app.dependency_overrides[get_github_client] = lambda: gh_client

    with session_factory() as seed_sess:
        tenant_b_token = _create_user_token(seed_sess, github_user_id=32002, login="tenant-b")

    workspace_dir = tmp_path / "workspaces"
    workspace_dir.mkdir()
    synthetic_token = "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"

    try:
        with TestClient(app) as client:
            # 1. Authenticate via GitHub OAuth -> HttpOnly cookie session
            login_init = client.get("/api/v1/auth/github/login")
            assert login_init.status_code == 200
            auth_url = login_init.json()["authorize_url"]
            oauth_state = parse_qs(urlparse(auth_url).query)["state"][0]

            cb = client.get(
                "/api/v1/auth/github/callback",
                params={"state": oauth_state, "code": "oauth-code-123"},
            )
            assert cb.status_code == 200
            assert cb.json()["user"]["github_login"] == "e2e-owner"
            assert "sentinel_session" in client.cookies

            # Session restoration via cookie
            me_resp = client.get("/api/v1/me")
            assert me_resp.status_code == 200
            assert me_resp.json()["github_login"] == "e2e-owner"

            # 2. Connect GitHub App installation & repository
            inst_init = client.get("/api/v1/integrations/github/install")
            assert inst_init.status_code == 200
            inst_state = parse_qs(urlparse(inst_init.json()["install_url"]).query)["state"][0]

            inst_cb = client.get(
                "/api/v1/integrations/github/callback",
                params={
                    "state": inst_state,
                    "installation_id": installation_id,
                    "setup_action": "install",
                },
            )
            assert inst_cb.status_code == 200

            repos_resp = client.get(
                f"/api/v1/integrations/github/installations/{installation_id}/repositories"
            )
            assert repos_resp.status_code == 200
            assert repos_resp.json()["items"][0]["full_name"] == "e2e-owner/secure-app"

            connect_resp = client.post(
                f"/api/v1/integrations/github/installations/{installation_id}/repositories/connect",
                headers={"Origin": "http://localhost:5173"},
                json={"github_repo_id": repo_id},
            )
            assert connect_resp.status_code == 201
            project_id = connect_resp.json()["id"]

            # 3. View pull requests, enqueue PR scan, and cancel it
            pulls_resp = client.get(f"/api/v1/projects/{project_id}/pulls")
            assert pulls_resp.status_code == 200
            assert pulls_resp.json()["items"][0]["number"] == 7

            pr_scan_resp = client.post(
                f"/api/v1/projects/{project_id}/scans/pr",
                headers={"Origin": "http://localhost:5173"},
                json={"pr_number": 7, "run_ai": False},
            )
            assert pr_scan_resp.status_code == 202
            pr_scan_id = pr_scan_resp.json()["id"]

            cancel_resp = client.post(
                f"/api/v1/scans/{pr_scan_id}/cancel",
                headers={"Origin": "http://localhost:5173"},
            )
            assert cancel_resp.status_code == 200
            assert cancel_resp.json()["status"] == "canceled"

            # 4. Submit manual scan and execute via JobWorker.run_once() + real Docker containers
            manual_resp = client.post(
                f"/api/v1/projects/{project_id}/scans/manual",
                headers={"Origin": "http://localhost:5173"},
                json={
                    "run_ai": False,
                    "files": [
                        {
                            "path": "app/vuln.py",
                            "content": (
                                "import hashlib\n"
                                "def run(x: str) -> object:\n"
                                "    h = hashlib.md5(x.encode()).hexdigest()\n"
                                "    return eval(x), h\n"
                            ),
                        },
                        {
                            "path": "app/secrets.py",
                            "content": f'TOKEN = "{synthetic_token}"\n',
                        },
                        {
                            "path": "app/safe.py",
                            "content": "import yaml\ndef ok(s: str) -> object:\n    return yaml.safe_load(s)\n",
                        },
                    ],
                },
            )
            assert manual_resp.status_code == 202
            manual_scan_id = manual_resp.json()["id"]

            worker = JobWorker(
                session_factory=session_factory,
                worker_id="fullstack-e2e-worker",
                scanner=DefaultScannerEngine(workspace_base_dir=workspace_dir),
            )
            processed = worker.run_once()
            assert processed is True

            # 5. Retrieve scan details and findings; verify zero secret leakage
            scan_detail = client.get(f"/api/v1/scans/{manual_scan_id}")
            assert scan_detail.status_code == 200
            assert scan_detail.json()["status"] == "succeeded"
            assert scan_detail.json()["counts"]["findings"] == 3

            scan_findings = client.get(f"/api/v1/scans/{manual_scan_id}/findings")
            assert scan_findings.status_code == 200
            assert scan_findings.json()["total"] == 3
            assert synthetic_token not in scan_findings.text

            proj_findings = client.get(
                f"/api/v1/projects/{project_id}/findings",
                params={"status": "open"},
            )
            assert proj_findings.status_code == 200
            assert proj_findings.json()["total"] == 3
            finding_id = proj_findings.json()["items"][0]["id"]

            # 6. Finding lifecycle transition + optimistic concurrency + audit history
            triage_resp = client.patch(
                f"/api/v1/findings/{finding_id}/status",
                headers={"Origin": "http://localhost:5173"},
                json={
                    "status": "accepted",
                    "expected_status": "open",
                    "reason": "Accepted in isolated test",
                },
            )
            assert triage_resp.status_code == 200
            assert triage_resp.json()["status"] == "accepted"

            stale_resp = client.patch(
                f"/api/v1/findings/{finding_id}/status",
                headers={"Origin": "http://localhost:5173"},
                json={
                    "status": "dismissed",
                    "expected_status": "open",
                    "reason": "Stale expected status",
                },
            )
            assert stale_resp.status_code == 409

            history_resp = client.get(f"/api/v1/findings/{finding_id}/history")
            assert history_resp.status_code == 200
            assert history_resp.json()["total"] == 1
            assert history_resp.json()["items"][0]["to_status"] == "accepted"

            # 7. Dashboard summary accuracy
            dash_resp = client.get("/api/v1/dashboard/summary")
            assert dash_resp.status_code == 200
            dash = dash_resp.json()
            assert dash["total_projects"] == 1
            assert dash["total_scans"] == 2
            assert dash["open_findings"] == 2
            assert len(dash["recent_activity"]) == 1

            # 8. Exhaustive cross-tenant negative authorization checks (Tenant B in clean client)
            b_headers = {"Authorization": f"Bearer {tenant_b_token}"}
            with TestClient(app) as tenant_b_client:
                assert (
                    tenant_b_client.get(
                        f"/api/v1/projects/{project_id}", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.patch(
                        f"/api/v1/projects/{project_id}",
                        headers=b_headers,
                        json={"name": "hijack"},
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.delete(
                        f"/api/v1/projects/{project_id}", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/projects/{project_id}/pulls", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/projects/{project_id}/scans", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.post(
                        f"/api/v1/projects/{project_id}/scans/pr",
                        headers=b_headers,
                        json={"pr_number": 7, "run_ai": False},
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/scans/{manual_scan_id}", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/scans/{manual_scan_id}/findings", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.post(
                        f"/api/v1/scans/{manual_scan_id}/cancel", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/projects/{project_id}/findings", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/findings/{finding_id}", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.patch(
                        f"/api/v1/findings/{finding_id}/status",
                        headers=b_headers,
                        json={
                            "status": "dismissed",
                            "expected_status": "accepted",
                            "reason": "hack",
                        },
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/findings/{finding_id}/history", headers=b_headers
                    ).status_code
                    == 404
                )
                assert (
                    tenant_b_client.get(
                        f"/api/v1/integrations/github/installations/{installation_id}/repositories",
                        headers=b_headers,
                    ).status_code
                    == 404
                )
                b_dash = tenant_b_client.get("/api/v1/dashboard/summary", headers=b_headers).json()
                assert b_dash["total_projects"] == 0
                assert b_dash["open_findings"] == 0

            # 9. Logout invalidates session cookie
            logout_resp = client.post(
                "/api/v1/logout",
                headers={"Origin": "http://localhost:5173"},
            )
            assert logout_resp.status_code == 204
            assert client.get("/api/v1/me").status_code == 401

        assert _list_orphan_sentinel_containers() == []
        assert list(workspace_dir.iterdir()) == []
    finally:
        oauth_client.close()
        gh_client.close()
