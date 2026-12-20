"""Tests for PostgreSQL/SQLite-backed inbound HTTP rate limiting and proxy trust."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import Request

from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.models.project import Project
from app.db.models.rate_limit import RateLimitBucket
from app.db.models.user import User, UserSession
from app.db.session import get_db_session
from app.main import create_app
from app.services.rate_limit_service import (
    enforce_rate_limit,
    resolve_client_identity,
)


def _make_session_factory(tmp_path: Path) -> tuple[sa.Engine, sessionmaker[Session]]:
    db_path = tmp_path / "rate_limit_test.db"
    engine = sa.create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _make_request(
    *,
    peer_host: str | None = "198.51.100.10",
    headers: dict[str, str] | None = None,
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/projects",
        "headers": raw_headers,
        "client": (peer_host, 12345) if peer_host is not None else None,
    }
    return Request(scope)


class TestRateLimitConfiguration:
    """Configuration validation for limits, windows, and trusted proxy CIDRs."""

    def test_rejects_invalid_trusted_proxy_cidr(self) -> None:
        with pytest.raises(ValueError, match="RATE_LIMIT_TRUSTED_PROXY_CIDRS"):
            Settings(RATE_LIMIT_TRUSTED_PROXY_CIDRS="not-a-cidr")

    def test_rejects_non_positive_limit_or_window(self) -> None:
        with pytest.raises(ValueError, match="RATE_LIMIT_AUTH_LIMIT"):
            Settings(RATE_LIMIT_AUTH_LIMIT=0)
        with pytest.raises(ValueError, match="RATE_LIMIT_SCAN_WINDOW_SEC"):
            Settings(RATE_LIMIT_SCAN_WINDOW_SEC=0)


class TestClientIdentityAndProxyTrust:
    """Explicit reverse-proxy trust and X-Forwarded-For spoofing defense."""

    def test_untrusted_peer_cannot_spoof_x_forwarded_for(self) -> None:
        settings = Settings(RATE_LIMIT_TRUSTED_PROXY_CIDRS="")
        req = _make_request(
            peer_host="198.51.100.25",
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        assert (
            resolve_client_identity(req, settings.get_trusted_proxy_networks()) == "198.51.100.25"
        )

    def test_trusted_proxy_walks_xff_right_to_left(self) -> None:
        settings = Settings(RATE_LIMIT_TRUSTED_PROXY_CIDRS="127.0.0.1/32,10.0.0.0/8")
        req = _make_request(
            peer_host="10.1.2.3",
            headers={"X-Forwarded-For": "198.51.100.5, 203.0.113.42, 10.9.8.7"},
        )
        assert resolve_client_identity(req, settings.get_trusted_proxy_networks()) == "203.0.113.42"

    def test_malformed_xff_falls_back_to_peer_ip(self) -> None:
        settings = Settings(RATE_LIMIT_TRUSTED_PROXY_CIDRS="10.0.0.0/8")
        req = _make_request(
            peer_host="10.1.2.3",
            headers={"X-Forwarded-For": "not-an-ip, 10.0.0.5"},
        )
        assert resolve_client_identity(req, settings.get_trusted_proxy_networks()) == "10.1.2.3"

    def test_missing_or_invalid_peer_falls_back_safely(self) -> None:
        assert resolve_client_identity(_make_request(peer_host=None), ()) == "unknown"
        assert resolve_client_identity(_make_request(peer_host="bad host!"), ()) == "unknown"


class TestRateLimitWindowAndConcurrency:
    """Fixed-window expiry, pruning, disable toggle, and concurrent increments."""

    def test_window_expiry_and_pruning(self, tmp_path: Path) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        settings = Settings(RATE_LIMIT_AUTH_LIMIT=2, RATE_LIMIT_AUTH_WINDOW_SEC=60)
        req = _make_request(peer_host="198.51.100.1")

        try:
            with session_factory() as session:
                enforce_rate_limit(
                    request=req,
                    session=session,
                    settings=settings,
                    category="auth",
                    now_epoch=1_700_000_000,
                )
                enforce_rate_limit(
                    request=req,
                    session=session,
                    settings=settings,
                    category="auth",
                    now_epoch=1_700_000_010,
                )
                with pytest.raises(Exception) as exc_info:
                    enforce_rate_limit(
                        request=req,
                        session=session,
                        settings=settings,
                        category="auth",
                        now_epoch=1_700_000_020,
                    )
                assert exc_info.value.status_code == 429  # type: ignore[attr-defined]
                assert "Retry-After" in exc_info.value.headers  # type: ignore[attr-defined]

                # Next window resets counter cleanly and force_cleanup prunes expired row
                enforce_rate_limit(
                    request=req,
                    session=session,
                    settings=settings,
                    category="auth",
                    now_epoch=1_700_000_060,
                    force_cleanup=True,
                )
                remaining = session.scalars(sa.select(RateLimitBucket)).all()
                assert len(remaining) == 1
                assert remaining[0].window_start == (1_700_000_060 // 60) * 60
        finally:
            engine.dispose()

    def test_db_error_fails_closed(self, tmp_path: Path) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        settings = Settings(RATE_LIMIT_AUTH_LIMIT=5, RATE_LIMIT_AUTH_WINDOW_SEC=60)
        req = _make_request(peer_host="198.51.100.3")

        try:
            with session_factory() as session:
                session.execute(sa.text("DROP TABLE rate_limit_buckets"))
                session.commit()
                with pytest.raises(SQLAlchemyError):
                    enforce_rate_limit(
                        request=req,
                        session=session,
                        settings=settings,
                        category="auth",
                    )
        finally:
            engine.dispose()

    def test_disabled_rate_limit_allows_requests(self, tmp_path: Path) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        settings = Settings(RATE_LIMIT_ENABLED=False, RATE_LIMIT_AUTH_LIMIT=1)
        req = _make_request(peer_host="198.51.100.2")

        try:
            with session_factory() as session:
                for _ in range(5):
                    enforce_rate_limit(
                        request=req,
                        session=session,
                        settings=settings,
                        category="auth",
                    )
        finally:
            engine.dispose()

    def test_concurrent_requests_enforce_exact_limit(self, tmp_path: Path) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        settings = Settings(RATE_LIMIT_AUTH_LIMIT=5, RATE_LIMIT_AUTH_WINDOW_SEC=60)
        req = _make_request(peer_host="198.51.100.77")

        def _hit(_idx: int) -> int:
            with session_factory() as session:
                try:
                    enforce_rate_limit(
                        request=req,
                        session=session,
                        settings=settings,
                        category="auth",
                        now_epoch=1_700_000_100,
                    )
                    return 200
                except HTTPException as exc:
                    return exc.status_code

        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                statuses = list(pool.map(_hit, range(8)))
            assert statuses.count(200) == 5
            assert statuses.count(429) == 3
        finally:
            engine.dispose()


class TestRateLimitEndpoints:
    """Route-level policies, health exemption, bypass resistance, and safe logging."""

    def test_auth_rate_limit_xff_bypass_blocked_and_health_exempt(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        test_settings = Settings(
            RATE_LIMIT_ENABLED=True,
            RATE_LIMIT_TRUSTED_PROXY_CIDRS="",
            RATE_LIMIT_AUTH_LIMIT=2,
            RATE_LIMIT_AUTH_WINDOW_SEC=60,
            GITHUB_CLIENT_ID="test-client-id",
            GITHUB_CLIENT_SECRET="test-client-secret-placeholder-value",
        )
        app = create_app()

        def _override_db():
            with session_factory() as session:
                try:
                    yield session
                    session.commit()
                except Exception:
                    session.rollback()
                    raise

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_settings] = lambda: test_settings

        try:
            with (
                TestClient(app) as client,
                caplog.at_level(logging.WARNING, logger="sentinel.rate_limit"),
            ):
                assert (
                    client.get(
                        "/api/v1/auth/github/login", headers={"X-Forwarded-For": "1.1.1.1"}
                    ).status_code
                    == 200
                )
                assert (
                    client.get(
                        "/api/v1/auth/github/login", headers={"X-Forwarded-For": "2.2.2.2"}
                    ).status_code
                    == 200
                )
                blocked = client.get(
                    "/api/v1/auth/github/login", headers={"X-Forwarded-For": "3.3.3.3"}
                )
                assert blocked.status_code == 429
                assert int(blocked.headers["Retry-After"]) >= 1
                assert "X-Request-ID" in blocked.headers
                assert "1.1.1.1" not in blocked.text
                assert "testclient" not in caplog.text

                # Health and readiness probes remain exempt
                for _ in range(5):
                    assert client.get("/healthz").status_code == 200
                    assert client.get("/readyz").status_code == 200
        finally:
            engine.dispose()

    def test_scan_limit_scoped_per_authenticated_user(self, tmp_path: Path) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        test_settings = Settings(
            RATE_LIMIT_ENABLED=True,
            RATE_LIMIT_SCAN_LIMIT=1,
            RATE_LIMIT_SCAN_WINDOW_SEC=60,
            RATE_LIMIT_API_LIMIT=50,
        )

        with session_factory() as seed:
            u1 = User(github_user_id=101, github_login="alice")
            u2 = User(github_user_id=102, github_login="bob")
            seed.add_all([u1, u2])
            seed.flush()
            p1 = Project(owner_user_id=u1.id, kind="manual", name="p1", default_branch="main")
            p2 = Project(owner_user_id=u2.id, kind="manual", name="p2", default_branch="main")
            seed.add_all([p1, p2])
            seed.flush()

            tok1 = "tok-user-one"
            tok2 = "tok-user-two"
            now = datetime.now(UTC)
            seed.add_all(
                [
                    UserSession(
                        user_id=u1.id,
                        token_hash=hashlib.sha256(tok1.encode()).digest(),
                        expires_at=now + timedelta(hours=1),
                    ),
                    UserSession(
                        user_id=u2.id,
                        token_hash=hashlib.sha256(tok2.encode()).digest(),
                        expires_at=now + timedelta(hours=1),
                    ),
                ]
            )
            seed.commit()
            p1_id, p2_id = p1.id, p2.id

        app = create_app()

        def _override_db():
            with session_factory() as session:
                try:
                    yield session
                    session.commit()
                except Exception:
                    session.rollback()
                    raise

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_settings] = lambda: test_settings

        payload = {"files": [{"path": "app.py", "content": "print('hi')\n"}]}
        try:
            with TestClient(app) as client:
                r1 = client.post(
                    f"/api/v1/projects/{p1_id}/scans/manual",
                    json=payload,
                    headers={"Authorization": f"Bearer {tok1}"},
                )
                assert r1.status_code == 202
                r1_second = client.post(
                    f"/api/v1/projects/{p1_id}/scans/manual",
                    json=payload,
                    headers={"Authorization": f"Bearer {tok1}"},
                )
                assert r1_second.status_code == 429
                assert int(r1_second.headers["Retry-After"]) >= 1

                # Second user has an independent bucket
                r2 = client.post(
                    f"/api/v1/projects/{p2_id}/scans/manual",
                    json=payload,
                    headers={"Authorization": f"Bearer {tok2}"},
                )
                assert r2.status_code == 202

            # Verify no double-limiting: only scan buckets exist, zero api buckets
            with session_factory() as check:
                keys = list(check.scalars(sa.select(RateLimitBucket.bucket_key)).all())
                assert all(k.startswith("scan:user:") for k in keys)
                assert not any(k.startswith("api:") for k in keys)
        finally:
            engine.dispose()

    def test_trusted_proxy_endpoint_honors_xff(self, tmp_path: Path) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        test_settings = Settings(
            RATE_LIMIT_ENABLED=True,
            RATE_LIMIT_TRUSTED_PROXY_CIDRS="10.0.0.0/8",
            RATE_LIMIT_AUTH_LIMIT=1,
            RATE_LIMIT_AUTH_WINDOW_SEC=60,
            GITHUB_CLIENT_ID="test-client-id",
            GITHUB_CLIENT_SECRET="test-client-secret-placeholder-value",
        )
        app = create_app()

        def _override_db():
            with session_factory() as session:
                try:
                    yield session
                    session.commit()
                except Exception:
                    session.rollback()
                    raise

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_settings] = lambda: test_settings

        async def _trusted_proxy_asgi(scope, receive, send):  # type: ignore[no-untyped-def]
            if scope["type"] == "http":
                scope = dict(scope)
                scope["client"] = ("10.1.2.3", 54321)
            await app(scope, receive, send)

        try:
            with TestClient(_trusted_proxy_asgi) as client:  # type: ignore[arg-type]
                assert (
                    client.get(
                        "/api/v1/auth/github/login",
                        headers={"X-Forwarded-For": "198.51.100.10"},
                    ).status_code
                    == 200
                )
                assert (
                    client.get(
                        "/api/v1/auth/github/login",
                        headers={"X-Forwarded-For": "198.51.100.10"},
                    ).status_code
                    == 429
                )
                # Different client IP behind trusted proxy has an independent bucket
                assert (
                    client.get(
                        "/api/v1/auth/github/login",
                        headers={"X-Forwarded-For": "198.51.100.11"},
                    ).status_code
                    == 200
                )
        finally:
            engine.dispose()

    def test_webhook_rate_limit_runs_after_hmac_and_scopes_by_installation(
        self, tmp_path: Path
    ) -> None:
        engine, session_factory = _make_session_factory(tmp_path)
        secret = "webhook-test-secret-placeholder-32chars"
        test_settings = Settings(
            RATE_LIMIT_ENABLED=True,
            RATE_LIMIT_WEBHOOK_LIMIT=2,
            RATE_LIMIT_WEBHOOK_WINDOW_SEC=60,
            GITHUB_WEBHOOK_SECRET=secret,
        )
        app = create_app()

        def _override_db():
            with session_factory() as session:
                try:
                    yield session
                    session.commit()
                except Exception:
                    session.rollback()
                    raise

        app.dependency_overrides[get_db_session] = _override_db
        app.dependency_overrides[get_settings] = lambda: test_settings

        def _signed_headers(raw_body: bytes, delivery_id: str) -> dict[str, str]:
            sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
            return {
                "Content-Type": "application/json",
                "X-Hub-Signature-256": sig,
                "X-GitHub-Event": "ping",
                "X-GitHub-Delivery": delivery_id,
            }

        try:
            with TestClient(app) as client:
                # Invalid signatures fail 401 and must NOT consume DB rate-limit buckets
                for i in range(4):
                    assert (
                        client.post(
                            "/api/v1/webhooks/github",
                            json={"installation": {"id": 9001}},
                            headers={"X-GitHub-Delivery": f"bad-{i}"},
                        ).status_code
                        == 401
                    )
                with session_factory() as check:
                    assert (
                        check.scalar(sa.select(sa.func.count()).select_from(RateLimitBucket)) == 0
                    )

                body_9001 = json.dumps({"installation": {"id": 9001}}).encode("utf-8")
                assert (
                    client.post(
                        "/api/v1/webhooks/github",
                        content=body_9001,
                        headers=_signed_headers(body_9001, "deliv-1"),
                    ).status_code
                    == 200
                )
                assert (
                    client.post(
                        "/api/v1/webhooks/github",
                        content=body_9001,
                        headers=_signed_headers(body_9001, "deliv-2"),
                    ).status_code
                    == 200
                )
                r3 = client.post(
                    "/api/v1/webhooks/github",
                    content=body_9001,
                    headers=_signed_headers(body_9001, "deliv-3"),
                )
                assert r3.status_code == 429
                assert int(r3.headers["Retry-After"]) >= 1

                # Different verified installation has an independent bucket
                body_9002 = json.dumps({"installation": {"id": 9002}}).encode("utf-8")
                assert (
                    client.post(
                        "/api/v1/webhooks/github",
                        content=body_9002,
                        headers=_signed_headers(body_9002, "deliv-4"),
                    ).status_code
                    == 200
                )
        finally:
            engine.dispose()
