"""PostgreSQL/SQLite-backed inbound HTTP rate limiting with explicit proxy trust."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

import sqlalchemy as sa
from fastapi import HTTPException, Request, status
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models.rate_limit import RateLimitBucket

logger = logging.getLogger("sentinel.rate_limit")

RateLimitCategory = Literal["auth", "session", "scan", "webhook", "api"]
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_CLEANUP_INTERVAL_SEC = 60.0
_CLEANUP_BATCH_SIZE = 500
_cleanup_lock = threading.Lock()
_last_cleanup_monotonic = 0.0


@dataclass(frozen=True)
class RateLimitPolicy:
    """Rate-limit policy for a route category."""

    category: RateLimitCategory
    limit: int
    window_sec: int


def get_rate_limit_policy(settings: Settings, category: RateLimitCategory) -> RateLimitPolicy:
    """Return configured rate-limit policy for the given route category."""
    mapping: dict[RateLimitCategory, tuple[int, int]] = {
        "auth": (settings.RATE_LIMIT_AUTH_LIMIT, settings.RATE_LIMIT_AUTH_WINDOW_SEC),
        "session": (settings.RATE_LIMIT_SESSION_LIMIT, settings.RATE_LIMIT_SESSION_WINDOW_SEC),
        "scan": (settings.RATE_LIMIT_SCAN_LIMIT, settings.RATE_LIMIT_SCAN_WINDOW_SEC),
        "webhook": (settings.RATE_LIMIT_WEBHOOK_LIMIT, settings.RATE_LIMIT_WEBHOOK_WINDOW_SEC),
        "api": (settings.RATE_LIMIT_API_LIMIT, settings.RATE_LIMIT_API_WINDOW_SEC),
    }
    limit, window_sec = mapping[category]
    return RateLimitPolicy(category=category, limit=limit, window_sec=window_sec)


def _is_trusted_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, nets: tuple[IPNetwork, ...]
) -> bool:
    return any(ip_obj in net for net in nets)


def resolve_client_identity(
    request: Request,
    trusted_proxies: tuple[IPNetwork, ...],
) -> str:
    """Resolve normalized client identity without trusting unverified X-Forwarded-For."""
    peer_raw = request.client.host.strip() if request.client and request.client.host else ""
    if not peer_raw:
        return "unknown"

    if peer_raw == "testclient":
        return "testclient"

    try:
        peer_ip = ipaddress.ip_address(peer_raw)
    except ValueError:
        return "unknown"

    if not trusted_proxies or not _is_trusted_ip(peer_ip, trusted_proxies):
        return str(peer_ip)

    xff_raw = request.headers.get("x-forwarded-for")
    if not xff_raw:
        return str(peer_ip)

    parts = [part.strip() for part in xff_raw.split(",") if part.strip()]
    for candidate_raw in reversed(parts):
        try:
            candidate_ip = ipaddress.ip_address(candidate_raw)
        except ValueError:
            return str(peer_ip)
        if not _is_trusted_ip(candidate_ip, trusted_proxies):
            return str(candidate_ip)

    return str(peer_ip)


def build_bucket_key(category: RateLimitCategory, scope: str, raw_identity: str) -> str:
    """Build a bounded, non-PII bucket key using a SHA-256 identity digest."""
    digest = hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()[:24]
    return f"{category}:{scope}:{digest}"


def _should_run_cleanup(now_monotonic: float) -> bool:
    global _last_cleanup_monotonic
    with _cleanup_lock:
        if now_monotonic - _last_cleanup_monotonic >= _CLEANUP_INTERVAL_SEC:
            _last_cleanup_monotonic = now_monotonic
            return True
        return False


def _execute_bucket_increment(
    conn: sa.Connection,
    *,
    bucket_key: str,
    window_start: int,
    expires_at: datetime,
    now_dt: datetime,
    run_cleanup: bool,
) -> int:
    dialect_name = conn.dialect.name
    if dialect_name == "postgresql":
        pg_stmt = (
            postgresql.insert(RateLimitBucket)
            .values(
                bucket_key=bucket_key,
                window_start=window_start,
                request_count=1,
                expires_at=expires_at,
            )
            .on_conflict_do_update(
                index_elements=["bucket_key", "window_start"],
                set_={
                    "request_count": RateLimitBucket.request_count + 1,
                    "expires_at": expires_at,
                },
            )
            .returning(RateLimitBucket.request_count)
        )
        count = int(conn.execute(pg_stmt).scalar_one())
    else:
        sqlite_stmt = (
            sqlite.insert(RateLimitBucket)
            .values(
                bucket_key=bucket_key,
                window_start=window_start,
                request_count=1,
                expires_at=expires_at,
            )
            .on_conflict_do_update(
                index_elements=["bucket_key", "window_start"],
                set_={
                    "request_count": RateLimitBucket.request_count + 1,
                    "expires_at": expires_at,
                },
            )
            .returning(RateLimitBucket.request_count)
        )
        count = int(conn.execute(sqlite_stmt).scalar_one())

    if run_cleanup:
        expired_subq = (
            sa.select(RateLimitBucket.bucket_key, RateLimitBucket.window_start)
            .where(RateLimitBucket.expires_at <= now_dt)
            .limit(_CLEANUP_BATCH_SIZE)
        )
        conn.execute(
            sa.delete(RateLimitBucket).where(
                sa.tuple_(RateLimitBucket.bucket_key, RateLimitBucket.window_start).in_(
                    expired_subq
                )
            )
        )

    return count


def enforce_rate_limit(
    *,
    request: Request,
    session: Session,
    settings: Settings,
    category: RateLimitCategory,
    scope: str = "ip",
    identity_override: str | None = None,
    now_epoch: int | None = None,
    force_cleanup: bool = False,
) -> None:
    """Enforce shared fixed-window rate limit, raising HTTP 429 with Retry-After."""
    if not settings.RATE_LIMIT_ENABLED:
        return

    policy = get_rate_limit_policy(settings, category)
    trusted_proxies = settings.get_trusted_proxy_networks()
    raw_identity = (
        identity_override
        if identity_override is not None
        else resolve_client_identity(request, trusted_proxies)
    )
    bucket_key = build_bucket_key(category, scope, raw_identity)

    current_epoch = int(time.time()) if now_epoch is None else int(now_epoch)
    window_start = (current_epoch // policy.window_sec) * policy.window_sec
    window_end = window_start + policy.window_sec
    retry_after = max(1, window_end - current_epoch)
    now_dt = datetime.fromtimestamp(current_epoch, tz=UTC)
    expires_at = datetime.fromtimestamp(window_end, tz=UTC)

    run_cleanup = force_cleanup or _should_run_cleanup(time.monotonic())
    bind = session.get_bind()

    if isinstance(bind, sa.Engine):
        with bind.begin() as conn:
            count = _execute_bucket_increment(
                conn,
                bucket_key=bucket_key,
                window_start=window_start,
                expires_at=expires_at,
                now_dt=now_dt,
                run_cleanup=run_cleanup,
            )
    else:
        with bind.begin_nested():
            count = _execute_bucket_increment(
                bind,
                bucket_key=bucket_key,
                window_start=window_start,
                expires_at=expires_at,
                now_dt=now_dt,
                run_cleanup=run_cleanup,
            )

    if count > policy.limit:
        logger.warning(
            "Rate limit exceeded category=%s scope=%s retry_after=%s",
            policy.category,
            scope,
            retry_after,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )
