"""Common FastAPI dependencies for authentication, database session, and tenant authorization.

Implements Blueprint Section 8.1, Section 9, and Threat Mitigation T4 (Tenant Isolation).
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from typing import Annotated
from urllib.parse import urlparse

from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.base import utc_now
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.db.models.user import User, UserSession
from app.db.session import get_db_session
from app.services.rate_limit_service import RateLimitCategory, enforce_rate_limit

DbSession = Annotated[Session, Depends(get_db_session)]
AppSettings = Annotated[Settings, Depends(get_settings)]


_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _extract_origin(raw_url: str | None) -> str | None:
    """Extract normalized scheme://netloc origin from a URL or Origin header."""
    if not raw_url:
        return None
    cleaned = raw_url.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _verify_cookie_csrf_origin(request: Request, settings: Settings) -> None:
    """Enforce CSRF origin checks on cookie-authenticated mutating requests."""
    if request.method.upper() not in _MUTATING_METHODS:
        return

    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site state-changing request blocked by CSRF protection",
        )

    allowed_origins: set[str] = set()
    frontend_origin = _extract_origin(settings.FRONTEND_ORIGIN)
    if frontend_origin is not None:
        allowed_origins.add(frontend_origin)

    host_header = request.headers.get("host")
    if host_header:
        self_origin = _extract_origin(f"{request.url.scheme}://{host_header}")
        if self_origin is not None:
            allowed_origins.add(self_origin)

    origin_header = request.headers.get("origin")
    if origin_header is not None:
        normalized_origin = _extract_origin(origin_header)
        if normalized_origin is None or normalized_origin not in allowed_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Request Origin is not permitted for cookie-authenticated mutation",
            )
        return

    referer_header = request.headers.get("referer")
    if referer_header is not None:
        normalized_referer = _extract_origin(referer_header)
        if normalized_referer is None or normalized_referer not in allowed_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Request Referer is not permitted for cookie-authenticated mutation",
            )
        return

    if sec_fetch_site == "same-origin":
        return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Missing Origin, Referer, or same-origin Sec-Fetch-Site header for cookie-authenticated mutation",
    )


def get_current_session(
    request: Request,
    session: DbSession,
    settings: AppSettings,
    sentinel_session: Annotated[str | None, Cookie()] = None,
    authorization: Annotated[str | None, Header()] = None,
) -> UserSession:
    """Resolve authenticated UserSession from session cookie or Bearer token.

    Blueprint Section 4 & Section 12 (Threat T17):
    - Server-side user session verified by SHA-256 token digest.
    - Fails closed with 401 Unauthorized if missing, expired, revoked, or user is soft-deleted.
    - Enforces CSRF origin checks when authenticating mutating requests via cookie.
    """
    token: str | None = None
    using_cookie_auth = False

    if sentinel_session:
        token = sentinel_session
        using_cookie_auth = True
    elif authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()

    if using_cookie_auth:
        _verify_cookie_csrf_origin(request, settings)

    if token:
        token_hash = hashlib.sha256(token.encode("utf-8")).digest()
        now = utc_now()
        stmt = (
            select(UserSession)
            .join(User, UserSession.user_id == User.id)
            .where(
                UserSession.token_hash == token_hash,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
                User.deleted_at.is_(None),
            )
        )
        user_session = session.scalars(stmt).first()
        if (
            user_session is not None
            and user_session.user is not None
            and user_session.user.deleted_at is None
        ):
            user_session.last_used_at = now
            return user_session

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
    )


CurrentSession = Annotated[UserSession, Depends(get_current_session)]


def get_current_user(
    current_session: CurrentSession,
) -> User:
    """Resolve authenticated User from active UserSession."""
    return current_session.user


CurrentUser = Annotated[User, Depends(get_current_user)]


def verify_project_access(
    project_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> Project:
    """Verify that project exists and belongs to the authenticated user.

    Threat Mitigation T4 (Tenant Isolation):
    Fails closed with 404 Not Found if project does not exist or belongs
    to another tenant (preventing resource enumeration).
    """
    stmt = select(Project).where(
        Project.id == project_id,
        Project.deleted_at.is_(None),
    )
    project = session.scalars(stmt).first()
    if project is None or project.owner_user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID '{project_id}' not found",
        )
    return project


def verify_finding_access(
    finding_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> Finding:
    """Verify that finding exists and its project belongs to the authenticated user.

    Threat Mitigation T4 (Tenant Isolation):
    Fails closed with 404 Not Found if finding does not exist or its project
    belongs to another tenant (preventing resource enumeration).
    """
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' not found",
        )

    stmt = select(Project).where(
        Project.id == finding.project_id,
        Project.deleted_at.is_(None),
    )
    project = session.scalars(stmt).first()
    if project is None or project.owner_user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' not found",
        )

    return finding


def verify_scan_access(
    scan_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> Scan:
    """Verify that scan exists and its project belongs to the authenticated user.

    Threat Mitigation T4 (Tenant Isolation):
    Fails closed with 404 Not Found if scan does not exist or its project
    belongs to another tenant (preventing resource enumeration).
    """
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found",
        )

    stmt = select(Project).where(
        Project.id == scan.project_id,
        Project.deleted_at.is_(None),
    )
    project = session.scalars(stmt).first()
    if project is None or project.owner_user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found",
        )

    return scan


def require_ip_rate_limit(category: RateLimitCategory) -> Callable[..., None]:
    """Build a FastAPI dependency enforcing IP-keyed rate limiting for a category."""

    def _dependency(
        request: Request,
        session: DbSession,
        settings: AppSettings,
    ) -> None:
        enforce_rate_limit(
            request=request,
            session=session,
            settings=settings,
            category=category,
            scope="ip",
        )

    return _dependency


def require_user_rate_limit(category: RateLimitCategory) -> Callable[..., None]:
    """Build a FastAPI dependency enforcing user-keyed rate limiting after authentication."""

    def _dependency(
        request: Request,
        session: DbSession,
        settings: AppSettings,
        user: CurrentUser,
    ) -> None:
        enforce_rate_limit(
            request=request,
            session=session,
            settings=settings,
            category=category,
            scope="user",
            identity_override=str(user.id),
        )

    return _dependency
