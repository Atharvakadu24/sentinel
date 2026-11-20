"""AI Review execution service and quota management.

Implements Blueprint Section 11 (AI-powered security finding analysis)
and Threat Mitigations T11 (Prompt injection / hallucinated claims)
and T13 (Worker concurrency and token quota exhaustion).
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db.base import utc_now
from app.db.models.observability import AIReview
from app.db.session import session_scope
from app.domain.findings import CanonicalFinding
from app.services.ai_grounding import validate_and_ground_file_review
from app.services.ai_prompt import build_scan_prompt_plan
from app.services.ai_provider import (
    AIAuthenticationError,
    AIBudgetExhaustedError,
    AIConfigurationError,
    AIProvider,
    AIProviderError,
    AIRateLimitError,
    AISchemaValidationError,
    AITimeBudget,
    AITimeoutError,
    AITransientError,
    get_ai_provider,
    sanitize_ai_error_message,
)

logger = logging.getLogger("sentinel.ai_review")

# PostgreSQL 64-bit advisory transaction lock ID for serializing quota reservations
SENTINEL_AI_QUOTA_LOCK_ID = 73684201

# Fallback mutex for non-PostgreSQL dialects (e.g. SQLite test runners)
_quota_fallback_lock = threading.Lock()

# Default prompt version metadata tracked in AIReview
PROMPT_VERSION = "1.0"


def estimate_cost_usd(
    provider: str,
    model: str,
    input_tokens: int,
    output_tokens: int,
) -> Decimal | None:
    """Estimate USD cost based on known provider token pricing per million tokens."""
    # Pricing rates: (per 1M input tokens, per 1M output tokens)
    rates_by_model: dict[str, tuple[Decimal, Decimal]] = {
        "claude-3-5-haiku-20241022": (Decimal("0.80"), Decimal("4.00")),
        "claude-3-5-sonnet-20241022": (Decimal("3.00"), Decimal("15.00")),
        "gemini-1.5-flash": (Decimal("0.075"), Decimal("0.30")),
        "gemini-1.5-pro": (Decimal("1.25"), Decimal("5.00")),
    }
    normalized_model = model.lower()
    rates: tuple[Decimal, Decimal] | None = None
    for key, val in rates_by_model.items():
        if key in normalized_model:
            rates = val
            break

    if rates is None:
        if "anthropic" in provider.lower():
            rates = (Decimal("0.80"), Decimal("4.00"))
        elif "gemini" in provider.lower():
            rates = (Decimal("0.075"), Decimal("0.30"))
        else:
            return None

    input_cost = (Decimal(input_tokens) / Decimal(1_000_000)) * rates[0]
    output_cost = (Decimal(output_tokens) / Decimal(1_000_000)) * rates[1]
    total = input_cost + output_cost
    return total.quantize(Decimal("0.000001"))


@dataclass
class AIReviewReservation:
    """Outcome of pre-flight token quota evaluation."""

    granted: bool
    error_code: str | None = None
    review_id: uuid.UUID | None = None


@dataclass
class AIReviewExecutionData:
    """Structured telemetry, token counts, and validation metrics for AIReview persistence."""

    scan_id: uuid.UUID
    owner_user_id: uuid.UUID
    status: str  # 'completed', 'failed', 'skipped_quota', 'skipped_disabled'
    provider: str
    model: str
    prompt_version: str = PROMPT_VERSION
    calls: int = 0
    retries: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    est_cost_usd: Decimal | None = None
    claims_total: int = 0
    claims_valid: int = 0
    claims_rejected: int = 0
    schema_failures: int = 0
    rejections: dict[str, int] = field(default_factory=dict)
    error_code: str | None = None


def _do_reserve_ai_quota(
    session: Session,
    *,
    scan_id: uuid.UUID,
    owner_user_id: uuid.UUID,
    estimated_tokens: int,
    settings: Settings,
    provider: str,
    model: str,
    now: datetime | None = None,
) -> AIReviewReservation:
    current_time = now or utc_now()
    today_utc = (
        current_time.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        if current_time.tzinfo is not None
        else current_time.replace(tzinfo=UTC, hour=0, minute=0, second=0, microsecond=0)
    )

    # 1. User daily tokens (completed + reserved) today, excluding current scan
    user_tokens_stmt = select(
        func.coalesce(func.sum(AIReview.input_tokens + AIReview.output_tokens), 0)
    ).where(
        AIReview.owner_user_id == owner_user_id,
        AIReview.created_at >= today_utc,
        AIReview.status.in_(("completed", "reserved")),
        AIReview.scan_id != scan_id,
    )
    user_spent: int = int(session.scalar(user_tokens_stmt) or 0)

    # 2. Global daily tokens (completed + reserved) today, excluding current scan
    global_tokens_stmt = select(
        func.coalesce(func.sum(AIReview.input_tokens + AIReview.output_tokens), 0)
    ).where(
        AIReview.created_at >= today_utc,
        AIReview.status.in_(("completed", "reserved")),
        AIReview.scan_id != scan_id,
    )
    global_spent: int = int(session.scalar(global_tokens_stmt) or 0)

    # 3. Check quota bounds
    if user_spent + estimated_tokens > settings.AI_DAILY_TOKEN_LIMIT_PER_USER:
        status = "skipped_quota"
        error_code = "USER_QUOTA_EXCEEDED"
        granted = False
        logger.warning(
            "Scan %s user quota exceeded: user_spent=%d estimated=%d limit=%d",
            scan_id,
            user_spent,
            estimated_tokens,
            settings.AI_DAILY_TOKEN_LIMIT_PER_USER,
        )
    elif global_spent + estimated_tokens > settings.AI_DAILY_TOKEN_CAP:
        status = "skipped_quota"
        error_code = "GLOBAL_QUOTA_EXCEEDED"
        granted = False
        logger.warning(
            "Scan %s global quota cap exceeded: global_spent=%d estimated=%d cap=%d",
            scan_id,
            global_spent,
            estimated_tokens,
            settings.AI_DAILY_TOKEN_CAP,
        )
    else:
        status = "reserved"
        error_code = None
        granted = True

    # 4. Upsert AIReview record for scan_id (handles retries without unique constraint violations)
    review = session.scalar(select(AIReview).where(AIReview.scan_id == scan_id))
    if review is None:
        review = AIReview(
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            provider=provider,
            model=model,
            prompt_version=PROMPT_VERSION,
            status=status,
            error_code=error_code,
            input_tokens=estimated_tokens if granted else 0,
            output_tokens=0,
            created_at=current_time,
        )
        session.add(review)
    else:
        review.provider = provider
        review.model = model
        review.prompt_version = PROMPT_VERSION
        review.status = status
        review.error_code = error_code
        review.input_tokens = estimated_tokens if granted else 0
        review.output_tokens = 0

    session.commit()
    return AIReviewReservation(granted=granted, error_code=error_code, review_id=review.id)


def reserve_ai_quota(
    session: Session,
    *,
    scan_id: uuid.UUID,
    owner_user_id: uuid.UUID,
    estimated_tokens: int,
    settings: Settings,
    provider: str,
    model: str,
    now: datetime | None = None,
) -> AIReviewReservation:
    """Atomically evaluate quota limits and reserve estimated tokens in a short transaction.

    Acquires a PostgreSQL advisory transaction lock (or fallback mutex on SQLite)
    to serialize reservation checks across concurrent workers without holding database
    connections during external API calls.
    """
    bind = session.get_bind()
    is_postgres = bind is not None and getattr(bind.dialect, "name", "") == "postgresql"
    if is_postgres:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": SENTINEL_AI_QUOTA_LOCK_ID},
        )
        return _do_reserve_ai_quota(
            session=session,
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            estimated_tokens=estimated_tokens,
            settings=settings,
            provider=provider,
            model=model,
            now=now,
        )
    with _quota_fallback_lock:
        return _do_reserve_ai_quota(
            session=session,
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            estimated_tokens=estimated_tokens,
            settings=settings,
            provider=provider,
            model=model,
            now=now,
        )


def merge_scan_findings(
    scanner_findings: Sequence[CanonicalFinding | dict[str, Any]],
    triaged_scanner_findings: Sequence[CanonicalFinding],
    grounded_findings: Sequence[CanonicalFinding],
) -> list[CanonicalFinding]:
    """Merge scanner findings with triaged AI updates and new grounded findings.

    Preserves deterministic scanner findings in order, replacing matching fingerprints
    with AI-corroborated / triaged versions, and appending verified grounded findings.
    """
    triaged_by_fp = {f.fingerprint: f for f in triaged_scanner_findings}
    result: list[CanonicalFinding] = []
    seen_fps: set[str] = set()

    for item in scanner_findings:
        canonical: CanonicalFinding
        if isinstance(item, CanonicalFinding):
            canonical = item
        else:
            try:
                canonical = CanonicalFinding.model_validate(item)
            except (ValidationError, TypeError, ValueError) as val_err:
                logger.warning("Skipping malformed scanner finding in merge: %s", val_err)
                continue

        effective = triaged_by_fp.get(canonical.fingerprint, canonical)
        if effective.fingerprint not in seen_fps:
            seen_fps.add(effective.fingerprint)
            result.append(effective)

    for finding in grounded_findings:
        if finding.fingerprint not in seen_fps:
            seen_fps.add(finding.fingerprint)
            result.append(finding)

    return result


def execute_scan_ai_review(
    *,
    session_factory: sessionmaker[Session],
    scan_id: uuid.UUID,
    owner_user_id: uuid.UUID,
    files_map: dict[str, str],
    scanner_findings: Sequence[CanonicalFinding | dict[str, Any]],
    diff_map: dict[str, set[int]] | None = None,
    settings: Settings | None = None,
    provider: AIProvider | None = None,
    cancel_event: threading.Event | None = None,
    now: datetime | None = None,
) -> tuple[list[CanonicalFinding], AIReviewExecutionData | None]:
    """Execute the end-to-end AI review pipeline outside long-lived database transactions.

    Pipeline stages:
    1. Validate settings and resolve AI provider.
    2. Convert raw scanner findings to CanonicalFinding.
    3. Build deterministic, bounded prompt plan via ai_prompt.
    4. Reserve token quota in a dedicated short transaction (<5ms).
    5. Execute bounded provider HTTP calls under AITimeBudget with cancellation checks.
    6. Verify claims via evidence grounding (validate_and_ground_file_review).
    7. Merge validated findings with original scanner findings.
    8. Return merged findings and structured AIReviewExecutionData for Phase 3 persistence.

    Failure behavior:
    If AI fails (timeout, rate limit, schema error, budget exhausted), deterministic scanner
    findings are 100% preserved. An AIReviewExecutionData with status='failed' is returned.
    """
    effective_settings = settings or get_settings()
    current_time = now or utc_now()

    # 1. Normalize scanner findings
    normalized_scanner_findings: list[CanonicalFinding] = []
    for item in scanner_findings:
        if isinstance(item, CanonicalFinding):
            normalized_scanner_findings.append(item)
        else:
            try:
                normalized_scanner_findings.append(CanonicalFinding.model_validate(item))
            except (ValidationError, TypeError, ValueError) as val_err:
                logger.warning("Skipping malformed scanner finding in AI review: %s", val_err)
                continue

    # 2. Check provider availability before reservation
    active_provider: AIProvider
    try:
        active_provider = provider or get_ai_provider(effective_settings)
    except AIConfigurationError as exc:
        sanitized_msg = sanitize_ai_error_message(str(exc))
        logger.warning("AI provider configuration failed for scan %s: %s", scan_id, sanitized_msg)
        failed_data = AIReviewExecutionData(
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            status="failed",
            provider=effective_settings.LLM_PROVIDER,
            model=effective_settings.LLM_MODEL,
            error_code="AI_CONFIG_ERROR",
        )
        return normalized_scanner_findings, failed_data

    provider_name = active_provider.provider_name
    model_name = getattr(active_provider, "model", effective_settings.LLM_MODEL)

    # 3. Build bounded scan prompt plan
    plan = build_scan_prompt_plan(
        files=files_map,
        scanner_findings=normalized_scanner_findings,
        diff_map=diff_map,
        settings=effective_settings,
    )

    if not plan.contexts:
        logger.debug("Scan %s has no eligible files for AI review; skipping", scan_id)
        return normalized_scanner_findings, None

    estimated_tokens = max(1, plan.total_estimated_tokens)

    # 4. Reserve token quota in short-lived transaction
    with session_scope(session_factory) as res_session:
        reservation = reserve_ai_quota(
            res_session,
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            estimated_tokens=estimated_tokens,
            settings=effective_settings,
            provider=provider_name,
            model=model_name,
            now=current_time,
        )

    if not reservation.granted:
        skipped_data = AIReviewExecutionData(
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            status="skipped_quota",
            provider=provider_name,
            model=model_name,
            error_code=reservation.error_code,
        )
        return normalized_scanner_findings, skipped_data

    # 5. Execute bounded provider calls outside DB session under AITimeBudget
    budget = AITimeBudget(
        total_budget_sec=float(effective_settings.AI_TOTAL_BUDGET_SEC),
        per_call_timeout_sec=float(effective_settings.AI_PER_CALL_TIMEOUT_SEC),
    )

    all_grounded_findings: list[CanonicalFinding] = []
    all_triaged_findings: list[CanonicalFinding] = []
    total_calls = 0
    total_input_tokens = 0
    total_output_tokens = 0
    total_latency_ms = 0
    total_claims = 0
    valid_claims = 0
    rejected_claims = 0
    total_schema_failures = 0
    combined_rejections: dict[str, int] = {}
    review_status = "completed"
    error_code: str | None = None

    for ctx in plan.contexts:
        if cancel_event is not None and cancel_event.is_set():
            logger.info("Scan %s AI review canceled by event", scan_id)
            review_status = "failed"
            error_code = "SCAN_CANCELED"
            break

        try:
            call_start = time.perf_counter()
            resp = active_provider.review_file(
                system_prompt=ctx.system_prompt,
                user_prompt=ctx.user_prompt,
                budget=budget,
            )
            call_elapsed_ms = int((time.perf_counter() - call_start) * 1000)

            total_calls += 1
            total_input_tokens += resp.usage.input_tokens or 0
            total_output_tokens += resp.usage.output_tokens or 0
            total_latency_ms += max(resp.latency_ms, call_elapsed_ms)

            # Ground claims against authoritative file content
            grounding_res = validate_and_ground_file_review(
                file_path=ctx.file_path,
                file_content=files_map[ctx.file_path],
                window_start_line=ctx.window_start_line,
                window_end_line=ctx.window_end_line,
                raw_review=resp.review,
                scanner_findings_by_ref=ctx.scanner_findings_by_ref,
                in_diff_lines=ctx.in_diff_lines,
            )

            total_claims += grounding_res.claims_total
            valid_claims += grounding_res.claims_valid
            rejected_claims += grounding_res.claims_rejected
            total_schema_failures += grounding_res.schema_failures
            for reason, count in grounding_res.rejections.items():
                combined_rejections[reason] = combined_rejections.get(reason, 0) + count

            all_grounded_findings.extend(grounding_res.grounded_findings)
            all_triaged_findings.extend(grounding_res.triaged_scanner_findings)

        except AITimeoutError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning("Scan %s AI call timed out on %s: %s", scan_id, ctx.file_path, sanitized)
            review_status = "failed"
            error_code = "AI_TIMEOUT"
            break
        except AIBudgetExhaustedError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning(
                "Scan %s AI time budget exhausted on %s: %s", scan_id, ctx.file_path, sanitized
            )
            review_status = "failed"
            error_code = "AI_BUDGET_EXHAUSTED"
            break
        except AIRateLimitError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning("Scan %s AI rate limited on %s: %s", scan_id, ctx.file_path, sanitized)
            review_status = "failed"
            error_code = "AI_RATE_LIMIT_ERROR"
            break
        except AIAuthenticationError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning(
                "Scan %s AI authentication error on %s: %s", scan_id, ctx.file_path, sanitized
            )
            review_status = "failed"
            error_code = "AI_AUTH_ERROR"
            break
        except AISchemaValidationError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning(
                "Scan %s AI schema validation error on %s: %s", scan_id, ctx.file_path, sanitized
            )
            review_status = "failed"
            error_code = "AI_SCHEMA_ERROR"
            total_schema_failures += 1
            break
        except AITransientError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning(
                "Scan %s AI transient error on %s: %s", scan_id, ctx.file_path, sanitized
            )
            review_status = "failed"
            error_code = "AI_PROVIDER_ERROR"
            break
        except AIProviderError as exc:
            sanitized = sanitize_ai_error_message(str(exc))
            logger.warning("Scan %s AI provider error on %s: %s", scan_id, ctx.file_path, sanitized)
            review_status = "failed"
            error_code = "AI_PROVIDER_ERROR"
            break
        except Exception as exc:  # noqa: BLE001 - keep worker alive across unanticipated AI exceptions
            sanitized = sanitize_ai_error_message(str(exc))
            logger.error("Scan %s unexpected AI error on %s: %s", scan_id, ctx.file_path, sanitized)
            review_status = "failed"
            error_code = "AI_EXECUTION_ERROR"
            break

    # 6. Reconcile findings
    merged_findings: list[CanonicalFinding]
    if review_status == "completed":
        merged_findings = merge_scan_findings(
            normalized_scanner_findings,
            all_triaged_findings,
            all_grounded_findings,
        )
    else:
        # On failure, deterministic findings are preserved untouched
        merged_findings = normalized_scanner_findings

    est_cost = estimate_cost_usd(
        provider=provider_name,
        model=model_name,
        input_tokens=total_input_tokens,
        output_tokens=total_output_tokens,
    )

    review_data = AIReviewExecutionData(
        scan_id=scan_id,
        owner_user_id=owner_user_id,
        status=review_status,
        provider=provider_name,
        model=model_name,
        prompt_version=PROMPT_VERSION,
        calls=total_calls,
        retries=0,
        input_tokens=total_input_tokens,
        output_tokens=total_output_tokens,
        latency_ms=total_latency_ms,
        est_cost_usd=est_cost,
        claims_total=total_claims,
        claims_valid=valid_claims,
        claims_rejected=rejected_claims,
        schema_failures=total_schema_failures,
        rejections=combined_rejections,
        error_code=error_code,
    )

    return merged_findings, review_data


def persist_ai_review_record(
    session: Session,
    *,
    review_data: AIReviewExecutionData,
    now: datetime | None = None,
) -> AIReview:
    """Persist or update an AIReview row within the caller's transaction."""
    current_time = now or utc_now()
    review = session.scalar(select(AIReview).where(AIReview.scan_id == review_data.scan_id))
    if review is None:
        review = AIReview(
            scan_id=review_data.scan_id,
            owner_user_id=review_data.owner_user_id,
            provider=review_data.provider,
            model=review_data.model,
            prompt_version=review_data.prompt_version,
            created_at=current_time,
        )
        session.add(review)

    review.provider = review_data.provider
    review.model = review_data.model
    review.prompt_version = review_data.prompt_version
    review.calls = review_data.calls
    review.retries = review_data.retries
    review.input_tokens = review_data.input_tokens
    review.output_tokens = review_data.output_tokens
    review.latency_ms = review_data.latency_ms
    review.est_cost_usd = review_data.est_cost_usd
    review.claims_total = review_data.claims_total
    review.claims_valid = review_data.claims_valid
    review.claims_rejected = review_data.claims_rejected
    review.schema_failures = review_data.schema_failures
    review.rejections = review_data.rejections if review_data.rejections else None
    review.status = review_data.status
    review.error_code = review_data.error_code

    session.flush()
    return review
