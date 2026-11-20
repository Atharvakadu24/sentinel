"""Integration tests for AI Review integration into background scan worker.

Covers Blueprint Section 11 & Section 7:
1. AI disabled behavior (settings and per-scan payload).
2. AI review success path: scanner corroboration, new grounded findings, AIReview telemetry.
3. Provider failure modes: timeout, rate limit, schema error, budget exhaustion, config error.
   Ensures deterministic findings are NEVER failed or discarded.
4. Token quota enforcement: user limit and global cap.
5. Worker retry idempotency on ai_reviews unique constraint.
6. Concurrent quota reservation safety.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Generator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.models  # noqa: F401 - ensure all tables registered on Base.metadata
from app.core.config import Settings, get_settings
from app.db.base import Base, utc_now
from app.db.models import Job, Project, Scan, User
from app.db.models.observability import AIReview
from app.db.models.scan import ScanFinding
from app.domain.findings import (
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingSource,
    VerificationStatus,
)
from app.schemas.ai import (
    AIFileReviewResponse,
    AIFindingClaim,
    AIScannerTriageClaim,
    AITriageVerdict,
)
from app.services.ai_grounding import CanonicalFinding
from app.services.ai_provider import (
    AIBudgetExhaustedError,
    AIProvider,
    AIProviderResponse,
    AIProviderUsage,
    AIRateLimitError,
    AISchemaValidationError,
    AITimeBudget,
    AITimeoutError,
)
from app.services.ai_review_service import (
    estimate_cost_usd,
    reserve_ai_quota,
)
from app.worker.runner import JobWorker
from app.worker.scanner import (
    ScanExecutionResult,
    ScanJobPayload,
    ScanStatus,
)


@pytest.fixture
def test_engine() -> Engine:
    """In-memory SQLite engine with foreign key enforcement and static pool."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    return engine


@pytest.fixture(autouse=True)
def reset_settings_cache() -> Generator[None, None, None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def session_factory(test_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=test_engine, expire_on_commit=False)


@pytest.fixture
def db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    with session_factory() as session:
        yield session


@pytest.fixture
def sample_user(db_session: Session) -> User:
    user = User(
        github_user_id=12345678,
        github_login="test-sec-user",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def other_user(db_session: Session) -> User:
    user = User(
        github_user_id=87654321,
        github_login="other-sec-user",
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def sample_project(db_session: Session, sample_user: User) -> Project:
    project = Project(
        name="sec-test-repo",
        owner_user_id=sample_user.id,
        kind="manual",
        full_name="org/sec-test-repo",
        default_branch="main",
        status="active",
    )
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)
    return project


SAMPLE_CODE = """import os
import subprocess

def run_command(cmd: str):
    subprocess.call(cmd, shell=True)

def safe_math(a: int, b: int) -> int:
    return a + b
"""


def _create_scanner_finding(
    file_path: str = "app/exec.py",
    rule_id: str = "CMD_INJ_01",
    start_line: int = 5,
    end_line: int = 5,
) -> CanonicalFinding:
    return CanonicalFinding.create_canonical(
        rule_id=rule_id,
        source=FindingSource.SEMGREP,
        category=FindingCategory.INJECTION,
        title="Command Injection via shell=True",
        description="subprocess.call with shell=True is susceptible to command injection",
        severity=FindingSeverity.HIGH,
        confidence=FindingConfidence.HIGH,
        verification_status=VerificationStatus.SCANNER_DETECTED,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        snippet="subprocess.call(cmd, shell=True)",
        remediation="Pass argument list with shell=False",
    )


def _create_job_for_test(
    session: Session,
    project: Project,
    *,
    status: str = "running",
    worker_id: str = "worker-ai-test",
    run_ai: bool = True,
    file_content: str = SAMPLE_CODE,
    file_path: str = "app/exec.py",
    locked_until_offset_sec: int = 300,
) -> tuple[Scan, Job]:
    now = utc_now()
    scan = Scan(
        project_id=project.id,
        trigger="manual",
        trigger_key=f"worker-test-{uuid.uuid4()}",
        status="running",
        report_status="not_applicable",
    )
    session.add(scan)
    session.flush()

    payload = {
        "files": [
            {
                "path": file_path,
                "content": file_content,
                "scanned": True,
                "skip_reason": None,
            }
        ],
        "run_ai": run_ai,
    }

    job = Job(
        scan_id=scan.id,
        type="scan",
        status=status,
        locked_by=worker_id if status == "running" else None,
        locked_until=now.replace(tzinfo=UTC) if status == "running" else None,
        payload=payload,
    )
    if status == "running":
        job.locked_until = datetime.fromtimestamp(now.timestamp() + locked_until_offset_sec, tz=UTC)

    session.add(job)
    session.commit()
    session.refresh(scan)
    session.refresh(job)
    return scan, job


class MockAIProvider(AIProvider):
    """Configurable mock AIProvider for testing without external HTTP calls."""

    def __init__(
        self,
        *,
        provider_name: str = "anthropic",
        model_name: str = "claude-3-5-haiku-20241022",
        response: AIProviderResponse | None = None,
        exception_to_raise: Exception | None = None,
    ) -> None:
        self._provider_name = provider_name
        self._model_name = model_name
        self._response = response
        self._exception_to_raise = exception_to_raise
        self.call_count = 0
        self.recorded_calls: list[dict[str, Any]] = []

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def model_name(self) -> str:
        return self._model_name

    def review_file(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        budget: AITimeBudget | None = None,
    ) -> AIProviderResponse:
        self.call_count += 1
        self.recorded_calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "budget": budget,
            }
        )
        if self._exception_to_raise is not None:
            raise self._exception_to_raise
        if self._response is not None:
            return self._response
        return AIProviderResponse(
            review=AIFileReviewResponse(findings=[], scanner_triage=[]),
            provider=self._provider_name,
            model=self._model_name,
            usage=AIProviderUsage(input_tokens=100, output_tokens=30),
            latency_ms=85,
            raw_content='{"findings":[],"scanner_triage":[]}',
        )

    def _execute_review_call(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_sec: float,
    ) -> AIProviderResponse:
        return self.review_file(system_prompt=system_prompt, user_prompt=user_prompt)


class MockScanner:
    """Mock scanner returning preset findings."""

    def __init__(self, findings: list[CanonicalFinding] | None = None) -> None:
        self.findings = findings or []
        self.scan_called = False

    def scan(self, payload: ScanJobPayload, **kwargs: Any) -> ScanExecutionResult:
        self.scan_called = True
        return ScanExecutionResult(
            status=ScanStatus.SUCCEEDED,
            findings=list(self.findings),
            counts={"high": len(self.findings)},
            components={"mock_scanner": {"status": "succeeded"}},
        )


# ============================================================================
# 1. AI Disabled Scenarios
# ============================================================================


class TestAIDisabled:
    def test_ai_disabled_globally_skips_provider(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When AI_ENABLED is False in Settings, provider is not invoked and findings are preserved."""
        monkeypatch.setenv("AI_ENABLED", "false")
        get_settings.cache_clear()
        scanner_finding = _create_scanner_finding()
        scanner = MockScanner(findings=[scanner_finding])
        mock_provider = MockAIProvider()

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"
        assert mock_provider.call_count == 0

        # Verify findings persisted without AI corroboration
        persisted = db_session.scalars(
            select(ScanFinding).where(ScanFinding.scan_id == scan.id)
        ).all()
        assert len(persisted) == 1
        assert persisted[0].verification_status == "scanner_detected"
        assert persisted[0].ai_assessment is None

        # Verify no AIReview row was created
        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is None

    def test_ai_disabled_via_payload_flag(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When payload has run_ai=False, provider is not called even if AI_ENABLED=True."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        scanner_finding = _create_scanner_finding()
        scanner = MockScanner(findings=[scanner_finding])
        mock_provider = MockAIProvider()

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(
            db_session, sample_project, worker_id="test-worker", run_ai=False
        )

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"
        assert mock_provider.call_count == 0

        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is None


# ============================================================================
# 2. AI Review Success Path
# ============================================================================


class TestAISuccessPath:
    def test_ai_review_success_corroborates_and_adds_findings(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """AI review successfully corroborates scanner finding and attaches a new grounded finding."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        scanner_finding = _create_scanner_finding(start_line=5, end_line=5)
        scanner = MockScanner(findings=[scanner_finding])

        # Provider response: corroborates S1 and discovers a new finding on line 1
        mock_response = AIProviderResponse(
            review=AIFileReviewResponse(
                findings=[
                    AIFindingClaim(
                        category=FindingCategory.INJECTION,
                        title="Unchecked Subprocess Call",
                        description="Subprocess invocation without argument validation",
                        remediation="Use shlex.split with shell=False",
                        severity_suggested="high",
                        confidence="medium",
                        start_line=5,
                        end_line=5,
                        evidence_quote="subprocess.call(cmd, shell=True)",
                        cwe_id=78,
                    )
                ],
                scanner_triage=[
                    AIScannerTriageClaim(
                        scanner_ref="S1",
                        verdict=AITriageVerdict.LIKELY_TRUE_POSITIVE,
                        rationale="Command string is passed directly with shell=True",
                    )
                ],
            ),
            provider="anthropic",
            model="claude-3-5-haiku-20241022",
            usage=AIProviderUsage(input_tokens=220, output_tokens=85),
            latency_ms=310,
            raw_content="{}",
        )
        mock_provider = MockAIProvider(response=mock_response)

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"
        assert mock_provider.call_count == 1

        # Check DB scan status
        db_session.refresh(scan)
        assert scan.status == "succeeded"
        assert scan.components is not None
        assert "ai_review" in scan.components
        assert scan.components["ai_review"]["status"] == "completed"
        assert scan.components["ai_review"]["claims_valid"] >= 1

        # Check AIReview row in database
        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is not None
        assert ai_review.status == "completed"
        assert ai_review.calls == 1
        assert ai_review.input_tokens == 220
        assert ai_review.output_tokens == 85
        assert ai_review.latency_ms >= 85
        assert ai_review.claims_valid >= 1
        assert ai_review.error_code is None
        assert ai_review.owner_user_id == sample_project.owner_user_id

        # Check persisted findings
        persisted = db_session.scalars(
            select(ScanFinding).where(ScanFinding.scan_id == scan.id)
        ).all()
        assert len(persisted) >= 1
        corroborated = [f for f in persisted if f.verification_status == "ai_corroborated"]
        assert len(corroborated) == 1
        assert corroborated[0].ai_assessment is not None
        assert corroborated[0].ai_assessment.get("verdict") == "likely_true_positive"


# ============================================================================
# 3. Provider Failure Modes (Fail-Safe Preservation of Deterministic Findings)
# ============================================================================


class TestAIProviderFailures:
    @pytest.mark.parametrize(
        ("raised_exc", "expected_error_code"),
        [
            (AITimeoutError("Anthropic call timed out after 30s"), "AI_TIMEOUT"),
            (
                AIRateLimitError("Anthropic rate limited: 429", retry_after=5.0),
                "AI_RATE_LIMIT_ERROR",
            ),
            (
                AISchemaValidationError("Malformed JSON in AI response", raw_payload="bad json"),
                "AI_SCHEMA_ERROR",
            ),
            (AIBudgetExhaustedError("Overall AI time budget exceeded"), "AI_BUDGET_EXHAUSTED"),
        ],
    )
    def test_provider_errors_preserve_deterministic_findings(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        raised_exc: Exception,
        expected_error_code: str,
    ) -> None:
        """When provider fails, scan completes with deterministic findings and records AIReview failure."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        scanner_finding = _create_scanner_finding()
        scanner = MockScanner(findings=[scanner_finding])
        mock_provider = MockAIProvider(exception_to_raise=raised_exc)

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"

        # Deterministic finding is completely preserved
        db_session.refresh(scan)
        assert scan.status == "succeeded"
        persisted = db_session.scalars(
            select(ScanFinding).where(ScanFinding.scan_id == scan.id)
        ).all()
        assert len(persisted) == 1
        assert persisted[0].finding.rule_id == "CMD_INJ_01"

        # AIReview row is recorded with status='failed'
        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is not None
        assert ai_review.status == "failed"
        assert ai_review.error_code == expected_error_code

    def test_missing_api_key_configuration_error(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When AI provider has missing credentials, scan succeeds with deterministic findings."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)

        scanner_finding = _create_scanner_finding()
        scanner = MockScanner(findings=[scanner_finding])

        # Omit ai_provider so worker uses get_ai_provider which raises AIConfigurationError
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=None,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"

        db_session.refresh(scan)
        assert scan.status == "succeeded"
        persisted = db_session.scalars(
            select(ScanFinding).where(ScanFinding.scan_id == scan.id)
        ).all()
        assert len(persisted) == 1

        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is not None
        assert ai_review.status == "failed"
        assert ai_review.error_code == "AI_CONFIG_ERROR"


# ============================================================================
# 4. Token Quota Limits (User & Global)
# ============================================================================


class TestAIQuotaLimits:
    def test_user_quota_exhausted_skips_provider(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        sample_user: User,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When a user exceeds their daily token limit, provider is not called."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        monkeypatch.setenv("AI_DAILY_TOKEN_LIMIT_PER_USER", "1000")
        get_settings.cache_clear()

        # Create previous scan for this user that consumed 1500 tokens today
        prior_scan = Scan(
            project_id=sample_project.id,
            trigger="manual",
            trigger_key=f"prior-{uuid.uuid4()}",
            status="succeeded",
            report_status="not_applicable",
        )
        db_session.add(prior_scan)
        db_session.flush()

        prior_review = AIReview(
            scan_id=prior_scan.id,
            owner_user_id=sample_user.id,
            provider="anthropic",
            model="claude-3-5-haiku-20241022",
            prompt_version="1.0",
            status="completed",
            input_tokens=1000,
            output_tokens=500,
            created_at=utc_now(),
        )
        db_session.add(prior_review)
        db_session.commit()

        scanner = MockScanner(findings=[_create_scanner_finding()])
        mock_provider = MockAIProvider()

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"
        # Zero provider calls were made
        assert mock_provider.call_count == 0

        # Scan succeeded with deterministic findings
        db_session.refresh(scan)
        assert scan.status == "succeeded"

        # AIReview status is skipped_quota
        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is not None
        assert ai_review.status == "skipped_quota"
        assert ai_review.error_code == "USER_QUOTA_EXCEEDED"

    def test_global_quota_exhausted_skips_provider(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        other_user: User,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When global daily token cap is exceeded by another user, provider is not called."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        monkeypatch.setenv("AI_DAILY_TOKEN_CAP", "5000")
        get_settings.cache_clear()

        # Create prior scan for OTHER user consuming 6000 tokens today
        other_project = Project(
            name="other-repo",
            owner_user_id=other_user.id,
            kind="manual",
            full_name="org/other-repo",
            default_branch="main",
            status="active",
        )
        db_session.add(other_project)
        db_session.flush()

        prior_scan = Scan(
            project_id=other_project.id,
            trigger="manual",
            trigger_key=f"prior-other-{uuid.uuid4()}",
            status="succeeded",
            report_status="not_applicable",
        )
        db_session.add(prior_scan)
        db_session.flush()

        prior_review = AIReview(
            scan_id=prior_scan.id,
            owner_user_id=other_user.id,
            provider="anthropic",
            model="claude-3-5-haiku-20241022",
            prompt_version="1.0",
            status="completed",
            input_tokens=4000,
            output_tokens=2000,
            created_at=utc_now(),
        )
        db_session.add(prior_review)
        db_session.commit()

        scanner = MockScanner(findings=[_create_scanner_finding()])
        mock_provider = MockAIProvider()

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"
        assert mock_provider.call_count == 0

        # Scan succeeded with deterministic findings
        db_session.refresh(scan)
        assert scan.status == "succeeded"

        ai_review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert ai_review is not None
        assert ai_review.status == "skipped_quota"
        assert ai_review.error_code == "GLOBAL_QUOTA_EXCEEDED"


# ============================================================================
# 5. Worker Retry & Idempotency
# ============================================================================


class TestAIWorkerRetryIdempotency:
    def test_worker_retry_updates_existing_ai_review_row(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Rerunning a job updates the existing AIReview row without unique constraint violations."""
        monkeypatch.setenv("AI_ENABLED", "true")
        get_settings.cache_clear()
        scanner_finding = _create_scanner_finding()
        scanner = MockScanner(findings=[scanner_finding])
        mock_provider = MockAIProvider()

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="test-worker",
            scanner=scanner,
            ai_provider=mock_provider,
        )
        scan, job = _create_job_for_test(db_session, sample_project, worker_id="test-worker")

        # Setup: Pre-existing AIReview row with status='reserved' from prior worker lease attempt
        existing_review = AIReview(
            scan_id=scan.id,
            owner_user_id=sample_project.owner_user_id,
            provider="anthropic",
            model="claude-3-5-haiku-20241022",
            prompt_version="1.0",
            status="reserved",
            input_tokens=500,
            output_tokens=0,
            created_at=utc_now(),
        )
        db_session.add(existing_review)
        db_session.commit()
        initial_id = existing_review.id

        # Worker processes the claimed job
        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"

        # Expire session identity map to read fresh committed worker updates
        db_session.expire_all()

        # Exactly one AIReview row exists, updated from 'reserved' to 'completed' in place
        reviews = db_session.scalars(select(AIReview).where(AIReview.scan_id == scan.id)).all()
        assert len(reviews) == 1
        assert reviews[0].id == initial_id
        assert reviews[0].status == "completed"

    def test_reserve_ai_quota_idempotent_for_same_scan(
        self,
        db_session: Session,
        sample_project: Project,
    ) -> None:
        """reserve_ai_quota updates the existing row in place when called repeatedly for the same scan."""
        scan = Scan(
            project_id=sample_project.id,
            trigger="manual",
            trigger_key=f"idempotent-{uuid.uuid4()}",
            status="running",
            report_status="not_applicable",
        )
        db_session.add(scan)
        db_session.commit()

        settings = Settings(AI_ENABLED=True, AI_DAILY_TOKEN_LIMIT_PER_USER=100_000)

        # Call 1: initial reservation
        res1 = reserve_ai_quota(
            db_session,
            scan_id=scan.id,
            owner_user_id=sample_project.owner_user_id,
            estimated_tokens=500,
            settings=settings,
            provider="anthropic",
            model="claude-3-5-haiku-20241022",
        )
        assert res1.granted is True

        # Call 2: repeated reservation on same scan_id (e.g. retry after reset)
        res2 = reserve_ai_quota(
            db_session,
            scan_id=scan.id,
            owner_user_id=sample_project.owner_user_id,
            estimated_tokens=750,
            settings=settings,
            provider="anthropic",
            model="claude-3-5-haiku-20241022",
        )
        assert res2.granted is True
        assert res2.review_id == res1.review_id

        # Check in DB: single row with updated tokens
        review = db_session.scalar(select(AIReview).where(AIReview.scan_id == scan.id))
        assert review is not None
        assert review.id == res1.review_id
        assert review.input_tokens == 750


# ============================================================================
# 6. Concurrency Safety
# ============================================================================


class TestConcurrentQuotaReservation:
    def test_concurrent_reservations_enforce_cap(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        sample_user: User,
    ) -> None:
        """Concurrent reservation requests serialize and prevent breaching the token cap."""
        settings = Settings(
            AI_ENABLED=True,
            AI_DAILY_TOKEN_LIMIT_PER_USER=10_000,
            AI_DAILY_TOKEN_CAP=50_000,
        )

        # Create two distinct scans for the same user
        scans = []
        for _ in range(2):
            scan = Scan(
                project_id=sample_project.id,
                trigger="manual",
                trigger_key=f"concurrent-{uuid.uuid4()}",
                status="running",
                report_status="not_applicable",
            )
            db_session.add(scan)
            scans.append(scan)
        db_session.commit()

        results: list[bool] = []
        errors: list[str | None] = []

        # Each scan requests 6,000 tokens against a 10,000 token limit
        # Only one can succeed; the second must be denied
        def try_reserve(scan_id: uuid.UUID) -> None:
            with session_factory() as session:
                res = reserve_ai_quota(
                    session=session,
                    scan_id=scan_id,
                    owner_user_id=sample_user.id,
                    estimated_tokens=6_000,
                    settings=settings,
                    provider="anthropic",
                    model="claude-3-5-haiku-20241022",
                )
                results.append(res.granted)
                errors.append(res.error_code)

        threads = [
            threading.Thread(target=try_reserve, args=(scans[0].id,)),
            threading.Thread(target=try_reserve, args=(scans[1].id,)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Exactly one granted, exactly one denied
        assert results.count(True) == 1
        assert results.count(False) == 1
        assert "USER_QUOTA_EXCEEDED" in errors


# ============================================================================
# 7. Helper Unit Tests
# ============================================================================


class TestAIReviewHelpers:
    def test_estimate_cost_usd_calculation(self) -> None:
        cost_haiku = estimate_cost_usd(
            "anthropic", "claude-3-5-haiku-20241022", 1_000_000, 1_000_000
        )
        assert cost_haiku is not None
        # $0.80 input + $4.00 output = $4.80
        assert cost_haiku == Decimal("4.800000")

        cost_flash = estimate_cost_usd("gemini", "gemini-1.5-flash", 1_000_000, 1_000_000)
        assert cost_flash is not None
        # $0.075 input + $0.30 output = $0.375
        assert cost_flash == Decimal("0.375000")

        cost_unknown = estimate_cost_usd("custom_provider", "unknown-model", 1000, 1000)
        assert cost_unknown is None
