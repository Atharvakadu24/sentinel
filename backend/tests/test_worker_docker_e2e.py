"""Real end-to-end JobWorker -> DefaultScannerEngine -> DockerScannerRunner tests.

Requires a running Docker daemon and the built `sentinel-scanner:local` image.
Exercises actual `JobWorker.process_job()` execution with real Semgrep and
Gitleaks containers (no mocked scanner outputs), verifying:
- normalized findings persisted via the existing worker contract,
- synthetic secret redaction across findings, logs, and errors,
- in-flight cancellation via DB status + JobHeartbeat -> docker rm -f,
- scanner/image failure and Docker daemon unavailability retry/error behavior,
- zero host Semgrep/Gitleaks invocations,
- zero orphan `sentinel-scan-*` containers and full workspace cleanup,
- default `sandbox_available=False` and `SCANNER_EXECUTION_MODE="disabled"`.
"""

from __future__ import annotations

import logging
import subprocess
import threading
import time
import uuid
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.db.models  # noqa: F401
from app.core.config import Settings, get_settings
from app.db.base import Base, utc_now
from app.db.models import Job, Project, Scan, User
from app.db.models.scan import ScanFinding
from app.domain.findings import FindingSource
from app.worker.composite import CompositeScannerEngine
from app.worker.container_runner import DockerScannerRunner
from app.worker.gitleaks import GitleaksScannerAdapter
from app.worker.runner import JobWorker
from app.worker.scanner import DefaultScannerEngine
from app.worker.semgrep import SemgrepScannerAdapter
from app.worker.subprocess_runner import CommandResult, run_command_bounded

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


@pytest.fixture
def db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    with session_factory() as session:
        yield session


@pytest.fixture
def sample_project(db_session: Session) -> Project:
    user = User(github_user_id=990022, github_login="docker-e2e-user")
    db_session.add(user)
    db_session.flush()
    project = Project(
        name="docker-e2e-repo",
        owner_user_id=user.id,
        kind="manual",
        full_name="org/docker-e2e-repo",
        default_branch="main",
        status="active",
    )
    db_session.add(project)
    db_session.commit()
    db_session.refresh(project)
    return project


def _create_running_job(
    session: Session,
    project: Project,
    *,
    worker_id: str,
    files: list[dict[str, Any]],
) -> tuple[Scan, Job]:
    now = utc_now()
    scan = Scan(
        project_id=project.id,
        trigger="manual",
        trigger_key=f"docker-e2e-{uuid.uuid4()}",
        status="running",
        report_status="not_applicable",
    )
    session.add(scan)
    session.flush()
    job = Job(
        scan_id=scan.id,
        type="scan",
        status="running",
        attempts=1,
        max_attempts=3,
        locked_by=worker_id,
        locked_until=datetime.fromtimestamp(now.timestamp() + 300, tz=UTC),
        payload={
            "files": files,
            "run_ai": False,
        },
    )
    session.add(job)
    session.commit()
    session.refresh(scan)
    session.refresh(job)
    return scan, job


class TestWorkerDockerEndToEnd:
    def test_defaults_remain_fail_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SCANNER_EXECUTION_MODE", raising=False)
        assert Settings().SCANNER_EXECUTION_MODE == "disabled"
        assert DefaultScannerEngine().sandbox_available is False

    def test_job_worker_executes_real_semgrep_and_gitleaks_containers(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("FINGERPRINT_KEY", "0123456789abcdef" * 4)
        get_settings.cache_clear()

        def forbid_host_subprocess(**kwargs: Any) -> CommandResult:
            raise AssertionError(f"Host scanner subprocess must not be invoked: {kwargs}")

        monkeypatch.setattr("app.worker.semgrep.run_command_bounded", forbid_host_subprocess)
        monkeypatch.setattr("app.worker.gitleaks.run_command_bounded", forbid_host_subprocess)

        invoked_commands: list[list[str]] = []

        def spy_docker_runner(**kwargs: Any) -> CommandResult:
            invoked_commands.append([str(a) for a in kwargs["args"]])
            return run_command_bounded(**kwargs)

        synthetic_token = "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
        files = [
            {
                "path": "app/vuln.py",
                "content": (
                    "import hashlib\n"
                    "def run_user(x: str) -> object:\n"
                    "    digest = hashlib.md5(x.encode()).hexdigest()\n"
                    "    return eval(x), digest\n"
                ),
                "scanned": True,
            },
            {
                "path": "app/secrets_cfg.py",
                "content": f'GITHUB_TOKEN = "{synthetic_token}"\n',
                "scanned": True,
            },
            {
                "path": "app/safe.py",
                "content": (
                    "import yaml\n"
                    "def parse_cfg(raw: str) -> object:\n"
                    "    return yaml.safe_load(raw)\n"
                ),
                "scanned": True,
            },
        ]

        workspace_dir = tmp_path / "workspaces"
        workspace_dir.mkdir()

        container_runner = DockerScannerRunner(runner=spy_docker_runner)
        engine = DefaultScannerEngine(
            container_runner=container_runner,
            workspace_base_dir=workspace_dir,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-e2e-docker",
            scanner=engine,
        )
        scan, job = _create_running_job(
            db_session,
            sample_project,
            worker_id="worker-e2e-docker",
            files=files,
        )

        with caplog.at_level(logging.DEBUG, logger="sentinel"):
            processed = worker.process_job(job.id)

        assert processed is not None
        assert processed.status == "succeeded"
        assert processed.last_error is None

        db_session.refresh(scan)
        assert scan.status == "succeeded"
        assert scan.error_code is None
        assert scan.error_message is None

        findings = db_session.scalars(
            select(ScanFinding).where(ScanFinding.scan_id == scan.id)
        ).all()
        semgrep_findings = [
            f
            for f in findings
            if any(s.get("source") == FindingSource.SEMGREP.value for s in (f.sources or []))
        ]
        gitleaks_findings = [
            f
            for f in findings
            if any(s.get("source") == FindingSource.GITLEAKS.value for s in (f.sources or []))
        ]

        assert semgrep_findings, "Expected real Semgrep container findings"
        assert gitleaks_findings, "Expected real Gitleaks container findings"

        semgrep_rules = {f.finding.rule_id for f in semgrep_findings}
        assert any("eval-exec" in rule_id for rule_id in semgrep_rules)
        assert any("weak-hash" in rule_id for rule_id in semgrep_rules)
        assert all(f.finding.file_path != "app/safe.py" for f in findings)
        assert all(f.finding.file_path == "app/secrets_cfg.py" for f in gitleaks_findings)

        # Verify no synthetic secret plaintext leaks anywhere
        assert synthetic_token not in caplog.text
        assert synthetic_token not in (processed.last_error or "")
        assert synthetic_token not in (scan.error_message or "")
        for finding in findings:
            assert synthetic_token not in (finding.description or "")
            assert synthetic_token not in (finding.snippet or "")
            assert synthetic_token not in (finding.remediation or "")
            assert synthetic_token not in str(finding.sources or "")
            assert synthetic_token not in str(finding.raw or "")
            assert synthetic_token not in (finding.finding.title or "")
            assert synthetic_token not in (finding.finding.rule_id or "")
            assert synthetic_token not in (finding.finding.file_path or "")
            assert synthetic_token not in (finding.finding.fingerprint or "")

        # Verify only docker CLI was invoked (never host semgrep or gitleaks)
        assert len(invoked_commands) >= 2
        for cmd in invoked_commands:
            assert Path(cmd[0]).stem.lower() == "docker"

        # Verify zero orphan containers and clean temporary workspace
        assert _list_orphan_sentinel_containers() == []
        assert list(workspace_dir.iterdir()) == []

    def test_worker_cancellation_stops_real_container_and_cleans_up(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("FINGERPRINT_KEY", "0123456789abcdef" * 4)
        get_settings.cache_clear()

        workspace_dir = tmp_path / "workspaces"
        workspace_dir.mkdir()

        engine = DefaultScannerEngine(
            container_runner=DockerScannerRunner(),
            workspace_base_dir=workspace_dir,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-e2e-cancel",
            scanner=engine,
            heartbeat_interval_sec=0.2,
        )
        scan, job = _create_running_job(
            db_session,
            sample_project,
            worker_id="worker-e2e-cancel",
            files=[
                {
                    "path": f"app/module_{idx}.py",
                    "content": "def f(x: str) -> object:\n    return eval(x)\n",
                    "scanned": True,
                }
                for idx in range(10)
            ],
        )

        saw_running_container = threading.Event()
        cancel_done = threading.Event()

        def cancel_when_container_starts() -> None:
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if _list_orphan_sentinel_containers():
                    saw_running_container.set()
                    break
                time.sleep(0.1)

            with session_factory() as bg_session:
                target_scan = bg_session.get(Scan, scan.id)
                assert target_scan is not None
                target_scan.status = "canceled"
                bg_session.commit()
            cancel_done.set()

        bg = threading.Thread(target=cancel_when_container_starts, daemon=True)
        bg.start()

        processed = worker.process_job(job.id)
        bg.join(timeout=5.0)

        assert cancel_done.is_set()
        assert saw_running_container.is_set(), "Container did not start before cancellation window"
        assert processed is not None
        assert processed.status == "failed"
        assert "canceled" in (processed.last_error or "").lower()

        db_session.refresh(scan)
        assert scan.status == "canceled"

        assert _list_orphan_sentinel_containers() == []
        assert list(workspace_dir.iterdir()) == []

    def test_missing_image_retries_as_docker_unavailable_without_host_fallback(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("SCANNER_DOCKER_IMAGE", "sentinel-scanner:missing-e2e-tag")
        get_settings.cache_clear()

        def forbid_host_subprocess(**kwargs: Any) -> CommandResult:
            raise AssertionError(f"Host scanner subprocess must not be invoked: {kwargs}")

        monkeypatch.setattr("app.worker.semgrep.run_command_bounded", forbid_host_subprocess)
        monkeypatch.setattr("app.worker.gitleaks.run_command_bounded", forbid_host_subprocess)

        workspace_dir = tmp_path / "workspaces"
        workspace_dir.mkdir()

        engine = DefaultScannerEngine(
            container_runner=DockerScannerRunner(),
            workspace_base_dir=workspace_dir,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-e2e-bad-image",
            scanner=engine,
        )
        scan, job = _create_running_job(
            db_session,
            sample_project,
            worker_id="worker-e2e-bad-image",
            files=[{"path": "app/main.py", "content": "x = eval('1')\n", "scanned": True}],
        )

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "queued"

        db_session.refresh(scan)
        assert scan.status == "queued"
        assert scan.error_code == "DOCKER_UNAVAILABLE"
        assert _list_orphan_sentinel_containers() == []
        assert list(workspace_dir.iterdir()) == []

    def test_invalid_docker_config_fails_non_retryably_without_host_fallback(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("SCANNER_MEMORY_LIMIT", "invalid-mem")
        get_settings.cache_clear()

        def forbid_host_subprocess(**kwargs: Any) -> CommandResult:
            raise AssertionError(f"Host scanner subprocess must not be invoked: {kwargs}")

        monkeypatch.setattr("app.worker.semgrep.run_command_bounded", forbid_host_subprocess)
        monkeypatch.setattr("app.worker.gitleaks.run_command_bounded", forbid_host_subprocess)

        workspace_dir = tmp_path / "workspaces"
        workspace_dir.mkdir()

        engine = DefaultScannerEngine(
            workspace_base_dir=workspace_dir,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-e2e-bad-config",
            scanner=engine,
        )
        scan, job = _create_running_job(
            db_session,
            sample_project,
            worker_id="worker-e2e-bad-config",
            files=[{"path": "app/main.py", "content": "x = eval('1')\n", "scanned": True}],
        )

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "failed"

        db_session.refresh(scan)
        assert scan.status == "failed"
        assert scan.error_code == "DOCKER_CONFIG_ERROR"
        assert _list_orphan_sentinel_containers() == []
        assert list(workspace_dir.iterdir()) == []

    def test_scanner_failure_inside_container_fails_job_and_cleans_up(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("FINGERPRINT_KEY", "0123456789abcdef" * 4)
        get_settings.cache_clear()

        def forbid_host_subprocess(**kwargs: Any) -> CommandResult:
            raise AssertionError(f"Host scanner subprocess must not be invoked: {kwargs}")

        monkeypatch.setattr("app.worker.semgrep.run_command_bounded", forbid_host_subprocess)
        monkeypatch.setattr("app.worker.gitleaks.run_command_bounded", forbid_host_subprocess)

        workspace_dir = tmp_path / "workspaces"
        workspace_dir.mkdir()
        bad_rules = tmp_path / "invalid_semgrep.yaml"
        bad_rules.write_text("rules:\n  - id: broken\n    pattern: [\n", encoding="utf-8")
        bad_gitleaks = tmp_path / "invalid_gitleaks.toml"
        bad_gitleaks.write_text("[broken_toml\n", encoding="utf-8")

        runner = DockerScannerRunner()
        composite = CompositeScannerEngine(
            scanners={
                "semgrep": SemgrepScannerAdapter(
                    rules_path=bad_rules,
                    container_runner=runner,
                    workspace_base_dir=workspace_dir,
                ),
                "gitleaks": GitleaksScannerAdapter(
                    config_path=bad_gitleaks,
                    fingerprint_key="0123456789abcdef" * 4,
                    container_runner=runner,
                    workspace_base_dir=workspace_dir,
                ),
            },
            container_runner=runner,
            workspace_base_dir=workspace_dir,
        )
        engine = DefaultScannerEngine(
            scanner=composite,
            container_runner=runner,
            workspace_base_dir=workspace_dir,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-e2e-scanner-fail",
            scanner=engine,
        )
        scan, job = _create_running_job(
            db_session,
            sample_project,
            worker_id="worker-e2e-scanner-fail",
            files=[{"path": "app/main.py", "content": "x = eval('1')\n", "scanned": True}],
        )

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "failed"

        db_session.refresh(scan)
        assert scan.status == "failed"
        assert scan.error_code is not None
        assert _list_orphan_sentinel_containers() == []
        assert list(workspace_dir.iterdir()) == []
