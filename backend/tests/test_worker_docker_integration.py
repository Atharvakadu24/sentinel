"""Worker-level integration tests for DefaultScannerEngine and DockerScannerRunner."""

from __future__ import annotations

import json
import secrets
import threading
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
from app.core.config import get_settings
from app.db.base import Base, utc_now
from app.db.models import Job, Project, Scan, User
from app.db.models.scan import ScanFinding
from app.worker.container_runner import (
    CONTAINER_OUT_PATH,
    CONTAINER_SRC_PATH,
    DockerScannerRunner,
)
from app.worker.runner import JobWorker
from app.worker.scanner import DefaultScannerEngine, ScanJobPayload, ScannedFile
from app.worker.subprocess_runner import CommandResult, CommandStatus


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
    user = User(github_user_id=990011, github_login="docker-worker-user")
    db_session.add(user)
    db_session.flush()
    project = Project(
        name="docker-worker-repo",
        owner_user_id=user.id,
        kind="manual",
        full_name="org/docker-worker-repo",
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
    worker_id: str = "worker-docker-test",
    code: str = "def f(x):\n    return eval(x)\n",
) -> tuple[Scan, Job]:
    now = utc_now()
    scan = Scan(
        project_id=project.id,
        trigger="manual",
        trigger_key=f"docker-test-{uuid.uuid4()}",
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
            "files": [{"path": "app/main.py", "content": code, "scanned": True}],
            "run_ai": False,
        },
    )
    session.add(job)
    session.commit()
    session.refresh(scan)
    session.refresh(job)
    return scan, job


def _cmd_ok(args: list[str], *, exit_code: int = 0, stdout: bytes = b"") -> CommandResult:
    return CommandResult(
        command=tuple(args),
        status=CommandStatus.SUCCESS,
        exit_code=exit_code,
        stdout=stdout,
        stderr=b"",
        duration_ms=5.0,
    )


class TestWorkerExecutionModes:
    def test_disabled_mode_fails_closed_with_isolation_unavailable(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "disabled")
        get_settings.cache_clear()

        worker = JobWorker(session_factory=session_factory, worker_id="worker-docker-test")
        scan, job = _create_running_job(db_session, sample_project)

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "failed"
        assert "isolation" in (processed.last_error or "").lower()

        db_session.refresh(scan)
        assert scan.status == "failed"
        assert scan.error_code == "ISOLATION_UNAVAILABLE"

    def test_docker_mode_runs_exclusively_via_docker_and_persists_findings(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("FINGERPRINT_KEY", secrets.token_hex(32))
        get_settings.cache_clear()

        fake_secret = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
        code = f'TOKEN = "{fake_secret}"\neval(input())\n'

        recorded_binaries: list[str] = []

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            recorded_binaries.append(Path(args[0]).stem.lower())
            if args[1:3] == ["image", "inspect"]:
                return _cmd_ok(args, exit_code=0)
            if args[1] == "run" and "semgrep" in args:
                semgrep_json = {
                    "results": [
                        {
                            "check_id": "sentinel.python.injection.eval-exec",
                            "path": f"{CONTAINER_SRC_PATH}/app/main.py",
                            "start": {"line": 2, "col": 1},
                            "end": {"line": 2, "col": 14},
                            "extra": {
                                "message": "Dangerous eval()",
                                "severity": "ERROR",
                                "metadata": {
                                    "category": "security",
                                    "confidence": "HIGH",
                                    "severity": "HIGH",
                                    "cwe": ["CWE-95"],
                                    "owasp": ["A03:2021 - Injection"],
                                },
                            },
                        }
                    ],
                    "errors": [],
                }
                return _cmd_ok(args, exit_code=1, stdout=json.dumps(semgrep_json).encode("utf-8"))
            if args[1] == "run" and "gitleaks" in args:
                out_mount = next(a for a in args if a.endswith(f":{CONTAINER_OUT_PATH}:rw"))
                host_out = Path(out_mount.rsplit(f":{CONTAINER_OUT_PATH}:rw", 1)[0])
                (host_out / "gitleaks-report.json").write_text(
                    json.dumps(
                        [
                            {
                                "RuleID": "github-pat",
                                "Description": "GitHub PAT",
                                "File": f"{CONTAINER_SRC_PATH}/app/main.py",
                                "StartLine": 1,
                                "EndLine": 1,
                                "StartColumn": 9,
                                "EndColumn": 49,
                                "Secret": fake_secret,
                                "Match": f'TOKEN = "{fake_secret}"',
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                return _cmd_ok(args, exit_code=1)
            return _cmd_ok(args)

        container_runner = DockerScannerRunner(docker_bin="docker", runner=fake_runner)
        engine = DefaultScannerEngine(
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-docker-test",
            scanner=engine,
        )
        scan, job = _create_running_job(db_session, sample_project, code=code)

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "succeeded"

        # Never invoked host semgrep or gitleaks directly
        assert recorded_binaries
        assert all(b == "docker" for b in recorded_binaries)

        db_session.refresh(scan)
        assert scan.status == "succeeded"
        findings = db_session.scalars(
            select(ScanFinding).where(ScanFinding.scan_id == scan.id)
        ).all()
        assert len(findings) == 2
        for f in findings:
            assert fake_secret not in (f.snippet or "")
            assert fake_secret not in (f.description or "")

    def test_host_unsafe_prohibited_in_production(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        engine = DefaultScannerEngine(execution_mode="host_unsafe")
        # Construct Settings in production mode via monkeypatch on get_settings
        monkeypatch.setattr(
            "app.worker.scanner.get_settings",
            lambda: type(
                "ProdSettings",
                (),
                {
                    "APP_ENV": "production",
                    "SCANNER_EXECUTION_MODE": "host_unsafe",
                    "SCANNER_TEMP_DIR": "/tmp/sentinel",
                },
            )(),
        )
        res = engine.scan(
            ScanJobPayload(files=[ScannedFile(path="app/a.py", content="x = 1\n", scanned=True)])
        )
        assert res.status.value == "failed"
        assert res.error_code == "UNSAFE_MODE_PROHIBITED"
        assert res.retryable is False


class TestWorkerDockerFailuresAndCancellation:
    def test_docker_config_error_is_non_retryable(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        monkeypatch.setenv("SCANNER_DOCKER_IMAGE", "invalid..image")
        get_settings.cache_clear()

        worker = JobWorker(session_factory=session_factory, worker_id="worker-docker-test")
        scan, job = _create_running_job(db_session, sample_project)

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "failed"
        assert "configuration" in (processed.last_error or "").lower()

        db_session.refresh(scan)
        assert scan.status == "failed"
        assert scan.error_code == "DOCKER_CONFIG_ERROR"

    def test_docker_unavailable_is_retryable_and_never_falls_back(
        self,
        session_factory: sessionmaker[Session],
        db_session: Session,
        sample_project: Project,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        get_settings.cache_clear()

        def unavailable_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            return CommandResult(
                command=tuple(args),
                status=CommandStatus.NONZERO_EXIT,
                exit_code=1,
                stdout=b"",
                stderr=b"Cannot connect to Docker daemon",
                duration_ms=2.0,
            )

        container_runner = DockerScannerRunner(docker_bin="docker", runner=unavailable_runner)
        engine = DefaultScannerEngine(
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-docker-test",
            scanner=engine,
        )
        scan, job = _create_running_job(db_session, sample_project)

        processed = worker.process_job(job.id)
        assert processed is not None
        assert processed.status == "queued"
        assert "unavailable" in (processed.last_error or "").lower()

        db_session.refresh(scan)
        assert scan.status == "queued"
        assert scan.error_code == "DOCKER_UNAVAILABLE"

    def test_worker_cancellation_propagates_to_docker_rm_f(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setenv("SCANNER_EXECUTION_MODE", "docker")
        get_settings.cache_clear()

        rm_calls: list[list[str]] = []
        cancel_event = threading.Event()

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            if args[1:3] == ["image", "inspect"]:
                return _cmd_ok(args, exit_code=0)
            if args[1] == "run":
                cancel_event.set()
                return CommandResult(
                    command=tuple(args),
                    status=CommandStatus.NONZERO_EXIT,
                    exit_code=137,
                    stdout=b"",
                    stderr=b"",
                    duration_ms=10.0,
                )
            if args[1] == "rm":
                rm_calls.append(args)
            return _cmd_ok(args)

        container_runner = DockerScannerRunner(docker_bin="docker", runner=fake_runner)
        engine = DefaultScannerEngine(
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        res = engine.scan(
            ScanJobPayload(files=[ScannedFile(path="app/a.py", content="x = 1\n", scanned=True)]),
            cancel_event=cancel_event,
        )
        assert res.status.value == "failed"
        assert res.error_code == "SCAN_CANCELED"
        assert rm_calls and rm_calls[0][1:3] == ["rm", "-f"]
