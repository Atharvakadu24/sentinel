"""Comprehensive tests for GitHub PR review summary publishing and idempotency."""

from __future__ import annotations

import base64
import json
import secrets
import threading
import uuid
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.db.base import Base, utc_now
from app.db.models.finding import Finding
from app.db.models.project import GitHubInstallation, Project
from app.db.models.scan import Job, Scan, ScanFinding
from app.db.models.user import User
from app.domain.findings import (
    CanonicalFinding,
    FindingConfidence,
    FindingSeverity,
    FindingSource,
    VerificationStatus,
)
from app.services.github_client import GitHubAppClient
from app.services.job_service import claim_next_job
from app.services.pr_review_publisher import (
    MAX_FINDINGS_IN_COMMENT,
    MAX_PR_PUBLISH_ATTEMPTS,
    _pr_publish_coordination_lock,
    build_pr_summary_marker,
    compute_pr_advisory_lock_keys,
    publish_pr_review_summary,
    recover_pending_pr_reports,
)
from app.worker.runner import JobWorker
from app.worker.scanner import ScanExecutionResult, ScanJobPayload, ScanStatus
from tests.test_github_client import _generate_rsa_keypair

_TEST_KEY = _generate_rsa_keypair(2048)


@pytest.fixture()
def session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _seed_pr_scan(
    session: Session,
    *,
    status: str = "succeeded",
    report_status: str = "pending",
    pr_number: int = 42,
    findings_count: int = 1,
    in_diff: bool = True,
    error_code: str | None = None,
    custom_title: str | None = None,
    custom_path: str | None = None,
) -> tuple[User, GitHubInstallation, Project, Scan]:
    user = User(github_user_id=101, github_login="octocat", display_name="Octo Cat")
    session.add(user)
    session.flush()

    inst = GitHubInstallation(
        installation_id=777,
        owner_user_id=user.id,
        account_login="octocat",
        account_type="User",
        status="active",
        permissions={"pull_requests": "write", "contents": "read"},
    )
    session.add(inst)
    session.flush()

    project = Project(
        owner_user_id=user.id,
        kind="github",
        name="demo-repo",
        installation_id=inst.id,
        github_repo_id=888,
        full_name="octocat/demo-repo",
        default_branch="main",
        status="active",
    )
    session.add(project)
    session.flush()

    scan = Scan(
        project_id=project.id,
        created_by_user_id=user.id,
        trigger="pull_request",
        trigger_key=f"pr:{pr_number}:{secrets.token_hex(6)}",
        pr_number=pr_number,
        head_sha="a" * 40,
        base_sha="b" * 40,
        pr_title="Harden auth flow",
        status=status,
        report_status=report_status,
        error_code=error_code,
        files_summary=[{"path": "src/app.py", "scanned": True}],
        counts={"critical": 0, "high": findings_count, "medium": 0, "low": 0, "info": 0},
        finished_at=utc_now() if status in ("succeeded", "partial") else None,
    )
    session.add(scan)
    session.flush()

    for idx in range(findings_count):
        fp = f"{idx:064x}"
        title = custom_title or f"Dangerous eval call #{idx}"
        fpath = custom_path or f"src/file_{idx}.py"
        finding = Finding(
            project_id=project.id,
            fingerprint=fp,
            rule_id="sentinel.python.injection.eval-exec",
            source="semgrep",
            category="injection",
            title=title,
            file_path=fpath,
            status="open",
            first_seen_scan_id=scan.id,
            last_seen_scan_id=scan.id,
        )
        session.add(finding)
        session.flush()

        sf = ScanFinding(
            scan_id=scan.id,
            finding_id=finding.id,
            severity="high",
            confidence="high",
            verification_status="scanner_detected",
            start_line=10 + idx,
            end_line=10 + idx,
            snippet="eval(input())",
            in_diff=in_diff,
            description=title,
            remediation="Avoid eval()",
        )
        session.add(sf)

    session.commit()
    return user, inst, project, scan


def _make_client_factory(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    max_retries: int = 2,
) -> Callable[[], GitHubAppClient]:
    def _factory() -> GitHubAppClient:
        return GitHubAppClient(
            app_id=12345,
            private_key=_TEST_KEY,
            transport=httpx.MockTransport(handler),
            max_retries=max_retries,
            sleep_fn=lambda _s: None,
        )

    return _factory


def _test_settings() -> Settings:
    return Settings(
        FRONTEND_ORIGIN="https://sentinel.example.com",
        GITHUB_APP_SLUG="sentinel",
    )


class TestPRReviewPublisher:
    def test_initial_comment_creation_and_idempotent_rescan(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, project, scan1 = _seed_pr_scan(session, findings_count=1)

        comments_store: list[dict[str, Any]] = []
        next_id = 100

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal next_id
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_test_token_1234567890"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    return httpx.Response(200, json=comments_store)
                if request.method == "POST":
                    payload = json.loads(request.content.decode("utf-8"))
                    next_id += 1
                    item = {
                        "id": next_id,
                        "body": payload["body"],
                        "html_url": f"https://github.com/octocat/demo-repo/pull/42#issuecomment-{next_id}",
                        "user": {"login": "sentinel[bot]", "type": "Bot"},
                    }
                    comments_store.append(item)
                    return httpx.Response(201, json=item)
            if request.url.path.startswith("/repos/octocat/demo-repo/issues/comments/"):
                cid = int(request.url.path.rsplit("/", 1)[-1])
                if request.method == "PATCH":
                    payload = json.loads(request.content.decode("utf-8"))
                    for c in comments_store:
                        if c["id"] == cid:
                            c["body"] = payload["body"]
                            return httpx.Response(200, json=c)
                    return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(404)

        factory = _make_client_factory(handler)
        res1 = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan1.id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert res1.status == "published"
        assert res1.action == "created"
        assert len(comments_store) == 1
        marker = build_pr_summary_marker(project.id, 42)
        assert marker in comments_store[0]["body"]
        assert f"https://sentinel.example.com/scans/{scan1.id}" in comments_store[0]["body"]

        # Repeated publish on same scan is idempotent (skipped)
        res_dup = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan1.id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert res_dup.status == "skipped"
        assert len(comments_store) == 1

        # Second scan on same PR updates existing comment and computes resolved findings
        with session_factory() as session:
            scan2 = Scan(
                project_id=project.id,
                trigger="pull_request",
                trigger_key=f"pr:42:{secrets.token_hex(6)}",
                pr_number=42,
                head_sha="c" * 40,
                base_sha="b" * 40,
                status="succeeded",
                report_status="pending",
                files_summary=[{"path": "src/app.py", "scanned": True}],
                counts={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                finished_at=utc_now(),
            )
            session.add(scan2)
            session.commit()
            scan2_id = scan2.id

        res2 = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan2_id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert res2.status == "published"
        assert res2.action == "updated"
        assert res2.comment_id == res1.comment_id
        assert len(comments_store) == 1
        assert "No Findings Detected" in comments_store[0]["body"]
        assert "Resolved Since Previous PR Scan | 1" in comments_store[0]["body"]

    def test_pagination_multiple_duplicates_and_deleted_comment_recovery(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, project, scan = _seed_pr_scan(session, findings_count=1)

        marker = build_pr_summary_marker(project.id, 42)
        deleted_ids: list[int] = []
        force_404_on_patch = True
        created_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal force_404_on_patch, created_calls
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_test_token_paginated"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    page = request.url.params.get("page")
                    if page is None:
                        return httpx.Response(
                            200,
                            headers={
                                "Link": '<https://api.github.com/repos/octocat/demo-repo/issues/42/comments?per_page=100&page=2>; rel="next"'
                            },
                            json=[
                                {
                                    "id": 1,
                                    "body": "Unrelated reviewer comment",
                                    "user": {"login": "alice", "type": "User"},
                                },
                                {
                                    "id": 2,
                                    "body": f"{marker}\nOld summary 1",
                                    "user": {"login": "sentinel[bot]", "type": "Bot"},
                                },
                            ],
                        )
                    return httpx.Response(
                        200,
                        json=[
                            {
                                "id": 3,
                                "body": f"{marker}\nDuplicate summary 2",
                                "user": {"login": "sentinel[bot]", "type": "Bot"},
                            },
                        ],
                    )
                if request.method == "POST":
                    created_calls += 1
                    payload = json.loads(request.content.decode("utf-8"))
                    return httpx.Response(201, json={"id": 999, "body": payload["body"]})
            if (
                request.url.path == "/repos/octocat/demo-repo/issues/comments/2"
                and request.method == "PATCH"
                and force_404_on_patch
            ):
                return httpx.Response(404, json={"message": "Not Found"})
            if (
                request.url.path == "/repos/octocat/demo-repo/issues/comments/3"
                and request.method == "DELETE"
            ):
                deleted_ids.append(3)
                return httpx.Response(204)
            return httpx.Response(404)

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan.id,
            github_client_factory=_make_client_factory(handler),
            settings=_test_settings(),
        )
        assert res.status == "published"
        assert res.action == "recreated"
        assert res.comment_id == 999
        assert res.duplicates_deleted == 1
        assert deleted_ids == [3]
        assert created_calls == 1

    def test_expired_token_rate_limit_and_transient_retries(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, _, scan = _seed_pr_scan(session, findings_count=1)

        token_counter = 0
        get_attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal token_counter, get_attempts
            if request.url.path == "/app/installations/777/access_tokens":
                token_counter += 1
                return httpx.Response(201, json={"token": f"ghs_tok_{token_counter}"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    get_attempts += 1
                    if get_attempts == 1:
                        return httpx.Response(401, json={"message": "Bad credentials"})
                    if get_attempts == 2:
                        return httpx.Response(
                            429,
                            headers={"Retry-After": "1"},
                            json={"message": "API rate limit exceeded"},
                        )
                    if get_attempts == 3:
                        return httpx.Response(503, json={"message": "Service Unavailable"})
                    return httpx.Response(200, json=[])
                if request.method == "POST":
                    payload = json.loads(request.content.decode("utf-8"))
                    return httpx.Response(201, json={"id": 500, "body": payload["body"]})
            return httpx.Response(404)

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan.id,
            github_client_factory=_make_client_factory(handler, max_retries=3),
            settings=_test_settings(),
        )
        assert res.status == "published"
        assert res.comment_id == 500
        assert token_counter == 2
        assert get_attempts == 4

    def test_permission_failure_does_not_corrupt_completed_scan(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, _, scan = _seed_pr_scan(session, findings_count=1)

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app":
                return httpx.Response(200, json={"slug": "sentinel"})
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_perm_test_token"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                return httpx.Response(
                    403, json={"message": "Resource not accessible by integration"}
                )
            return httpx.Response(404)

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan.id,
            github_client_factory=_make_client_factory(handler),
            settings=_test_settings(),
        )
        assert res.status == "failed"
        assert res.error_message is not None
        assert "ghs_perm_test_token" not in res.error_message

        with session_factory() as session:
            refreshed = session.get(Scan, scan.id)
            assert refreshed is not None
            assert refreshed.status == "succeeded"
            assert refreshed.report_status == "failed"
            assert refreshed.report_error is not None

    def test_partial_and_failed_scan_behavior(self, session_factory: sessionmaker[Session]) -> None:
        with session_factory() as session:
            _, _, project, partial_scan = _seed_pr_scan(
                session,
                status="partial",
                error_code="AI_BUDGET_EXCEEDED",
                findings_count=1,
            )
            failed_scan = Scan(
                project_id=project.id,
                trigger="pull_request",
                trigger_key=f"pr:43:{secrets.token_hex(6)}",
                pr_number=43,
                head_sha="d" * 40,
                status="failed",
                report_status="pending",
            )
            session.add(failed_scan)
            session.commit()
            failed_scan_id = failed_scan.id

        posted_bodies: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app":
                return httpx.Response(200, json={"slug": "sentinel"})
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_partial_test"})
            if request.url.path.endswith("/comments"):
                if request.method == "GET":
                    return httpx.Response(200, json=[])
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    posted_bodies.append(body)
                    return httpx.Response(201, json={"id": 601, "body": body})
            return httpx.Response(404)

        factory = _make_client_factory(handler)
        res_failed = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=failed_scan_id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert res_failed.status == "skipped"
        assert len(posted_bodies) == 0

        res_partial = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=partial_scan.id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert res_partial.status == "published"
        assert len(posted_bodies) == 1
        assert "Partial Analysis Notice" in posted_bodies[0]
        assert (
            "AI\\_BUDGET\\_EXCEEDED" in posted_bodies[0] or "AI_BUDGET_EXCEEDED" in posted_bodies[0]
        )

    def test_markdown_escaping_secret_redaction_and_large_finding_cap(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        fake_ghp = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
        with session_factory() as session:
            _, _, _, scan = _seed_pr_scan(
                session,
                findings_count=MAX_FINDINGS_IN_COMMENT + 5,
                custom_title=f"Leak | [click](https://evil.test) <script>alert(1)</script> `{fake_ghp}`\ninjected",
                custom_path="src/evil|path`name.py",
            )

        captured_bodies: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app":
                return httpx.Response(200, json={"slug": "sentinel"})
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_escape_test"})
            if request.url.path.endswith("/comments"):
                if request.method == "GET":
                    return httpx.Response(200, json=[])
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    captured_bodies.append(body)
                    return httpx.Response(201, json={"id": 701, "body": body})
            return httpx.Response(404)

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan.id,
            github_client_factory=_make_client_factory(handler),
            settings=_test_settings(),
        )
        assert res.status == "published"
        body = captured_bodies[0]
        assert fake_ghp not in body
        assert "<script>" not in body
        assert (
            f"Showing top {MAX_FINDINGS_IN_COMMENT} of {MAX_FINDINGS_IN_COMMENT + 5} findings"
            in body
        )

    def test_concurrent_publishing_creates_single_comment(self, tmp_path: Path) -> None:
        db_file = tmp_path / "concurrent_publish.db"
        file_engine = create_engine(
            f"sqlite:///{db_file}",
            connect_args={"check_same_thread": False},
        )
        Base.metadata.create_all(file_engine)
        file_session_factory = sessionmaker(
            bind=file_engine, autoflush=False, expire_on_commit=False
        )

        with file_session_factory() as session:
            _, _, project, scan1 = _seed_pr_scan(session, findings_count=1)
            scan2 = Scan(
                project_id=project.id,
                trigger="pull_request",
                trigger_key=f"pr:42:{secrets.token_hex(6)}",
                pr_number=42,
                head_sha="e" * 40,
                status="succeeded",
                report_status="pending",
                finished_at=utc_now(),
            )
            session.add(scan2)
            session.commit()
            scan2_id = scan2.id

        comments_store: list[dict[str, Any]] = []
        store_lock = threading.Lock()
        next_id = 800

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal next_id
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_concurrent_test"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    with store_lock:
                        return httpx.Response(200, json=list(comments_store))
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    with store_lock:
                        next_id += 1
                        item = {
                            "id": next_id,
                            "body": body,
                            "user": {"login": "sentinel[bot]", "type": "Bot"},
                        }
                        comments_store.append(item)
                        return httpx.Response(201, json=item)
            if (
                request.url.path.startswith("/repos/octocat/demo-repo/issues/comments/")
                and request.method == "PATCH"
            ):
                cid = int(request.url.path.rsplit("/", 1)[-1])
                body = json.loads(request.content.decode("utf-8"))["body"]
                with store_lock:
                    for c in comments_store:
                        if c["id"] == cid:
                            c["body"] = body
                            return httpx.Response(200, json=c)
                return httpx.Response(404)
            return httpx.Response(404)

        factory = _make_client_factory(handler)
        results: list[str] = []

        def _worker(sid: uuid.UUID) -> None:
            r = publish_pr_review_summary(
                session_factory=file_session_factory,
                scan_id=sid,
                github_client_factory=factory,
                settings=_test_settings(),
            )
            results.append(r.status)

        t1 = threading.Thread(target=_worker, args=(scan1.id,))
        t2 = threading.Thread(target=_worker, args=(scan2_id,))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        assert len(comments_store) == 1
        assert all(s in ("published", "skipped") for s in results)

    def test_job_worker_publishes_pr_summary_end_to_end(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, _, scan = _seed_pr_scan(session, status="queued", findings_count=0)
            job = Job(
                scan_id=scan.id,
                type="github_pr_scan",
                status="queued",
                payload={
                    "installation_id": 777,
                    "github_repo_id": 888,
                    "full_name": "octocat/demo-repo",
                    "pr_number": 42,
                    "head_sha": "a" * 40,
                    "base_sha": "b" * 40,
                    "run_ai": False,
                },
            )
            session.add(job)
            session.commit()
            scan_id = scan.id

        with session_factory() as session:
            claimed = claim_next_job(session, worker_id="worker-pr-pub-test")
            assert claimed is not None
            job_id = claimed.id

        created_comments: list[str] = []
        encoded_py = base64.b64encode(b"eval(input())\n").decode("ascii")

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app":
                return httpx.Response(200, json={"slug": "sentinel"})
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_worker_e2e_test"})
            if request.url.path == "/repos/octocat/demo-repo/pulls/42/files":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "filename": "app/main.py",
                            "status": "modified",
                            "patch": "@@ -1,1 +1,1 @@\n+eval(input())",
                        }
                    ],
                )
            if request.url.path == "/repos/octocat/demo-repo/contents/app/main.py":
                return httpx.Response(
                    200,
                    json={
                        "type": "file",
                        "size": 14,
                        "sha": "e" * 40,
                        "encoding": "base64",
                        "content": encoded_py,
                    },
                )
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    return httpx.Response(200, json=[])
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    created_comments.append(body)
                    return httpx.Response(201, json={"id": 901, "body": body})
            return httpx.Response(404)

        class _FakeScanner:
            def scan(self, payload: ScanJobPayload) -> ScanExecutionResult:
                return ScanExecutionResult(
                    status=ScanStatus.SUCCEEDED,
                    findings=[
                        CanonicalFinding(
                            source=FindingSource.SEMGREP,
                            rule_id="sentinel.python.injection.eval-exec",
                            category="injection",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.HIGH,
                            verification_status=VerificationStatus.SCANNER_DETECTED,
                            title="Dangerous eval()",
                            description="Avoid eval() on untrusted input.",
                            remediation="Use ast.literal_eval() or explicit parsing.",
                            file_path="app/main.py",
                            start_line=1,
                            end_line=1,
                            snippet="eval(input())",
                            in_diff=True,
                            fingerprint="f" * 64,
                        )
                    ],
                    counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                )

        worker = JobWorker(
            session_factory=session_factory,
            worker_id="worker-pr-pub-test",
            scanner=_FakeScanner(),
            github_client_factory=_make_client_factory(handler),
        )
        completed = worker.process_job(job_id)
        assert completed is not None
        assert completed.status == "succeeded"

        assert len(created_comments) == 1
        assert "Dangerous eval()" in created_comments[0]

        with session_factory() as session:
            refreshed = session.get(Scan, scan_id)
            assert refreshed is not None
            assert refreshed.status == "succeeded"
            assert refreshed.report_status == "published"
            assert refreshed.report_error is None

    def test_ownership_refuses_to_modify_or_delete_spoofed_comments(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, project, scan = _seed_pr_scan(session, findings_count=1)

        marker = build_pr_summary_marker(project.id, 42)
        mutated_or_deleted: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_ownership_test"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    return httpx.Response(
                        200,
                        json=[
                            {
                                "id": 10,
                                "body": f"{marker}\nSpoofed by human",
                                "user": {"login": "attacker", "type": "User"},
                            },
                            {
                                "id": 11,
                                "body": f"{marker}\nSpoofed by other bot",
                                "user": {"login": "other-bot[bot]", "type": "Bot"},
                            },
                            {
                                "id": 12,
                                "body": f"{marker}\nMissing user metadata",
                            },
                        ],
                    )
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    return httpx.Response(
                        201,
                        json={
                            "id": 900,
                            "body": body,
                            "user": {"login": "sentinel[bot]", "type": "Bot"},
                        },
                    )
            if request.url.path.startswith("/repos/octocat/demo-repo/issues/comments/"):
                mutated_or_deleted.append((request.method, request.url.path))
                return httpx.Response(200, json={})
            return httpx.Response(404)

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan.id,
            github_client_factory=_make_client_factory(handler),
            settings=_test_settings(),
        )
        assert res.status == "published"
        assert res.action == "created"
        assert res.comment_id == 900
        assert res.duplicates_deleted == 0
        assert mutated_or_deleted == []

    def test_missing_app_slug_fails_closed_when_get_app_unavailable(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, project, scan = _seed_pr_scan(session, findings_count=1)

        marker = build_pr_summary_marker(project.id, 42)
        patched_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app":
                return httpx.Response(500, json={"message": "Internal error"})
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_fail_closed_ownership"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if request.method == "GET":
                    return httpx.Response(
                        200,
                        json=[
                            {
                                "id": 15,
                                "body": f"{marker}\nExisting comment",
                                "user": {"login": "sentinel[bot]", "type": "Bot"},
                            }
                        ],
                    )
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    return httpx.Response(201, json={"id": 902, "body": body})
            if request.url.path.startswith("/repos/octocat/demo-repo/issues/comments/"):
                patched_paths.append(request.url.path)
            return httpx.Response(404)

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=scan.id,
            github_client_factory=_make_client_factory(handler, max_retries=0),
            settings=Settings(FRONTEND_ORIGIN="https://sentinel.example.com", GITHUB_APP_SLUG=None),
        )
        assert res.status == "published"
        assert res.action == "created"
        assert patched_paths == []

    def test_durable_recovery_retries_transient_and_skips_permanent_errors(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        with session_factory() as session:
            _, _, project, transient_scan = _seed_pr_scan(session, findings_count=1)
            perm_scan = Scan(
                project_id=project.id,
                trigger="pull_request",
                trigger_key=f"pr:44:{secrets.token_hex(6)}",
                pr_number=44,
                head_sha="f" * 40,
                status="succeeded",
                report_status="pending",
                finished_at=utc_now(),
            )
            session.add(perm_scan)
            session.commit()
            perm_scan_id = perm_scan.id

        fail_transient = True
        perm_calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal perm_calls
            if request.url.path == "/app/installations/777/access_tokens":
                return httpx.Response(201, json={"token": "ghs_recovery_test"})
            if request.url.path == "/repos/octocat/demo-repo/issues/42/comments":
                if fail_transient:
                    return httpx.Response(503, json={"message": "Upstream unavailable"})
                if request.method == "GET":
                    return httpx.Response(200, json=[])
                if request.method == "POST":
                    body = json.loads(request.content.decode("utf-8"))["body"]
                    return httpx.Response(201, json={"id": 910, "body": body})
            if request.url.path == "/repos/octocat/demo-repo/issues/44/comments":
                perm_calls += 1
                return httpx.Response(403, json={"message": "Forbidden"})
            return httpx.Response(404)

        factory = _make_client_factory(handler, max_retries=0)
        r_trans = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=transient_scan.id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert r_trans.status == "failed"
        assert r_trans.retryable is True

        r_perm = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=perm_scan_id,
            github_client_factory=factory,
            settings=_test_settings(),
        )
        assert r_perm.status == "failed"
        assert r_perm.retryable is False
        assert perm_calls == 1

        early = recover_pending_pr_reports(
            session_factory=session_factory,
            github_client_factory=factory,
            settings=_test_settings(),
            now=utc_now(),
        )
        assert early == []
        assert perm_calls == 1

        fail_transient = False
        recovered = recover_pending_pr_reports(
            session_factory=session_factory,
            github_client_factory=factory,
            settings=_test_settings(),
            now=utc_now() + timedelta(minutes=10),
        )
        assert len(recovered) == 1
        assert recovered[0].status == "published"
        assert recovered[0].comment_id == 910
        assert perm_calls == 1

        with session_factory() as session:
            refreshed = session.get(Scan, transient_scan.id)
            assert refreshed is not None
            assert refreshed.report_status == "published"
            assert refreshed.components is not None
            assert refreshed.components["pr_report"]["attempts"] == 2
            assert MAX_PR_PUBLISH_ATTEMPTS >= 2

    def test_stale_older_scan_cannot_overwrite_newer_completed_scan(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        now = utc_now()
        with session_factory() as session:
            _, _, project, older_scan = _seed_pr_scan(session, findings_count=1)
            older_scan.created_at = now - timedelta(minutes=5)
            newer_scan = Scan(
                project_id=project.id,
                trigger="pull_request",
                trigger_key=f"pr:42:{secrets.token_hex(6)}",
                pr_number=42,
                head_sha="9" * 40,
                status="succeeded",
                report_status="pending",
                created_at=now,
                finished_at=now,
            )
            session.add(newer_scan)
            session.commit()

        http_calls = 0

        def handler(_request: httpx.Request) -> httpx.Response:
            nonlocal http_calls
            http_calls += 1
            return httpx.Response(200, json=[])

        res = publish_pr_review_summary(
            session_factory=session_factory,
            scan_id=older_scan.id,
            github_client_factory=_make_client_factory(handler),
            settings=_test_settings(),
        )
        assert res.status == "skipped"
        assert http_calls == 0

        with session_factory() as session:
            refreshed_old = session.get(Scan, older_scan.id)
            assert refreshed_old is not None
            assert refreshed_old.report_status == "not_applicable"

    def test_postgresql_advisory_lock_acquired_and_released_across_publish(
        self, session_factory: sessionmaker[Session]
    ) -> None:
        project_id = uuid.uuid4()
        k1_a, k2_a = compute_pr_advisory_lock_keys(project_id, 42)
        k1_b, k2_b = compute_pr_advisory_lock_keys(project_id, 43)
        assert (k1_a, k2_a) != (k1_b, k2_b)

        executed_sql: list[str] = []
        mock_conn = MagicMock()
        mock_conn.execute.side_effect = lambda stmt, *_args, **_kwargs: executed_sql.append(
            str(stmt)
        )
        mock_pg_engine = MagicMock()
        mock_pg_engine.dialect.name = "postgresql"
        mock_pg_engine.connect.return_value.__enter__.return_value = mock_conn

        mock_sf = MagicMock()
        mock_sf.kw = {"bind": mock_pg_engine}

        with (
            pytest.raises(RuntimeError, match="simulated failure"),
            _pr_publish_coordination_lock(mock_sf, project_id, 42),
        ):
            assert any("pg_advisory_lock" in s for s in executed_sql)
            assert not any("pg_advisory_unlock" in s for s in executed_sql)
            raise RuntimeError("simulated failure")

        assert any("pg_advisory_unlock" in s for s in executed_sql)
