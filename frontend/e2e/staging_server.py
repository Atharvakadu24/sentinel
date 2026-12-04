"""Staging launcher for Playwright browser E2E against PostgreSQL 16 and DockerScannerRunner.

Starts:
1. Local GitHub OAuth & GitHub App API test-double server on 127.0.0.1:18080
2. Real FastAPI uvicorn server on 127.0.0.1:8000 connected to PostgreSQL 16
3. Real JobWorker polling PostgreSQL 16 and executing Semgrep/Gitleaks in Docker

Intended strictly for local test/staging verification.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
os.chdir(REPO_ROOT)
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.test_github_client import _encode_rsa_pkcs1_pem, _generate_rsa_keypair

# Configure staging environment before importing app modules
_ephemeral_key = _generate_rsa_keypair(2048)
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+psycopg://sentinel_test:SentinelTemp_2026_TestOnly@127.0.0.1:55432/sentinel_migration_test",
)
os.environ["APP_ENV"] = "development"
os.environ["FRONTEND_ORIGIN"] = "http://127.0.0.1:5173"
os.environ["SCANNER_EXECUTION_MODE"] = "docker"
os.environ["FINGERPRINT_KEY"] = "0123456789abcdef" * 4
os.environ["GITHUB_OAUTH_BASE_URL"] = "http://127.0.0.1:18080"
os.environ["GITHUB_API_BASE_URL"] = "http://127.0.0.1:18080"
os.environ["GITHUB_CLIENT_ID"] = "staging-test-client-id"
os.environ["GITHUB_CLIENT_SECRET"] = "staging-test-client-secret-value-123"
os.environ["GITHUB_APP_ID"] = "54321"
os.environ["GITHUB_APP_SLUG"] = "sentinel-staging-app"
os.environ["GITHUB_APP_PRIVATE_KEY"] = _encode_rsa_pkcs1_pem(_ephemeral_key)
os.environ["SEMGREP_RULES_PATH"] = str(REPO_ROOT / "rules" / "semgrep" / "default.yaml")
os.environ["GITLEAKS_CONFIG_PATH"] = str(
    REPO_ROOT / "rules" / "gitleaks" / "default.toml"
)

import uvicorn
from app.core.config import get_settings
from app.db.session import get_session_factory
from app.worker.runner import JobWorker
from app.worker.scanner import DefaultScannerEngine

get_settings.cache_clear()


class _GitHubTestDoubleHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status_code: int, payload: object) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path

        if path == "/login/oauth/authorize":
            state = qs.get("state", [""])[0]
            redirect = f"http://127.0.0.1:5173/api/v1/auth/github/callback?code=mock-oauth-code&state={state}"
            self.send_response(302)
            self.send_header("Location", redirect)
            self.end_headers()
            return

        if path == "/apps/sentinel-staging-app/installations/new":
            state = qs.get("state", [""])[0]
            redirect = (
                f"http://127.0.0.1:5173/integrations/github/callback"
                f"?state={state}&installation_id=92001&setup_action=install"
            )
            self.send_response(302)
            self.send_header("Location", redirect)
            self.end_headers()
            return

        if path == "/user":
            self._send_json(
                200,
                {
                    "id": 44001,
                    "login": "playwright-user",
                    "name": "Playwright User",
                    "avatar_url": "https://avatars.githubusercontent.com/u/44001",
                },
            )
            return

        if path == "/app/installations/92001":
            self._send_json(
                200,
                {
                    "id": 92001,
                    "account": {
                        "login": "playwright-user",
                        "type": "User",
                        "id": 44001,
                    },
                    "permissions": {"pull_requests": "write", "contents": "read"},
                    "repository_selection": "selected",
                },
            )
            return

        if path == "/installation/repositories":
            self._send_json(
                200,
                {
                    "total_count": 1,
                    "repositories": [
                        {
                            "id": 82001,
                            "name": "staging-demo-repo",
                            "full_name": "playwright-user/staging-demo-repo",
                            "default_branch": "main",
                            "private": True,
                            "archived": False,
                            "html_url": "https://github.com/playwright-user/staging-demo-repo",
                        }
                    ],
                },
            )
            return

        if path == "/repos/playwright-user/staging-demo-repo/pulls":
            state_filter = qs.get("state", ["open"])[0]
            open_pr = {
                "number": 11,
                "title": "Harden session cookie",
                "state": "open",
                "draft": False,
                "html_url": "https://github.com/playwright-user/staging-demo-repo/pull/11",
                "updated_at": "2026-12-04T12:00:00Z",
                "head": {"sha": "c" * 40, "ref": "feat/cookie"},
                "base": {"ref": "main"},
                "user": {"login": "playwright-user"},
            }
            closed_pr = {
                "number": 10,
                "title": "Old closed PR",
                "state": "closed",
                "draft": False,
                "html_url": "https://github.com/playwright-user/staging-demo-repo/pull/10",
                "updated_at": "2026-12-03T12:00:00Z",
                "head": {"sha": "d" * 40, "ref": "chore/old"},
                "base": {"ref": "main"},
                "user": {"login": "playwright-user"},
            }
            if state_filter == "closed":
                self._send_json(200, [closed_pr])
            elif state_filter == "all":
                self._send_json(200, [open_pr, closed_pr])
            else:
                self._send_json(200, [open_pr])
            return

        if path == "/repos/playwright-user/staging-demo-repo/pulls/11":
            self._send_json(
                200,
                {
                    "number": 11,
                    "title": "Harden session cookie",
                    "state": "open",
                    "draft": False,
                    "html_url": "https://github.com/playwright-user/staging-demo-repo/pull/11",
                    "updated_at": "2026-12-04T12:00:00Z",
                    "head": {"sha": "c" * 40, "ref": "feat/cookie"},
                    "base": {"ref": "main"},
                    "user": {"login": "playwright-user"},
                },
            )
            return

        self._send_json(404, {"message": f"Unhandled mock GET {path}"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/login/oauth/access_token":
            self._send_json(
                200,
                {"access_token": "ghu_staging_oauth_token", "token_type": "bearer"},
            )
            return

        if path == "/app/installations/92001/access_tokens":
            self._send_json(
                201,
                {
                    "token": "ghs_staging_inst_token",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
            return

        self._send_json(404, {"message": f"Unhandled mock POST {path}"})


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> int:
    mock_gh_server = _ReusableHTTPServer(("127.0.0.1", 18080), _GitHubTestDoubleHandler)
    mock_thread = threading.Thread(target=mock_gh_server.serve_forever, daemon=True)
    mock_thread.start()
    time.sleep(0.2)

    workspace_dir = Path(tempfile.mkdtemp(prefix="sentinel-staging-ws-"))
    session_factory = get_session_factory()
    worker = JobWorker(
        session_factory=session_factory,
        worker_id="staging-worker-1",
        scanner=DefaultScannerEngine(workspace_base_dir=workspace_dir),
        poll_interval_sec=0.5,
    )
    worker_stop = threading.Event()

    def _run_worker() -> None:
        while not worker_stop.is_set():
            try:
                worked = worker.run_once()
                if not worked:
                    worker_stop.wait(0.5)
            except Exception as exc:  # noqa: BLE001
                print(f"[staging-worker] error: {exc}", file=sys.stderr)
                worker_stop.wait(1.0)

    worker_thread = threading.Thread(target=_run_worker, daemon=True)
    worker_thread.start()

    config = uvicorn.Config(
        "app.main:app",
        host="127.0.0.1",
        port=8000,
        log_level="warning",
    )
    server = uvicorn.Server(config)

    def _shutdown(_signum: int, _frame: object) -> None:
        worker_stop.set()
        server.should_exit = True

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.run()
    finally:
        worker_stop.set()
        worker_thread.join(timeout=5.0)
        mock_gh_server.shutdown()
        mock_gh_server.server_close()
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
