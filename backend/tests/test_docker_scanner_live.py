"""Live Docker integration and security boundary tests for DockerScannerRunner.

Requires a running Docker daemon and the built `sentinel-scanner:local` image.
Tests are marked `@pytest.mark.docker` and skip automatically if Docker or the
scanner image is unavailable.
"""

from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path

import pytest

from app.domain.findings import FindingSource
from app.worker.container_runner import (
    CONTAINER_SRC_PATH,
    ContainerMount,
    DockerScannerRunner,
)
from app.worker.gitleaks import GitleaksScannerAdapter
from app.worker.scanner import ScanJobPayload, ScannedFile, ScanStatus
from app.worker.semgrep import SemgrepScannerAdapter
from app.worker.subprocess_runner import CommandStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
SEMGREP_RULES_FILE = REPO_ROOT / "rules" / "semgrep" / "default.yaml"
GITLEAKS_CONFIG_FILE = REPO_ROOT / "rules" / "gitleaks" / "default.toml"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "semgrep"

EXPECTED_RULE_IDS_BY_EXT: dict[str, set[str]] = {
    "py": {
        "sentinel.python.injection.sql-format",
        "sentinel.python.injection.subprocess-shell",
        "sentinel.python.injection.eval-exec",
        "sentinel.python.deserialization.pickle-yaml",
        "sentinel.python.crypto.weak-hash",
        "sentinel.python.path-traversal.unsafe-open",
    },
    "js": {
        "sentinel.js.injection.eval-new-function",
        "sentinel.js.injection.child-process-exec",
        "sentinel.js.xss.innerhtml-dangerously-set",
        "sentinel.js.injection.sql-template-literal",
        "sentinel.js.crypto.weak-hash",
        "sentinel.js.path-traversal.fs-path-join",
    },
    "ts": {
        "sentinel.js.injection.eval-new-function",
        "sentinel.js.injection.child-process-exec",
        "sentinel.js.xss.innerhtml-dangerously-set",
        "sentinel.js.injection.sql-template-literal",
        "sentinel.js.crypto.weak-hash",
        "sentinel.js.path-traversal.fs-path-join",
    },
    "tsx": {
        "sentinel.js.xss.innerhtml-dangerously-set",
    },
}


def _docker_scanner_ready() -> bool:
    runner = DockerScannerRunner()
    return runner.check_available(cwd=REPO_ROOT)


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


class TestLiveSemgrepContainerScans:
    @pytest.mark.parametrize("ext", ["py", "js", "ts", "tsx"])
    def test_positive_fixture_detects_all_expected_rules(self, tmp_path: Path, ext: str) -> None:
        code = (FIXTURES_DIR / f"positive.{ext}").read_text(encoding="utf-8")
        container_runner = DockerScannerRunner()
        adapter = SemgrepScannerAdapter(
            rules_path=SEMGREP_RULES_FILE,
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        res = adapter.scan(
            ScanJobPayload(
                files=[ScannedFile(path=f"src/positive.{ext}", content=code, scanned=True)]
            )
        )
        assert res.status == ScanStatus.SUCCEEDED, res.error_message
        found_rule_ids = {f.rule_id for f in res.findings}
        expected = EXPECTED_RULE_IDS_BY_EXT[ext]
        missing = {
            rule_id
            for rule_id in expected
            if not any(fid == rule_id or fid.endswith(f".{rule_id}") for fid in found_rule_ids)
        }
        assert not missing, f"Missing rules on positive.{ext}: {missing} (found: {found_rule_ids})"
        assert _list_orphan_sentinel_containers() == []

    @pytest.mark.parametrize("ext", ["py", "js", "ts", "tsx"])
    def test_negative_fixture_produces_zero_findings(self, tmp_path: Path, ext: str) -> None:
        code = (FIXTURES_DIR / f"negative.{ext}").read_text(encoding="utf-8")
        container_runner = DockerScannerRunner()
        adapter = SemgrepScannerAdapter(
            rules_path=SEMGREP_RULES_FILE,
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        res = adapter.scan(
            ScanJobPayload(
                files=[ScannedFile(path=f"src/negative.{ext}", content=code, scanned=True)]
            )
        )
        assert res.status == ScanStatus.SUCCEEDED, res.error_message
        assert res.findings == [], f"Unexpected findings on negative.{ext}: {res.findings}"
        assert _list_orphan_sentinel_containers() == []


class TestLiveGitleaksContainerScan:
    def test_gitleaks_detects_synthetic_secret_and_scrubs_output(self, tmp_path: Path) -> None:
        # Synthetic GitHub PAT-shaped test token (not a real credential)
        synthetic_token = "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
        sample_code = f'GITHUB_TOKEN = "{synthetic_token}"\n'

        container_runner = DockerScannerRunner()
        adapter = GitleaksScannerAdapter(
            config_path=GITLEAKS_CONFIG_FILE,
            fingerprint_key="0123456789abcdef" * 4,
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        res = adapter.scan(
            ScanJobPayload(
                files=[ScannedFile(path="app/settings.py", content=sample_code, scanned=True)]
            )
        )
        assert res.status == ScanStatus.SUCCEEDED, res.error_message
        assert len(res.findings) >= 1
        finding = res.findings[0]
        assert finding.source == FindingSource.GITLEAKS
        assert finding.file_path == "app/settings.py"
        assert synthetic_token not in finding.snippet
        assert synthetic_token not in finding.description
        assert synthetic_token not in str(finding.raw or {})
        assert finding.fingerprint
        # Ensure workspace & ephemeral files were completely cleaned up
        remaining = [p for p in tmp_path.iterdir() if p.name.startswith("scan-")]
        assert remaining == []
        assert _list_orphan_sentinel_containers() == []


class TestLiveContainerSecurityBoundaries:
    def test_runtime_security_controls_inside_container(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SENTINEL_TEST_SECRET_DO_NOT_LEAK", "top-secret-value-123")
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "hello.txt").write_text("ok\n", encoding="utf-8")

        probe_script = """
import os, socket
print("UID:", os.getuid(), "GID:", os.getgid())
status = open("/proc/self/status").read()
for line in status.splitlines():
    if line.startswith(("NoNewPrivs:", "CapEff:")):
        print(line)
for cg in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/pids.max"):
    if os.path.exists(cg):
        print(cg, open(cg).read().strip())
try:
    s = socket.create_connection(("1.1.1.1", 53), timeout=1.0)
    s.close()
    print("NET:OPEN")
except OSError as e:
    print("NET:BLOCKED", type(e).__name__)
for target in ("/ro_root_test", "/scan/src/ro_src_test"):
    try:
        open(target, "w").write("x")
        print("WRITE_ALLOWED:", target)
    except OSError as e:
        print("WRITE_BLOCKED:", target, type(e).__name__)
open("/tmp/rw_tmp_test", "w").write("ok")
print("TMP_WRITE:OK")
print("SECRET_LEAKED:", "SENTINEL_TEST_SECRET_DO_NOT_LEAK" in os.environ)
"""
        runner = DockerScannerRunner()
        res = runner.run(
            container_args=["python", "-c", probe_script],
            mounts=(ContainerMount(src_dir, CONTAINER_SRC_PATH, read_only=True),),
            cwd=tmp_path,
            timeout_sec=15.0,
            max_output_bytes=64 * 1024,
        )
        assert res.status == CommandStatus.SUCCESS, res.stderr.decode("utf-8", errors="replace")
        out = res.stdout.decode("utf-8")
        assert "UID: 10001 GID: 10001" in out
        assert "NoNewPrivs:\t1" in out
        assert "CapEff:\t0000000000000000" in out
        assert "/sys/fs/cgroup/memory.max 536870912" in out
        assert "/sys/fs/cgroup/pids.max 64" in out
        assert "NET:BLOCKED" in out
        assert "NET:OPEN" not in out
        assert "WRITE_BLOCKED: /ro_root_test" in out
        assert "WRITE_BLOCKED: /scan/src/ro_src_test" in out
        assert "TMP_WRITE:OK" in out
        assert "SECRET_LEAKED: False" in out
        assert _list_orphan_sentinel_containers() == []

    def test_timeout_and_cancellation_leave_zero_orphan_containers(self, tmp_path: Path) -> None:
        runner = DockerScannerRunner()

        # 1. Timeout cleanup
        timeout_res = runner.run(
            container_args=["python", "-c", "import time; time.sleep(30)"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=1.0,
            max_output_bytes=64 * 1024,
        )
        assert timeout_res.status == CommandStatus.TIMEOUT
        assert _list_orphan_sentinel_containers() == []

        # 2. In-flight cancellation cleanup
        cancel_event = threading.Event()

        def _trigger_cancel() -> None:
            time.sleep(0.5)
            cancel_event.set()

        t = threading.Thread(target=_trigger_cancel, daemon=True)
        t.start()
        runner.run(
            container_args=["python", "-c", "import time; time.sleep(30)"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=15.0,
            max_output_bytes=64 * 1024,
            cancel_event=cancel_event,
        )
        t.join(timeout=2.0)
        assert _list_orphan_sentinel_containers() == []

    def test_scanner_failure_leaves_zero_orphan_containers(self, tmp_path: Path) -> None:
        runner = DockerScannerRunner()
        res = runner.run(
            container_args=["python", "-c", "import sys; sys.exit(2)"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=10.0,
            max_output_bytes=64 * 1024,
        )
        assert res.status == CommandStatus.NONZERO_EXIT
        assert res.exit_code == 2
        assert _list_orphan_sentinel_containers() == []
