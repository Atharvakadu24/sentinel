"""Unit tests for DockerScannerRunner, container staging, and adapter integration."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from app.core.config import Settings
from app.domain.findings import FindingCategory, FindingSource
from app.worker.container_runner import (
    CONTAINER_GITLEAKS_CONFIG_PATH,
    CONTAINER_OUT_PATH,
    CONTAINER_RULES_PATH,
    CONTAINER_SRC_PATH,
    ContainerMount,
    DockerScannerRunner,
)
from app.worker.gitleaks import GitleaksScannerAdapter
from app.worker.scanner import ScanJobPayload, ScannedFile, ScanStatus
from app.worker.semgrep import SemgrepScannerAdapter
from app.worker.staging import StagedWorkspace, StagingPathMappingError
from app.worker.subprocess_runner import CommandResult, CommandStatus


def _make_cmd_result(
    *,
    command: Sequence[str] | tuple[str, ...] = ("docker", "run"),
    status: CommandStatus = CommandStatus.SUCCESS,
    exit_code: int | None = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    timed_out: bool = False,
    executable_not_found: bool = False,
) -> CommandResult:
    return CommandResult(
        command=tuple(command),
        status=status,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=10.0,
        timed_out=timed_out,
        executable_not_found=executable_not_found,
    )


class TestScannerConfigDefaults:
    def test_scanner_execution_mode_defaults_to_disabled(self) -> None:
        settings = Settings()
        assert settings.SCANNER_EXECUTION_MODE == "disabled"
        assert settings.SCANNER_PIDS_LIMIT == 64
        assert settings.SCANNER_TMPFS_SIZE_MB == 64

    def test_host_unsafe_prohibited_in_production(self, tmp_path: Path) -> None:
        gitleaks_bin = tmp_path / "gitleaks"
        gitleaks_bin.write_text("", encoding="utf-8")
        with pytest.raises(ValueError, match="host_unsafe"):
            Settings(
                APP_ENV="production",
                SECRET_KEY=secrets.token_hex(32),
                SESSION_SECRET=secrets.token_hex(32),
                FINGERPRINT_KEY=secrets.token_hex(32),
                GITLEAKS_PATH=str(gitleaks_bin),
                SCANNER_EXECUTION_MODE="host_unsafe",
            )


class TestContainerMountAndRunnerValidation:
    def test_mount_validation_rejects_invalid_paths(self, tmp_path: Path) -> None:
        missing = tmp_path / "does_not_exist"
        with pytest.raises(ValueError, match="does not exist"):
            ContainerMount(host_path=missing, container_path="/scan/src", read_only=True)

        with pytest.raises(ValueError, match="Invalid container mount path"):
            ContainerMount(host_path=tmp_path, container_path="relative/path", read_only=True)

        with pytest.raises(ValueError, match="Invalid container mount path"):
            ContainerMount(host_path=tmp_path, container_path="/scan/src:ro", read_only=True)

    def test_runner_rejects_invalid_resource_settings(self) -> None:
        with pytest.raises(ValueError, match="image"):
            DockerScannerRunner(image="bad..image")
        with pytest.raises(ValueError, match="CPU"):
            DockerScannerRunner(cpus="0")
        with pytest.raises(ValueError, match="memory"):
            DockerScannerRunner(memory="512mb")
        with pytest.raises(ValueError, match="pids_limit"):
            DockerScannerRunner(pids_limit=0)
        with pytest.raises(ValueError, match="tmpfs_size_mb"):
            DockerScannerRunner(tmpfs_size_mb=-1)


class TestDockerScannerRunnerExecution:
    def test_hardened_docker_run_flags_and_cleanup(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "src"
        rules_file = tmp_path / "default.yaml"
        src_dir.mkdir()
        rules_file.write_text("rules: []\n", encoding="utf-8")

        recorded_calls: list[list[str]] = []

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            recorded_calls.append(args)
            return _make_cmd_result(command=args, stdout=b'{"results":[],"errors":[]}')

        runner = DockerScannerRunner(
            docker_bin="docker",
            image="sentinel-scanner:local",
            cpus="1.0",
            memory="512m",
            pids_limit=64,
            tmpfs_size_mb=64,
            runner=fake_runner,
        )
        res = runner.run(
            container_args=["semgrep", "scan", CONTAINER_SRC_PATH],
            mounts=(
                ContainerMount(src_dir, CONTAINER_SRC_PATH, read_only=True),
                ContainerMount(rules_file, f"{CONTAINER_RULES_PATH}/default.yaml", read_only=True),
            ),
            cwd=tmp_path,
            timeout_sec=30.0,
            max_output_bytes=1024 * 1024,
        )
        assert res.status == CommandStatus.SUCCESS
        assert len(recorded_calls) == 2

        run_cmd = recorded_calls[0]
        rm_cmd = recorded_calls[1]

        assert run_cmd[1:3] == ["run", "--rm"]
        assert "--init" in run_cmd
        assert "--network=none" in run_cmd
        assert "--read-only" in run_cmd
        assert "--cap-drop=ALL" in run_cmd
        assert "--security-opt=no-new-privileges:true" in run_cmd
        assert "--cpus=1.0" in run_cmd
        assert "--memory=512m" in run_cmd
        assert "--memory-swap=512m" in run_cmd
        assert "--pids-limit=64" in run_cmd
        assert "/tmp:rw,noexec,nosuid,nodev,size=64m" in run_cmd
        user_idx = run_cmd.index("--user")
        assert run_cmd[user_idx + 1] == "10001:10001"
        name_idx = run_cmd.index("--name")
        container_name = run_cmd[name_idx + 1]
        assert container_name.startswith("sentinel-scan-")

        # No docker socket or secret env vars
        joined = " ".join(run_cmd)
        assert "docker.sock" not in joined
        assert "ANTHROPIC_API_KEY" not in joined
        assert "DATABASE_URL" not in joined
        assert f"{src_dir.resolve()}:/scan/src:ro" in run_cmd
        assert f"{rules_file.resolve()}:/scan/rules/default.yaml:ro" in run_cmd

        # Forced rm -f cleanup ran with exact container name
        assert rm_cmd[1:] == ["rm", "-f", container_name]

    def test_timeout_still_runs_forced_rm_f(self, tmp_path: Path) -> None:
        recorded_calls: list[list[str]] = []

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            recorded_calls.append(args)
            if args[1] == "run":
                return _make_cmd_result(
                    command=args,
                    status=CommandStatus.TIMEOUT,
                    exit_code=None,
                    timed_out=True,
                )
            return _make_cmd_result(command=args)

        runner = DockerScannerRunner(runner=fake_runner)
        res = runner.run(
            container_args=["semgrep", "--version"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=1.0,
            max_output_bytes=1024,
        )
        assert res.status == CommandStatus.TIMEOUT
        assert len(recorded_calls) == 2
        assert recorded_calls[1][1:3] == ["rm", "-f"]

    def test_exception_still_runs_forced_rm_f(self, tmp_path: Path) -> None:
        recorded_calls: list[list[str]] = []

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            recorded_calls.append(args)
            if args[1] == "run":
                raise RuntimeError("boom")
            return _make_cmd_result(command=args)

        runner = DockerScannerRunner(runner=fake_runner)
        with pytest.raises(RuntimeError, match="boom"):
            runner.run(
                container_args=["semgrep", "--version"],
                mounts=(),
                cwd=tmp_path,
                timeout_sec=5.0,
                max_output_bytes=1024,
            )
        assert len(recorded_calls) == 2
        assert recorded_calls[1][1:3] == ["rm", "-f"]

    def test_pre_canceled_event_does_not_launch_container(self, tmp_path: Path) -> None:
        called = False

        def fake_runner(**kwargs: Any) -> CommandResult:
            nonlocal called
            called = True
            return _make_cmd_result()

        cancel_event = threading.Event()
        cancel_event.set()
        runner = DockerScannerRunner(runner=fake_runner)
        res = runner.run(
            container_args=["semgrep", "--version"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=5.0,
            max_output_bytes=1024,
            cancel_event=cancel_event,
        )
        assert not called
        assert res.status == CommandStatus.NONZERO_EXIT

    def test_inflight_cancel_event_triggers_forced_rm_f(self, tmp_path: Path) -> None:
        rm_calls: list[list[str]] = []
        cancel_event = threading.Event()

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            if args[1] == "run":
                cancel_event.set()
                time.sleep(0.3)
                return _make_cmd_result(
                    command=args, status=CommandStatus.NONZERO_EXIT, exit_code=137
                )
            rm_calls.append(args)
            return _make_cmd_result(command=args)

        runner = DockerScannerRunner(runner=fake_runner)
        runner.run(
            container_args=["semgrep", "--version"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=5.0,
            max_output_bytes=1024,
            cancel_event=cancel_event,
        )
        assert len(rm_calls) >= 1
        assert rm_calls[0][1:3] == ["rm", "-f"]

    def test_missing_docker_binary_fails_closed(self, tmp_path: Path) -> None:
        runner = DockerScannerRunner(docker_bin="nonexistent-docker-bin-xyz")
        assert runner.check_available(cwd=tmp_path) is False
        res = runner.run(
            container_args=["semgrep", "--version"],
            mounts=(),
            cwd=tmp_path,
            timeout_sec=5.0,
            max_output_bytes=1024,
        )
        assert res.status == CommandStatus.EXECUTABLE_NOT_FOUND


class TestContainerStagingAndAdapters:
    def test_staged_workspace_container_path_mapping_and_out_dir(self, tmp_path: Path) -> None:
        files = [ScannedFile(path="app/main.py", content="print('ok')\n", scanned=True)]
        with StagedWorkspace(files, base_dir=tmp_path, container_readable=True) as ws:
            out_dir = ws.create_out_dir()
            assert out_dir.is_dir()
            assert ws.get_original_path("/scan/src/app/main.py") == "app/main.py"
            with pytest.raises(StagingPathMappingError):
                ws.get_original_path("/scan/src/../etc/passwd")
            with pytest.raises(StagingPathMappingError):
                ws.get_original_path("/etc/passwd")
            ws_path = ws.path
        assert not ws_path.exists()

    def test_semgrep_adapter_with_docker_runner_normalizes_findings(self, tmp_path: Path) -> None:
        rules_file = tmp_path / "default.yaml"
        rules_file.write_text("rules: []\n", encoding="utf-8")
        recorded: list[list[str]] = []

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            recorded.append(args)
            if args[1] == "run":
                payload = {
                    "results": [
                        {
                            "check_id": "sentinel.python.injection.eval-exec",
                            "path": f"{CONTAINER_SRC_PATH}/app/calc.py",
                            "start": {"line": 2, "col": 5},
                            "end": {"line": 2, "col": 15},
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
                return _make_cmd_result(
                    command=args,
                    exit_code=1,
                    stdout=json.dumps(payload).encode("utf-8"),
                )
            return _make_cmd_result(command=args)

        container_runner = DockerScannerRunner(runner=fake_runner)
        adapter = SemgrepScannerAdapter(
            executable_path="semgrep",
            rules_path=rules_file,
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        res = adapter.scan(
            ScanJobPayload(
                files=[ScannedFile(path="app/calc.py", content="def f(x):\n    return eval(x)\n")]
            )
        )
        assert res.status == ScanStatus.SUCCEEDED
        assert len(res.findings) == 1
        assert res.findings[0].file_path == "app/calc.py"
        assert res.findings[0].category == FindingCategory.INJECTION
        assert res.findings[0].source == FindingSource.SEMGREP
        assert CONTAINER_SRC_PATH in recorded[0]
        assert f"{CONTAINER_RULES_PATH}/default.yaml" in recorded[0]

    def test_gitleaks_adapter_with_docker_runner_scrubs_secrets_and_cleans_up(
        self, tmp_path: Path
    ) -> None:
        cfg_file = tmp_path / "gitleaks.toml"
        cfg_file.write_text('title = "test"\n[extend]\nuseDefault = true\n', encoding="utf-8")
        fake_secret = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6"
        recorded: list[list[str]] = []

        def fake_runner(**kwargs: Any) -> CommandResult:
            args = list(kwargs["args"])
            recorded.append(args)
            if args[1] == "run":
                # Locate mounted host out_dir from `-v <host_out>:/scan/out:rw`
                out_mount_arg = next(
                    item for item in args if item.endswith(f":{CONTAINER_OUT_PATH}:rw")
                )
                host_out_dir = Path(out_mount_arg.rsplit(f":{CONTAINER_OUT_PATH}:rw", 1)[0])
                report_path = host_out_dir / "gitleaks-report.json"
                report_data = [
                    {
                        "RuleID": "github-pat",
                        "Description": "GitHub Personal Access Token",
                        "File": f"{CONTAINER_SRC_PATH}/app/cfg.py",
                        "StartLine": 1,
                        "EndLine": 1,
                        "StartColumn": 9,
                        "EndColumn": 45,
                        "Secret": fake_secret,
                        "Match": f'TOKEN = "{fake_secret}"',
                    }
                ]
                report_path.write_text(json.dumps(report_data), encoding="utf-8")
                return _make_cmd_result(command=args, exit_code=1)
            return _make_cmd_result(command=args)

        container_runner = DockerScannerRunner(runner=fake_runner)
        adapter = GitleaksScannerAdapter(
            executable_path="gitleaks",
            config_path=cfg_file,
            trusted_config_dirs=[tmp_path],
            fingerprint_key="a" * 64,
            container_runner=container_runner,
            workspace_base_dir=tmp_path,
        )
        res = adapter.scan(
            ScanJobPayload(
                files=[ScannedFile(path="app/cfg.py", content=f'TOKEN = "{fake_secret}"\n')]
            )
        )
        assert res.status == ScanStatus.SUCCEEDED
        assert len(res.findings) == 1
        finding = res.findings[0]
        assert finding.file_path == "app/cfg.py"
        assert finding.source == FindingSource.GITLEAKS
        assert fake_secret not in finding.snippet
        assert fake_secret not in finding.description
        assert f"{CONTAINER_GITLEAKS_CONFIG_PATH}:ro" in " ".join(recorded[0])
        assert f"{CONTAINER_OUT_PATH}:rw" in " ".join(recorded[0])
