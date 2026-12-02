"""Docker-backed isolated container execution runner for static analysis scanners.

Implements Blueprint Section 10.3 and Threat Mitigation T2 (Subprocess & Container Isolation):
- Executes Semgrep and Gitleaks inside ephemeral, single-shot Docker containers.
- Enforces --network=none, --read-only, --user 10001:10001, --cap-drop=ALL,
  --security-opt=no-new-privileges:true, and strict CPU/memory/PID/tmpfs limits.
- Never mounts the host Docker socket or passes application secrets/host env vars.
- Explicitly executes `docker rm -f` in cleanup on all paths (including timeout & cancellation).
"""

from __future__ import annotations

import logging
import re
import shutil
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from app.core.config import get_settings
from app.worker.subprocess_runner import CommandResult, CommandStatus, run_command_bounded

logger = logging.getLogger("sentinel.worker.container")

CONTAINER_UID_GID = "10001:10001"
CONTAINER_SRC_PATH = "/scan/src"
CONTAINER_RULES_PATH = "/scan/rules"
CONTAINER_GITLEAKS_CONFIG_PATH = "/scan/config.toml"
CONTAINER_OUT_PATH = "/scan/out"

_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,120}$")
_DOCKER_IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{1,255}$")
_CPU_LIMIT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_MEMORY_LIMIT_RE = re.compile(r"^[0-9]+[kmgKMG]?$")


@dataclass(frozen=True)
class ContainerMount:
    """Validated bind-mount specification for an isolated scanner container."""

    host_path: Path
    container_path: str
    read_only: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.host_path, Path):
            raise TypeError("host_path must be a Path")
        if not self.container_path.startswith("/") or any(
            ch in self.container_path for ch in (":", "\x00", "\n", "\r")
        ):
            raise ValueError(f"Invalid container mount path: {self.container_path!r}")
        resolved = self.host_path.resolve()
        resolved_str = str(resolved)
        if any(ch in resolved_str for ch in ("\x00", "\n", "\r")):
            raise ValueError("Host mount path contains prohibited control characters")
        if not resolved.exists():
            raise ValueError(f"Host mount path does not exist: '{resolved}'")

    def to_docker_arg(self) -> str:
        """Format as a Docker `-v` bind mount argument."""
        mode = "ro" if self.read_only else "rw"
        return f"{self.host_path.resolve()}:{self.container_path}:{mode}"


def _resolve_docker_binary(docker_bin: str) -> str | None:
    """Resolve the Docker CLI executable path safely."""
    clean = docker_bin.strip()
    if not clean or any(ch in clean for ch in ("\x00", "\n", "\r")):
        return None
    p = Path(clean)
    if p.is_absolute() or "/" in clean or "\\" in clean:
        resolved = p.resolve()
        return str(resolved) if resolved.is_file() else None
    found = shutil.which(clean)
    return str(Path(found).resolve()) if found else None


class DockerScannerRunner:
    """Executes scanner CLIs inside hardened ephemeral Docker containers."""

    def __init__(
        self,
        *,
        docker_bin: str | None = None,
        image: str | None = None,
        cpus: str | None = None,
        memory: str | None = None,
        pids_limit: int | None = None,
        tmpfs_size_mb: int | None = None,
        runner: Callable[..., CommandResult] = run_command_bounded,
    ) -> None:
        settings = get_settings()
        self.docker_bin = (docker_bin or settings.SCANNER_DOCKER_BIN).strip()
        self.image = (image or settings.SCANNER_DOCKER_IMAGE).strip()
        self.cpus = (cpus or settings.SCANNER_CPU_LIMIT).strip()
        self.memory = (memory or settings.SCANNER_MEMORY_LIMIT).strip()
        self.pids_limit = pids_limit if pids_limit is not None else settings.SCANNER_PIDS_LIMIT
        self.tmpfs_size_mb = (
            tmpfs_size_mb if tmpfs_size_mb is not None else settings.SCANNER_TMPFS_SIZE_MB
        )
        self.runner = runner

        if not _DOCKER_IMAGE_RE.match(self.image) or ".." in self.image:
            raise ValueError(f"Invalid scanner Docker image reference: {self.image!r}")
        if not _CPU_LIMIT_RE.match(self.cpus) or float(self.cpus) <= 0:
            raise ValueError(f"Invalid scanner CPU limit: {self.cpus!r}")
        if not _MEMORY_LIMIT_RE.match(self.memory):
            raise ValueError(f"Invalid scanner memory limit: {self.memory!r}")
        if isinstance(self.pids_limit, bool) or self.pids_limit <= 0:
            raise ValueError("pids_limit must be a positive integer")
        if isinstance(self.tmpfs_size_mb, bool) or self.tmpfs_size_mb <= 0:
            raise ValueError("tmpfs_size_mb must be a positive integer")

    def _get_docker_executable(self) -> str | None:
        resolved = _resolve_docker_binary(self.docker_bin)
        if resolved is not None:
            return resolved
        if self.runner is not run_command_bounded:
            return self.docker_bin
        return None

    def build_docker_args(
        self,
        *,
        docker_executable: str,
        container_name: str,
        mounts: Sequence[ContainerMount],
        container_args: Sequence[str],
    ) -> list[str]:
        """Build hardened `docker run` CLI arguments without shell interpolation."""
        if not _CONTAINER_NAME_RE.match(container_name):
            raise ValueError(f"Invalid container name: {container_name!r}")
        if not container_args:
            raise ValueError("container_args cannot be empty")
        for idx, arg in enumerate(container_args):
            if not isinstance(arg, str) or not arg or "\x00" in arg:
                raise ValueError(f"Invalid container_args[{idx}]")

        cmd = [
            docker_executable,
            "run",
            "--rm",
            "--init",
            "--name",
            container_name,
            "--network=none",
            "--read-only",
            "--user",
            CONTAINER_UID_GID,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--cpus={self.cpus}",
            f"--memory={self.memory}",
            f"--memory-swap={self.memory}",
            f"--pids-limit={self.pids_limit}",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={self.tmpfs_size_mb}m",
            "-e",
            "HOME=/tmp",
            "-e",
            "NO_COLOR=1",
        ]
        for mount in mounts:
            cmd.extend(["-v", mount.to_docker_arg()])
        cmd.append(self.image)
        cmd.extend(container_args)
        return cmd

    def _force_remove_container(
        self,
        *,
        docker_executable: str,
        container_name: str,
        cwd: Path,
    ) -> None:
        """Explicitly remove the named container to prevent orphan processes."""
        try:
            self.runner(
                args=[docker_executable, "rm", "-f", container_name],
                cwd=cwd,
                timeout_sec=5.0,
                max_output_bytes=64 * 1024,
                check=False,
            )
        except Exception as exc:  # noqa: BLE001 - best-effort forced container cleanup
            logger.warning(
                "Forced container cleanup failed for '%s': %s",
                container_name,
                type(exc).__name__,
            )

    def check_available(self, *, cwd: Path) -> bool:
        """Verify Docker daemon and pinned scanner image availability without fallback."""
        docker_exec = self._get_docker_executable()
        if docker_exec is None:
            return False
        try:
            info_res = self.runner(
                args=[docker_exec, "image", "inspect", self.image],
                cwd=cwd,
                timeout_sec=5.0,
                max_output_bytes=256 * 1024,
                check=False,
            )
            return info_res.status == CommandStatus.SUCCESS and info_res.exit_code == 0
        except Exception:  # noqa: BLE001 - fail closed when Docker check fails
            return False

    def run(
        self,
        *,
        container_args: Sequence[str],
        mounts: Sequence[ContainerMount],
        cwd: Path,
        timeout_sec: float,
        max_output_bytes: int,
        cancel_event: threading.Event | None = None,
    ) -> CommandResult:
        """Execute a scanner command inside an isolated ephemeral Docker container."""
        docker_exec = self._get_docker_executable()
        if docker_exec is None:
            return CommandResult(
                command=(self.docker_bin,),
                status=CommandStatus.EXECUTABLE_NOT_FOUND,
                exit_code=None,
                stdout=b"",
                stderr=b"Docker executable not found",
                duration_ms=0.0,
                executable_not_found=True,
            )

        container_name = f"sentinel-scan-{uuid.uuid4().hex}"
        docker_cmd = self.build_docker_args(
            docker_executable=docker_exec,
            container_name=container_name,
            mounts=mounts,
            container_args=container_args,
        )

        if cancel_event is not None and cancel_event.is_set():
            return CommandResult(
                command=tuple(docker_cmd),
                status=CommandStatus.NONZERO_EXIT,
                exit_code=None,
                stdout=b"",
                stderr=b"Scan canceled before container start",
                duration_ms=0.0,
            )

        stop_watcher = threading.Event()
        watcher_thread: threading.Thread | None = None
        if cancel_event is not None:

            def _watch_cancel() -> None:
                while not stop_watcher.is_set():
                    if cancel_event.is_set():
                        self._force_remove_container(
                            docker_executable=docker_exec,
                            container_name=container_name,
                            cwd=cwd,
                        )
                        return
                    stop_watcher.wait(0.2)

            watcher_thread = threading.Thread(
                target=_watch_cancel,
                name=f"docker-cancel-{container_name}",
                daemon=True,
            )
            watcher_thread.start()

        try:
            return self.runner(
                args=docker_cmd,
                cwd=cwd,
                timeout_sec=timeout_sec,
                max_output_bytes=max_output_bytes,
                check=False,
            )
        finally:
            stop_watcher.set()
            if watcher_thread is not None:
                watcher_thread.join(timeout=1.0)
            self._force_remove_container(
                docker_executable=docker_exec,
                container_name=container_name,
                cwd=cwd,
            )
