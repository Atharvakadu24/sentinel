"""Validation tests for curated Semgrep rules, fixtures, and scanner Dockerfile."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.domain.findings import FindingCategory, FindingConfidence, FindingSeverity
from app.worker.scanner import ScanJobPayload, ScannedFile, ScanStatus
from app.worker.semgrep import (
    SemgrepScannerAdapter,
    _extract_references,
    _map_category,
    _map_confidence,
    _map_severity,
)
from app.worker.subprocess_runner import CommandResult, CommandStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
SEMGREP_RULES_FILE = REPO_ROOT / "rules" / "semgrep" / "default.yaml"
GITLEAKS_CONFIG_FILE = REPO_ROOT / "rules" / "gitleaks" / "default.toml"
SCANNER_DOCKERFILE = REPO_ROOT / "docker" / "scanner" / "Dockerfile"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "semgrep"

EXPECTED_RULE_IDS = (
    "sentinel.python.injection.sql-format",
    "sentinel.python.injection.subprocess-shell",
    "sentinel.python.injection.eval-exec",
    "sentinel.python.deserialization.pickle-yaml",
    "sentinel.python.crypto.weak-hash",
    "sentinel.python.path-traversal.unsafe-open",
    "sentinel.js.injection.eval-new-function",
    "sentinel.js.injection.child-process-exec",
    "sentinel.js.xss.innerhtml-dangerously-set",
    "sentinel.js.injection.sql-template-literal",
    "sentinel.js.crypto.weak-hash",
    "sentinel.js.path-traversal.fs-path-join",
)


def _extract_rule_blocks(rules_text: str) -> dict[str, str]:
    """Parse top-level rule blocks keyed by rule ID without external YAML dependencies."""
    blocks: dict[str, str] = {}
    parts = re.split(r"(?m)^  - id:\s+", rules_text)
    for part in parts[1:]:
        rule_id = part.splitlines()[0].strip()
        blocks[rule_id] = part
    return blocks


class TestCuratedSemgrepRules:
    def test_rules_file_exists_and_has_no_placeholder(self) -> None:
        assert SEMGREP_RULES_FILE.is_file()
        text = SEMGREP_RULES_FILE.read_text(encoding="utf-8")
        assert "TODO_SENTINEL_NEVER_MATCH" not in text
        assert "sentinel.default.placeholder" not in text
        assert "http://" not in text
        assert "https://" not in text
        assert "\t" not in text

    def test_all_expected_rules_present_with_metadata(self) -> None:
        text = SEMGREP_RULES_FILE.read_text(encoding="utf-8")
        blocks = _extract_rule_blocks(text)
        assert tuple(blocks.keys()) == EXPECTED_RULE_IDS

        for rule_id, block in blocks.items():
            assert "languages:" in block, f"{rule_id} missing languages"
            assert "severity:" in block, f"{rule_id} missing severity"
            assert "message:" in block, f"{rule_id} missing message"
            assert "metadata:" in block, f"{rule_id} missing metadata"
            assert "cwe:" in block, f"{rule_id} missing cwe metadata"
            assert "owasp:" in block, f"{rule_id} missing owasp metadata"
            assert "confidence:" in block, f"{rule_id} missing confidence metadata"
            assert any(key in block for key in ("pattern:", "patterns:", "pattern-either:")), (
                f"{rule_id} missing pattern definition"
            )

    def test_rules_map_cleanly_in_semgrep_adapter(self) -> None:
        for rule_id in EXPECTED_RULE_IDS:
            category = _map_category("security", rule_id)
            assert category != FindingCategory.OTHER, f"{rule_id} fell back to OTHER"
            assert _map_confidence("HIGH") == FindingConfidence.HIGH
            assert _map_severity("ERROR", {"severity": "HIGH"}) == FindingSeverity.HIGH
            refs = _extract_references({"cwe": ["CWE-89: SQLi"], "owasp": ["A03:2021 - Injection"]})
            assert len(refs) == 2

    def test_semgrep_adapter_normalizes_json_for_curated_rules(self, tmp_path: Path) -> None:
        target_code = (FIXTURES_DIR / "positive.py").read_text(encoding="utf-8")
        payload = ScanJobPayload(
            files=[ScannedFile(path="app/positive.py", content=target_code, scanned=True)]
        )

        def fake_runner(**kwargs: object) -> CommandResult:
            args = kwargs["args"]
            assert isinstance(args, list)
            staged_target = args[-1]
            semgrep_json = {
                "results": [
                    {
                        "check_id": "sentinel.python.injection.sql-format",
                        "path": f"{staged_target}/app/positive.py",
                        "start": {"line": 9, "col": 5},
                        "end": {"line": 9, "col": 65},
                        "extra": {
                            "message": "Potential SQL injection",
                            "severity": "ERROR",
                            "metadata": {
                                "category": "security",
                                "confidence": "HIGH",
                                "severity": "HIGH",
                                "cwe": ["CWE-89: SQL Injection"],
                                "owasp": ["A03:2021 - Injection"],
                            },
                        },
                    }
                ],
                "errors": [],
            }
            return CommandResult(
                status=CommandStatus.SUCCESS,
                exit_code=1,
                stdout=json.dumps(semgrep_json).encode("utf-8"),
                stderr=b"",
                duration_ms=25.0,
                command=tuple(args),
            )

        adapter = SemgrepScannerAdapter(
            executable_path="semgrep",
            rules_path=SEMGREP_RULES_FILE,
            workspace_base_dir=tmp_path,
            runner=fake_runner,
        )
        result = adapter.scan(payload)
        assert result.status == ScanStatus.SUCCEEDED
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.rule_id == "sentinel.python.injection.sql-format"
        assert finding.category == FindingCategory.INJECTION
        assert finding.severity == FindingSeverity.HIGH


class TestSemgrepFixtures:
    @pytest.mark.parametrize(
        "filename",
        [
            "positive.py",
            "negative.py",
            "positive.js",
            "negative.js",
            "positive.ts",
            "negative.ts",
            "positive.tsx",
            "negative.tsx",
        ],
    )
    def test_fixture_files_exist_and_are_nonempty(self, filename: str) -> None:
        path = FIXTURES_DIR / filename
        assert path.is_file()
        assert path.read_text(encoding="utf-8").strip()

    @pytest.mark.skipif(
        shutil.which("semgrep") is None, reason="semgrep binary not installed on host"
    )
    def test_live_semgrep_validates_rules_and_fixtures(self) -> None:
        validate_proc = subprocess.run(
            ["semgrep", "scan", "--validate", "--config", str(SEMGREP_RULES_FILE)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert validate_proc.returncode == 0, validate_proc.stderr

        expected_by_ext = {
            "py": set(EXPECTED_RULE_IDS[:6]),
            "js": set(EXPECTED_RULE_IDS[6:]),
            "ts": set(EXPECTED_RULE_IDS[6:]),
            "tsx": {"sentinel.js.xss.innerhtml-dangerously-set"},
        }
        for ext, expected_ids in expected_by_ext.items():
            pos_proc = subprocess.run(
                [
                    "semgrep",
                    "scan",
                    "--config",
                    str(SEMGREP_RULES_FILE),
                    "--json",
                    "--metrics=off",
                    "--disable-version-check",
                    str(FIXTURES_DIR / f"positive.{ext}"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert pos_proc.returncode in (0, 1), pos_proc.stderr
            pos_data = json.loads(pos_proc.stdout)
            found_ids = {item["check_id"] for item in pos_data["results"]}
            missing = {
                rule_id
                for rule_id in expected_ids
                if not any(fid == rule_id or fid.endswith(f".{rule_id}") for fid in found_ids)
            }
            assert not missing, f"Missing expected rules on positive.{ext}: {missing}"

            neg_proc = subprocess.run(
                [
                    "semgrep",
                    "scan",
                    "--config",
                    str(SEMGREP_RULES_FILE),
                    "--json",
                    "--metrics=off",
                    "--disable-version-check",
                    str(FIXTURES_DIR / f"negative.{ext}"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert neg_proc.returncode == 0, neg_proc.stderr
            neg_data = json.loads(neg_proc.stdout)
            assert neg_data["results"] == [], f"Unexpected findings on negative.{ext}: {neg_data}"


class TestScannerDockerfile:
    def test_dockerfile_hardening_invariants(self) -> None:
        assert SCANNER_DOCKERFILE.is_file()
        assert GITLEAKS_CONFIG_FILE.is_file()
        content = SCANNER_DOCKERFILE.read_text(encoding="utf-8")

        for lineno, line in enumerate(content.splitlines(), 1):
            assert line == line.rstrip(), f"Trailing whitespace on Dockerfile line {lineno}"

        assert "@sha256:" in content
        assert "SEMGREP_VERSION=1.187.0" in content
        assert "GITLEAKS_VERSION=8.30.1" in content
        assert "sha256sum -c -" in content
        assert "HOME=/tmp" in content
        assert "USER 10001:10001" in content
        assert "docker.sock" not in content
        assert "ANTHROPIC_API_KEY" not in content
        assert "DATABASE_URL" not in content
