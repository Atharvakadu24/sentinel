"""Ground-truth corpus loader for Sentinel evaluation harness."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ScannerEvalCase:
    """Single deterministic scanner evaluation case."""

    case_id: str
    file_path: str
    content: str
    expected_rule_substrings: tuple[str, ...]
    expect_secret: bool


@dataclass(frozen=True, slots=True)
class AIGroundingEvalCase:
    """Controlled AI grounding evaluation case."""

    case_id: str
    file_path: str
    file_content: str
    window_start_line: int
    window_end_line: int
    raw_review: dict[str, Any]
    expected_valid_claims: int
    expected_rejected_claims: int


@dataclass(frozen=True, slots=True)
class EvalCorpus:
    """Loaded ground-truth evaluation corpus."""

    version: str
    scanner_cases: tuple[ScannerEvalCase, ...]
    ai_grounding_cases: tuple[AIGroundingEvalCase, ...]


def default_corpus_path() -> Path:
    """Return default path to backend/eval_fixtures/cases.json."""
    return Path(__file__).resolve().parents[2] / "eval_fixtures" / "cases.json"


def load_corpus(path: Path | None = None) -> EvalCorpus:
    """Load and validate a ground-truth evaluation corpus JSON file."""
    target = path or default_corpus_path()
    raw = json.loads(target.read_text(encoding="utf-8"))

    scanner_cases = tuple(
        ScannerEvalCase(
            case_id=str(item["id"]),
            file_path=str(item["file_path"]),
            content=str(item["content"]),
            expected_rule_substrings=tuple(
                str(r) for r in item.get("expected_rule_substrings", [])
            ),
            expect_secret=bool(item.get("expect_secret", False)),
        )
        for item in raw.get("scanner_cases", [])
    )

    ai_cases = tuple(
        AIGroundingEvalCase(
            case_id=str(item["id"]),
            file_path=str(item["file_path"]),
            file_content=str(item["file_content"]),
            window_start_line=int(item["window_start_line"]),
            window_end_line=int(item["window_end_line"]),
            raw_review=dict(item["raw_review"]),
            expected_valid_claims=int(item["expected_valid_claims"]),
            expected_rejected_claims=int(item["expected_rejected_claims"]),
        )
        for item in raw.get("ai_grounding_cases", [])
    )

    return EvalCorpus(
        version=str(raw.get("version", "1.0")),
        scanner_cases=scanner_cases,
        ai_grounding_cases=ai_cases,
    )
