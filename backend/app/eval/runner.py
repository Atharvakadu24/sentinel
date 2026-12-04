"""Evaluation runner computing precision, recall, and AI grounding validity."""

from __future__ import annotations

import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from app.domain.findings import FindingSource
from app.eval.corpus import EvalCorpus, load_corpus
from app.services.ai_grounding import validate_and_ground_file_review
from app.worker.container_runner import DockerScannerRunner
from app.worker.gitleaks import GitleaksScannerAdapter
from app.worker.scanner import ScanJobPayload, ScannedFile, ScanStatus
from app.worker.semgrep import SemgrepScannerAdapter

REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True, slots=True)
class CaseResult:
    """Per-case deterministic scanner evaluation outcome."""

    case_id: str
    true_positives: int
    false_positives: int
    false_negatives: int
    detected_rules: list[str]


@dataclass(frozen=True, slots=True)
class AICaseResult:
    """Per-case AI grounding evaluation outcome."""

    case_id: str
    claims_total: int
    claims_valid: int
    claims_rejected: int
    schema_failures: int
    rejections: dict[str, int]


@dataclass(frozen=True, slots=True)
class EvalReport:
    """Reproducible evaluation report across scanner and AI grounding fixtures."""

    corpus_version: str
    mode: str
    scanner_evaluated: bool
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    ai_claims_total: int
    ai_claims_valid: int
    ai_claims_rejected: int
    ai_claim_validity_rate: float
    ai_schema_failures: int
    ai_rejection_reasons: dict[str, int]
    cases: list[CaseResult]
    ai_cases: list[AICaseResult]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return round(precision, 4), round(recall, 4), round(f1, 4)


def run_evaluation(
    *,
    corpus_path: Path | None = None,
    mode: Literal["grounding-only", "docker"] = "grounding-only",
) -> EvalReport:
    """Run reproducible evaluation over the controlled ground-truth corpus."""
    corpus: EvalCorpus = load_corpus(corpus_path)

    total_tp = 0
    total_fp = 0
    total_fn = 0
    case_results: list[CaseResult] = []
    scanner_evaluated = False

    if mode == "docker":
        runner = DockerScannerRunner()
        if not runner.check_available(cwd=REPO_ROOT):
            raise RuntimeError(
                "Docker daemon or sentinel-scanner:local image is unavailable for --mode docker"
            )
        scanner_evaluated = True
        rules_file = REPO_ROOT / "rules" / "semgrep" / "default.yaml"
        gitleaks_cfg = REPO_ROOT / "rules" / "gitleaks" / "default.toml"

        with tempfile.TemporaryDirectory(prefix="sentinel-eval-") as tmp_dir:
            workspace_dir = Path(tmp_dir)
            semgrep = SemgrepScannerAdapter(
                rules_path=rules_file,
                container_runner=runner,
                workspace_base_dir=workspace_dir,
            )
            gitleaks = GitleaksScannerAdapter(
                config_path=gitleaks_cfg,
                fingerprint_key="0123456789abcdef" * 4,
                container_runner=runner,
                workspace_base_dir=workspace_dir,
            )

            for case in corpus.scanner_cases:
                payload = ScanJobPayload(
                    files=[ScannedFile(path=case.file_path, content=case.content, scanned=True)]
                )
                semgrep_res = semgrep.scan(payload)
                gitleaks_res = gitleaks.scan(payload)
                if semgrep_res.status != ScanStatus.SUCCEEDED:
                    raise RuntimeError(
                        f"Semgrep evaluation failed for {case.case_id}: {semgrep_res.error_message}"
                    )
                if gitleaks_res.status != ScanStatus.SUCCEEDED:
                    raise RuntimeError(
                        f"Gitleaks evaluation failed for {case.case_id}: {gitleaks_res.error_message}"
                    )

                detected_semgrep_rules = [f.rule_id for f in semgrep_res.findings]
                detected_secrets = [
                    f for f in gitleaks_res.findings if f.source == FindingSource.GITLEAKS
                ]

                tp = 0
                fn = 0
                matched_rules: set[str] = set()
                for expected_sub in case.expected_rule_substrings:
                    matches = [r for r in detected_semgrep_rules if expected_sub in r]
                    if matches:
                        tp += 1
                        matched_rules.update(matches)
                    else:
                        fn += 1

                fp = sum(1 for r in detected_semgrep_rules if r not in matched_rules)

                if case.expect_secret:
                    if detected_secrets:
                        tp += 1
                    else:
                        fn += 1
                elif detected_secrets:
                    fp += len(detected_secrets)

                total_tp += tp
                total_fp += fp
                total_fn += fn
                case_results.append(
                    CaseResult(
                        case_id=case.case_id,
                        true_positives=tp,
                        false_positives=fp,
                        false_negatives=fn,
                        detected_rules=sorted(detected_semgrep_rules)
                        + [s.rule_id for s in detected_secrets],
                    )
                )

    ai_total = 0
    ai_valid = 0
    ai_rejected = 0
    ai_schema_failures = 0
    ai_rejection_reasons: dict[str, int] = {}
    ai_cases: list[AICaseResult] = []

    for ai_case in corpus.ai_grounding_cases:
        grounding = validate_and_ground_file_review(
            file_path=ai_case.file_path,
            file_content=ai_case.file_content,
            window_start_line=ai_case.window_start_line,
            window_end_line=ai_case.window_end_line,
            raw_review=ai_case.raw_review,
        )
        ai_total += grounding.claims_total
        ai_valid += grounding.claims_valid
        ai_rejected += grounding.claims_rejected
        ai_schema_failures += grounding.schema_failures
        for reason, count in grounding.rejections.items():
            ai_rejection_reasons[reason] = ai_rejection_reasons.get(reason, 0) + count

        ai_cases.append(
            AICaseResult(
                case_id=ai_case.case_id,
                claims_total=grounding.claims_total,
                claims_valid=grounding.claims_valid,
                claims_rejected=grounding.claims_rejected,
                schema_failures=grounding.schema_failures,
                rejections=dict(sorted(grounding.rejections.items())),
            )
        )

    precision, recall, f1 = _compute_prf(total_tp, total_fp, total_fn)
    validity_rate = round(ai_valid / ai_total, 4) if ai_total > 0 else 1.0

    return EvalReport(
        corpus_version=corpus.version,
        mode=mode,
        scanner_evaluated=scanner_evaluated,
        true_positives=total_tp,
        false_positives=total_fp,
        false_negatives=total_fn,
        precision=precision,
        recall=recall,
        f1=f1,
        ai_claims_total=ai_total,
        ai_claims_valid=ai_valid,
        ai_claims_rejected=ai_rejected,
        ai_claim_validity_rate=validity_rate,
        ai_schema_failures=ai_schema_failures,
        ai_rejection_reasons=dict(sorted(ai_rejection_reasons.items())),
        cases=case_results,
        ai_cases=ai_cases,
    )
