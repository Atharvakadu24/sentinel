"""CLI entrypoint for Sentinel evaluation harness (`python -m app.eval`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.eval.runner import run_evaluation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.eval",
        description="Run Sentinel reproducible scanner and AI grounding evaluation.",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="Path to ground-truth corpus JSON (defaults to backend/eval_fixtures/cases.json).",
    )
    parser.add_argument(
        "--mode",
        choices=("grounding-only", "docker"),
        default="grounding-only",
        help="Evaluation mode: 'grounding-only' (fast, no Docker) or 'docker' (isolated Semgrep+Gitleaks).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print report as deterministic JSON.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write JSON evaluation report.",
    )
    args = parser.parse_args(argv)

    report = run_evaluation(corpus_path=args.corpus, mode=args.mode)
    payload = report.to_dict()

    if args.output is not None:
        args.output.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Sentinel Evaluation Report (corpus={report.corpus_version}, mode={report.mode})")
        if report.scanner_evaluated:
            print(
                f"  Scanner: TP={report.true_positives} FP={report.false_positives} "
                f"FN={report.false_negatives} | P={report.precision:.4f} "
                f"R={report.recall:.4f} F1={report.f1:.4f}"
            )
        else:
            print(
                "  Scanner: skipped (mode=grounding-only; pass --mode docker to evaluate containers)"
            )
        print(
            f"  AI Grounding: total={report.ai_claims_total} valid={report.ai_claims_valid} "
            f"rejected={report.ai_claims_rejected} validity_rate={report.ai_claim_validity_rate:.4f}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
