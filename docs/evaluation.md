# Sentinel Evaluation Harness

Sentinel includes a reproducible evaluation CLI (`backend/app/eval`) to measure deterministic scanner precision/recall and AI evidence-grounding validity against controlled, synthetic fixtures (`backend/eval_fixtures/cases.json`).

> **Security Note:** Evaluation fixtures contain synthetic vulnerable snippets and synthetic secret-shaped tokens only—never real credentials—and remain completely separate from production scanning (`SCANNER_EXECUTION_MODE=disabled` by default).

## Usage

Run from `backend/`:

```powershell
# Fast offline AI grounding evaluation (no Docker required)
python -m app.eval --mode grounding-only --json

# Full isolated Docker scanner + AI grounding evaluation (requires sentinel-scanner:local)
python -m app.eval --mode docker --json --output eval-report.json
```

## Metrics & Interpretation

- **Scanner Precision / Recall / F1:** Computed from true positives (`TP`), false positives (`FP`), and false negatives (`FN`) across Semgrep rules and Gitleaks synthetic secret detection. Kept strictly separate from AI grounding metrics.
- **AI Claim Validity Rate:** Fraction of LLM-proposed claims whose `evidence_quote`, line range, and schema pass deterministic server-side grounding (`validate_and_ground_file_review`).
  - The controlled corpus (`v1.2`) intentionally includes both valid grounded claims (`3`) and adversarial/hallucinated negative claims (`3`: fabricated quote, line mismatch, and out-of-window line) plus a schema-invalid payload (`ai_schema_failures=1`).
  - Consequently, `ai_claim_validity_rate` reflects **adversarial/grounding test-case acceptance vs. rejection** on this synthetic corpus, **not** general real-world LLM accuracy.

## Corpus Limitations

- The corpus (`v1.2`) is a small synthetic benchmark (10 scanner cases, 5 AI grounding cases) designed to verify deterministic rule matching and strict server-side grounding rejection invariants.
- It does not measure recall on arbitrary unseen repositories, multi-file dataflow, or live LLM provider behavior.
