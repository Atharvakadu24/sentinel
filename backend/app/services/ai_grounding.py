"""AI review response validation, evidence grounding, and sanitization pipeline.

Implements Blueprint Section 11.4 (Structured response schema) and Section 11.5
(Validation and grounding pipeline):
- Strict schema parsing with extra="forbid"
- Evidence grounding: quote substring verification within [start-1, end+1]
- Window search relocation within ±10 lines
- Grounding rejection on hallucinated code or out-of-bounds line numbers
- Prohibition of AI-authored hardcoded_secret findings
- Severity and confidence capping at 'medium'
- Text sanitization: stripping control characters, markdown links/images, HTML, and secrets
- CWE allowlist validation and reference generation
- Scanner triage association and verification status corroboration
- Metrics and rejection reason counters for AIReview telemetry
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Sequence
from typing import Any

from pydantic import ValidationError

from app.domain.findings import (
    _SECRET_VALUE_PATTERNS,
    AIAssessment,
    CanonicalFinding,
    FindingCategory,
    FindingConfidence,
    FindingReference,
    FindingSeverity,
    FindingSource,
    FindingSourceRef,
    VerificationStatus,
)
from app.domain.fingerprint import (
    assign_occurrence_indices,
    compute_code_anchor,
    compute_finding_fingerprint,
)
from app.domain.paths import normalize_and_validate_path
from app.schemas.ai import AIFileReviewResponse

# Section 11.5: CWE allowlist for AI findings
COMMON_CWE_ALLOWLIST: frozenset[int] = frozenset(
    {
        20,  # Improper Input Validation
        22,  # Path Traversal
        77,  # Command Injection
        78,  # OS Command Injection
        79,  # Cross-site Scripting
        89,  # SQL Injection
        94,  # Code Injection
        119,  # Memory Buffer Bounds
        120,  # Buffer Copy without Checking Size of Input
        125,  # Out-of-bounds Read
        190,  # Integer Overflow
        200,  # Exposure of Sensitive Information
        250,  # Execution with Unnecessary Privileges
        269,  # Improper Privilege Management
        287,  # Improper Authentication
        295,  # Improper Certificate Validation
        306,  # Missing Authentication for Critical Function
        311,  # Missing Encryption of Sensitive Data
        312,  # Cleartext Storage of Sensitive Information
        319,  # Cleartext Transmission of Sensitive Information
        326,  # Inadequate Encryption Strength
        327,  # Use of a Broken or Risky Cryptographic Algorithm
        330,  # Use of Insufficiently Random Values
        338,  # Use of Cryptographically Weak PRNG
        352,  # Cross-Site Request Forgery (CSRF)
        362,  # Race Condition
        384,  # Session Fixation
        400,  # Uncontrolled Resource Consumption (DoS)
        434,  # Unrestricted Upload of File with Dangerous Type
        502,  # Deserialization of Untrusted Data
        522,  # Insufficiently Protected Credentials
        601,  # URL Redirection to Untrusted Site ('Open Redirect')
        611,  # XML External Entity (XXE) Injection
        639,  # Authorization Bypass Through User-Controlled Key (IDOR)
        640,  # Weak Password Recovery Mechanism
        732,  # Incorrect Permission Assignment for Critical Resource
        776,  # XML Entity Expansion (Billion Laughs)
        798,  # Use of Hard-coded Credentials
        862,  # Missing Authorization
        863,  # Incorrect Authorization
        918,  # Server-Side Request Forgery (SSRF)
        922,  # Insecure Storage of Sensitive Information
        943,  # Special Element in Data Query Logic (NoSQL Injection)
        1021,  # Clickjacking
        1321,  # Prototype Pollution
    }
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
_MD_IMAGE_RE = re.compile(r"!\[.*?\]\(.*?\)", re.DOTALL)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_AUTOLINK_RE = re.compile(r"<https?://[^>]+>", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def sanitize_ai_text(text: str | None) -> str:
    """Sanitize AI-generated text fields to prevent XSS, beacons, and phishing (Section 11.5).

    1. Strip control characters.
    2. Remove markdown images completely (prevents exfiltration beacons).
    3. Strip markdown links to plain link text without the target URL (prevents phishing).
    4. Strip autolinks and raw HTML tags.
    5. Redact apparent secret values matching Sentinel's secret patterns.
    """
    if not text:
        return ""

    cleaned = _CONTROL_CHAR_RE.sub("", text)
    cleaned = _MD_IMAGE_RE.sub("", cleaned)
    cleaned = _MD_LINK_RE.sub(r"\1", cleaned)
    cleaned = _AUTOLINK_RE.sub("", cleaned)
    cleaned = _HTML_TAG_RE.sub("", cleaned)

    for pattern in _SECRET_VALUE_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)

    return cleaned.strip()


def normalize_whitespace(text: str) -> str:
    """Normalize whitespace by collapsing all whitespace sequences to a single space."""
    return re.sub(r"\s+", " ", text).strip()


def build_char_line_map(
    lines: Sequence[str], min_line: int = 1, max_line: int | None = None
) -> tuple[str, list[int]]:
    """Build a whitespace-normalized string alongside character-to-line index mapping."""
    if max_line is None:
        max_line = len(lines)

    norm_chars: list[str] = []
    char_to_line: list[int] = []
    in_space = True

    for l_num in range(min_line, max_line + 1):
        if l_num < 1 or l_num > len(lines):
            continue
        line = lines[l_num - 1]
        for ch in line:
            if ch.isspace():
                if not in_space:
                    norm_chars.append(" ")
                    char_to_line.append(l_num)
                    in_space = True
            else:
                norm_chars.append(ch)
                char_to_line.append(l_num)
                in_space = False
        if not in_space:
            norm_chars.append(" ")
            char_to_line.append(l_num)
            in_space = True

    while norm_chars and norm_chars[-1] == " ":
        norm_chars.pop()
        char_to_line.pop()

    return "".join(norm_chars), char_to_line


def find_quote_spans_in_window(
    lines: Sequence[str],
    quote: str,
    min_line: int,
    max_line: int,
) -> list[tuple[int, int]]:
    """Find all matching line spans (start_line, end_line) of quote in lines between min_line and max_line."""
    norm_text, char_to_line = build_char_line_map(lines, min_line, max_line)
    norm_quote = normalize_whitespace(quote)
    if not norm_quote or not norm_text:
        return []

    spans: list[tuple[int, int]] = []
    start_pos = 0
    while True:
        idx = norm_text.find(norm_quote, start_pos)
        if idx == -1:
            break
        end_idx = idx + len(norm_quote) - 1
        s_line = char_to_line[idx]
        e_line = char_to_line[end_idx]
        spans.append((s_line, e_line))
        start_pos = idx + 1
    return spans


@dataclasses.dataclass(frozen=True)
class GroundingCheckResult:
    """Outcome of verifying evidence_quote against file content."""

    is_grounded: bool
    relocated: bool = False
    new_start_line: int | None = None
    new_end_line: int | None = None
    rejection_reason: str | None = None


def verify_evidence_grounding(
    *,
    file_lines: Sequence[str],
    window_start_line: int,
    window_end_line: int,
    claim_start_line: int,
    claim_end_line: int,
    evidence_quote: str,
) -> GroundingCheckResult:
    """Verify evidence_quote against actual file content matching Blueprint Section 11.5.

    Rules:
    1. Quote must contain at least 8 non-whitespace characters.
    2. Check if whitespace-normalized quote is a substring of [start_line - 1, end_line + 1].
    3. If not, search the shown window; if exactly one match exists within ±10 lines,
       relocate the claim to the real lines.
    4. Otherwise reject as ungrounded.
    """
    non_ws_count = len(re.sub(r"\s+", "", evidence_quote))
    if non_ws_count < 8:
        return GroundingCheckResult(
            is_grounded=False,
            rejection_reason="quote_too_short",
        )

    norm_quote = normalize_whitespace(evidence_quote)

    # 1. Local context check: [start_line - 1, end_line + 1]
    ctx_start = max(1, claim_start_line - 1)
    ctx_end = min(len(file_lines), claim_end_line + 1)
    if ctx_start <= ctx_end:
        ctx_lines = file_lines[ctx_start - 1 : ctx_end]
        norm_ctx = normalize_whitespace(" ".join(ctx_lines))
        if norm_quote in norm_ctx:
            return GroundingCheckResult(
                is_grounded=True,
                relocated=False,
                new_start_line=claim_start_line,
                new_end_line=claim_end_line,
            )

    # 2. Window relocation search
    spans = find_quote_spans_in_window(
        file_lines,
        norm_quote,
        min_line=window_start_line,
        max_line=window_end_line,
    )

    # Filter to occurrences within ±10 lines of original claim [start_line, end_line]
    nearby_matches: list[tuple[int, int]] = [
        (s, e) for s, e in spans if abs(s - claim_start_line) <= 10 or abs(e - claim_end_line) <= 10
    ]

    if len(nearby_matches) == 1:
        rel_start, rel_end = nearby_matches[0]
        return GroundingCheckResult(
            is_grounded=True,
            relocated=True,
            new_start_line=rel_start,
            new_end_line=rel_end,
        )

    return GroundingCheckResult(
        is_grounded=False,
        rejection_reason="ungrounded",
    )


@dataclasses.dataclass(frozen=True)
class AIGroundingResult:
    """Aggregate result of the AI validation and evidence grounding pipeline."""

    grounded_findings: list[CanonicalFinding]
    triaged_scanner_findings: list[CanonicalFinding]
    corroborated_scanner_findings: list[CanonicalFinding]
    claims_total: int
    claims_valid: int
    claims_rejected: int
    rejections: dict[str, int]
    schema_failures: int


def validate_and_ground_file_review(
    *,
    file_path: str,
    file_content: str,
    window_start_line: int,
    window_end_line: int,
    raw_review: AIFileReviewResponse | dict[str, Any],
    scanner_findings_by_ref: dict[str, CanonicalFinding] | None = None,
    in_diff_lines: set[int] | None = None,
) -> AIGroundingResult:
    """Validate, ground, and canonicalize AI review outputs for a single reviewed file.

    Implements Blueprint Section 11.4 and Section 11.5.
    """
    rejections: dict[str, int] = {}
    claims_total = 0
    claims_valid = 0
    claims_rejected = 0
    schema_failures = 0

    def record_rejection(reason: str) -> None:
        nonlocal claims_rejected
        claims_rejected += 1
        rejections[reason] = rejections.get(reason, 0) + 1

    # 1. Parse and validate against schema (extra="forbid")
    parsed_review: AIFileReviewResponse
    if isinstance(raw_review, AIFileReviewResponse):
        parsed_review = raw_review
    elif isinstance(raw_review, dict):
        try:
            parsed_review = AIFileReviewResponse.model_validate(raw_review)
        except (ValidationError, TypeError, ValueError):
            schema_failures += 1
            return AIGroundingResult(
                grounded_findings=[],
                triaged_scanner_findings=[],
                corroborated_scanner_findings=[],
                claims_total=0,
                claims_valid=0,
                claims_rejected=0,
                rejections={},
                schema_failures=schema_failures,
            )
    else:
        schema_failures += 1
        return AIGroundingResult(
            grounded_findings=[],
            triaged_scanner_findings=[],
            corroborated_scanner_findings=[],
            claims_total=0,
            claims_valid=0,
            claims_rejected=0,
            rejections={},
            schema_failures=schema_failures,
        )

    claims_total = len(parsed_review.findings) + len(parsed_review.scanner_triage)

    file_lines = file_content.splitlines()
    norm_file_path = normalize_and_validate_path(file_path)

    # 2. Process AI Finding Claims
    raw_grounded: list[dict[str, Any]] = []

    for claim in parsed_review.findings:
        # Rule: AI cannot author hardcoded_secret findings (Gitleaks owns that)
        if claim.category == FindingCategory.HARDCODED_SECRET:
            record_rejection("hardcoded_secret_prohibited")
            continue

        # Rule: Line range must lie inside the shown window and be within the file
        if (
            claim.start_line < window_start_line
            or claim.end_line > window_end_line
            or claim.start_line > claim.end_line
            or claim.start_line < 1
            or claim.end_line > len(file_lines)
        ):
            record_rejection("line_range_out_of_bounds")
            continue

        # Rule: Span must not exceed 40 lines
        if (claim.end_line - claim.start_line + 1) > 40:
            record_rejection("line_span_exceeds_max")
            continue

        # Evidence grounding check
        grounding = verify_evidence_grounding(
            file_lines=file_lines,
            window_start_line=window_start_line,
            window_end_line=window_end_line,
            claim_start_line=claim.start_line,
            claim_end_line=claim.end_line,
            evidence_quote=claim.evidence_quote,
        )

        if not grounding.is_grounded:
            record_rejection(grounding.rejection_reason or "ungrounded")
            continue

        effective_start = grounding.new_start_line or claim.start_line
        effective_end = grounding.new_end_line or claim.end_line

        # Extract code snippet from the real file
        snippet_lines = file_lines[effective_start - 1 : effective_end]
        snippet_text = "\n".join(snippet_lines)
        if not snippet_text.strip():
            record_rejection("empty_snippet")
            continue

        # Redact any secrets appearing in the snippet
        for pattern in _SECRET_VALUE_PATTERNS:
            snippet_text = pattern.sub("[REDACTED]", snippet_text)
        if len(snippet_text) > 2000:
            snippet_text = snippet_text[:1997] + "..."

        # Compute code anchor for fingerprinting
        try:
            code_anchor = compute_code_anchor(snippet_text)
        except ValueError:
            record_rejection("empty_anchor")
            continue

        # Apply severity and confidence caps (Section 10.8)
        # AI severity is capped at medium
        capped_from: dict[str, str] | None = None
        if claim.severity_suggested in ("high", "critical"):
            severity = FindingSeverity.MEDIUM
            capped_from = {"severity": claim.severity_suggested}
        else:
            severity = FindingSeverity(claim.severity_suggested)

        # AI confidence is capped at medium
        if str(claim.confidence) == "high":
            confidence = FindingConfidence.MEDIUM
            if capped_from is None:
                capped_from = {}
            capped_from["confidence"] = "high"
        else:
            confidence = FindingConfidence(claim.confidence)

        # CWE allowlist check and reference creation (Section 11.5)
        references: list[FindingReference] = []
        if claim.cwe_id is not None and claim.cwe_id in COMMON_CWE_ALLOWLIST:
            references.append(
                FindingReference(
                    type="cwe",
                    id=f"CWE-{claim.cwe_id}",
                    url=f"https://cwe.mitre.org/data/definitions/{claim.cwe_id}.html",
                )
            )

        # In-diff computation
        in_diff: bool | None = None
        if in_diff_lines is not None:
            in_diff = any(
                line_no in in_diff_lines for line_no in range(effective_start, effective_end + 1)
            )

        sanitized_title = sanitize_ai_text(claim.title) or "AI Security Finding"
        sanitized_description = (
            sanitize_ai_text(claim.description)
            or "Potential security vulnerability identified by AI reviewer."
        )
        sanitized_remediation = (
            sanitize_ai_text(claim.remediation) or "Review and sanitize input handling."
        )

        ai_assessment = AIAssessment(
            verdict=None,
            rationale=None,
            explanation=sanitized_description[:1000],
            relocated=grounding.relocated,
            capped_from=capped_from,
        )

        rule_id = f"sentinel-ai-{claim.category.value}"

        raw_grounded.append(
            {
                "rule_id": rule_id,
                "category": claim.category,
                "title": sanitized_title[:120],
                "description": sanitized_description[:800],
                "remediation": sanitized_remediation[:800],
                "severity": severity,
                "confidence": confidence,
                "verification_status": VerificationStatus.AI_GROUNDED,
                "file_path": norm_file_path,
                "start_line": effective_start,
                "end_line": effective_end,
                "snippet": snippet_text,
                "snippet_start_line": effective_start,
                "references": references,
                "in_diff": in_diff,
                "ai_assessment": ai_assessment,
                "code_anchor": code_anchor,
            }
        )

    # 3. Assign occurrence indices and compute versioned fingerprints
    indexed_items = assign_occurrence_indices(
        raw_grounded,
        key_func=lambda item: (
            f"ai:{item['category'].value}",
            item["file_path"],
            item["code_anchor"],
        ),
        line_func=lambda item: item["start_line"],
    )

    grounded_canonical_findings: list[CanonicalFinding] = []
    for item, occ in indexed_items:
        fingerprint = compute_finding_fingerprint(
            rule_id=item["rule_id"],
            source="ai",
            file_path=item["file_path"],
            anchor=item["code_anchor"],
            occ=occ,
            category=item["category"].value,
        )

        canonical = CanonicalFinding(
            rule_id=item["rule_id"],
            source=FindingSource.AI,
            sources=[FindingSourceRef(source=FindingSource.AI, rule_id=item["rule_id"])],
            category=item["category"],
            title=item["title"],
            description=item["description"],
            severity=item["severity"],
            confidence=item["confidence"],
            verification_status=item["verification_status"],
            file_path=item["file_path"],
            start_line=item["start_line"],
            end_line=item["end_line"],
            snippet=item["snippet"],
            snippet_start_line=item["snippet_start_line"],
            remediation=item["remediation"],
            references=item["references"],
            in_diff=item["in_diff"],
            fingerprint=fingerprint,
            ai_assessment=item["ai_assessment"],
        )
        grounded_canonical_findings.append(canonical)
        claims_valid += 1

    # 4. Process Scanner Triage Claims
    triaged_scanner_findings: list[CanonicalFinding] = []
    corroborated_scanner_findings: list[CanonicalFinding] = []

    available_refs = scanner_findings_by_ref or {}

    for triage in parsed_review.scanner_triage:
        ref = triage.scanner_ref.strip()
        if ref not in available_refs:
            record_rejection("unknown_scanner_ref")
            continue

        target = available_refs[ref]
        sanitized_rationale = sanitize_ai_text(triage.rationale)[:300]

        # Check if an AI claim also corroborated this scanner finding at the same location
        is_corroborated = any(
            af.file_path == target.file_path
            and not (af.end_line < target.start_line or af.start_line > target.end_line)
            for af in grounded_canonical_findings
        )

        new_status = (
            VerificationStatus.AI_CORROBORATED if is_corroborated else target.verification_status
        )

        updated_assessment = AIAssessment(
            verdict=triage.verdict,
            rationale=sanitized_rationale,
            explanation=target.ai_assessment.explanation if target.ai_assessment else None,
            relocated=target.ai_assessment.relocated if target.ai_assessment else False,
            capped_from=target.ai_assessment.capped_from if target.ai_assessment else None,
        )

        # Clone target finding with updated triage assessment
        updated_scanner_finding = CanonicalFinding(
            rule_id=target.rule_id,
            source=target.source,
            sources=target.sources,
            category=target.category,
            title=target.title,
            description=target.description,
            severity=target.severity,
            confidence=target.confidence,
            verification_status=new_status,
            file_path=target.file_path,
            start_line=target.start_line,
            end_line=target.end_line,
            snippet=target.snippet,
            snippet_start_line=target.snippet_start_line,
            remediation=target.remediation,
            references=target.references,
            in_diff=target.in_diff,
            fingerprint=target.fingerprint,
            ai_assessment=updated_assessment,
            raw=target.raw,
        )

        triaged_scanner_findings.append(updated_scanner_finding)
        if is_corroborated:
            corroborated_scanner_findings.append(updated_scanner_finding)
        claims_valid += 1

    return AIGroundingResult(
        grounded_findings=grounded_canonical_findings,
        triaged_scanner_findings=triaged_scanner_findings,
        corroborated_scanner_findings=corroborated_scanner_findings,
        claims_total=claims_total,
        claims_valid=claims_valid,
        claims_rejected=claims_rejected,
        rejections=rejections,
        schema_failures=schema_failures,
    )
