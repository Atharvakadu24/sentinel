"""Pydantic schemas for structured AI review outputs and triage claims.

Implements Blueprint Section 11.4:
Structured response schema with extra="forbid":
- AIFileReviewResponse
- AIFindingClaim
- AIScannerTriageClaim
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.findings import AITriageVerdict, FindingCategory


class AIScannerTriageClaim(BaseModel):
    """AI triage verdict on a deterministic scanner finding (Section 11.4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scanner_ref: str = Field(
        min_length=1,
        max_length=50,
        description="Opaque scanner reference token (e.g. 'S1', 'S2') from the prompt.",
    )
    verdict: AITriageVerdict = Field(
        ...,
        description="Triage assessment of scanner hit ('likely_true_positive', 'likely_false_positive', 'uncertain').",
    )
    rationale: str = Field(
        min_length=1,
        max_length=300,
        description="Concise justification for the triage verdict.",
    )


class AIFindingClaim(BaseModel):
    """Structured security vulnerability claim authored by the AI reviewer (Section 11.4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: FindingCategory = Field(
        ...,
        description="Vulnerability category from Section 10.5 (hardcoded_secret is prohibited).",
    )
    title: str = Field(
        min_length=1,
        max_length=120,
        description="Short, descriptive title of the finding.",
    )
    description: str = Field(
        min_length=1,
        max_length=800,
        description="Detailed vulnerability explanation and attack vector.",
    )
    remediation: str = Field(
        min_length=1,
        max_length=800,
        description="Actionable fix or mitigation guidance.",
    )
    severity_suggested: Literal["low", "medium", "high"] = Field(
        default="medium",
        description="Suggested severity; capped to 'medium' on ingestion.",
    )
    confidence: Literal["low", "medium"] = Field(
        default="medium",
        description="Confidence level; AI confidence is bounded to at most 'medium'.",
    )
    start_line: int = Field(ge=1, description="First line of the vulnerable code span.")
    end_line: int = Field(ge=1, description="Last line of the vulnerable code span.")
    evidence_quote: str = Field(
        min_length=1,
        max_length=400,
        description="Verbatim code quote from the file demonstrating the issue.",
    )
    cwe_id: int | None = Field(
        default=None,
        ge=1,
        description="Optional Common Weakness Enumeration ID (e.g. 79, 89).",
    )


class AIFileReviewResponse(BaseModel):
    """Full structured output returned by the LLM for a single reviewed file (Section 11.4)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    findings: list[AIFindingClaim] = Field(
        default_factory=list,
        max_length=10,
        description="Up to 10 AI-authored finding claims.",
    )
    scanner_triage: list[AIScannerTriageClaim] = Field(
        default_factory=list,
        description="Triage verdicts for opaque scanner findings provided in the prompt.",
    )


class AIReviewSummaryResponse(BaseModel):
    """Scan-level AI review metrics and quota accounting returned via API."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: str = Field(
        ..., description="Review status: completed, skipped_disabled, skipped_quota, failed."
    )
    provider: str = Field(..., description="LLM provider name (e.g. 'anthropic', 'gemini').")
    model: str = Field(..., description="Model identifier (e.g. 'claude-3-5-haiku-20241022').")
    prompt_version: str = Field(..., description="Prompt template version.")
    calls: int = Field(ge=0, description="Total API calls made.")
    retries: int = Field(ge=0, description="Total retry attempts.")
    input_tokens: int = Field(ge=0, description="Total input tokens consumed.")
    output_tokens: int = Field(ge=0, description="Total output tokens produced.")
    latency_ms: int = Field(ge=0, description="Total latency in milliseconds.")
    claims_total: int = Field(ge=0, description="Total claims produced by the model.")
    claims_valid: int = Field(ge=0, description="Claims validated and grounded.")
    claims_rejected: int = Field(ge=0, description="Claims rejected by the grounding pipeline.")
    schema_failures: int = Field(ge=0, description="Files failing schema validation.")
    rejections: dict[str, int] = Field(
        default_factory=dict, description="Breakdown of rejection reasons."
    )
    error_code: str | None = Field(default=None, description="Error code if review failed.")
