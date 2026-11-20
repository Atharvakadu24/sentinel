"""Secure, resilient AI provider abstraction for Anthropic and Gemini.

Implements Blueprint Section 11.1, 11.4, 11.6, and 11.8:
- Common AIProvider interface with Anthropic and Gemini adapters
- Strict JSON schema enforcement using Slice 1 AIFileReviewResponse
- Token usage extraction without guessing
- Per-call timeout and overall AI budget enforcement
- Bounded retries with exponential backoff, jitter, and Retry-After support
- Strict security boundaries: no secret logging, verify=True, follow_redirects=False
- Fail-closed configuration
"""

from __future__ import annotations

import email.utils
import json
import logging
import random
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Self

import httpx
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.schemas.ai import AIFileReviewResponse

logger = logging.getLogger("sentinel.ai.provider")

# Secret redaction patterns to prevent credential leakage in logs or exceptions
_SECRET_REDACT_PATTERNS = (
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}", re.IGNORECASE),
    re.compile(r"AIzaSy[A-Za-z0-9_-]{30,}", re.IGNORECASE),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    re.compile(r"\b(?:AKIA|ASIA|AROA)[0-9A-Z]{16}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]+", re.IGNORECASE),
    re.compile(r"(?:x-api-key|x-goog-api-key)\s*[:=]\s*['\"]?[^\s'\",;&}]+", re.IGNORECASE),
    re.compile(
        r"(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]", re.IGNORECASE
    ),
    re.compile(
        r"-----BEGIN [A-Z0-9_-]+ PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9_-]+ PRIVATE KEY-----|$)",
        re.IGNORECASE,
    ),
)


def sanitize_ai_error_message(text: str | None) -> str:
    """Sanitize error messages to prevent leakage of credentials or sensitive data."""
    if not text:
        return "Unknown error"

    # Strip control characters
    cleaned = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)

    # Redact secret patterns
    for pat in _SECRET_REDACT_PATTERNS:
        cleaned = pat.sub("[REDACTED_SECRET]", cleaned)

    cleaned = cleaned.strip()
    # Bound error message length to prevent dumping arbitrary error pages or source code
    if len(cleaned) > 250:
        cleaned = cleaned[:247] + "..."
    return cleaned


def parse_retry_after(header_value: str | None, now: datetime | None = None) -> float | None:
    """Parse HTTP Retry-After header into delta seconds.

    Supports both integer seconds and RFC 2822 / RFC 7231 HTTP dates.
    """
    if not header_value:
        return None

    cleaned = header_value.strip()

    # Case 1: Integer or float seconds
    try:
        seconds = float(cleaned)
        return max(0.0, seconds)
    except ValueError:
        pass

    # Case 2: HTTP-date format
    try:
        parsed_dt = email.utils.parsedate_to_datetime(cleaned)
        current_time = now or datetime.now(UTC)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        delta = (parsed_dt - current_time).total_seconds()
        return max(0.0, delta)
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Error Hierarchy
# ---------------------------------------------------------------------------


class AIProviderError(Exception):
    """Base exception for AI provider operations."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        status_code: int | None = None,
        retryable: bool = False,
        error_code: str = "AI_PROVIDER_ERROR",
    ) -> None:
        safe_message = sanitize_ai_error_message(message)
        super().__init__(safe_message)
        self.provider = provider
        self.status_code = status_code
        self.retryable = retryable
        self.error_code = error_code


class AIConfigurationError(AIProviderError):
    """Raised when provider configuration or credentials are missing or invalid."""

    def __init__(self, message: str, *, provider: str | None = None) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=None,
            retryable=False,
            error_code="AI_CONFIG_ERROR",
        )


class AIAuthenticationError(AIProviderError):
    """Raised on 401 Unauthorized or 403 Forbidden from the AI provider."""

    def __init__(
        self, message: str, *, provider: str | None = None, status_code: int = 401
    ) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=status_code,
            retryable=False,
            error_code="AI_AUTH_ERROR",
        )


class AIRateLimitError(AIProviderError):
    """Raised on 429 Too Many Requests."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=429,
            retryable=True,
            error_code="AI_RATE_LIMIT",
        )
        self.retry_after = retry_after


class AITransientError(AIProviderError):
    """Raised on transient 5xx server errors."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=status_code,
            retryable=True,
            error_code="AI_TRANSIENT_ERROR",
        )


class AITimeoutError(AIProviderError):
    """Raised when an HTTP request to the AI provider times out."""

    def __init__(self, message: str, *, provider: str | None = None) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=None,
            retryable=True,
            error_code="AI_TIMEOUT",
        )


class AISchemaValidationError(AIProviderError):
    """Raised when provider returns malformed JSON or fails schema validation."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        raw_payload: str | None = None,
    ) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=None,
            retryable=False,
            error_code="AI_SCHEMA_ERROR",
        )
        self.raw_payload = raw_payload


class AIBudgetExhaustedError(AIProviderError):
    """Raised when the overall AI execution budget has been exhausted."""

    def __init__(self, message: str, *, provider: str | None = None) -> None:
        super().__init__(
            message,
            provider=provider,
            status_code=None,
            retryable=False,
            error_code="AI_BUDGET_EXHAUSTED",
        )


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AIProviderUsage:
    """Token usage reported by the AI provider."""

    input_tokens: int | None = None
    output_tokens: int | None = None


@dataclass(frozen=True)
class AIProviderResponse:
    """Validated structured response from an AI provider."""

    review: AIFileReviewResponse
    provider: str
    model: str
    usage: AIProviderUsage
    latency_ms: int
    raw_content: str | None = None


class AITimeBudget:
    """Enforces total AI execution budget across calls and retries."""

    def __init__(
        self,
        total_budget_sec: float = 90.0,
        per_call_timeout_sec: float = 30.0,
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        self.total_budget_sec = max(0.1, total_budget_sec)
        self.per_call_timeout_sec = max(0.1, per_call_timeout_sec)
        self._clock = clock
        self._start_time = clock()

    @property
    def elapsed_sec(self) -> float:
        return max(0.0, self._clock() - self._start_time)

    @property
    def remaining_sec(self) -> float:
        return max(0.0, self.total_budget_sec - self.elapsed_sec)

    @property
    def is_exhausted(self) -> bool:
        return self.remaining_sec <= 0.0

    def get_call_timeout(self) -> float:
        """Calculate timeout for the next HTTP call, bounded by remaining budget."""
        remaining = self.remaining_sec
        if remaining <= 0:
            raise AIBudgetExhaustedError("Overall AI time budget has been exhausted")
        return min(self.per_call_timeout_sec, remaining)


# ---------------------------------------------------------------------------
# Base Provider
# ---------------------------------------------------------------------------


class AIProvider(ABC):
    """Abstract base class for AI review providers."""

    def __init__(
        self,
        *,
        model: str,
        client: httpx.Client | None = None,
        base_url: str | None = None,
        clock: Callable[[], float] = time.perf_counter,
        sleep_func: Callable[[float], None] = time.sleep,
        max_retries: int = 2,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/") if base_url else None
        self._custom_client = client is not None
        self._client = client or httpx.Client(
            verify=True,
            follow_redirects=False,
            timeout=httpx.Timeout(30.0, connect=10.0),
        )
        self._clock = clock
        self._sleep = sleep_func
        self.max_retries = max_retries

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Unique provider name (e.g. 'anthropic', 'gemini')."""
        ...

    @abstractmethod
    def _execute_review_call(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_sec: float,
    ) -> AIProviderResponse:
        """Execute a single HTTP call to the provider and parse the response."""
        ...

    def review_file(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        budget: AITimeBudget | None = None,
    ) -> AIProviderResponse:
        """Execute a file review with bounded retries, backoff, and budget enforcement."""
        if budget is None:
            budget = AITimeBudget(clock=self._clock)

        attempt = 0
        last_error: Exception | None = None

        while attempt <= self.max_retries:
            if budget.is_exhausted:
                raise AIBudgetExhaustedError(
                    f"Overall AI budget of {budget.total_budget_sec}s exhausted",
                    provider=self.provider_name,
                )

            call_timeout = budget.get_call_timeout()

            try:
                return self._execute_review_call(
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    timeout_sec=call_timeout,
                )
            except (AIRateLimitError, AITransientError, AITimeoutError) as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    logger.warning(
                        "AI review failed on provider %s after %d retries: %s",
                        self.provider_name,
                        attempt,
                        str(exc),
                    )
                    raise

                # Determine backoff delay
                if isinstance(exc, AIRateLimitError) and exc.retry_after is not None:
                    delay = min(exc.retry_after, 10.0)
                else:
                    delay = min(10.0, (1.0 * (2**attempt)) + random.uniform(0.1, 0.4))

                if delay >= budget.remaining_sec:
                    raise AIBudgetExhaustedError(
                        f"Retry backoff delay of {delay:.2f}s exceeds remaining budget of {budget.remaining_sec:.2f}s",
                        provider=self.provider_name,
                    ) from exc

                logger.info(
                    "Transient %s error from %s (attempt %d/%d); retrying in %.2fs",
                    type(exc).__name__,
                    self.provider_name,
                    attempt + 1,
                    self.max_retries,
                    delay,
                )
                self._sleep(delay)
                attempt += 1

        if last_error:
            raise last_error
        raise AIProviderError("Unexpected termination of review loop", provider=self.provider_name)

    def close(self) -> None:
        """Close the underlying HTTP client if created by this provider."""
        if not self._custom_client:
            self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Anthropic Provider
# ---------------------------------------------------------------------------


class AnthropicProvider(AIProvider):
    """Anthropic Claude provider using forced tool-use structured outputs."""

    DEFAULT_BASE_URL = "https://api.anthropic.com"
    API_VERSION = "2023-06-01"
    TOOL_NAME = "submit_file_review"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "claude-3-5-haiku-20241022",
        client: httpx.Client | None = None,
        base_url: str | None = None,
        clock: Callable[[], float] = time.perf_counter,
        sleep_func: Callable[[float], None] = time.sleep,
        max_retries: int = 2,
    ) -> None:
        super().__init__(
            model=model,
            client=client,
            base_url=base_url or self.DEFAULT_BASE_URL,
            clock=clock,
            sleep_func=sleep_func,
            max_retries=max_retries,
        )
        if not api_key or not api_key.strip():
            raise AIConfigurationError("Anthropic API key is required", provider="anthropic")
        self._api_key = api_key.strip()

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def _execute_review_call(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_sec: float,
    ) -> AIProviderResponse:
        url = f"{self.base_url}/v1/messages"
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": self.API_VERSION,
            "content-type": "application/json",
        }

        tool_schema = AIFileReviewResponse.model_json_schema()
        payload = {
            "model": self.model,
            "max_tokens": 1500,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "tools": [
                {
                    "name": self.TOOL_NAME,
                    "description": "Submit structured security review findings and scanner triage for the reviewed file.",
                    "input_schema": tool_schema,
                }
            ],
            "tool_choice": {"type": "tool", "name": self.TOOL_NAME},
        }

        start_time = self._clock()
        try:
            resp = self._client.post(
                url,
                headers=headers,
                json=payload,
                timeout=httpx.Timeout(timeout_sec, connect=min(10.0, timeout_sec)),
            )
        except httpx.TimeoutException as exc:
            raise AITimeoutError(
                f"Anthropic request timed out after {timeout_sec:.2f}s",
                provider=self.provider_name,
            ) from exc
        except httpx.NetworkError as exc:
            raise AITransientError(
                f"Anthropic network connectivity error: {exc}",
                provider=self.provider_name,
            ) from exc

        latency_ms = int((self._clock() - start_time) * 1000)

        # Handle HTTP status codes
        if resp.status_code == 429:
            retry_after = parse_retry_after(resp.headers.get("retry-after"))
            raise AIRateLimitError(
                "Anthropic rate limit exceeded (429)",
                provider=self.provider_name,
                retry_after=retry_after,
            )
        elif resp.status_code in (401, 403):
            raise AIAuthenticationError(
                f"Anthropic authentication failed ({resp.status_code})",
                provider=self.provider_name,
                status_code=resp.status_code,
            )
        elif resp.status_code in (500, 502, 503, 504):
            raise AITransientError(
                f"Anthropic server error ({resp.status_code})",
                provider=self.provider_name,
                status_code=resp.status_code,
            )
        elif resp.status_code != 200:
            raise AIProviderError(
                f"Anthropic request failed with status {resp.status_code}",
                provider=self.provider_name,
                status_code=resp.status_code,
            )

        # Parse JSON response
        try:
            data = resp.json()
        except Exception as exc:
            raise AISchemaValidationError(
                "Anthropic response is not valid JSON",
                provider=self.provider_name,
            ) from exc

        # Extract tool_use input
        raw_review_data: Any = None
        content_blocks = data.get("content", [])
        if isinstance(content_blocks, list):
            for block in content_blocks:
                if (
                    isinstance(block, dict)
                    and block.get("type") == "tool_use"
                    and block.get("name") == self.TOOL_NAME
                ):
                    raw_review_data = block.get("input")
                    break

        if raw_review_data is None:
            raise AISchemaValidationError(
                "Anthropic response did not contain required submit_file_review tool call",
                provider=self.provider_name,
            )

        # Validate against Slice 1 schema (extra="forbid")
        try:
            review = AIFileReviewResponse.model_validate(raw_review_data)
        except ValidationError as exc:
            raise AISchemaValidationError(
                f"Anthropic structured output failed schema validation: {exc}",
                provider=self.provider_name,
                raw_payload=json.dumps(raw_review_data)
                if isinstance(raw_review_data, dict)
                else str(raw_review_data),
            ) from exc

        # Extract usage metrics when supplied
        usage_data = data.get("usage")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage_data, dict):
            in_t = usage_data.get("input_tokens")
            out_t = usage_data.get("output_tokens")
            if isinstance(in_t, int):
                input_tokens = in_t
            if isinstance(out_t, int):
                output_tokens = out_t

        return AIProviderResponse(
            review=review,
            provider=self.provider_name,
            model=self.model,
            usage=AIProviderUsage(input_tokens=input_tokens, output_tokens=output_tokens),
            latency_ms=latency_ms,
        )


# ---------------------------------------------------------------------------
# Gemini Provider
# ---------------------------------------------------------------------------


class GeminiProvider(AIProvider):
    """Google Gemini provider using responseSchema structured outputs."""

    DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "gemini-1.5-flash",
        client: httpx.Client | None = None,
        base_url: str | None = None,
        clock: Callable[[], float] = time.perf_counter,
        sleep_func: Callable[[float], None] = time.sleep,
        max_retries: int = 2,
    ) -> None:
        super().__init__(
            model=model,
            client=client,
            base_url=base_url or self.DEFAULT_BASE_URL,
            clock=clock,
            sleep_func=sleep_func,
            max_retries=max_retries,
        )
        if not api_key or not api_key.strip():
            raise AIConfigurationError("Gemini API key is required", provider="gemini")
        self._api_key = api_key.strip()

    @property
    def provider_name(self) -> str:
        return "gemini"

    def _execute_review_call(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_sec: float,
    ) -> AIProviderResponse:
        url = f"{self.base_url}/v1beta/models/{self.model}:generateContent"
        headers = {
            "x-goog-api-key": self._api_key,
            "content-type": "application/json",
        }

        schema = AIFileReviewResponse.model_json_schema()
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.0,
                "maxOutputTokens": 1500,
                "responseMimeType": "application/json",
                "responseSchema": schema,
            },
        }

        start_time = self._clock()
        try:
            resp = self._client.post(
                url,
                headers=headers,
                json=payload,
                timeout=httpx.Timeout(timeout_sec, connect=min(10.0, timeout_sec)),
            )
        except httpx.TimeoutException as exc:
            raise AITimeoutError(
                f"Gemini request timed out after {timeout_sec:.2f}s",
                provider=self.provider_name,
            ) from exc
        except httpx.NetworkError as exc:
            raise AITransientError(
                f"Gemini network connectivity error: {exc}",
                provider=self.provider_name,
            ) from exc

        latency_ms = int((self._clock() - start_time) * 1000)

        # Handle HTTP status codes
        if resp.status_code == 429:
            retry_after = parse_retry_after(resp.headers.get("retry-after"))
            raise AIRateLimitError(
                "Gemini rate limit exceeded (429)",
                provider=self.provider_name,
                retry_after=retry_after,
            )
        elif resp.status_code in (401, 403):
            raise AIAuthenticationError(
                f"Gemini authentication failed ({resp.status_code})",
                provider=self.provider_name,
                status_code=resp.status_code,
            )
        elif resp.status_code in (500, 502, 503, 504):
            raise AITransientError(
                f"Gemini server error ({resp.status_code})",
                provider=self.provider_name,
                status_code=resp.status_code,
            )
        elif resp.status_code != 200:
            raise AIProviderError(
                f"Gemini request failed with status {resp.status_code}",
                provider=self.provider_name,
                status_code=resp.status_code,
            )

        # Parse JSON response
        try:
            data = resp.json()
        except Exception as exc:
            raise AISchemaValidationError(
                "Gemini response is not valid JSON",
                provider=self.provider_name,
            ) from exc

        candidates = data.get("candidates", [])
        if not candidates or not isinstance(candidates, list):
            raise AISchemaValidationError(
                "Gemini response returned no candidates",
                provider=self.provider_name,
            )

        candidate = candidates[0]
        finish_reason = candidate.get("finishReason")
        if finish_reason in ("SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT"):
            raise AISchemaValidationError(
                f"Gemini candidate was blocked by finishReason '{finish_reason}'",
                provider=self.provider_name,
            )

        parts = candidate.get("content", {}).get("parts", [])
        if not parts or not isinstance(parts, list):
            raise AISchemaValidationError(
                "Gemini candidate content contained no parts",
                provider=self.provider_name,
            )

        json_text = parts[0].get("text", "")
        if not json_text or not isinstance(json_text, str):
            raise AISchemaValidationError(
                "Gemini candidate part contained empty or non-string text",
                provider=self.provider_name,
            )

        # Validate against Slice 1 schema (extra="forbid")
        try:
            review = AIFileReviewResponse.model_validate_json(json_text)
        except (ValidationError, ValueError) as exc:
            raise AISchemaValidationError(
                f"Gemini structured output failed schema validation: {exc}",
                provider=self.provider_name,
                raw_payload=json_text,
            ) from exc

        # Extract usage metrics when supplied
        usage_meta = data.get("usageMetadata")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage_meta, dict):
            prompt_t = usage_meta.get("promptTokenCount")
            cand_t = usage_meta.get("candidatesTokenCount")
            if isinstance(prompt_t, int):
                input_tokens = prompt_t
            if isinstance(cand_t, int):
                output_tokens = cand_t

        return AIProviderResponse(
            review=review,
            provider=self.provider_name,
            model=self.model,
            usage=AIProviderUsage(input_tokens=input_tokens, output_tokens=output_tokens),
            latency_ms=latency_ms,
        )


# ---------------------------------------------------------------------------
# Provider Factory
# ---------------------------------------------------------------------------


def get_ai_provider(
    settings: Settings | None = None,
    *,
    client: httpx.Client | None = None,
    base_url: str | None = None,
    clock: Callable[[], float] | None = None,
    sleep_func: Callable[[float], None] | None = None,
) -> AIProvider:
    """Instantiate and return the configured AIProvider based on application settings.

    Fails closed if the configured provider's API key is missing.
    """
    if settings is None:
        settings = get_settings()

    provider_name = (settings.LLM_PROVIDER or "").lower().strip()
    model = settings.LLM_MODEL

    kwargs: dict[str, Any] = {
        "model": model,
        "client": client,
        "base_url": base_url,
    }
    if clock is not None:
        kwargs["clock"] = clock
    if sleep_func is not None:
        kwargs["sleep_func"] = sleep_func

    if provider_name == "anthropic":
        if not settings.ANTHROPIC_API_KEY:
            raise AIConfigurationError(
                "ANTHROPIC_API_KEY is not configured",
                provider="anthropic",
            )
        api_key = settings.ANTHROPIC_API_KEY.get_secret_value()
        if not api_key.strip():
            raise AIConfigurationError(
                "ANTHROPIC_API_KEY cannot be empty",
                provider="anthropic",
            )
        return AnthropicProvider(api_key=api_key, **kwargs)

    elif provider_name == "gemini":
        if not settings.GEMINI_API_KEY:
            raise AIConfigurationError(
                "GEMINI_API_KEY is not configured",
                provider="gemini",
            )
        api_key = settings.GEMINI_API_KEY.get_secret_value()
        if not api_key.strip():
            raise AIConfigurationError(
                "GEMINI_API_KEY cannot be empty",
                provider="gemini",
            )
        return GeminiProvider(api_key=api_key, **kwargs)

    else:
        raise AIConfigurationError(
            f"Unsupported LLM provider '{provider_name}'. Must be 'anthropic' or 'gemini'."
        )
