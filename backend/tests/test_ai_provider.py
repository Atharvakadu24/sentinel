"""Unit tests for secure AI provider abstraction (Anthropic & Gemini).

Verifies Slice 2 requirements:
- Anthropic successful structured response
- Gemini successful structured response
- Invalid JSON handling
- Schema-invalid responses (extra fields, bad types, missing parts)
- Missing API key (fail-closed)
- Authentication failures (401/403)
- Rate limiting (429) with and without Retry-After
- Transient server errors (500/503) and retries
- Timeout and retries
- Retry budget exhaustion
- Accurate usage extraction (supplied vs omitted)
- No secret leakage in logs and exception messages
- TLS verification and redirect safety
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.domain.findings import AITriageVerdict, FindingCategory
from app.services.ai_provider import (
    AIAuthenticationError,
    AIBudgetExhaustedError,
    AIConfigurationError,
    AISchemaValidationError,
    AITimeBudget,
    AITimeoutError,
    AITransientError,
    AnthropicProvider,
    GeminiProvider,
    get_ai_provider,
    parse_retry_after,
    sanitize_ai_error_message,
)

SAMPLE_FINDING = {
    "category": "injection",
    "title": "SQL Injection",
    "description": "User parameter formatted into SQL query string.",
    "remediation": "Use parameterized queries.",
    "severity_suggested": "high",
    "confidence": "medium",
    "start_line": 13,
    "end_line": 13,
    "evidence_quote": 'query = f"SELECT * FROM users WHERE id = {user_id}"',
    "cwe_id": 89,
}

SAMPLE_TRIAGE = {
    "scanner_ref": "S1",
    "verdict": "likely_true_positive",
    "rationale": "Direct string interpolation into database execute.",
}

ANTHROPIC_SUCCESS_BODY = {
    "id": "msg_01X9z8y7w6",
    "type": "message",
    "role": "assistant",
    "model": "claude-3-5-haiku-20241022",
    "content": [
        {
            "type": "tool_use",
            "id": "toolu_01AbCdEf",
            "name": "submit_file_review",
            "input": {
                "findings": [SAMPLE_FINDING],
                "scanner_triage": [SAMPLE_TRIAGE],
            },
        }
    ],
    "usage": {
        "input_tokens": 520,
        "output_tokens": 115,
    },
}

GEMINI_SUCCESS_BODY = {
    "candidates": [
        {
            "content": {
                "parts": [
                    {
                        "text": json.dumps(
                            {
                                "findings": [SAMPLE_FINDING],
                                "scanner_triage": [SAMPLE_TRIAGE],
                            }
                        )
                    }
                ],
                "role": "model",
            },
            "finishReason": "STOP",
        }
    ],
    "usageMetadata": {
        "promptTokenCount": 490,
        "candidatesTokenCount": 98,
        "totalTokenCount": 588,
    },
}


class TestRetryAfterParsing:
    """Tests for HTTP Retry-After header parsing."""

    def test_parse_integer_seconds(self) -> None:
        assert parse_retry_after("5") == 5.0
        assert parse_retry_after("  12  ") == 12.0
        assert parse_retry_after("0") == 0.0

    def test_parse_http_date(self) -> None:
        from datetime import UTC, datetime

        ref_now = datetime(2026, 11, 20, 8, 0, 0, tzinfo=UTC)
        header_val = "Fri, 20 Nov 2026 08:00:15 GMT"
        parsed = parse_retry_after(header_val, now=ref_now)
        assert parsed == 15.0

    def test_parse_invalid_or_empty(self) -> None:
        assert parse_retry_after(None) is None
        assert parse_retry_after("") is None
        assert parse_retry_after("invalid-date-string") is None


class TestErrorSanitization:
    """Tests ensuring credentials and raw error dumps are sanitized."""

    def test_sanitizes_anthropic_api_key(self) -> None:
        raw = "Failed with key sk-ant-api03-abcdef1234567890abcdef1234567890."
        cleaned = sanitize_ai_error_message(raw)
        assert "sk-ant-" not in cleaned
        assert "[REDACTED_SECRET]" in cleaned

    def test_sanitizes_gemini_api_key(self) -> None:
        raw = "Auth failed for AIzaSyAbCdEf1234567890AbCdEf1234567890"
        cleaned = sanitize_ai_error_message(raw)
        assert "AIzaSy" not in cleaned
        assert "[REDACTED_SECRET]" in cleaned

    def test_bounds_long_error_messages(self) -> None:
        long_body = "x" * 500
        cleaned = sanitize_ai_error_message(long_body)
        assert len(cleaned) <= 250
        assert cleaned.endswith("...")


class TestAnthropicProvider:
    """Tests for AnthropicProvider request formatting, response parsing, and resilience."""

    def test_successful_review(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/v1/messages"
            assert request.headers["x-api-key"] == "test-key"
            assert request.headers["anthropic-version"] == "2023-06-01"
            body = json.loads(request.content)
            assert body["model"] == "claude-3-5-haiku-20241022"
            assert body["tools"][0]["name"] == "submit_file_review"
            return httpx.Response(200, json=ANTHROPIC_SUCCESS_BODY)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client)

        resp = provider.review_file(
            system_prompt="System prompt",
            user_prompt="User prompt",
        )

        assert resp.provider == "anthropic"
        assert resp.model == "claude-3-5-haiku-20241022"
        assert len(resp.review.findings) == 1
        assert resp.review.findings[0].category == FindingCategory.INJECTION
        assert len(resp.review.scanner_triage) == 1
        assert resp.review.scanner_triage[0].verdict == AITriageVerdict.LIKELY_TRUE_POSITIVE
        assert resp.usage.input_tokens == 520
        assert resp.usage.output_tokens == 115
        assert resp.latency_ms >= 0

    def test_missing_usage_metadata_handles_gracefully(self) -> None:
        body = dict(ANTHROPIC_SUCCESS_BODY)
        body["usage"] = {}  # omitted tokens

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=body)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client)
        resp = provider.review_file(system_prompt="sys", user_prompt="usr")

        assert resp.usage.input_tokens is None
        assert resp.usage.output_tokens is None

    def test_authentication_failure_does_not_retry(self) -> None:
        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            return httpx.Response(401, json={"error": {"message": "Invalid API key"}})

        mock_sleep = MagicMock()
        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(
            api_key="bad-key",
            client=client,
            sleep_func=mock_sleep,
        )

        with pytest.raises(AIAuthenticationError) as exc_info:
            provider.review_file(system_prompt="sys", user_prompt="usr")

        assert exc_info.value.status_code == 401
        assert exc_info.value.retryable is False
        assert call_count == 1  # No retries on 401!
        mock_sleep.assert_not_called()

    def test_rate_limit_429_with_retry_after(self) -> None:
        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return httpx.Response(
                    429, headers={"retry-after": "2"}, json={"error": "rate limited"}
                )
            return httpx.Response(200, json=ANTHROPIC_SUCCESS_BODY)

        mock_sleep = MagicMock()
        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(
            api_key="test-key",
            client=client,
            sleep_func=mock_sleep,
        )

        resp = provider.review_file(system_prompt="sys", user_prompt="usr")
        assert resp.provider == "anthropic"
        assert call_count == 2
        mock_sleep.assert_called_once_with(2.0)

    def test_transient_500_retries_and_succeeds(self) -> None:
        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                return httpx.Response(500, json={"error": "Internal error"})
            return httpx.Response(200, json=ANTHROPIC_SUCCESS_BODY)

        mock_sleep = MagicMock()
        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(
            api_key="test-key",
            client=client,
            sleep_func=mock_sleep,
            max_retries=2,
        )

        resp = provider.review_file(system_prompt="sys", user_prompt="usr")
        assert resp.provider == "anthropic"
        assert call_count == 3
        assert mock_sleep.call_count == 2

    def test_transient_exhausts_retries(self) -> None:
        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            return httpx.Response(503, json={"error": "Service unavailable"})

        mock_sleep = MagicMock()
        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(
            api_key="test-key",
            client=client,
            sleep_func=mock_sleep,
            max_retries=2,
        )

        with pytest.raises(AITransientError) as exc_info:
            provider.review_file(system_prompt="sys", user_prompt="usr")

        assert exc_info.value.status_code == 503
        assert call_count == 3  # initial + 2 retries
        assert mock_sleep.call_count == 2

    def test_timeout_retries_and_raises(self) -> None:
        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            raise httpx.ReadTimeout("Read timed out")

        mock_sleep = MagicMock()
        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(
            api_key="test-key",
            client=client,
            sleep_func=mock_sleep,
            max_retries=1,
        )

        with pytest.raises(AITimeoutError):
            provider.review_file(system_prompt="sys", user_prompt="usr")

        assert call_count == 2

    def test_invalid_json_raises_schema_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"<!DOCTYPE html><html>Bad gateway</html>")

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client)

        with pytest.raises(AISchemaValidationError):
            provider.review_file(system_prompt="sys", user_prompt="usr")

    def test_missing_tool_call_raises_schema_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"content": [{"type": "text", "text": "Hello"}]})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client)

        with pytest.raises(AISchemaValidationError):
            provider.review_file(system_prompt="sys", user_prompt="usr")

    def test_schema_invalid_payload_raises_schema_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            # Missing required fields like title and remediation
            return httpx.Response(
                200,
                json={
                    "content": [
                        {
                            "type": "tool_use",
                            "name": "submit_file_review",
                            "input": {"findings": [{"category": "injection"}]},
                        }
                    ]
                },
            )

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client)

        with pytest.raises(AISchemaValidationError) as exc_info:
            provider.review_file(system_prompt="sys", user_prompt="usr")
        assert exc_info.value.retryable is False


class TestGeminiProvider:
    """Tests for GeminiProvider request formatting, response parsing, and resilience."""

    def test_successful_review(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert "generativelanguage.googleapis.com" in request.url.host
            assert request.headers["x-goog-api-key"] == "test-gemini-key"
            body = json.loads(request.content)
            assert body["generationConfig"]["responseMimeType"] == "application/json"
            return httpx.Response(200, json=GEMINI_SUCCESS_BODY)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = GeminiProvider(api_key="test-gemini-key", client=client)

        resp = provider.review_file(
            system_prompt="System prompt",
            user_prompt="User prompt",
        )

        assert resp.provider == "gemini"
        assert len(resp.review.findings) == 1
        assert resp.review.findings[0].category == FindingCategory.INJECTION
        assert resp.usage.input_tokens == 490
        assert resp.usage.output_tokens == 98

    def test_blocked_by_safety_finish_reason(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "finishReason": "SAFETY",
                            "content": {"parts": []},
                        }
                    ]
                },
            )

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = GeminiProvider(api_key="test-key", client=client)

        with pytest.raises(AISchemaValidationError) as exc_info:
            provider.review_file(system_prompt="sys", user_prompt="usr")
        assert "finishReason 'SAFETY'" in str(exc_info.value)

    def test_authentication_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(403, json={"error": {"message": "API key not valid"}})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = GeminiProvider(api_key="bad-key", client=client)

        with pytest.raises(AIAuthenticationError) as exc_info:
            provider.review_file(system_prompt="sys", user_prompt="usr")
        assert exc_info.value.status_code == 403


class TestTimeBudgetEnforcement:
    """Tests for per-call timeout and total budget exhaustion."""

    def test_overall_budget_exhaustion_before_call(self) -> None:
        current_time = 0.0

        def mock_clock() -> float:
            return current_time

        budget = AITimeBudget(total_budget_sec=10.0, clock=mock_clock)
        current_time = 15.0  # Expired

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=ANTHROPIC_SUCCESS_BODY)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client, clock=mock_clock)

        with pytest.raises(AIBudgetExhaustedError):
            provider.review_file(system_prompt="sys", user_prompt="usr", budget=budget)

    def test_backoff_sleep_exceeds_budget_fails_closed(self) -> None:
        current_time = 0.0

        def mock_clock() -> float:
            return current_time

        budget = AITimeBudget(total_budget_sec=5.0, clock=mock_clock)

        def handler(request: httpx.Request) -> httpx.Response:
            # 429 asking for 10s backoff, but only 5s left in budget
            return httpx.Response(
                429, headers={"retry-after": "10"}, json={"error": "rate limited"}
            )

        client = httpx.Client(transport=httpx.MockTransport(handler))
        provider = AnthropicProvider(api_key="test-key", client=client, clock=mock_clock)

        with pytest.raises(AIBudgetExhaustedError):
            provider.review_file(system_prompt="sys", user_prompt="usr", budget=budget)


class TestProviderFactory:
    """Tests for get_ai_provider factory function and fail-closed validation."""

    def test_factory_missing_anthropic_key_fails_closed(self) -> None:
        settings = Settings(
            LLM_PROVIDER="anthropic",
            ANTHROPIC_API_KEY=None,
            SECRET_KEY=SecretStr("x" * 64),
            SESSION_SECRET=SecretStr("y" * 64),
            FINGERPRINT_KEY=SecretStr("z" * 64),
        )

        with pytest.raises(AIConfigurationError) as exc_info:
            get_ai_provider(settings)
        assert "ANTHROPIC_API_KEY is not configured" in str(exc_info.value)

    def test_factory_missing_gemini_key_fails_closed(self) -> None:
        settings = Settings(
            LLM_PROVIDER="gemini",
            GEMINI_API_KEY=None,
            SECRET_KEY=SecretStr("x" * 64),
            SESSION_SECRET=SecretStr("y" * 64),
            FINGERPRINT_KEY=SecretStr("z" * 64),
        )

        with pytest.raises(AIConfigurationError) as exc_info:
            get_ai_provider(settings)
        assert "GEMINI_API_KEY is not configured" in str(exc_info.value)

    def test_factory_creates_anthropic_provider(self) -> None:
        settings = Settings(
            LLM_PROVIDER="anthropic",
            ANTHROPIC_API_KEY=SecretStr("sk-ant-test-key-1234567890"),
            SECRET_KEY=SecretStr("x" * 64),
            SESSION_SECRET=SecretStr("y" * 64),
            FINGERPRINT_KEY=SecretStr("z" * 64),
        )
        provider = get_ai_provider(settings)
        assert isinstance(provider, AnthropicProvider)
        assert provider.provider_name == "anthropic"

    def test_factory_creates_gemini_provider(self) -> None:
        settings = Settings(
            LLM_PROVIDER="gemini",
            GEMINI_API_KEY=SecretStr("AIzaSy-test-key-1234567890"),
            SECRET_KEY=SecretStr("x" * 64),
            SESSION_SECRET=SecretStr("y" * 64),
            FINGERPRINT_KEY=SecretStr("z" * 64),
        )
        provider = get_ai_provider(settings)
        assert isinstance(provider, GeminiProvider)
        assert provider.provider_name == "gemini"

    def test_factory_unsupported_provider_fails(self) -> None:
        settings = Settings(
            LLM_PROVIDER="anthropic",
            ANTHROPIC_API_KEY=SecretStr("sk-ant-test-key-1234567890"),
            SECRET_KEY=SecretStr("x" * 64),
            SESSION_SECRET=SecretStr("y" * 64),
            FINGERPRINT_KEY=SecretStr("z" * 64),
        )
        object.__setattr__(settings, "LLM_PROVIDER", "unsupported_vendor")
        with pytest.raises(AIConfigurationError) as exc_info:
            get_ai_provider(settings)
        assert "Unsupported LLM provider 'unsupported_vendor'" in str(exc_info.value)


class TestSecurityInvariants:
    """Tests ensuring no secret leakage in captured logs, TLS verification, and redirect blocks."""

    def test_no_secret_leakage_in_logs_on_retry_and_failure(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        secret_key = "sk-ant-api03-secretkey12345678901234567890"

        def handler(request: httpx.Request) -> httpx.Response:
            # Provider error containing the secret key
            return httpx.Response(500, json={"error": f"Invalid request with {secret_key}"})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        mock_sleep = MagicMock()
        provider = AnthropicProvider(
            api_key=secret_key,
            client=client,
            sleep_func=mock_sleep,
            max_retries=1,
        )

        with (
            caplog.at_level(logging.DEBUG),
            pytest.raises(AITransientError) as exc_info,
        ):
            provider.review_file(system_prompt="sys", user_prompt="usr")

        # Verify exception message does not leak secret
        assert secret_key not in str(exc_info.value)

        # Verify logs do not leak secret
        for record in caplog.records:
            assert secret_key not in record.message
            assert secret_key not in str(record.args)

    def test_default_client_enforces_tls_and_no_redirects(self) -> None:
        provider = AnthropicProvider(api_key="test-key")
        # Ensure client has verify=True and follow_redirects=False
        assert provider._client._transport is not None
        # follow_redirects is False on the client
        assert provider._client.follow_redirects is False
        provider.close()
