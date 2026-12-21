"""Unit tests for Sentinel application settings and security invariants (Threat T1, T3, T13)."""

from __future__ import annotations

import os

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings


class TestSettings:
    """Tests for environment settings loading, validation, and secret masking."""

    def test_default_development_settings(self) -> None:
        settings = Settings()
        assert settings.APP_ENV == "development"
        assert settings.APP_NAME == "Sentinel"
        assert settings.PORT == 8000
        assert settings.AI_DEBUG_LOG is False

    def test_secret_masking(self) -> None:
        """Secrets must never be exposed via str() or repr() representations."""
        settings = Settings(
            SECRET_KEY=SecretStr("super_secret_master_key_1234567890123456"),
            FINGERPRINT_KEY=SecretStr("0123456789abcdef0123456789abcdef"),
        )
        assert "super_secret_master_key" not in str(settings.SECRET_KEY)
        assert "super_secret_master_key" not in repr(settings.SECRET_KEY)
        assert "0123456789abcdef" not in str(settings.FINGERPRINT_KEY)
        assert "0123456789abcdef" not in repr(settings.FINGERPRINT_KEY)

    def test_valid_custom_fingerprint_key(self) -> None:
        valid_key = "0123456789abcdef0123456789abcdef"
        settings = Settings(FINGERPRINT_KEY=SecretStr(valid_key))
        assert settings.FINGERPRINT_KEY.get_secret_value() == valid_key
        assert settings.validate_runtime_fingerprint_key() == valid_key.encode("utf-8")

    def test_fingerprint_key_whitespace_only_rejected(self) -> None:
        with pytest.raises(ValidationError, match="whitespace-only"):
            Settings(FINGERPRINT_KEY=SecretStr("               "))

    def test_fingerprint_key_too_short_rejected(self) -> None:
        with pytest.raises(ValidationError, match="at least 16 bytes"):
            Settings(FINGERPRINT_KEY=SecretStr("short_key_8b"))

    def test_runtime_validation_rejects_unconfigured_placeholder(self) -> None:
        """Default placeholder is accepted at startup in dev, but fails strict runtime check."""
        settings = Settings(
            FINGERPRINT_KEY=SecretStr("replace-with-a-secure-random-hex-key-for-fingerprinting")
        )
        with pytest.raises(ValueError, match="template placeholder"):
            settings.validate_runtime_fingerprint_key()

    def test_production_fails_if_ai_debug_log_enabled(self) -> None:
        """Blueprint Section 11.8: Startup MUST fail if AI_DEBUG_LOG is true in production."""
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(ValidationError, match="AI_DEBUG_LOG must not be true in production"):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=True,
                SECRET_KEY=valid_key,
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
            )

    def test_production_fails_if_fingerprint_key_is_placeholder(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(ValidationError, match="FINGERPRINT_KEY is invalid"):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=valid_key,
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=SecretStr(
                    "replace-with-a-secure-random-hex-key-for-fingerprinting"
                ),
            )

    def test_production_fails_if_secret_key_too_short(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(ValidationError, match="minimum length of 32 characters"):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=SecretStr("too_short_key_under_32"),
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
            )

    def test_production_fails_if_secret_key_relies_on_whitespace_padding(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(ValidationError, match="must not rely on whitespace padding"):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=SecretStr("short_key" + " " * 25),
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
            )

    def test_production_fails_if_secret_key_contains_known_placeholder(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(
            ValidationError, match="contains known placeholder pattern 'replace-with'"
        ):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=SecretStr("replace-with-a-random-32-byte-hex-string-for-dev-only"),
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
            )

    def test_production_fails_if_secret_key_exhibits_trivial_repetition(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(
            ValidationError, match="trivial repetition or insufficient character diversity"
        ):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=SecretStr("a" * 32),
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
            )

    def test_production_fails_if_session_secret_weak_or_placeholder(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(ValidationError, match="contains known placeholder pattern 'changeme'"):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=valid_key,
                SESSION_SECRET=SecretStr("changeme_session_secret_key_1234567"),
                FINGERPRINT_KEY=valid_key,
            )

    def test_production_succeeds_with_strong_configuration(self) -> None:
        settings = Settings(
            APP_ENV="production",
            AI_DEBUG_LOG=False,
            SECRET_KEY=SecretStr("12345678901234567890123456789012"),
            SESSION_SECRET=SecretStr("abcdef0123456789abcdef0123456789"),
            FINGERPRINT_KEY=SecretStr("fedcba9876543210fedcba9876543210"),
            GITLEAKS_PATH=os.path.abspath("/usr/local/bin/gitleaks"),
            ALLOWED_HOSTS="api.sentinel.example.com",
        )
        assert settings.APP_ENV == "production"
        assert settings.validate_runtime_fingerprint_key() == b"fedcba9876543210fedcba9876543210"
        assert settings.ENABLE_DEV_UNAUTHENTICATED_SCANS is False

    def test_production_fails_without_explicit_absolute_gitleaks_path(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        for bad_path in [
            "gitleaks",
            "./gitleaks",
            "   ",
            "//server/share/gitleaks",
            "file:///bin/gitleaks",
        ]:
            with pytest.raises(
                ValidationError,
                match="GITLEAKS_PATH must be an explicit absolute path in production",
            ):
                Settings(
                    APP_ENV="production",
                    AI_DEBUG_LOG=False,
                    SECRET_KEY=valid_key,
                    SESSION_SECRET=valid_key,
                    FINGERPRINT_KEY=valid_key,
                    GITLEAKS_PATH=bad_path,
                    ALLOWED_HOSTS="api.sentinel.example.com",
                )

        # Default bare "gitleaks" must also fail in production when not using docker mode
        with pytest.raises(
            ValidationError,
            match="GITLEAKS_PATH must be an explicit absolute path in production",
        ):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=valid_key,
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
                ALLOWED_HOSTS="api.sentinel.example.com",
            )

    def test_production_allows_default_gitleaks_path_in_docker_mode(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        settings = Settings(
            APP_ENV="production",
            AI_DEBUG_LOG=False,
            SECRET_KEY=valid_key,
            SESSION_SECRET=valid_key,
            FINGERPRINT_KEY=valid_key,
            SCANNER_EXECUTION_MODE="docker",
            ALLOWED_HOSTS="api.sentinel.example.com",
        )
        assert settings.SCANNER_EXECUTION_MODE == "docker"
        assert settings.GITLEAKS_PATH == "gitleaks"

    def test_production_rejects_host_unsafe_even_with_absolute_gitleaks_path(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(
            ValidationError,
            match="SCANNER_EXECUTION_MODE='host_unsafe' is prohibited in production",
        ):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                SECRET_KEY=valid_key,
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
                SCANNER_EXECUTION_MODE="host_unsafe",
                GITLEAKS_PATH=os.path.abspath("/usr/local/bin/gitleaks"),
            )

    def test_default_enable_dev_unauthenticated_scans_is_false(self) -> None:
        settings = Settings()
        assert settings.ENABLE_DEV_UNAUTHENTICATED_SCANS is False

    def test_production_fails_if_enable_dev_unauthenticated_scans_true(self) -> None:
        valid_key = SecretStr("0123456789abcdef0123456789abcdef")
        with pytest.raises(
            ValidationError,
            match="ENABLE_DEV_UNAUTHENTICATED_SCANS must not be true in production",
        ):
            Settings(
                APP_ENV="production",
                AI_DEBUG_LOG=False,
                ENABLE_DEV_UNAUTHENTICATED_SCANS=True,
                SECRET_KEY=valid_key,
                SESSION_SECRET=valid_key,
                FINGERPRINT_KEY=valid_key,
            )

    def test_invalid_app_env_rejected(self) -> None:
        """Non-standard or mis-cased environment names are rejected by Literal validation."""
        for invalid_env in ["staging", "PRODUCTION", "prod", "DEV", ""]:
            with pytest.raises(ValidationError):
                Settings(APP_ENV=invalid_env)

    def test_enable_dev_unauthenticated_scans_boolean_parsing(self) -> None:
        """Verify strict boolean parsing for dev unauthenticated scans."""
        assert (
            Settings(ENABLE_DEV_UNAUTHENTICATED_SCANS=False).ENABLE_DEV_UNAUTHENTICATED_SCANS
            is False
        )
        assert (
            Settings(ENABLE_DEV_UNAUTHENTICATED_SCANS=True).ENABLE_DEV_UNAUTHENTICATED_SCANS is True
        )

    def test_worker_settings_validation(self) -> None:
        """Worker queue lease and heartbeat settings must be positive and heartbeat < lease."""
        # Non-positive lease
        with pytest.raises(
            ValidationError, match="WORKER_JOB_LEASE_SEC must be a positive integer"
        ):
            Settings(WORKER_JOB_LEASE_SEC=0)
        with pytest.raises(
            ValidationError, match="WORKER_JOB_LEASE_SEC must be a positive integer"
        ):
            Settings(WORKER_JOB_LEASE_SEC=-10)

        # Non-positive heartbeat
        with pytest.raises(
            ValidationError, match="WORKER_HEARTBEAT_SEC must be a positive integer"
        ):
            Settings(WORKER_HEARTBEAT_SEC=0)
        with pytest.raises(
            ValidationError, match="WORKER_HEARTBEAT_SEC must be a positive integer"
        ):
            Settings(WORKER_HEARTBEAT_SEC=-5)

        # Heartbeat >= Lease
        with pytest.raises(
            ValidationError,
            match=r"WORKER_HEARTBEAT_SEC \(60\) must be strictly less than WORKER_JOB_LEASE_SEC \(60\)",
        ):
            Settings(WORKER_JOB_LEASE_SEC=60, WORKER_HEARTBEAT_SEC=60)

        with pytest.raises(
            ValidationError,
            match=r"WORKER_HEARTBEAT_SEC \(75\) must be strictly less than WORKER_JOB_LEASE_SEC \(60\)",
        ):
            Settings(WORKER_JOB_LEASE_SEC=60, WORKER_HEARTBEAT_SEC=75)

        # Valid custom values
        valid = Settings(WORKER_JOB_LEASE_SEC=120, WORKER_HEARTBEAT_SEC=30)
        assert valid.WORKER_JOB_LEASE_SEC == 120
        assert valid.WORKER_HEARTBEAT_SEC == 30

    def test_github_callback_urls_and_session_ttl_validation(self) -> None:
        """GitHub OAuth/install callback URLs and SESSION_TTL_SEC enforce strict bounds."""
        for bad_cb in (
            "",
            "   ",
            "https://:443/callback",
            "https://sentinel.example.com:99999/auth/github/callback",
            "https://sentinel.example.com/auth/github/callback?foo=bar",
            "https://sentinel.example.com/auth/github/callback#frag",
            "https://user:pass@sentinel.example.com/auth/github/callback",
            "https://sentinel.example.com/auth/../callback",
            "https://sentinel.example.com\\auth\\callback",
        ):
            with pytest.raises(ValidationError):
                Settings(GITHUB_AUTH_CALLBACK_URL=bad_cb)
            with pytest.raises(ValidationError):
                Settings(GITHUB_APP_INSTALL_CALLBACK_URL=bad_cb)

        for bad_ttl in (0, -60, 59, 2_592_001):
            with pytest.raises(ValidationError, match="SESSION_TTL_SEC"):
                Settings(SESSION_TTL_SEC=bad_ttl)

        valid = Settings(
            GITHUB_AUTH_CALLBACK_URL="https://sentinel.example.com/auth/github/callback",
            GITHUB_APP_INSTALL_CALLBACK_URL="https://sentinel.example.com/integrations/github/callback",
            SESSION_TTL_SEC=3600,
        )
        assert valid.GITHUB_AUTH_CALLBACK_URL == "https://sentinel.example.com/auth/github/callback"
        assert valid.SESSION_TTL_SEC == 3600

    def test_cors_origin_and_allowed_hosts_production_guards(self) -> None:
        """Missing, empty, wildcard, and malformed ALLOWED_HOSTS or unsafe CORS fail closed in production."""
        strong = SecretStr("abcdefghijklmnopqrstuvwxyz0123456789")
        abs_gitleaks = os.path.abspath("/usr/local/bin/gitleaks")

        # Development and test preserve convenient empty default
        assert Settings(APP_ENV="development").get_allowed_hosts() == ()
        assert Settings(APP_ENV="test").get_allowed_hosts() == ()

        with pytest.raises(ValidationError, match="without wildcards"):
            Settings(FRONTEND_ORIGIN="*")

        with pytest.raises(ValidationError, match="HTTPS origin"):
            Settings(
                APP_ENV="production",
                SECRET_KEY=strong,
                SESSION_SECRET=strong,
                FINGERPRINT_KEY=strong,
                GITLEAKS_PATH=abs_gitleaks,
                ALLOWED_HOSTS="api.sentinel.example.com",
                FRONTEND_ORIGIN="http://sentinel.example.com",
            )

        # Missing, empty, or whitespace-only ALLOWED_HOSTS rejected in production
        for empty_hosts in (None, "", "   "):
            kwargs = {
                "APP_ENV": "production",
                "SECRET_KEY": strong,
                "SESSION_SECRET": strong,
                "FINGERPRINT_KEY": strong,
                "GITLEAKS_PATH": abs_gitleaks,
            }
            if empty_hosts is not None:
                kwargs["ALLOWED_HOSTS"] = empty_hosts
            with pytest.raises(
                ValidationError,
                match="ALLOWED_HOSTS must contain at least one explicit hostname in production",
            ):
                Settings(**kwargs)  # type: ignore[arg-type]

        # Wildcard and malformed host entries rejected
        for bad_hosts in (
            "*",
            "*.sentinel.example.com",
            "api.sentinel.example.com,",
            "https://sentinel.example.com",
            "sentinel.example.com/api",
            "sentinel.example.com:8000",
            "user@sentinel.example.com",
            "-bad.example.com",
            "bad..example.com",
        ):
            with pytest.raises(ValidationError, match="ALLOWED_HOSTS"):
                Settings(
                    APP_ENV="production",
                    SECRET_KEY=strong,
                    SESSION_SECRET=strong,
                    FINGERPRINT_KEY=strong,
                    GITLEAKS_PATH=abs_gitleaks,
                    ALLOWED_HOSTS=bad_hosts,
                )

        # Default dev FRONTEND_ORIGIN is excluded from production CORS allowlist
        prod_default_origin = Settings(
            APP_ENV="production",
            SECRET_KEY=strong,
            SESSION_SECRET=strong,
            FINGERPRINT_KEY=strong,
            GITLEAKS_PATH=abs_gitleaks,
            ALLOWED_HOSTS="api.sentinel.example.com",
        )
        assert prod_default_origin.get_cors_allowed_origins() == []

        prod_valid = Settings(
            APP_ENV="production",
            SECRET_KEY=strong,
            SESSION_SECRET=strong,
            FINGERPRINT_KEY=strong,
            GITLEAKS_PATH=abs_gitleaks,
            FRONTEND_ORIGIN="https://sentinel.example.com/",
            ALLOWED_HOSTS="Sentinel.Example.com, API.Sentinel.Example.com, 127.0.0.1",
        )
        assert prod_valid.get_cors_allowed_origins() == ["https://sentinel.example.com"]
        assert prod_valid.get_allowed_hosts() == (
            "sentinel.example.com",
            "api.sentinel.example.com",
            "127.0.0.1",
        )

    def test_production_ai_enabled_requires_non_placeholder_key(self) -> None:
        """AI_ENABLED=true in production fails closed if provider key is missing or placeholder."""
        strong = SecretStr("abcdefghijklmnopqrstuvwxyz0123456789")
        abs_gitleaks = os.path.abspath("/usr/local/bin/gitleaks")

        with pytest.raises(ValidationError, match="LLM_PROVIDER='anthropic' is required"):
            Settings(
                APP_ENV="production",
                SECRET_KEY=strong,
                SESSION_SECRET=strong,
                FINGERPRINT_KEY=strong,
                GITLEAKS_PATH=abs_gitleaks,
                ALLOWED_HOSTS="api.sentinel.example.com",
                AI_ENABLED=True,
                LLM_PROVIDER="anthropic",
                ANTHROPIC_API_KEY=None,
            )

        with pytest.raises(ValidationError, match="placeholder"):
            Settings(
                APP_ENV="production",
                SECRET_KEY=strong,
                SESSION_SECRET=strong,
                FINGERPRINT_KEY=strong,
                GITLEAKS_PATH=abs_gitleaks,
                ALLOWED_HOSTS="api.sentinel.example.com",
                AI_ENABLED=True,
                LLM_PROVIDER="gemini",
                GEMINI_API_KEY=SecretStr("your-gemini-api-key-placeholder-value"),
            )

    def test_api_docs_disabled_and_trusted_host_enforced_in_production(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """/docs, /redoc, and /openapi.json are 404 in production and 200 in development."""
        from fastapi.testclient import TestClient

        from app.core.config import get_settings
        from app.main import create_app

        strong = SecretStr("abcdefghijklmnopqrstuvwxyz0123456789")
        prod_settings = Settings(
            APP_ENV="production",
            SECRET_KEY=strong,
            SESSION_SECRET=strong,
            FINGERPRINT_KEY=strong,
            GITLEAKS_PATH=os.path.abspath("/usr/local/bin/gitleaks"),
            FRONTEND_ORIGIN="https://sentinel.example.com",
            ALLOWED_HOSTS="api.sentinel.example.com",
        )
        monkeypatch.setattr("app.main.get_settings", lambda: prod_settings)
        get_settings.cache_clear()

        prod_app = create_app()
        with TestClient(prod_app, base_url="https://api.sentinel.example.com") as client:
            assert client.get("/healthz").status_code == 200
            assert client.get("/docs").status_code == 404
            assert client.get("/redoc").status_code == 404
            assert client.get("/openapi.json").status_code == 404
            # Untrusted Host header is rejected by TrustedHostMiddleware
            assert client.get("/healthz", headers={"Host": "evil.example.com"}).status_code == 400

        dev_settings = Settings(APP_ENV="development")
        monkeypatch.setattr("app.main.get_settings", lambda: dev_settings)
        dev_app = create_app()
        with TestClient(dev_app) as dev_client:
            assert dev_client.get("/docs").status_code == 200
            assert dev_client.get("/redoc").status_code == 200
            assert dev_client.get("/openapi.json").status_code == 200
