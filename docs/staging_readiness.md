# Sentinel Staging & External Integration Readiness

This guide describes the safe procedure for connecting Sentinel to real external services (GitHub OAuth, GitHub App installations/webhooks, PostgreSQL 16, Docker scanner isolation, and optional LLM providers) in a staging or production-like environment.

> **Never commit, log, or paste real secrets, `.pem` private keys, or API tokens into source control.**

## 1. PostgreSQL 16 & Migrations

1. Provision PostgreSQL 16 and set `DATABASE_URL` in `.env` (using strong generated credentials in non-local environments).
2. Run Alembic migrations from `backend/`:
   ```powershell
   alembic upgrade head
   ```
3. Verify schema revision is `0003 (head)`:
   ```powershell
   alembic current
   ```

## 2. Cryptographic & Session Keys

Generate unique 32-byte hex keys (`openssl rand -hex 32`) for:
- `SECRET_KEY`
- `SESSION_SECRET`
- `FINGERPRINT_KEY`

In `APP_ENV=production`, `Settings.validate_production_invariants()` fails startup if any of these are default placeholders or weak.

## 3. GitHub OAuth & GitHub App Installation

1. Create a GitHub App in GitHub Settings → Developer settings → GitHub Apps:
   - **Callback URL (OAuth):** `https://<your-domain>/api/v1/auth/github/callback`
   - **Setup URL (Installation):** `https://<your-domain>/integrations/github/callback`
   - **Webhook URL:** `https://<your-domain>/api/v1/webhooks/github`
   - **Permissions:** `Pull requests: Read & Write`, `Contents: Read-only`, `Metadata: Read-only`
   - **Subscribe to events:** `Pull request`, `Installation`, `Installation repositories`
2. Set in `.env`:
   - `GITHUB_APP_ID`
   - `GITHUB_APP_SLUG`
   - `GITHUB_CLIENT_ID`
   - `GITHUB_CLIENT_SECRET`
   - `GITHUB_WEBHOOK_SECRET`
   - `GITHUB_APP_PRIVATE_KEY_PATH` (path to `.pem`, outside repo)
   - `FRONTEND_ORIGIN=https://<your-domain>`
3. Verification steps on staging:
   - Complete `GET /api/v1/auth/github/login` in a browser and confirm `HttpOnly`, `Secure`, `SameSite=Lax` `sentinel_session` cookie is issued.
   - Install the GitHub App on a dedicated test repository, connect it in Sentinel, and open a test PR to confirm `X-Hub-Signature-256` verification, idempotent `X-GitHub-Delivery` handling, PR scan enqueuing, and idempotent PR summary comment publishing.

### PR Review Summary Publishing

- **Trigger & Scope:** After `JobWorker` atomically commits a `succeeded` or `partial` pull-request scan, `publish_pr_review_summary` formats an evidence-grounded, secret-redacted Markdown summary from persisted `Scan`/`Finding`/`ScanFinding` rows (`failed`, `canceled`, and in-progress scans are never published).
- **Idempotent Comment Management:** Sentinel embeds `<!-- sentinel:pr-summary:project=<uuid>:pr=<pr_number> -->`, paginates `GET /repos/{owner}/{repo}/issues/{pr_number}/comments`, updates the canonical comment via `PATCH` (falling back to `POST` if deleted), and cleans up any duplicate Sentinel comments.
- **Permissions, Retries & Isolation:** Uses short-lived GitHub App installation tokens (`Pull requests: Read & Write`), handles `401` single-shot token refresh, bounded `429`/`5xx`/timeout retries, and records `scan.report_status` (`published` or `failed`) with sanitized `report_error` without corrupting completed scan results.
- **Testing & Limitations:** Verified locally with `httpx.MockTransport` in `backend/tests/test_pr_review_publisher.py`; live GitHub App comment creation/update requires external staging credentials.

## 4. Isolated Docker Scanner Worker

1. Build `sentinel-scanner:local` from `docker/scanner/Dockerfile`.
2. Explicitly enable Docker isolation for the worker environment:
   ```env
   SCANNER_EXECUTION_MODE=docker
   SCANNER_DOCKER_IMAGE=sentinel-scanner:local
   SCANNER_MEMORY_LIMIT=512m
   SCANNER_CPU_LIMIT=1.0
   SCANNER_PIDS_LIMIT=64
   ```
3. Run the worker:
   ```powershell
   python -m app.worker
   ```

## 5. Optional Grounded LLM Review

- Keep `AI_ENABLED=false` until ready to test.
- To enable, set `LLM_PROVIDER` (`anthropic` or `gemini`), `LLM_MODEL`, `ANTHROPIC_API_KEY` or `GEMINI_API_KEY`, `AI_ENABLED=true`, and ensure `AI_DEBUG_LOG=false` (enforced on production startup).
