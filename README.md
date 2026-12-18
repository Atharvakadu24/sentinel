# Sentinel — AI-Powered Code Review & Security Platform

[![CI](https://github.com/Atharvakadu24/sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Atharvakadu24/sentinel/actions/workflows/ci.yml)

Sentinel is a code review and security triage platform designed for pull-request workflows. It combines a fast, deterministic static analysis layer (Semgrep and Gitleaks) with a constrained, evidence-grounded LLM second reviewer to deliver actionable, high-signal feedback directly to developers.

---

## Overview

Security issues are cheapest to remediate at code-review time. However, development teams on small projects often lack dedicated AppSec staff, and traditional static analysis tools flood pull requests with overwhelming false-positive noise that developers routinely ignore. Conversely, unconstrained AI review bots often hallucinate non-existent issues, miss real syntax bugs, or cite fictitious line numbers.

Sentinel addresses this with a planned **three-tier verification pipeline**:
1. **Deterministic Static Analysis:** Proven open-source scanners (Semgrep Community Edition and Gitleaks) identify structural vulnerability patterns and hardcoded secrets.
2. **Grounded AI Second Reviewer:** An LLM acts as an untrusted second reviewer with no network or tool authority. Every claim it generates must quote real code that Sentinel machine-verifies against the actual file. Unverifiable claims are automatically dropped.
3. **Diff-Scoped Lifecycle Tracking:** Issues touching modified lines (`in_diff=true`) are highlighted first, while persistent SHA-256 fingerprints ensure developer triage decisions (dismissed, accepted risk) survive across subsequent commits and pushes.

---

## Current Status

- **Implemented & Verified:**
  - Repository foundation, environment configuration ([`.env.example`](.env.example)), PostgreSQL 16 Docker Compose setup ([`docker-compose.yml`](docker-compose.yml)), and Alembic migrations (`0001_initial_schema`–`0003_auth_login_states`).
  - Modular monolith FastAPI backend (`backend/app/`) with GitHub OAuth & server-side sessions, GitHub App installation/repository/PR management, HMAC-verified webhook ingestion, transactional scan & finding lifecycle APIs, tenant isolation, and CSRF Origin protection.
  - PostgreSQL-backed `JobWorker` (`FOR UPDATE SKIP LOCKED`) with lease heartbeats, cancellation propagation, grounded AI second-review pipeline, idempotent GitHub PR review-summary comment publishing (`<!-- sentinel:pr-summary:... -->`), and fail-closed isolated Docker scanner execution (`docker/scanner/Dockerfile`, `DockerScannerRunner`, `SCANNER_EXECUTION_MODE=disabled` by default).
  - React + Vite + TypeScript frontend dashboard and reproducible evaluation CLI (`backend/app/eval`).

---

## Intended Workflow

```
[Developer Opens PR]
         │
         ▼
[GitHub Webhook / HMAC Verification] ──► [FastAPI API]
                                               │
                                               ▼  (Single Transaction)
                                      [PostgreSQL DB & Jobs Queue]
                                               │
                                               ▼  (Claim: FOR UPDATE SKIP LOCKED)
                                      [Background Worker]
                                               │
               ┌───────────────────────────────┼───────────────────────────────┐
               ▼                               ▼                               ▼
       [Source Fetching]              [Deterministic Scan]            [Bounded AI Review]
  (Changed files only; temp dir)      (Semgrep + Gitleaks)            (Schema-validated,
                                               │                       evidence-grounded)
                                               ▼                               │
                                       [Normalization] ◄───────────────────────┘
                                       (Deduplication & v1 Fingerprints)
                                               │
                                               ▼
                              [Upsert Single PR Summary Comment]
                                               │
                                               ▼
                                 [Review in React Dashboard]
```

---

## Target Architecture & Technology Stack

Sentinel is designed as a **modular monolith** with clean ports and adapters at external boundaries, keeping business logic separated from third-party infrastructure.

- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0 (sync engine, psycopg 3), and Alembic migrations, managed with [`uv`](https://github.com/astral-sh/uv).
- **Database & Job Queue:** PostgreSQL 16. The background job queue uses a dedicated `jobs` table claimed with `FOR UPDATE SKIP LOCKED`, providing transactional job enqueuing without requiring Redis.
- **Static Scanners:** Semgrep Community Edition (CLI with curated, vendored rulesets) and Gitleaks (CLI secret detection).
- **AI Review Service:** Provider-agnostic client adapter (Anthropic API / Google Gemini) utilizing forced structured outputs and server-side schema re-validation.
- **Frontend Dashboard:** React 18, TypeScript, Vite, Tailwind CSS, shadcn/ui (Radix primitives), and TanStack Query.
- **GitHub Integration:** GitHub App with fine-grained repository permissions and short-lived installation tokens.

For complete architectural specifications, ER diagrams, and data flows, see [docs/architecture.md](docs/architecture.md).

---

## Security Design Principles & Intended Safeguards

Sentinel's architecture explicitly differentiates between application-level safeguards and environment-enforced security boundaries:

- **Environment-Enforced Boundaries vs. Application Safeguards:** Prompts, application logic, and code-level checks alone do not constitute security boundaries. Critical safeguards—such as network isolation for scanner subprocesses and the LLM, read-only container filesystems, dropped execution privileges, and process resource limits (CPU, memory, wall-clock)—must be strictly enforced by the execution and container environment rather than assumed from application code or prompt instructions alone.
- **Zero Arbitrary Execution:** Sentinel is architected never to build, run, or execute submitted code. Scanners only parse source files as static text data within ephemeral, constrained temporary directories.
- **Intended Zero-Secret Disclosure:** Detected secrets are designed to be hashed using server-side HMAC-SHA256 fingerprint anchors and redacted across storage, logs, LLM prompts, and pull-request comments before persistence or display.
- **Prompt Injection Safeguards:** The LLM client is designed as an unprivileged component with no tools, credentials, or network authority. While prompt delimiters reduce injection risk, true boundary defense relies on deterministic server-side schema re-validation, evidence substring grounding against real files, and output sanitization.
- **Enforced Tenant Isolation Design:** All data queries are planned to enforce tenancy strictly scoped through `projects.owner_user_id`. Unauthorized cross-tenant requests return `404` to avoid confirming resource existence.
- **Secure Session Management:** Authentication is designed around server-side sessions stored as SHA-256 hashes, transmitted via `HttpOnly`, `Secure`, `SameSite=Lax` cookies with strict CSRF Origin validation.

---

## Local Development Setup

### Prerequisites

Ensure the following tools are installed on your workstation:
- **Python:** 3.12+ (managed with `uv`)
- **Node.js:** 20+ (with `npm` or `pnpm`)
- **Docker & Docker Compose:** For running the local PostgreSQL container

### 1. Environment Configuration

Copy the environment template to create a local `.env` file:
```powershell
cp .env.example .env
```

The template [`.env.example`](.env.example) contains documented configurations and safe local defaults. Update the placeholders (such as secret keys and API credentials) for your development environment.

### 2. Start Local PostgreSQL Database

Launch the PostgreSQL 16 container using Docker Compose:
```powershell
docker compose up -d postgres
```

Verify that the database container is running and healthy:
```powershell
docker compose ps
```

To stop the database service:
```powershell
docker compose down
```

---

## Core Capabilities

Sentinel implements the following platform capabilities:

- **Core Analysis & Fingerprinting:** Canonical Pydantic finding schema, unified diff hunk parser, and stable `v1` SHA-256 fingerprinting that excludes volatile line numbers.
- **Deterministic Scanner Subprocesses:** Sandboxed execution adapters for Semgrep and Gitleaks with timeouts, memory caps, and secret redaction.
- **Transactional Job Queue:** PostgreSQL-backed poller using `FOR UPDATE SKIP LOCKED` with heartbeats, worker leases, and automatic failure recovery.
- **Grounded AI Review:** Structured response validation, verbatim evidence substring matching, token quotas, and prompt-injection mitigations.
- **REST API & Session Auth:** FastAPI endpoints for manual code scanning, finding management, CSRF validation, and GitHub OAuth sessions.
- **GitHub App & PR Automation:** Webhook receiver with HMAC verification, diff-scoped finding analysis, and single upserted PR summary comments.
- **Review Dashboard:** React SPA with finding status workflows (open, fixed, accepted, dismissed, false positive) and optimistic UI updates.
- **Evaluation Harness & Benchmarks:** Standalone CLI tool and labeled corpus to measure precision, recall, and AI claim validity empirically.

---

## Testing & Evaluation Approach

Sentinel's architecture prioritizes measurable verification and reproducibility:

- **Unit, Integration & E2E Suites:** Offline unit/API/worker suites, PostgreSQL 16 integration tests (`-m postgres`), live Docker container isolation tests (`-m docker`), Vitest frontend integration tests, and Playwright Chromium E2E against PostgreSQL and Docker.
- **Evaluation Harness & Labeled Corpus:** A CLI harness (`python -m app.eval`) running over a curated synthetic corpus (`backend/eval_fixtures/cases.json`) to measure:
  - Deterministic scanner precision, recall, and F1 (`--mode docker`).
  - AI claim grounding validity rate (`--mode grounding-only` or `--mode docker`) and rejection reasons.
  - Schema validation failures on malformed or extra-field LLM payloads.

---

## Honest Positioning

Sentinel is developed as a portfolio MVP and security engineering prototype. It demonstrates how to integrate deterministic tooling, transactional queues, and grounded LLM reviews safely. It is **not** an enterprise compliance certification tool and does not replace human security reviews or specialized penetration testing.

---

## API Overview

Interactive OpenAPI documentation is served at `/docs` and `/redoc`. Core endpoints are mounted at both root and `/api/v1`:

- **Health:** `GET /healthz`, `GET /readyz`
- **Auth & Sessions:** `GET /auth/github/login`, `GET /auth/github/callback`, `GET /me`, `POST /logout`, `POST /logout-all`
- **GitHub App & Webhooks:** `GET /integrations/github/install`, `GET /integrations/github/callback`, `GET /integrations/github/installations`, `GET /integrations/github/installations/{id}/repositories`, `POST /integrations/github/installations/{id}/repositories/connect`, `POST /webhooks/github`
- **Projects & Pull Requests:** `GET /projects`, `POST /projects`, `GET /projects/{id}`, `PATCH /projects/{id}`, `DELETE /projects/{id}`, `GET /projects/{id}/pulls`
- **Scans & Findings:** `POST /projects/{id}/scans/manual`, `POST /projects/{id}/scans/pr`, `GET /projects/{id}/scans`, `GET /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `GET /scans/{id}/findings`, `GET /projects/{id}/findings`, `GET /findings/{id}`, `PATCH /findings/{id}/status`, `GET /findings/{id}/history`

---

## Demo Workflow & Local Run

1. **Start PostgreSQL 16** (or configure `DATABASE_URL` in `.env` from `.env.example`):
   ```powershell
   docker compose up -d postgres
   ```
2. **Apply database migrations** from `backend/`:
   ```powershell
   .\.venv\Scripts\python -m alembic upgrade head
   ```
3. **Build the isolated scanner image** (optional, required for `SCANNER_EXECUTION_MODE=docker`):
   ```powershell
   docker build -t sentinel-scanner:local -f docker/scanner/Dockerfile .
   ```
4. **Run the API, Worker, and Frontend**:
   ```powershell
   # Terminal 1 — FastAPI API
   .\backend\.venv\Scripts\python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

   # Terminal 2 — Background JobWorker (set SCANNER_EXECUTION_MODE=docker in env when ready)
   .\backend\.venv\Scripts\python -m app.worker

   # Terminal 3 — React + Vite Frontend
   npm.cmd --prefix frontend run dev
   ```

---

## Screenshots

- **Dashboard:** [docs/screenshots/dashboard.png](docs/screenshots/dashboard.png)
- **Scan Detail & Findings:** [docs/screenshots/scan-detail.png](docs/screenshots/scan-detail.png)
- **Finding Evidence & Triage:** [docs/screenshots/finding-detail.png](docs/screenshots/finding-detail.png)
- **Pull Requests:** [docs/screenshots/pull-requests.png](docs/screenshots/pull-requests.png)

---

## Known Limitations

- **External Credentials:** Live GitHub OAuth, GitHub App webhooks over HTTPS, and Anthropic/Gemini LLM calls require real credentials in `.env` (not included); automated E2E suites use controlled local HTTP test doubles.
- **Scanner Default:** `SCANNER_EXECUTION_MODE` defaults to `disabled` (fail closed) and `DefaultScannerEngine.sandbox_available` defaults to `False` until explicitly configured for Docker execution.
- **Evaluation Corpus:** The synthetic evaluation corpus (`backend/eval_fixtures/cases.json`) verifies deterministic rule matching and strict server-side AI grounding rejection on controlled fixtures; it does not measure real-world LLM recall across unseen repositories.

---

## Continuous Integration

Sentinel runs automated offline CI via [`.github/workflows/ci.yml`](.github/workflows/ci.yml) on pushes and pull requests targeting `main` with least-privilege `contents: read` permissions and zero external secrets or service calls.

- **Offline CI — Backend (`backend/`):** `uv sync --frozen --extra dev`, `ruff check backend`, `ruff format --check backend`, strict `mypy --config-file backend/pyproject.toml backend/app`, and `pytest backend/tests -m "not docker and not postgres" -q` (unit and API/worker integration tests using local SQLite and HTTP test doubles with `SCANNER_EXECUTION_MODE=disabled` and `AI_ENABLED=false`).
- **Offline CI — Frontend (`frontend/`):** `npm ci`, `npm run typecheck`, `npm test` (Vitest), and `npm run build` (Vite production bundle).
- **Service-Dependent Verification (Excluded from Offline CI):** PostgreSQL 16 integration tests (`-m postgres`), live Docker scanner tests, Worker/Full-stack Docker E2E (`-m docker`), Playwright browser E2E, live GitHub App OAuth/webhook deliveries, and live LLM calls are intentionally excluded from offline CI and remain environment/staging verification extensions.
- **Inspecting CI Results:** View workflow runs and logs in the GitHub Actions tab at <https://github.com/Atharvakadu24/sentinel/actions/workflows/ci.yml>.

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Evaluation Methodology & Limitations](docs/evaluation.md)
- [Staging & External Integration Readiness](docs/staging_readiness.md)
- [Production Deployment & Backup/Recovery](docs/production_deployment.md)
- [System Design & Implementation Blueprint (DOCX)](docs/Sentinel%20%E2%80%94%20System%20Design%20%26%20Implementation%20Blueprint.docx)
