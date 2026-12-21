# Sentinel Production Deployment & Operations Guide

## 1. Pre-Flight Configuration Validation

In `APP_ENV=production`, FastAPI startup (`app.main:lifespan`) and `Settings` enforce fail-closed invariants:
- `SECRET_KEY`, `SESSION_SECRET`, and `FINGERPRINT_KEY` must be non-placeholder 32+ character secrets with sufficient diversity (`FINGERPRINT_KEY` must pass `validate_fingerprint_key`).
- `AI_DEBUG_LOG=false` (startup fails if `true`).
- `ENABLE_DEV_UNAUTHENTICATED_SCANS=false`.
- `SCANNER_EXECUTION_MODE` must not be `host_unsafe`.
- `FRONTEND_ORIGIN` must be set to your HTTPS origin (e.g. `https://sentinel.example.com`) so CORS and CSRF Origin checks work with `Secure`, `HttpOnly`, `SameSite=Lax` cookies. Wildcards (`*`) and `http://` origins are rejected in production.
- `ALLOWED_HOSTS` should be set to your comma-separated production hostnames (e.g. `sentinel.example.com,api.sentinel.example.com`) to enforce `TrustedHostMiddleware`; wildcard `*` is rejected in production.
- `AI_ENABLED=true` in production requires a valid, non-placeholder API key for the configured `LLM_PROVIDER`.
- Swagger UI (`/docs`), ReDoc (`/redoc`), and `/openapi.json` are automatically disabled (`404`) when `APP_ENV=production`.

## 2. TLS, Reverse Proxy & Rate Limiting

Terminate TLS at a reverse proxy (e.g. Nginx, Caddy, or cloud load balancer) forwarding:
- `/api/*`, `/healthz`, `/readyz` → FastAPI (`uvicorn app.main:app --host 127.0.0.1 --port 8000`) (`/docs` and `/redoc` are only active in `development`/`test`).
- Static assets (`frontend/dist/`) → CDN or reverse proxy static root with SPA fallback to `index.html`.

Sentinel also enforces PostgreSQL-backed shared inbound HTTP rate limiting across API workers (`rate_limit_buckets`), with `429 Too Many Requests` + `Retry-After` responses:
- Health probes (`/healthz`, `/readyz`) are exempt.
- Authentication (`auth`: 20/60s by IP), session mutations and repository connection (`session`: 30/60s by user), scan triggers (`scan`: 20/60s by user), verified GitHub webhooks (`webhook`: 120/60s per verified installation, or by IP when no installation ID is present), and general API calls (`api`: 120/60s by user) have separate configurable limits (`RATE_LIMIT_*`).
- **Reverse-proxy & TCP loopback requirement:** Forward traffic to FastAPI over TCP (for example `127.0.0.1:8000` with `RATE_LIMIT_TRUSTED_PROXY_CIDRS=127.0.0.1/32`). Do **not** bind FastAPI behind a Unix domain socket when using IP-based rate limiting, as `request.client.host` is empty on Unix sockets. `X-Forwarded-For` is ignored unless the immediate peer IP matches `RATE_LIMIT_TRUSTED_PROXY_CIDRS`.
- **Volumetric edge protection:** Invalid webhook signatures are rejected (`401`) before touching `rate_limit_buckets`. Enforce coarse volumetric rate limiting at your reverse proxy or API gateway to absorb unauthenticated L4/L7 floods before requests reach FastAPI.

## 3. Database Migrations, Backup & Recovery

Run migrations before starting new application/worker instances:
```powershell
alembic upgrade head
```

**Backup (PostgreSQL 16):**
```bash
pg_dump --format=custom --no-owner --no-privileges "$DATABASE_URL" > sentinel_backup_$(date +%Y%m%d).dump
```

**Restore (into a fresh database):**
```bash
pg_restore --clean --if-exists --no-owner --no-privileges -d "$TARGET_DATABASE_URL" sentinel_backup_YYYYMMDD.dump
```

## 4. Health Checks & Graceful Shutdown

- **Liveness:** `GET /healthz` (`200 OK`).
- **Readiness:** `GET /readyz` (verifies database connectivity).
- **Worker:** Run `python -m app.worker` with `SCANNER_EXECUTION_MODE=docker` and built `sentinel-scanner:local` (`512m` memory, `1.0` CPU, `64` PIDs, `--network=none`, `--read-only`, UID/GID `10001`). Both API and worker handle `SIGTERM`/`SIGINT` gracefully; active leases expire cleanly via `JobHeartbeat` if a worker terminates unexpectedly.
