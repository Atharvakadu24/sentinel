# Sentinel Production Deployment & Operations Guide

## 1. Pre-Flight Configuration Validation

In `APP_ENV=production`, FastAPI startup (`app.main:lifespan`) and `Settings` enforce fail-closed invariants:
- `SECRET_KEY`, `SESSION_SECRET`, and `FINGERPRINT_KEY` must be non-placeholder 32+ character secrets with sufficient diversity (`FINGERPRINT_KEY` must pass `validate_fingerprint_key`).
- `AI_DEBUG_LOG=false` (startup fails if `true`).
- `ENABLE_DEV_UNAUTHENTICATED_SCANS=false`.
- `SCANNER_EXECUTION_MODE` must not be `host_unsafe`.
- `FRONTEND_ORIGIN` must be set to your HTTPS origin (e.g. `https://sentinel.example.com`) so CORS and CSRF Origin checks work with `Secure`, `HttpOnly`, `SameSite=Lax` cookies.

## 2. TLS & Reverse Proxy

Terminate TLS at a reverse proxy (e.g. Nginx, Caddy, or cloud load balancer) forwarding:
- `/api/*`, `/healthz`, `/readyz`, `/docs`, `/redoc` → FastAPI (`uvicorn app.main:app --host 127.0.0.1 --port 8000`)
- Static assets (`frontend/dist/`) → CDN or reverse proxy static root with SPA fallback to `index.html`.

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
