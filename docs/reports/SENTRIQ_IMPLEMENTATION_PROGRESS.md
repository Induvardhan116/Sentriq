# Sentriq — Implementation Progress Report

**Date:** 2026-12-09  
**Branch:** `main` (uncommitted local completion changes built atop preserved frontend commit `da7c252` and user's uncommitted backend hardening)

---

## 1. Python Runtime & Environment Recovery
- Diagnosed broken `D:\Sentriq\.venv` (targeted removed `C:\Python314`).
- Rebuilt `D:\Sentriq\.venv` on host `Python 3.15.2` and installed all 15 dependencies from `backend/requirements.txt` (`fastapi`, `sqlalchemy[asyncio]`, `asyncpg`, `aiosqlite`, `argon2-cffi`, `pyjwt`, `pytest`, `pytest-asyncio`, etc.).
- Confirmed `backend/tests/conftest.py` isolates all backend tests onto local `sqlite+aiosqlite:///./test.db`, leaving production `.env` and Supabase PostgreSQL untouched.

## 2. Phase 2 — Authentication & Security Hardening Completed
1. **GitHub OAuth Epoch & Lockout Enforcement** (`backend/app/api/auth.py`):
   - `github_oauth_callback` now validates prior session token format (`validate_session_token_format`), enforces `settings.session_epoch_dt` against `prior_session.created_at`, enforces `not is_account_locked(user.locked_until)` on prior linking sessions, and rejects locked returning OAuth users (`error=account_locked`).
2. **Strict Configuration Validation** (`backend/app/config.py`):
   - Added `parse_session_epoch(...)` called during `Settings` validation so malformed `AUTH_SESSION_EPOCH` fails fast (`ValidationError`) rather than returning `None`.
   - Forced `DEBUG = False` in `ENVIRONMENT="production"` (disables Swagger/ReDoc OpenAPI endpoints in production).
   - Required strong non-default `SECRET_KEY` (`>= 32` chars, not matching dev/placeholder strings) to activate `AUTH_ENABLED=True` in production (fails closed to `AUTH_ENABLED=False` otherwise).
   - Preserved `AUTH_ENABLED=false` and `PRODUCTION_AUTH_VERIFIED=false` production default gates.
3. **CSRF Origin / Referer Enforcement** (`backend/app/security/deps.py`):
   - Updated `require_csrf_if_auth_enabled` to validate active session cookie presence and unconditionally enforce `validate_request_origin(origin, referer, settings.CORS_ORIGINS)` on mutating methods (closing bypass when both `Origin` and `Referer` headers are omitted).
4. **Atomic Session Revocation & Active Session Listing** (`backend/app/security/session.py`, `backend/app/services/settings_service.py`):
   - Normalized naive `before` timestamps to UTC, added `result.rowcount or 0` guard, and documented rollback/reactivation usage in `revoke_active_sessions_atomically`.
   - Filtered `SettingsService.list_active_sessions` by `UserSession.created_at >= epoch_dt` when `AUTH_SESSION_EPOCH` is active.
5. **Production Plaintext Token Hygiene** (`backend/app/services/email_service.py`):
   - Suppressed `test_outbox.record(...)` when `settings.is_production` so verification/password-reset raw tokens are never stored in memory in production.
6. **Fail-Closed Service Layer & Schedule IDOR Protection** (`backend/app/services/repo_service.py`, `api_security_service.py`, `cloud_security_service.py`, `integration_service.py`):
   - Eliminated `if user and ...` bypasses across service methods when `settings.is_production or settings.AUTH_ENABLED` (`user is None` raises HTTP `401`).
   - Added `IntegrationService.create_schedule` target existence & ownership validation across `Project`, `Repository`, and `CloudAccount` (returning `404` on unowned/missing targets).
7. **NAT64/DNS64 SSRF Validation Fix** (`backend/app/scanners/web/validator.py`):
   - Unwrapped RFC 6052 Well-Known Prefix `64:ff9b::/96` embedded IPv4 addresses inside `_is_ip_obj_private_or_reserved` so loopback/private/metadata IPv4 targets (`64:ff9b::127.0.0.1`, `64:ff9b::169.254.169.254`, `64:ff9b::10.0.0.1`) remain strictly blocked while DNS64-synthesized public IPv4 domains resolve cleanly on Python 3.15.

## 3. Phase 3 & 4 — Database, Reports, Integrations & UI Completion
- **Fixed `RepoFinding.repo_id` Crash** (`backend/app/services/report_service.py`):
  - Replaced invalid `RepoFinding.repo_id` query with proper relational lookup `RepoScan.repository_id.in_(repo_ids)` -> `RepoFinding.scan_id.in_(repo_scan_ids)`.
- **Report Filtering & HTML XSS Hardening** (`backend/app/services/report_service.py`, `backend/app/api/reports.py`, `frontend/src/services/api.ts`, `frontend/src/components/ReportsView.tsx`):
  - Added optional `project_id`, `date_from`, and `date_to` filters across `/api/reports/summary`, `/executive`, `/export/pdf`, `/export/csv`, `/export/json` and wired UI filter controls into `ReportsView.tsx`.
  - Applied `html.escape(...)` to all dynamic tenant/finding strings inside `ReportService.generate_executive_html`.
- **Schedule Scan Execution & Honest SIEM Telemetry** (`backend/app/services/integration_service.py`, `frontend/src/components/IntegrationsView.tsx`):
  - Wired `IntegrationService.execute_schedule` to queue a real background website `Scan` (`run_scan_background`) for authorized `project` targets and return `scan_id`/`scan_status`.
  - Removed synthetic `"All monitored systems operational"` placeholder in `IntegrationService.generate_siem_events` and added an explicit empty-state UI in `IntegrationsView.tsx`.

## 4. Phase 7 — Configuration & Documentation Alignment
- Updated `ENVIRONMENT_VARIABLES.md` and `DEPLOYMENT.md` to match the implemented same-origin proxy (`/api/:path*` in `frontend/vercel.json`), `SESSION_COOKIE_SAMESITE=lax`, empty `VITE_API_BASE_URL`, `AUTH_SESSION_EPOCH`, and `revoke_active_sessions_atomically` rollback procedure.
