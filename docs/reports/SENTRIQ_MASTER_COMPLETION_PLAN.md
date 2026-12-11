# Sentriq — Master Completion Plan

**Date:** 2026-12-09
**Workspace:** `D:\Sentriq`
**Preserved Baseline:** Frontend commit `da7c252` (`feat(frontend): finalize Sentriq UI and auth loading improvements`) + Uncommitted Backend Authorization Hardening

---

## 1. Environment & Baseline Verification

- **Python Runtime:** Recreated `D:\Sentriq\.venv` on Python `3.15.2` (previous `.venv` referenced missing `C:\Python314`) and installed all dependencies from `backend/requirements.txt`.
- **Database Isolation:** `backend/tests/conftest.py` overrides `DATABASE_URL=sqlite+aiosqlite:///./test.db` before app module load, keeping production Supabase untouched.
- **Baseline Backend Test Suite (`pytest`):** **227 passed, 9 failed** (236 collected, `77.68s`).
  - All 9 baseline failures trace to `backend/app/scanners/web/validator.py`: Python 3.15 classifies the NAT64/DNS64 well-known prefix `64:ff9b::/96` as `is_private=True`, rejecting legitimate public domains (`github.com`, `hooks.slack.com`, `target.com`, `alpha.com`, `legacy.com`) resolved on DNS64 networks.
- **Baseline Frontend Verification (from commit `da7c252`):** `npx tsc --noEmit` (0 errors), `npm test` (116 tests across 23 suites passed), `npm run build` (clean build).

---

## 2. Inventory of Existing Modules & Gaps

### A. Authentication & Security (`Phase 2` Priority Blockers)
| ID | Issue | File / Location | Severity |
|---|---|---|---|
| SEC-01 | `github_oauth_callback` bypasses `get_current_user_and_session`, omitting `validate_session_token_format`, `AUTH_SESSION_EPOCH`, and `is_account_locked` checks when checking prior sessions or logging in linked users | `backend/app/api/auth.py:728-769` | Critical |
| SEC-02 | `Settings.session_epoch_dt` silently swallows invalid/malformed `AUTH_SESSION_EPOCH` values by returning `None`, disabling epoch boundary enforcement | `backend/app/config.py:176-196` | High |
| SEC-03 | `Settings.DEBUG` defaults to `True` and `Settings.SECRET_KEY` defaults to a hardcoded dev string without strict validation when `ENVIRONMENT == "production"` and `AUTH_ENABLED == True` | `backend/app/config.py:19, 47, 114-169` | Critical |
| SEC-04 | `require_csrf_if_auth_enabled` skips `validate_request_origin` if BOTH `Origin` and `Referer` headers are missing | `backend/app/security/deps.py:341-367` | High |
| SEC-05 | Service-layer methods allow `user=None` bypasses (`if user and ...`) when called directly outside FastAPI dependencies in `RepoService`, `ApiSecurityService`, `CloudSecurityService`, `IntegrationService`, `ReportService` | `backend/app/services/*` | High |
| SEC-06 | `IntegrationService.create_schedule` does not validate ownership/existence of `target_id` against `Project`, `Repository`, or `CloudAccount` (IDOR schedule risk) | `backend/app/services/integration_service.py:243-280` | High |
| SEC-07 | `revoke_active_sessions_atomically` lacks UTC normalization on naive `before`, lacks `or 0` guard on `rowcount`, and lacks documented rollback CLI/procedure | `backend/app/security/session.py:44-67` | Medium |
| SEC-08 | `EmailService.send_verification_email` & `send_password_reset_email` unconditionally store plaintext tokens in `test_outbox` even when `ENVIRONMENT == "production"` | `backend/app/services/email_service.py:362, 408` | High |
| SEC-09 | `SettingsService.list_active_sessions` does not filter out pre-epoch sessions (`created_at < settings.session_epoch_dt`) | `backend/app/services/settings_service.py:66-96` | Medium |
| SEC-10 | NAT64/DNS64 (`64:ff9b::/96`) public IPv4 wrappers rejected by `validator.py` SSRF check in Python 3.15 without unwrapping embedded IPv4 checks | `backend/app/scanners/web/validator.py:128-156` | High |

### B. Database, Models, & Backend Modules (`Phase 3` & `Phase 4`)
- **Report Generation Bug (Confirmed):** `ReportService.gather_tenant_data` (`backend/app/services/report_service.py:112`) queries `RepoFinding.repo_id`, which does not exist on `RepoFinding` (it references `RepoScan.repository_id`). Any tenant with a registered repository hits an unhandled `AttributeError` across `/api/reports/summary`, `/executive`, `/export/pdf`, `/export/csv`, and `/export/json`.
- **Report Filtering:** `/api/reports/*` lacks optional `project_id` and date range (`date_from`, `date_to`) query parameters requested in the product spec; frontend `ReportsView.tsx` can expose project/date filters wired cleanly to backend parameters.
- **Integrations — Schedule Execution:** `IntegrationService.execute_schedule` (`backend/app/services/integration_service.py:331-363`) advances `last_run_at`/`next_run_at` without actually queueing a `Scan` for project targets. Also `generate_siem_events` (`lines 413-425`) injects a synthetic `"All monitored systems operational"` placeholder when no real findings exist.
- **Repository Security:** Scans submitted files via `files_payload` (Secret Detection, SAST, SCA). Cloning arbitrary remote private GitHub repos automatically requires GitHub OAuth `repo` scope credentials (**Needs External Credentials**); manual file upload + URL registration works end-to-end.
- **Cloud Security (CSPM):** `CloudSecurityService.scan_account` runs real CIS/CSPM audits over submitted `config_data` JSON, and falls back to baseline config audit if none provided (`connection_status: "Awaiting Live Cloud Credentials"`). Live AWS STS/Boto3 / GCP / Supabase Management API polling requires external credentials (**Needs External Credentials**); submitted configuration auditing works end-to-end.
- **Documentation / Deployment Config Drift:** `ENVIRONMENT_VARIABLES.md` (lines 49, 87) and `DEPLOYMENT.md` (line 54) still recommend `COOKIE_SAMESITE=none` and direct `VITE_API_BASE_URL=https://sentriq.onrender.com`, contradicting `backend/app/config.py` (`lax`/`strict`) and `frontend/vercel.json` (`/api/:path*` same-origin reverse-proxy rewrites).

### C. Safety Constraints
- **Production Auth Gates:** Keep `AUTH_ENABLED=false` and `PRODUCTION_AUTH_VERIFIED=false` in production env/settings defaults until independent live verification.
- **No Unapproved Side Effects:** Do NOT commit, push, deploy, modify `.env`, or touch Supabase production DB.

---

## 3. Ordered Execution Plan

1. **Phase 2 — Authentication & Security Hardening (`SEC-01` through `SEC-10`):**
   - Harden `backend/app/api/auth.py` (`github_oauth_callback` session format/epoch/lockout validation).
   - Harden `backend/app/config.py` (strict `AUTH_SESSION_EPOCH` validator, production `DEBUG=False` & strong `SECRET_KEY` enforcement when auth is active in production).
   - Harden `backend/app/security/deps.py` (`require_csrf_if_auth_enabled` strict `Origin`/`Referer` enforcement).
   - Harden `backend/app/security/session.py` (`revoke_active_sessions_atomically` UTC normalization + `rowcount or 0` + rollback doc/script) and `backend/app/services/settings_service.py` (epoch filtering in `list_active_sessions`).
   - Harden `backend/app/services/email_service.py` (suppress `test_outbox` recording when `ENVIRONMENT == "production"`).
   - Enforce fail-closed `user` checks across `RepoService`, `ApiSecurityService`, `CloudSecurityService`, `IntegrationService`, `ReportService`, plus target ownership verification in `IntegrationService.create_schedule`.
   - Update `validator.py` to unwrap RFC 6052 `64:ff9b::/96` embedded IPv4 addresses safely (blocking embedded private/reserved IPs while permitting valid public DNS64 translations).
2. **Phase 3 — Database & Report Bug Fixes:**
   - Fix `RepoFinding` join in `ReportService.gather_tenant_data` via `RepoScan`.
   - Add optional `project_id`, `date_from`, and `date_to` filtering to `ReportService` and `/api/reports/*` routes.
   - Verify all models, FKs, cascades, indexes, and PostgreSQL/SQLite migrations.
3. **Phase 4 & 5 — Module Completions & Frontend Integration:**
   - Wire `IntegrationService.execute_schedule` to safely enqueue an actual `Scan` for project schedules (respecting target authorization and SSRF checks) and remove synthetic baseline SIEM placeholder in `generate_siem_events`.
   - Wire `ReportsView.tsx` project/date filters cleanly to `/api/reports/*`, preserving `da7c252` styling and clean error/empty states across all views.
4. **Phase 6 — Full Testing & QA:**
   - Add regression tests for all Phase 2 fixes, `RepoFinding` report join + report filters, schedule target ownership + scan dispatch, SIEM empty state, and `64:ff9b::` NAT64 SSRF checks.
   - Run full backend `pytest`, `npx tsc --noEmit`, `npm test`, and `npm run build`.
   - Verify responsive layouts (`1920px`, `1366px`, `768px`, `375px`) via local Vite + browser check if available (reporting accurately if browser DevTools is unavailable).
5. **Phase 7 — Deployment Readiness & Final Deliverables:**
   - Align `ENVIRONMENT_VARIABLES.md` and `DEPLOYMENT.md` with same-origin proxy & `lax` cookie policy.
   - Write `SENTRIQ_IMPLEMENTATION_PROGRESS.md`, `SENTRIQ_FINAL_QA_REPORT.md`, and `SENTRIQ_DEPLOYMENT_READINESS.md`.
