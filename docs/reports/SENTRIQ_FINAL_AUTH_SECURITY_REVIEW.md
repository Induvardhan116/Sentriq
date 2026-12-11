# Sentriq — Final Authorization Hardening Security Code Review

**Review Date:** 2026-12-08  
**Repository:** `d:\Sentriq` (base commit `b0f0f21`, working tree uncommitted)  
**Scope:** Static security code review of the uncommitted production authorization hardening diff and related authentication, CSRF, session, and tenant-isolation paths.  
**Production Safeguard Status:**  
- `AUTH_ENABLED=false` (Unchanged; local `.env` has `ENVIRONMENT=development`, `AUTH_ENABLED` unset/template `false`)  
- `PRODUCTION_AUTH_VERIFIED=false` (Unchanged)  
- Zero source code changes, zero Render/Vercel changes, zero production database operations, and zero Git commits/pushes performed.

---

## Executive Summary

The production authorization hardening changes in `backend/app/config.py`, `backend/app/security/deps.py`, `backend/app/security/session.py`, `backend/app/api/projects.py`, and five service modules successfully close the primary fail-open vulnerability in `get_authenticated_user_or_dev_mode` and `require_verified_user` when `ENVIRONMENT=production`. All HTTP API routers fail closed in production regardless of whether `AUTH_ENABLED` is `false` or `true`.

However, this final security review identified **two `FAIL` checks** and **four `NEEDS REVIEW` checks** that should be addressed before enabling production authentication:

1. **CRITICAL / HIGH — `AUTH_SESSION_EPOCH` Bypass in GitHub OAuth Callback (`FAIL` on Checks 4 & 6):** `github_oauth_callback` (`backend/app/api/auth.py:728-741`) queries `UserSession` directly without calling `get_current_user_and_session` and without checking `settings.session_epoch_dt` (or `is_account_locked`). A pre-epoch unrevoked session cookie can still authenticate account linking and mint a fresh post-epoch session.
2. **HIGH — Automatic Session Invalidation on Auth Toggle Not Enforced (`FAIL` on Check 6):** Toggling `AUTH_ENABLED=false` and back to `AUTH_ENABLED=true` does not automatically revoke sessions in the database or enforce `AUTH_SESSION_EPOCH`. Moreover, malformed `AUTH_SESSION_EPOCH` values silently resolve to `None` in `backend/app/config.py:194-195`, silently disabling epoch enforcement.
3. **MEDIUM — CSRF Origin/Referer Defense-in-Depth & Unvalidated Dev `SECRET_KEY` (`NEEDS REVIEW` on Check 7):** `require_csrf_if_auth_enabled` (`backend/app/security/deps.py:344`) skips `validate_request_origin` if both `Origin` and `Referer` are absent (whereas `require_csrf` strictly rejects missing `Origin` + `Referer`), and `Settings.resolve_auth_enabled` does not reject the hardcoded default `SECRET_KEY` or force `DEBUG=False` in production.
4. **MEDIUM — Incomplete Service-Layer Tenant Guards & Missing Schedule Target Ownership Check (`NEEDS REVIEW` on Check 8):** `ApiSecurityService.update_finding_status` (`backend/app/services/api_security_service.py:220`) and `RepoService.update_finding_status` (`backend/app/services/repo_service.py:277`) short-circuit to allow access if `user is None` in direct service calls; `CloudSecurityService` and `IntegrationService` lack `is_production or AUTH_ENABLED` `not user` guards; `IntegrationService.create_schedule` (`backend/app/services/integration_service.py:243-280`) does not verify ownership of `target_id`.
5. **MEDIUM — Rollback Helper Not Wired or Documented in Runbook (`NEEDS REVIEW` on Check 10):** `revoke_active_sessions_atomically` is atomically implemented in `backend/app/security/session.py:44-67` (with minor naive-datetime and `rowcount` hardening notes), but has no CLI/admin entrypoint and is not documented in `SENTRIQ_PRIVATE_AUTH_ACTIVATION_PLAN.md` or `ENVIRONMENT_VARIABLES.md`.
6. **MEDIUM — Test-Only In-Memory Token Accumulation & Unguarded Prod Defaults (`NEEDS REVIEW` on Check 12):** `EmailService` (`backend/app/services/email_service.py:362,408`) records plaintext verification and password-reset tokens into the global `test_outbox` even when `ENVIRONMENT=production`, and `Settings.DEBUG` defaults to `True` (`backend/app/config.py:19`).
7. **ENVIRONMENT BLOCKER — Local Test Execution Blocked:** Running `pytest` on `backend/tests/test_production_authorization_hardening.py` failed during test collection because `.venv` was created against `C:\Python314\python.exe` (which is absent on the host; `C:\Python315` is installed, producing `ModuleNotFoundError: No module named 'pydantic_core._pydantic_core'`). Runtime test results could not be re-verified in this session.

---

## Verification Checklist (1–12)

| # | Verification Requirement | Verdict | Summary of Evidence & Gaps |
|---|---|:---:|---|
| **1** | Every protected production API endpoint rejects unauthenticated requests. | **PASS** | All protected routers under `/api` (`projects`, `scans`, `findings`, `analytics`, `repositories`, `api-security`, `cloud-security`, `reports`, `settings`, `integrations`, `workspaces`, and authenticated `/auth` routes) depend on `get_current_user_and_session`, `get_authenticated_user_or_dev_mode`, or `require_verified_user` in `backend/app/security/deps.py`, all of which raise `HTTP 401` in `production` regardless of `AUTH_ENABLED`. `/api/auth/*` returns `503` when `AUTH_ENABLED=False`. `GET /` and `GET /api/system/health` are intentionally public. |
| **2** | No development-mode authentication bypass is reachable in production. | **PASS** | In `backend/app/security/deps.py`, `get_authenticated_user_or_dev_mode` (`L170-178`) and `require_verified_user` (`L205-218`) branch explicitly on `settings.is_production` with no `return None` fallback. `verify_project_access` (`L278`) and `require_csrf_if_auth_enabled` (`L341`) enforce `settings.is_production or settings.AUTH_ENABLED`. *Caveat:* Requires `ENVIRONMENT=production` to be set accurately; see service-layer notes under Check 8. |
| **3** | Invalid, expired, revoked and missing sessions are rejected. | **PASS** | `get_current_user_and_session` (`backend/app/security/deps.py:45-92`) rejects missing/malformed cookies (`validate_session_token_format`), unknown token hashes, expired or revoked sessions (`UserSession.is_active` checks `self.revoked_at is None and now < exp` in `backend/app/models/user.py:150-155`), inactive users (`403`), and locked users (`403`). |
| **4** | `AUTH_SESSION_EPOCH` is enforced consistently across every session-validation path. | **FAIL** | Enforced in `get_current_user_and_session` (`backend/app/security/deps.py:70-79`), **but bypassed** in `github_oauth_callback` (`backend/app/api/auth.py:728-741`), which queries `UserSession` directly without checking `settings.session_epoch_dt`. Also not filtered in `SettingsService.list_active_sessions` (`backend/app/services/settings_service.py:66-96`), and `Settings.session_epoch_dt` (`backend/app/config.py:175-196`) silently returns `None` on malformed strings or `0`. |
| **5** | New sessions created after the epoch remain valid. | **PASS** | `get_current_user_and_session` (`backend/app/security/deps.py:74`) rejects strictly `sess_created < epoch_dt`, so sessions created at or after `AUTH_SESSION_EPOCH` (`TimestampMixin.created_at` UTC) remain valid. *Gap:* Not explicitly covered by a positive post-epoch assertion in `backend/tests/test_production_authorization_hardening.py`. |
| **6** | Old sessions cannot become valid after authentication is disabled and re-enabled. | **FAIL** | Disabling authentication (`AUTH_ENABLED=false`) does not automatically revoke active `UserSession` rows, and re-enabling (`AUTH_ENABLED=true`) relies on manual operator action (`AUTH_SESSION_EPOCH` or `revoke_active_sessions_atomically`). Even with `AUTH_SESSION_EPOCH` set, `github_oauth_callback` (`backend/app/api/auth.py:728-741`) accepts pre-epoch unrevoked cookies for account linking and issues a new post-epoch session. Malformed `AUTH_SESSION_EPOCH` values also silently disable epoch checks. |
| **7** | CSRF protection cannot be bypassed. | **NEEDS REVIEW** | `require_csrf` (`backend/app/security/deps.py:116-138`) enforces both `validate_request_origin` and HMAC-SHA256 `verify_session_csrf_token`. However, `require_csrf_if_auth_enabled` (`L344`) wraps `validate_request_origin` in `if origin or referer:`, skipping the missing-Origin+Referer rejection, and skips CSRF token checks on `L359` if `is_production` is `False` and `cookie_token` is missing (mitigated by `get_authenticated_user_or_dev_mode` running as a dependency). Additionally, `config.py` does not reject the default dev `SECRET_KEY` in production. |
| **8** | Tenant isolation is enforced for all relevant services and endpoints. | **NEEDS REVIEW** | All HTTP endpoints enforce authentication via `deps.py`, and `projects.py`, `scans.py`, `finding_service.py`, `analytics_service.py`, `api_security_service.py` (except `update_finding_status`), `repo_service.py` (except `update_finding_status`), `report_service.py`, and `workspace_service.py` isolate tenants. However: (a) `ApiSecurityService.update_finding_status` (`L220`) and `RepoService.update_finding_status` (`L277`) omit `if not user: raise 401`; (b) `CloudSecurityService` and `IntegrationService` lack `is_production or AUTH_ENABLED` `not user` guards; (c) `IntegrationService.create_schedule` (`L243-280`) does not verify tenant ownership of `target_id`. |
| **9** | Public health endpoints remain accessible. | **PASS** | `GET /api/system/health` (`backend/app/api/system.py:11-22`) and `GET /` (`backend/app/main.py:77-86`) have no authentication dependencies and remain publicly accessible regardless of `AUTH_ENABLED` or `ENVIRONMENT`. |
| **10** | The atomic session revocation helper is correctly implemented and has a safe, documented rollback use case. | **NEEDS REVIEW** | `revoke_active_sessions_atomically` (`backend/app/security/session.py:44-67`) executes a single atomic `UPDATE user_sessions SET revoked_at = :now WHERE revoked_at IS NULL ...` and commits. However: (a) naive `before` datetimes are not normalized to UTC and `result.rowcount` is not guarded with `or 0`; (b) no CLI/management script invokes it; (c) `SENTRIQ_PRIVATE_AUTH_ACTIVATION_PLAN.md` Section 5 and `ENVIRONMENT_VARIABLES.md` do not document `revoke_active_sessions_atomically` or `AUTH_SESSION_EPOCH`. |
| **11** | No existing endpoint has accidentally lost its authentication or tenant checks. | **PASS** | Inspected complete `git diff` across all 9 modified files and audited all 13 routers in `backend/app/api/`. All diffs strictly tighten authorization conditions (`if settings.AUTH_ENABLED` -> `if settings.is_production or settings.AUTH_ENABLED`), and no endpoint lost authentication, verification, CSRF, or tenant checks. |
| **12** | No test-only or development-only behavior can leak into production. | **NEEDS REVIEW** | Auth dev-mode bypasses are blocked when `ENVIRONMENT=production`. However: (a) `EmailService` (`backend/app/services/email_service.py:362,408`) unconditionally writes plaintext verification/reset tokens into the in-memory `test_outbox` in all environments including production; (b) `Settings.DEBUG` defaults to `True` (`backend/app/config.py:19`), exposing `/api/docs`, `/api/redoc`, and `/api/openapi.json` (`backend/app/main.py:59-61`) if `DEBUG=false` is omitted; (c) `Settings.SECRET_KEY` defaults to a public dev string (`backend/app/config.py:47`). |

---

## Detailed Findings

### 1. Security Vulnerabilities

1. **`AUTH_SESSION_EPOCH` Bypass via GitHub OAuth Callback (`backend/app/api/auth.py:728-741`) — High**
   - In `github_oauth_callback`, an existing cookie is validated with a raw query on `UserSession` (`revoked_at.is_(None)`, `expires_at > now`) and `User.is_active.is_(True)`, bypassing `get_current_user_and_session`.
   - It does **not** check `settings.session_epoch_dt`, `validate_session_token_format`, or `is_account_locked(user.locked_until)`.
   - Impact: If auth was rolled back using only `AUTH_SESSION_EPOCH` (without running `revoke_active_sessions_atomically`), a pre-epoch cookie remains accepted by `/api/auth/github/callback` to authenticate GitHub account linking and mint a brand-new post-epoch session cookie.

2. **Missing Ownership Validation on `ScanSchedule.target_id` (`backend/app/services/integration_service.py:243-280`) — Medium**
   - `IntegrationService.create_schedule` persists `payload.target_type` (`project`, `repository`, `cloud_account`) and `payload.target_id` without verifying that `user` owns the referenced target resource.
   - Impact: An authenticated tenant user can create scan schedules referencing another tenant's `target_id`. (Note: `execute_schedule` currently updates `last_run_at`/`next_run_at` metadata without dispatching a scan, limiting immediate impact, but future scheduler execution would trigger cross-tenant scans.)

3. **Service-Layer Authorization Bypass When `user=None` (`backend/app/services/api_security_service.py:220`, `backend/app/services/repo_service.py:277`, `backend/app/services/cloud_security_service.py:23-29,252`, `backend/app/services/integration_service.py:91,119,139,288,316,336,374`) — Medium**
   - `ApiSecurityService.update_finding_status` and `RepoService.update_finding_status` guard ownership with `if (settings.is_production or settings.AUTH_ENABLED) and user and not user.is_superuser:`. If invoked directly with `user=None`, the condition evaluates `False` and skips ownership checks (and in `ApiSecurityService.update_finding_status:221`, `spec` is not checked for `None`).
   - `CloudSecurityService._enforce_tenant_filter` (`if user is None: return query`) and `IntegrationService` methods similarly fail open if `user=None` at the service layer. (Currently mitigated at the HTTP layer because all routes in `api_security.py`, `repositories.py`, `cloud_security.py`, and `integrations.py` use `deps.py` dependencies.)

4. **Silent Failure to Enforce `AUTH_SESSION_EPOCH` on Malformed Value (`backend/app/config.py:175-196`) — Medium**
   - `Settings.session_epoch_dt` catches `ValueError` and returns `None` if `AUTH_SESSION_EPOCH` cannot be parsed as a float or ISO datetime, and treats `0` as falsy (`if not self.AUTH_SESSION_EPOCH: return None`).
   - Impact: A misconfigured `AUTH_SESSION_EPOCH` string in Render silently disables epoch enforcement instead of failing closed or raising a startup `ValidationError`.

5. **Weakened Origin/Referer Enforcement in `require_csrf_if_auth_enabled` (`backend/app/security/deps.py:344`) — Low/Medium**
   - Unlike `require_csrf` (`L125`), which unconditionally calls `validate_request_origin(origin, referer, settings.CORS_ORIGINS)` (rejecting requests missing both `Origin` and `Referer`), `require_csrf_if_auth_enabled` wraps the check in `if origin or referer:`.
   - Impact: Requests stripped of both `Origin` and `Referer` bypass origin validation (though the HMAC-SHA256 `X-CSRF-Token` check on `L361-367` still prevents browser-based CSRF).

6. **Unguarded Production Defaults (`SECRET_KEY` and `DEBUG`) (`backend/app/config.py:19,47,114-168`) — Medium (Operational)**
   - `Settings.resolve_auth_enabled` validates `CORS_ORIGINS`, `FRONTEND_URL`, and `PRODUCTION_AUTH_VERIFIED`, but does not reject the hardcoded dev `SECRET_KEY` (`"sentriq-dev-secret-key-32-byte-hex-entropy-change-in-prod"`) or force `DEBUG=False` when `ENVIRONMENT=production`.

---

### 2. Incomplete Implementations

1. **Unconditional `test_outbox` Recording in Production (`backend/app/services/email_service.py:362,408`)**
   - `EmailService.send_verification_email` and `EmailService.send_password_reset_email` record every email and `raw_token` into the global in-memory `test_outbox` regardless of `ENVIRONMENT`. It is not exposed via HTTP routes, but it retains sensitive plaintext tokens in process memory in production.
2. **`SettingsService.list_active_sessions` Does Not Filter by `AUTH_SESSION_EPOCH` (`backend/app/services/settings_service.py:66-96`)**
   - Active session listing checks `revoked_at.is_(None)` and `expires_at > now`, so pre-epoch unrevoked sessions would still appear in the user's active session list UI even though `deps.py` rejects them.
3. **Rollback Procedure Documentation & Tooling Gap**
   - `revoke_active_sessions_atomically` (`backend/app/security/session.py:44-67`) has no CLI script or operational command and is absent from `SENTRIQ_PRIVATE_AUTH_ACTIVATION_PLAN.md` (Section 5) and `ENVIRONMENT_VARIABLES.md`.
   - `revoke_active_sessions_atomically` does not normalize a naive `before` datetime to UTC and returns `result.rowcount` without `or 0`.
4. **Module-Level `settings = get_settings()` Caching vs. Dynamic Lookup**
   - `deps.py:18`, `projects.py:29`, `finding_service.py:25`, and `auth.py:62` bind `settings = get_settings()` at import time, whereas `analytics_service.py`, `api_security_service.py`, `repo_service.py`, `report_service.py`, and `auth.py:require_auth_enabled` call `get_settings()` dynamically. In production processes env vars are static, but dynamically calling `get_settings()` is cleaner and avoids test-patching divergence.

---

### 3. Regression Risks

1. **Redundant Session DB Lookups in `settings.py` & Mutating Routes**
   - In `backend/app/api/settings.py`, mutating endpoints depend on both `get_current_user_and_session` and `require_csrf_if_auth_enabled` (which itself depends on `get_authenticated_user_or_dev_mode` -> `get_current_user_and_session`), executing the `UserSession` + `User` query twice per request. Similarly, `require_verified_user` + `require_csrf_if_auth_enabled` in `projects.py`, `findings.py`, `repositories.py`, `api_security.py`, `cloud_security.py`, `integrations.py`, and `workspaces.py` query `UserSession` twice per mutating request.
2. **Pre-Existing Bug in `ReportService.gather_tenant_data` (`backend/app/services/report_service.py:112`)**
   - Line 112 queries `RepoFinding.repo_id.in_(repo_ids)`, but the `RepoFinding` model (`backend/app/models/repository.py:98-135`) has `scan_id` (referencing `repo_scans.id`) and no `repo_id` attribute. Any tenant with at least one `Repository` calling `/api/reports/*` will hit an `AttributeError`. (Pre-existing; outside the hardening diff, noted for completeness.)
3. **Unintended `db.commit()` Scope in `revoke_active_sessions_atomically` (`backend/app/security/session.py:66`)**
   - Calling `await db.commit()` directly inside the helper commits the caller's session; safe for standalone rollback scripts, but a regression risk if ever composed inside a multi-step transaction.
4. **Cross-Origin vs. Same-Origin Cookie Policy Documentation Drift**
   - `ENVIRONMENT_VARIABLES.md:49,87` still recommends `COOKIE_SAMESITE=none` and `VITE_API_BASE_URL=https://sentriq.onrender.com`, which conflicts with `backend/app/config.py:52` (`"Strictly 'lax' or 'strict'; never weakened to 'none'"`) and the Vercel same-origin `/api/*` proxy architecture in `SENTRIQ_PRIVATE_AUTH_ACTIVATION_PLAN.md`.

---

### 4. Missing Regression Tests

The following scenarios are **not** currently covered in `backend/tests/test_production_authorization_hardening.py` (or `test_tenant_isolation.py`):

1. **Post-epoch session validity (Check 5):** Creating a new session *after* `AUTH_SESSION_EPOCH` and verifying protected endpoints return `HTTP 200`.
2. **Epoch format & error-handling tests:** ISO-8601 string `AUTH_SESSION_EPOCH` (with and without explicit TZ), boundary equality (`created_at == epoch_dt`), and invalid/malformed `AUTH_SESSION_EPOCH` handling.
3. **`github_oauth_callback` epoch & revocation enforcement:** Verifying that a pre-epoch or locked-user session cookie cannot link a GitHub account or mint a new session in `/api/auth/github/callback`.
4. **`revoke_active_sessions_atomically` parameter coverage:** Testing `before=<datetime>` and `user_id=<id>` filtering (ensuring sessions after `before` or belonging to other users remain active).
5. **Production `AUTH_ENABLED=True` missing-cookie coverage across all 10+ routers:** `test_production_auth_enabled_rejects_missing_cookies` only tests `GET /api/projects`; it should also cover `POST`/`PATCH`/`DELETE` and `findings`, `reports`, `workspaces`, `analytics`, `repositories`, `api-security`, `cloud-security`, `settings`, and `integrations`.
6. **Production cross-tenant isolation across non-project modules:** `test_production_authorization_hardening.py` does not test cross-tenant `404`/isolation for `analytics`, `repositories`, `api-security`, `cloud-security`, `reports`, `integrations`, or `workspaces`.
7. **Service-layer direct call with `user=None` in production:** Regression tests calling `ApiSecurityService.update_finding_status`, `RepoService.update_finding_status`, `CloudSecurityService`, and `IntegrationService` with `user=None` under production settings.
8. **CSRF missing both `Origin` and `Referer`:** Testing `require_csrf_if_auth_enabled` when both headers are omitted.
9. **Production `SETTINGS` secret/debug validation:** Verifying startup behavior when `SECRET_KEY` is default or `DEBUG=True` in `ENVIRONMENT=production`.

---

### 5. Configuration Variables Required Before Future Production Activation

> **IMPORTANT:** Keep `AUTH_ENABLED=false` and `PRODUCTION_AUTH_VERIFIED=false` until explicitly authorized to activate.

Before any future production activation on Render/Vercel, verify and configure all of the following in the **Render Web Service** environment:

| Variable | Required Production Value | Notes / Security Requirement |
|---|---|---|
| `ENVIRONMENT` | `production` | Must be exact (`"production"`) so `Settings.is_production` evaluates `True` and fails closed. |
| `DEBUG` | `false` | **Critical:** `config.py` defaults to `True`, which exposes `/api/docs`, `/api/redoc`, and `/api/openapi.json`. |
| `SECRET_KEY` | Unique 64-hex random secret (`secrets.token_hex(32)`) | **Critical:** Must NOT remain the default dev key in `config.py`. Changing it invalidates existing CSRF/OAuth state signatures. |
| `DATABASE_URL` | `postgresql+asyncpg://...` | Production Supabase PostgreSQL pooled connection string with SSL. |
| `CORS_ORIGINS` | `https://sentriq-rouge.vercel.app` (or verified custom apex HTTPS domain) | Must NOT contain `localhost`, `127.0.0.1`, `http://`, `onrender.com`, or arbitrary `*.vercel.app` origins; otherwise `resolve_auth_enabled` fails closed to `AUTH_ENABLED=False`. |
| `FRONTEND_URL` | `https://sentriq-rouge.vercel.app` (or verified custom apex HTTPS domain) | Must match the sanctioned HTTPS origin above. |
| `SESSION_COOKIE_SECURE` | `true` | Automatically forced `True` when prod auth activates, but set explicitly to `true`. |
| `SESSION_COOKIE_SAMESITE` | `lax` | Keep `"lax"` (or `"strict"`); requires Vercel same-origin `/api/*` proxy. |
| `TRUST_PROXY_HEADERS` | `false` | Keep `false` on Render unless behind a verified static proxy IP (`TRUSTED_PROXIES`). |
| `ALLOW_INTERNAL_TARGETS` | `false` | Prevents SSRF against loopback/RFC1918/metadata targets. |
| `RESEND_API_KEY` | `re_...` | Required for verification and password-reset emails in production. |
| `EMAIL_FROM` | `Sentriq Security <onboarding@resend.dev>` (sandbox) or verified domain sender | Must match Resend domain configuration. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` / `GITHUB_REDIRECT_URI` | Production GitHub OAuth app credentials (`https://sentriq-rouge.vercel.app/api/auth/github/callback`) | Required if GitHub OAuth SSO is enabled. |
| `AUTH_SESSION_EPOCH` | Unset (`None`) prior to initial activation; set to current UTC Unix timestamp or ISO-8601 UTC string (e.g. `2026-12-08T10:00:00Z`) upon reactivation after any rollback/testing window | Rejects all pre-epoch sessions across workers. Validate format carefully (malformed values silently resolve to `None`). |
| `PRODUCTION_AUTH_VERIFIED` | `false` now -> `true` only after live browser same-origin verification sign-off | Tier-1 administrative attestation gate. |
| `AUTH_ENABLED` | `false` now -> `true` only when authorized | Tier-2 operational gate. |

---

## Test Execution Summary

Attempted to run focused regression tests without modifying any source or environment files:
- Command: `$env:PYTHONPATH = "D:\Sentriq\backend;D:\Sentriq\.venv\Lib\site-packages"; C:\Python315\python.exe -m pytest backend\tests\test_production_authorization_hardening.py -v`
- Result: **Collection Error (Exit Code 1)** — `.venv` was built with `C:\Python314\python.exe` (which is no longer present on the host), and running `.venv\Lib\site-packages` under `C:\Python315\python.exe` (`Python 3.15.2`) fails on compiled extension ABI mismatch: `ModuleNotFoundError: No module named 'pydantic_core._pydantic_core'`.
- Consequently, test assertions in `backend/tests/test_production_authorization_hardening.py` were reviewed statically in full and could not be executed in this environment.

---

## Exact Changed-File Inventory & Git Working Tree Confirmation

Git status (`D:\Git\cmd\git.exe -c safe.directory=D:/Sentriq status --short`) confirms the working tree remains **uncommitted** and no additional source files were modified during this review:

### Modified Tracked Files (`M`)
1. `backend/app/api/projects.py` (`13` lines changed: `+9 / -4`)
2. `backend/app/config.py` (`34` lines added: `+34 / -0`)
3. `backend/app/security/deps.py` (`97` lines changed: `+74 / -23`)
4. `backend/app/security/session.py` (`32` lines changed: `+31 / -1`)
5. `backend/app/services/analytics_service.py` (`2` lines changed: `+1 / -1`)
6. `backend/app/services/api_security_service.py` (`4` lines changed: `+2 / -2`)
7. `backend/app/services/finding_service.py` (`4` lines changed: `+2 / -2`)
8. `backend/app/services/repo_service.py` (`4` lines changed: `+2 / -2`)
9. `backend/app/services/report_service.py` (`9` lines added: `+9 / -0`)

### Untracked New Files (`??`)
10. `backend/tests/test_production_authorization_hardening.py` (new test file, 325 lines)
11. `SENTRIQ_FINAL_AUTH_SECURITY_REVIEW.md` (this review report, created by this review)
