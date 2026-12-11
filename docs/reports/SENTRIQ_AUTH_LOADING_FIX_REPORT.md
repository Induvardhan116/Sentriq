# Sentriq Auth Initialization & Page Reload Fix Report

**Date:** 2026-12-08
**Scope:** `D:\Sentriq\frontend` (local codebase fix only; production auth flags preserved)

---

## 1. Root Cause Analysis

Probing the live production site (`https://sentriq-rouge.vercel.app/api/auth/me` returned HTTP `503 Service Unavailable`; `https://sentriq-rouge.vercel.app/api/system/health` returned HTTP `200 OK`) alongside inspecting `frontend/src/context/AuthContext.tsx`, `frontend/src/services/api.ts`, and `frontend/src/App.tsx` revealed four compounding defects causing `"Authenticating session..."` to hang or misbehave on reload:

1. **No Request Timeout in `secureFetch` (`frontend/src/services/api.ts`):**
   - Previously, `secureFetch` called `fetch(input, requestInit)` without an `AbortController` timeout.
   - Because `AuthProvider` mounts with `isLoading = true` and `App.tsx` blocks the entire UI behind `"Authenticating session..."` until `authGetMe()` resolves or throws, any Render cold-start hang, Vercel proxy stall, or dropped TCP connection left `fetch('/api/auth/me')` pending indefinitely—trapping users on the loading screen forever.

2. **Missing Explicit Auth State Machine & StrictMode / Reload Race Conditions (`frontend/src/context/AuthContext.tsx`):**
   - `AuthProvider` previously lacked a 4-state initialization machine (`loading` | `authenticated` | `unauthenticated` | `unavailable`), lacked in-flight request deduplication, lacked monotonic request sequence validation, and did not track component mount state with cleanup abortion.
   - Under React 18 `React.StrictMode` (`frontend/src/main.tsx`), mount -> unmount -> remount triggered overlapping `authGetMe()` calls with no deduplication or sequence guards. Furthermore, timeouts and network failures had `status === undefined`, leaving `authAvailable = true` even when authentication was unreachable.

3. **Dependency Loop & Premature Protected Fetching During Initialization (`frontend/src/App.tsx` & Feature Views):**
   - `App.tsx` previously ran `loadProjects()` on initial mount in parallel with `authGetMe()` and included `[authAvailable]` in `loadProjects`'s `useCallback` dependencies (and `[authAvailable]` in `OverviewDashboard`, `FindingsHubView`, `RiskAnalyticsView`, etc.).
   - Transitioning `authAvailable` from `true` -> `false` caused duplicate re-fetches of protected endpoints during page reload, while protected views still dispatched `/api/projects`, `/api/findings`, and `/api/analytics/*` calls even when `authStatus` was `loading`, `unauthenticated`, or `unavailable`.

4. **Blocked Rendering Without Clear Error Recovery Actions on HTTP 503 / Reload:**
   - When authentication returned HTTP `503` (intentionally disabled in production) or timed out, there was no dedicated `"Authentication is temporarily unavailable."` banner/state consistently providing **Retry** and **Return to Overview** across all routes, including `#/login`, `#/register`, `#/forgot-password`, `#/reset-password`, `#/verify-email`, and `#/settings`.

---

## 2. Production Safety Rules Verified

- `AUTH_ENABLED` was **not** enabled (remains `false` in production).
- `PRODUCTION_AUTH_VERIFIED` was **not** changed (remains `false`).
- No Render or Vercel environment variables were altered, and no production database records were modified.
- No CSRF, cookie (`credentials: 'include'`), session validation, or tenant isolation checks were weakened.
- No Git commit, push, or deployment was executed.

---

## 3. Summary of Fixes Implemented

### A. Bounded Timeouts & Abort Handling (`frontend/src/services/api.ts`)
- Exported `DEFAULT_REQUEST_TIMEOUT_MS = 10000` and `AUTH_INIT_TIMEOUT_MS = 8000`.
- Updated `secureFetch` to enforce bounded `AbortController` timeouts (`timeoutMs`), forward external `AbortSignal` listeners cleanly without leaks, always `clearTimeout` in `finally`, and reject timed-out requests with `createApiError('Request timed out. The server took too long to respond.', 504, true)`.
- Updated `authGetMe({ signal, timeoutMs })` to use `AUTH_INIT_TIMEOUT_MS` (`8000ms`), explicitly throw `503` with `'Authentication is temporarily unavailable.'`, and preserve `401`/`403` HTTP status codes via `parseErrorResponse`.
- Updated `fetchSystemHealth()` to also use bounded `8000ms` timeouts.

### B. 4-State Authentication Initialization State Machine (`frontend/src/context/authStateMachine.ts`, `frontend/src/context/AuthContext.tsx`, `frontend/src/types/auth.ts`)
- Added `AuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'unavailable'` and `authError: string | null` to `AuthContextType`.
- Created `AuthSessionController` (`authStateMachine.ts`) used directly by `AuthProvider`:
  - **`200 OK`**: transitions to `'authenticated'`, stores `user` and `csrfToken` in memory.
  - **`401 Unauthorized` / `403 Forbidden`**: transitions fail-closed to `'unauthenticated'`, clears `user` and CSRF token (`401` clears error silently; `403` preserves deactivation/lock detail).
  - **`503 Service Unavailable` / `5xx` / `504` timeout / network error**: transitions fail-closed to `'unavailable'`, sets `authError = 'Authentication is temporarily unavailable.'`, clears user/CSRF, and never treats an unavailable backend as authenticated.
  - **StrictMode & Reload Deduplication**: deduplicates concurrent `initialize(false)` calls into one single `/api/auth/me` request, increments monotonic `seq` on every non-deduplicated attempt, guards React state mutations with `mounted` tracking, and aborts truly unmounted requests after a 0ms tick while sharing StrictMode remounts.
  - **Retry Support**: `refreshUser(true)` aborts any stale in-flight attempt, transitions back to `'loading'`, and re-checks `/api/auth/me` once on explicit user demand (no infinite automatic retry loops).

### C. Routing, Loading Screen, and Error Recovery UI
- **Loading Screen (`frontend/src/App.tsx`):** Displays Sentriq shield logo, compact spinner, and `"Checking session status..."` (`role="status"`, `aria-live="polite"`), guaranteed to terminate within `8000ms`.
- **Route Guards on Protected Endpoints (`App.tsx` & All Feature Views):** `App.tsx`, `OverviewDashboard.tsx`, `FindingsHubView.tsx`, `RiskAnalyticsView.tsx`, `RepoSecurityView.tsx`, `ApiSecurityView.tsx`, `CloudSecurityView.tsx`, `ReportsView.tsx`, `SettingsView.tsx`, `IntegrationsView.tsx`, and `WorkspacesView.tsx` check `authStatus` cleanly and skip protected API requests when `authStatus` is `'loading'`, `'unauthenticated'`, or `'unavailable'`, avoiding console `401` noise and duplicate calls on reload.
- **Professional Error State (`frontend/src/components/AuthRequiredState.tsx`):** Displays `"Authentication is temporarily unavailable."` (for `unavailable`) or `"Sign In Required"` (for `unauthenticated`), alongside **Retry** (`refreshUser(true)`) and **Return to Overview** (`#/overview`, hidden on Overview itself) buttons without using browser `alert`/`confirm`.
- **Auth Pages (`LoginPage.tsx`, `RegisterPage.tsx`, `ForgotPasswordPage.tsx`, `ResetPasswordPage.tsx`, `VerifyEmailPage.tsx`):** All show `"Authentication is temporarily unavailable."` with **Retry** and **Return to Overview** actions when `authStatus === 'unavailable'`.

---

## 4. Files Changed (Auth Loading & Reload Fix)

| File | Purpose |
|---|---|
| `frontend/src/services/api.ts` | Bounded request timeouts (`8000ms` auth / `10000ms` default), `AbortSignal` cleanup, `isTimeout` flag, explicit 503 handling in `authGetMe` |
| `frontend/src/types/auth.ts` | Added `AuthStatus`, `authStatus`, `authError`, and `refreshUser(force?: boolean)` |
| `frontend/src/context/authStateMachine.ts` | New `AuthSessionController` state machine (`loading` / `authenticated` / `unauthenticated` / `unavailable`) and `resolveAuthFailureSnapshot` |
| `frontend/src/context/AuthContext.tsx` | Wired `AuthProvider` to `AuthSessionController` with StrictMode deduplication and unmount abort handling |
| `frontend/src/App.tsx` | Clean bounded loading screen (`Checking session status...`), eliminated `[authAvailable]` re-fetch loop, gated `loadProjects` on `authStatus` |
| `frontend/src/components/AuthRequiredState.tsx` | Displays `"Authentication is temporarily unavailable."` with non-blocking **Retry** and **Return to Overview** buttons |
| `frontend/src/components/OverviewDashboard.tsx` | Guards overview fetches on `authStatus`, passes `hideOverviewButton` on unavailable/unauthenticated card |
| `frontend/src/components/LoginPage.tsx` | Added `"Authentication is temporarily unavailable."` alert with **Retry** and **Return to Overview** |
| `frontend/src/components/RegisterPage.tsx` | Added `"Authentication is temporarily unavailable."` alert with **Retry** and **Return to Overview** |
| `frontend/src/components/ForgotPasswordPage.tsx` | Added `"Authentication is temporarily unavailable."` alert with **Retry** and **Return to Overview** |
| `frontend/src/components/ResetPasswordPage.tsx` | Added `"Authentication is temporarily unavailable."` alert with **Return to Overview** |
| `frontend/src/components/VerifyEmailPage.tsx` | Added `"Authentication is temporarily unavailable."` alert with **Return to Overview** |
| `frontend/src/components/FindingsHubView.tsx` | Skips protected fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/RiskAnalyticsView.tsx` | Skips protected fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/RepoSecurityView.tsx` | Skips protected fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/ApiSecurityView.tsx` | Skips protected fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/CloudSecurityView.tsx` | Skips protected fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/ReportsView.tsx` | Skips protected fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/SettingsView.tsx` | Skips profile/session/preferences fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/IntegrationsView.tsx` | Skips webhooks/schedules/SIEM fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/components/WorkspacesView.tsx` | Skips workspace/audit fetches while `authStatus !== 'authenticated'`, renders `AuthRequiredState` |
| `frontend/src/services/api.test.ts` | Added tests for `authGetMe` HTTP 401, 403, 503, `AbortController` timeout (status 504 + `isTimeout`), and `createApiError` |
| `frontend/src/context/AuthContext.test.ts` | Added 9 tests covering `AuthSessionController`: 200, missing session/401, 403, 503, timeout, offline backend, StrictMode deduplication, Retry recovery, browser reload, and unmount safety |

---

## 5. Verification Results & Environment Limitations

| Check | Outcome | Details |
|---|---|---|
| TypeScript (`Set-Location d:\Sentriq\frontend; npx tsc --noEmit`) | **PASS** | Exit code `0` after final edit |
| Frontend Unit Tests (`Set-Location d:\Sentriq\frontend; npm test`) | **PASS** | `113` tests across `23` suites (`0` failed, `0` skipped) |
| Production Frontend Build (`Set-Location d:\Sentriq\frontend; npm run build`) | **PASS** | `1613 modules transformed`, `dist/index.html 1.28 kB`, CSS `16.06 kB`, JS `491.94 kB` |
| Git Diff Hygiene (`git diff --check`) | **PASS** | Exit code `0`; working tree remains uncommitted |
| Live Endpoint Probe (`curl` to `https://sentriq-rouge.vercel.app`) | **Verified** | `/api/auth/me` returned HTTP `503 Service Unavailable`; `/api/system/health` returned HTTP `200 OK` |
| Live Chrome Console & Network Inspection | **Blocked on Host** | Chrome DevTools remote debugging (`C:\Users\DELL\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`) is disabled on this machine |
| Backend `pytest` (`d:\Sentriq\.venv\Scripts\python.exe -m pytest -q`) | **Blocked on Host** | Existing `.venv` points to missing `C:\Python314\python.exe` |
