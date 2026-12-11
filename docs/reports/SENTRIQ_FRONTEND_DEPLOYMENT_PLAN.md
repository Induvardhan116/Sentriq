# Sentriq Frontend-Only Deployment Plan

**Date:** 2026-12-09
**Repository:** `D:\Sentriq` (`main` @ `b0f0f21`, `0` commits ahead of `origin/main`)
**Production Frontend Target:** `https://sentriq-rouge.vercel.app` (Vercel)
**Git Index State:** Clean (`0` files staged; no commits, pushes, or deployments performed)

---

## 1. Deployment Readiness Summary

**Overall Verdict:** **HOLD FOR TARGETED FIXES & LIVE BROWSER CHECK**

- **Build & Unit Tests:** `npx tsc --noEmit` exits `0`, `113/113` frontend unit tests across `23` suites pass, and `npm run build` succeeds (`dist/index.html 1.28 kB`, `index-Ce0x-vCF.css 16.06 kB`, `index-CW86HElx.js 492.40 kB`).
- **Backend Compatibility:** Zero new API path or schema dependencies on uncommitted backend files; all frontend calls target endpoints committed on `origin/main` (`b0f0f21`).
- **Why Hold:** Detailed inspection of the 6 previously flagged `NEEDS REVIEW` files identified **3 files requiring small targeted fixes (`NEEDS FIX`)** (`api.ts`, `ReportsView.tsx`, `OverviewDashboard.tsx`) and **3 files ready in code but pending live Chrome testing (`NEEDS LIVE TEST`)** (`RepoSecurityView.tsx`, `App.tsx`, `index.css`).

---

## 2. Deep Audit of the 6 `NEEDS REVIEW` Files

### 1) `frontend/src/services/api.ts` — **`NEEDS FIX`**

- **Inspected Changes:**
  - Added `DEFAULT_REQUEST_TIMEOUT_MS = 10000`, `AUTH_INIT_TIMEOUT_MS = 8000`, `ApiError` (`status`, `isTimeout`), `isAuthStatusError`, and `parseErrorResponse`.
  - Updated `secureFetch` with `AbortController` timeout cleanup and external `signal` forwarding.
  - Updated `authGetMe({ signal, timeoutMs })` (8s timeout, explicit `503`), `fetchSystemHealth` (8s timeout), and protected GET helpers with `parseErrorResponse`.
  - Added `downloadAuthenticatedReport` and `fetchAuthenticatedReportHtml`; removed `Phase 5`–`12` comments.
- **Deployed Backend Compatibility (`origin/main` `b0f0f21`):**
  - All routes, query params, bodies, `credentials: 'include'`, and `X-CSRF-Token` headers match `origin/main` endpoints.
- **Confirmed Bugs vs. Untested Possibilities:**
  - **Confirmed Risk (Global `10000ms` Timeout on Slow Operations):** Every non-auth request (`triggerScan`, `triggerRepoScan`, `scanCloudAccount`, `importApiSpec`, `downloadAuthenticatedReport`, `fetchAuthenticatedReportHtml`) inherits `DEFAULT_REQUEST_TIMEOUT_MS = 10000`. On Render free-tier cold starts (>15s) or synchronous multi-page web scans/PDF exports (>10s), the frontend will abort with `504 Request timed out` while the backend continues running.
  - **Confirmed Minor Bug (`downloadAuthenticatedReport` Race):** `URL.revokeObjectURL(objectUrl)` is called synchronously right after `link.click()` (`L941`), which can race with Safari/Firefox before the download stream begins.
  - **Confirmed Minor Inconsistency (Mutation Error Metadata):** Legacy mutation helpers (`createProject`, `triggerScan`, `triggerRepoScan`, `scanCloudAccount`, `updateProfile`, etc.) still throw `new Error(...)` without `parseErrorResponse`, losing HTTP `.status` on mid-session `401`/`503` mutation errors.
- **Smallest Safe Fix:** Keep `AUTH_INIT_TIMEOUT_MS = 8000` on `authGetMe` and `fetchSystemHealth`; increase `DEFAULT_REQUEST_TIMEOUT_MS` (or pass `timeoutMs: 45000`–`60000` on scans/exports); defer `URL.revokeObjectURL(objectUrl)` via `setTimeout(..., 1000)`.

### 2) `frontend/src/components/ReportsView.tsx` — **`NEEDS FIX`**

- **Inspected Changes:**
  - Removed `Phase 9 Active` badge; replaced `<Sparkles />` with `<ShieldCheck />`.
  - Added `authStatus` gating via `<AuthRequiredState />`.
  - Replaced `window.open(...)` / `window.location.href = ...` with `fetchAuthenticatedReportHtml` (`blob` + `window.open(blobUrl, '_blank', 'noopener,noreferrer')`) and `downloadAuthenticatedReport`, plus `exporting` disabled state and `.table-scroll`.
- **Deployed Backend Compatibility (`origin/main` `b0f0f21`):**
  - `/api/reports/summary`, `/api/reports/executive`, `/api/reports/export/pdf`, `/api/reports/export/csv`, and `/api/reports/export/json` all exist on `origin/main`. Same-origin Vercel rewrite (`/api/:path*`) avoids cross-origin `Content-Disposition` issues.
  - *Pre-existing committed backend issue:* `ReportService.gather_tenant_data` (`b0f0f21` line 112) references `RepoFinding.repo_id` (non-existent attribute on `RepoFinding`) whenever repositories exist in DB.
- **Confirmed Bugs vs. Untested Possibilities:**
  - **Confirmed Bug (Popup Blocker + Unrevoked Blob URL in `handleOpenExecutiveReport`):** `handleOpenExecutiveReport` runs `await fetchAuthenticatedReportHtml(...)` *before* calling `window.open(blobUrl, ...)`. Because `window.open` runs asynchronously after `await` outside the synchronous click event, browsers frequently block it as a popup; additionally `blobUrl` is never revoked.
  - **Inherited Risk:** PDF/CSV/JSON downloads call `downloadAuthenticatedReport` (subject to `api.ts`'s `10s` timeout and synchronous `URL.revokeObjectURL`).
- **Smallest Safe Fix:** Open a blank tab synchronously on click (`const win = window.open('', '_blank')`) and navigate/populate it after `fetchAuthenticatedReportHtml` resolves (falling back to `.html` download if `win` is null), alongside the `api.ts` download timeout/revoke fix.

### 3) `frontend/src/components/RepoSecurityView.tsx` — **`NEEDS LIVE TEST`**

- **Inspected Changes:**
  - Removed `PHASE 6 ACTIVE` badge and hardcoded `demoFiles` payload (`AKIAIOSFODNN7EXAMPLE`).
  - Updated KPI cards to real counts (`Repositories`, `Scanned Repositories`, `Avg Posture Score`, `Inspected Findings`).
  - Replaced `window.confirm` with inline `confirmDeleteRepoId`; gated `loadRepos` on `authStatus` (`AuthRequiredState`).
  - Added interactive `"Analyze Files"` modal supporting local `<input type="file" multiple />` (`file.text()`) and manual path/snippet staging sent to `triggerRepoScan`.
- **Deployed Backend Compatibility (`origin/main` `b0f0f21`):**
  - `POST /api/repositories/{repo_id}/scan` (`backend/app/api/repositories.py:68`) accepts `files: Optional[Dict[str, str]] = Body(None)` and `branch: str = Query("main")`, matching `triggerRepoScan(repoId, filesToScan, repo.default_branch)` cleanly.
- **Confirmed Bugs vs. Untested Possibilities:**
  - **No confirmed code defect.**
  - **Untested Possibility:** Multi-file `file.text()` selection, large-payload scan behavior (>10s or binary files), and modal scrolling have SSR/unit coverage only—not live Chrome E2E verification against `POST /api/repositories/{id}/scan`. Minor UX note: `loadFindings` (`L97-108`) logs failures to console rather than an inline error banner.
- **Smallest Safe Fix (Optional):** Add live Chrome E2E test of file staging/scan; optionally guard non-text/oversized uploads and display `loadFindings` errors inline.

### 4) `frontend/src/components/OverviewDashboard.tsx` — **`NEEDS FIX`**

- **Inspected Changes:**
  - New `738`-line component rendering `"Security Overview"`, `"Add Project"` & `"View Findings"` actions, 5 real-data KPI cards (`Total Projects`, `Total Scans`, `Open Findings`, `Critical Vulnerabilities`, `Security Posture Score` showing `"Not Calculated"` when `total_scans === 0`), conditional SVG trend chart (`data_points.length >= 2`), `SystemStatusCard`, Recent Findings + `FindingDetailModal`, Projects Overview, Recent Activity (`latest_scan` + optional workspace audit logs), and `<AuthRequiredState hideOverviewButton />` when `authStatus !== 'authenticated'`.
- **Deployed Backend Compatibility (`origin/main` `b0f0f21`):**
  - `/api/analytics/risk-summary`, `/api/analytics/posture-trends?days=30`, `/api/findings?sort_by=created_at&sort_order=desc&limit=6`, `/api/projects`, `/api/workspaces`, and `/api/workspaces/{id}/audit-logs` all exist on `origin/main` with matching parameters (`findings.py` accepts `sort_by=created_at`; `analytics.py` accepts `days`).
- **Confirmed Bugs vs. Untested Possibilities:**
  - **Confirmed Minor Bug (`SCAN_STATUS_MAP` Missing `'queued'`):** `frontend/src/types/scan.ts:7` defines `Scan.status` as `'queued' | 'running' | 'completed' | 'failed'`, whereas `OverviewDashboard.tsx:60-65` maps `'pending'` instead of `'queued'`. A queued scan falls back to `"Not scanned"` instead of `"Scan queued"`.
  - **Confirmed Environment Tradeoff (Safe in Prod):** Gating `loadOverviewData` on `authStatus !== 'authenticated'` keeps production `AUTH_ENABLED=false` clean and fail-closed, but also hides overview metrics in local `ENVIRONMENT=development` (`AUTH_ENABLED=false`) without login.
  - **Untested Possibility:** Populated authenticated state, SVG chart tooltips, and 375px mobile table overflow remain unverified in a live Chrome browser.
- **Smallest Safe Fix:** Add `queued: { label: 'Scan queued', cls: 'badge-amber' }` to `SCAN_STATUS_MAP` in `OverviewDashboard.tsx`, then live-test in Chrome.

### 5) `frontend/src/App.tsx` — **`NEEDS LIVE TEST`**

- **Inspected Changes:**
  - Replaced `<PhaseRoadmapCard />` and `"PHASE 3.3 ACTIVE"` hero with `<OverviewDashboard />`.
  - Replaced infinite `"Authenticating session..."` view with bounded `"Checking session status..."` (`role="status"`).
  - Split `loadHealth()` from `loadProjects()`, gated `loadProjects` on `authStatus === 'authenticated'`, and wired mobile `sidebarOpen` drawer props + `hashchange` close.
- **Deployed Backend Compatibility (`origin/main` `b0f0f21`):**
  - Public `/api/system/health` loads cleanly regardless of auth; `/api/auth/me` runs once via `AuthProvider` (`503` -> `'unavailable'`), preventing unauthenticated/unavailable requests to `/api/projects`. Fully compatible with `origin/main`.
- **Confirmed Bugs vs. Untested Possibilities:**
  - **No confirmed bug for production `AUTH_ENABLED=false` deployment.**
  - **Untested Possibility:** Full browser reload across `/`, `/#/overview`, `/#/login`, `/#/register`, `/#/settings`, browser back/forward navigation, and mobile drawer toggling have unit/SSR coverage only, not live Chrome testing. (Same local `ENVIRONMENT=development` unauthenticated tradeoff as `OverviewDashboard`.)
- **Smallest Safe Fix:** No code edit required for production compatibility; run live Chrome navigation & reload check.

### 6) `frontend/src/index.css` — **`NEEDS LIVE TEST`**

- **Inspected Changes:**
  - Removed `.roadmap-*` rules; standardized `--border-color`, `.input-field`, `.modal-card`, `:focus-visible`, `.table-scroll`, `.data-table`, `.alert-banner`, `.empty-state`, `.btn-icon`, `.spin`, and responsive breakpoints (`1080px`, `960px`, `600px`) for mobile drawer, `.split-layout`, `.kpi-grid`, `.severity-grid-5`, and `.metadata-grid-4`.
- **Deployed Backend Compatibility:** None (CSS only).
- **Confirmed Bugs vs. Untested Possibilities:**
  - **No confirmed build defect** (`vite build` compiled `dist/assets/index-Ce0x-vCF.css` cleanly at `16.06 kB`).
  - **Untested Possibility:** Visual alignment, table horizontal scrolling, modal height fitting, and drawer stacking at `1920px`, `1366px`, `768px`, and `375px` have not been visually verified in Chrome because `DevToolsActivePort` was unavailable on the host.
- **Smallest Safe Fix:** None in code; visually inspect across viewports in Chrome.

---

## 3. Complete Frontend File Classification (`36` Changed Paths)

### A. **`APPROVED`** (`30` Files — Safe UI Cleanup, Phase Removal, Auth State Machine & Tests)
- **Deleted (`1`):** `frontend/src/components/PhaseRoadmapCard.tsx` *(Confirmed safe & required; 0 remaining references)*
- **New (`2`):** `frontend/src/context/authStateMachine.ts`, `frontend/src/components/AuthRequiredState.tsx`
- **Modified (`27`):** `frontend/src/types/auth.ts`, `frontend/src/context/AuthContext.tsx`, `frontend/src/context/AuthContext.test.ts`, `frontend/src/services/api.test.ts`, `frontend/src/components/Sidebar.tsx`, `frontend/src/components/Header.tsx`, `frontend/src/components/UserProfileMenu.tsx`, `frontend/src/components/SystemStatusCard.tsx`, `frontend/src/components/LoginPage.tsx`, `frontend/src/components/RegisterPage.tsx`, `frontend/src/components/ForgotPasswordPage.tsx`, `frontend/src/components/ResetPasswordPage.tsx`, `frontend/src/components/VerifyEmailPage.tsx`, `frontend/src/components/CreateProjectModal.tsx`, `frontend/src/components/ProjectList.tsx`, `frontend/src/components/ProjectDetailView.tsx`, `frontend/src/components/ScanDetailView.tsx`, `frontend/src/components/FindingDetailModal.tsx`, `frontend/src/components/FindingsHubView.tsx`, `frontend/src/components/RiskAnalyticsView.tsx`, `frontend/src/components/ApiSecurityView.tsx`, `frontend/src/components/ImportSpecModal.tsx`, `frontend/src/components/CloudSecurityView.tsx`, `frontend/src/components/ConnectCloudModal.tsx`, `frontend/src/components/SettingsView.tsx`, `frontend/src/components/IntegrationsView.tsx`, `frontend/src/components/WorkspacesView.tsx`

### B. **`NEEDS FIX`** (`3` Files — Small Safe Fixes Identified)
- `frontend/src/services/api.ts` — Raise `timeoutMs` on slow scan/export calls (keep 8s on auth init) and delay `URL.revokeObjectURL(objectUrl)` after download click.
- `frontend/src/components/ReportsView.tsx` — Pre-open window synchronously before `await fetchAuthenticatedReportHtml` to prevent popup blocking, and revoke preview blob URL.
- `frontend/src/components/OverviewDashboard.tsx` — Map `'queued'` scan status in `SCAN_STATUS_MAP` (matching `Scan['status']`) instead of falling back to `'Not scanned'`.

### C. **`NEEDS LIVE TEST`** (`3` Files — Code Compatible; Requires Chrome Verification)
- `frontend/src/components/RepoSecurityView.tsx` — Multi-file upload scan flow (`POST /api/repositories/{id}/scan`) untested in live Chrome.
- `frontend/src/App.tsx` — Live browser reload, back/forward routing, and mobile drawer toggle untested in live Chrome.
- `frontend/src/index.css` — Responsive CSS breakpoints (`1920px`, `1366px`, `768px`, `375px`) compiled in `dist/` but visually untested in live Chrome.

---

## 4. Exact Files to Exclude (`16` Paths + Ignored Artifacts)

### A. Backend Files — MUST Remain Excluded & Preserved Locally (`10` Paths)
- `backend/app/api/projects.py` (`M`)
- `backend/app/config.py` (`M`)
- `backend/app/security/deps.py` (`M`)
- `backend/app/security/session.py` (`M`)
- `backend/app/services/analytics_service.py` (`M`)
- `backend/app/services/api_security_service.py` (`M`)
- `backend/app/services/finding_service.py` (`M`)
- `backend/app/services/repo_service.py` (`M`)
- `backend/app/services/report_service.py` (`M`)
- `backend/tests/test_production_authorization_hardening.py` (`??`)

### B. Report Files — MUST Remain Excluded (`6` Paths)
- `SENTRIQ_FINAL_AUTH_SECURITY_REVIEW.md`
- `SENTRIQ_UI_UX_REDESIGN_REPORT.md`
- `SENTRIQ_AUTH_LOADING_FIX_REPORT.md`
- `SENTRIQ_PHASE_UI_REMOVAL_REPORT.md`
- `SENTRIQ_DEPLOYMENT_READINESS_REPORT.md`
- `SENTRIQ_FRONTEND_DEPLOYMENT_PLAN.md`

### C. Environment & Build Outputs
- `.env` and `frontend/dist/` (both gitignored)

---

## 5. Backend Dependency & Compatibility Risks

1. **No Uncommitted Backend Code Dependency:** All frontend calls use endpoints and schemas already present on committed `origin/main` (`b0f0f21`).
2. **`AUTH_ENABLED=false` Runtime Behavior:** Live Render (`b0f0f21`) returns `503` on `/api/auth/me` and `200` on `/api/system/health`; the new frontend cleanly stops on `authStatus = 'unavailable'` without hammering protected routes.
3. **Pre-Hardening Render Backend Exposure:** Because backend hardening is excluded, Render `b0f0f21` still retains pre-hardening `deps.py` fail-open behavior for direct non-UI API calls while `AUTH_ENABLED=false`.
4. **Render vs. Vercel Auto-Deploy Risk:** Verify whether pushing a commit to `origin/main` triggers Render backend redeploy alongside Vercel. (Deploying only the frontend build from `frontend/` via Vercel avoids touching Render.)
5. **Pre-existing Committed `ReportService` Bug:** `b0f0f21`'s `ReportService.gather_tenant_data` (`L112`) fails with `AttributeError` on `RepoFinding.repo_id` when repositories exist.

---

## 6. Test, Build & Blocker Summary

| Check | Result | Notes |
|---|---|---|
| `npx tsc --noEmit` | **PASS** | Exit code `0` |
| `npm test` | **PASS** | `113` tests across `23` suites (`0` failed) |
| `npm run build` | **PASS** | `1613` modules -> `dist/index.html` `1.28 kB`, `index-Ce0x-vCF.css` `16.06 kB`, `index-CW86HElx.js` `492.40 kB` |
| Live Chrome DevTools Check | **BLOCKED** | `DevToolsActivePort` missing on host (`C:\Users\DELL\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`) |
| Backend `pytest` | **BLOCKED** | `.venv` references missing `C:\Python314\python.exe` |

---

## 7. Recommended Git Commands (DO NOT EXECUTE — After Fixes & Explicit Approval Only)

> [!CAUTION]
> Do **not** run `git add .` (it would stage backend hardening files and Markdown reports). Apply the 3 small fixes first (once authorized), re-run tests/build + live Chrome checks, and only then stage the explicit frontend files:

```powershell
# 1. Stage deletion of PhaseRoadmapCard.tsx and ONLY approved frontend files (never `git add .`)
git rm -- frontend/src/components/PhaseRoadmapCard.tsx
git add -- `
  frontend/src/App.tsx `
  frontend/src/index.css `
  frontend/src/types/auth.ts `
  frontend/src/context/AuthContext.tsx `
  frontend/src/context/AuthContext.test.ts `
  frontend/src/context/authStateMachine.ts `
  frontend/src/services/api.ts `
  frontend/src/services/api.test.ts `
  frontend/src/components/AuthRequiredState.tsx `
  frontend/src/components/OverviewDashboard.tsx `
  frontend/src/components/Sidebar.tsx `
  frontend/src/components/Header.tsx `
  frontend/src/components/UserProfileMenu.tsx `
  frontend/src/components/SystemStatusCard.tsx `
  frontend/src/components/LoginPage.tsx `
  frontend/src/components/RegisterPage.tsx `
  frontend/src/components/ForgotPasswordPage.tsx `
  frontend/src/components/ResetPasswordPage.tsx `
  frontend/src/components/VerifyEmailPage.tsx `
  frontend/src/components/CreateProjectModal.tsx `
  frontend/src/components/ProjectList.tsx `
  frontend/src/components/ProjectDetailView.tsx `
  frontend/src/components/ScanDetailView.tsx `
  frontend/src/components/FindingDetailModal.tsx `
  frontend/src/components/FindingsHubView.tsx `
  frontend/src/components/RiskAnalyticsView.tsx `
  frontend/src/components/RepoSecurityView.tsx `
  frontend/src/components/ApiSecurityView.tsx `
  frontend/src/components/ImportSpecModal.tsx `
  frontend/src/components/CloudSecurityView.tsx `
  frontend/src/components/ConnectCloudModal.tsx `
  frontend/src/components/ReportsView.tsx `
  frontend/src/components/SettingsView.tsx `
  frontend/src/components/IntegrationsView.tsx `
  frontend/src/components/WorkspacesView.tsx

# 2. Verify NO backend/* or *.md files are staged
git diff --cached --name-only
git status --short

# 3. Commit and push only after explicit sign-off
git commit -m "feat(frontend): redesign security UI, remove phase roadmap, and fix auth loading"
git push origin main
```
