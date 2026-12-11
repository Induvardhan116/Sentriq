# Sentriq — Application Security Intelligence Platform

Sentriq is a defensive cybersecurity assessment and security posture management platform built for application security engineers, platform teams, and developers. Built with **FastAPI**, **React 18**, **TypeScript**, and **SQLAlchemy 2.0 Async**, it unifies website security assessment, source-code analysis, OpenAPI specification review, cloud configuration auditing, vulnerability triage, and compliance reporting in a tenant-isolated workspace.

> **Responsible Security Notice:** Sentriq performs strictly non-destructive, authorization-gated security assessments (HTTPS/TLS inspection, security headers, redacted cookie flags, CORS analysis, text-only SAST/SCA/secret masking, static OpenAPI checks, and read-only cloud configuration snapshot audits). It does **not** conduct exploitation, denial-of-service, or brute-force attacks. Target authorization (`authorization_confirmed=true`) is enforced server-side before scanning.

---

## Live Application & Repository

| Resource | URL | Notes |
|---|---|---|
| **Web Application** | [https://sentriq-rouge.vercel.app](https://sentriq-rouge.vercel.app) | React + Vite SPA hosted on Vercel with `/api/*` same-origin proxy |
| **Backend API** | `https://sentriq.onrender.com` | FastAPI ASGI service (`GET /api/system/health`) |
| **Source Repository** | [https://github.com/Induvardhan116/Sentriq](https://github.com/Induvardhan116/Sentriq) | Full backend, frontend, automated tests, and documentation |

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)
![Vite](https://img.shields.io/badge/Vite-5.4-646CFF?logo=vite&logoColor=white)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0_Async-D71F00)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-asyncpg-4169E1?logo=postgresql&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-aiosqlite-003B57?logo=sqlite&logoColor=white)
![Argon2id](https://img.shields.io/badge/Password_Hashing-Argon2id-2E8B57)

---

## Product Preview

Explore the live interface at [https://sentriq-rouge.vercel.app](https://sentriq-rouge.vercel.app). Screenshots from verified workspace captures will be added here once committed to the repository.

---

## Platform Modules

### 1. Identity & Access Management
Provides secure user authentication, multi-device session control, and account recovery without blocking onboarding.
- **Capabilities:** Email/password registration and login, GitHub OAuth 2.0 single sign-on, password reset flows, active device session inspection/revocation, password updates that revoke other active sessions, per-IP login and registration flood rate limiting, and **optional** email verification (unverified accounts retain immediate access to permitted features without being marked verified artificially).
- **Security Controls:** Argon2id password hashing (`argon2-cffi`) with constant-time dummy verification, opaque 256-bit `HttpOnly; SameSite=Lax` session cookies stored as SHA-256 `token_hash` digests, `AUTH_SESSION_EPOCH` session invalidation boundaries, HMAC-SHA256 CSRF tokens with `Origin`/`Referer` checks, and single-use `OAuthState` validation.

### 2. Website Security Assessment
Automates non-destructive HTTP, TLS, header, cookie, and CORS assessments for authorized web targets.
- **Capabilities:** Target authorization enforcement, async background scan tracking (`queued`, `running`, `completed`, `failed`), fingerprint-based finding continuity across rescans, TLS/SSL and HTTPS checks, response header inspection (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Permissions-Policy`), redacted cookie flag auditing (`name=REDACTED`), CORS checks, and information-exposure probing.
- **Security Controls:** `SSRFSafeTransport` with pre-connect DNS resolution blocking loopback, RFC 1918 private subnets, link-local, NAT64 (`64:ff9b::`), and cloud metadata IPs across redirects.

### 3. Vulnerability Management
Centralizes security findings across targets for structured triage, remediation tracking, and auditability.
- **Capabilities:** Multi-criteria filtering, search, sorting, and pagination across `/api/findings`; severity and lifecycle status tracking (`open`, `in_progress`, `resolved`, `false_positive`, `accepted_risk`); mandatory rationale for `accepted_risk` and `false_positive` decisions; and chronological audit history.
- **Security Controls:** Optimistic Concurrency Control (`version` check raising `HTTP 409 Conflict` on race conditions), immutable `finding_status_events` triggers (`BEFORE UPDATE`/`BEFORE DELETE`), and `HTTP 409 Conflict` protection preventing project deletion when findings retain audit history.

### 4. Repository Security (SAST, SCA, Secret Detection)
Performs bounded, non-executing static analysis on submitted repository file payloads (`files_payload`).
- **Capabilities:** Regex/entropy secret detection with automatic masking (`AKIA****MPLE`), static pattern analysis for common OWASP Top 10 code weaknesses, dependency vulnerability checks across `package.json` and `requirements.txt` manifests, and repository finding triage.
- **Security Controls:** Strict text-only analysis inside file count and size limits without cloning, executing, or evaluating untrusted code, plus SSRF validation on repository clone URLs.

### 5. API Security Assessment
Analyzes API definitions statically against OWASP API Security Top 10 risks.
- **Capabilities:** OpenAPI 3.0 and Swagger 2.0 specification parsing (JSON natively; YAML when `PyYAML` is installed), automated endpoint inventory with authentication scheme mapping, detection of unauthenticated mutating routes, sensitive response field checks, plaintext transport alerts, and finding triage.
- **Security Controls:** Static specification parsing with strict tenant ownership isolation.

### 6. Cloud Security Posture Management
Evaluates cloud resource configuration snapshots against CIS benchmark rules for AWS, GCP, and Supabase.
- **Capabilities:** Audits submitted `config_data` snapshots covering storage buckets, IAM policies/MFA/key age, security group ingress (`22`, `3389`, `5432`, `3306`, `27017`), and Supabase RLS/SSL posture; masks role ARNs and credentials; supports finding triage with rationale.
- **Security Controls:** Strict payload validation (`HTTP 400` on missing, empty, or malformed `config_data`, with zero synthetic demo fallback).

### 7. Risk Intelligence & Analytics
Aggregates project, scan, and finding telemetry into posture scores and remediation metrics.
- **Capabilities:** Deterministic 0–100 posture scoring with critical-finding ceiling caps and letter grades (`A`–`F`), 6-domain security posture breakdowns (`https`, `headers`, `cookies`, `cors`, `exposure`, `configuration`), MTTR and finding exposure age KPIs, chronological posture trends, and risk-ranked project leaderboards.
- **Security Controls:** Tenant-scoped aggregation ensuring users only view risk metrics for owned or authorized projects.

### 8. Reporting & Compliance
Generates downloadable executive and technical security reports with zero external binary dependencies.
- **Capabilities:** Pure-Python PDF 1.4 compiler (`PurePDFDocument`, `SentriqPdfReportBuilder`) supporting 8 report types (`executive`, `project`, `vulnerability`, `risk`, `repo`, `api`, `cloud`, `compliance`), printable HTML executive report, UTF-8 CSV with BOM for Excel, and structured JSON posture bundles with `project_id` and date-range filters.
- **Security Controls:** HTML entity escaping across report templates and CSV formula-injection neutralization.

### 9. Automation & Integrations
Connects Sentriq assessments to external alerting pipelines, recurring schedules, and SIEM workflows.
- **Capabilities:** Outbound webhook delivery with test pings, recurring scan schedules (`daily`, `weekly`, `monthly`) plus immediate on-demand execution for `project` targets, and Common Event Format (CEF) SIEM event export.
- **Security Controls:** HTTPS-only webhook URLs validated against SSRF rules, `HMAC-SHA256` payload signatures (`X-Sentriq-Signature`), masked webhook secrets, and target ownership verification before schedule creation or execution.

### 10. Workspace Governance & RBAC
Supports multi-tenant team collaboration and administrative auditability.
- **Capabilities:** Multi-tenant organization workspaces, member invitations and role management (`owner`, `admin`, `analyst`, `auditor`), and immutable workspace governance audit logs.
- **Security Controls:** Server-side role enforcement, sole-owner protection preventing deletion or demotion of the last workspace owner, and database immutability triggers on `workspace_audit_logs`.

---

## System Architecture

```mermaid
flowchart TD
    Client["React 18 + TypeScript + Vite SPA"]

    subgraph Edge["Vercel Edge & Reverse Proxy"]
        VercelStatic["Static SPA Hosting (sentriq-rouge.vercel.app)"]
        VercelProxy["Same-Origin /api/:path* Rewrite + Security Headers"]
    end

    subgraph Backend["FastAPI Async Backend on Render"]
        API["FastAPI Modular Routers (/api/*)"]
        AuthZ["Auth, Session Epoch, Argon2id, CSRF, Rate Limit & Tenant Guardrails"]
        Engines["Assessment Engines: Web, Repo (SAST/SCA), API Spec, Cloud CSPM"]
        Domain["Domain Services: Analytics, Findings OCC, Workspaces, Integrations"]
        Reporting["Pure-Python PDF 1.4, HTML, BOM CSV & JSON Exporters"]
    end

    subgraph Data["Persistence Layer"]
        Postgres["Supabase PostgreSQL via asyncpg (Production)"]
        SQLite["SQLite via aiosqlite (Local Dev & Test Automation)"]
    end

    subgraph External["Optional External Services"]
        GitHub["GitHub OAuth 2.0 API"]
        Resend["Resend Transactional Email API"]
        Webhooks["Outbound Customer Webhooks (HMAC-SHA256)"]
    end

    Client -->|"HTTPS Browser Traffic"| VercelStatic
    VercelStatic -->|"Same-Origin /api/* Requests"| VercelProxy
    VercelProxy -->|"Proxied HTTPS"| API

    API --> AuthZ
    AuthZ --> Engines
    AuthZ --> Domain
    Domain --> Reporting

    Domain -->|"SQLAlchemy 2.0 Async"| Postgres
    Domain -->|"SQLAlchemy 2.0 Async"| SQLite
    Engines --> Domain

    AuthZ -->|"State & Token Exchange"| GitHub
    AuthZ -->|"Password Reset & Optional Verification"| Resend
    Domain -->|"SSRF-Safe Signed POST"| Webhooks
```

---

## Technology Stack

| Layer | Technologies | Repository Spec / Details |
|---|---|---|
| **Frontend** | React, TypeScript, Vite, Lucide React | `react ^18.3.1`, `typescript ^5.6.3`, `vite ^5.4.11`, `lucide-react ^0.460.0` |
| **Backend** | Python, FastAPI, Uvicorn, Pydantic v2 | Python `3.11+` (`3.15.2` verified locally), `fastapi>=0.110.0`, `uvicorn[standard]>=0.28.0`, `pydantic>=2.6.0` |
| **Security & Auth** | Argon2id, Cryptography, PyJWT, HTTPX | `argon2-cffi>=23.1.0`, `cryptography>=42.0.0`, `pyjwt>=2.8.0`, `httpx>=0.27.0` |
| **Database** | SQLAlchemy 2.0 Async, PostgreSQL, SQLite | `sqlalchemy[asyncio]>=2.0.28`, `asyncpg>=0.29.0`, `aiosqlite>=0.20.0`, `28` relational tables |
| **Testing** | Pytest, Node Native Test Runner | `pytest>=8.0.0`, `pytest-asyncio>=0.23.0`, Node `--experimental-strip-types --test` |
| **Deployment** | Vercel, Render, Supabase | `frontend/vercel.json` proxy rewrite, Render ASGI web service, Supabase PostgreSQL |

---

## Security Model

- **Authentication & Optional Verification:** Password accounts use Argon2id hashing (`memory_cost=65536`, `time_cost=3`, `parallelism=4`) and opaque 256-bit `HttpOnly; SameSite=Lax` cookies. Email verification is **optional**—unverified authenticated users can create projects, run scans, and access permitted account features, while session validation, `AUTH_SESSION_EPOCH`, CSRF checks, rate limits, and tenant ownership remain strictly enforced.
- **CSRF & Origin Protection:** State-changing endpoints validate matching `Origin`/`Referer` headers plus a session-bound `HMAC-SHA256` `X-CSRF-Token` header.
- **SSRF & Data Isolation:** Outbound probes and webhooks enforce HTTP/HTTPS only, DNS resolution before connection, private/loopback/metadata IP blocking, and tenant-scoped queries returning `404 Not Found` on cross-tenant access.
- **Audit Integrity:** Database triggers prevent `UPDATE` and `DELETE` on `finding_status_events` and `workspace_audit_logs`.

For detailed threat modeling, database schemas, API contracts, and system internals, see [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [API_DOCUMENTATION.md](API_DOCUMENTATION.md), and [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md).

---

## Local Setup & Environment (Windows PowerShell)

Backend configuration is loaded from `D:\Sentriq\.env` (via `backend/app/config.py`), and database tables + migrations run automatically on application startup.

### Backend (`backend/`)

```powershell
# 1. Navigate to the backend directory
cd D:\Sentriq\backend

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4. Copy the safe environment template to the repository root if needed
if (-not (Test-Path D:\Sentriq\.env)) { Copy-Item D:\Sentriq\.env.example D:\Sentriq\.env }

# 5. Start the FastAPI server on port 8000 (creates local SQLite DB & schema on boot)
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> **Note:** An existing root or backend `.venv` may already exist locally; never commit `.env`, `.env.*.local`, or `.db` files. Set `DATABASE_URL=sqlite+aiosqlite:///D:/Sentriq/backend/sentriq_dev.db` (or `./sentriq.db`) in `D:\Sentriq\.env` for isolated local SQLite development.

### Frontend (`frontend/`)

```powershell
# 1. Navigate to the frontend directory
cd D:\Sentriq\frontend

# 2. Install dependencies
npm install

# 3. Run unit tests and production build check
npm test
npm run build

# 4. Start Vite dev server on port 5173 (proxies /api/* to http://127.0.0.1:8000)
npm run dev
```

Frontend `.env` configuration is optional locally because `frontend/vite.config.ts` already proxies `/api` requests to `http://127.0.0.1:8000`. See [ENVIRONMENT_VARIABLES.md](ENVIRONMENT_VARIABLES.md) and `.env.example` for safe variable templates.

---

## Local Test & Verification Results

> **Scope Note:** The results below are **local verification results** executed against an isolated async SQLite test database (`sqlite+aiosqlite:///./test.db`) and local Node tooling. They are not independent live verification of production Supabase PostgreSQL runtime triggers, Resend delivery, GitHub OAuth, or Render environment state.

| Check | Command | Local Result |
|---|---|---|
| **Backend Test Suite** | `pytest -p no:cacheprovider -q --tb=short` (in `backend/`) | **253 passed, 0 failed, 0 skipped** (`24` test modules) |
| **Frontend Unit Tests** | `npm test` (in `frontend/`) | **117 passed across 23 suites** |
| **TypeScript Check** | `npx tsc --noEmit` (in `frontend/`) | **Passed** (`0` errors) |
| **Frontend Production Build** | `npm run build` (in `frontend/`) | **Passed** (`tsc && vite build`) |
| **Git Diff Check** | `git diff --check` | **Passed** (`0` whitespace errors) |

See [TESTING.md](TESTING.md) and [docs/reports/SENTRIQ_FINAL_QA_REPORT.md](docs/reports/SENTRIQ_FINAL_QA_REPORT.md) for full test breakdowns.

---

## Production Deployment Architecture

| Tier | Platform | Configuration Summary |
|---|---|---|
| **Frontend** | **Vercel** | Serves built static assets from `frontend/` and rewrites `/api/:path*` to `https://sentriq.onrender.com/api/:path*` with security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) via [`frontend/vercel.json`](frontend/vercel.json) |
| **Backend** | **Render** | Hosts the FastAPI ASGI service (`/api/*`, including public `GET /api/system/health`) |
| **Database** | **Supabase PostgreSQL** | Production async PostgreSQL persistence via `asyncpg` (`sqlite+aiosqlite` supported for local dev and testing) |
| **Auth Gate Policy** | **Render Env Vars** | In `backend/app/config.py`, `ENVIRONMENT=production` fails closed to `AUTH_ENABLED=false` unless `AUTH_ENABLED=true`, `PRODUCTION_AUTH_VERIFIED=true`, a high-entropy `SECRET_KEY`, and sanctioned HTTPS origins (`https://sentriq-rouge.vercel.app`) are set. Verify active authentication settings directly in the Render dashboard rather than assuming live state. |

See [DEPLOYMENT.md](DEPLOYMENT.md) and [docs/reports/SENTRIQ_DEPLOYMENT_READINESS.md](docs/reports/SENTRIQ_DEPLOYMENT_READINESS.md) for deployment checklists and production environment variable guidance.

---

## Project Structure & Documentation

```text
Sentriq/
├── backend/
│   ├── app/
│   │   ├── api/            # 13 FastAPI route modules + router.py
│   │   ├── database/       # Async SQLAlchemy engine & idempotent migrations
│   │   ├── models/         # 13 ORM modules defining 28 relational tables
│   │   ├── risk/           # Posture scoring engine & finding fingerprinting
│   │   ├── scanners/       # Web, Repo (SAST/SCA/Secrets), OpenAPI, Cloud CSPM scanners
│   │   ├── schemas/        # Pydantic v2 validation schemas
│   │   ├── security/       # Argon2id hasher, CSRF, sessions, rate limiter, dependencies
│   │   ├── services/       # Domain services & Pure-Python PDF 1.4 compiler
│   │   ├── config.py       # Settings & fail-closed production gates
│   │   └── main.py         # FastAPI application entrypoint
│   ├── tests/              # 24 pytest test modules + conftest.py
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   ├── src/                # React 18 UI views, AuthContext, typed API client, unit tests
│   ├── package.json
│   ├── vercel.json         # Production /api rewrite proxy & HTTP security headers
│   └── vite.config.ts      # Local /api dev proxy
└── docs/                   # Architecture notes and QA/security reports
```

- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, security layers, and PDF engine internals
- [SECURITY.md](SECURITY.md) — Threat model, SSRF rules, session lifecycle, and disclosure policy
- [API_DOCUMENTATION.md](API_DOCUMENTATION.md) — REST API endpoints and request/response contracts
- [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md) — Relational schema, indexes, and audit immutability triggers
- [DEPLOYMENT.md](DEPLOYMENT.md) — Vercel, Render, and Supabase deployment runbook
- [ENVIRONMENT_VARIABLES.md](ENVIRONMENT_VARIABLES.md) — Backend and frontend environment variable specification
- [TESTING.md](TESTING.md) — Automated test suites and regression workflows
- [PROJECT_STATUS.md](PROJECT_STATUS.md) · [CHANGELOG.md](CHANGELOG.md) · [ROADMAP.md](ROADMAP.md)

---

## Known Limitations & Future Improvements

- **PostgreSQL Runtime Verification Pending:** Backend automated tests (`253/253`) run against isolated SQLite (`test.db`); PostgreSQL-specific triggers and `asyncpg` migrations require execution against a non-production PostgreSQL instance.
- **Cloud Security Audit Scope:** Audits evaluate submitted `config_data` snapshots (`HTTP 400` on missing, empty, or malformed payloads); live cloud provider API polling is not yet implemented.
- **Repository Scanning Scope:** Analyzes submitted `files_payload` payloads in text-only mode; automated remote `git clone` for private GitHub repositories is not yet implemented.
- **OpenAPI YAML Optional Dependency:** JSON OpenAPI/Swagger specifications parse natively; YAML parsing requires optional `PyYAML` (not currently pinned in `backend/requirements.txt`).
- **Schedule & SIEM Scope:** Automated schedule triggers execute scans for `project` targets only, and CEF SIEM export currently reads web `Finding` records.
- **Screenshots & License:** Repository UI screenshot captures and a root `LICENSE` file have not yet been added.

**Planned Improvements:** Staging PostgreSQL CI validation, pinned `PyYAML` support, GitHub OAuth `repo`-scoped cloning, live read-only cloud provider SDK connectors, multi-domain SIEM/schedule coverage, and a durable background worker queue.

---

## Contributing, License & Contact

1. Fork the repository, create a feature branch, and add regression tests for any security or behavioral change.
2. Run `pytest -p no:cacheprovider -q --tb=short` (in `backend/`), `npm test` & `npm run build` (in `frontend/`), and `git diff --check` before opening a pull request.
3. Never commit `.env` files, secrets, tokens, or `.db` artifacts.

- **License:** No `LICENSE` file is currently present in the repository root; confirm licensing terms with the repository owner before external redistribution.
- **Repository:** [https://github.com/Induvardhan116/Sentriq](https://github.com/Induvardhan116/Sentriq)
- **Live Demo:** [https://sentriq-rouge.vercel.app](https://sentriq-rouge.vercel.app)
- **Security Contact:** `security@sentriq.io`
