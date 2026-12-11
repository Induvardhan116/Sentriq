import pytest
import uuid
from datetime import datetime, timezone, timedelta
from httpx import AsyncClient

from app.config import get_settings
from app.models.user import User, UserSession
from app.models.project import Project
from app.models.scan import Scan
from app.models.finding import Finding
from app.database.session import AsyncSessionLocal
from app.security.hasher import hash_password
from app.security.session import generate_session_token, hash_session_token
from app.security.csrf import generate_session_csrf_token

settings = get_settings()


async def create_test_tenant(email: str, is_superuser: bool = False):
    """Helper to create an authenticated tenant user and session."""
    async with AsyncSessionLocal() as session:
        user = User(
            id=str(uuid.uuid4()),
            email=email.strip().lower(),
            hashed_password=hash_password("ReportPass123!"),
            full_name=f"User {email}",
            is_active=True,
            is_verified=True,
            is_superuser=is_superuser,
        )
        session.add(user)
        await session.flush()

        raw_session_token = generate_session_token()
        token_hash = hash_session_token(raw_session_token)
        csrf_token = generate_session_csrf_token(token_hash, settings.SECRET_KEY)

        user_session = UserSession(
            user_id=user.id,
            token_hash=token_hash,
            ip_address="127.0.0.1",
            user_agent="Sentriq-Report-Test",
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
            revoked_at=None,
        )
        session.add(user_session)
        await session.commit()

        return {
            "id": user.id,
            "email": email,
            "token": raw_session_token,
            "csrf": csrf_token,
            "headers": {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token},
            "cookies": {settings.SESSION_COOKIE_NAME: raw_session_token},
        }


@pytest.mark.asyncio
async def test_executive_report_html_and_summary(async_client: AsyncClient):
    """Should generate executive HTML report and JSON summary."""
    tenant = await create_test_tenant("executive_ciso@sentriq.io")

    # Seed a project
    async with AsyncSessionLocal() as session:
        proj = Project(
            id=str(uuid.uuid4()),
            owner_id=tenant["id"],
            name="Executive Portal",
            target_url="https://portal.sentriq.io",
            authorization_confirmed=True,
        )
        session.add(proj)
        await session.flush()

        scan = Scan(
            id=str(uuid.uuid4()),
            project_id=proj.id,
            target_url=proj.target_url,
            overall_score=85,
            status="completed",
        )
        session.add(scan)
        await session.flush()

        finding = Finding(
            id=str(uuid.uuid4()),
            scan_id=scan.id,
            title="Missing Content-Security-Policy",
            description="No CSP header was detected on HTTP response.",
            severity="medium",
            category="Headers",
            risk_score=40,
            status="open",
            remediation="Add strict CSP header",
        )
        session.add(finding)
        await session.commit()

    # 1. Summary
    sum_res = await async_client.get(
        "/api/reports/summary",
        cookies=tenant["cookies"],
    )
    assert sum_res.status_code == 200
    summary = sum_res.json()
    assert summary["assets"]["projects_count"] >= 1
    assert summary["findings_summary"]["open"] >= 1
    assert "posture" in summary

    # 2. Executive HTML
    exec_res = await async_client.get(
        "/api/reports/executive",
        cookies=tenant["cookies"],
    )
    assert exec_res.status_code == 200
    assert "text/html" in exec_res.headers["content-type"]
    assert "SENTRIQ" in exec_res.text
    assert "Executive Posture Scorecard" in exec_res.text
    assert "Missing Content-Security-Policy" in exec_res.text

    # 3. Downloadable PDF Export
    pdf_res = await async_client.get(
        "/api/reports/export/pdf?report_type=executive",
        cookies=tenant["cookies"],
    )
    assert pdf_res.status_code == 200
    assert "application/pdf" in pdf_res.headers["content-type"]
    assert 'attachment; filename="sentriq_executive_report.pdf"' in pdf_res.headers["content-disposition"]
    assert pdf_res.content.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_res.content


@pytest.mark.asyncio
async def test_export_csv_and_json_bundle(async_client: AsyncClient):
    """Should download UTF-8 CSV with BOM and JSON posture bundle."""
    tenant = await create_test_tenant("compliance_officer@sentriq.io")

    # 1. CSV Export
    csv_res = await async_client.get(
        "/api/reports/export/csv",
        cookies=tenant["cookies"],
    )
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    assert "attachment; filename=sentriq_findings_export.csv" in csv_res.headers["content-disposition"]
    # Check UTF-8 BOM
    assert csv_res.text.startswith("\ufeff")
    assert "Finding ID,Source Type,Asset Name" in csv_res.text

    # 2. JSON Export
    json_res = await async_client.get(
        "/api/reports/export/json",
        cookies=tenant["cookies"],
    )
    assert json_res.status_code == 200
    assert "application/json" in json_res.headers["content-type"]
    assert "attachment; filename=sentriq_posture_bundle.json" in json_res.headers["content-disposition"]
    bundle = json_res.json()
    assert "compliance_mappings" in bundle
    assert "owasp_top_10_web" in bundle["compliance_mappings"]


@pytest.mark.asyncio
async def test_report_tenant_isolation(async_client: AsyncClient):
    """Tenant A's report must never contain Tenant B's sensitive project or finding data."""
    tenant_a = await create_test_tenant("report_tenant_a@sentriq.io")
    tenant_b = await create_test_tenant("report_tenant_b@sentriq.io")

    async with AsyncSessionLocal() as session:
        proj_b = Project(
            id=str(uuid.uuid4()),
            owner_id=tenant_b["id"],
            name="Confidential Project B",
            target_url="https://secret-b.internal",
            authorization_confirmed=True,
        )
        session.add(proj_b)
        await session.flush()

        scan_b = Scan(
            id=str(uuid.uuid4()),
            project_id=proj_b.id,
            target_url=proj_b.target_url,
            overall_score=50,
            status="completed",
        )
        session.add(scan_b)
        await session.flush()

        finding_b = Finding(
            id=str(uuid.uuid4()),
            scan_id=scan_b.id,
            title="Tenant B Secret Exposure",
            description="Private secret token discovered in source.",
            severity="critical",
            category="Exposure",
            risk_score=95,
            status="open",
        )
        session.add(finding_b)
        await session.commit()

    # Tenant A requests CSV export
    csv_a = await async_client.get(
        "/api/reports/export/csv",
        cookies=tenant_a["cookies"],
    )
    assert csv_a.status_code == 200
    assert "Confidential Project B" not in csv_a.text
    assert "Tenant B Secret Exposure" not in csv_a.text


@pytest.mark.asyncio
async def test_export_csv_formula_injection_sanitization(async_client: AsyncClient):
    """CSV export must neutralize all formula injection triggers (=, +, -, @, \\t, \\r)."""
    from app.services.report_service import sanitize_csv_cell, CSV_FORMULA_PREFIXES

    # 1. Direct unit verification of sanitize_csv_cell
    for prefix in CSV_FORMULA_PREFIXES:
        payload = f"{prefix}cmd|'/C calc'!A0"
        sanitized = sanitize_csv_cell(payload)
        assert sanitized.startswith("'"), f"Failed to sanitize prefix {repr(prefix)}"
        # Also test leading whitespace before trigger
        ws_payload = f"  {prefix}SUM(1,2)"
        ws_sanitized = sanitize_csv_cell(ws_payload)
        assert ws_sanitized.startswith("'"), f"Failed to sanitize whitespace + prefix {repr(prefix)}"

    # Invisible zero-width characters (U+200B, U+200C, U+200D, U+FEFF) before formula triggers
    for inv in ["\u200b", "\u200c", "\u200d", "\ufeff"]:
        for prefix in ["=", "+", "-", "@"]:
            inv_payload = f"{inv}{prefix}calc"
            assert sanitize_csv_cell(inv_payload).startswith("'"), f"Failed invisible prefix {repr(inv)} + {prefix}"
            ws_inv_payload = f"  {inv}  {prefix}calc"
            assert sanitize_csv_cell(ws_inv_payload).startswith("'"), f"Failed ws + invisible {repr(inv)} + {prefix}"

    # Legitimate values should remain untouched
    assert sanitize_csv_cell("Legitimate Project Name") == "Legitimate Project Name"
    assert sanitize_csv_cell(42) == 42
    assert sanitize_csv_cell(None) == ""
    assert sanitize_csv_cell("\u200bLegitimate Safe Value") == "\u200bLegitimate Safe Value"

    # 2. Integration / API test with injected database records
    tenant = await create_test_tenant("formula_test@sentriq.io")
    async with AsyncSessionLocal() as session:
        proj = Project(
            id=str(uuid.uuid4()),
            owner_id=tenant["id"],
            name="=HYPERLINK(\"http://evil.com\",\"Click\")",
            target_url="https://portal.sentriq.io",
            authorization_confirmed=True,
        )
        session.add(proj)
        await session.flush()

        scan = Scan(
            id=str(uuid.uuid4()),
            project_id=proj.id,
            target_url=proj.target_url,
            overall_score=75,
            status="completed",
        )
        session.add(scan)
        await session.flush()

        # Findings with formula prefixes in title, category, remediation, etc.
        f1 = Finding(
            id=str(uuid.uuid4()),
            scan_id=scan.id,
            title="+cmd|' /C calc'!A0",
            description="Formula injection in title",
            severity="high",
            category="@DDE_Formula",
            risk_score=80,
            status="open",
            remediation="-2+5+cmd|' /C notepad'!A0",
        )
        f2 = Finding(
            id=str(uuid.uuid4()),
            scan_id=scan.id,
            title="\t=1+1",
            description="Tab prefix formula",
            severity="medium",
            category="Headers",
            risk_score=50,
            status="open",
            remediation="Standard safe remediation",
        )
        f3 = Finding(
            id=str(uuid.uuid4()),
            scan_id=scan.id,
            title="\u200b=1+1",
            description="Zero-width space formula injection",
            severity="low",
            category="\u200c@InvisCategory",
            risk_score=30,
            status="open",
            remediation="\ufeff-cmd|' /C calc'!A0",
        )
        session.add_all([f1, f2, f3])
        await session.commit()

    csv_res = await async_client.get(
        "/api/reports/export/csv",
        cookies=tenant["cookies"],
    )
    assert csv_res.status_code == 200
    csv_text = csv_res.text

    # Verify formula prefixes are prepended with single-quote (')
    assert "'=HYPERLINK" in csv_text
    assert "'+cmd|' /C calc'!A0" in csv_text
    assert "'@DDE_Formula" in csv_text
    assert "'-2+5+cmd" in csv_text
    assert "'\t=1+1" in csv_text

    # Verify zero-width character formula injections are neutralized
    assert "'\u200b=1+1" in csv_text
    assert "'\u200c@InvisCategory" in csv_text
    assert "'\ufeff-cmd" in csv_text

    # Verify standard safe text is not mangled
    assert "Standard safe remediation" in csv_text


@pytest.mark.asyncio
async def test_reports_include_repository_findings_and_filters(async_client: AsyncClient):
    """Reports must join RepoFinding via RepoScan safely, support project/date filters, and escape HTML."""
    from app.models.repository import Repository, RepoScan, RepoFinding

    tenant = await create_test_tenant("repo_report_user@sentriq.io")
    old_dt = datetime.now(timezone.utc) - timedelta(days=20)
    recent_dt = datetime.now(timezone.utc) - timedelta(days=1)

    async with AsyncSessionLocal() as session:
        proj = Project(
            id=str(uuid.uuid4()),
            owner_id=tenant["id"],
            name="XSS <script>alert(1)</script> Portal",
            target_url="https://example.com/",
            authorization_confirmed=True,
        )
        session.add(proj)
        await session.flush()

        scan = Scan(
            id=str(uuid.uuid4()),
            project_id=proj.id,
            target_url=proj.target_url,
            overall_score=75,
            status="completed",
        )
        session.add(scan)
        await session.flush()

        session.add(
            Finding(
                id=str(uuid.uuid4()),
                scan_id=scan.id,
                title="Reflected <b>Finding</b>",
                description="Desc",
                severity="high",
                category="headers",
                risk_score=75,
                status="open",
                created_at=recent_dt,
            )
        )

        repo = Repository(
            id=str(uuid.uuid4()),
            owner_id=tenant["id"],
            name="Backend Service Repo",
            full_name="org/backend-service",
            clone_url="https://example.com/org/backend.git",
        )
        session.add(repo)
        await session.flush()

        repo_scan = RepoScan(
            id=str(uuid.uuid4()),
            repository_id=repo.id,
            branch="main",
            status="completed",
            posture_score=60,
        )
        session.add(repo_scan)
        await session.flush()

        session.add(
            RepoFinding(
                id=str(uuid.uuid4()),
                scan_id=repo_scan.id,
                scan_type="secret",
                title="Exposed AWS Credential",
                description="Hardcoded secret key",
                severity="critical",
                risk_score=95,
                file_path="config.py",
                rule_id="SEC-AWS-001",
                status="open",
                created_at=old_dt,
            )
        )
        await session.commit()

    # 1. Unfiltered summary includes BOTH project finding and repo finding (no AttributeError on RepoFinding.repo_id)
    sum_all = await async_client.get("/api/reports/summary", cookies=tenant["cookies"])
    assert sum_all.status_code == 200
    all_data = sum_all.json()
    assert all_data["assets"]["repos_count"] == 1
    assert all_data["findings_summary"]["total"] == 2
    titles = [f["title"] for f in all_data["findings"]]
    assert "Exposed AWS Credential" in titles
    assert "Reflected <b>Finding</b>" in titles

    # 2. Executive HTML escapes untrusted characters (XSS defense)
    exec_res = await async_client.get("/api/reports/executive", cookies=tenant["cookies"])
    assert exec_res.status_code == 200
    assert "<script>alert(1)</script>" not in exec_res.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in exec_res.text

    # 3. Date filter excludes 20-day-old repo finding
    date_from = (datetime.now(timezone.utc) - timedelta(days=5)).date().isoformat()
    sum_recent = await async_client.get(
        f"/api/reports/summary?date_from={date_from}",
        cookies=tenant["cookies"],
    )
    assert sum_recent.status_code == 200
    recent_titles = [f["title"] for f in sum_recent.json()["findings"]]
    assert recent_titles == ["Reflected <b>Finding</b>"]

    # 4. Project scope filter returns only matching web project findings
    sum_proj = await async_client.get(
        f"/api/reports/summary?project_id={proj.id}",
        cookies=tenant["cookies"],
    )
    assert sum_proj.status_code == 200
    assert sum_proj.json()["assets"]["projects_count"] == 1
    assert sum_proj.json()["assets"]["repos_count"] == 0
    assert len(sum_proj.json()["findings"]) == 1

    # 5. CSV & PDF export succeed with repo findings present
    csv_res = await async_client.get("/api/reports/export/csv", cookies=tenant["cookies"])
    assert csv_res.status_code == 200
    assert "Exposed AWS Credential" in csv_res.text

    pdf_res = await async_client.get("/api/reports/export/pdf?report_type=repo", cookies=tenant["cookies"])
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF-1.4")
