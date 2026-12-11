import uuid
from datetime import datetime, timezone
import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.models.user import User, UserSession
from app.models.project import Project
from app.models.scan import Scan
from app.models.finding import Finding
from app.database.session import AsyncSessionLocal
from app.services.email_service import test_outbox
from app.config import get_settings

settings = get_settings()


@pytest.fixture(autouse=True)
def clean_outbox():
    """Ensure test outbox is cleared before each test."""
    test_outbox.clear()
    yield
    test_outbox.clear()


# =====================================================================
# 1. Optional Verification: Immediate Access for Unverified Authenticated Users
# =====================================================================

@pytest.mark.asyncio
async def test_unverified_user_can_create_project(async_client: AsyncClient):
    """Unverified authenticated users remain is_verified=False and are permitted to create projects."""
    email = f"unverified_proj_{uuid.uuid4().hex[:8]}@sentriq.io"
    reg_resp = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "SecurePassword123!", "full_name": "Unverified Tester"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg_resp.status_code == 201
    assert reg_resp.json()["is_verified"] is False
    csrf_token = reg_resp.json()["csrf_token"]
    cookie = reg_resp.cookies.get(settings.SESSION_COOKIE_NAME)

    # Create project directly as an unverified authenticated user
    create_resp = await async_client.post(
        "/api/projects",
        json={
            "name": "Permitted Unverified Project",
            "target_url": "https://permitted.example.com",
            "authorization_confirmed": True,
        },
        cookies={settings.SESSION_COOKIE_NAME: cookie},
        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token},
    )
    assert create_resp.status_code == 201
    assert create_resp.json()["name"] == "Permitted Unverified Project"


@pytest.mark.asyncio
async def test_unverified_user_can_launch_scan(async_client: AsyncClient):
    """Unverified authenticated users can launch authorized scans on their owned projects."""
    email = f"unverified_scan_{uuid.uuid4().hex[:8]}@sentriq.io"
    reg_resp = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "SecurePassword123!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg_resp.status_code == 201
    assert reg_resp.json()["is_verified"] is False
    user_id = reg_resp.json()["id"]
    csrf_token = reg_resp.json()["csrf_token"]
    cookie = reg_resp.cookies.get(settings.SESSION_COOKIE_NAME)

    # Insert a project owned by this user directly in DB
    proj_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        proj = Project(
            id=proj_id,
            name="Existing Target",
            target_url="https://existing.example.com",
            authorization_confirmed=True,
            owner_id=user_id,
        )
        session.add(proj)
        await session.commit()

    # Trigger scan while unverified -> 202 Accepted
    scan_resp = await async_client.post(
        f"/api/projects/{proj_id}/scans",
        cookies={settings.SESSION_COOKIE_NAME: cookie},
        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token},
    )
    assert scan_resp.status_code == 202


@pytest.mark.asyncio
async def test_unverified_user_can_access_investigation_features(async_client: AsyncClient):
    """Unverified authenticated users can update findings, view history, update/delete projects, while auth & CSRF stay enforced."""
    email = f"unverified_inv_{uuid.uuid4().hex[:8]}@sentriq.io"
    reg_resp = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "SecurePassword123!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg_resp.status_code == 201
    assert reg_resp.json()["is_verified"] is False
    user_id = reg_resp.json()["id"]
    csrf_token = reg_resp.json()["csrf_token"]
    cookie = reg_resp.cookies.get(settings.SESSION_COOKIE_NAME)
    headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token}
    cookies = {settings.SESSION_COOKIE_NAME: cookie}

    # Setup project, scan, and finding in DB
    proj_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    finding_id = str(uuid.uuid4())

    async with AsyncSessionLocal() as session:
        proj = Project(
            id=proj_id,
            name="Investigation Target",
            target_url="https://target.example.com",
            authorization_confirmed=True,
            owner_id=user_id,
        )
        session.add(proj)
        scan = Scan(
            id=scan_id,
            project_id=proj_id,
            target_url="https://target.example.com",
            status="completed",
            started_at=datetime.now(timezone.utc),
        )
        session.add(scan)
        finding = Finding(
            id=finding_id,
            scan_id=scan_id,
            title="Investigation Vulnerability",
            description="Detail",
            category="Security Headers",
            severity="high",
            confidence=0.9,
            risk_score=75,
            status="open",
            fingerprint="fp-inv-001",
        )
        session.add(finding)
        await session.commit()

    # 1. Updating finding status -> 200 OK
    patch_finding = await async_client.patch(
        f"/api/findings/{finding_id}",
        json={"status": "resolved", "justification": "Fixed in code"},
        cookies=cookies,
        headers=headers,
    )
    assert patch_finding.status_code == 200
    assert patch_finding.json()["status"] == "resolved"

    # 2. Viewing finding audit history -> 200 OK
    hist_resp = await async_client.get(
        f"/api/findings/{finding_id}/history",
        cookies=cookies,
    )
    assert hist_resp.status_code == 200
    assert len(hist_resp.json()) >= 1

    # 3. Updating project -> 200 OK
    update_proj = await async_client.patch(
        f"/api/projects/{proj_id}",
        json={"name": "Renamed Project"},
        cookies=cookies,
        headers=headers,
    )
    assert update_proj.status_code == 200
    assert update_proj.json()["name"] == "Renamed Project"

    # 4. Missing CSRF still strictly blocked -> 403
    no_csrf_patch = await async_client.patch(
        f"/api/projects/{proj_id}",
        json={"name": "Bypassed CSRF"},
        cookies=cookies,
        headers={"Origin": "http://localhost:5173"},
    )
    assert no_csrf_patch.status_code == 403

    # 5. Clean non-audited project deletion while unverified -> 200 OK
    clean_proj_resp = await async_client.post(
        "/api/projects",
        json={"name": "Deletable Unverified P", "target_url": "https://clean.example.com", "authorization_confirmed": True},
        cookies=cookies,
        headers=headers,
    )
    assert clean_proj_resp.status_code == 201
    delete_proj = await async_client.delete(
        f"/api/projects/{clean_proj_resp.json()['id']}",
        cookies=cookies,
        headers=headers,
    )
    assert delete_proj.status_code == 200


# =====================================================================
# 2. Optional Email Verification Workflow Preserved
# =====================================================================

@pytest.mark.asyncio
async def test_optional_email_verification_still_works(async_client: AsyncClient, monkeypatch):
    """Accounts have full access before verifying, and optional token confirmation still transitions is_verified=True."""
    import re
    from unittest.mock import patch

    cur = get_settings()
    monkeypatch.setattr(cur, "ENVIRONMENT", "production")
    monkeypatch.setattr(cur, "RESEND_API_KEY", "re_test_prod_key")
    captured_links: list[str] = []

    async def fake_deliver(to_email, subject, html_content, text_content, **kwargs):
        captured_links.append(text_content)
        return True

    email = f"activate_{uuid.uuid4().hex[:8]}@sentriq.io"
    with patch("app.services.email_service._deliver_via_resend", new=fake_deliver):
        reg_resp = await async_client.post(
            "/api/auth/register",
            json={"email": email, "password": "SecurePassword123!"},
            headers={"Origin": "http://localhost:5173"},
        )
    assert reg_resp.status_code == 201
    assert reg_resp.json()["is_verified"] is False
    csrf_token = reg_resp.json()["csrf_token"]
    cookie = reg_resp.cookies.get(settings.SESSION_COOKIE_NAME)
    headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token}
    cookies = {settings.SESSION_COOKIE_NAME: cookie}

    # Step 1: Unverified user ALREADY can create project & trigger scan
    allowed_resp = await async_client.post(
        "/api/projects",
        json={"name": "Immediate Alpha", "target_url": "https://alpha.com", "authorization_confirmed": True},
        cookies=cookies,
        headers=headers,
    )
    assert allowed_resp.status_code == 201
    proj_id = allowed_resp.json()["id"]

    scan_resp = await async_client.post(
        f"/api/projects/{proj_id}/scans",
        cookies=cookies,
        headers=headers,
    )
    assert scan_resp.status_code == 202

    # Step 2: Optional email verification still succeeds when confirmed with valid token
    assert len(captured_links) == 1
    m = re.search(r"verify-email\?token=([A-Za-z0-9_-]+)", captured_links[0])
    assert m is not None
    raw_token = m.group(1)

    confirm_resp = await async_client.post(
        "/api/auth/verify-email/confirm",
        json={"token": raw_token},
        headers=headers,
    )
    assert confirm_resp.status_code == 200
    assert "verified successfully" in confirm_resp.json()["message"]

    me_resp = await async_client.get("/api/auth/me", cookies=cookies)
    assert me_resp.status_code == 200
    assert me_resp.json()["is_verified"] is True


# =====================================================================
# 3. Existing User Preservation & Multi-Tenant Isolation
# =====================================================================

@pytest.mark.asyncio
async def test_existing_verified_users_remain_unaffected(async_client: AsyncClient):
    """Existing users migrated with is_verified=True retain complete normal access."""
    email = f"legacy_{uuid.uuid4().hex[:8]}@sentriq.io"
    # Register and manually simulate migrated legacy verified user
    reg_resp = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "LegacyPassword123!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg_resp.status_code == 201
    csrf_token = reg_resp.json()["csrf_token"]
    cookie = reg_resp.cookies.get(settings.SESSION_COOKIE_NAME)

    # Mark user verified directly in database (as done by database migration DEFAULT 1)
    async with AsyncSessionLocal() as session:
        await session.execute(update(User).where(User.email == email).values(is_verified=True))
        await session.commit()

    # Legacy verified user creates project without any restriction
    proj_resp = await async_client.post(
        "/api/projects",
        json={"name": "Legacy Project", "target_url": "https://legacy.com", "authorization_confirmed": True},
        cookies={settings.SESSION_COOKIE_NAME: cookie},
        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token},
    )
    assert proj_resp.status_code == 201


@pytest.mark.asyncio
async def test_multi_tenant_isolation_unverified_and_verified_cross_tenant_access_prevented(async_client: AsyncClient):
    """Verify tenant isolation: User A's data is never accessible or mutable by User B."""
    headers = {"Origin": "http://localhost:5173"}

    # User A (verified)
    email_a = f"tenant_a_{uuid.uuid4().hex[:8]}@sentriq.io"
    resp_a = await async_client.post(
        "/api/auth/register",
        json={"email": email_a, "password": "PasswordUserA123!"},
        headers=headers,
    )
    assert resp_a.status_code == 201
    cookie_a = resp_a.cookies.get(settings.SESSION_COOKIE_NAME)
    csrf_a = resp_a.json()["csrf_token"]
    async with AsyncSessionLocal() as session:
        await session.execute(update(User).where(User.email == email_a).values(is_verified=True))
        await session.commit()

    # User A creates project
    proj_a = await async_client.post(
        "/api/projects",
        json={"name": "Tenant A Project", "target_url": "https://tenanta.com", "authorization_confirmed": True},
        cookies={settings.SESSION_COOKIE_NAME: cookie_a},
        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_a},
    )
    assert proj_a.status_code == 201
    proj_a_id = proj_a.json()["id"]

    # User B (verified)
    email_b = f"tenant_b_{uuid.uuid4().hex[:8]}@sentriq.io"
    resp_b = await async_client.post(
        "/api/auth/register",
        json={"email": email_b, "password": "PasswordUserB123!"},
        headers=headers,
    )
    assert resp_b.status_code == 201
    cookie_b = resp_b.cookies.get(settings.SESSION_COOKIE_NAME)
    csrf_b = resp_b.json()["csrf_token"]
    async with AsyncSessionLocal() as session:
        await session.execute(update(User).where(User.email == email_b).values(is_verified=True))
        await session.commit()

    # User B attempts to view or update User A's project -> 404 Not Found (IDOR defense)
    get_cross = await async_client.get(
        f"/api/projects/{proj_a_id}",
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
    )
    assert get_cross.status_code == 404

    patch_cross = await async_client.patch(
        f"/api/projects/{proj_a_id}",
        json={"name": "Hijacked Name"},
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_b},
    )
    assert patch_cross.status_code == 404

    delete_cross = await async_client.delete(
        f"/api/projects/{proj_a_id}",
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
        headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_b},
    )
    assert delete_cross.status_code == 404


# =====================================================================
# 4. Matrix Regression: AUTH_ENABLED=True vs False & Authenticated vs Unauthenticated
# =====================================================================

@pytest.mark.asyncio
async def test_auth_enabled_true_unauthenticated_requests_strictly_blocked(async_client: AsyncClient):
    """When AUTH_ENABLED=True, all protected endpoints strictly reject unauthenticated requests with HTTP 401."""
    # Seed a project, scan, and finding directly in database
    proj_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    finding_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        p = Project(id=proj_id, name="Test P", target_url="https://test.com", authorization_confirmed=True)
        s = Scan(id=scan_id, project_id=proj_id, target_url="https://test.com", status="completed")
        f = Finding(id=finding_id, scan_id=scan_id, title="Test F", description="D", category="web", severity="high", status="open", version=1)
        session.add_all([p, s, f])
        await session.commit()

    # 1. Project creation -> 401
    r_create = await async_client.post("/api/projects", json={"name": "P", "target_url": "https://test.com", "authorization_confirmed": True})
    assert r_create.status_code == 401

    # 2. Scan triggering -> 401
    r_scan = await async_client.post(f"/api/projects/{proj_id}/scans")
    assert r_scan.status_code == 401

    # 3. Project update -> 401
    r_patch_p = await async_client.patch(f"/api/projects/{proj_id}", json={"name": "New Name"})
    assert r_patch_p.status_code == 401

    # 4. Project delete -> 401
    r_del_p = await async_client.delete(f"/api/projects/{proj_id}")
    assert r_del_p.status_code == 401

    # 5. Project claim -> 401
    r_claim = await async_client.post(f"/api/projects/{proj_id}/claim")
    assert r_claim.status_code == 401

    # 6. Finding status update -> 401
    r_patch_f = await async_client.patch(f"/api/findings/{finding_id}", json={"status": "resolved", "justification": "Fixed"})
    assert r_patch_f.status_code == 401

    # 7. Finding audit history -> 401
    r_hist = await async_client.get(f"/api/findings/{finding_id}/history")
    assert r_hist.status_code == 401


@pytest.mark.asyncio
async def test_auth_enabled_true_authenticated_unverified_requests_permitted_with_tenant_isolation(async_client: AsyncClient, monkeypatch):
    """When AUTH_ENABLED=True in production, unverified authenticated users can use permitted features while tenant isolation and auth remain enforced."""
    monkeypatch.setattr(get_settings(), "ENVIRONMENT", "production")
    email = f"unverified_matrix_{uuid.uuid4().hex[:8]}@sentriq.io"
    reg = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "Password123!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg.status_code == 201
    assert reg.json()["is_verified"] is False
    user_id = reg.json()["id"]
    csrf = reg.json()["csrf_token"]
    cookie = reg.cookies.get(settings.SESSION_COOKIE_NAME)
    headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf}
    cookies = {settings.SESSION_COOKIE_NAME: cookie}

    # Seed project, scan, and finding owned by this user, plus another tenant's project
    proj_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    finding_id = str(uuid.uuid4())
    other_proj_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        other_user = User(email=f"other_{uuid.uuid4().hex[:6]}@sentriq.io", is_active=True, is_verified=False)
        session.add(other_user)
        await session.flush()
        p = Project(id=proj_id, name="Unverified P", target_url="https://test.com", authorization_confirmed=True, owner_id=user_id)
        p_other = Project(id=other_proj_id, name="Other P", target_url="https://other.com", authorization_confirmed=True, owner_id=other_user.id)
        s = Scan(id=scan_id, project_id=proj_id, target_url="https://test.com", status="completed")
        f = Finding(id=finding_id, scan_id=scan_id, title="Test F", description="D", category="web", severity="high", status="open", version=1)
        session.add_all([p, p_other, s, f])
        await session.commit()

    # 1. Project creation -> 201
    r1 = await async_client.post("/api/projects", json={"name": "Permitted", "target_url": "https://test.com", "authorization_confirmed": True}, cookies=cookies, headers=headers)
    assert r1.status_code == 201

    # 2. Scan trigger -> 202
    r2 = await async_client.post(f"/api/projects/{proj_id}/scans", cookies=cookies, headers=headers)
    assert r2.status_code == 202

    # 3. Project update -> 200
    r3 = await async_client.patch(f"/api/projects/{proj_id}", json={"name": "New"}, cookies=cookies, headers=headers)
    assert r3.status_code == 200

    # 4. Finding status update -> 200
    r6 = await async_client.patch(f"/api/findings/{finding_id}", json={"status": "resolved", "justification": "Fixed"}, cookies=cookies, headers=headers)
    assert r6.status_code == 200

    # 5. Finding audit history -> 200
    r7 = await async_client.get(f"/api/findings/{finding_id}/history", cookies=cookies)
    assert r7.status_code == 200

    # 6. Cross-tenant isolation remains strictly enforced -> 404 Not Found
    cross_get = await async_client.get(f"/api/projects/{other_proj_id}", cookies=cookies)
    assert cross_get.status_code == 404

    # 7. Project delete on unverified clean project -> 200
    r4 = await async_client.delete(f"/api/projects/{r1.json()['id']}", cookies=cookies, headers=headers)
    assert r4.status_code == 200


@pytest.mark.asyncio
async def test_auth_enabled_false_authenticated_unverified_requests_permitted(async_client: AsyncClient, monkeypatch):
    """When AUTH_ENABLED=False in development, authenticated unverified users can use project and scan endpoints without 403 blockers."""
    from unittest.mock import patch
    from app.config import Settings

    email = f"unverified_dev_{uuid.uuid4().hex[:8]}@sentriq.io"
    reg = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "Password123!"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg.status_code == 201
    assert reg.json()["is_verified"] is False
    user_id = reg.json()["id"]
    csrf = reg.json()["csrf_token"]
    cookie = reg.cookies.get(settings.SESSION_COOKIE_NAME)
    cookies = {settings.SESSION_COOKIE_NAME: cookie}
    headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf}

    # Seed project, scan, finding
    proj_id = str(uuid.uuid4())
    scan_id = str(uuid.uuid4())
    finding_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        p = Project(id=proj_id, name="Dev Unverified P", target_url="https://test.com", authorization_confirmed=True, owner_id=user_id)
        s = Scan(id=scan_id, project_id=proj_id, target_url="https://test.com", status="completed")
        f = Finding(id=finding_id, scan_id=scan_id, title="Test F", description="D", category="web", severity="high", status="open", version=1)
        session.add_all([p, s, f])
        await session.commit()

    dev_settings = Settings(ENVIRONMENT="development", AUTH_ENABLED=False)
    with patch("app.security.deps.settings", dev_settings), \
         patch("app.api.projects.settings", dev_settings), \
         patch("app.services.finding_service.settings", dev_settings):

        r1 = await async_client.post("/api/projects", json={"name": "Dev Permitted", "target_url": "https://test.com", "authorization_confirmed": True}, cookies=cookies, headers=headers)
        assert r1.status_code == 201

        r2 = await async_client.post(f"/api/projects/{proj_id}/scans", cookies=cookies, headers=headers)
        assert r2.status_code == 202

        r3 = await async_client.patch(f"/api/projects/{proj_id}", json={"name": "New"}, cookies=cookies, headers=headers)
        assert r3.status_code == 200

        r6 = await async_client.patch(f"/api/findings/{finding_id}", json={"status": "resolved", "justification": "Fixed"}, cookies=cookies, headers=headers)
        assert r6.status_code == 200

        r7 = await async_client.get(f"/api/findings/{finding_id}/history", cookies=cookies)
        assert r7.status_code == 200

        r4 = await async_client.delete(f"/api/projects/{r1.json()['id']}", cookies=cookies, headers=headers)
        assert r4.status_code == 200


@pytest.mark.asyncio
async def test_auth_enabled_false_unauthenticated_dev_mode_behavior(async_client: AsyncClient):
    """When AUTH_ENABLED=False, unauthenticated requests exercise local development fallback."""
    from unittest.mock import patch
    from app.config import Settings

    dev_settings = Settings(ENVIRONMENT="development", AUTH_ENABLED=False)
    with patch("app.security.deps.settings", dev_settings), \
         patch("app.api.projects.settings", dev_settings), \
         patch("app.services.finding_service.settings", dev_settings):

        # 1. Unauthenticated project creation -> 201 Created (owner_id is None)
        create_resp = await async_client.post(
            "/api/projects",
            json={"name": "Unauth Dev Target", "target_url": "https://unauth-dev.example.com", "authorization_confirmed": True},
        )
        assert create_resp.status_code == 201
        proj_data = create_resp.json()
        assert proj_data["owner_id"] is None
        proj_id = proj_data["id"]

        # 2. Unauthenticated project update -> 200 OK
        patch_resp = await async_client.patch(
            f"/api/projects/{proj_id}",
            json={"name": "Renamed Unauth Target"},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["name"] == "Renamed Unauth Target"

        # 3. Unauthenticated scan trigger -> 202 Accepted
        scan_resp = await async_client.post(f"/api/projects/{proj_id}/scans")
        assert scan_resp.status_code == 202
        scan_id = scan_resp.json()["id"]

        # Seed a finding for the scan
        finding_id = str(uuid.uuid4())
        async with AsyncSessionLocal() as session:
            f = Finding(id=finding_id, scan_id=scan_id, title="Dev F", description="D", category="web", severity="medium", status="open", version=1)
            session.add(f)
            await session.commit()

        # 4. Unauthenticated finding status update -> 200 OK (audit event recorded with user_id=None)
        f_patch = await async_client.patch(
            f"/api/findings/{finding_id}",
            json={"status": "resolved", "justification": "Resolved in local dev"},
        )
        assert f_patch.status_code == 200

        # 5. Unauthenticated finding audit history -> 200 OK
        f_hist = await async_client.get(f"/api/findings/{finding_id}/history")
        assert f_hist.status_code == 200
        assert len(f_hist.json()) >= 1
        assert f_hist.json()[0]["user_id"] is None

        # 6. Unauthenticated project claim -> strictly 401 Unauthorized (claim requires a user identity)
        claim_resp = await async_client.post(f"/api/projects/{proj_id}/claim")
        assert claim_resp.status_code == 401

        # 7. Unauthenticated project delete on audited project -> 409 Conflict (audit trail preserved)
        del_audited_resp = await async_client.delete(f"/api/projects/{proj_id}")
        assert del_audited_resp.status_code == 409

        # 8. Unauthenticated project delete on project without audit history -> 200 OK
        clean_proj_resp = await async_client.post(
            "/api/projects",
            json={
                "name": "Dev Unauth Clean Delete",
                "target_url": "https://unauth-clean.example.com",
                "authorization_confirmed": True,
            },
        )
        assert clean_proj_resp.status_code == 201
        clean_proj_id = clean_proj_resp.json()["id"]
        del_resp = await async_client.delete(f"/api/projects/{clean_proj_id}")
        assert del_resp.status_code == 200


@pytest.mark.asyncio
async def test_unverified_registration_grants_immediate_access_without_weakening_auth_or_csrf(async_client: AsyncClient, monkeypatch):
    """Newly registered unverified accounts gain immediate project/workspace access without bypassing auth, password, or CSRF checks."""
    monkeypatch.setattr(get_settings(), "ENVIRONMENT", "development")
    email = f"dev_e2e_{uuid.uuid4().hex[:8]}@sentriq.io"

    reg = await async_client.post(
        "/api/auth/register",
        json={"email": email, "password": "DevPassword123!", "full_name": "Dev User"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert reg.status_code == 201
    reg_data = reg.json()
    assert reg_data["is_verified"] is False

    cookies = {settings.SESSION_COOKIE_NAME: reg.cookies.get(settings.SESSION_COOKIE_NAME)}
    headers = {"Origin": "http://localhost:5173", "X-CSRF-Token": reg_data["csrf_token"]}

    # Authenticated project creation works immediately without email verification
    proj = await async_client.post(
        "/api/projects",
        json={"name": "Immediate Unverified Project", "target_url": "https://immediate.example.com", "authorization_confirmed": True},
        cookies=cookies,
        headers=headers,
    )
    assert proj.status_code == 201

    # Workspace creation works immediately without email verification
    ws = await async_client.post(
        "/api/workspaces",
        json={"name": "Immediate Unverified Workspace"},
        cookies=cookies,
        headers=headers,
    )
    assert ws.status_code == 201

    # CSRF check still blocks state mutation when token is missing
    bad_csrf = await async_client.post(
        "/api/projects",
        json={"name": "Missing CSRF", "target_url": "https://immediate.example.com", "authorization_confirmed": True},
        cookies=cookies,
        headers={"Origin": "http://localhost:5173"},
    )
    assert bad_csrf.status_code == 403


