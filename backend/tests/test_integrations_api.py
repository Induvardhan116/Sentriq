import pytest
import uuid
from datetime import datetime, timezone, timedelta
from httpx import AsyncClient

from app.config import get_settings
from app.models.user import User, UserSession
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
            hashed_password=hash_password("IntegrationPass123!"),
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
            user_agent="Sentriq-Integration-Test",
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
async def test_webhook_creation_and_ssrf_protection(async_client: AsyncClient):
    """Should enforce SSRF protection on target webhook URL and mask secret token."""
    tenant = await create_test_tenant("webhook_admin@sentriq.io")

    # 1. Attempt SSRF URL (localhost / 127.0.0.1)
    ssrf_payload = {
        "name": "Malicious Webhook",
        "target_url": "http://127.0.0.1:8080/internal-admin",
        "event_types": "scan.completed"
    }
    ssrf_res = await async_client.post(
        "/api/integrations/webhooks",
        json=ssrf_payload,
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert ssrf_res.status_code == 400
    assert "SSRF" in ssrf_res.json()["detail"]

    # 2. Valid HTTPS Webhook
    valid_payload = {
        "name": "Corporate Slack Alerts",
        "target_url": "https://hooks.slack.com/services/T00/B00/XXXX",
        "event_types": "scan.completed,finding.critical",
        "secret_token": "whsec_supersecretkey12345"
    }
    valid_res = await async_client.post(
        "/api/integrations/webhooks",
        json=valid_payload,
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert valid_res.status_code == 201
    wh_data = valid_res.json()
    assert wh_data["name"] == "Corporate Slack Alerts"
    # Ensure secret is masked
    assert "whsec_****" in wh_data["secret_token"] or "****" in wh_data["secret_token"]
    assert "supersecretkey" not in wh_data["secret_token"]


@pytest.mark.asyncio
async def test_scan_schedule_management(async_client: AsyncClient):
    """Should register automated recurring scan schedules for owned projects."""
    from app.models.project import Project

    tenant = await create_test_tenant("schedule_user@sentriq.io")

    target_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        proj = Project(
            id=target_id,
            owner_id=tenant["id"],
            name="Main Production Web App",
            target_url="https://example.com/",
            authorization_confirmed=True,
        )
        session.add(proj)
        await session.commit()

    payload = {
        "target_type": "project",
        "target_id": target_id,
        "target_name": "Main Production Web App",
        "frequency": "weekly"
    }

    create_res = await async_client.post(
        "/api/integrations/schedules",
        json=payload,
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert create_res.status_code == 201
    schedule = create_res.json()
    assert schedule["target_name"] == "Main Production Web App"
    assert schedule["frequency"] == "weekly"
    assert schedule["next_run_at"] is not None
    schedule_id = schedule["id"]

    # List schedules
    list_res = await async_client.get(
        "/api/integrations/schedules",
        cookies=tenant["cookies"],
    )
    assert list_res.status_code == 200
    schedules = list_res.json()
    assert any(s["id"] == schedule_id for s in schedules)

    # Execute schedule on demand (mocking scanner HTTP call cleanly)
    from unittest.mock import patch, AsyncMock
    from app.models.scan import Scan
    from sqlalchemy import select
    mock_scan_res = {
        "success": True,
        "target_url": "https://example.com/",
        "overall_score": 90,
        "score_grade": "Excellent",
        "findings": [],
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0},
        "error": None,
    }
    with patch("app.scanners.web.scanner.WebsiteScanner.scan", new_callable=AsyncMock, return_value=mock_scan_res):
        run_res = await async_client.post(
            f"/api/integrations/schedules/{schedule_id}/run",
            headers=tenant["headers"],
            cookies=tenant["cookies"],
        )
        import asyncio
        await asyncio.sleep(0.1)

    assert run_res.status_code == 200
    run_data = run_res.json()
    assert run_data["schedule_id"] == schedule_id
    assert run_data["scan_id"] is not None
    assert run_data["last_run_at"] is not None
    assert run_data["next_run_at"] is not None
    async with AsyncSessionLocal() as session:
        created_scan = (await session.execute(select(Scan).where(Scan.id == run_data["scan_id"]))).scalar_one_or_none()
        assert created_scan is not None
        assert created_scan.project_id == target_id

    # Delete schedule
    del_res = await async_client.delete(
        f"/api/integrations/schedules/{schedule_id}",
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert del_res.status_code == 204


@pytest.mark.asyncio
async def test_schedule_creation_enforces_target_ownership(async_client: AsyncClient):
    """Tenant A must NOT be allowed to schedule scans against Tenant B's targets (IDOR defense)."""
    from app.models.project import Project

    tenant_a = await create_test_tenant("sched_owner_a@sentriq.io")
    tenant_b = await create_test_tenant("sched_owner_b@sentriq.io")

    proj_b_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        session.add(
            Project(
                id=proj_b_id,
                owner_id=tenant_b["id"],
                name="Tenant B Private Site",
                target_url="https://example.com/",
                authorization_confirmed=True,
            )
        )
        await session.commit()

    # Cross-tenant target rejected with 404
    idor_res = await async_client.post(
        "/api/integrations/schedules",
        json={
            "target_type": "project",
            "target_id": proj_b_id,
            "target_name": "Unauthorized Schedule",
            "frequency": "daily",
        },
        headers=tenant_a["headers"],
        cookies=tenant_a["cookies"],
    )
    assert idor_res.status_code == 404


@pytest.mark.asyncio
async def test_siem_event_generation_cef(async_client: AsyncClient):
    """Should return empty list with zero findings, and emit real CEF events when findings exist."""
    from app.models.project import Project
    from app.models.scan import Scan
    from app.models.finding import Finding

    tenant = await create_test_tenant("siem_officer@sentriq.io")

    # 1. Empty state: zero synthetic placeholder logs
    empty_res = await async_client.get(
        "/api/integrations/siem/events",
        cookies=tenant["cookies"],
    )
    assert empty_res.status_code == 200
    assert empty_res.json() == []

    # 2. Real finding generates authentic CEF log item
    async with AsyncSessionLocal() as session:
        p = Project(
            id=str(uuid.uuid4()),
            owner_id=tenant["id"],
            name="SIEM Perimeter",
            target_url="https://example.com/",
            authorization_confirmed=True,
        )
        session.add(p)
        await session.flush()
        s = Scan(id=str(uuid.uuid4()), project_id=p.id, target_url=p.target_url, status="completed")
        session.add(s)
        await session.flush()
        session.add(
            Finding(
                id=str(uuid.uuid4()),
                scan_id=s.id,
                title="Missing HSTS Header",
                description="HSTS absent",
                severity="high",
                category="headers",
                risk_score=75,
                status="open",
            )
        )
        await session.commit()

    res = await async_client.get(
        "/api/integrations/siem/events",
        cookies=tenant["cookies"],
    )
    assert res.status_code == 200
    events = res.json()
    assert len(events) == 1
    first_event = events[0]
    assert "CEF:0|Sentriq|ASPM|1.0|" in first_event["cef_string"]
    assert "Missing HSTS Header" in first_event["cef_string"]
    assert first_event["severity"] == "HIGH"
    assert "timestamp" in first_event


@pytest.mark.asyncio
async def test_webhook_dispatch_ssrf_and_dns_rebinding(async_client: AsyncClient):
    """Test webhook dispatch SSRF enforcement against localhost, metadata IPs, redirects, and DNS rebinding."""
    from app.models.integration import WebhookEndpoint
    from unittest.mock import AsyncMock, patch, MagicMock
    import socket
    import httpx

    tenant = await create_test_tenant("webhook_tester@sentriq.io")

    # 1. Localhost and private IPs are blocked at pre-validation
    async with AsyncSessionLocal() as session:
        wh_local = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=tenant["id"],
            name="Localhost Webhook",
            target_url="http://127.0.0.1:8080/hook",
            secret_token="whsec_1234567890123456",
            event_types="scan.completed",
            is_active=True,
        )
        wh_meta = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=tenant["id"],
            name="Metadata Webhook",
            target_url="http://169.254.169.254/latest/meta-data/",
            secret_token="whsec_1234567890123456",
            event_types="scan.completed",
            is_active=True,
        )
        wh_priv = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=tenant["id"],
            name="Private Network Webhook",
            target_url="http://10.0.0.1/hook",
            secret_token="whsec_1234567890123456",
            event_types="scan.completed",
            is_active=True,
        )
        session.add_all([wh_local, wh_meta, wh_priv])
        await session.commit()

    # Test Localhost
    res_local = await async_client.post(
        f"/api/integrations/webhooks/{wh_local.id}/test",
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert res_local.status_code == 200
    data_local = res_local.json()
    assert data_local["success"] is False
    assert data_local["status_code"] == 400
    assert "SSRF" in data_local["message"]

    # Test Metadata IP
    res_meta = await async_client.post(
        f"/api/integrations/webhooks/{wh_meta.id}/test",
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert res_meta.status_code == 200
    data_meta = res_meta.json()
    assert data_meta["success"] is False
    assert data_meta["status_code"] == 400
    assert "SSRF" in data_meta["message"]

    # Test Private Network IP
    res_priv = await async_client.post(
        f"/api/integrations/webhooks/{wh_priv.id}/test",
        headers=tenant["headers"],
        cookies=tenant["cookies"],
    )
    assert res_priv.status_code == 200
    data_priv = res_priv.json()
    assert data_priv["success"] is False
    assert data_priv["status_code"] == 400

    # 2. DNS Rebinding: passes pre-validation, rebinds to 127.0.0.1 at socket connect
    async with AsyncSessionLocal() as session:
        wh_rebind = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=tenant["id"],
            name="DNS Rebind Webhook",
            target_url="https://rebind.wh.example/hook",
            secret_token="whsec_1234567890123456",
            event_types="scan.completed",
            is_active=True,
        )
        session.add(wh_rebind)
        await session.commit()

    orig_dns = socket.getaddrinfo
    count = 0

    def mock_rebind_dns(host, port, *args, **kwargs):
        nonlocal count
        count += 1
        if host == "rebind.wh.example":
            if count == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            else:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return orig_dns(host, port, *args, **kwargs)

    socket.getaddrinfo = mock_rebind_dns
    try:
        res_rebind = await async_client.post(
            f"/api/integrations/webhooks/{wh_rebind.id}/test",
            headers=tenant["headers"],
            cookies=tenant["cookies"],
        )
        assert res_rebind.status_code == 200
        data_rebind = res_rebind.json()
        assert data_rebind["success"] is False
        assert data_rebind["status_code"] == 502
        assert "SSRF blocked" in data_rebind["message"]
    finally:
        socket.getaddrinfo = orig_dns

    # 3. Legitimate Public Webhook Delivery (mocked 200 OK)
    async with AsyncSessionLocal() as session:
        wh_valid = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=tenant["id"],
            name="Production Slack Webhook",
            target_url="https://hooks.slack.com/services/valid/endpoint",
            secret_token="whsec_1234567890123456",
            event_types="scan.completed",
            is_active=True,
        )
        session.add(wh_valid)
        await session.commit()

    with patch("app.scanners.web.client.SSRFSafeTransport.handle_async_request") as mock_handle:
        mock_handle.return_value = httpx.Response(200, json={"ok": True})
        res_valid = await async_client.post(
            f"/api/integrations/webhooks/{wh_valid.id}/test",
            headers=tenant["headers"],
            cookies=tenant["cookies"],
        )
        assert res_valid.status_code == 200
        data_valid = res_valid.json()
        assert data_valid["success"] is True
        assert data_valid["status_code"] == 200
        assert "Delivered with HTTP 200" in data_valid["message"]

    # 4. Redirect SSRF Protection: public webhook redirects to private metadata IP
    async with AsyncSessionLocal() as session:
        wh_redir = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=tenant["id"],
            name="Redirecting Webhook",
            target_url="https://public.webhook.example/hook",
            secret_token="whsec_1234567890123456",
            event_types="scan.completed",
            is_active=True,
        )
        session.add(wh_redir)
        await session.commit()

    with patch("app.scanners.web.client.SSRFSafeTransport.handle_async_request") as mock_handle:
        # Return HTTP 302 redirecting to private cloud metadata
        mock_handle.return_value = httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )
        res_redir = await async_client.post(
            f"/api/integrations/webhooks/{wh_redir.id}/test",
            headers=tenant["headers"],
            cookies=tenant["cookies"],
        )
        assert res_redir.status_code == 200
        data_redir = res_redir.json()
        assert data_redir["success"] is False
        assert data_redir["status_code"] == 502
        assert "Redirect blocked by SSRF" in data_redir["message"]
