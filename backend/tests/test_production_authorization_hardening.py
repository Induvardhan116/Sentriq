import uuid
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.config import Settings, get_settings
from app.database.session import AsyncSessionLocal
from app.models.user import User, UserSession
from app.security.hasher import hash_password
from app.security.session import generate_session_token, hash_session_token, revoke_active_sessions_atomically
from app.security.csrf import generate_session_csrf_token

pytestmark = pytest.mark.asyncio


async def _create_test_user_and_session(
    email: str = "hardened_user@sentriq.io",
    is_active: bool = True,
    is_verified: bool = True,
    expired: bool = False,
    revoked: bool = False,
    created_at_dt: datetime = None,
):
    """Helper to populate a test user and session with customizable state."""
    now = datetime.now(timezone.utc)
    created = created_at_dt or now
    expires = now - timedelta(hours=1) if expired else now + timedelta(days=7)
    revoked_at = now - timedelta(minutes=5) if revoked else None

    async with AsyncSessionLocal() as session:
        user = User(
            id=str(uuid.uuid4()),
            email=email.strip().lower(),
            hashed_password=hash_password("HardenedPass123!"),
            full_name=f"User {email}",
            is_active=is_active,
            is_verified=is_verified,
            is_superuser=False,
            created_at=created,
            updated_at=created,
        )
        session.add(user)
        await session.flush()

        raw_token = generate_session_token()
        token_hash = hash_session_token(raw_token)
        csrf = generate_session_csrf_token(token_hash, "test-secret-key-entropy-32-bytes-long")

        user_session = UserSession(
            id=str(uuid.uuid4()),
            user_id=user.id,
            token_hash=token_hash,
            ip_address="127.0.0.1",
            user_agent="Sentriq-Hardening-Test",
            created_at=created,
            updated_at=created,
            expires_at=expires,
            revoked_at=revoked_at,
        )
        session.add(user_session)
        await session.commit()

        return {
            "user": user,
            "session": user_session,
            "token": raw_token,
            "csrf": csrf,
            "cookies": {"sentriq_session": raw_token},
            "headers": {"Origin": "https://sentriq-rouge.vercel.app", "X-CSRF-Token": csrf},
        }


async def test_production_auth_disabled_rejects_protected_api_access(async_client: AsyncClient):
    """In production with AUTH_ENABLED=False, all protected resource endpoints must reject unauthenticated requests with HTTP 401."""
    prod_disabled_settings = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=False,
        PRODUCTION_AUTH_VERIFIED=False,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    with patch("app.config.get_settings", return_value=prod_disabled_settings), \
         patch("app.security.deps.settings", prod_disabled_settings), \
         patch("app.api.projects.settings", prod_disabled_settings):

        # 1. Projects
        res = await async_client.get("/api/projects")
        assert res.status_code == 401
        assert "disabled in production" in res.json()["detail"].lower() or "authentication required" in res.json()["detail"].lower()

        res_post = await async_client.post(
            "/api/projects",
            json={"name": "Attacker Target", "target_url": "https://attacker.com", "authorization_confirmed": True},
        )
        assert res_post.status_code == 401

        # 2. Findings
        res = await async_client.get("/api/findings")
        assert res.status_code == 401

        # 3. Reports
        res = await async_client.get("/api/reports/summary")
        assert res.status_code == 401

        # 4. Workspaces
        res = await async_client.get("/api/workspaces")
        assert res.status_code == 401

        # 5. Analytics
        res = await async_client.get("/api/analytics/risk-summary")
        assert res.status_code == 401

        # 6. Repositories
        res = await async_client.get("/api/repositories")
        assert res.status_code == 401

        # 7. API Security Specs
        res = await async_client.get("/api/api-security/specs")
        assert res.status_code == 401

        # 8. Cloud Security Accounts
        res = await async_client.get("/api/cloud-security/accounts")
        assert res.status_code == 401

        # 9. Settings Profile
        res = await async_client.get("/api/settings/profile")
        assert res.status_code == 401

        # 10. Integrations Webhooks
        res = await async_client.get("/api/integrations/webhooks")
        assert res.status_code == 401


async def test_production_auth_enabled_rejects_missing_cookies(async_client: AsyncClient):
    """In production with AUTH_ENABLED=True, requests without session cookies must receive HTTP 401."""
    prod_enabled_settings = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        SECRET_KEY="test-secret-key-entropy-32-bytes-long",
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    with patch("app.security.deps.settings", prod_enabled_settings), \
         patch("app.api.projects.settings", prod_enabled_settings), \
         patch("app.services.finding_service.settings", prod_enabled_settings):

        res = await async_client.get("/api/projects")
        assert res.status_code == 401
        assert "no valid session cookie found" in res.json()["detail"].lower()


async def test_invalid_sessions_rejected(async_client: AsyncClient):
    """A malformed, non-existent, or forged session token must be rejected with HTTP 401."""
    fake_token = "forged_session_token_12345678901234567890"
    res = await async_client.get("/api/projects", cookies={"sentriq_session": fake_token})
    assert res.status_code == 401
    assert "invalid, expired, or revoked" in res.json()["detail"].lower() or "authentication required" in res.json()["detail"].lower()


async def test_expired_sessions_rejected(async_client: AsyncClient):
    """An expired session must be rejected with HTTP 401."""
    tenant = await _create_test_user_and_session(email="expired_user@sentriq.io", expired=True)
    res = await async_client.get("/api/projects", cookies=tenant["cookies"])
    assert res.status_code == 401
    assert "expired" in res.json()["detail"].lower()


async def test_revoked_sessions_rejected(async_client: AsyncClient):
    """A revoked session must be rejected with HTTP 401."""
    tenant = await _create_test_user_and_session(email="revoked_user@sentriq.io", revoked=True)
    res = await async_client.get("/api/projects", cookies=tenant["cookies"])
    assert res.status_code == 401
    assert "revoked" in res.json()["detail"].lower()


async def test_development_mode_works_only_in_development_env(async_client: AsyncClient):
    """Development mode bypass must work ONLY in development and fail closed in production."""
    dev_settings = Settings(ENVIRONMENT="development", AUTH_ENABLED=False)
    prod_settings = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=False,
        PRODUCTION_AUTH_VERIFIED=False,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    # 1. In Development -> Unauthenticated request succeeds with HTTP 200
    with patch("app.security.deps.settings", dev_settings), \
         patch("app.api.projects.settings", dev_settings):
        dev_res = await async_client.get("/api/projects")
        assert dev_res.status_code == 200

    # 2. In Production -> Exactly identical unauthenticated request is rejected with HTTP 401
    with patch("app.security.deps.settings", prod_settings), \
         patch("app.api.projects.settings", prod_settings):
        prod_res = await async_client.get("/api/projects")
        assert prod_res.status_code == 401
        assert "disabled in production" in prod_res.json()["detail"].lower() or "authentication required" in prod_res.json()["detail"].lower()


async def test_public_health_endpoints_remain_accessible(async_client: AsyncClient):
    """System health check must remain publicly accessible (HTTP 200) regardless of auth state."""
    prod_disabled = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=False,
        PRODUCTION_AUTH_VERIFIED=False,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )
    prod_enabled = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        SECRET_KEY="test-secret-key-entropy-32-bytes-long",
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    with patch("app.security.deps.settings", prod_disabled):
        res1 = await async_client.get("/api/system/health")
        assert res1.status_code == 200
        assert res1.json()["status"] == "healthy"

    with patch("app.security.deps.settings", prod_enabled):
        res2 = await async_client.get("/api/system/health")
        assert res2.status_code == 200
        assert res2.json()["status"] == "healthy"


async def test_sessions_created_before_rollback_cannot_become_valid_after_reactivation(async_client: AsyncClient):
    """Sessions created during a test window must be invalidated by activation epochs and atomic revocation."""
    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
    tenant = await _create_test_user_and_session(email="pre_rollback@sentriq.io", created_at_dt=t0)

    # 1. Reactivation with AUTH_SESSION_EPOCH set to a timestamp after session creation
    epoch_timestamp = t0 + timedelta(minutes=2)
    reactivated_settings = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        SECRET_KEY="test-secret-key-entropy-32-bytes-long",
        AUTH_SESSION_EPOCH=epoch_timestamp.timestamp(),
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    with patch("app.security.deps.settings", reactivated_settings), \
         patch("app.api.projects.settings", reactivated_settings):
        res = await async_client.get("/api/projects", cookies=tenant["cookies"])
        assert res.status_code == 401
        assert "invalid, expired, or revoked" in res.json()["detail"].lower()

    # 2. Atomic SQL revocation helper immediately revokes active sessions in DB
    async with AsyncSessionLocal() as session:
        revoked_count = await revoke_active_sessions_atomically(session)
        assert revoked_count >= 1

    # Verify session is marked revoked in database
    async with AsyncSessionLocal() as session:
        sess_check = (await session.execute(
            select(UserSession).where(UserSession.id == tenant["session"].id)
        )).scalar_one()
        assert sess_check.revoked_at is not None
        assert sess_check.is_active is False

    # 3. Even with epoch unset, revoked session is permanently rejected
    no_epoch_settings = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        SECRET_KEY="test-secret-key-entropy-32-bytes-long",
        AUTH_SESSION_EPOCH=None,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )
    with patch("app.security.deps.settings", no_epoch_settings), \
         patch("app.api.projects.settings", no_epoch_settings):
        res_after = await async_client.get("/api/projects", cookies=tenant["cookies"])
        assert res_after.status_code == 401
        assert "revoked" in res_after.json()["detail"].lower()


async def test_csrf_cannot_be_bypassed_through_development_mode_fallback(async_client: AsyncClient):
    """Mutating state in production requires valid session and strictly enforced CSRF token."""
    prod_enabled = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
        SECRET_KEY="test-secret-key-entropy-32-bytes-long",
    )

    tenant = await _create_test_user_and_session(email="csrf_target@sentriq.io")

    with patch("app.security.deps.settings", prod_enabled), \
         patch("app.api.projects.settings", prod_enabled):

        # 1. Valid cookie but missing CSRF header -> 403 Forbidden
        res_missing_csrf = await async_client.post(
            "/api/projects",
            json={"name": "CSRF Project", "target_url": "https://csrf.example.com", "authorization_confirmed": True},
            cookies=tenant["cookies"],
            headers={"Origin": "https://sentriq-rouge.vercel.app"},
        )
        assert res_missing_csrf.status_code == 403
        assert "csrf" in res_missing_csrf.json()["detail"].lower()

        # 2. Valid cookie with forged/invalid CSRF header -> 403 Forbidden
        res_bad_csrf = await async_client.post(
            "/api/projects",
            json={"name": "CSRF Project", "target_url": "https://csrf.example.com", "authorization_confirmed": True},
            cookies=tenant["cookies"],
            headers={"Origin": "https://sentriq-rouge.vercel.app", "X-CSRF-Token": "tampered_csrf_token_12345"},
        )
        assert res_bad_csrf.status_code == 403

        # 3. Missing cookie entirely -> 401 Unauthorized (never falls back to dev mode)
        res_no_cookie = await async_client.post(
            "/api/projects",
            json={"name": "CSRF Project", "target_url": "https://csrf.example.com", "authorization_confirmed": True},
            headers={"Origin": "https://sentriq-rouge.vercel.app"},
        )
        assert res_no_cookie.status_code == 401

        # 4. Missing BOTH Origin and Referer with valid cookie + CSRF token -> 403 Forbidden
        res_no_origin = await async_client.post(
            "/api/projects",
            json={"name": "No Origin Project", "target_url": "https://csrf.example.com", "authorization_confirmed": True},
            cookies=tenant["cookies"],
            headers={"X-CSRF-Token": tenant["csrf"]},
        )
        assert res_no_origin.status_code == 403
        assert "origin or referer" in res_no_origin.json()["detail"].lower()


async def test_malformed_auth_session_epoch_raises_validation_error():
    """Malformed AUTH_SESSION_EPOCH values must fail fast at Settings instantiation."""
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="production", AUTH_SESSION_EPOCH="not-a-valid-epoch")

    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="production", AUTH_SESSION_EPOCH=-10)


async def test_production_rejects_weak_secret_key_and_forces_debug_false():
    """Production mode forces DEBUG=False and refuses AUTH_ENABLED=True with weak or default SECRET_KEY."""
    s = Settings(
        ENVIRONMENT="production",
        DEBUG=True,
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )
    assert s.DEBUG is False
    assert s.AUTH_ENABLED is False


async def test_active_sessions_listing_filters_pre_epoch_sessions():
    """SettingsService.list_active_sessions must exclude sessions created prior to AUTH_SESSION_EPOCH."""
    from app.services.settings_service import SettingsService

    t_old = datetime.now(timezone.utc) - timedelta(minutes=20)
    t_epoch = t_old + timedelta(minutes=5)
    old_tenant = await _create_test_user_and_session(email="epoch_filter@sentriq.io", created_at_dt=t_old)

    # Create a newer session for the same user after epoch
    new_token = generate_session_token()
    new_hash = hash_session_token(new_token)
    async with AsyncSessionLocal() as session:
        new_sess = UserSession(
            id=str(uuid.uuid4()),
            user_id=old_tenant["user"].id,
            token_hash=new_hash,
            ip_address="127.0.0.1",
            user_agent="New-Device",
            created_at=t_epoch + timedelta(minutes=2),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        )
        session.add(new_sess)
        await session.commit()

        epoch_settings = Settings(
            ENVIRONMENT="production",
            AUTH_ENABLED=True,
            PRODUCTION_AUTH_VERIFIED=True,
            SECRET_KEY="test-secret-key-entropy-32-bytes-long",
            AUTH_SESSION_EPOCH=t_epoch.timestamp(),
            CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
            FRONTEND_URL="https://sentriq-rouge.vercel.app",
        )
        with patch("app.services.settings_service.get_settings", return_value=epoch_settings):
            listed = await SettingsService.list_active_sessions(
                db=session, user=old_tenant["user"], current_token_hash=new_hash
            )
        listed_ids = [item.id for item in listed]
        assert new_sess.id in listed_ids
        assert old_tenant["session"].id not in listed_ids


async def test_service_layer_fail_closed_when_user_is_none_in_production():
    """Direct service calls with user=None in production must raise HTTP 401 rather than leaking data."""
    from fastapi import HTTPException
    from app.services.repo_service import RepoService
    from app.services.api_security_service import ApiSecurityService
    from app.services.cloud_security_service import CloudSecurityService
    from app.services.integration_service import IntegrationService

    prod_settings = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=False,
        PRODUCTION_AUTH_VERIFIED=False,
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    async with AsyncSessionLocal() as session:
        with patch("app.services.repo_service.get_settings", return_value=prod_settings), \
             patch("app.services.api_security_service.get_settings", return_value=prod_settings), \
             patch("app.services.cloud_security_service.get_settings", return_value=prod_settings), \
             patch("app.services.integration_service.get_settings", return_value=prod_settings):
            for coro in (
                RepoService.list_repositories(session, None),
                ApiSecurityService.list_specs(session, None),
                CloudSecurityService.list_accounts(session, None),
                IntegrationService.list_webhooks(session, None),
                IntegrationService.list_schedules(session, None),
            ):
                with pytest.raises(HTTPException) as exc:
                    await coro
                assert exc.value.status_code == 401


async def test_github_oauth_callback_enforces_epoch_and_lockout(async_client: AsyncClient):
    """GitHub OAuth callback must ignore pre-epoch prior cookies and reject locked OAuth accounts."""
    from unittest.mock import AsyncMock, MagicMock
    from app.models.user import OAuthAccount
    from app.security.oauth import generate_oauth_state, save_oauth_state

    t_old = datetime.now(timezone.utc) - timedelta(minutes=15)
    epoch_dt = t_old + timedelta(minutes=5)
    tenant = await _create_test_user_and_session(email="oauth_locked@sentriq.io", created_at_dt=t_old)

    prod_secret = "test-prod-oauth-secret-key-entropy-32-bytes"
    prod_epoch = Settings(
        ENVIRONMENT="production",
        AUTH_ENABLED=True,
        PRODUCTION_AUTH_VERIFIED=True,
        SECRET_KEY=prod_secret,
        AUTH_SESSION_EPOCH=epoch_dt.timestamp(),
        GITHUB_CLIENT_ID="cid",
        GITHUB_CLIENT_SECRET="csec",
        CORS_ORIGINS=["https://sentriq-rouge.vercel.app"],
        FRONTEND_URL="https://sentriq-rouge.vercel.app",
    )

    async with AsyncSessionLocal() as session:
        u = await session.get(User, tenant["user"].id)
        u.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
        session.add(
            OAuthAccount(
                id=str(uuid.uuid4()),
                user_id=u.id,
                provider="github",
                provider_account_id="gh-locked-999",
                provider_username="locked_dev",
                provider_email="oauth_locked@sentriq.io",
            )
        )
        state = generate_oauth_state(prod_secret, redirect_path="/overview")
        await save_oauth_state(session, state=state, redirect_path="/overview", max_age_seconds=600)
        await session.commit()

    mock_token_resp = MagicMock(status_code=200)
    mock_token_resp.json.return_value = {"access_token": "gho_test_token"}
    mock_user_resp = MagicMock(status_code=200)
    mock_user_resp.json.return_value = {"id": "gh-locked-999", "login": "locked_dev", "name": "Locked User"}
    mock_emails_resp = MagicMock(status_code=200)
    mock_emails_resp.json.return_value = [{"email": "oauth_locked@sentriq.io", "verified": True, "primary": True}]

    mock_gh_client = MagicMock()
    mock_gh_client.__aenter__ = AsyncMock(return_value=mock_gh_client)
    mock_gh_client.__aexit__ = AsyncMock(return_value=False)
    mock_gh_client.post = AsyncMock(return_value=mock_token_resp)
    mock_gh_client.get = AsyncMock(side_effect=[mock_user_resp, mock_emails_resp])

    with patch("app.api.auth.settings", prod_epoch), \
         patch("app.api.auth.httpx.AsyncClient", return_value=mock_gh_client):
        resp = await async_client.get(
            f"/api/auth/github/callback?code=abc&state={state}",
            cookies={
                "sentriq_oauth_state": state,
                get_settings().SESSION_COOKIE_NAME: tenant["token"],
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert "error=account_locked" in resp.headers.get("location", "")


async def test_validator_nat64_unwrapping_blocks_embedded_private_ipv4_allows_public():
    """RFC 6052 64:ff9b::/96 NAT64 must block embedded private IPv4 and allow embedded public IPv4."""
    from app.scanners.web.validator import is_private_or_reserved_ip

    # Embedded private/loopback/metadata IPv4 in NAT64 must be blocked
    assert is_private_or_reserved_ip("64:ff9b::127.0.0.1") is True
    assert is_private_or_reserved_ip("64:ff9b::7f00:0001") is True
    assert is_private_or_reserved_ip("64:ff9b::169.254.169.254") is True
    assert is_private_or_reserved_ip("64:ff9b::10.0.0.1") is True
    # Embedded genuine public IPv4 (65.2.117.88 / 8.8.8.8) on DNS64 allowed
    assert is_private_or_reserved_ip("64:ff9b::4102:7558") is False
    assert is_private_or_reserved_ip("64:ff9b::8.8.8.8") is False
