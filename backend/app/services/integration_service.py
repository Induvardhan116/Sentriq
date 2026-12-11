import asyncio
import hmac
import hashlib
import json
import logging
import secrets
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
import httpx
import httpcore

from app.config import get_settings
from app.models.integration import WebhookEndpoint, ScanSchedule
from app.models.user import User
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.repository import Repository
from app.models.cloud_security import CloudAccount
from app.schemas.integration import (
    WebhookCreate,
    WebhookResponse,
    WebhookTestResult,
    ScanScheduleCreate,
    ScanScheduleResponse,
    SiemLogItem,
)
from app.scanners.web.validator import validate_target_url
from app.scanners.web.client import SSRFSafeTransport

logger = logging.getLogger("sentriq.services.integrations")


def mask_secret(secret: str) -> str:
    """Mask secret token leaving only prefix and trailing 4 characters."""
    if not secret or len(secret) <= 8:
        return "whsec_****"
    return f"{secret[:6]}****{secret[-4:]}"


class IntegrationService:
    @staticmethod
    def _enforce_tenant_filter(stmt, owner_col, user: Optional[User]):
        """Enforce fail-closed tenant ownership filter on integration queries."""
        settings = get_settings()
        if settings.is_production or settings.AUTH_ENABLED:
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required. No valid session found.",
                )
            if not getattr(user, "is_superuser", False):
                stmt = stmt.where(owner_col == user.id)
            return stmt
        if user and not getattr(user, "is_superuser", False):
            stmt = stmt.where(owner_col == user.id)
        return stmt

    @classmethod
    async def create_webhook(
        cls, db: AsyncSession, payload: WebhookCreate, user: Optional[User]
    ) -> WebhookResponse:
        """Register a new outbound webhook with SSRF validation."""
        settings = get_settings()
        if (settings.is_production or settings.AUTH_ENABLED) and not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. No valid session found.",
            )
        # SSRF Security Validation
        is_valid, err_reason, normalized_url = validate_target_url(payload.target_url)
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Target webhook URL rejected by SSRF guardrail: {err_reason}",
            )

        user_id = user.id if user else None
        raw_secret = payload.secret_token or f"whsec_{secrets.token_hex(16)}"

        endpoint = WebhookEndpoint(
            id=str(uuid.uuid4()),
            user_id=user_id,
            name=payload.name.strip(),
            target_url=normalized_url,
            secret_token=raw_secret,
            event_types=payload.event_types.strip(),
            is_active=True,
        )

        db.add(endpoint)
        await db.commit()
        await db.refresh(endpoint)

        return WebhookResponse(
            id=endpoint.id,
            name=endpoint.name,
            target_url=endpoint.target_url,
            secret_token=mask_secret(endpoint.secret_token),
            event_types=endpoint.event_types,
            is_active=endpoint.is_active,
            last_dispatched_at=endpoint.last_dispatched_at,
            last_status_code=endpoint.last_status_code,
            created_at=endpoint.created_at,
            updated_at=endpoint.updated_at,
        )

    @classmethod
    async def list_webhooks(
        cls, db: AsyncSession, user: Optional[User]
    ) -> List[WebhookResponse]:
        """List webhooks for tenant with masked secrets."""
        stmt = select(WebhookEndpoint).order_by(WebhookEndpoint.created_at.desc())
        stmt = cls._enforce_tenant_filter(stmt, WebhookEndpoint.user_id, user)

        result = await db.execute(stmt)
        endpoints = result.scalars().all()

        return [
            WebhookResponse(
                id=ep.id,
                name=ep.name,
                target_url=ep.target_url,
                secret_token=mask_secret(ep.secret_token),
                event_types=ep.event_types,
                is_active=ep.is_active,
                last_dispatched_at=ep.last_dispatched_at,
                last_status_code=ep.last_status_code,
                created_at=ep.created_at,
                updated_at=ep.updated_at,
            )
            for ep in endpoints
        ]

    @classmethod
    async def delete_webhook(
        cls, db: AsyncSession, webhook_id: str, user: Optional[User]
    ) -> None:
        """Delete webhook endpoint ensuring tenant authorization."""
        stmt = select(WebhookEndpoint).where(WebhookEndpoint.id == webhook_id)
        stmt = cls._enforce_tenant_filter(stmt, WebhookEndpoint.user_id, user)

        result = await db.execute(stmt)
        ep = result.scalar_one_or_none()
        if not ep:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Webhook endpoint not found or access denied.",
            )

        await db.delete(ep)
        await db.commit()

    @classmethod
    async def test_webhook(
        cls, db: AsyncSession, webhook_id: str, user: Optional[User]
    ) -> WebhookTestResult:
        """Dispatch test notification with HMAC-SHA256 signature."""
        stmt = select(WebhookEndpoint).where(WebhookEndpoint.id == webhook_id)
        stmt = cls._enforce_tenant_filter(stmt, WebhookEndpoint.user_id, user)

        result = await db.execute(stmt)
        ep = result.scalar_one_or_none()
        if not ep:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Webhook endpoint not found or access denied.",
            )

        test_payload = {
            "event": "sentriq.test.ping",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "channel": ep.name,
            "security_summary": {
                "platform": "Sentriq ASPM",
                "status": "Operational",
                "message": "Webhook delivery verified successfully."
            }
        }
        body_bytes = json.dumps(test_payload).encode("utf-8")
        signature = hmac.new(ep.secret_token.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Sentriq-Webhook-Dispatcher/1.0",
            "X-Sentriq-Signature": f"sha256={signature}",
            "X-Sentriq-Event": "test.ping",
        }

        # SSRF Pre-validation on destination URL
        is_valid, err_reason, norm_url = validate_target_url(ep.target_url, allow_internal=False)
        if not is_valid or not norm_url:
            ep.last_dispatched_at = datetime.now(timezone.utc)
            ep.last_status_code = 400
            await db.commit()
            return WebhookTestResult(
                success=False,
                status_code=400,
                message=f"Webhook target blocked by SSRF protection: {err_reason or 'Prohibited destination'}",
                delivered_payload=test_payload,
            )

        success = False
        status_code = None
        message = ""

        transport = SSRFSafeTransport(allow_internal=False)
        current_url = norm_url
        redirect_count = 0
        max_redirects = 3

        try:
            async with httpx.AsyncClient(
                transport=transport,
                verify=True,
                follow_redirects=False,
                timeout=4.0,
            ) as client:
                while True:
                    res = await client.post(current_url, content=body_bytes, headers=headers)
                    if res.is_redirect and redirect_count < max_redirects:
                        location = res.headers.get("Location")
                        if not location:
                            break
                        candidate_url = str(res.url.join(location))
                        is_valid_redir, reason_redir, norm_candidate = validate_target_url(
                            candidate_url, allow_internal=False
                        )
                        if not is_valid_redir or not norm_candidate:
                            raise httpcore.ConnectError(
                                f"Redirect blocked by SSRF protection: {reason_redir or 'Prohibited destination'}"
                            )
                        current_url = norm_candidate
                        redirect_count += 1
                        if res.status_code in (301, 302, 303):
                            res = await client.get(current_url, headers={"User-Agent": headers["User-Agent"]})
                            status_code = res.status_code
                            success = res.is_success
                            message = f"Delivered with HTTP {status_code}"
                            break
                        continue
                    status_code = res.status_code
                    success = res.is_success
                    message = f"Delivered with HTTP {status_code}"
                    break
        except Exception as ex:
            logger.warning(f"Webhook test delivery failed to {ep.target_url}: {ex}")
            message = f"Delivery connection error: {str(ex)}"
            status_code = 502

        ep.last_dispatched_at = datetime.now(timezone.utc)
        ep.last_status_code = status_code
        await db.commit()

        return WebhookTestResult(
            success=success,
            status_code=status_code,
            message=message,
            delivered_payload=test_payload,
        )

    @classmethod
    async def create_schedule(
        cls, db: AsyncSession, payload: ScanScheduleCreate, user: Optional[User]
    ) -> ScanScheduleResponse:
        """Register a recurring automated scan schedule after verifying target ownership."""
        settings = get_settings()
        if (settings.is_production or settings.AUTH_ENABLED) and not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. No valid session found.",
            )

        target_type = payload.target_type.strip().lower()
        is_super = getattr(user, "is_superuser", False) if user else False

        # Verify target resource exists and belongs to caller (prevents cross-tenant schedule IDOR)
        if target_type == "project":
            t_stmt = select(Project).where(Project.id == payload.target_id)
            if (settings.is_production or settings.AUTH_ENABLED or user) and not is_super and user:
                t_stmt = t_stmt.where(Project.owner_id == user.id)
            target_obj = (await db.execute(t_stmt)).scalar_one_or_none()
        elif target_type == "repository":
            t_stmt = select(Repository).where(Repository.id == payload.target_id)
            if (settings.is_production or settings.AUTH_ENABLED or user) and not is_super and user:
                t_stmt = t_stmt.where(Repository.owner_id == user.id)
            target_obj = (await db.execute(t_stmt)).scalar_one_or_none()
        elif target_type == "cloud_account":
            t_stmt = select(CloudAccount).where(CloudAccount.id == payload.target_id)
            if (settings.is_production or settings.AUTH_ENABLED or user) and not is_super and user:
                t_stmt = t_stmt.where(CloudAccount.user_id == user.id)
            target_obj = (await db.execute(t_stmt)).scalar_one_or_none()
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported schedule target_type '{payload.target_type}'.",
            )

        if not target_obj:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target resource not found or access denied.",
            )

        user_id = user.id if user else None
        now = datetime.now(timezone.utc)

        delta = timedelta(days=1) if payload.frequency == "daily" else timedelta(days=7) if payload.frequency == "weekly" else timedelta(days=30)
        next_run = now + delta

        schedule = ScanSchedule(
            id=str(uuid.uuid4()),
            user_id=user_id,
            target_type=target_type,
            target_id=payload.target_id,
            target_name=payload.target_name.strip(),
            frequency=payload.frequency,
            is_active=True,
            last_run_at=None,
            next_run_at=next_run,
        )

        db.add(schedule)
        await db.commit()
        await db.refresh(schedule)

        return ScanScheduleResponse(
            id=schedule.id,
            target_type=schedule.target_type,
            target_id=schedule.target_id,
            target_name=schedule.target_name,
            frequency=schedule.frequency,
            is_active=schedule.is_active,
            last_run_at=schedule.last_run_at,
            next_run_at=schedule.next_run_at,
            created_at=schedule.created_at,
            updated_at=schedule.updated_at,
        )

    @classmethod
    async def list_schedules(
        cls, db: AsyncSession, user: Optional[User]
    ) -> List[ScanScheduleResponse]:
        """List active schedules for tenant."""
        stmt = select(ScanSchedule).order_by(ScanSchedule.created_at.desc())
        stmt = cls._enforce_tenant_filter(stmt, ScanSchedule.user_id, user)

        result = await db.execute(stmt)
        schedules = result.scalars().all()

        return [
            ScanScheduleResponse(
                id=s.id,
                target_type=s.target_type,
                target_id=s.target_id,
                target_name=s.target_name,
                frequency=s.frequency,
                is_active=s.is_active,
                last_run_at=s.last_run_at,
                next_run_at=s.next_run_at,
                created_at=s.created_at,
                updated_at=s.updated_at,
            )
            for s in schedules
        ]

    @classmethod
    async def delete_schedule(
        cls, db: AsyncSession, schedule_id: str, user: Optional[User]
    ) -> None:
        """Delete recurring schedule ensuring tenant isolation."""
        stmt = select(ScanSchedule).where(ScanSchedule.id == schedule_id)
        stmt = cls._enforce_tenant_filter(stmt, ScanSchedule.user_id, user)

        result = await db.execute(stmt)
        schedule = result.scalar_one_or_none()
        if not schedule:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan schedule not found or access denied.",
            )

        await db.delete(schedule)
        await db.commit()

    @classmethod
    async def execute_schedule(
        cls, db: AsyncSession, schedule_id: str, user: Optional[User]
    ) -> Dict[str, Any]:
        """Trigger immediate execution of a scheduled recurring scan and advance next_run_at."""
        stmt = select(ScanSchedule).where(ScanSchedule.id == schedule_id)
        stmt = cls._enforce_tenant_filter(stmt, ScanSchedule.user_id, user)

        result = await db.execute(stmt)
        schedule = result.scalar_one_or_none()
        if not schedule:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan schedule not found or access denied.",
            )

        now = datetime.now(timezone.utc)
        delta = timedelta(days=1) if schedule.frequency == "daily" else timedelta(days=7) if schedule.frequency == "weekly" else timedelta(days=30)
        schedule.last_run_at = now
        schedule.next_run_at = now + delta

        triggered_scan_id: Optional[str] = None
        triggered_scan_status: Optional[str] = None
        target_type = schedule.target_type.lower()

        if target_type == "project":
            is_super = getattr(user, "is_superuser", False) if user else False
            p_stmt = select(Project).where(Project.id == schedule.target_id)
            if user and not is_super:
                p_stmt = p_stmt.where(Project.owner_id == user.id)
            project = (await db.execute(p_stmt)).scalar_one_or_none()
            if not project:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Scheduled target project no longer exists or access is denied.",
                )
            if not project.authorization_confirmed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Scanning unauthorized project targets is prohibited.",
                )

            scan = Scan(
                project_id=project.id,
                target_url=project.target_url,
                status="queued",
            )
            db.add(scan)
            await db.commit()
            await db.refresh(scan)
            await db.refresh(schedule)
            triggered_scan_id = scan.id
            triggered_scan_status = scan.status

            from app.api.projects import run_scan_background
            asyncio.create_task(run_scan_background(scan.id, scan.target_url))
        else:
            await db.commit()
            await db.refresh(schedule)

        logger.info("Executed scheduled scan [%s] for %s target: %s", schedule.id, schedule.target_type, schedule.target_name)
        return {
            "message": (
                f"Queued {schedule.frequency} website assessment for {schedule.target_name}."
                if triggered_scan_id
                else f"Scheduled {schedule.frequency} checkpoint recorded for {schedule.target_name}."
            ),
            "schedule_id": schedule.id,
            "target_type": schedule.target_type,
            "target_id": schedule.target_id,
            "scan_id": triggered_scan_id,
            "scan_status": triggered_scan_status,
            "last_run_at": schedule.last_run_at.isoformat() if schedule.last_run_at else None,
            "next_run_at": schedule.next_run_at.isoformat() if schedule.next_run_at else None,
        }

    @classmethod
    async def generate_siem_events(
        cls, db: AsyncSession, user: Optional[User]
    ) -> List[SiemLogItem]:
        """Format vulnerability findings into Common Event Format (CEF) and JSON for SIEM tools."""
        settings = get_settings()
        if (settings.is_production or settings.AUTH_ENABLED) and not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. No valid session found.",
            )
        user_id = user.id if user else None
        is_super = getattr(user, "is_superuser", False) if user else False

        p_stmt = select(Project)
        if not is_super and user_id:
            p_stmt = p_stmt.where(Project.owner_id == user_id)
        p_res = await db.execute(p_stmt)
        projects = list(p_res.scalars().all())
        project_ids = [p.id for p in projects]

        events: List[SiemLogItem] = []
        if project_ids:
            s_stmt = select(Scan).where(Scan.project_id.in_(project_ids))
            s_res = await db.execute(s_stmt)
            scans = list(s_res.scalars().all())
            scan_ids = [s.id for s in scans]
            scan_to_proj = {s.id: s.project_id for s in scans}
            proj_to_name = {p.id: p.name for p in projects}

            if scan_ids:
                f_stmt = select(Finding).where(Finding.scan_id.in_(scan_ids)).order_by(Finding.created_at.desc()).limit(50)
                f_res = await db.execute(f_stmt)
                for f in f_res.scalars().all():
                    proj_id = scan_to_proj.get(f.scan_id)
                    asset_name = proj_to_name.get(proj_id, "Unknown Website")
                    sev_num = 10 if f.severity == "critical" else 7 if f.severity == "high" else 4 if f.severity == "medium" else 1

                    iso_time = f.created_at.isoformat() if f.created_at else datetime.now(timezone.utc).isoformat()
                    cef = f"CEF:0|Sentriq|ASPM|1.0|{f.category}|{f.title}|{sev_num}|src={asset_name} status={f.status} cs1={f.id} cs1Label=FindingID"

                    events.append(
                        SiemLogItem(
                            timestamp=iso_time,
                            event_id=f.id,
                            severity=f.severity.upper(),
                            source="Website Scanner",
                            asset=asset_name,
                            message=f.title,
                            cef_string=cef,
                        )
                    )

        return events
