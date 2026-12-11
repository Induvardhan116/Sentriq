import logging
import uuid
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from fastapi import HTTPException, status
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.cloud_security import CloudAccount, CloudFinding
from app.models.user import User
from app.schemas.cloud_security import (
    CloudAccountCreate,
    CloudScanTrigger,
    CloudFindingStatusUpdate,
)
from app.scanners.cloud.cspm_analyzer import CspmAnalyzer, mask_cloud_credential

logger = logging.getLogger("sentriq.services.cloud_security")


class CloudSecurityService:
    @staticmethod
    def _enforce_tenant_filter(query, user: Optional[User]):
        """Enforce fail-closed tenant isolation on cloud account queries."""
        settings = get_settings()
        if settings.is_production or settings.AUTH_ENABLED:
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required. No valid session found.",
                )
            if not getattr(user, "is_superuser", False):
                return query.where(CloudAccount.user_id == user.id)
            return query
        if user is not None and not getattr(user, "is_superuser", False):
            return query.where(CloudAccount.user_id == user.id)
        return query

    @classmethod
    async def create_account(
        cls, db: AsyncSession, payload: CloudAccountCreate, user: Optional[User]
    ) -> CloudAccount:
        """Register a new cloud account with masked credentials."""
        settings = get_settings()
        if (settings.is_production or settings.AUTH_ENABLED) and not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. No valid session found.",
            )
        user_id = user.id if user else None
        masked_role = mask_cloud_credential(payload.role_arn_or_ref)

        account = CloudAccount(
            id=str(uuid.uuid4()),
            user_id=user_id,
            provider=payload.provider.lower(),
            name=payload.name.strip(),
            account_identifier=payload.account_identifier.strip(),
            role_arn_or_ref=masked_role,
            region=payload.region.strip(),
            is_active=True,
            posture_score=100,
            risk_score=0,
        )

        db.add(account)
        await db.commit()
        await db.refresh(account)
        return account

    @classmethod
    async def list_accounts(
        cls, db: AsyncSession, user: Optional[User]
    ) -> List[Dict[str, Any]]:
        """List cloud accounts belonging to the authenticated tenant."""
        stmt = select(CloudAccount).order_by(CloudAccount.created_at.desc())
        stmt = cls._enforce_tenant_filter(stmt, user)
        result = await db.execute(stmt)
        accounts = result.scalars().all()

        output = []
        for acc in accounts:
            open_findings = [f for f in acc.findings if f.status == "open"]
            data = {
                "id": acc.id,
                "provider": acc.provider,
                "name": acc.name,
                "account_identifier": acc.account_identifier,
                "role_arn_or_ref": acc.role_arn_or_ref,
                "region": acc.region,
                "is_active": acc.is_active,
                "posture_score": acc.posture_score,
                "risk_score": acc.risk_score,
                "findings_count": len(open_findings),
                "connection_status": "Awaiting Live Cloud Credentials",
                "audit_mode": "Infrastructure Config Audit" if acc.last_scanned_at else "Awaiting Configuration",
                "last_scanned_at": acc.last_scanned_at,
                "created_at": acc.created_at,
                "updated_at": acc.updated_at,
            }
            output.append(data)
        return output

    @classmethod
    async def get_account(
        cls, db: AsyncSession, account_id: str, user: Optional[User]
    ) -> CloudAccount:
        """Fetch single cloud account ensuring tenant authorization."""
        stmt = select(CloudAccount).where(CloudAccount.id == account_id)
        stmt = cls._enforce_tenant_filter(stmt, user)
        result = await db.execute(stmt)
        account = result.scalar_one_or_none()
        if not account:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found or access denied.",
            )
        return account

    @classmethod
    async def delete_account(
        cls, db: AsyncSession, account_id: str, user: Optional[User]
    ) -> None:
        """Delete cloud account and cascade delete findings."""
        account = await cls.get_account(db, account_id, user)
        await db.delete(account)
        await db.commit()

    _VALID_CONFIG_SECTIONS = {"buckets", "iam", "security_groups", "supabase"}

    @classmethod
    def _validate_config_data(cls, config_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Validate submitted cloud configuration snapshot; reject missing, empty, or malformed payloads."""
        if config_data is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cloud configuration data (config_data) is required to run an assessment.",
            )
        if not isinstance(config_data, dict) or len(config_data) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cloud configuration data (config_data) cannot be empty.",
            )

        unknown_keys = set(config_data.keys()) - cls._VALID_CONFIG_SECTIONS
        if unknown_keys:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported cloud configuration section(s): {', '.join(sorted(unknown_keys))}.",
            )

        if "buckets" in config_data:
            buckets = config_data["buckets"]
            if not isinstance(buckets, list) or not all(isinstance(b, dict) for b in buckets):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid 'buckets' configuration: expected a list of resource objects.",
                )

        if "security_groups" in config_data:
            sgs = config_data["security_groups"]
            if not isinstance(sgs, list) or not all(isinstance(sg, dict) for sg in sgs):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid 'security_groups' configuration: expected a list of security group objects.",
                )
            for sg in sgs:
                rules = sg.get("inbound_rules")
                if rules is not None and (
                    not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules)
                ):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Invalid 'security_groups.inbound_rules': expected a list of rule objects.",
                    )

        if "iam" in config_data:
            iam = config_data["iam"]
            if not isinstance(iam, dict):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid 'iam' configuration: expected an object.",
                )
            for list_key in ("policies", "access_keys"):
                items = iam.get(list_key)
                if items is not None and (
                    not isinstance(items, list) or not all(isinstance(item, dict) for item in items)
                ):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Invalid 'iam.{list_key}' configuration: expected a list of objects.",
                    )

        if "supabase" in config_data:
            sb = config_data["supabase"]
            if not isinstance(sb, dict):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid 'supabase' configuration: expected an object.",
                )
            tables = sb.get("tables")
            if tables is not None and (
                not isinstance(tables, list) or not all(isinstance(t, dict) for t in tables)
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid 'supabase.tables' configuration: expected a list of table objects.",
                )

        return config_data

    @classmethod
    async def scan_account(
        cls,
        db: AsyncSession,
        account_id: str,
        payload: CloudScanTrigger,
        user: Optional[User],
    ) -> CloudAccount:
        """Run CSPM audit on cloud account using explicitly submitted cloud configuration data."""
        account = await cls.get_account(db, account_id, user)
        config_data = cls._validate_config_data(payload.config_data)

        # Clear existing open findings to refresh scan results
        await db.execute(
            delete(CloudFinding).where(
                CloudFinding.account_id == account_id,
                CloudFinding.status == "open",
            )
        )

        detected_findings = CspmAnalyzer.audit_configuration(
            provider=account.provider,
            account_identifier=account.account_identifier,
            config_data=config_data,
        )

        # Insert new findings
        total_risk_penalty = 0
        for f in detected_findings:
            db_finding = CloudFinding(
                id=str(uuid.uuid4()),
                account_id=account.id,
                service=f["service"],
                resource_id=f["resource_id"],
                resource_type=f["resource_type"],
                benchmark_ref=f["benchmark_ref"],
                title=f["title"],
                description=f["description"],
                severity=f["severity"],
                confidence=f["confidence"],
                risk_score=f["risk_score"],
                remediation=f["remediation"],
                status="open",
            )
            db.add(db_finding)
            total_risk_penalty += f["risk_score"]

        # Calculate Posture Score
        calculated_posture = max(0, 100 - min(100, int(total_risk_penalty * 0.4)))
        account.posture_score = calculated_posture
        account.risk_score = 100 - calculated_posture
        account.last_scanned_at = datetime.now(timezone.utc)

        await db.commit()
        await db.refresh(account)
        return account

    @classmethod
    async def list_findings(
        cls,
        db: AsyncSession,
        account_id: str,
        service: Optional[str],
        severity: Optional[str],
        status_filter: Optional[str],
        user: Optional[User],
    ) -> List[CloudFinding]:
        """Fetch findings for cloud account with filters."""
        # Check tenant access
        await cls.get_account(db, account_id, user)

        stmt = select(CloudFinding).where(CloudFinding.account_id == account_id)
        if service:
            stmt = stmt.where(CloudFinding.service == service.lower())
        if severity:
            stmt = stmt.where(CloudFinding.severity == severity.lower())
        if status_filter:
            stmt = stmt.where(CloudFinding.status == status_filter.lower())

        stmt = stmt.order_by(CloudFinding.risk_score.desc())
        result = await db.execute(stmt)
        return list(result.scalars().all())

    @classmethod
    async def update_finding_status(
        cls,
        db: AsyncSession,
        finding_id: str,
        payload: CloudFindingStatusUpdate,
        user: Optional[User],
    ) -> CloudFinding:
        """Triage finding status with mandatory justification for accepted risk or false positive."""
        settings = get_settings()
        if (settings.is_production or settings.AUTH_ENABLED) and not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. No valid session found.",
            )
        stmt = (
            select(CloudFinding)
            .join(CloudAccount)
            .where(CloudFinding.id == finding_id)
        )
        if user and not getattr(user, "is_superuser", False):
            stmt = stmt.where(CloudAccount.user_id == user.id)

        result = await db.execute(stmt)
        finding = result.scalar_one_or_none()
        if not finding:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud finding not found or access denied.",
            )

        if payload.status in ["accepted_risk", "false_positive"]:
            if not payload.justification or len(payload.justification.strip()) < 10:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="A detailed justification of at least 10 characters is mandatory for accepted risk or false positive status.",
                )

        finding.status = payload.status
        finding.justification = payload.justification.strip() if payload.justification else None
        await db.commit()
        await db.refresh(finding)
        return finding
