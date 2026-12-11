from datetime import datetime, timezone
import hashlib
import re
import secrets
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

# 32 bytes of urlsafe base64 entropy produces ~43 characters
_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


def generate_session_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure, high-entropy opaque session token.

    Default 32 bytes of entropy yields 256 bits of security.
    """
    return secrets.token_urlsafe(nbytes)


def hash_session_token(token: str) -> str:
    """Compute deterministic SHA-256 hex digest of an opaque session token.

    CRITICAL SECURITY REQUIREMENT:
    Plaintext session tokens are never stored in the database.
    Only this irreversible SHA-256 digest is persisted in `user_sessions.token_hash`.
    """
    if not token or not isinstance(token, str):
        raise ValueError("Session token must be a non-empty string.")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate_session_token_format(token: Optional[str]) -> bool:
    """Validate that a candidate session token matches expected length and character set.

    Rejects malformed tokens early before performing database lookups.
    """
    if not token or not isinstance(token, str):
        return False
    return bool(_TOKEN_PATTERN.match(token.strip()))


async def revoke_active_sessions_atomically(
    db: "AsyncSession",
    before: Optional[datetime] = None,
    user_id: Optional[str] = None,
) -> int:
    """Atomically revoke active user sessions in the database.

    Rollback / Epoch Activation Usage:
    Run inside an async DB session (or via one-off admin rollback script) when rolling
    back `AUTH_ENABLED` from `true` to `false`, or ahead of re-enabling authentication
    alongside setting `AUTH_SESSION_EPOCH` to the current UTC timestamp. This ensures
    previously minted sessions can never be replayed across auth toggles.

    If `before` is provided (naive datetimes are normalized to UTC), only sessions
    created before or at that timestamp are revoked.
    If `user_id` is provided, only sessions for that user are revoked.
    Returns the integer count of sessions revoked.
    """
    from app.models.user import UserSession
    from sqlalchemy import update

    now = datetime.now(timezone.utc)
    stmt = update(UserSession).where(UserSession.revoked_at.is_(None))
    if before is not None:
        normalized_before = before if before.tzinfo else before.replace(tzinfo=timezone.utc)
        stmt = stmt.where(UserSession.created_at <= normalized_before)
    if user_id:
        stmt = stmt.where(UserSession.user_id == user_id)
    stmt = stmt.values(revoked_at=now)
    result = await db.execute(stmt)
    await db.commit()
    return result.rowcount or 0
