"""Authentication, password hashing, and JWT token management service."""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Set

import bcrypt
import jwt
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models.orm import AuditLog, User

# In-memory cache of revoked JWT IDs (jti), backed by audit_logs for persistence.
_REVOKED_JTIS: Set[str] = set()

VALID_ROLES = ("admin", "senior_analyst", "analyst", "viewer")
ROLE_HIERARCHY = {
    "viewer": 1,
    "analyst": 2,
    "senior_analyst": 3,
    "admin": 4,
}


def hash_password(password: str) -> str:
    """Hash a plaintext password using salted bcrypt."""
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8")[:72], salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its stored bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8")[:72],
            hashed_password.encode("utf-8"),
        )
    except Exception:
        return False


def create_access_token(user: User, expires_minutes: Optional[int] = None) -> tuple[str, str, datetime]:
    """Create a signed JWT access token with unique jti for revocation support."""
    settings = get_settings()
    expire_delta = timedelta(
        minutes=expires_minutes if expires_minutes is not None else settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES
    )
    now = datetime.now(timezone.utc)
    expires_at = now + expire_delta
    jti = uuid.uuid4().hex

    payload = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, jti, expires_at


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT access token."""
    settings = get_settings()
    return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])


def revoke_token(db: Session, jti: str, user: Optional[User] = None) -> None:
    """Invalidate a JWT token by its jti and persist revocation in audit_logs."""
    _REVOKED_JTIS.add(jti)
    log = AuditLog(
        event_type="TOKEN_REVOKED",
        user_id=user.id if user else None,
        actor_username=user.username if user else "unknown",
        component="auth",
        action="LOGOUT",
        outcome="SUCCESS",
        details_json={"jti": jti},
    )
    db.add(log)
    db.commit()


def is_token_revoked(db: Session, jti: str) -> bool:
    """Check whether a token jti has been revoked."""
    if jti in _REVOKED_JTIS:
        return True
    revoked_record = (
        db.query(AuditLog)
        .filter(AuditLog.event_type == "TOKEN_REVOKED")
        .order_by(AuditLog.id.desc())
        .limit(500)
        .all()
    )
    for row in revoked_record:
        if (row.details_json or {}).get("jti") == jti:
            _REVOKED_JTIS.add(jti)
            return True
    return False


def has_required_role(user_role: str, required_role: str) -> bool:
    """Check if user_role meets or exceeds required_role in the RBAC hierarchy."""
    return ROLE_HIERARCHY.get(user_role, 0) >= ROLE_HIERARCHY.get(required_role, 99)
