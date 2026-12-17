"""Authentication API router: register, login, logout (token invalidation), and profile."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.dependencies import get_current_active_user, get_current_user
from backend.models.orm import User
from backend.schemas.auth import (
    TokenResponse,
    UserLoginRequest,
    UserProfileResponse,
    UserRegisterRequest,
)
from backend.services.audit_service import record_audit_event
from backend.services.auth_service import (
    VALID_ROLES,
    create_access_token,
    hash_password,
    revoke_token,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserRegisterRequest, db: Session = Depends(get_db)):
    """Register a new SOC operator account with securely hashed password."""
    requested_role = payload.role.lower().strip()
    if requested_role not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role '{payload.role}'. Must be one of {VALID_ROLES}.",
        )
    # Prevent self-registration as admin via public signup unless no users exist yet
    existing_users_count = db.query(User).count()
    if requested_role == "admin" and existing_users_count > 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-registration with 'admin' role is restricted.",
        )

    if db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists.",
        )

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=requested_role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_audit_event(
        db,
        event_type="USER_REGISTERED",
        component="auth",
        action="REGISTER",
        outcome="SUCCESS",
        user=user,
        details={"username": user.username, "role": user.role},
    )
    return user


@router.post("/login", response_model=TokenResponse)
def login_user(payload: UserLoginRequest, db: Session = Depends(get_db)):
    """Authenticate operator credentials and issue a signed JWT token."""
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        record_audit_event(
            db,
            event_type="LOGIN_FAILED",
            component="auth",
            action="LOGIN",
            outcome="DENIED",
            actor_username=payload.username,
            details={"reason": "Invalid username or password"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token, _, expires_at = create_access_token(user)
    record_audit_event(
        db,
        event_type="USER_LOGIN",
        component="auth",
        action="LOGIN",
        outcome="SUCCESS",
        user=user,
        details={"role": user.role},
    )
    return TokenResponse(access_token=token, expires_at=expires_at, user=user)


@router.post("/logout")
def logout_user(
    user_and_payload: tuple[User, dict] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Invalidate the current JWT token."""
    user, token_payload = user_and_payload
    jti = token_payload.get("jti", "")
    revoke_token(db, jti=jti, user=user)
    return {"message": "Successfully logged out and token invalidated."}


@router.get("/me", response_model=UserProfileResponse)
def get_my_profile(current_user: User = Depends(get_current_active_user)):
    """Return the authenticated operator's profile."""
    return current_user
