"""Authentication endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal
from app.core.security import create_access_token, verify_password
from app.db.models import User
from app.db.session import get_db
from app.schemas.models import LoginRequest, TokenResponse, UserOut
from app.services.audit import record_audit_log

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).where(User.username == payload.username))
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    token = create_access_token(subject=user.id, role=user.role, extra={"username": user.username})
    record_audit_log(
        db,
        actor_type="user",
        actor_user_id=user.id,
        action="user_login",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "role": user.role},
    )
    db.commit()
    return TokenResponse(access_token=token, username=user.username, role=user.role)


@router.get("/me", response_model=UserOut)
def get_me(principal: Principal = Depends(get_current_principal)) -> UserOut:
    return UserOut(
        id=principal.id,
        username=principal.username,
        email=principal.email,
        role=principal.role,
        is_active=principal.is_active,
        is_demo_session=principal.is_demo_session,
    )
