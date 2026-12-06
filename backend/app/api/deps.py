"""Authentication, RBAC, and Public Judge Demo dependencies."""

from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db.models import User
from app.db.session import get_db


@dataclass
class Principal:
    id: str
    username: str
    email: str
    role: str
    is_active: bool = True
    is_demo_session: bool = False


def get_current_principal(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Principal:
    settings = get_settings()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        payload = decode_access_token(token)
        if payload and payload.get("sub"):
            user = db.get(User, payload["sub"])
            if user and user.is_active:
                return Principal(
                    id=user.id,
                    username=user.username,
                    email=user.email,
                    role=user.role,
                    is_active=user.is_active,
                    is_demo_session=False,
                )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired credentials")

    if settings.public_demo_mode:
        return Principal(
            id="demo-judge",
            username="judge-demo",
            email="judge@mirage.demo",
            role="demo_judge",
            is_active=True,
            is_demo_session=True,
        )

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")


def require_analyst(principal: Principal = Depends(get_current_principal)) -> Principal:
    if principal.role not in {"admin", "analyst", "demo_judge"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
    return principal


def require_admin(principal: Principal = Depends(get_current_principal)) -> Principal:
    if principal.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    return principal


def verify_sensor_or_analyst(
    x_mirage_sensor_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> str:
    settings = get_settings()
    if x_mirage_sensor_key and x_mirage_sensor_key == settings.sensor_api_key:
        return "sensor"
    principal = get_current_principal(authorization=authorization, db=db)
    return principal.id
