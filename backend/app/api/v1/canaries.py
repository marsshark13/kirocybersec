"""Canary Intelligence API routes."""

from typing import List

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, require_analyst
from app.db.session import get_db
from app.schemas.models import CanaryCreate, CanaryCreateResponse, CanaryOut
from app.services import canaries as canary_service

router = APIRouter(prefix="/canaries", tags=["canaries"])


@router.get("", response_model=List[CanaryOut])
def get_canaries(
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[CanaryOut]:
    return canary_service.list_canaries(db)


@router.post("", response_model=CanaryCreateResponse, status_code=status.HTTP_201_CREATED)
def deploy_canary(
    payload: CanaryCreate,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> CanaryCreateResponse:
    canary, raw_value = canary_service.create_canary(db, payload, actor_user_id=principal.id)
    return CanaryCreateResponse(
        id=canary.id,
        asset_id=canary.asset_id,
        token_type=canary.token_type,
        label=canary.label,
        token_preview=canary.token_preview,
        placement_location=canary.placement_location,
        status=canary.status,
        trigger_count=canary.trigger_count,
        last_triggered_at=canary.last_triggered_at,
        created_at=canary.created_at,
        synthetic_token_value=raw_value,
    )
