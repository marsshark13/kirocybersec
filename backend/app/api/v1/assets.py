"""Decoy Asset Manager API routes."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, require_analyst
from app.db.session import get_db
from app.schemas.models import DecoyAssetCreate, DecoyAssetOut, DecoyAssetUpdate
from app.services import assets as asset_service

router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("", response_model=List[DecoyAssetOut])
def get_assets(
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[DecoyAssetOut]:
    return asset_service.list_assets(db)


@router.post("", response_model=DecoyAssetOut, status_code=status.HTTP_201_CREATED)
def create_decoy_asset(
    payload: DecoyAssetCreate,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> DecoyAssetOut:
    try:
        return asset_service.create_asset(db, payload, actor_user_id=principal.id)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Endpoint slug already exists")


@router.patch("/{asset_id}", response_model=DecoyAssetOut)
def patch_decoy_asset(
    asset_id: str,
    payload: DecoyAssetUpdate,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> DecoyAssetOut:
    asset = asset_service.get_asset(db, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Decoy asset not found")
    return asset_service.update_asset(db, asset, payload, actor_user_id=principal.id)
