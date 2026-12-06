"""Decoy Asset Manager service."""

from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import DecoyAsset
from app.schemas.models import DecoyAssetCreate, DecoyAssetUpdate
from app.services.audit import record_audit_log


def list_assets(db: Session) -> list[DecoyAsset]:
    return list(db.scalars(select(DecoyAsset).order_by(DecoyAsset.created_at.asc())))


def get_asset(db: Session, asset_id: str) -> Optional[DecoyAsset]:
    return db.get(DecoyAsset, asset_id)


def get_asset_by_slug(db: Session, slug: str) -> Optional[DecoyAsset]:
    return db.scalar(select(DecoyAsset).where(DecoyAsset.endpoint_slug == slug))


def create_asset(db: Session, payload: DecoyAssetCreate, actor_user_id: Optional[str] = None) -> DecoyAsset:
    asset = DecoyAsset(
        name=payload.name,
        asset_type=payload.asset_type,
        protocol=payload.protocol,
        endpoint_slug=payload.endpoint_slug,
        exposure_level=payload.exposure_level,
        deception_profile=payload.deception_profile,
        source_mode=payload.source_mode,
        status="active",
    )
    db.add(asset)
    db.flush()
    record_audit_log(
        db,
        actor_type="user" if actor_user_id else "system",
        actor_user_id=actor_user_id,
        action="asset_created",
        resource_type="decoy_asset",
        resource_id=asset.id,
        details={"name": asset.name, "slug": asset.endpoint_slug},
    )
    db.commit()
    db.refresh(asset)
    return asset


def update_asset(
    db: Session,
    asset: DecoyAsset,
    payload: DecoyAssetUpdate,
    actor_user_id: Optional[str] = None,
) -> DecoyAsset:
    changes = {}
    if payload.status is not None and payload.status != asset.status:
        changes["status"] = {"from": asset.status, "to": payload.status}
        asset.status = payload.status
    if payload.exposure_level is not None and payload.exposure_level != asset.exposure_level:
        changes["exposure_level"] = {"from": asset.exposure_level, "to": payload.exposure_level}
        asset.exposure_level = payload.exposure_level
    if payload.deception_profile is not None:
        merged = dict(asset.deception_profile or {})
        merged.update(payload.deception_profile)
        changes["deception_profile"] = payload.deception_profile
        asset.deception_profile = merged

    if changes:
        record_audit_log(
            db,
            actor_type="user" if actor_user_id else "system",
            actor_user_id=actor_user_id,
            action="asset_updated",
            resource_type="decoy_asset",
            resource_id=asset.id,
            details=changes,
        )
    db.commit()
    db.refresh(asset)
    return asset
