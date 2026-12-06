"""Canary Intelligence service for synthetic credentials and lures."""

from datetime import datetime, timezone
import secrets
from typing import Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_canary_value
from app.db.models import CanaryToken
from app.schemas.models import CanaryCreate
from app.services.audit import record_audit_log

TOKEN_PREFIX_MAP = {
    "api_key": "mrg_canary_api_",
    "db_credential": "mrg_canary_db_",
    "jwt_secret": "mrg_canary_jwt_",
    "document": "mrg_canary_doc_",
    "aws_style_key": "AKIAMIRAGECANARY",
}


def _generate_synthetic_token(token_type: str) -> str:
    prefix = TOKEN_PREFIX_MAP.get(token_type, "mrg_canary_")
    suffix = secrets.token_hex(12)
    return f"{prefix}{suffix}"


def _mask_preview(raw_value: str) -> str:
    if len(raw_value) <= 14:
        return raw_value[:6] + "****"
    return f"{raw_value[:14]}...{raw_value[-4:]}"


def list_canaries(db: Session) -> list[CanaryToken]:
    return list(db.scalars(select(CanaryToken).order_by(CanaryToken.created_at.desc())))


def create_canary(
    db: Session,
    payload: CanaryCreate,
    actor_user_id: Optional[str] = None,
) -> Tuple[CanaryToken, str]:
    raw_value = payload.token_value or _generate_synthetic_token(payload.token_type)
    token_hash = hash_canary_value(raw_value)
    canary = CanaryToken(
        asset_id=payload.asset_id,
        token_type=payload.token_type,
        label=payload.label,
        token_value_hash=token_hash,
        token_preview=_mask_preview(raw_value),
        placement_location=payload.placement_location,
        status="deployed",
    )
    db.add(canary)
    db.flush()
    record_audit_log(
        db,
        actor_type="user" if actor_user_id else "system",
        actor_user_id=actor_user_id,
        action="canary_deployed",
        resource_type="canary_token",
        resource_id=canary.id,
        details={"label": canary.label, "token_type": canary.token_type, "location": canary.placement_location},
    )
    db.commit()
    db.refresh(canary)
    return canary, raw_value


def match_canary(db: Session, candidate_value: Optional[str]) -> Optional[CanaryToken]:
    if not candidate_value:
        return None
    token_hash = hash_canary_value(candidate_value.strip())
    return db.scalar(select(CanaryToken).where(CanaryToken.token_value_hash == token_hash))


def match_canary_in_text(db: Session, text: str) -> Optional[CanaryToken]:
    """Match any deployed canary preview/prefix or exact hash token found in payload text."""
    if not text:
        return None
    # Fast path for exact whitespace/token fragments
    for fragment in text.replace("=", " ").replace('"', " ").replace("'", " ").split():
        if fragment.startswith(("mrg_canary_", "AKIAMIRAGECANARY")):
            found = match_canary(db, fragment)
            if found:
                return found
    return None


def mark_canary_triggered(db: Session, canary: CanaryToken) -> CanaryToken:
    canary.status = "triggered"
    canary.trigger_count += 1
    canary.last_triggered_at = datetime.now(timezone.utc)
    db.flush()
    return canary
