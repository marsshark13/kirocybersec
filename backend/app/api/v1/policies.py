"""Deception Policies and Adaptation History routes."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, require_analyst
from app.db.models import AdaptationLog, DeceptionPolicy
from app.db.session import get_db
from app.schemas.models import (
    AdaptationLogOut,
    DeceptionPolicyCreate,
    DeceptionPolicyOut,
    DeceptionPolicyUpdate,
)
from app.services.audit import record_audit_log

router = APIRouter(tags=["deception"])


@router.get("/policies", response_model=List[DeceptionPolicyOut])
def list_policies(
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[DeceptionPolicyOut]:
    return list(db.scalars(select(DeceptionPolicy).order_by(DeceptionPolicy.priority.asc())))


@router.post("/policies", response_model=DeceptionPolicyOut, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: DeceptionPolicyCreate,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> DeceptionPolicyOut:
    policy = DeceptionPolicy(**payload.model_dump())
    db.add(policy)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Policy name already exists")
    record_audit_log(
        db,
        actor_type="user",
        actor_user_id=principal.id,
        action="policy_created",
        resource_type="deception_policy",
        resource_id=policy.id,
        details={"name": policy.name},
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.patch("/policies/{policy_id}", response_model=DeceptionPolicyOut)
def update_policy(
    policy_id: str,
    payload: DeceptionPolicyUpdate,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> DeceptionPolicyOut:
    policy = db.get(DeceptionPolicy, policy_id)
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
    if payload.enabled is not None:
        policy.enabled = payload.enabled
    if payload.priority is not None:
        policy.priority = payload.priority
    if payload.cooldown_seconds is not None:
        policy.cooldown_seconds = payload.cooldown_seconds

    record_audit_log(
        db,
        actor_type="user",
        actor_user_id=principal.id,
        action="policy_updated",
        resource_type="deception_policy",
        resource_id=policy.id,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.get("/adaptations", response_model=List[AdaptationLogOut])
def list_adaptations(
    limit: int = 100,
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[AdaptationLogOut]:
    return list(
        db.scalars(
            select(AdaptationLog).order_by(AdaptationLog.created_at.desc()).limit(limit)
        )
    )
