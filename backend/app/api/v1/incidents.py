"""Incident Management, Behavioural Graph & AI Investigation routes."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, require_analyst
from app.db.models import AIInvestigation, RecommendedAction
from app.db.session import get_db
from app.schemas.models import (
    AIInvestigationOut,
    BehaviouralGraphResponse,
    IncidentDetailOut,
    IncidentOut,
    IncidentUpdate,
    RecommendationDecisionRequest,
    RecommendedActionOut,
)
from app.services import incidents as incident_service
from app.services.investigator import investigate_incident

router = APIRouter(tags=["incidents"])


@router.get("/incidents", response_model=List[IncidentOut])
def list_incidents(
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[IncidentOut]:
    return incident_service.list_incidents(db)


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident(
    incident_id: str,
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    inc = incident_service.get_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return IncidentDetailOut(**incident_service.get_incident_detail(db, inc))


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> IncidentOut:
    inc = incident_service.get_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident_service.update_incident_status(db, inc, payload.status, actor_user_id=principal.id)


@router.get("/incidents/{incident_id}/graph", response_model=BehaviouralGraphResponse)
def get_incident_graph(
    incident_id: str,
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> BehaviouralGraphResponse:
    inc = incident_service.get_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident_service.get_behavioural_graph(db, incident_id=incident_id)


@router.get("/graph/overview", response_model=BehaviouralGraphResponse)
def get_overview_graph(
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> BehaviouralGraphResponse:
    return incident_service.get_behavioural_graph(db, incident_id=None)


@router.post("/incidents/{incident_id}/investigate", response_model=AIInvestigationOut, status_code=status.HTTP_201_CREATED)
def run_investigation(
    incident_id: str,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> AIInvestigationOut:
    inc = incident_service.get_incident(db, incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return investigate_incident(db, inc, actor_user_id=principal.id)


@router.get("/incidents/{incident_id}/investigations", response_model=List[AIInvestigationOut])
def list_investigations(
    incident_id: str,
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[AIInvestigationOut]:
    return list(
        db.scalars(
            select(AIInvestigation)
            .where(AIInvestigation.incident_id == incident_id)
            .order_by(AIInvestigation.created_at.desc())
        )
    )


@router.post(
    "/incidents/{incident_id}/recommendations/{rec_id}/decision",
    response_model=RecommendedActionOut,
)
def decide_recommendation(
    incident_id: str,
    rec_id: str,
    payload: RecommendationDecisionRequest,
    principal: Principal = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> RecommendedActionOut:
    rec = db.get(RecommendedAction, rec_id)
    if not rec or rec.incident_id != incident_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recommendation not found")
    reviewer = None if principal.is_demo_session else principal.id
    return incident_service.decide_recommendation(db, rec, payload.decision, reviewer_user_id=reviewer)
