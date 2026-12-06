"""Event Collection and Live Telemetry Stream routes."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_current_principal, verify_sensor_or_analyst
from app.db.models import SecurityEvent
from app.db.session import get_db
from app.schemas.models import (
    EventIngestRequest,
    EventIngestResponse,
    OpenCanaryPayload,
    SecurityEventOut,
)
from app.services.collector import ingest_opencanary_event, ingest_security_event
from app.services.stream import broadcaster

router = APIRouter(prefix="/events", tags=["events"])


@router.post("/ingest", response_model=EventIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: EventIngestRequest,
    _caller: str = Depends(verify_sensor_or_analyst),
    db: Session = Depends(get_db),
) -> EventIngestResponse:
    result = ingest_security_event(db, payload)
    return EventIngestResponse(**result)


@router.post("/opencanary", response_model=EventIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_opencanary(
    payload: OpenCanaryPayload,
    _caller: str = Depends(verify_sensor_or_analyst),
    db: Session = Depends(get_db),
) -> EventIngestResponse:
    result = ingest_opencanary_event(db, payload)
    return EventIngestResponse(**result)


@router.get("", response_model=List[SecurityEventOut])
def list_events(
    severity: Optional[str] = Query(default=None),
    telemetry_origin: Optional[str] = Query(default=None),
    asset_id: Optional[str] = Query(default=None),
    incident_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> List[SecurityEventOut]:
    stmt = select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(limit)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if telemetry_origin:
        stmt = stmt.where(SecurityEvent.telemetry_origin == telemetry_origin)
    if asset_id:
        stmt = stmt.where(SecurityEvent.asset_id == asset_id)
    if incident_id:
        stmt = stmt.where(SecurityEvent.incident_id == incident_id)
    return list(db.scalars(stmt))


@router.get("/stream")
async def stream_events(
    _principal: Principal = Depends(get_current_principal),
) -> StreamingResponse:
    return StreamingResponse(
        broadcaster.subscribe(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
