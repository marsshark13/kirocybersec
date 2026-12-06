"""Event Collection Service — raw capture, OpenCanary adapter, normalization & pipeline execution."""

from datetime import datetime, timezone
import json
from typing import Optional

from sqlalchemy.orm import Session

from app.db.models import CanaryToken, RawEvent, SecurityEvent
from app.schemas.models import EventIngestRequest, OpenCanaryPayload
from app.services.assets import get_asset, get_asset_by_slug
from app.services.canaries import mark_canary_triggered, match_canary, match_canary_in_text
from app.services.correlation import correlate_event
from app.services.deception import evaluate_adaptive_policies
from app.services.detection import evaluate_event
from app.services.stream import broadcaster

OPENCANARY_LOGTYPE_MAP = {
    2000: ("ftp", "ftp_login_attempt"),
    3000: ("http", "http_probe"),
    3001: ("http", "auth_failure"),
    4000: ("ssh", "ssh_connection"),
    4002: ("ssh", "ssh_login_attempt"),
    5000: ("smb", "smb_file_access"),
    8001: ("mysql", "db_auth_failure"),
}


def ingest_security_event(db: Session, payload: EventIngestRequest) -> dict:
    event_time = (
        payload.timestamp.replace(tzinfo=timezone.utc)
        if payload.timestamp and payload.timestamp.tzinfo is None
        else (payload.timestamp.astimezone(timezone.utc) if payload.timestamp else datetime.now(timezone.utc))
    )

    # Resolve asset if slug provided
    asset = None
    if payload.asset_id:
        asset = get_asset(db, payload.asset_id)
    elif payload.asset_slug:
        asset = get_asset_by_slug(db, payload.asset_slug)

    # Immutable RawEvent capture
    raw_event = RawEvent(
        source_type=payload.telemetry_origin,
        is_simulated=payload.is_simulated or payload.telemetry_origin == "simulated_scenario",
        raw_payload=payload.raw_payload or payload.model_dump(mode="json"),
    )
    db.add(raw_event)
    db.flush()

    # Canary matching (explicit token or embedded in details/resource)
    canary: Optional[CanaryToken] = match_canary(db, payload.submitted_token)
    if canary is None:
        blob = f"{payload.target_resource} {json.dumps(payload.details, default=str)}"
        canary = match_canary_in_text(db, blob)

    if canary is not None:
        mark_canary_triggered(db, canary)

    # Deterministic Threat Detection (no LLM)
    detection = evaluate_event(
        db,
        source_ip=payload.source_ip,
        user_agent=payload.user_agent,
        protocol=payload.protocol,
        action=payload.action,
        target_resource=payload.target_resource,
        asset_id=asset.id if asset else None,
        canary_triggered=canary is not None,
        telemetry_origin=payload.telemetry_origin,
        details=payload.details,
        event_time=event_time,
    )

    session_id = payload.session_id or f"sess-{detection.actor_fingerprint}-{event_time.strftime('%Y%m%d%H')}"
    sec_event = SecurityEvent(
        raw_event_id=raw_event.id,
        asset_id=asset.id if asset else None,
        canary_id=canary.id if canary else None,
        timestamp=event_time,
        source_ip=payload.source_ip,
        source_port=payload.source_port,
        actor_fingerprint=detection.actor_fingerprint,
        session_id=session_id,
        protocol=payload.protocol,
        action=payload.action,
        target_resource=payload.target_resource,
        telemetry_origin=payload.telemetry_origin,
        severity=detection.severity,
        risk_score=detection.risk_score,
        matched_rules=detection.matched_rules,
        normalized_details={
            **payload.details,
            "user_agent": payload.user_agent,
            "is_simulated": raw_event.is_simulated,
        },
    )
    db.add(sec_event)
    db.flush()

    # Behavioural Correlation + Observed/Inferred Graph + Attack Story
    incident = correlate_event(db, sec_event)

    # Adaptive Deception Engine
    adaptations = evaluate_adaptive_policies(db, sec_event, incident)

    db.commit()
    db.refresh(sec_event)

    broadcaster.publish(
        "security_event",
        {
            "event_id": sec_event.id,
            "timestamp": sec_event.timestamp.isoformat(),
            "source_ip": sec_event.source_ip,
            "action": sec_event.action,
            "target_resource": sec_event.target_resource,
            "severity": sec_event.severity,
            "risk_score": sec_event.risk_score,
            "telemetry_origin": sec_event.telemetry_origin,
            "protocol": sec_event.protocol,
            # SPOT — deterministic detection outcome
            "matched_rules": [r.get("rule_id") for r in (sec_event.matched_rules or []) if r.get("rule_id")],
            # UNDERSTAND — behavioural correlation outcome
            "incident_id": incident.id if incident else None,
            "incident_title": incident.title if incident else None,
            "incident_severity": incident.severity if incident else None,
            "incident_risk_score": incident.risk_score if incident else None,
            "incident_objective": incident.suspected_objective if incident else None,
            "canary_triggered": canary is not None,
            "canary_label": canary.label if canary else None,
            # RESPOND — adaptive deception outcome
            "adaptations_count": len(adaptations),
            "adaptation_actions": [a.action_taken for a in adaptations],
        },
    )

    return {
        "event": sec_event,
        "incident_id": incident.id if incident else None,
        "canary_triggered": canary is not None,
        "adaptations_triggered": [a.id for a in adaptations],
    }


def ingest_opencanary_event(db: Session, payload: OpenCanaryPayload) -> dict:
    protocol, action = OPENCANARY_LOGTYPE_MAP.get(payload.logtype, ("custom", f"opencanary_type_{payload.logtype}"))
    target_path = str(payload.logdata.get("PATH") or payload.logdata.get("USERNAME") or f"port:{payload.dst_port or 'unknown'}")
    submitted = payload.logdata.get("PASSWORD") or payload.logdata.get("API_KEY")

    ingest_req = EventIngestRequest(
        asset_slug=payload.node_id,
        source_ip=payload.src_host,
        source_port=payload.src_port,
        protocol=protocol,
        action=action,
        target_resource=target_path,
        telemetry_origin="opencanary",
        is_simulated=False,
        submitted_token=submitted,
        details={"node_id": payload.node_id, "logtype": payload.logtype, "logdata": payload.logdata},
        raw_payload=payload.model_dump(mode="json"),
    )
    return ingest_security_event(db, ingest_req)
