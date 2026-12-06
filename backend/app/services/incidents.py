"""Incident Management Service — queries, triage updates, graph formatting, and recommendation approval."""

from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AdaptationLog,
    AIInvestigation,
    DecoyAsset,
    GraphEdge,
    Incident,
    RecommendedAction,
    SecurityEvent,
)
from app.schemas.models import BehaviouralGraphResponse, GraphEdgeOut, GraphNodeOut
from app.services.audit import record_audit_log


def list_incidents(db: Session) -> List[Incident]:
    return list(
        db.scalars(
            select(Incident).order_by(Incident.risk_score.desc(), Incident.last_seen_at.desc())
        )
    )


def get_incident(db: Session, incident_id: str) -> Optional[Incident]:
    return db.get(Incident, incident_id)


def get_incident_detail(db: Session, incident: Incident) -> dict:
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.incident_id == incident.id)
            .order_by(SecurityEvent.timestamp.asc())
        )
    )
    recommendations = list(
        db.scalars(
            select(RecommendedAction)
            .where(RecommendedAction.incident_id == incident.id)
            .order_by(RecommendedAction.created_at.desc())
        )
    )
    investigations = list(
        db.scalars(
            select(AIInvestigation)
            .where(AIInvestigation.incident_id == incident.id)
            .order_by(AIInvestigation.created_at.desc())
        )
    )
    adaptations = list(
        db.scalars(
            select(AdaptationLog)
            .where(AdaptationLog.incident_id == incident.id)
            .order_by(AdaptationLog.created_at.desc())
        )
    )
    return {
        "incident": incident,
        "events": events,
        "recommendations": recommendations,
        "investigations": investigations,
        "adaptations": adaptations,
    }


def update_incident_status(
    db: Session,
    incident: Incident,
    new_status: str,
    actor_user_id: Optional[str] = None,
) -> Incident:
    prev = incident.status
    incident.status = new_status
    record_audit_log(
        db,
        actor_type="user" if actor_user_id else "system",
        actor_user_id=actor_user_id,
        action="incident_status_updated",
        resource_type="incident",
        resource_id=incident.id,
        details={"from": prev, "to": new_status},
    )
    db.commit()
    db.refresh(incident)
    return incident


def get_behavioural_graph(db: Session, incident_id: Optional[str] = None) -> BehaviouralGraphResponse:
    stmt = select(GraphEdge)
    if incident_id:
        stmt = stmt.where(GraphEdge.incident_id == incident_id)
    edges = list(db.scalars(stmt.order_by(GraphEdge.created_at.asc())))

    nodes_map: Dict[str, GraphNodeOut] = {}
    edge_outs: List[GraphEdgeOut] = []

    for e in edges:
        if e.source_node_id not in nodes_map:
            nodes_map[e.source_node_id] = GraphNodeOut(
                id=e.source_node_id,
                node_type=e.source_node_type,
                label=e.source_label,
                data={"node_type": e.source_node_type},
            )
        if e.target_node_id not in nodes_map:
            nodes_map[e.target_node_id] = GraphNodeOut(
                id=e.target_node_id,
                node_type=e.target_node_type,
                label=e.target_label,
                data={"node_type": e.target_node_type},
            )
        edge_outs.append(
            GraphEdgeOut(
                id=e.id,
                source=e.source_node_id,
                target=e.target_node_id,
                relationship_type=e.relationship_type,
                provenance="observed" if e.provenance == "observed" else "inferred",
                confidence=e.confidence,
                evidence_event_ids=e.evidence_event_ids or [],
                explanation=e.explanation,
            )
        )

    return BehaviouralGraphResponse(nodes=list(nodes_map.values()), edges=edge_outs)


def decide_recommendation(
    db: Session,
    rec: RecommendedAction,
    decision: str,
    reviewer_user_id: Optional[str] = None,
) -> RecommendedAction:
    rec.status = decision
    rec.reviewed_by = reviewer_user_id
    rec.reviewed_at = datetime.now(timezone.utc)

    # If approved and the action is a safe internal deception adjustment, apply it safely
    if decision == "approved" and rec.action_type == "adapt_decoy_policy":
        events = list(
            db.scalars(
                select(SecurityEvent).where(SecurityEvent.incident_id == rec.incident_id)
            )
        )
        asset_ids = {ev.asset_id for ev in events if ev.asset_id}
        for aid in asset_ids:
            asset = db.get(DecoyAsset, aid)
            if asset:
                prev_cfg = dict(asset.deception_profile or {})
                new_cfg = dict(prev_cfg)
                new_cfg["session_monitoring"] = "analyst_approved_deep_capture"
                new_cfg["tarpit_delay_ms"] = max(int(new_cfg.get("tarpit_delay_ms", 0)), 500)
                asset.deception_profile = new_cfg
                asset.status = "adapted"
                db.add(
                    AdaptationLog(
                        policy_id=None,
                        asset_id=asset.id,
                        incident_id=rec.incident_id,
                        trigger_event_ids=rec.evidence_event_ids or [],
                        action_taken="analyst_approved_deep_capture",
                        previous_config=prev_cfg,
                        new_config=new_cfg,
                        reason=f"Analyst approved recommendation: {rec.title}",
                        triggered_by="analyst_manual",
                    )
                )
        rec.status = "executed_safe_deception"

    record_audit_log(
        db,
        actor_type="user" if reviewer_user_id else "system",
        actor_user_id=reviewer_user_id,
        action=f"recommendation_{rec.status}",
        resource_type="recommended_action",
        resource_id=rec.id,
        details={"incident_id": rec.incident_id, "action_type": rec.action_type},
    )
    db.commit()
    db.refresh(rec)
    return rec
