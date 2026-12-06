"""Behavioural Correlation Engine, Observed/Inferred Graph Builder & Attack Story Reconstruction."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import CanaryToken, DecoyAsset, GraphEdge, Incident, SecurityEvent
from app.services.detection import score_to_severity

SIGNAL_PROMOTION_THRESHOLD = 25


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _infer_objective(events: List[SecurityEvent]) -> tuple[str, float]:
    rules = {r.get("rule_id") for ev in events for r in (ev.matched_rules or [])}
    actions = {ev.action for ev in events}
    distinct_assets = {ev.asset_id for ev in events if ev.asset_id}

    if "RULE-CANARY-TRIGGER" in rules and ("RULE-SQLI-PROBE" in rules or "db_query" in actions or "sql_probe" in actions):
        return "canary_credential_reuse_and_data_exfiltration", 0.94
    if "RULE-CANARY-TRIGGER" in rules:
        return "credential_harvesting_and_canary_abuse", 0.90
    if "RULE-PRIV-ESC-ATTEMPT" in rules:
        return "privilege_escalation_and_admin_takeover", 0.84
    if "RULE-SQLI-PROBE" in rules:
        return "database_enumeration_and_exfiltration", 0.82
    if "RULE-AUTH-BRUTE-FORCE" in rules:
        return "credential_brute_force", 0.78
    if len(distinct_assets) >= 2 or "RULE-LATERAL-ASSET-HOP" in rules:
        return "lateral_discovery_across_infrastructure", 0.76
    return "targeted_reconnaissance", 0.65


def build_attack_story(
    db: Session,
    incident: Incident,
    events: List[SecurityEvent],
) -> Dict[str, Any]:
    """Reconstruct chronological incident narrative separating observations from inferences."""
    ordered = sorted(events, key=lambda e: _as_utc(e.timestamp))
    asset_cache: Dict[str, DecoyAsset] = {}
    canary_cache: Dict[str, CanaryToken] = {}

    chapters: List[Dict[str, Any]] = []
    seen_assets: List[str] = []

    for idx, ev in enumerate(ordered, start=1):
        asset_name = "External Surface"
        if ev.asset_id:
            if ev.asset_id not in asset_cache:
                found = db.get(DecoyAsset, ev.asset_id)
                if found:
                    asset_cache[ev.asset_id] = found
            if ev.asset_id in asset_cache:
                asset_name = asset_cache[ev.asset_id].name
                if ev.asset_id not in seen_assets:
                    seen_assets.append(ev.asset_id)

        canary_label = None
        if ev.canary_id:
            if ev.canary_id not in canary_cache:
                c = db.get(CanaryToken, ev.canary_id)
                if c:
                    canary_cache[ev.canary_id] = c
            if ev.canary_id in canary_cache:
                canary_label = canary_cache[ev.canary_id].label

        rule_titles = [r.get("title", r.get("rule_id")) for r in (ev.matched_rules or [])]
        observation = (
            f"Source {ev.source_ip} performed `{ev.action}` on {asset_name} "
            f"({ev.target_resource}) via {ev.protocol.upper()}."
        )
        if canary_label:
            observation += f" Synthetic canary '{canary_label}' was triggered."

        if canary_label:
            inference = "Actor is actively leveraging harvested deceptive credentials against infrastructure."
            confidence = 0.93
        elif len(seen_assets) > 1 and ev.asset_id == seen_assets[-1]:
            inference = "Behavioural pivot inferred across multiple deceptive assets from the same actor cluster."
            confidence = 0.81
        else:
            inference = f"Consistent with {incident.suspected_objective.replace('_', ' ')}."
            confidence = 0.72

        chapters.append({
            "step": idx,
            "event_id": ev.id,
            "timestamp": ev.timestamp.isoformat(),
            "asset_id": ev.asset_id,
            "asset_name": asset_name,
            "severity": ev.severity,
            "risk_score": ev.risk_score,
            "telemetry_origin": ev.telemetry_origin,
            "matched_rules": rule_titles,
            "observation": observation,
            "inference": inference,
            "confidence": confidence,
        })

    return {
        "incident_id": incident.id,
        "actor_ip": incident.primary_actor_ip,
        "suspected_objective": incident.suspected_objective,
        "overall_confidence": incident.confidence,
        "total_events": len(ordered),
        "distinct_assets_touched": len(seen_assets),
        "narrative_summary": incident.summary,
        "chapters": chapters,
    }


def rebuild_incident_graph(
    db: Session,
    incident: Incident,
    events: List[SecurityEvent],
) -> None:
    """Rebuild observed and inferred behavioural graph edges for an incident."""
    db.execute(delete(GraphEdge).where(GraphEdge.incident_id == incident.id))

    ordered = sorted(events, key=lambda e: _as_utc(e.timestamp))
    actor_node_id = f"actor:{incident.primary_actor_ip}"
    actor_label = f"Actor {incident.primary_actor_ip}"

    # Group observed asset interactions
    asset_events: Dict[str, List[str]] = {}
    canary_events: Dict[str, List[str]] = {}
    canary_asset_links: set[tuple[str, str]] = set()
    asset_sequence: List[tuple[str, str]] = []

    for ev in ordered:
        if ev.asset_id:
            asset_events.setdefault(ev.asset_id, []).append(ev.id)
            if not asset_sequence or asset_sequence[-1][0] != ev.asset_id:
                asset_sequence.append((ev.asset_id, ev.id))
        if ev.canary_id:
            canary_events.setdefault(ev.canary_id, []).append(ev.id)
            if ev.asset_id:
                canary_asset_links.add((ev.canary_id, ev.asset_id))

    asset_objs: Dict[str, DecoyAsset] = {}
    for aid, ev_ids in asset_events.items():
        asset = db.get(DecoyAsset, aid)
        if not asset:
            continue
        asset_objs[aid] = asset
        db.add(
            GraphEdge(
                incident_id=incident.id,
                source_node_id=actor_node_id,
                source_node_type="actor",
                source_label=actor_label,
                target_node_id=f"asset:{aid}",
                target_node_type="asset",
                target_label=asset.name,
                relationship_type="interacted_with",
                provenance="observed",
                confidence=1.0,
                evidence_event_ids=ev_ids,
                explanation=f"Direct telemetry recorded {len(ev_ids)} interaction(s) with {asset.name}.",
            )
        )

    for cid, ev_ids in canary_events.items():
        canary = db.get(CanaryToken, cid)
        if not canary:
            continue
        db.add(
            GraphEdge(
                incident_id=incident.id,
                source_node_id=actor_node_id,
                source_node_type="actor",
                source_label=actor_label,
                target_node_id=f"canary:{cid}",
                target_node_type="canary",
                target_label=canary.label,
                relationship_type="triggered_canary",
                provenance="observed",
                confidence=1.0,
                evidence_event_ids=ev_ids,
                explanation=f"Actor submitted or accessed synthetic canary '{canary.label}'.",
            )
        )
        if canary.asset_id and canary.asset_id in asset_objs:
            db.add(
                GraphEdge(
                    incident_id=incident.id,
                    source_node_id=f"asset:{canary.asset_id}",
                    source_node_type="asset",
                    source_label=asset_objs[canary.asset_id].name,
                    target_node_id=f"canary:{cid}",
                    target_node_type="canary",
                    target_label=canary.label,
                    relationship_type="hosts_canary",
                    provenance="observed",
                    confidence=1.0,
                    evidence_event_ids=ev_ids,
                    explanation=f"Canary '{canary.label}' was planted inside {asset_objs[canary.asset_id].name}.",
                )
            )

    # Inferred lateral pivots between sequential assets
    for idx in range(len(asset_sequence) - 1):
        src_aid, src_ev_id = asset_sequence[idx]
        dst_aid, dst_ev_id = asset_sequence[idx + 1]
        if src_aid == dst_aid or src_aid not in asset_objs or dst_aid not in asset_objs:
            continue
        db.add(
            GraphEdge(
                incident_id=incident.id,
                source_node_id=f"asset:{src_aid}",
                source_node_type="asset",
                source_label=asset_objs[src_aid].name,
                target_node_id=f"asset:{dst_aid}",
                target_node_type="asset",
                target_label=asset_objs[dst_aid].name,
                relationship_type="pivoted_to",
                provenance="inferred",
                confidence=0.84 if canary_events else 0.72,
                evidence_event_ids=[src_ev_id, dst_ev_id],
                explanation=(
                    f"Inferred multi-asset progression: actor interacted with {asset_objs[src_aid].name} "
                    f"prior to targeting {asset_objs[dst_aid].name}."
                ),
            )
        )

    # Inferred objective node
    all_ev_ids = [ev.id for ev in ordered]
    objective_label = incident.suspected_objective.replace("_", " ").title()
    target_anchor_id = f"asset:{asset_sequence[-1][0]}" if asset_sequence and asset_sequence[-1][0] in asset_objs else actor_node_id
    target_anchor_type = "asset" if target_anchor_id.startswith("asset:") else "actor"
    target_anchor_label = asset_objs[asset_sequence[-1][0]].name if target_anchor_id.startswith("asset:") else actor_label

    db.add(
        GraphEdge(
            incident_id=incident.id,
            source_node_id=target_anchor_id,
            source_node_type=target_anchor_type,
            source_label=target_anchor_label,
            target_node_id=f"objective:{incident.id}",
            target_node_type="objective",
            target_label=objective_label,
            relationship_type="suggests_objective",
            provenance="inferred",
            confidence=incident.confidence,
            evidence_event_ids=all_ev_ids,
            explanation=f"Inferred attacker objective '{objective_label}' from {len(all_ev_ids)} correlated event(s).",
        )
    )
    db.flush()


def correlate_event(db: Session, event: SecurityEvent) -> Optional[Incident]:
    """Correlate a normalized SecurityEvent into an existing or new Incident."""
    settings = get_settings()
    window_start = _as_utc(event.timestamp) - timedelta(minutes=settings.correlation_window_minutes)

    # Check if an active incident already exists for this IP/fingerprint or shared canary
    incident: Optional[Incident] = None
    if event.canary_id:
        prior_canary_ev = db.scalar(
            select(SecurityEvent)
            .where(
                SecurityEvent.canary_id == event.canary_id,
                SecurityEvent.incident_id.is_not(None),
                SecurityEvent.id != event.id,
            )
            .order_by(SecurityEvent.timestamp.desc())
        )
        if prior_canary_ev and prior_canary_ev.incident_id:
            incident = db.get(Incident, prior_canary_ev.incident_id)

    if incident is None:
        incident = db.scalar(
            select(Incident)
            .where(
                Incident.primary_actor_ip == event.source_ip,
                Incident.status.in_(["open", "investigating"]),
                Incident.last_seen_at >= window_start,
            )
            .order_by(Incident.last_seen_at.desc())
        )

    # Suppress noise: don't open a brand-new incident for benign/low-signal events
    if incident is None and event.risk_score < SIGNAL_PROMOTION_THRESHOLD and event.canary_id is None:
        return None

    if incident is None:
        incident = Incident(
            title=f"Suspicious activity from {event.source_ip}",
            status="open",
            severity=event.severity,
            risk_score=event.risk_score,
            confidence=0.65,
            primary_actor_ip=event.source_ip,
            actor_fingerprint=event.actor_fingerprint,
            suspected_objective="targeted_reconnaissance",
            summary="",
            attack_story={},
            first_seen_at=event.timestamp,
            last_seen_at=event.timestamp,
        )
        db.add(incident)
        db.flush()

        # Retroactively link earlier reconnaissance events from the same session/IP
        # (excluding routine benign healthchecks) so the attack story captures Step 1.
        prior_unlinked = list(
            db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.incident_id.is_(None),
                    SecurityEvent.source_ip == event.source_ip,
                    SecurityEvent.session_id == event.session_id,
                    SecurityEvent.timestamp >= window_start,
                    SecurityEvent.id != event.id,
                )
            )
        )
        for prev_ev in prior_unlinked:
            rule_ids = {r.get("rule_id") for r in (prev_ev.matched_rules or [])}
            if "RULE-BENIGN-BASELINE" not in rule_ids:
                prev_ev.incident_id = incident.id
                if _as_utc(prev_ev.timestamp) < _as_utc(incident.first_seen_at):
                    incident.first_seen_at = prev_ev.timestamp

    event.incident_id = incident.id
    db.flush()

    incident_events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.incident_id == incident.id)
            .order_by(SecurityEvent.timestamp.asc())
        )
    )
    max_score = max(ev.risk_score for ev in incident_events)
    distinct_assets = {ev.asset_id for ev in incident_events if ev.asset_id}
    multi_signal_bonus = min(15, max(0, len(incident_events) - 1) * 4 + max(0, len(distinct_assets) - 1) * 6)
    aggregated_score = min(100, max_score + multi_signal_bonus)

    objective, confidence = _infer_objective(incident_events)
    incident.risk_score = aggregated_score
    incident.severity = score_to_severity(aggregated_score)
    incident.confidence = confidence
    incident.suspected_objective = objective
    incident.last_seen_at = max(_as_utc(ev.timestamp) for ev in incident_events)
    incident.title = (
        f"{objective.replace('_', ' ').title()} ({incident.primary_actor_ip})"
    )
    incident.summary = (
        f"Correlated {len(incident_events)} security event(s) from {incident.primary_actor_ip} "
        f"across {max(1, len(distinct_assets))} deceptive asset(s). "
        f"Peak risk score {aggregated_score}/100 ({incident.severity.upper()})."
    )
    incident.attack_story = build_attack_story(db, incident, incident_events)

    rebuild_incident_graph(db, incident, incident_events)
    return incident
