"""Adaptive Deception Engine — safe policy-driven decoy reconfiguration."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AdaptationLog, DecoyAsset, DeceptionPolicy, Incident, SecurityEvent
from app.schemas.models import CanaryCreate
from app.services.audit import record_audit_log
from app.services.canaries import create_canary


def _matches_condition(condition: Dict[str, Any], event: SecurityEvent, incident: Optional[Incident]) -> bool:
    min_risk = condition.get("min_risk_score")
    if min_risk is not None and event.risk_score < int(min_risk):
        return False

    if condition.get("require_canary") and event.canary_id is None:
        return False

    required_rules = condition.get("rule_ids") or []
    if required_rules:
        event_rules = {r.get("rule_id") for r in (event.matched_rules or [])}
        if not any(rule_id in event_rules for rule_id in required_rules):
            return False

    required_actions = condition.get("actions") or []
    if required_actions and event.action not in required_actions:
        return False

    min_incident_events = condition.get("min_incident_events")
    if min_incident_events is not None and incident is not None:
        story_count = (incident.attack_story or {}).get("total_events", 0)
        if story_count < int(min_incident_events):
            return False

    return True


def _in_cooldown(db: Session, policy: DeceptionPolicy, asset_id: str, now: datetime) -> bool:
    if policy.cooldown_seconds <= 0:
        return False
    cutoff = now - timedelta(seconds=policy.cooldown_seconds)
    recent = db.scalar(
        select(AdaptationLog).where(
            AdaptationLog.policy_id == policy.id,
            AdaptationLog.asset_id == asset_id,
            AdaptationLog.created_at >= cutoff,
        )
    )
    return recent is not None


def apply_policy_adaptation(
    db: Session,
    policy: DeceptionPolicy,
    asset: DecoyAsset,
    event: SecurityEvent,
    incident: Optional[Incident],
) -> AdaptationLog:
    prev_config = dict(asset.deception_profile or {})
    new_config = dict(prev_config)
    action_cfg = policy.adaptation_action or {}
    action_type = action_cfg.get("type", "escalate_lure_depth")

    if action_type == "escalate_lure_depth":
        new_config["lure_depth"] = action_cfg.get("lure_depth", "deep")
        new_config["tarpit_delay_ms"] = int(action_cfg.get("tarpit_delay_ms", 350))
        routes = list(new_config.get("exposed_routes", []))
        for extra in action_cfg.get("add_routes", ["/v1/internal/tokens", "/v1/export/ledger-staging"]):
            if extra not in routes:
                routes.append(extra)
        new_config["exposed_routes"] = routes
        if action_cfg.get("banner"):
            new_config["banner"] = action_cfg["banner"]

    elif action_type == "deploy_canary_lure":
        canary, _raw = create_canary(
            db,
            CanaryCreate(
                asset_id=asset.id,
                token_type=action_cfg.get("token_type", "api_key"),
                label=f"Adaptive Lure ({asset.endpoint_slug})",
                placement_location=f"{asset.endpoint_slug} adaptive response body",
            ),
            actor_user_id=None,
        )
        new_config["embedded_canary_preview"] = canary.token_preview
        new_config["canary_lure_active"] = True

    elif action_type == "banner_morph":
        new_config["banner"] = action_cfg.get("banner", "Apache/2.4.49 (Internal-Staging)")
        new_config["verbose_errors"] = True

    elif action_type == "tarpit_and_throttle":
        new_config["tarpit_delay_ms"] = int(action_cfg.get("tarpit_delay_ms", 900))
        new_config["session_monitoring"] = "enhanced"

    new_config["last_adapted_by_policy"] = policy.name
    asset.deception_profile = new_config
    asset.status = "adapted"
    asset.exposure_level = action_cfg.get("exposure_level", "high")

    matched_ids = [r.get("rule_id") for r in (event.matched_rules or [])]
    reason = (
        f"Policy '{policy.name}' triggered by event {event.id} "
        f"(risk_score={event.risk_score}, rules={', '.join(matched_ids)})."
    )

    log_entry = AdaptationLog(
        policy_id=policy.id,
        asset_id=asset.id,
        incident_id=incident.id if incident else None,
        trigger_event_ids=[event.id],
        action_taken=action_type,
        previous_config=prev_config,
        new_config=new_config,
        reason=reason,
        triggered_by="policy_engine",
    )
    db.add(log_entry)
    db.flush()

    record_audit_log(
        db,
        actor_type="policy_engine",
        action=f"deception_adapted:{action_type}",
        resource_type="decoy_asset",
        resource_id=asset.id,
        details={"policy": policy.name, "adaptation_id": log_entry.id, "trigger_event_id": event.id},
    )
    return log_entry


def evaluate_adaptive_policies(
    db: Session,
    event: SecurityEvent,
    incident: Optional[Incident],
) -> List[AdaptationLog]:
    if not event.asset_id:
        return []

    asset = db.get(DecoyAsset, event.asset_id)
    if not asset or asset.status == "disabled":
        return []

    now = datetime.now(timezone.utc)
    policies = list(
        db.scalars(
            select(DeceptionPolicy)
            .where(DeceptionPolicy.enabled.is_(True))
            .order_by(DeceptionPolicy.priority.asc())
        )
    )

    triggered_logs: List[AdaptationLog] = []
    for policy in policies:
        if not _matches_condition(policy.trigger_condition or {}, event, incident):
            continue
        if _in_cooldown(db, policy, asset.id, now):
            continue
        log_entry = apply_policy_adaptation(db, policy, asset, event, incident)
        triggered_logs.append(log_entry)

    return triggered_logs
