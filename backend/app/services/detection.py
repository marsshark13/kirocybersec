"""Deterministic Threat Detection Engine (zero LLM dependency)."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import SecurityEvent


@dataclass
class DetectionResult:
    actor_fingerprint: str
    risk_score: int
    severity: str
    matched_rules: List[Dict[str, Any]]


SQL_PROBE_RE = re.compile(
    r"(\bunion\b\s+\bselect\b|\binformation_schema\b|\bpg_shadow\b|\bor\b\s+1\s*=\s*1|\bdrop\b\s+\btable\b|;\s*select\b)",
    re.IGNORECASE,
)
SENSITIVE_PATH_RE = re.compile(
    r"(\.env|\.git|admin/config|users/export|secrets|id_rsa|/etc/passwd|backup\.sql|credentials|metadata/identity)",
    re.IGNORECASE,
)
BENIGN_PATH_RE = re.compile(r"^(/health|/healthz|/favicon\.ico|/robots\.txt|/status|/metrics)$", re.IGNORECASE)


def compute_actor_fingerprint(source_ip: str, user_agent: Optional[str], protocol: str) -> str:
    raw = f"{source_ip.strip()}|{(user_agent or 'unknown').strip().lower()}|{protocol.strip().lower()}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"actor-{digest}"


def score_to_severity(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    if score >= 12:
        return "low"
    return "info"


def evaluate_event(
    db: Session,
    *,
    source_ip: str,
    user_agent: Optional[str],
    protocol: str,
    action: str,
    target_resource: str,
    asset_id: Optional[str],
    canary_triggered: bool,
    telemetry_origin: str,
    details: Dict[str, Any],
    event_time: Optional[datetime] = None,
) -> DetectionResult:
    now = event_time or datetime.now(timezone.utc)
    fingerprint = compute_actor_fingerprint(source_ip, user_agent, protocol)
    matched_rules: List[Dict[str, Any]] = []
    score = 0

    payload_text = f"{target_resource} {details.get('query', '')} {details.get('body', '')} {details.get('username', '')}"

    # 1. Benign baseline check
    if (
        not canary_triggered
        and action in {"http_healthcheck", "benign_probe", "http_get"}
        and BENIGN_PATH_RE.match(target_resource.split("?")[0])
    ):
        matched_rules.append({
            "rule_id": "RULE-BENIGN-BASELINE",
            "title": "Routine healthcheck or benign discovery path",
            "weight": 5,
            "evidence": target_resource,
        })
        return DetectionResult(
            actor_fingerprint=fingerprint,
            risk_score=5,
            severity="info",
            matched_rules=matched_rules,
        )

    # 2. Canary trigger (highest-signal deception trap)
    if canary_triggered:
        matched_rules.append({
            "rule_id": "RULE-CANARY-TRIGGER",
            "title": "Synthetic canary credential or lure accessed/reused",
            "weight": 75,
            "evidence": f"Canary credential detected in {action} against {target_resource}",
        })
        score += 75

    # 3. SQL / DB exfiltration probe
    if SQL_PROBE_RE.search(payload_text) or action in {"sql_probe", "db_dump_attempt"}:
        matched_rules.append({
            "rule_id": "RULE-SQLI-PROBE",
            "title": "Database injection or schema enumeration signature",
            "weight": 45,
            "evidence": payload_text[:160],
        })
        score += 45

    # 4. Sensitive config / credential lure path probe
    if SENSITIVE_PATH_RE.search(target_resource) or action in {"sensitive_file_probe", "config_harvest"}:
        matched_rules.append({
            "rule_id": "RULE-SENSITIVE-CONFIG-PROBE",
            "title": "Targeted access to sensitive configuration or credential lure",
            "weight": 40,
            "evidence": target_resource,
        })
        score += 40

    # 5. Auth failure / brute-force check
    if action in {"auth_failure", "ssh_login_attempt", "db_auth_failure", "login_attempt"}:
        window_start = now - timedelta(minutes=10)
        recent_auth_count = len(
            list(
                db.scalars(
                    select(SecurityEvent.id).where(
                        SecurityEvent.source_ip == source_ip,
                        SecurityEvent.action.in_(["auth_failure", "ssh_login_attempt", "db_auth_failure", "login_attempt"]),
                        SecurityEvent.timestamp >= window_start,
                    )
                )
            )
        )
        weight = 55 if recent_auth_count >= 2 else 32
        matched_rules.append({
            "rule_id": "RULE-AUTH-BRUTE-FORCE" if recent_auth_count >= 2 else "RULE-DECOY-AUTH-ATTEMPT",
            "title": (
                f"Repeated authentication attempts against decoy ({recent_auth_count + 1} in 10m)"
                if recent_auth_count >= 2
                else "Unauthorized authentication attempt against decoy asset"
            ),
            "weight": weight,
            "evidence": f"user={details.get('username', 'unknown')}",
        })
        score += weight

    # 6. Privilege escalation / admin impersonation
    if action in {"priv_esc_attempt", "admin_impersonation", "role_override"} or "admin" in target_resource.lower() and details.get("privilege_claim"):
        matched_rules.append({
            "rule_id": "RULE-PRIV-ESC-ATTEMPT",
            "title": "Privilege escalation or admin impersonation attempt",
            "weight": 50,
            "evidence": target_resource,
        })
        score += 50

    # 7. Lateral asset hopping across decoys
    if asset_id:
        window_start = now - timedelta(minutes=30)
        prior_assets = set(
            db.scalars(
                select(SecurityEvent.asset_id).where(
                    SecurityEvent.source_ip == source_ip,
                    SecurityEvent.asset_id.is_not(None),
                    SecurityEvent.asset_id != asset_id,
                    SecurityEvent.timestamp >= window_start,
                )
            )
        )
        if prior_assets:
            matched_rules.append({
                "rule_id": "RULE-LATERAL-ASSET-HOP",
                "title": f"Cross-asset movement across {len(prior_assets) + 1} deceptive assets",
                "weight": 30,
                "evidence": f"Prior assets count={len(prior_assets)}",
            })
            score += 30

    # 8. OpenCanary native sensor alert
    if telemetry_origin == "opencanary":
        matched_rules.append({
            "rule_id": "RULE-OPENCANARY-ALERT",
            "title": "OpenCanary deception sensor interaction",
            "weight": 35,
            "evidence": f"protocol={protocol}",
        })
        score += 35

    # 9. Generic reconnaissance probe fallback (kept low-medium unless combined)
    if not matched_rules:
        weight = 18 if action in {"http_probe", "port_scan", "route_enumeration"} else 10
        matched_rules.append({
            "rule_id": "RULE-DECOY-INTERACTION",
            "title": "Unrecognized interaction with deceptive surface",
            "weight": weight,
            "evidence": f"{action} -> {target_resource}",
        })
        score += weight

    capped_score = min(100, score)
    severity = score_to_severity(capped_score)
    return DetectionResult(
        actor_fingerprint=fingerprint,
        risk_score=capped_score,
        severity=severity,
        matched_rules=matched_rules,
    )
