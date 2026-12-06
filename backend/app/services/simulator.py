"""Controlled Synthetic Attack & Benign Noise Simulator (strictly local decoys)."""

from datetime import datetime, timedelta, timezone
import time
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import CanaryToken, DecoyAsset
from app.schemas.models import EventIngestRequest, ScenarioInfo
from app.services.collector import ingest_security_event

SCENARIOS: Dict[str, ScenarioInfo] = {
    "recon_to_canary_exfil": ScenarioInfo(
        id="recon_to_canary_exfil",
        name="Multi-Stage Recon → Canary Harvest → DB Pivot",
        description=(
            "Simulates an external threat actor probing a decoy Billing API, harvesting a planted "
            "MIRAGE canary credential from /.env, and reusing it against the decoy Ledger DB."
        ),
        category="attack",
        step_count=4,
    ),
    "credential_stuffing_pivot": ScenarioInfo(
        id="credential_stuffing_pivot",
        name="SSO Brute-Force & Admin Impersonation Pivot",
        description=(
            "Simulates repeated credential-stuffing failures on the decoy SSO portal followed by "
            "an attempted privilege escalation probe on the internal admin gateway."
        ),
        category="attack",
        step_count=4,
    ),
    "ssh_lateral_movement": ScenarioInfo(
        id="ssh_lateral_movement",
        name="SSH Brute-Force → Lateral Movement → Privilege Escalation",
        description=(
            "Simulates an attacker brute-forcing the OpenCanary SSH bastion, moving laterally to "
            "the decoy Billing API, stealing an IAM canary credential, and escalating privileges "
            "via an admin config override — demonstrating OpenCanary sensor integration."
        ),
        category="attack",
        step_count=5,
    ),
    "benign_healthcheck_noise": ScenarioInfo(
        id="benign_healthcheck_noise",
        name="Benign Scanner & Healthcheck Noise",
        description=(
            "Simulates routine /health, /robots.txt, and favicon checks to verify MIRAGE filters "
            "background noise without raising false-positive incidents."
        ),
        category="benign_noise",
        step_count=3,
    ),
}


def list_scenarios() -> List[ScenarioInfo]:
    return list(SCENARIOS.values())


def run_simulation_scenario(
    db: Session,
    scenario_id: str,
    actor_ip: Optional[str] = None,
    step_delay: float = 0.0,
) -> dict:
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario_id: {scenario_id}")

    scenario = SCENARIOS[scenario_id]
    now = datetime.now(timezone.utc)

    # Resolve seeded assets
    api_asset = db.scalar(select(DecoyAsset).where(DecoyAsset.endpoint_slug == "corp-billing-api"))
    db_asset = db.scalar(select(DecoyAsset).where(DecoyAsset.endpoint_slug == "ledger-replica-db"))
    auth_asset = db.scalar(select(DecoyAsset).where(DecoyAsset.endpoint_slug == "corp-sso-portal"))
    bastion_asset = db.scalar(select(DecoyAsset).where(DecoyAsset.endpoint_slug == "opencanary-node-1"))

    seed_canary_token = "mrg_canary_api_billing_9f3a7c21e804"
    iam_canary_token = "AKIAMIRAGECANARY00192837465"
    canary_obj = db.scalar(select(CanaryToken).where(CanaryToken.label.ilike("%Billing%")))

    steps: List[EventIngestRequest] = []

    # ── Scenario 1: Recon → Canary Exfil ────────────────────────────────────
    if scenario_id == "recon_to_canary_exfil":
        ip = actor_ip or "198.51.100.42"
        sess = f"sim-sess-{int(now.timestamp())}"
        steps = [
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                source_port=51422,
                session_id=sess,
                user_agent="python-httpx/0.28-scanner",
                protocol="http",
                action="route_enumeration",
                target_resource="/v1/status",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"method": "GET", "status_code": 200},
                timestamp=now - timedelta(seconds=90),
            ),
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                source_port=51425,
                session_id=sess,
                user_agent="python-httpx/0.28-scanner",
                protocol="http",
                action="sensitive_file_probe",
                target_resource="/.env",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"method": "GET", "lure_exposed": canary_obj.token_preview if canary_obj else "canary"},
                timestamp=now - timedelta(seconds=60),
            ),
            EventIngestRequest(
                asset_id=db_asset.id if db_asset else None,
                source_ip=ip,
                source_port=51440,
                session_id=sess,
                user_agent="psql-probe/16.1",
                protocol="postgres",
                action="db_auth_attempt",
                target_resource="ledger_prod_replica",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                submitted_token=seed_canary_token,
                details={"username": "billing_ro_svc", "auth_method": "api_token"},
                timestamp=now - timedelta(seconds=30),
            ),
            EventIngestRequest(
                asset_id=db_asset.id if db_asset else None,
                source_ip=ip,
                source_port=51441,
                session_id=sess,
                user_agent="psql-probe/16.1",
                protocol="postgres",
                action="sql_probe",
                target_resource="/query",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                submitted_token=seed_canary_token,
                details={"query": "SELECT table_name FROM information_schema.tables UNION SELECT usename FROM pg_shadow"},
                timestamp=now,
            ),
        ]

    # ── Scenario 2: Credential Stuffing → Admin Pivot ────────────────────────
    elif scenario_id == "credential_stuffing_pivot":
        ip = actor_ip or "203.0.113.88"
        sess = f"sim-stuff-{int(now.timestamp())}"
        steps = [
            EventIngestRequest(
                asset_id=auth_asset.id if auth_asset else None,
                source_ip=ip,
                source_port=44101,
                session_id=sess,
                user_agent="Mozilla/5.0 (Hydra-Sim)",
                protocol="http",
                action="auth_failure",
                target_resource="/login",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"username": "admin@corp.local"},
                timestamp=now - timedelta(seconds=75),
            ),
            EventIngestRequest(
                asset_id=auth_asset.id if auth_asset else None,
                source_ip=ip,
                source_port=44102,
                session_id=sess,
                user_agent="Mozilla/5.0 (Hydra-Sim)",
                protocol="http",
                action="auth_failure",
                target_resource="/login",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"username": "secops@corp.local"},
                timestamp=now - timedelta(seconds=50),
            ),
            EventIngestRequest(
                asset_id=auth_asset.id if auth_asset else None,
                source_ip=ip,
                source_port=44103,
                session_id=sess,
                user_agent="Mozilla/5.0 (Hydra-Sim)",
                protocol="http",
                action="auth_failure",
                target_resource="/login",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"username": "root@corp.local"},
                timestamp=now - timedelta(seconds=25),
            ),
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                source_port=44109,
                session_id=sess,
                user_agent="Mozilla/5.0 (Hydra-Sim)",
                protocol="http",
                action="priv_esc_attempt",
                target_resource="/admin/config",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"privilege_claim": "x-admin-override: true"},
                timestamp=now,
            ),
        ]

    # ── Scenario 3: SSH Lateral Movement ─────────────────────────────────────
    elif scenario_id == "ssh_lateral_movement":
        ip = actor_ip or "192.0.2.200"
        sess = f"sim-ssh-{int(now.timestamp())}"
        steps = [
            # Step 1: SSH brute-force on OpenCanary bastion (native OpenCanary format)
            EventIngestRequest(
                asset_id=bastion_asset.id if bastion_asset else None,
                source_ip=ip,
                source_port=55210,
                session_id=sess,
                user_agent="OpenSSH_8.4p1-scanner",
                protocol="ssh",
                action="ssh_login_attempt",
                target_resource="ssh://opencanary-node-1:22",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"username": "root", "password": "toor"},
                timestamp=now - timedelta(seconds=120),
            ),
            # Step 2: Second SSH auth failure (triggers brute-force rule)
            EventIngestRequest(
                asset_id=bastion_asset.id if bastion_asset else None,
                source_ip=ip,
                source_port=55211,
                session_id=sess,
                user_agent="OpenSSH_8.4p1-scanner",
                protocol="ssh",
                action="ssh_login_attempt",
                target_resource="ssh://opencanary-node-1:22",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"username": "deploy", "password": "deploy123"},
                timestamp=now - timedelta(seconds=90),
            ),
            # Step 3: Lateral hop — attacker moves from bastion to billing API
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                source_port=55220,
                session_id=sess,
                user_agent="curl/7.88.1",
                protocol="http",
                action="sensitive_file_probe",
                target_resource="/.env",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"method": "GET", "referer": "internal-pivot"},
                timestamp=now - timedelta(seconds=60),
            ),
            # Step 4: IAM canary credential harvested from cloud metadata lure
            EventIngestRequest(
                asset_id=bastion_asset.id if bastion_asset else None,
                source_ip=ip,
                source_port=55225,
                session_id=sess,
                user_agent="curl/7.88.1",
                protocol="http",
                action="sensitive_file_probe",
                target_resource="/home/deploy/.aws/credentials",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                submitted_token=iam_canary_token,
                details={"iam_key_found": iam_canary_token[:20] + "..."},
                timestamp=now - timedelta(seconds=30),
            ),
            # Step 5: Privilege escalation attempt using harvested IAM key
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                source_port=55230,
                session_id=sess,
                user_agent="aws-cli/2.15.0",
                protocol="http",
                action="priv_esc_attempt",
                target_resource="/admin/config",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                submitted_token=iam_canary_token,
                details={
                    "privilege_claim": "x-admin-override: true",
                    "aws_key_used": iam_canary_token[:20] + "...",
                },
                timestamp=now,
            ),
        ]

    # ── Scenario 4: Benign Noise ──────────────────────────────────────────────
    else:
        ip = actor_ip or "192.0.2.15"
        sess = f"sim-noise-{int(now.timestamp())}"
        steps = [
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                session_id=sess,
                user_agent="UptimeMonitor/2.1",
                protocol="http",
                action="http_healthcheck",
                target_resource="/health",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"method": "GET"},
                timestamp=now - timedelta(seconds=20),
            ),
            EventIngestRequest(
                asset_id=auth_asset.id if auth_asset else None,
                source_ip=ip,
                session_id=sess,
                user_agent="UptimeMonitor/2.1",
                protocol="http",
                action="http_healthcheck",
                target_resource="/robots.txt",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"method": "GET"},
                timestamp=now - timedelta(seconds=10),
            ),
            EventIngestRequest(
                asset_id=api_asset.id if api_asset else None,
                source_ip=ip,
                session_id=sess,
                user_agent="UptimeMonitor/2.1",
                protocol="http",
                action="http_healthcheck",
                target_resource="/favicon.ico",
                telemetry_origin="simulated_scenario",
                is_simulated=True,
                details={"method": "GET"},
                timestamp=now,
            ),
        ]

    # ── Execute steps ─────────────────────────────────────────────────────────
    # When `step_delay` > 0 the scenario is replayed in near-real-time so the
    # intelligence pipeline (detection → correlation → adaptation) is visible
    # live on the dashboard as each event lands.
    event_ids: List[str] = []
    incident_ids: List[str] = []
    adaptations: List[str] = []
    canaries_triggered = 0

    for idx, step in enumerate(steps):
        if idx > 0 and step_delay > 0:
            time.sleep(step_delay)
        res = ingest_security_event(db, step)
        event_ids.append(res["event"].id)
        if res["incident_id"] and res["incident_id"] not in incident_ids:
            incident_ids.append(res["incident_id"])
        adaptations.extend(res["adaptations_triggered"])
        if res["canary_triggered"]:
            canaries_triggered += 1

    return {
        "scenario_id": scenario.id,
        "scenario_name": scenario.name,
        "events_generated": len(event_ids),
        "event_ids": event_ids,
        "incident_ids": incident_ids,
        "adaptations_triggered": adaptations,
        "canaries_triggered": canaries_triggered,
        "telemetry_origin": "simulated_scenario",
    }
