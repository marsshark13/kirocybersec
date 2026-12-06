"""Idempotent database seeder for immediate out-of-the-box judge demonstration."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_canary_value, hash_password
from app.db.models import CanaryToken, DecoyAsset, DeceptionPolicy, Incident, User
from app.services.investigator import investigate_incident
from app.services.simulator import run_simulation_scenario


def seed_initial_state(db: Session, run_demo_baseline: bool = True) -> None:
    """Populate initial synthetic assets, canaries, policies, users, and optional baseline scenario."""
    if db.scalar(select(User).where(User.username == "admin")) is None:
        db.add_all([
            User(
                username="admin",
                email="admin@mirage.local",
                password_hash=hash_password("mirage-admin-demo!"),
                role="admin",
            ),
            User(
                username="analyst",
                email="analyst@mirage.local",
                password_hash=hash_password("mirage-analyst-demo!"),
                role="analyst",
            ),
        ])
        db.flush()

    if db.scalar(select(DecoyAsset)) is None:
        billing_api = DecoyAsset(
            name="Corp Billing REST API (Decoy)",
            asset_type="api",
            protocol="http",
            endpoint_slug="corp-billing-api",
            status="active",
            exposure_level="medium",
            source_mode="simulated",
            deception_profile={
                "banner": "nginx/1.24.0 (Ubuntu)",
                "lure_depth": "standard",
                "tarpit_delay_ms": 0,
                "exposed_routes": ["/v1/status", "/.env", "/admin/config", "/v1/users/export"],
                "verbose_errors": False,
            },
        )
        ledger_db = DecoyAsset(
            name="Ledger Replica PostgreSQL (Decoy)",
            asset_type="database",
            protocol="postgres",
            endpoint_slug="ledger-replica-db",
            status="active",
            exposure_level="low",
            source_mode="simulated",
            deception_profile={
                "banner": "PostgreSQL 15.4-mirage-decoy",
                "lure_depth": "standard",
                "fake_tables": ["customers_synthetic", "ledger_entries_decoy", "api_credentials_lure"],
                "tarpit_delay_ms": 0,
            },
        )
        sso_portal = DecoyAsset(
            name="Internal SSO Gateway (Decoy)",
            asset_type="identity",
            protocol="http",
            endpoint_slug="corp-sso-portal",
            status="active",
            exposure_level="medium",
            source_mode="simulated",
            deception_profile={
                "banner": "Okta-Compat-Gateway/2.1",
                "lure_depth": "standard",
                "tarpit_delay_ms": 0,
            },
        )
        bastion_oc = DecoyAsset(
            name="DMZ SSH Bastion (OpenCanary Node)",
            asset_type="server",
            protocol="ssh",
            endpoint_slug="opencanary-node-1",
            status="active",
            exposure_level="high",
            source_mode="opencanary",
            deception_profile={
                "banner": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
                "lure_depth": "standard",
            },
        )
        db.add_all([billing_api, ledger_db, sso_portal, bastion_oc])
        db.flush()

        # Synthetic canary tokens
        canaries = [
            (billing_api.id, "api_key", "Billing Staging API Key", "mrg_canary_api_billing_9f3a7c21e804", "/decoy/api/corp-billing-api/.env"),
            (ledger_db.id, "db_credential", "Ledger Read-Only DSN Secret", "mrg_canary_db_ledger_44c91b02a711", "/decoy/api/corp-billing-api/admin/config"),
            (sso_portal.id, "jwt_secret", "SSO Signing Secret Lure", "mrg_canary_jwt_sso_77de19ab2004", "/decoy/auth/corp-sso-portal/backup"),
            (bastion_oc.id, "aws_style_key", "Cloud Backup IAM Lure", "AKIAMIRAGECANARY00192837465", "/home/deploy/.aws/credentials"),
        ]
        for aid, ttype, label, raw_val, loc in canaries:
            db.add(
                CanaryToken(
                    asset_id=aid,
                    token_type=ttype,
                    label=label,
                    token_value_hash=hash_canary_value(raw_val),
                    token_preview=f"{raw_val[:14]}...{raw_val[-4:]}",
                    placement_location=loc,
                    status="deployed",
                )
            )
        db.flush()

    if db.scalar(select(DeceptionPolicy)) is None:
        db.add_all([
            DeceptionPolicy(
                name="POLICY-CANARY-ESCALATION",
                description="When a synthetic canary credential is triggered, deepen decoy lures and plant a fresh tracking canary.",
                enabled=True,
                priority=1,
                trigger_condition={"require_canary": True, "min_risk_score": 70},
                adaptation_action={
                    "type": "escalate_lure_depth",
                    "lure_depth": "deep",
                    "tarpit_delay_ms": 400,
                    "exposure_level": "high",
                    "add_routes": ["/v1/internal/tokens", "/v1/export/ledger-staging"],
                },
                cooldown_seconds=30,
            ),
            DeceptionPolicy(
                name="POLICY-SQLI-LURE-MORPH",
                description="Upon SQL injection or schema enumeration probes, enable verbose decoy errors and legacy banner.",
                enabled=True,
                priority=2,
                trigger_condition={"rule_ids": ["RULE-SQLI-PROBE"], "min_risk_score": 40},
                adaptation_action={
                    "type": "banner_morph",
                    "banner": "PostgreSQL 13.2 (Legacy-Staging-Debug)",
                    "exposure_level": "high",
                },
                cooldown_seconds=45,
            ),
            DeceptionPolicy(
                name="POLICY-BRUTEFORCE-TARPIT",
                description="Throttle repeated decoy authentication failures with an adaptive tarpit delay.",
                enabled=True,
                priority=3,
                trigger_condition={"rule_ids": ["RULE-AUTH-BRUTE-FORCE"], "min_risk_score": 50},
                adaptation_action={
                    "type": "tarpit_and_throttle",
                    "tarpit_delay_ms": 850,
                    "exposure_level": "high",
                },
                cooldown_seconds=30,
            ),
            DeceptionPolicy(
                name="POLICY-CONFIG-PROBE-CANARY-PLANT",
                description="When sensitive paths (.env, /admin/config) are probed, dynamically plant an extra canary lure.",
                enabled=True,
                priority=4,
                trigger_condition={"rule_ids": ["RULE-SENSITIVE-CONFIG-PROBE"], "min_risk_score": 35},
                adaptation_action={
                    "type": "deploy_canary_lure",
                    "token_type": "api_key",
                    "exposure_level": "high",
                },
                cooldown_seconds=60,
            ),
        ])
        db.flush()

    db.commit()

    # Seed baseline Signal-in-the-Noise demonstration data on fresh empty DB
    if run_demo_baseline and db.scalar(select(Incident)) is None:
        run_simulation_scenario(db, "benign_healthcheck_noise", actor_ip="192.0.2.15")
        res = run_simulation_scenario(db, "recon_to_canary_exfil", actor_ip="198.51.100.42")
        for inc_id in res["incident_ids"]:
            inc = db.get(Incident, inc_id)
            if inc:
                investigate_incident(db, inc)
