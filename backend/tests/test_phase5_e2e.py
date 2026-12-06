"""Phase 5 End-to-End Validation tests: live decoy DB + canary reuse, grounding verification, policy toggle."""

from app.services.investigator import _verify_grounding


def test_end_to_end_live_decoy_trap_to_investigation(client):
    # 1. Attacker hits /.env on live API decoy -> gets synthetic canary key
    env_res = client.get("/decoy/api/corp-billing-api/.env")
    assert env_res.status_code == 200
    canary_key = env_res.json()["BILLING_API_KEY"]

    # 2. Attacker reuses synthetic canary key on live DB decoy with SQLi payload
    db_res = client.post(
        "/decoy/db/ledger-replica-db/query",
        json={
            "username": "billing_ro_svc",
            "token": canary_key,
            "query": "SELECT * FROM pg_shadow UNION SELECT table_name FROM information_schema.tables",
        },
    )
    assert db_res.status_code == 200
    db_ev_id = db_res.json()["_mirage_telemetry_event_id"]

    # 3. Verify incident was created, correlated, and marked critical
    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) >= 1
    inc = incidents[0]
    assert inc["severity"] == "critical"

    # 4. Run investigation via API and verify evidence grounding
    inv_res = client.post(f"/api/v1/incidents/{inc['id']}/investigate")
    assert inv_res.status_code == 201
    inv = inv_res.json()
    assert inv["grounding_verified"] is True
    assert db_ev_id in inv["structured_report"]["evidence_citations"]

    # Verify policy toggle works and persists
    policies = client.get("/api/v1/policies").json()
    pol = policies[0]
    toggled = client.patch(f"/api/v1/policies/{pol['id']}", json={"enabled": not pol["enabled"]})
    assert toggled.status_code == 200
    assert toggled.json()["enabled"] is (not pol["enabled"])


def test_grounding_validator_rejects_fabricated_citations(test_db_session, client):
    sim = client.post("/api/v1/simulations/run", json={"scenario_id": "recon_to_canary_exfil"}).json()
    inc_id = sim["incident_ids"][0]
    real_ev_id = sim["event_ids"][0]

    # Verify against the API's own database via direct query
    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert real_ev_id in [e["id"] for e in detail["events"]]

    # Directly verify helper catches fabricated IDs
    from app.db.models import Incident, SecurityEvent
    inc = Incident(
        title="Test",
        primary_actor_ip="198.51.100.1",
        actor_fingerprint="fp-1",
    )
    test_db_session.add(inc)
    test_db_session.flush()
    ev = SecurityEvent(
        incident_id=inc.id,
        source_ip="198.51.100.1",
        actor_fingerprint="fp-1",
        session_id="s1",
        protocol="http",
        action="http_probe",
        target_resource="/.env",
    )
    test_db_session.add(ev)
    test_db_session.commit()

    cleaned, verified = _verify_grounding(
        test_db_session,
        inc.id,
        {
            "evidence_citations": [ev.id, "fabricated-fake-event-999"],
            "recommended_actions": [
                {
                    "title": "Block",
                    "action_type": "block_ip_advisory",
                    "rationale": "r",
                    "evidence_event_ids": ["fabricated-fake-event-999"],
                }
            ],
        },
    )
    assert verified is False
    assert cleaned["evidence_citations"] == [ev.id]
    assert cleaned["recommended_actions"][0]["evidence_event_ids"] == [ev.id]
