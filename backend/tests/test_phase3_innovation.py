"""Phase 3 Innovation tests: adaptive deception, canary intelligence, attack story, and AI grounding."""


def test_adaptive_deception_and_cooldown_audit(client):
    sim_res = client.post(
        "/api/v1/simulations/run",
        json={"scenario_id": "recon_to_canary_exfil", "actor_ip": "198.51.100.200"},
    )
    assert sim_res.status_code == 200
    data = sim_res.json()
    assert len(data["adaptations_triggered"]) >= 1

    adaptations = client.get("/api/v1/adaptations").json()
    assert len(adaptations) >= 1
    latest = adaptations[0]
    assert latest["previous_config"] != latest["new_config"]
    assert len(latest["trigger_event_ids"]) >= 1

    assets = client.get("/api/v1/assets").json()
    assert any(a["status"] == "adapted" for a in assets)

    audit_logs = client.get("/api/v1/audit-logs").json()
    assert any(a["action"].startswith("deception_adapted:") for a in audit_logs)


def test_ai_investigation_grounding_and_human_approval(client):
    sim_res = client.post(
        "/api/v1/simulations/run",
        json={"scenario_id": "credential_stuffing_pivot", "actor_ip": "203.0.113.210"},
    )
    assert sim_res.status_code == 200
    incident_id = sim_res.json()["incident_ids"][0]

    # Trigger investigation (runs deterministic fallback cleanly with zero external LLM)
    inv_res = client.post(f"/api/v1/incidents/{incident_id}/investigate")
    assert inv_res.status_code == 201
    inv = inv_res.json()
    assert inv["provider"] == "deterministic_fallback"
    assert inv["grounding_verified"] is True
    assert len(inv["tool_calls_log"]) == 5

    detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    # Attack story chapters match event count
    assert len(detail["incident"]["attack_story"]["chapters"]) == len(detail["events"])

    # Approve a safe deception recommendation
    recs = detail["recommendations"]
    assert len(recs) >= 1
    adapt_recs = [r for r in recs if r["action_type"] == "adapt_decoy_policy"]
    assert len(adapt_recs) >= 1
    rec_id = adapt_recs[0]["id"]

    dec_res = client.post(
        f"/api/v1/incidents/{incident_id}/recommendations/{rec_id}/decision",
        json={"decision": "approved"},
    )
    assert dec_res.status_code == 200
    assert dec_res.json()["status"] == "executed_safe_deception"
