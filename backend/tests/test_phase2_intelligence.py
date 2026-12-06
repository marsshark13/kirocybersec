"""Phase 2 Intelligence tests: deterministic rules, false-positive suppression, and behavioural graph."""


def test_benign_noise_does_not_create_false_positive_incident(client):
    sim_res = client.post(
        "/api/v1/simulations/run",
        json={"scenario_id": "benign_healthcheck_noise", "actor_ip": "192.0.2.77"},
    )
    assert sim_res.status_code == 200
    payload = sim_res.json()
    assert payload["events_generated"] == 3
    assert payload["incident_ids"] == []
    assert payload["adaptations_triggered"] == []

    events = client.get("/api/v1/events").json()
    noise_events = [e for e in events if e["source_ip"] == "192.0.2.77"]
    assert len(noise_events) == 3
    assert all(e["severity"] == "info" and e["risk_score"] < 15 for e in noise_events)


def test_multi_stage_attack_correlation_and_graph_provenance(client):
    sim_res = client.post(
        "/api/v1/simulations/run",
        json={"scenario_id": "recon_to_canary_exfil", "actor_ip": "198.51.100.123"},
    )
    assert sim_res.status_code == 200
    data = sim_res.json()
    assert data["events_generated"] == 4
    assert data["canaries_triggered"] >= 1
    assert len(data["incident_ids"]) == 1

    incident_id = data["incident_ids"][0]
    inc_detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    inc = inc_detail["incident"]
    assert inc["severity"] == "critical"
    assert inc["risk_score"] >= 80
    assert "canary" in inc["suspected_objective"]

    graph = client.get(f"/api/v1/incidents/{incident_id}/graph").json()
    provenances = {e["provenance"] for e in graph["edges"]}
    assert "observed" in provenances
    assert "inferred" in provenances
    assert all(len(e["evidence_event_ids"]) >= 1 for e in graph["edges"])
