"""Phase 4 scenario tests: SSH lateral movement, 4-scenario listing."""


def test_ssh_lateral_movement_scenario(client):
    res = client.post(
        "/api/v1/simulations/run",
        json={"scenario_id": "ssh_lateral_movement", "actor_ip": "192.0.2.200"},
    )
    assert res.status_code == 200
    data = res.json()

    assert data["events_generated"] == 5
    assert data["canaries_triggered"] >= 1
    assert len(data["incident_ids"]) >= 1

    incident_id = data["incident_ids"][0]
    detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    inc = detail["incident"]

    # SSH brute-force + canary + priv-esc should produce high/critical severity
    assert inc["severity"] in ("high", "critical")
    assert inc["risk_score"] >= 60

    # Graph should contain SSH bastion and API asset nodes
    graph = client.get(f"/api/v1/incidents/{incident_id}/graph").json()
    assert len(graph["nodes"]) >= 2
    provenances = {e["provenance"] for e in graph["edges"]}
    assert "observed" in provenances


def test_all_four_scenarios_listed(client):
    res = client.get("/api/v1/simulations/scenarios")
    assert res.status_code == 200
    ids = {s["id"] for s in res.json()}
    assert "recon_to_canary_exfil" in ids
    assert "credential_stuffing_pivot" in ids
    assert "ssh_lateral_movement" in ids
    assert "benign_healthcheck_noise" in ids
