"""Real-time replay tests: staggered steps and enriched pipeline payload."""

import time


def test_staggered_replay_with_delay(client):
    start = time.monotonic()
    res = client.post(
        "/api/v1/simulations/run",
        json={
            "scenario_id": "recon_to_canary_exfil",
            "actor_ip": "198.51.100.77",
            "step_delay_seconds": 0.3,
        },
    )
    elapsed = time.monotonic() - start
    assert res.status_code == 200
    data = res.json()
    assert data["events_generated"] == 4
    # 3 gaps x 0.3s => at least ~0.9s total
    assert elapsed >= 0.8
    assert len(data["incident_ids"]) == 1


def test_default_replay_is_immediate(client):
    start = time.monotonic()
    res = client.post(
        "/api/v1/simulations/run",
        json={"scenario_id": "credential_stuffing_pivot", "actor_ip": "203.0.113.55"},
    )
    elapsed = time.monotonic() - start
    assert res.status_code == 200
    assert res.json()["events_generated"] == 4
    # No stagger by default — fast path for API consumers
    assert elapsed < 0.8


def test_sse_stream_emits_enriched_payload(client):
    import threading

    received = []

    def listen():
        with client.stream("GET", "/api/v1/events/stream") as resp:
            for line in resp.iter_lines():
                if line.startswith("data: "):
                    received.append(line[6:])
                    if len(received) >= 2:
                        return

    t = threading.Thread(target=listen, daemon=True)
    t.start()
    time.sleep(0.3)

    client.get("/decoy/api/corp-billing-api/.env")
    t.join(timeout=5)

    assert len(received) >= 1
    import json
    parsed = json.loads(received[-1])
    assert parsed["type"] == "security_event"
    p = parsed["payload"]
    # Enriched pipeline fields present
    for key in (
        "event_id", "severity", "risk_score", "matched_rules",
        "incident_id", "canary_triggered", "canary_label",
        "adaptation_actions", "telemetry_origin", "timestamp",
    ):
        assert key in p, f"missing {key}"
