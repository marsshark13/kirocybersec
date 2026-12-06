"""Phase 1 Foundation tests: health, public judge access, auth, decoy assets, and event ingestion."""


def test_health_and_public_demo_access(client):
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert data["public_demo_mode"] is True
    assert data["detection_engine"] == "deterministic_rules_v1"

    # Judge can access dashboard data with zero login
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["is_demo_session"] is True
    assert me.json()["role"] == "demo_judge"

    assets = client.get("/api/v1/assets")
    assert assets.status_code == 200
    assert len(assets.json()) >= 4


def test_optional_operator_login_and_asset_creation(client):
    bad_login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
    assert bad_login.status_code == 401

    login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "mirage-admin-demo!"})
    assert login.status_code == 200
    token = login.json()["access_token"]

    create_res = client.post(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "name": "Decoy Vault Secrets API",
            "asset_type": "api",
            "protocol": "http",
            "endpoint_slug": "vault-secrets-decoy",
            "exposure_level": "medium",
            "deception_profile": {"banner": "Vault/1.14"},
        },
    )
    assert create_res.status_code == 201
    assert create_res.json()["endpoint_slug"] == "vault-secrets-decoy"


def test_live_decoy_endpoint_and_opencanary_adapter(client):
    # Hit live HTTP decoy /.env trap
    trap_res = client.get("/decoy/api/corp-billing-api/.env")
    assert trap_res.status_code == 200
    body = trap_res.json()
    assert "mrg_canary_api_billing_" in body["BILLING_API_KEY"]
    assert body["_mirage_telemetry_event_id"]

    # Send OpenCanary native JSON webhook
    oc_res = client.post(
        "/api/v1/events/opencanary",
        headers={"X-Mirage-Sensor-Key": "mirage-local-sensor-key"},
        json={
            "node_id": "opencanary-node-1",
            "logtype": 4002,
            "src_host": "203.0.113.99",
            "src_port": 55100,
            "dst_port": 22,
            "logdata": {"USERNAME": "root", "PASSWORD": "toor"},
        },
    )
    assert oc_res.status_code == 201
    assert oc_res.json()["event"]["telemetry_origin"] == "opencanary"
    assert oc_res.json()["incident_id"] is not None
