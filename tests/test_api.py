from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.mark.parametrize("path", ["/", "/send", "/mesh", "/transactions", "/security", "/experiments", "/logs"])
def test_all_pages_render(client: TestClient, path: str) -> None:
    res = client.get(path)
    assert res.status_code == 200
    assert "OfflinePay" in res.text


def test_health_and_no_private_key_exposure(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert "priv" not in res.text.lower()

    nodes_res = client.get("/api/mesh/nodes")
    assert nodes_res.status_code == 200
    assert "priv" not in nodes_res.text.lower()
    assert len(nodes_res.json()["nodes"]) >= 9


def test_full_payment_flow_via_api(client: TestClient) -> None:
    accounts = client.get("/api/accounts").json()
    assert len(accounts) == 4
    s_id, r_id = accounts[0]["id"], accounts[1]["id"]
    s_start = accounts[0]["balance_paise"]

    created = client.post(
        "/api/payments/create",
        json={"sender_account_id": s_id, "recipient_account_id": r_id, "amount_inr": "500.00", "note": "API test"},
    )
    assert created.status_code == 201
    req = created.json()
    assert req["status"] == "CREATED"
    assert "priv" not in created.text.lower()

    injected = client.post(
        f"/api/payments/{req['request_id']}/inject",
        json={"ttl": 5, "hop_delay_ms": 0, "auto_settle": True},
    )
    assert injected.status_code == 200
    inj = injected.json()
    assert inj["mesh"]["delivered"] is True
    assert inj["payment"]["status"] == "SUCCESS"

    bal = client.get(f"/api/accounts/{s_id}/balance").json()
    assert bal["balance_paise"] == s_start - 50000

    stats = client.get("/api/dashboard/stats").json()
    assert stats["successful_transactions"] >= 1
    assert stats["total_volume_paise"] >= 50000


def test_security_lab_and_concurrency_endpoints(client: TestClient) -> None:
    for attack in ["encrypt_decrypt", "tamper", "signature", "replay", "expired", "duplicate", "nonce"]:
        res = client.post("/api/security/run", json={"attack_type": attack, "amount_inr": "10.00"})
        assert res.status_code == 200, f"{attack} failed: {res.text}"
        assert res.json()["passed"] is True

    exp = client.post(
        "/api/experiments/concurrency",
        json={"num_bridges": 5, "concurrent_submissions": 10, "amount_inr": "15.00", "latency_ms": 0},
    )
    assert exp.status_code == 200
    data = exp.json()
    assert data["actual_debits"] == 1
    assert data["actual_credits"] == 1
    assert data["exactly_once_verified"] is True

    logs = client.get("/api/logs?limit=50")
    assert logs.status_code == 200
    assert len(logs.json()) > 0
