"""Optional Locust load test for OfflinePay.

Run with:
    locust -f locustfile.py --host http://127.0.0.1:8000
"""
from __future__ import annotations

from locust import HttpUser, between, task


class OfflinePayUser(HttpUser):
    wait_time = between(0.2, 1.0)

    def on_start(self) -> None:
        accounts = self.client.get("/api/accounts").json()
        self.sender_id = accounts[0]["id"]
        self.recipient_id = accounts[1]["id"]

    @task(2)
    def view_dashboard(self) -> None:
        self.client.get("/api/dashboard/stats")

    @task(1)
    def create_and_relay_payment(self) -> None:
        res = self.client.post(
            "/api/payments/create",
            json={
                "sender_account_id": self.sender_id,
                "recipient_account_id": self.recipient_id,
                "amount_inr": "1.00",
                "note": "Locust load test",
            },
        )
        if res.status_code == 201:
            req_id = res.json()["request_id"]
            self.client.post(f"/api/payments/{req_id}/inject", json={"ttl": 5, "hop_delay_ms": 0})
