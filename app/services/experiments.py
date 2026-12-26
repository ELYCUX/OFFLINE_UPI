from __future__ import annotations

import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select

from app.core.exceptions import OfflinePayError
from app.db.session import SessionLocal
from app.models import Account, LedgerEntry, Transaction
from app.services.payment_service import (
    _envelope_from_payment_request,
    create_payment_request,
    submit_encrypted_envelope,
)
from app.services.ws_hub import ws_hub

_stop_flag = threading.Event()


def stop_active_experiment() -> None:
    _stop_flag.set()


def run_concurrency_experiment(
    num_bridges: int = 3,
    concurrent_submissions: int = 10,
    amount_inr: Decimal = Decimal("100.00"),
    latency_ms: int = 0,
    packet_loss_pct: float = 0.0,
    sender_account_id: int | None = None,
    recipient_account_id: int | None = None,
) -> dict[str, Any]:
    """Fires N synchronized bridge threads carrying the same encrypted packet.

    Uses a threading.Barrier so all threads race to hit the database simultaneously,
    proving idempotency + row locking + UNIQUE constraints allow exactly ONE debit.
    """
    _stop_flag.clear()
    db_init = SessionLocal()
    try:
        accounts = db_init.execute(select(Account).order_by(Account.id.asc())).scalars().all()
        sender = next((a for a in accounts if a.id == sender_account_id), accounts[0]) if sender_account_id else accounts[0]
        recipient = (
            next((a for a in accounts if a.id == recipient_account_id and a.id != sender.id), None)
            if recipient_account_id
            else None
        ) or next(a for a in accounts if a.id != sender.id)

        pr = create_payment_request(
            db_init,
            sender_account_id=sender.id,
            recipient_account_id=recipient.id,
            amount_inr=amount_inr,
            note=f"Concurrency experiment ({concurrent_submissions} threads / {num_bridges} bridges)",
        )
        envelope = _envelope_from_payment_request(pr)
        request_id = pr.request_id
        payment_request_pk = pr.id
        bridges = [f"bridge-exp-{i + 1}" for i in range(num_bridges)]
    finally:
        db_init.close()

    barrier = threading.Barrier(concurrent_submissions)
    per_request: list[dict[str, Any]] = []
    started = time.perf_counter()

    def _worker(idx: int) -> dict[str, Any]:
        bridge = bridges[idx % len(bridges)]
        if _stop_flag.is_set():
            return {"index": idx, "bridge": bridge, "outcome": "STOPPED", "latency_ms": 0.0}
        try:
            barrier.wait(timeout=10.0)
        except threading.BrokenBarrierError:
            pass

        if latency_ms > 0:
            time.sleep(random.uniform(0, latency_ms) / 1000.0)

        if packet_loss_pct > 0 and random.uniform(0, 100) < packet_loss_pct:
            return {"index": idx, "bridge": bridge, "outcome": "LOST", "latency_ms": 0.0}

        t0 = time.perf_counter()
        worker_db = SessionLocal()
        try:
            res = submit_encrypted_envelope(worker_db, dict(envelope), bridge_device_code=bridge)
            elapsed = (time.perf_counter() - t0) * 1000.0
            outcome = "DUPLICATE" if res["duplicate"] else res["status"]
            return {
                "index": idx,
                "bridge": bridge,
                "outcome": outcome,
                "transaction_ref": res["transaction"]["transaction_ref"],
                "latency_ms": round(elapsed, 2),
            }
        except OfflinePayError as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return {
                "index": idx,
                "bridge": bridge,
                "outcome": "REJECTED",
                "error": exc.code,
                "latency_ms": round(elapsed, 2),
            }
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return {
                "index": idx,
                "bridge": bridge,
                "outcome": "ERROR",
                "error": str(exc),
                "latency_ms": round(elapsed, 2),
            }
        finally:
            worker_db.close()

    ws_hub.broadcast_sync(
        "experiments",
        "EXPERIMENT_STARTED",
        {"request_id": request_id, "concurrent_submissions": concurrent_submissions, "num_bridges": num_bridges},
    )

    with ThreadPoolExecutor(max_workers=min(concurrent_submissions, 100)) as pool:
        futures = [pool.submit(_worker, i) for i in range(concurrent_submissions)]
        for fut in as_completed(futures):
            per_request.append(fut.result())

    total_ms = round((time.perf_counter() - started) * 1000.0, 2)

    # Verify GROUND TRUTH directly from PostgreSQL/SQLite ledger tables!
    verify_db = SessionLocal()
    try:
        tx_rows = verify_db.execute(
            select(Transaction).where(Transaction.payment_request_id == payment_request_pk)
        ).scalars().all()
        tx_ids = [t.id for t in tx_rows]
        if tx_ids:
            actual_debits = verify_db.execute(
                select(func.count(LedgerEntry.id)).where(
                    LedgerEntry.transaction_id.in_(tx_ids), LedgerEntry.entry_type == "DEBIT"
                )
            ).scalar_one()
            actual_credits = verify_db.execute(
                select(func.count(LedgerEntry.id)).where(
                    LedgerEntry.transaction_id.in_(tx_ids), LedgerEntry.entry_type == "CREDIT"
                )
            ).scalar_one()
        else:
            actual_debits = 0
            actual_credits = 0
    finally:
        verify_db.close()

    per_request.sort(key=lambda r: r["index"])
    latencies = sorted([r["latency_ms"] for r in per_request if r["latency_ms"] > 0])
    p50 = latencies[len(latencies) // 2] if latencies else 0.0
    p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else 0.0

    result = {
        "request_id": request_id,
        "num_bridges": num_bridges,
        "total_submissions": concurrent_submissions,
        "successful_submissions": sum(1 for r in per_request if r["outcome"] == "SUCCESS"),
        "duplicate_submissions": sum(1 for r in per_request if r["outcome"] == "DUPLICATE"),
        "rejected_submissions": sum(1 for r in per_request if r["outcome"] in {"REJECTED", "FAILED", "ERROR"}),
        "lost_packets": sum(1 for r in per_request if r["outcome"] == "LOST"),
        "actual_debits": int(actual_debits),
        "actual_credits": int(actual_credits),
        "exactly_once_verified": int(actual_debits) <= 1 and int(actual_debits) == int(actual_credits),
        "processing_time_ms": total_ms,
        "throughput_rps": round((concurrent_submissions / max(total_ms / 1000.0, 0.001)), 2),
        "latency_p50_ms": p50,
        "latency_p95_ms": p95,
        "samples": per_request[:40],
        "latencies": [r["latency_ms"] for r in per_request],
    }

    ws_hub.broadcast_sync("experiments", "EXPERIMENT_COMPLETED", result)
    return result
