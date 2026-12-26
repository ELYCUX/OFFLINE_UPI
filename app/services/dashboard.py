from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import ensure_utc
from app.models import (
    Account,
    Device,
    MeshEvent,
    SecurityEvent,
    Transaction,
)
from app.schemas.schemas import paise_to_inr_str
from app.services.payment_service import serialize_transaction

INCIDENT_EVENTS = {
    "SIGNATURE_REJECTED",
    "CIPHERTEXT_REJECTED",
    "NONCE_REJECTED",
    "REPLAY_DETECTED",
    "REQUEST_EXPIRED",
    "FRESHNESS_REJECTED",
}


def get_dashboard_stats(db: Session) -> dict[str, Any]:
    total_accounts = db.execute(select(func.count(Account.id))).scalar_one()
    total_transactions = db.execute(select(func.count(Transaction.id))).scalar_one()
    successful_txs = db.execute(
        select(func.count(Transaction.id)).where(Transaction.status == "SUCCESS")
    ).scalar_one()
    failed_txs = db.execute(
        select(func.count(Transaction.id)).where(Transaction.status.in_(["FAILED", "REJECTED"]))
    ).scalar_one()
    volume_paise = db.execute(
        select(func.coalesce(func.sum(Transaction.amount_paise), 0)).where(Transaction.status == "SUCCESS")
    ).scalar_one()

    devices = db.execute(select(Device)).scalars().all()
    active_nodes = sum(1 for d in devices if d.is_online)
    available_bridges = sum(1 for d in devices if d.is_online and d.has_internet)

    security_incidents = db.execute(
        select(func.count(SecurityEvent.id)).where(SecurityEvent.event_type.in_(INCIDENT_EVENTS))
    ).scalar_one()

    recent_txs = (
        db.execute(select(Transaction).order_by(Transaction.created_at.desc()).limit(8))
        .scalars()
        .all()
    )
    recent_sec = (
        db.execute(select(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(8))
        .scalars()
        .all()
    )
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()

    # Aggregate transaction activity by status & simple time bucket
    all_txs = db.execute(select(Transaction).order_by(Transaction.created_at.asc())).scalars().all()
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"success": 0, "failed": 0, "volume_paise": 0})
    for tx in all_txs:
        label = ensure_utc(tx.created_at).strftime("%H:%M")
        if tx.status == "SUCCESS":
            buckets[label]["success"] += 1
            buckets[label]["volume_paise"] += tx.amount_paise
        else:
            buckets[label]["failed"] += 1

    mesh_events_count = db.execute(select(func.count(MeshEvent.id))).scalar_one()
    settings = get_settings()

    return {
        "database_backend": settings.database_backend_label,
        "total_accounts": int(total_accounts),
        "total_transactions": int(total_transactions),
        "successful_transactions": int(successful_txs),
        "failed_transactions": int(failed_txs),
        "active_mesh_nodes": active_nodes,
        "total_mesh_nodes": len(devices),
        "available_bridges": available_bridges,
        "total_volume_paise": int(volume_paise),
        "total_volume_inr": paise_to_inr_str(int(volume_paise)),
        "security_incidents": int(security_incidents),
        "mesh_events_count": int(mesh_events_count),
        "recent_transactions": [serialize_transaction(tx) for tx in recent_txs],
        "recent_security_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "attack_type": e.attack_type,
                "request_id": e.request_id,
                "device_code": e.device_code,
                "actual_result": e.actual_result,
                "detail": e.detail,
                "created_at": ensure_utc(e.created_at).isoformat(),
            }
            for e in recent_sec
        ],
        "accounts": [
            {
                "id": a.id,
                "owner_name": a.user.full_name,
                "account_number": a.account_number,
                "balance_paise": a.balance_paise,
                "balance_inr": paise_to_inr_str(a.balance_paise),
            }
            for a in accounts
        ],
        "activity_series": {
            "labels": list(buckets.keys())[-12:],
            "success": [buckets[k]["success"] for k in list(buckets.keys())[-12:]],
            "failed": [buckets[k]["failed"] for k in list(buckets.keys())[-12:]],
            "volume_inr": [round(buckets[k]["volume_paise"] / 100.0, 2) for k in list(buckets.keys())[-12:]],
        },
        "network_health": {
            "online_nodes": active_nodes,
            "offline_nodes": len(devices) - active_nodes,
            "bridges": available_bridges,
            "relays": max(0, active_nodes - available_bridges),
        },
    }
