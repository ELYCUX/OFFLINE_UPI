from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import EntityNotFoundError, OfflinePayError
from app.crypto.keys import get_key_vault
from app.db.base import ensure_utc
from app.db.session import get_db
from app.mesh.engine import get_mesh_engine
from app.models import (
    Account,
    Device,
    LedgerEntry,
    MeshEvent,
    Nonce,
    PaymentRequest,
    SecurityEvent,
    Transaction,
)
from app.schemas.schemas import (
    ConcurrencyExperimentRequest,
    CreatePaymentRequest,
    InjectPaymentRequest,
    MeshNodeCreate,
    MeshNodePatch,
    MeshPartitionRequest,
    MeshSimulateRequest,
    ReplayRequest,
    SecurityTestRequest,
    TamperRequest,
    paise_to_inr_str,
)
from app.services.audit import record_mesh_event
from app.services.dashboard import get_dashboard_stats
from app.services.experiments import run_concurrency_experiment, stop_active_experiment
from app.services.payment_service import (
    _envelope_from_payment_request,
    create_payment_request,
    inject_payment_into_mesh,
    serialize_payment_request,
    serialize_transaction,
    submit_encrypted_envelope,
)
from app.services.security_lab import run_security_test

router = APIRouter(prefix="/api", tags=["OfflinePay API"])


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    settings = get_settings()
    accounts_count = len(db.execute(select(Account.id)).all())
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.app_env,
        "database_backend": settings.database_backend_label,
        "seeded_accounts": accounts_count,
        "mesh_simulation": True,
        "bank_simulation": True,
        "public_keys": get_key_vault().get_server_public_bundle(),
    }


@router.get("/dashboard/stats")
def dashboard_stats(db: Session = Depends(get_db)) -> dict[str, Any]:
    return get_dashboard_stats(db)


@router.get("/accounts")
def list_accounts(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    devices = db.execute(select(Device)).scalars().all()
    device_by_owner = {d.owner_user_id: d.device_code for d in devices if d.owner_user_id}
    return [
        {
            "id": a.id,
            "user_id": a.user_id,
            "owner_name": a.user.full_name,
            "username": a.user.username,
            "account_number": a.account_number,
            "label": a.label,
            "balance_paise": a.balance_paise,
            "balance_inr": paise_to_inr_str(a.balance_paise),
            "currency": a.currency,
            "device_code": device_by_owner.get(a.user_id),
        }
        for a in accounts
    ]


@router.get("/accounts/{account_id}/balance")
def get_account_balance(account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acc = db.execute(select(Account).where(Account.id == account_id)).scalar_one_or_none()
    if not acc:
        raise HTTPException(status_code=404, detail="Account not found.")
    return {
        "account_id": acc.id,
        "owner_name": acc.user.full_name,
        "account_number": acc.account_number,
        "balance_paise": acc.balance_paise,
        "balance_inr": paise_to_inr_str(acc.balance_paise),
        "currency": acc.currency,
    }


@router.get("/payments")
def list_payments(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(PaymentRequest).order_by(desc(PaymentRequest.created_at)).limit(limit)).scalars().all()
    return [serialize_payment_request(pr, db) for pr in rows]


@router.post("/payments/create", status_code=201)
def api_create_payment(body: CreatePaymentRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        pr = create_payment_request(
            db=db,
            sender_account_id=body.sender_account_id,
            recipient_account_id=body.recipient_account_id,
            amount_inr=body.amount_inr,
            note=body.note,
            sender_device_code=body.sender_device_code,
            ttl_seconds=body.ttl_seconds,
            idempotency_key=body.idempotency_key,
        )
        return serialize_payment_request(pr, db)
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.post("/payments/{request_id}/inject")
def api_inject_payment(
    request_id: str,
    body: InjectPaymentRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    opts = body or InjectPaymentRequest()
    try:
        return inject_payment_into_mesh(
            db=db,
            request_id=request_id,
            ttl=opts.ttl,
            packet_loss_pct=opts.packet_loss_pct,
            hop_delay_ms=opts.hop_delay_ms,
            auto_settle=opts.auto_settle,
        )
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.post("/payments/bridge-submit")
def api_bridge_submit(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    """Direct bridge upload endpoint for submitting an encrypted packet envelope."""
    envelope = payload.get("envelope", payload)
    bridge_code = str(payload.get("bridge_device_code", "bridge-1"))
    try:
        return submit_encrypted_envelope(db=db, envelope=envelope, bridge_device_code=bridge_code)
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.get("/payments/{request_id}/status")
def api_payment_status(request_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    pr = db.execute(select(PaymentRequest).where(PaymentRequest.request_id == request_id)).scalar_one_or_none()
    if not pr:
        raise HTTPException(status_code=404, detail="Payment request not found.")
    return serialize_payment_request(pr, db)


@router.get("/transactions")
def list_transactions(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(Transaction).order_by(desc(Transaction.created_at)).limit(limit)).scalars().all()
    return [serialize_transaction(tx) for tx in rows]


@router.get("/ledger")
def list_ledger(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(LedgerEntry).order_by(desc(LedgerEntry.created_at)).limit(limit)).scalars().all()
    return [
        {
            "id": e.id,
            "transaction_ref": e.transaction.transaction_ref,
            "account_id": e.account_id,
            "account_number": e.account.account_number,
            "owner_name": e.account.user.full_name,
            "entry_type": e.entry_type,
            "amount_paise": e.amount_paise,
            "amount_inr": paise_to_inr_str(e.amount_paise),
            "balance_after_paise": e.balance_after_paise,
            "balance_after_inr": paise_to_inr_str(e.balance_after_paise),
            "description": e.description,
            "created_at": ensure_utc(e.created_at).isoformat(),
        }
        for e in rows
    ]


@router.get("/mesh/nodes")
def api_mesh_nodes(db: Session = Depends(get_db)) -> dict[str, Any]:
    return get_mesh_engine().get_topology(db)


@router.post("/mesh/nodes", status_code=201)
def api_add_mesh_node(body: MeshNodeCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    code = (body.device_code or f"node-{uuid.uuid4().hex[:6]}").strip().lower().replace(" ", "-")
    existing = db.execute(select(Device).where(Device.device_code == code)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail=f"Node '{code}' already exists.")

    pub = get_key_vault().ensure_device_keys(code)
    valid_neighbors = [
        nb for nb in body.neighbors if db.execute(select(Device.id).where(Device.device_code == nb)).first()
    ]
    if not valid_neighbors:
        # Auto-discover up to 2 online neighbors to keep graph connected.
        defaults = db.execute(select(Device).where(Device.is_online.is_(True)).limit(2)).scalars().all()
        valid_neighbors = [d.device_code for d in defaults]

    node = Device(
        device_code=code,
        name=body.name,
        owner_user_id=None,
        public_enc_key_b64=pub["public_enc_key_b64"],
        public_sig_key_b64=pub["public_sig_key_b64"],
        key_id=pub["key_id"],
        is_bridge=body.is_bridge or body.has_internet,
        is_online=body.is_online,
        has_internet=body.has_internet,
        position_x=body.position_x if body.position_x is not None else 460.0,
        position_y=body.position_y if body.position_y is not None else 60.0,
        neighbor_codes=valid_neighbors,
    )
    db.add(node)
    db.flush()

    # Maintain bidirectional adjacency.
    for nb_code in valid_neighbors:
        nb = db.execute(select(Device).where(Device.device_code == nb_code)).scalar_one_or_none()
        if nb and code not in (nb.neighbor_codes or []):
            nb.neighbor_codes = list(nb.neighbor_codes or []) + [code]

    record_mesh_event(db, "NODE_ADDED", f"Added mesh node '{body.name}' ({code}).", source_node=code, commit=True)
    return get_mesh_engine().get_topology(db)


@router.patch("/mesh/nodes/{device_code}")
def api_update_mesh_node(device_code: str, body: MeshNodePatch, db: Session = Depends(get_db)) -> dict[str, Any]:
    node = db.execute(select(Device).where(Device.device_code == device_code)).scalar_one_or_none()
    if not node:
        raise HTTPException(status_code=404, detail=f"Node '{device_code}' not found.")

    changes = []
    if body.is_online is not None:
        node.is_online = body.is_online
        changes.append(f"online={body.is_online}")
    if body.has_internet is not None:
        node.has_internet = body.has_internet
        if body.has_internet:
            node.is_bridge = True
        changes.append(f"internet={body.has_internet}")
    if body.is_bridge is not None:
        node.is_bridge = body.is_bridge
        changes.append(f"bridge={body.is_bridge}")
    if body.neighbors is not None:
        node.neighbor_codes = list(body.neighbors)
        changes.append(f"neighbors={len(body.neighbors)}")

    record_mesh_event(
        db,
        "NODE_UPDATED",
        f"Updated '{node.name}' ({device_code}): {', '.join(changes)}.",
        source_node=device_code,
        commit=True,
    )
    return get_mesh_engine().get_topology(db)


@router.delete("/mesh/nodes/{device_code}")
def api_remove_mesh_node(device_code: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    node = db.execute(select(Device).where(Device.device_code == device_code)).scalar_one_or_none()
    if not node:
        raise HTTPException(status_code=404, detail=f"Node '{device_code}' not found.")

    others = db.execute(select(Device).where(Device.device_code != device_code)).scalars().all()
    for other in others:
        if device_code in (other.neighbor_codes or []):
            other.neighbor_codes = [c for c in other.neighbor_codes if c != device_code]
    db.delete(node)
    record_mesh_event(db, "NODE_REMOVED", f"Removed mesh node '{device_code}'.", source_node=device_code, commit=True)
    return get_mesh_engine().get_topology(db)


@router.post("/mesh/pause")
def api_mesh_pause(paused: bool = True, db: Session = Depends(get_db)) -> dict[str, Any]:
    mesh = get_mesh_engine()
    mesh.paused = paused
    record_mesh_event(
        db,
        "MESH_PAUSED" if paused else "MESH_RESUMED",
        f"Mesh simulation {'paused' if paused else 'resumed'}.",
        commit=True,
    )
    return mesh.get_topology(db)


@router.post("/mesh/partition")
def api_mesh_partition(body: MeshPartitionRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    mesh = get_mesh_engine()
    mesh.set_partition(body.partition_enabled, body.group_a, body.group_b)
    record_mesh_event(
        db,
        "PARTITION_ENABLED" if body.partition_enabled else "PARTITION_HEALED",
        "Network partition enabled between edge devices and internet bridges."
        if body.partition_enabled
        else "Network partition healed; all links restored.",
        status="PARTITIONED" if body.partition_enabled else "OK",
        commit=True,
    )
    return mesh.get_topology(db)


@router.post("/mesh/simulate")
def api_mesh_simulate(body: MeshSimulateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        if body.request_id:
            return inject_payment_into_mesh(
                db=db,
                request_id=body.request_id,
                ttl=body.ttl,
                packet_loss_pct=body.packet_loss_pct,
                hop_delay_ms=body.hop_delay_ms,
                auto_settle=body.auto_settle,
            )

        # Create a demo encrypted packet between first two seeded accounts if none specified.
        accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
        if len(accounts) < 2:
            raise EntityNotFoundError("Seeded demo accounts missing.")
        pr = create_payment_request(
            db=db,
            sender_account_id=accounts[0].id,
            recipient_account_id=accounts[1].id,
            amount_inr="500.00",
            note="Live mesh simulation transfer",
            sender_device_code=body.source_node or "rahul-device",
        )
        return inject_payment_into_mesh(
            db=db,
            request_id=pr.request_id,
            ttl=body.ttl,
            packet_loss_pct=body.packet_loss_pct,
            hop_delay_ms=body.hop_delay_ms,
            auto_settle=body.auto_settle,
        )
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.post("/mesh/reset")
def api_mesh_reset(db: Session = Depends(get_db)) -> dict[str, Any]:
    mesh = get_mesh_engine()
    mesh.reset_runtime_state(db)
    return mesh.get_topology(db)


@router.post("/security/tamper")
def api_security_tamper(body: TamperRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return run_security_test(db, attack_type="tamper", request_id=body.request_id, tamper_field=body.field)
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.post("/security/replay")
def api_security_replay(body: ReplayRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    mode_map = {"replay_accepted": "replay", "reuse_nonce": "nonce", "expired": "expired"}
    attack = mode_map.get(body.mode, body.mode)
    try:
        return run_security_test(db, attack_type=attack, request_id=body.request_id)
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.post("/security/run")
def api_security_run(body: SecurityTestRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return run_security_test(
            db=db,
            attack_type=body.attack_type,
            request_id=body.request_id,
            tamper_field=body.tamper_field,
            sender_account_id=body.sender_account_id,
            recipient_account_id=body.recipient_account_id,
            amount_inr=body.amount_inr,
        )
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.get("/security/nonces")
def api_list_nonces(limit: int = Query(default=40, ge=1, le=200), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.execute(select(Nonce).order_by(desc(Nonce.consumed_at)).limit(limit)).scalars().all()
    return [
        {
            "nonce": n.nonce,
            "request_id": n.request_id,
            "sender_device_code": n.sender_device_code,
            "consumed_at": ensure_utc(n.consumed_at).isoformat(),
            "expires_at": ensure_utc(n.expires_at).isoformat(),
        }
        for n in rows
    ]


@router.post("/experiments/concurrency")
def api_run_concurrency(body: ConcurrencyExperimentRequest) -> dict[str, Any]:
    try:
        return run_concurrency_experiment(
            num_bridges=body.num_bridges,
            concurrent_submissions=body.concurrent_submissions,
            amount_inr=body.amount_inr,
            latency_ms=body.latency_ms,
            packet_loss_pct=body.packet_loss_pct,
            sender_account_id=body.sender_account_id,
            recipient_account_id=body.recipient_account_id,
        )
    except OfflinePayError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})


@router.post("/experiments/stop")
def api_stop_concurrency() -> dict[str, Any]:
    stop_active_experiment()
    return {"ok": True, "message": "Stop signal issued."}


@router.get("/logs")
def api_logs(
    kind: str = Query(default="all", pattern="^(all|security|mesh)$"),
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    if kind in {"all", "security"}:
        q = select(SecurityEvent).order_by(desc(SecurityEvent.created_at)).limit(limit)
        if event_type:
            q = q.where(SecurityEvent.event_type == event_type)
        for e in db.execute(q).scalars().all():
            entries.append(
                {
                    "id": f"sec-{e.id}",
                    "stream": "SECURITY",
                    "event_type": e.event_type,
                    "severity": e.severity,
                    "request_id": e.request_id,
                    "node": e.device_code,
                    "status": e.actual_result or e.severity,
                    "detail": e.detail,
                    "timestamp": ensure_utc(e.created_at).isoformat(),
                }
            )

    if kind in {"all", "mesh"}:
        q = select(MeshEvent).order_by(desc(MeshEvent.created_at)).limit(limit)
        if event_type:
            q = q.where(MeshEvent.event_type == event_type)
        for e in db.execute(q).scalars().all():
            entries.append(
                {
                    "id": f"mesh-{e.id}",
                    "stream": "MESH",
                    "event_type": e.event_type,
                    "severity": "INFO" if e.status not in {"FAILED", "LOST", "BLOCKED", "DROPPED"} else "WARNING",
                    "request_id": e.request_id,
                    "node": f"{e.source_node or ''} -> {e.target_node}" if e.target_node else e.source_node,
                    "status": e.status,
                    "detail": e.detail,
                    "timestamp": ensure_utc(e.created_at).isoformat(),
                }
            )

    entries.sort(key=lambda item: item["timestamp"], reverse=True)
    return entries[:limit]
