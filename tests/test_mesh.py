from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto.engine import HybridCryptoEngine
from app.mesh.engine import MeshNetworkEngine
from app.models import Account, Device
from app.services.payment_service import create_payment_request


def test_mesh_forwarding_reaches_bridges_and_suppresses_duplicates(
    db: Session, crypto_engine: HybridCryptoEngine
) -> None:
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    pr = create_payment_request(db, accounts[0].id, accounts[1].id, "250.00", crypto=crypto_engine)
    mesh = MeshNetworkEngine()
    res = mesh.propagate_packet(db, pr.packet_id, pr.request_id, "rahul-device", pr.payload_hash, ttl=5, rng_seed=42)
    assert res.delivered is True
    assert len(res.reached_bridges) >= 1
    assert res.best_path[0] == "rahul-device"
    assert res.best_path[-1] == res.winning_bridge
    assert res.duplicate_suppressions > 0


def test_mesh_ttl_expiration_prevents_forwarding(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    pr = create_payment_request(db, accounts[0].id, accounts[1].id, "100.00", crypto=crypto_engine)
    mesh = MeshNetworkEngine()
    # From rahul-device, nearest bridge is 3 hops away; TTL=1 cannot reach any bridge.
    res = mesh.propagate_packet(db, pr.packet_id, pr.request_id, "rahul-device", pr.payload_hash, ttl=1, rng_seed=1)
    assert res.delivered is False
    assert res.ttl_drops >= 1
    assert res.status == "NO_BRIDGE_REACHED"


def test_mesh_partition_isolates_bridges(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    pr = create_payment_request(db, accounts[0].id, accounts[1].id, "100.00", crypto=crypto_engine)
    mesh = MeshNetworkEngine()
    mesh.set_partition(
        True,
        group_a=["rahul-device", "aman-device", "priya-device", "relay-5"],
        group_b=["john-device", "relay-6", "relay-7", "bridge-1", "bridge-2"],
    )
    res = mesh.propagate_packet(db, pr.packet_id, pr.request_id, "rahul-device", pr.payload_hash, ttl=6, rng_seed=7)
    assert res.delivered is False
    assert res.status == "NO_BRIDGE_REACHED"


def test_offline_origin_node_rejected(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    pr = create_payment_request(db, accounts[0].id, accounts[1].id, "100.00", crypto=crypto_engine)
    dev = db.execute(select(Device).where(Device.device_code == "rahul-device")).scalar_one()
    dev.is_online = False
    db.commit()

    mesh = MeshNetworkEngine()
    res = mesh.propagate_packet(db, pr.packet_id, pr.request_id, "rahul-device", pr.payload_hash, ttl=5)
    assert res.delivered is False
    assert res.status == "ORIGIN_OFFLINE"
