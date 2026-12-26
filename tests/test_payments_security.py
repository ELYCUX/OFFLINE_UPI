from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.exceptions import ExpiredRequestError, NonceReusedError, ReplayAttackError
from app.crypto.engine import HybridCryptoEngine
from app.db.base import utcnow
from app.models import Account, LedgerEntry, Transaction
from app.services.payment_service import (
    _envelope_from_payment_request,
    create_payment_request,
    submit_encrypted_envelope,
)


def _accounts(db: Session) -> tuple[Account, Account]:
    rows = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    return rows[0], rows[1]


def test_atomic_double_entry_settlement(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    sender, recipient = _accounts(db)
    s_before, r_before = sender.balance_paise, recipient.balance_paise

    pr = create_payment_request(db, sender.id, recipient.id, "500.00", crypto=crypto_engine)
    res = submit_encrypted_envelope(db, _envelope_from_payment_request(pr), bridge_device_code="bridge-1", crypto=crypto_engine)
    assert res["status"] == "SUCCESS"
    assert res["duplicate"] is False

    db.refresh(sender)
    db.refresh(recipient)
    assert sender.balance_paise == s_before - 50000
    assert recipient.balance_paise == r_before + 50000

    entries = db.execute(select(LedgerEntry)).scalars().all()
    assert len(entries) == 2
    assert sum(e.amount_paise for e in entries if e.entry_type == "DEBIT") == 50000
    assert sum(e.amount_paise for e in entries if e.entry_type == "CREDIT") == 50000


def test_insufficient_balance_fails_cleanly(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    sender, recipient = _accounts(db)
    s_before, r_before = sender.balance_paise, recipient.balance_paise

    pr = create_payment_request(db, sender.id, recipient.id, "99999.00", crypto=crypto_engine)
    res = submit_encrypted_envelope(db, _envelope_from_payment_request(pr), bridge_device_code="bridge-1", crypto=crypto_engine)
    assert res["status"] == "FAILED"

    db.refresh(sender)
    db.refresh(recipient)
    assert sender.balance_paise == s_before
    assert recipient.balance_paise == r_before
    assert db.execute(select(func.count(LedgerEntry.id))).scalar_one() == 0


def test_expired_packet_rejected(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    sender, recipient = _accounts(db)
    past = utcnow() - timedelta(minutes=10)
    pr = create_payment_request(
        db,
        sender.id,
        recipient.id,
        "100.00",
        created_at_override=past - timedelta(minutes=5),
        expires_at_override=past,
        crypto=crypto_engine,
    )
    with pytest.raises(ExpiredRequestError):
        submit_encrypted_envelope(db, _envelope_from_payment_request(pr), bridge_device_code="bridge-1", crypto=crypto_engine)


def test_replay_attack_rejected(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    sender, recipient = _accounts(db)
    pr = create_payment_request(db, sender.id, recipient.id, "150.00", crypto=crypto_engine)
    env = _envelope_from_payment_request(pr)

    first = submit_encrypted_envelope(db, env, bridge_device_code="bridge-1", crypto=crypto_engine)
    assert first["status"] == "SUCCESS"

    with pytest.raises(ReplayAttackError):
        submit_encrypted_envelope(
            db, env, bridge_device_code="attacker", crypto=crypto_engine, treat_duplicate_as_replay=True
        )


def test_reused_nonce_rejected_with_distinct_request_id(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    sender, recipient = _accounts(db)
    baseline = create_payment_request(db, sender.id, recipient.id, "100.00", crypto=crypto_engine)
    submit_encrypted_envelope(db, _envelope_from_payment_request(baseline), bridge_device_code="bridge-1", crypto=crypto_engine)

    now = utcnow()
    evil_payload = {
        "request_id": f"REQ-{uuid.uuid4().hex[:10].upper()}",
        "idempotency_key": f"IDEM-{uuid.uuid4().hex}",
        "sender_account_id": sender.id,
        "recipient_account_id": recipient.id,
        "sender_device_code": baseline.sender_device_code,
        "amount_paise": 10000,
        "currency": "INR",
        "note": "Reused nonce",
        "nonce": baseline.nonce,
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=5)).isoformat(),
    }
    evil_env = crypto_engine.encrypt_and_sign(evil_payload, baseline.sender_device_code, f"PKT-{uuid.uuid4().hex[:8].upper()}")
    with pytest.raises(NonceReusedError):
        submit_encrypted_envelope(db, evil_env, bridge_device_code="bridge-1", crypto=crypto_engine)


def test_duplicate_idempotency_returns_same_transaction(db: Session, crypto_engine: HybridCryptoEngine) -> None:
    sender, recipient = _accounts(db)
    pr = create_payment_request(db, sender.id, recipient.id, "200.00", crypto=crypto_engine)
    env = _envelope_from_payment_request(pr)

    r1 = submit_encrypted_envelope(db, env, bridge_device_code="bridge-1", crypto=crypto_engine)
    r2 = submit_encrypted_envelope(db, env, bridge_device_code="bridge-2", crypto=crypto_engine)
    assert r1["duplicate"] is False
    assert r2["duplicate"] is True
    assert r1["transaction"]["transaction_ref"] == r2["transaction"]["transaction_ref"]


@pytest.mark.parametrize("num_threads", [2, 10, 50, 100])
def test_concurrent_duplicate_submissions_exactly_once(
    db_factory: sessionmaker,
    crypto_engine: HybridCryptoEngine,
    num_threads: int,
) -> None:
    with db_factory() as init_db:
        sender, recipient = _accounts(init_db)
        sender_id, recipient_id = sender.id, recipient.id
        s_before, r_before = sender.balance_paise, recipient.balance_paise
        pr = create_payment_request(init_db, sender_id, recipient_id, "250.00", crypto=crypto_engine)
        env = _envelope_from_payment_request(pr)
        pr_pk = pr.id

    barrier = threading.Barrier(num_threads)

    def _submit(i: int) -> dict:
        barrier.wait(timeout=15.0)
        with db_factory() as worker_db:
            return submit_encrypted_envelope(
                worker_db,
                dict(env),
                bridge_device_code=f"bridge-race-{i % 5}",
                crypto=crypto_engine,
            )

    with ThreadPoolExecutor(max_workers=num_threads) as pool:
        results = list(pool.map(_submit, range(num_threads)))

    assert sum(1 for r in results if not r["duplicate"]) == 1
    assert sum(1 for r in results if r["duplicate"]) == num_threads - 1

    refs = {r["transaction"]["transaction_ref"] for r in results}
    assert len(refs) == 1

    with db_factory() as check_db:
        tx_count = check_db.execute(
            select(func.count(Transaction.id)).where(Transaction.payment_request_id == pr_pk)
        ).scalar_one()
        debit_count = check_db.execute(
            select(func.count(LedgerEntry.id)).where(LedgerEntry.entry_type == "DEBIT")
        ).scalar_one()
        credit_count = check_db.execute(
            select(func.count(LedgerEntry.id)).where(LedgerEntry.entry_type == "CREDIT")
        ).scalar_one()
        sender_after = check_db.execute(select(Account).where(Account.id == sender_id)).scalar_one()
        recipient_after = check_db.execute(select(Account).where(Account.id == recipient_id)).scalar_one()

        assert tx_count == 1
        assert debit_count == 1
        assert credit_count == 1
        assert sender_after.balance_paise == s_before - 25000
        assert recipient_after.balance_paise == r_before + 25000
