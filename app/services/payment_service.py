from __future__ import annotations

import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import (
    CryptoValidationError,
    EntityNotFoundError,
    ExpiredRequestError,
    InsufficientBalanceError,
    InvalidPaymentStateError,
    NonceReusedError,
    ReplayAttackError,
    SignatureInvalidError,
)
from app.crypto.engine import ENVELOPE_VERSION, HybridCryptoEngine, get_crypto_engine
from app.db.base import ensure_utc, utcnow
from app.db.session import is_postgres_session, lock_accounts_in_order
from app.mesh.engine import MeshNetworkEngine, get_mesh_engine
from app.models import (
    Account,
    Device,
    LedgerEntry,
    Nonce,
    Packet,
    PaymentRequest,
    PaymentStatus,
    Transaction,
)
from app.schemas.schemas import inr_to_paise, paise_to_inr_str
from app.services.audit import record_mesh_event, record_security_event
from app.services.ws_hub import ws_hub

# On SQLite, Python threads sharing the same DB file benefit from an immediate
# write lock acquisition + light retry on transient SQLITE_BUSY contention.
_sqlite_settlement_lock = threading.Lock()


def _begin_atomic_write(db: Session) -> None:
    if not is_postgres_session(db):
        if not db.in_transaction():
            db.execute(text("BEGIN IMMEDIATE"))


def _envelope_from_payment_request(pr: PaymentRequest) -> dict[str, str]:
    return {
        "version": ENVELOPE_VERSION,
        "key_id": pr.key_id,
        "packet_id": pr.packet_id,
        "request_id": pr.request_id,
        "sender_device_code": pr.sender_device_code,
        "ephemeral_pub_b64": pr.ephemeral_pub_b64,
        "iv_b64": pr.iv_b64,
        "ciphertext_b64": pr.ciphertext_b64,
        "tag_b64": pr.tag_b64,
        "aad_b64": pr.aad_b64,
        "payload_hash": pr.payload_hash,
        "signature_b64": pr.signature_b64,
    }


def _find_sender_device_for_account(db: Session, account: Account, requested_code: str | None) -> Device:
    if requested_code:
        dev = db.execute(select(Device).where(Device.device_code == requested_code)).scalar_one_or_none()
        if not dev:
            raise EntityNotFoundError(f"Sender device '{requested_code}' not found.", code="DEVICE_NOT_FOUND")
        return dev

    dev = (
        db.execute(select(Device).where(Device.owner_user_id == account.user_id).order_by(Device.id.asc()))
        .scalars()
        .first()
    )
    if dev:
        return dev
    fallback = db.execute(select(Device).order_by(Device.id.asc())).scalars().first()
    if not fallback:
        raise EntityNotFoundError("No mesh devices available.", code="DEVICE_NOT_FOUND")
    return fallback


def serialize_payment_request(pr: PaymentRequest, db: Session | None = None) -> dict[str, Any]:
    tx = pr.transaction
    return {
        "request_id": pr.request_id,
        "idempotency_key": pr.idempotency_key,
        "packet_id": pr.packet_id,
        "sender_account_id": pr.sender_account_id,
        "sender_name": pr.sender_account.user.full_name if pr.sender_account and pr.sender_account.user else None,
        "sender_account_number": pr.sender_account.account_number if pr.sender_account else None,
        "recipient_account_id": pr.recipient_account_id,
        "recipient_name": pr.recipient_account.user.full_name if pr.recipient_account and pr.recipient_account.user else None,
        "recipient_account_number": pr.recipient_account.account_number if pr.recipient_account else None,
        "sender_device_code": pr.sender_device_code,
        "amount_paise": pr.amount_paise,
        "amount_inr": paise_to_inr_str(pr.amount_paise),
        "note": pr.note,
        "nonce": pr.nonce,
        "status": pr.status,
        "bridge_device_code": pr.bridge_device_code,
        "rejection_reason": pr.rejection_reason,
        "created_at": ensure_utc(pr.created_at).isoformat(),
        "expires_at": ensure_utc(pr.expires_at).isoformat(),
        "updated_at": ensure_utc(pr.updated_at).isoformat(),
        "payload_hash": pr.payload_hash,
        "key_id": pr.key_id,
        "transaction_ref": tx.transaction_ref if tx else None,
        "transaction_status": tx.status if tx else None,
        "envelope": _envelope_from_payment_request(pr),
    }


def serialize_transaction(tx: Transaction) -> dict[str, Any]:
    return {
        "id": tx.id,
        "transaction_ref": tx.transaction_ref,
        "request_id": tx.payment_request.request_id if tx.payment_request else None,
        "idempotency_key": tx.idempotency_key,
        "sender_account_id": tx.sender_account_id,
        "sender_name": tx.sender_account.user.full_name if tx.sender_account and tx.sender_account.user else None,
        "sender_account_number": tx.sender_account.account_number if tx.sender_account else None,
        "recipient_account_id": tx.recipient_account_id,
        "recipient_name": tx.recipient_account.user.full_name if tx.recipient_account and tx.recipient_account.user else None,
        "recipient_account_number": tx.recipient_account.account_number if tx.recipient_account else None,
        "amount_paise": tx.amount_paise,
        "amount_inr": paise_to_inr_str(tx.amount_paise),
        "status": tx.status,
        "failure_reason": tx.failure_reason,
        "bridge_device_code": tx.bridge_device_code,
        "processed_at": ensure_utc(tx.processed_at).isoformat(),
        "created_at": ensure_utc(tx.created_at).isoformat(),
        "ledger_entries": [
            {
                "id": le.id,
                "account_id": le.account_id,
                "entry_type": le.entry_type,
                "amount_paise": le.amount_paise,
                "amount_inr": paise_to_inr_str(le.amount_paise),
                "balance_after_paise": le.balance_after_paise,
                "balance_after_inr": paise_to_inr_str(le.balance_after_paise),
                "description": le.description,
            }
            for le in tx.ledger_entries
        ],
    }


def create_payment_request(
    db: Session,
    sender_account_id: int,
    recipient_account_id: int,
    amount_inr: Decimal | str | int,
    note: str = "",
    sender_device_code: str | None = None,
    ttl_seconds: int | None = None,
    idempotency_key: str | None = None,
    created_at_override: datetime | None = None,
    expires_at_override: datetime | None = None,
    nonce_override: str | None = None,
    crypto: HybridCryptoEngine | None = None,
) -> PaymentRequest:
    if sender_account_id == recipient_account_id:
        raise InvalidPaymentStateError("Sender and recipient accounts must be different.")

    sender = db.execute(select(Account).where(Account.id == sender_account_id)).scalar_one_or_none()
    recipient = db.execute(select(Account).where(Account.id == recipient_account_id)).scalar_one_or_none()
    if not sender or not recipient:
        raise EntityNotFoundError("Sender or recipient account not found.", code="ACCOUNT_NOT_FOUND")

    amount_paise = inr_to_paise(amount_inr)
    device = _find_sender_device_for_account(db, sender, sender_device_code)

    settings = get_settings()
    ttl = ttl_seconds or settings.payment_ttl_seconds
    now = ensure_utc(created_at_override) if created_at_override else utcnow()
    expires_at = ensure_utc(expires_at_override) if expires_at_override else (now + timedelta(seconds=ttl))

    request_id = f"REQ-{uuid.uuid4().hex[:12].upper()}"
    packet_id = f"PKT-{uuid.uuid4().hex[:10].upper()}"
    nonce = nonce_override or f"N-{secrets.token_urlsafe(18)}"
    idem_key = idempotency_key or f"IDEM-{uuid.uuid4().hex}"

    # Canonical payment payload encrypted inside AES-256-GCM.
    payload = {
        "request_id": request_id,
        "idempotency_key": idem_key,
        "sender_account_id": sender.id,
        "sender_account_number": sender.account_number,
        "recipient_account_id": recipient.id,
        "recipient_account_number": recipient.account_number,
        "sender_device_code": device.device_code,
        "amount_paise": amount_paise,
        "currency": "INR",
        "note": note.strip(),
        "nonce": nonce,
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
    }

    engine = crypto or get_crypto_engine()
    envelope = engine.encrypt_and_sign(
        payload=payload,
        sender_device_code=device.device_code,
        packet_id=packet_id,
    )

    pr = PaymentRequest(
        request_id=request_id,
        idempotency_key=idem_key,
        sender_account_id=sender.id,
        recipient_account_id=recipient.id,
        sender_device_code=device.device_code,
        amount_paise=amount_paise,
        note=note.strip(),
        nonce=nonce,
        status=PaymentStatus.CREATED.value,
        created_at=now,
        expires_at=expires_at,
        packet_id=packet_id,
        key_id=envelope["key_id"],
        payload_hash=envelope["payload_hash"],
        ephemeral_pub_b64=envelope["ephemeral_pub_b64"],
        iv_b64=envelope["iv_b64"],
        ciphertext_b64=envelope["ciphertext_b64"],
        tag_b64=envelope["tag_b64"],
        aad_b64=envelope["aad_b64"],
        signature_b64=envelope["signature_b64"],
    )
    db.add(pr)
    db.flush()

    db.add(
        Packet(
            packet_id=packet_id,
            request_id=request_id,
            origin_node=device.device_code,
            current_node=device.device_code,
            initial_ttl=settings.default_mesh_ttl,
            ttl=settings.default_mesh_ttl,
            hop_count=0,
            path_json=[device.device_code],
            payload_digest=envelope["payload_hash"],
            status="CREATED",
        )
    )

    record_security_event(
        db,
        event_type="PAYMENT_CREATED",
        detail=f"Created payment request {request_id} (INR {paise_to_inr_str(amount_paise)}) from {sender.user.full_name} to {recipient.user.full_name}.",
        request_id=request_id,
        device_code=device.device_code,
    )
    record_security_event(
        db,
        event_type="PACKET_ENCRYPTED",
        detail=f"Encrypted {packet_id} using X25519 + HKDF-SHA256 + AES-256-GCM and signed with Ed25519 ({device.key_id}).",
        request_id=request_id,
        device_code=device.device_code,
    )

    db.commit()
    db.refresh(pr)
    ws_hub.broadcast_sync(
        "payments",
        "PAYMENT_CREATED",
        {"request_id": pr.request_id, "status": pr.status, "amount_inr": paise_to_inr_str(pr.amount_paise)},
    )
    return pr


def _build_receipt(pr: PaymentRequest, tx: Transaction, duplicate: bool, crypto: HybridCryptoEngine) -> dict[str, Any]:
    body = {
        "request_id": pr.request_id,
        "transaction_ref": tx.transaction_ref,
        "status": tx.status,
        "amount_paise": tx.amount_paise,
        "duplicate": duplicate,
        "bridge_device_code": tx.bridge_device_code,
        "processed_at": ensure_utc(tx.processed_at).isoformat(),
    }
    return {"receipt": body, "server_signature_b64": crypto.sign_receipt(body)}


def submit_encrypted_envelope(
    db: Session,
    envelope: dict[str, Any],
    bridge_device_code: str = "bridge-1",
    crypto: HybridCryptoEngine | None = None,
    treat_duplicate_as_replay: bool = False,
    skip_signature: bool = False,
) -> dict[str, Any]:
    """Validates, deduplicates, checks replay/nonce, and atomically settles an encrypted packet.

    CRITICAL GUARANTEE:
    Even when 100 concurrent bridge threads submit the identical packet simultaneously,
    PostgreSQL UNIQUE constraints (idempotency_key, payment_request_id, nonce) + row-level
    locking (SELECT ... FOR UPDATE in sorted account order) ensure EXACTLY ONE debit & credit.
    """
    engine = crypto or get_crypto_engine()
    settings = get_settings()
    request_id_hint = str(envelope.get("request_id", ""))
    sender_device_code = str(envelope.get("sender_device_code", ""))

    # 1. Authenticate sender device public key from DB.
    device = db.execute(select(Device).where(Device.device_code == sender_device_code)).scalar_one_or_none()
    if not device:
        record_security_event(
            db,
            event_type="SIGNATURE_REJECTED",
            severity="HIGH",
            attack_type="UNKNOWN_DEVICE",
            request_id=request_id_hint or None,
            device_code=sender_device_code or None,
            expected_result="REJECTED",
            actual_result="REJECTED",
            detail=f"Unknown sender device '{sender_device_code}' — public key not registered.",
            commit=True,
        )
        raise CryptoValidationError(f"Sender device '{sender_device_code}' is not registered.", code="UNKNOWN_DEVICE")

    # 2. Verify Ed25519 signature + decrypt AES-256-GCM.
    try:
        payload = engine.verify_and_decrypt(
            envelope=envelope,
            sender_public_sig_key_b64=device.public_sig_key_b64,
            skip_signature=skip_signature,
        )
    except SignatureInvalidError as exc:
        record_security_event(
            db,
            event_type="SIGNATURE_REJECTED",
            severity="HIGH",
            attack_type="SIGNATURE_TAMPERING",
            request_id=request_id_hint or None,
            device_code=sender_device_code,
            expected_result="REJECTED",
            actual_result="REJECTED",
            detail=exc.message,
            commit=True,
        )
        raise
    except CryptoValidationError as exc:
        record_security_event(
            db,
            event_type="CIPHERTEXT_REJECTED",
            severity="HIGH",
            attack_type="CIPHERTEXT_TAMPERING",
            request_id=request_id_hint or None,
            device_code=sender_device_code,
            expected_result="REJECTED",
            actual_result="REJECTED",
            detail=exc.message,
            commit=True,
        )
        raise

    record_security_event(
        db,
        event_type="SIGNATURE_VERIFIED",
        detail=f"Ed25519 signature and AES-256-GCM tag verified for {payload.get('request_id')} via {bridge_device_code}.",
        request_id=str(payload.get("request_id")),
        device_code=bridge_device_code,
        commit=True,
    )

    request_id = str(payload["request_id"])
    idempotency_key = str(payload["idempotency_key"])
    nonce_value = str(payload["nonce"])
    amount_paise = int(payload["amount_paise"])
    sender_account_id = int(payload["sender_account_id"])
    recipient_account_id = int(payload["recipient_account_id"])
    created_at = ensure_utc(datetime.fromisoformat(str(payload["created_at"])))
    expires_at = ensure_utc(datetime.fromisoformat(str(payload["expires_at"])))

    # 3. Validate packet timestamp freshness & expiration.
    now = utcnow()
    if now > expires_at:
        pr_exp = db.execute(select(PaymentRequest).where(PaymentRequest.request_id == request_id)).scalar_one_or_none()
        if pr_exp and pr_exp.status not in {PaymentStatus.SUCCESS.value, PaymentStatus.FAILED.value}:
            pr_exp.status = PaymentStatus.EXPIRED.value
            pr_exp.rejection_reason = "Payment request expired before bridge settlement."
        record_security_event(
            db,
            event_type="REQUEST_EXPIRED",
            severity="WARNING",
            attack_type="EXPIRED_REQUEST",
            request_id=request_id,
            device_code=bridge_device_code,
            expected_result="REJECTED",
            actual_result="REJECTED",
            detail=f"Expired payment request {request_id} rejected (expired at {expires_at.isoformat()}).",
            commit=True,
        )
        raise ExpiredRequestError(f"Payment request {request_id} expired at {expires_at.isoformat()}.")

    if created_at > now + timedelta(seconds=settings.freshness_max_skew_seconds):
        record_security_event(
            db,
            event_type="FRESHNESS_REJECTED",
            severity="WARNING",
            attack_type="FUTURE_TIMESTAMP",
            request_id=request_id,
            device_code=bridge_device_code,
            expected_result="REJECTED",
            actual_result="REJECTED",
            detail=f"Request {request_id} timestamp is too far in the future.",
            commit=True,
        )
        raise ExpiredRequestError("Payment request timestamp exceeds allowed clock skew window.")

    # 4. Critical atomic section: idempotency check, nonce consumption, and double-entry settlement.
    def _execute_atomic() -> dict[str, Any]:
        # Roll back any stale read transaction before acquiring SQLite write lock.
        if not is_postgres_session(db):
            db.rollback()
            _begin_atomic_write(db)

        # Check idempotency FIRST (if already executed, return original result!).
        existing_tx = db.execute(
            select(Transaction).where(Transaction.idempotency_key == idempotency_key)
        ).scalar_one_or_none()
        if existing_tx:
            if treat_duplicate_as_replay:
                record_security_event(
                    db,
                    event_type="REPLAY_DETECTED",
                    severity="HIGH",
                    attack_type="REPLAY_ATTACK",
                    request_id=request_id,
                    device_code=bridge_device_code,
                    expected_result="REJECTED",
                    actual_result="REJECTED",
                    detail=f"Replay attack blocked: packet {request_id} was already settled as {existing_tx.transaction_ref}.",
                    commit=True,
                )
                raise ReplayAttackError(
                    f"Replay detected: payment {request_id} already executed as {existing_tx.transaction_ref}."
                )
            pr_existing = db.execute(select(PaymentRequest).where(PaymentRequest.id == existing_tx.payment_request_id)).scalar_one()
            record_security_event(
                db,
                event_type="DUPLICATE_REQUEST",
                severity="INFO",
                attack_type="DUPLICATE_DELIVERY",
                request_id=request_id,
                device_code=bridge_device_code,
                expected_result="DEDUPLICATED",
                actual_result="DEDUPLICATED",
                detail=f"Duplicate bridge submission for {request_id} via {bridge_device_code}; returned existing {existing_tx.transaction_ref}.",
                commit=True,
            )
            return {
                "duplicate": True,
                "status": existing_tx.status,
                "transaction": serialize_transaction(existing_tx),
                "signed_receipt": _build_receipt(pr_existing, existing_tx, True, engine),
                "message": "Duplicate request safely deduplicated; original transaction returned.",
            }

        # Check persistent nonce table (separate defense-in-depth layer from idempotency!).
        existing_nonce = db.execute(select(Nonce).where(Nonce.nonce == nonce_value)).scalar_one_or_none()
        if existing_nonce:
            record_security_event(
                db,
                event_type="NONCE_REJECTED",
                severity="HIGH",
                attack_type="NONCE_REUSE",
                request_id=request_id,
                device_code=bridge_device_code,
                expected_result="REJECTED",
                actual_result="REJECTED",
                detail=f"Nonce reuse blocked for {request_id}; nonce already consumed by {existing_nonce.request_id}.",
                commit=True,
            )
            raise NonceReusedError(f"Nonce already consumed by request {existing_nonce.request_id}.")

        # Ensure PaymentRequest row exists (support synthetic/lab requests too).
        pr = db.execute(select(PaymentRequest).where(PaymentRequest.request_id == request_id)).scalar_one_or_none()
        if not pr:
            pr = PaymentRequest(
                request_id=request_id,
                idempotency_key=idempotency_key,
                sender_account_id=sender_account_id,
                recipient_account_id=recipient_account_id,
                sender_device_code=sender_device_code,
                amount_paise=amount_paise,
                note=str(payload.get("note", "")),
                nonce=nonce_value,
                status=PaymentStatus.PROCESSING.value,
                created_at=created_at,
                expires_at=expires_at,
                packet_id=str(envelope["packet_id"]),
                key_id=str(envelope["key_id"]),
                payload_hash=str(envelope.get("payload_hash", "")),
                ephemeral_pub_b64=str(envelope["ephemeral_pub_b64"]),
                iv_b64=str(envelope["iv_b64"]),
                ciphertext_b64=str(envelope["ciphertext_b64"]),
                tag_b64=str(envelope["tag_b64"]),
                aad_b64=str(envelope["aad_b64"]),
                signature_b64=str(envelope["signature_b64"]),
            )
            db.add(pr)
            db.flush()
        else:
            pr.status = PaymentStatus.PROCESSING.value
            pr.bridge_device_code = bridge_device_code

        # Atomically consume nonce first (enforced by UNIQUE constraint in DB).
        db.add(
            Nonce(
                nonce=nonce_value,
                request_id=request_id,
                sender_device_code=sender_device_code,
                consumed_at=now,
                expires_at=expires_at,
            )
        )
        db.flush()

        # Lock accounts in ascending ID order to eliminate deadlocks.
        locked = lock_accounts_in_order(db, [sender_account_id, recipient_account_id])
        sender_acc = locked.get(sender_account_id)
        recipient_acc = locked.get(recipient_account_id)
        if not sender_acc or not recipient_acc:
            db.rollback()
            raise EntityNotFoundError("Account missing during settlement.", code="ACCOUNT_NOT_FOUND")

        tx_ref = f"TXN-{uuid.uuid4().hex[:12].upper()}"

        # Insufficient balance check — record FAILED transaction atomically without touching balances.
        if sender_acc.balance_paise < amount_paise:
            reason = (
                f"Insufficient balance: available INR {paise_to_inr_str(sender_acc.balance_paise)}, "
                f"required INR {paise_to_inr_str(amount_paise)}."
            )
            tx = Transaction(
                transaction_ref=tx_ref,
                payment_request_id=pr.id,
                idempotency_key=idempotency_key,
                sender_account_id=sender_acc.id,
                recipient_account_id=recipient_acc.id,
                amount_paise=amount_paise,
                status=PaymentStatus.FAILED.value,
                failure_reason=reason,
                bridge_device_code=bridge_device_code,
                processed_at=now,
            )
            db.add(tx)
            pr.status = PaymentStatus.FAILED.value
            pr.rejection_reason = reason
            pr.bridge_device_code = bridge_device_code
            record_security_event(
                db,
                event_type="PAYMENT_FAILED",
                severity="WARNING",
                request_id=request_id,
                device_code=bridge_device_code,
                detail=f"{tx_ref} failed: {reason}",
            )
            db.commit()
            db.refresh(tx)
            return {
                "duplicate": False,
                "status": PaymentStatus.FAILED.value,
                "transaction": serialize_transaction(tx),
                "signed_receipt": _build_receipt(pr, tx, False, engine),
                "message": reason,
            }

        # Atomic double-entry transfer: debit sender, credit recipient, write 2 ledger entries.
        sender_acc.balance_paise -= amount_paise
        recipient_acc.balance_paise += amount_paise

        tx = Transaction(
            transaction_ref=tx_ref,
            payment_request_id=pr.id,
            idempotency_key=idempotency_key,
            sender_account_id=sender_acc.id,
            recipient_account_id=recipient_acc.id,
            amount_paise=amount_paise,
            status=PaymentStatus.SUCCESS.value,
            bridge_device_code=bridge_device_code,
            processed_at=now,
        )
        db.add(tx)
        db.flush()

        db.add(
            LedgerEntry(
                transaction_id=tx.id,
                account_id=sender_acc.id,
                entry_type="DEBIT",
                amount_paise=amount_paise,
                balance_after_paise=sender_acc.balance_paise,
                description=f"Transfer to {recipient_acc.account_number} ({request_id})",
            )
        )
        db.add(
            LedgerEntry(
                transaction_id=tx.id,
                account_id=recipient_acc.id,
                entry_type="CREDIT",
                amount_paise=amount_paise,
                balance_after_paise=recipient_acc.balance_paise,
                description=f"Transfer from {sender_acc.account_number} ({request_id})",
            )
        )

        pr.status = PaymentStatus.SUCCESS.value
        pr.bridge_device_code = bridge_device_code
        pr.rejection_reason = None

        record_security_event(
            db,
            event_type="PAYMENT_SUCCESS",
            detail=f"Settled {tx_ref}: INR {paise_to_inr_str(amount_paise)} from {sender_acc.account_number} to {recipient_acc.account_number} via {bridge_device_code}.",
            request_id=request_id,
            device_code=bridge_device_code,
        )
        db.commit()
        db.refresh(tx)

        result = {
            "duplicate": False,
            "status": PaymentStatus.SUCCESS.value,
            "transaction": serialize_transaction(tx),
            "signed_receipt": _build_receipt(pr, tx, False, engine),
            "message": "Transaction settled atomically with double-entry ledger.",
        }
        ws_hub.broadcast_sync(
            "payments",
            "PAYMENT_SUCCESS",
            {
                "request_id": request_id,
                "transaction_ref": tx_ref,
                "amount_inr": paise_to_inr_str(amount_paise),
                "bridge": bridge_device_code,
            },
        )
        return result

    # Execute with integrity-error deduplication fallback for Postgres/multi-thread races.
    try:
        if not is_postgres_session(db):
            with _sqlite_settlement_lock:
                return _execute_atomic()
        return _execute_atomic()
    except IntegrityError:
        db.rollback()
        # Race loser: check whether idempotency key or nonce won.
        existing_tx = db.execute(
            select(Transaction).where(Transaction.idempotency_key == idempotency_key)
        ).scalar_one_or_none()
        if existing_tx:
            if treat_duplicate_as_replay:
                record_security_event(
                    db,
                    event_type="REPLAY_DETECTED",
                    severity="HIGH",
                    attack_type="REPLAY_ATTACK",
                    request_id=request_id,
                    device_code=bridge_device_code,
                    expected_result="REJECTED",
                    actual_result="REJECTED",
                    detail=f"Concurrent replay blocked by DB UNIQUE constraint for {request_id}.",
                    commit=True,
                )
                raise ReplayAttackError(f"Replay detected for {request_id}.")
            pr_existing = db.execute(select(PaymentRequest).where(PaymentRequest.id == existing_tx.payment_request_id)).scalar_one()
            record_security_event(
                db,
                event_type="DUPLICATE_REQUEST",
                detail=f"Concurrent duplicate safely caught by DB UNIQUE constraint for {request_id}.",
                request_id=request_id,
                device_code=bridge_device_code,
                commit=True,
            )
            return {
                "duplicate": True,
                "status": existing_tx.status,
                "transaction": serialize_transaction(existing_tx),
                "signed_receipt": _build_receipt(pr_existing, existing_tx, True, engine),
                "message": "Concurrent duplicate safely deduplicated via database UNIQUE constraint.",
            }
        record_security_event(
            db,
            event_type="NONCE_REJECTED",
            severity="HIGH",
            attack_type="NONCE_REUSE",
            request_id=request_id,
            device_code=bridge_device_code,
            expected_result="REJECTED",
            actual_result="REJECTED",
            detail=f"Concurrent nonce reuse caught by DB UNIQUE constraint for {request_id}.",
            commit=True,
        )
        raise NonceReusedError("Nonce was already consumed concurrently.")


def inject_payment_into_mesh(
    db: Session,
    request_id: str,
    ttl: int = 5,
    packet_loss_pct: float = 0.0,
    hop_delay_ms: int = 60,
    auto_settle: bool = True,
    mesh: MeshNetworkEngine | None = None,
    crypto: HybridCryptoEngine | None = None,
) -> dict[str, Any]:
    pr = db.execute(select(PaymentRequest).where(PaymentRequest.request_id == request_id)).scalar_one_or_none()
    if not pr:
        raise EntityNotFoundError(f"Payment request '{request_id}' not found.", code="PAYMENT_NOT_FOUND")

    pr.status = PaymentStatus.IN_MESH.value
    db.commit()

    mesh_engine = mesh or get_mesh_engine()
    prop = mesh_engine.propagate_packet(
        db=db,
        packet_id=pr.packet_id,
        request_id=pr.request_id,
        origin_node=pr.sender_device_code,
        payload_digest=pr.payload_hash,
        ttl=ttl,
        packet_loss_pct=packet_loss_pct,
        hop_delay_ms=hop_delay_ms,
    )

    settlement: dict[str, Any] | None = None
    duplicate_bridge_results: list[dict[str, Any]] = []

    if prop.delivered and prop.winning_bridge:
        pr.status = PaymentStatus.RECEIVED_BY_BRIDGE.value
        pr.bridge_device_code = prop.winning_bridge
        db.commit()

        if auto_settle:
            pr.status = PaymentStatus.VALIDATING.value
            db.commit()
            envelope = _envelope_from_payment_request(pr)
            try:
                settlement = submit_encrypted_envelope(
                    db=db,
                    envelope=envelope,
                    bridge_device_code=prop.winning_bridge,
                    crypto=crypto,
                )
                # Demonstrate multi-bridge duplicate arrival safety.
                for extra_bridge in prop.reached_bridges:
                    if extra_bridge == prop.winning_bridge:
                        continue
                    dup_res = submit_encrypted_envelope(
                        db=db,
                        envelope=envelope,
                        bridge_device_code=extra_bridge,
                        crypto=crypto,
                    )
                    duplicate_bridge_results.append(
                        {"bridge": extra_bridge, "duplicate": dup_res["duplicate"], "status": dup_res["status"]}
                    )

                # Simulate signed receipt travelling back along reverse path to sender.
                if prop.return_path and len(prop.return_path) > 1:
                    for i in range(len(prop.return_path) - 1):
                        record_mesh_event(
                            db,
                            "RECEIPT_RETURNED",
                            f"Signed receipt relayed {prop.return_path[i]} -> {prop.return_path[i + 1]}.",
                            packet_id=pr.packet_id,
                            request_id=pr.request_id,
                            source_node=prop.return_path[i],
                            target_node=prop.return_path[i + 1],
                            hop=i + 1,
                            status=settlement["status"],
                        )
                    db.commit()
            except (ExpiredRequestError, CryptoValidationError, ReplayAttackError, NonceReusedError) as exc:
                db.refresh(pr)
                if pr.status not in {PaymentStatus.EXPIRED.value, PaymentStatus.SUCCESS.value}:
                    pr.status = PaymentStatus.REJECTED.value
                pr.rejection_reason = exc.message
                db.commit()
                settlement = {"duplicate": False, "status": pr.status, "error": exc.message, "code": exc.code}
    else:
        pr.status = PaymentStatus.FAILED.value if prop.status in {"ORIGIN_OFFLINE"} else PaymentStatus.IN_MESH.value
        if prop.status == "NO_BRIDGE_REACHED":
            pr.rejection_reason = "No online internet bridge reachable (TTL exhausted or mesh partitioned)."
        db.commit()

    db.refresh(pr)
    return {
        "payment": serialize_payment_request(pr),
        "mesh": {
            "packet_id": prop.packet_id,
            "delivered": prop.delivered,
            "status": prop.status,
            "origin_node": prop.origin_node,
            "winning_bridge": prop.winning_bridge,
            "reached_bridges": prop.reached_bridges,
            "best_path": prop.best_path,
            "return_path": prop.return_path,
            "hops": prop.hops,
            "duplicate_suppressions": prop.duplicate_suppressions,
            "ttl_drops": prop.ttl_drops,
            "loss_drops": prop.loss_drops,
        },
        "settlement": settlement,
        "duplicate_bridge_deliveries": duplicate_bridge_results,
    }
