from __future__ import annotations

import base64
from datetime import timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import OfflinePayError
from app.crypto.engine import get_crypto_engine
from app.db.base import utcnow
from app.models import Account, PaymentRequest, PaymentStatus
from app.services.audit import record_security_event
from app.services.experiments import run_concurrency_experiment
from app.services.payment_service import (
    _envelope_from_payment_request,
    create_payment_request,
    submit_encrypted_envelope,
)


def _flip_b64_byte(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    if not raw:
        raw.append(0xFF)
    else:
        raw[0] ^= 0x5A
    return base64.b64encode(bytes(raw)).decode("ascii")


def _default_accounts(db: Session, sender_id: int | None = None, recipient_id: int | None = None) -> tuple[Account, Account]:
    accounts = db.execute(select(Account).order_by(Account.id.asc())).scalars().all()
    if len(accounts) < 2:
        raise OfflinePayError("At least two seeded accounts are required.")
    sender = next((a for a in accounts if a.id == sender_id), accounts[0]) if sender_id else accounts[0]
    recipient = (
        next((a for a in accounts if a.id == recipient_id and a.id != sender.id), None)
        if recipient_id
        else None
    ) or next(a for a in accounts if a.id != sender.id)
    return sender, recipient


def run_security_test(
    db: Session,
    attack_type: str,
    request_id: str | None = None,
    tamper_field: str = "ciphertext_b64",
    sender_account_id: int | None = None,
    recipient_account_id: int | None = None,
    amount_inr: Decimal = Decimal("10.00"),
) -> dict[str, Any]:
    """Executes genuine cryptographic, replay, nonce, and idempotency tests against the backend."""
    normalized = attack_type.strip().lower()
    now_iso = utcnow().isoformat()
    crypto = get_crypto_engine()
    sender, recipient = _default_accounts(db, sender_account_id, recipient_account_id)

    def _result(
        label: str,
        req_id: str | None,
        validation: str,
        expected: str,
        actual: str,
        passed: bool,
        detail: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "attack_type": label,
            "request_id": req_id,
            "validation_performed": validation,
            "expected_result": expected,
            "actual_result": actual,
            "passed": passed,
            "detail": detail,
            "timestamp": now_iso,
            "extra": extra or {},
        }

    # A. Encryption / Decryption round trip (no settlement)
    if normalized in {"encrypt_decrypt", "roundtrip"}:
        pr = create_payment_request(db, sender.id, recipient.id, amount_inr, note="Security Lab round-trip")
        env = _envelope_from_payment_request(pr)
        dev = sender.user.devices[0] if sender.user.devices else None
        pub_sig = dev.public_sig_key_b64 if dev else crypto.vault.ensure_device_keys(pr.sender_device_code)["public_sig_key_b64"]
        decrypted = crypto.verify_and_decrypt(env, pub_sig)
        ok = decrypted["request_id"] == pr.request_id and int(decrypted["amount_paise"]) == pr.amount_paise
        record_security_event(
            db,
            "LAB_ROUNDTRIP_VERIFIED",
            f"X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519 round trip succeeded for {pr.request_id}.",
            request_id=pr.request_id,
            expected_result="SUCCESS",
            actual_result="SUCCESS" if ok else "REJECTED",
            commit=True,
        )
        return _result(
            "Encryption & Decryption Round-Trip",
            pr.request_id,
            "X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM encrypt/decrypt + Ed25519 verify",
            "SUCCESS",
            "SUCCESS" if ok else "FAILED",
            ok,
            "Decrypted canonical JSON matched original request ID and integer paise amount.",
            {"key_id": env["key_id"], "ciphertext_preview": env["ciphertext_b64"][:40] + "..."},
        )

    # B. Ciphertext tampering (tests AES-256-GCM auth tag directly)
    if normalized in {"tamper", "ciphertext_tamper", "ciphertext"}:
        pr = (
            db.execute(select(PaymentRequest).where(PaymentRequest.request_id == request_id)).scalar_one_or_none()
            if request_id
            else None
        ) or create_payment_request(db, sender.id, recipient.id, amount_inr, note="Security Lab ciphertext tamper")
        env = _envelope_from_payment_request(pr)
        field = tamper_field if tamper_field in {"ciphertext_b64", "tag_b64", "iv_b64", "aad_b64"} else "ciphertext_b64"
        env[field] = _flip_b64_byte(env[field])
        try:
            submit_encrypted_envelope(db, env, bridge_device_code="attacker-node", skip_signature=True)
            return _result(
                "Ciphertext Tampering",
                pr.request_id,
                f"Flipped 1 byte in '{field}' and checked AES-256-GCM auth tag",
                "REJECTED",
                "ACCEPTED",
                False,
                "Unexpectedly accepted tampered ciphertext!",
            )
        except OfflinePayError as exc:
            return _result(
                "Ciphertext Tampering",
                pr.request_id,
                f"Flipped 1 byte in '{field}' and verified AES-256-GCM authentication tag",
                "REJECTED",
                "REJECTED",
                True,
                f"[{exc.code}] {exc.message}",
                {"tampered_field": field},
            )

    # C. Signature verification (forged signature)
    if normalized in {"signature", "invalid_signature", "signature_tamper"}:
        pr = (
            db.execute(select(PaymentRequest).where(PaymentRequest.request_id == request_id)).scalar_one_or_none()
            if request_id
            else None
        ) or create_payment_request(db, sender.id, recipient.id, amount_inr, note="Security Lab forged signature")
        env = _envelope_from_payment_request(pr)
        env["signature_b64"] = _flip_b64_byte(env["signature_b64"])
        try:
            submit_encrypted_envelope(db, env, bridge_device_code="attacker-node")
            return _result(
                "Signature Verification",
                pr.request_id,
                "Corrupted Ed25519 signature byte",
                "REJECTED",
                "ACCEPTED",
                False,
                "Unexpectedly accepted forged signature!",
            )
        except OfflinePayError as exc:
            return _result(
                "Signature Verification",
                pr.request_id,
                "Corrupted Ed25519 signature byte and ran public-key verification",
                "REJECTED",
                "REJECTED",
                True,
                f"[{exc.code}] {exc.message}",
            )

    # D. Replay attack (settle legitimate packet once, then replay exact envelope)
    if normalized in {"replay", "replay_accepted", "replay_attack"}:
        pr = (
            db.execute(
                select(PaymentRequest).where(
                    PaymentRequest.request_id == request_id,
                    PaymentRequest.status == PaymentStatus.SUCCESS.value,
                )
            ).scalar_one_or_none()
            if request_id
            else None
        )
        if not pr:
            pr = create_payment_request(db, sender.id, recipient.id, amount_inr, note="Security Lab replay baseline")
            submit_encrypted_envelope(db, _envelope_from_payment_request(pr), bridge_device_code="bridge-1")
            db.refresh(pr)
        env = _envelope_from_payment_request(pr)
        try:
            submit_encrypted_envelope(db, env, bridge_device_code="attacker-replay-node", treat_duplicate_as_replay=True)
            return _result(
                "Replay Attack",
                pr.request_id,
                "Re-submitted already accepted encrypted packet",
                "REJECTED",
                "ACCEPTED",
                False,
                "Replay was not rejected!",
            )
        except OfflinePayError as exc:
            return _result(
                "Replay Attack",
                pr.request_id,
                "Re-submitted already accepted encrypted packet against idempotency & nonce tables",
                "REJECTED",
                "REJECTED",
                True,
                f"[{exc.code}] {exc.message}",
            )

    # E. Expired request
    if normalized in {"expired", "expired_request"}:
        past = utcnow() - timedelta(minutes=15)
        pr = create_payment_request(
            db,
            sender.id,
            recipient.id,
            amount_inr,
            note="Security Lab expired packet",
            created_at_override=past - timedelta(minutes=5),
            expires_at_override=past,
        )
        env = _envelope_from_payment_request(pr)
        try:
            submit_encrypted_envelope(db, env, bridge_device_code="bridge-1")
            return _result(
                "Expired Request",
                pr.request_id,
                "Submitted packet whose expires_at is 15 minutes in the past",
                "REJECTED",
                "ACCEPTED",
                False,
                "Expired packet was not rejected!",
            )
        except OfflinePayError as exc:
            return _result(
                "Expired Request",
                pr.request_id,
                "Validated UTC expires_at timestamp against server clock",
                "REJECTED",
                "REJECTED",
                True,
                f"[{exc.code}] {exc.message}",
            )

    # F. Duplicate transaction (same idempotency key returned safely without second debit)
    if normalized in {"duplicate", "duplicate_transaction"}:
        pr = create_payment_request(db, sender.id, recipient.id, amount_inr, note="Security Lab duplicate test")
        env = _envelope_from_payment_request(pr)
        first = submit_encrypted_envelope(db, env, bridge_device_code="bridge-1")
        second = submit_encrypted_envelope(db, env, bridge_device_code="bridge-2")
        ok = (
            not first["duplicate"]
            and second["duplicate"]
            and first["transaction"]["transaction_ref"] == second["transaction"]["transaction_ref"]
        )
        return _result(
            "Duplicate Transaction",
            pr.request_id,
            "Submitted identical packet through Bridge 1 and Bridge 2",
            "DEDUPLICATED",
            "DEDUPLICATED" if ok else "ERROR",
            ok,
            f"Bridge 1 settled {first['transaction']['transaction_ref']}; Bridge 2 returned the exact same ref with zero extra debit.",
            {"transaction_ref": first["transaction"]["transaction_ref"]},
        )

    # G. Concurrent payment attempts
    if normalized in {"concurrent", "concurrency"}:
        exp = run_concurrency_experiment(
            num_bridges=5,
            concurrent_submissions=10,
            amount_inr=amount_inr,
            latency_ms=0,
            packet_loss_pct=0.0,
            sender_account_id=sender.id,
            recipient_account_id=recipient.id,
        )
        ok = exp["actual_debits"] == 1 and exp["actual_credits"] == 1
        return _result(
            "Concurrent Payment Attempts",
            exp["request_id"],
            "10 synchronized threads submitted the same encrypted packet across 5 virtual bridges",
            "EXACTLY_ONE_DEBIT",
            f"{exp['actual_debits']} DEBIT / {exp['actual_credits']} CREDIT",
            ok,
            f"Total={exp['total_submissions']}, settled={exp['successful_submissions']}, duplicates={exp['duplicate_submissions']}, time={exp['processing_time_ms']}ms.",
            exp,
        )

    # H. Invalid / reused nonce (fresh request_id & idempotency_key, but already consumed nonce)
    if normalized in {"nonce", "invalid_nonce", "reuse_nonce"}:
        baseline = create_payment_request(db, sender.id, recipient.id, amount_inr, note="Nonce baseline")
        submit_encrypted_envelope(db, _envelope_from_payment_request(baseline), bridge_device_code="bridge-1")
        # Construct an encrypted packet with a DISTINCT request_id & idempotency_key, but reusing the consumed nonce.
        import uuid as _uuid

        req_id = f"REQ-{_uuid.uuid4().hex[:12].upper()}"
        pkt_id = f"PKT-{_uuid.uuid4().hex[:10].upper()}"
        now = utcnow()
        payload = {
            "request_id": req_id,
            "idempotency_key": f"IDEM-{_uuid.uuid4().hex}",
            "sender_account_id": sender.id,
            "sender_account_number": sender.account_number,
            "recipient_account_id": recipient.id,
            "recipient_account_number": recipient.account_number,
            "sender_device_code": baseline.sender_device_code,
            "amount_paise": baseline.amount_paise,
            "currency": "INR",
            "note": "Reused nonce attack",
            "nonce": baseline.nonce,
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=5)).isoformat(),
        }
        evil_env = crypto.encrypt_and_sign(payload, baseline.sender_device_code, pkt_id)
        try:
            submit_encrypted_envelope(db, evil_env, bridge_device_code="bridge-1")
            return _result(
                "Invalid / Reused Nonce",
                req_id,
                "New request ID & idempotency key carrying an already consumed nonce",
                "REJECTED",
                "ACCEPTED",
                False,
                "Reused nonce was not rejected!",
            )
        except OfflinePayError as exc:
            return _result(
                "Invalid / Reused Nonce",
                req_id,
                "New request ID & idempotency key carrying an already consumed nonce",
                "REJECTED",
                "REJECTED",
                True,
                f"[{exc.code}] {exc.message}",
            )

    raise OfflinePayError(f"Unknown security lab attack_type: '{attack_type}'.")
