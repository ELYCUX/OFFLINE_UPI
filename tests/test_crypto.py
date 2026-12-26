from __future__ import annotations

import base64

import pytest

from app.core.exceptions import CryptoValidationError, SignatureInvalidError
from app.crypto.engine import HybridCryptoEngine
from app.crypto.keys import KeyVault


def _flip(b64_val: str) -> str:
    raw = bytearray(base64.b64decode(b64_val))
    raw[0] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


def _sample_payload() -> dict:
    return {
        "request_id": "REQ-TEST0001",
        "idempotency_key": "IDEM-TEST0001",
        "sender_account_id": 1,
        "recipient_account_id": 2,
        "amount_paise": 50000,
        "currency": "INR",
        "nonce": "nonce-unique-1234",
        "created_at": "2026-12-26T00:00:00+00:00",
        "expires_at": "2026-12-26T00:05:00+00:00",
    }


def test_encrypt_decrypt_roundtrip(tmp_vault: KeyVault, crypto_engine: HybridCryptoEngine) -> None:
    pub = tmp_vault.ensure_device_keys("rahul-device")
    payload = _sample_payload()
    env = crypto_engine.encrypt_and_sign(payload, "rahul-device", "PKT-001")
    decrypted = crypto_engine.verify_and_decrypt(env, pub["public_sig_key_b64"])
    assert decrypted == payload


def test_tampered_ciphertext_rejected(tmp_vault: KeyVault, crypto_engine: HybridCryptoEngine) -> None:
    pub = tmp_vault.ensure_device_keys("rahul-device")
    env = crypto_engine.encrypt_and_sign(_sample_payload(), "rahul-device", "PKT-002")
    env["ciphertext_b64"] = _flip(env["ciphertext_b64"])
    with pytest.raises(CryptoValidationError):
        crypto_engine.verify_and_decrypt(env, pub["public_sig_key_b64"], skip_signature=True)


def test_tampered_tag_and_aad_rejected(tmp_vault: KeyVault, crypto_engine: HybridCryptoEngine) -> None:
    pub = tmp_vault.ensure_device_keys("rahul-device")
    env = crypto_engine.encrypt_and_sign(_sample_payload(), "rahul-device", "PKT-003")
    env_tag = dict(env, tag_b64=_flip(env["tag_b64"]))
    with pytest.raises(CryptoValidationError):
        crypto_engine.verify_and_decrypt(env_tag, pub["public_sig_key_b64"], skip_signature=True)

    env_aad = dict(env, aad_b64=_flip(env["aad_b64"]))
    with pytest.raises(CryptoValidationError):
        crypto_engine.verify_and_decrypt(env_aad, pub["public_sig_key_b64"], skip_signature=True)


def test_invalid_signature_rejected(tmp_vault: KeyVault, crypto_engine: HybridCryptoEngine) -> None:
    pub = tmp_vault.ensure_device_keys("rahul-device")
    env = crypto_engine.encrypt_and_sign(_sample_payload(), "rahul-device", "PKT-004")
    env["signature_b64"] = _flip(env["signature_b64"])
    with pytest.raises(SignatureInvalidError):
        crypto_engine.verify_and_decrypt(env, pub["public_sig_key_b64"])


def test_invalid_ephemeral_public_key_and_malformed_packet(
    tmp_vault: KeyVault, crypto_engine: HybridCryptoEngine
) -> None:
    pub = tmp_vault.ensure_device_keys("rahul-device")
    env = crypto_engine.encrypt_and_sign(_sample_payload(), "rahul-device", "PKT-005")
    env_bad_pk = dict(env, ephemeral_pub_b64=base64.b64encode(b"short").decode("ascii"))
    with pytest.raises(CryptoValidationError):
        crypto_engine.verify_and_decrypt(env_bad_pk, pub["public_sig_key_b64"], skip_signature=True)

    env_missing = dict(env)
    del env_missing["iv_b64"]
    with pytest.raises(CryptoValidationError):
        crypto_engine.verify_and_decrypt(env_missing, pub["public_sig_key_b64"], skip_signature=True)


def test_signed_receipt_verification(crypto_engine: HybridCryptoEngine) -> None:
    receipt = {"transaction_ref": "TXN-123", "status": "SUCCESS", "amount_paise": 50000}
    sig = crypto_engine.sign_receipt(receipt)
    assert crypto_engine.verify_receipt(receipt, sig) is True
    assert crypto_engine.verify_receipt({"transaction_ref": "TXN-123", "status": "SUCCESS", "amount_paise": 99999}, sig) is False
