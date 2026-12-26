from __future__ import annotations

import base64
import hashlib
import json
import os
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.exceptions import CryptoValidationError, SignatureInvalidError
from app.crypto.keys import KeyVault, get_key_vault

ENVELOPE_VERSION = "offlinepay-v1"
HKDF_INFO = b"offlinepay-v1-x25519-hkdf-aes256gcm"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str, field_name: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise CryptoValidationError(f"Missing or malformed base64 field: {field_name}", code="MALFORMED_PACKET")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise CryptoValidationError(f"Invalid base64 encoding in field '{field_name}'.", code="MALFORMED_PACKET") from exc


def canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_envelope_digest(envelope: dict[str, Any]) -> str:
    parts = [
        str(envelope.get("version", ENVELOPE_VERSION)),
        str(envelope.get("key_id", "")),
        str(envelope.get("packet_id", "")),
        str(envelope.get("request_id", "")),
        str(envelope.get("sender_device_code", "")),
        str(envelope.get("ephemeral_pub_b64", "")),
        str(envelope.get("iv_b64", "")),
        str(envelope.get("ciphertext_b64", "")),
        str(envelope.get("tag_b64", "")),
        str(envelope.get("aad_b64", "")),
    ]
    return sha256_hex("|".join(parts).encode("utf-8"))


def _derive_aes_key(shared_secret: bytes, packet_id: str, request_id: str) -> bytes:
    salt = hashlib.sha256(f"{packet_id}:{request_id}".encode("utf-8")).digest()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


class HybridCryptoEngine:
    """Hybrid authenticated encryption & digital signature engine.

    Suite:
    - Ephemeral key agreement: X25519 (Curve25519 ECDH)
    - Key derivation: HKDF-SHA256 with packet/request-bound salt
    - Authenticated encryption: AES-256-GCM (12-byte CSPRNG IV, 16-byte tag, bound AAD)
    - Digital signature: Ed25519 over the canonical envelope digest
    """

    def __init__(self, key_vault: KeyVault):
        self.vault = key_vault

    def encrypt_and_sign(
        self,
        payload: dict[str, Any],
        sender_device_code: str,
        packet_id: str,
        server_x25519_pub_b64: str | None = None,
    ) -> dict[str, str]:
        server_bundle = self.vault.get_server_public_bundle()
        recipient_pub_b64 = server_x25519_pub_b64 or server_bundle["x25519_public_key_b64"]
        try:
            recipient_pub = X25519PublicKey.from_public_bytes(_b64d(recipient_pub_b64, "server_public_key"))
        except CryptoValidationError:
            raise
        except Exception as exc:
            raise CryptoValidationError("Invalid server X25519 public key.", code="INVALID_PUBLIC_KEY") from exc

        request_id = str(payload["request_id"])
        plaintext = canonical_json(payload)
        payload_hash = sha256_hex(plaintext)

        # 1. Generate ephemeral X25519 key pair (provides forward secrecy per packet).
        eph_priv = X25519PrivateKey.generate()
        eph_pub_raw = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        # 2. ECDH shared secret -> HKDF-SHA256 -> 256-bit AES key.
        shared_secret = eph_priv.exchange(recipient_pub)
        aes_key = _derive_aes_key(shared_secret, packet_id, request_id)

        # 3. Bind routing/context metadata as AES-GCM Additional Authenticated Data (AAD).
        aad_bytes = canonical_json(
            {
                "key_id": server_bundle["key_id"],
                "packet_id": packet_id,
                "request_id": request_id,
                "sender_device_code": sender_device_code,
                "version": ENVELOPE_VERSION,
            }
        )

        # 4. Encrypt with AES-256-GCM.
        iv = os.urandom(12)
        aesgcm = AESGCM(aes_key)
        ct_and_tag = aesgcm.encrypt(iv, plaintext, aad_bytes)
        ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]

        envelope: dict[str, str] = {
            "version": ENVELOPE_VERSION,
            "key_id": server_bundle["key_id"],
            "packet_id": packet_id,
            "request_id": request_id,
            "sender_device_code": sender_device_code,
            "ephemeral_pub_b64": _b64e(eph_pub_raw),
            "iv_b64": _b64e(iv),
            "ciphertext_b64": _b64e(ciphertext),
            "tag_b64": _b64e(tag),
            "aad_b64": _b64e(aad_bytes),
            "payload_hash": payload_hash,
        }

        # 5. Sign canonical envelope digest using sender device Ed25519 key.
        digest = compute_envelope_digest(envelope).encode("ascii")
        sig_priv = self.vault.get_device_signing_key(sender_device_code)
        signature = sig_priv.sign(digest)
        envelope["signature_b64"] = _b64e(signature)
        return envelope

    def verify_signature(self, envelope: dict[str, Any], sender_public_sig_key_b64: str) -> None:
        try:
            pub_bytes = _b64d(sender_public_sig_key_b64, "sender_public_sig_key_b64")
            pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        except CryptoValidationError:
            raise
        except Exception as exc:
            raise CryptoValidationError("Invalid sender Ed25519 public key.", code="INVALID_PUBLIC_KEY") from exc

        signature = _b64d(str(envelope.get("signature_b64", "")), "signature_b64")
        if len(signature) != 64:
            raise SignatureInvalidError("Malformed Ed25519 signature length.")

        digest = compute_envelope_digest(envelope).encode("ascii")
        try:
            pub_key.verify(signature, digest)
        except InvalidSignature as exc:
            raise SignatureInvalidError("Ed25519 signature verification failed — envelope may be tampered or forged.") from exc

    def decrypt_envelope(self, envelope: dict[str, Any]) -> dict[str, Any]:
        required = [
            "packet_id",
            "request_id",
            "sender_device_code",
            "ephemeral_pub_b64",
            "iv_b64",
            "ciphertext_b64",
            "tag_b64",
            "aad_b64",
        ]
        for field in required:
            if not envelope.get(field):
                raise CryptoValidationError(f"Malformed encrypted packet: missing '{field}'.", code="MALFORMED_PACKET")

        eph_pub_raw = _b64d(str(envelope["ephemeral_pub_b64"]), "ephemeral_pub_b64")
        if len(eph_pub_raw) != 32:
            raise CryptoValidationError("Invalid X25519 ephemeral public key length.", code="INVALID_PUBLIC_KEY")
        try:
            eph_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
        except Exception as exc:
            raise CryptoValidationError("Invalid X25519 ephemeral public key.", code="INVALID_PUBLIC_KEY") from exc

        iv = _b64d(str(envelope["iv_b64"]), "iv_b64")
        if len(iv) != 12:
            raise CryptoValidationError("Invalid AES-GCM IV length (expected 12 bytes).", code="MALFORMED_PACKET")
        ciphertext = _b64d(str(envelope["ciphertext_b64"]), "ciphertext_b64")
        tag = _b64d(str(envelope["tag_b64"]), "tag_b64")
        if len(tag) != 16:
            raise CryptoValidationError("Invalid AES-GCM tag length (expected 16 bytes).", code="MALFORMED_PACKET")
        aad = _b64d(str(envelope["aad_b64"]), "aad_b64")

        server_priv = self.vault.get_server_x25519_private_key()
        shared_secret = server_priv.exchange(eph_pub)
        aes_key = _derive_aes_key(shared_secret, str(envelope["packet_id"]), str(envelope["request_id"]))

        aesgcm = AESGCM(aes_key)
        try:
            plaintext = aesgcm.decrypt(iv, ciphertext + tag, aad)
        except InvalidTag as exc:
            raise CryptoValidationError(
                "AES-256-GCM authentication tag verification failed — ciphertext, IV, tag, or AAD modified.",
                code="INVALID_CIPHERTEXT",
            ) from exc

        # Ensure AAD matches envelope routing metadata.
        try:
            aad_obj = json.loads(aad.decode("utf-8"))
        except Exception as exc:
            raise CryptoValidationError("Malformed AAD metadata.", code="MALFORMED_PACKET") from exc
        if (
            aad_obj.get("packet_id") != envelope["packet_id"]
            or aad_obj.get("request_id") != envelope["request_id"]
            or aad_obj.get("sender_device_code") != envelope["sender_device_code"]
        ):
            raise CryptoValidationError("AAD metadata mismatch with packet envelope.", code="INVALID_CIPHERTEXT")

        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise CryptoValidationError("Decrypted payload is not valid JSON.", code="MALFORMED_PACKET") from exc
        if not isinstance(payload, dict):
            raise CryptoValidationError("Decrypted payload must be a JSON object.", code="MALFORMED_PACKET")
        return payload

    def verify_and_decrypt(
        self,
        envelope: dict[str, Any],
        sender_public_sig_key_b64: str,
        skip_signature: bool = False,
    ) -> dict[str, Any]:
        """Verifies Ed25519 signature first (when not testing raw GCM tampering), then decrypts AES-256-GCM."""
        if not skip_signature:
            self.verify_signature(envelope, sender_public_sig_key_b64)
        return self.decrypt_envelope(envelope)

    def sign_receipt(self, receipt_payload: dict[str, Any]) -> str:
        digest = sha256_hex(canonical_json(receipt_payload)).encode("ascii")
        sig = self.vault.get_server_ed25519_private_key().sign(digest)
        return _b64e(sig)

    def verify_receipt(self, receipt_payload: dict[str, Any], signature_b64: str) -> bool:
        bundle = self.vault.get_server_public_bundle()
        pub = Ed25519PublicKey.from_public_bytes(_b64d(bundle["ed25519_public_key_b64"], "server_ed25519_pub"))
        sig = _b64d(signature_b64, "receipt_signature")
        digest = sha256_hex(canonical_json(receipt_payload)).encode("ascii")
        try:
            pub.verify(sig, digest)
            return True
        except InvalidSignature:
            return False


@lru_cache(maxsize=1)
def get_crypto_engine() -> HybridCryptoEngine:
    return HybridCryptoEngine(get_key_vault())
