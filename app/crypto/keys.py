from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from app.core.config import get_settings


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _derive_key_id(public_raw: bytes, prefix: str = "key") -> str:
    return f"{prefix}-{hashlib.sha256(public_raw).hexdigest()[:12]}"


class KeyVault:
    """Backend-only key vault simulating hardware enclaves for devices and KMS for server.

    Private keys are persisted solely in a local gitignored JSON keystore (or env var)
    and are NEVER exposed through REST APIs, WebSockets, logs, or frontend templates.
    """

    def __init__(self, keystore_path: str | Path | None = None):
        settings = get_settings()
        self._path = Path(keystore_path or settings.keystore_path)
        self._lock = threading.RLock()
        self._state: dict[str, Any] = {"server": {}, "devices": {}}
        self._load_or_init(settings.server_x25519_private_key_b64)

    def _load_or_init(self, env_server_x25519_b64: str) -> None:
        with self._lock:
            if self._path.exists():
                try:
                    self._state = json.loads(self._path.read_text(encoding="utf-8"))
                except Exception:
                    self._state = {"server": {}, "devices": {}}

            changed = False
            server_cfg = self._state.setdefault("server", {})
            if env_server_x25519_b64:
                priv = X25519PrivateKey.from_private_bytes(_b64d(env_server_x25519_b64))
                pub_raw = priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                server_cfg["x25519_priv_b64"] = env_server_x25519_b64
                server_cfg["x25519_pub_b64"] = _b64e(pub_raw)
                server_cfg["key_id"] = _derive_key_id(pub_raw, "srv")
            elif not server_cfg.get("x25519_priv_b64"):
                priv = X25519PrivateKey.generate()
                priv_raw = priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                pub_raw = priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                server_cfg["x25519_priv_b64"] = _b64e(priv_raw)
                server_cfg["x25519_pub_b64"] = _b64e(pub_raw)
                server_cfg["key_id"] = _derive_key_id(pub_raw, "srv")
                changed = True

            if not server_cfg.get("ed25519_priv_b64"):
                sig_priv = Ed25519PrivateKey.generate()
                sig_priv_raw = sig_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                sig_pub_raw = sig_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                server_cfg["ed25519_priv_b64"] = _b64e(sig_priv_raw)
                server_cfg["ed25519_pub_b64"] = _b64e(sig_pub_raw)
                changed = True

            self._state.setdefault("devices", {})
            if changed or not self._path.exists():
                self._persist()

    def _persist(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        try:
            os.chmod(self._path, 0o600)
        except OSError:
            pass

    def get_server_public_bundle(self) -> dict[str, str]:
        with self._lock:
            srv = self._state["server"]
            return {
                "key_id": srv["key_id"],
                "x25519_public_key_b64": srv["x25519_pub_b64"],
                "ed25519_public_key_b64": srv["ed25519_pub_b64"],
                "algorithm": "X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519",
            }

    def get_server_x25519_private_key(self) -> X25519PrivateKey:
        with self._lock:
            return X25519PrivateKey.from_private_bytes(_b64d(self._state["server"]["x25519_priv_b64"]))

    def get_server_ed25519_private_key(self) -> Ed25519PrivateKey:
        with self._lock:
            return Ed25519PrivateKey.from_private_bytes(_b64d(self._state["server"]["ed25519_priv_b64"]))

    def ensure_device_keys(self, device_code: str) -> dict[str, str]:
        """Returns ONLY public key metadata for DB registration."""
        with self._lock:
            devices = self._state.setdefault("devices", {})
            entry = devices.get(device_code)
            if not entry:
                enc_priv = X25519PrivateKey.generate()
                sig_priv = Ed25519PrivateKey.generate()
                enc_priv_raw = enc_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                enc_pub_raw = enc_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                sig_priv_raw = sig_priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                sig_pub_raw = sig_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                entry = {
                    "key_id": _derive_key_id(sig_pub_raw, "dev"),
                    "x25519_priv_b64": _b64e(enc_priv_raw),
                    "x25519_pub_b64": _b64e(enc_pub_raw),
                    "ed25519_priv_b64": _b64e(sig_priv_raw),
                    "ed25519_pub_b64": _b64e(sig_pub_raw),
                }
                devices[device_code] = entry
                self._persist()
            return {
                "key_id": entry["key_id"],
                "public_enc_key_b64": entry["x25519_pub_b64"],
                "public_sig_key_b64": entry["ed25519_pub_b64"],
            }

    def get_device_signing_key(self, device_code: str) -> Ed25519PrivateKey:
        with self._lock:
            self.ensure_device_keys(device_code)
            priv_b64 = self._state["devices"][device_code]["ed25519_priv_b64"]
            return Ed25519PrivateKey.from_private_bytes(_b64d(priv_b64))

    def get_device_public_sig_key(self, device_code: str) -> Ed25519PublicKey:
        with self._lock:
            pub = self.ensure_device_keys(device_code)["public_sig_key_b64"]
            return Ed25519PublicKey.from_public_bytes(_b64d(pub))

    @staticmethod
    def load_x25519_public(b64_key: str) -> X25519PublicKey:
        return X25519PublicKey.from_public_bytes(_b64d(b64_key))

    @staticmethod
    def load_ed25519_public(b64_key: str) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(_b64d(b64_key))


@lru_cache(maxsize=1)
def get_key_vault() -> KeyVault:
    return KeyVault()

