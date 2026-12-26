from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, Field, field_validator


def paise_to_inr_str(paise: int) -> str:
    sign = "-" if paise < 0 else ""
    value = abs(paise)
    rupees, rem = divmod(value, 100)
    return f"{sign}{rupees:,}.{rem:02d}"


def inr_to_paise(amount_inr: Decimal | str | int | float) -> int:
    dec = Decimal(str(amount_inr)).quantize(Decimal("0.01"))
    if dec <= 0:
        raise ValueError("Amount must be greater than zero.")
    return int(dec * 100)


class AccountOut(BaseModel):
    id: int
    user_id: int
    owner_name: str
    username: str
    account_number: str
    label: str
    balance_paise: int
    balance_inr: str
    currency: str
    device_code: str | None = None


class CreatePaymentRequest(BaseModel):
    sender_account_id: int
    recipient_account_id: int
    amount_inr: Decimal = Field(..., gt=0, le=Decimal("1000000.00"))
    note: str = Field(default="", max_length=200)
    sender_device_code: str | None = None
    ttl_seconds: int | None = Field(default=None, ge=10, le=3600)
    idempotency_key: str | None = Field(default=None, max_length=128)

    @field_validator("amount_inr")
    @classmethod
    def check_precision(cls, v: Decimal) -> Decimal:
        if v.as_tuple().exponent < -2:
            raise ValueError("Amount supports at most 2 decimal places (paise).")
        return v


class InjectPaymentRequest(BaseModel):
    ttl: int = Field(default=5, ge=1, le=12)
    packet_loss_pct: float = Field(default=0.0, ge=0.0, le=90.0)
    hop_delay_ms: int = Field(default=80, ge=0, le=1500)
    auto_settle: bool = True


class MeshNodeCreate(BaseModel):
    device_code: str | None = Field(default=None, max_length=64)
    name: str = Field(..., min_length=2, max_length=80)
    has_internet: bool = False
    is_bridge: bool = False
    is_online: bool = True
    neighbors: list[str] = Field(default_factory=list)
    position_x: float | None = None
    position_y: float | None = None


class MeshNodePatch(BaseModel):
    is_online: bool | None = None
    has_internet: bool | None = None
    is_bridge: bool | None = None
    neighbors: list[str] | None = None


class MeshPartitionRequest(BaseModel):
    partition_enabled: bool = True
    group_a: list[str] = Field(default_factory=list)
    group_b: list[str] = Field(default_factory=list)


class MeshSimulateRequest(BaseModel):
    request_id: str | None = None
    source_node: str | None = None
    ttl: int = Field(default=5, ge=1, le=12)
    packet_loss_pct: float = Field(default=0.0, ge=0.0, le=90.0)
    hop_delay_ms: int = Field(default=90, ge=0, le=1500)
    auto_settle: bool = True


class SecurityTestRequest(BaseModel):
    attack_type: str
    request_id: str | None = None
    tamper_field: str = "ciphertext_b64"
    sender_account_id: int | None = None
    recipient_account_id: int | None = None
    amount_inr: Decimal = Field(default=Decimal("250.00"), gt=0, le=Decimal("10000.00"))


class TamperRequest(BaseModel):
    request_id: str | None = None
    field: str = Field(default="ciphertext_b64")


class ReplayRequest(BaseModel):
    request_id: str | None = None
    mode: str = Field(default="replay_accepted")  # replay_accepted | reuse_nonce | expired


class ConcurrencyExperimentRequest(BaseModel):
    num_bridges: int = Field(default=3, ge=1, le=20)
    concurrent_submissions: int = Field(default=10, ge=2, le=100)
    amount_inr: Decimal = Field(default=Decimal("100.00"), gt=0, le=Decimal("5000.00"))
    latency_ms: int = Field(default=0, ge=0, le=500)
    packet_loss_pct: float = Field(default=0.0, ge=0.0, le=50.0)
    sender_account_id: int | None = None
    recipient_account_id: int | None = None


class EnvelopeOut(BaseModel):
    version: str
    key_id: str
    packet_id: str
    request_id: str
    sender_device_code: str
    ephemeral_pub_b64: str
    iv_b64: str
    ciphertext_b64: str
    tag_b64: str
    aad_b64: str
    signature_b64: str
    payload_hash: str
    created_at: datetime


class GenericResponse(BaseModel):
    ok: bool = True
    message: str
    data: dict[str, Any] | list[Any] | None = None
