from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging_config import log_event
from app.models import MeshEvent, SecurityEvent
from app.services.ws_hub import ws_hub

logger = logging.getLogger("offlinepay.audit")


def record_security_event(
    db: Session,
    event_type: str,
    detail: str,
    severity: str = "INFO",
    attack_type: str | None = None,
    request_id: str | None = None,
    device_code: str | None = None,
    expected_result: str | None = None,
    actual_result: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool = False,
) -> SecurityEvent:
    ev = SecurityEvent(
        event_type=event_type,
        severity=severity,
        attack_type=attack_type,
        request_id=request_id,
        device_code=device_code,
        expected_result=expected_result,
        actual_result=actual_result,
        detail=detail,
        metadata_json=metadata or {},
    )
    db.add(ev)
    if commit:
        db.commit()
        db.refresh(ev)
    lvl = logging.WARNING if severity in {"WARN", "WARNING", "HIGH", "CRITICAL"} else logging.INFO
    log_event(
        logger,
        event=event_type,
        message=detail,
        level=lvl,
        request_id=request_id,
        device_code=device_code,
        attack_type=attack_type,
        actual_result=actual_result,
    )
    ws_hub.broadcast_sync(
        "security",
        event_type,
        {
            "severity": severity,
            "attack_type": attack_type,
            "request_id": request_id,
            "device_code": device_code,
            "actual_result": actual_result,
            "detail": detail,
        },
    )
    return ev


def record_mesh_event(
    db: Session,
    event_type: str,
    detail: str,
    packet_id: str | None = None,
    request_id: str | None = None,
    source_node: str | None = None,
    target_node: str | None = None,
    hop: int | None = None,
    ttl: int | None = None,
    status: str = "OK",
    commit: bool = False,
) -> MeshEvent:
    ev = MeshEvent(
        event_type=event_type,
        packet_id=packet_id,
        request_id=request_id,
        source_node=source_node,
        target_node=target_node,
        hop=hop,
        ttl=ttl,
        status=status,
        detail=detail,
    )
    db.add(ev)
    if commit:
        db.commit()
        db.refresh(ev)
    log_event(
        logger,
        event=event_type,
        message=detail,
        packet_id=packet_id,
        request_id=request_id,
        source_node=source_node,
        target_node=target_node,
        hop=hop,
        ttl=ttl,
        status=status,
    )
    ws_hub.broadcast_sync(
        "mesh",
        event_type,
        {
            "packet_id": packet_id,
            "request_id": request_id,
            "source_node": source_node,
            "target_node": target_node,
            "hop": hop,
            "ttl": ttl,
            "status": status,
            "detail": detail,
        },
    )
    return ev
