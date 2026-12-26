from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

SENSITIVE_KEYS = re.compile(
    r"(private_key|secret|password|passphrase|auth_token|api_key|raw_key|pin|cvv)",
    re.IGNORECASE,
)


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if SENSITIVE_KEYS.search(str(k)) else _redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


class StructuredJSONFormatter(logging.Formatter):
    """Formats log records as single-line JSON while scrubbing sensitive fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        event = getattr(record, "event", None)
        if event:
            payload["event"] = event
        extra_data = getattr(record, "data", None)
        if isinstance(extra_data, dict):
            payload["data"] = _redact(extra_data)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    if getattr(root, "_offlinepay_configured", False):
        return
    handler = logging.StreamHandler()
    handler.setFormatter(StructuredJSONFormatter())
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root._offlinepay_configured = True  # type: ignore[attr-defined]


def log_event(logger: logging.Logger, event: str, message: str, level: int = logging.INFO, **data: Any) -> None:
    logger.log(level, message, extra={"event": event, "data": _redact(data)})
