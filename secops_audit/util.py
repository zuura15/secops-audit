"""Small helpers shared across the audit tool."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

_HOSTNAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def isoformat(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clip(text: Any, limit: int = 180) -> str:
    flattened = " ".join(str(text).split())
    if len(flattened) <= limit:
        return flattened
    if limit <= 3:
        return flattened[:limit]
    return flattened[: limit - 3] + "..."


def safe_hostname(name: str) -> str:
    cleaned = _HOSTNAME_RE.sub("_", name).strip("._")
    return (cleaned or "host")[:80]


def json_ready(value: Any) -> Any:
    """Convert common containers into JSON-safe values."""
    if isinstance(value, dict):
        return {str(key): json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_ready(item) for item in value]
    if isinstance(value, set):
        return [json_ready(item) for item in sorted(value, key=lambda item: str(item))]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def parse_csv(value: Optional[str]) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]
