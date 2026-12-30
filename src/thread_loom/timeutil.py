"""Timestamp parsing for correlation windows."""

from __future__ import annotations

from datetime import UTC, datetime


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def within_window(left: datetime | None, right: datetime | None, seconds: float) -> bool:
    if left is None or right is None:
        return False
    return abs((left - right).total_seconds()) <= seconds
