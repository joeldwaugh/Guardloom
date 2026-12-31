"""THREAD field names and record lookups for Guardloom ingest.

Wardthread THREAD Draft 0.1 (Agentic-AI-Control-Plane, now
thread-architecture, main bdb4739) carries
the workflow ID as `gen_ai.run.id` on spans and audit records, and as the
provisional token claim `thread.run_id`. The token copy is authoritative.
Baggage and span copies are correlation only. Commit bdb4739 is provenance;
its rewritten equivalent in thread-ward is
674e32121b8e5add327be75464ae45707d456bdc. Current Wardthread code lives at
`thread-ward/src/thread_ward/` in joeldwaugh/thread-ward. Proofthread lives
in joeldwaugh/thread-proof.
"""

from __future__ import annotations

import re
from typing import Any

RUN_ID_ATTR = "gen_ai.run.id"
TOKEN_RUN_ID_CLAIM = "thread.run_id"
CORRELATION_QUALITY_ATTR = "thread.correlation.quality"
WORKFLOW_ID_RE = re.compile(r"^[a-f0-9]{32}$")
CORRELATION_QUALITIES = frozenset({"bound", "shared_id", "inferred"})


def valid_workflow_id(value: object) -> bool:
    return isinstance(value, str) and WORKFLOW_ID_RE.fullmatch(value) is not None


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def lookup(record: dict[str, Any], *keys: str) -> Any:
    """Return the first non-empty value for keys across known THREAD locations."""
    layers = [
        record,
        _as_dict(record.get("attributes")),
        _as_dict(record.get("otel")),
        _as_dict(_as_dict(record.get("ocsf")).get("unmapped")),
        _as_dict(record.get("token")),
        _as_dict(_as_dict(record.get("token")).get("claims")),
        _as_dict(record.get("claims")),
        _as_dict(record.get("gateway_audit_ref")),
    ]
    for key in keys:
        for layer in layers:
            if key in layer and layer[key] not in (None, ""):
                return layer[key]
    return None


def token_run_id(record: dict[str, Any]) -> str | None:
    value = lookup(record, TOKEN_RUN_ID_CLAIM)
    return str(value) if value not in (None, "") else None


def span_run_id(record: dict[str, Any]) -> str | None:
    value = lookup(record, RUN_ID_ATTR)
    return str(value) if value not in (None, "") else None


def correlation_quality(record: dict[str, Any]) -> str | None:
    value = lookup(record, CORRELATION_QUALITY_ATTR, "correlation_quality")
    if value in (None, ""):
        return None
    quality = str(value).strip().lower()
    return quality if quality in CORRELATION_QUALITIES else quality


def gateway_run_id(record: dict[str, Any]) -> str | None:
    """Workflow ID held by the gateway: signed audit ref first, then copies."""
    ref = record.get("gateway_audit_ref")
    if isinstance(ref, dict) and ref.get(RUN_ID_ATTR) not in (None, ""):
        return str(ref[RUN_ID_ATTR])
    value = lookup(record, RUN_ID_ATTR, "workflow_id")
    return str(value) if value not in (None, "") else None


def activity_run_id(record: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """Return (effective_id, token_copy, span_copy). Token copy wins when present."""
    token_id = token_run_id(record)
    span_id = span_run_id(record)
    if token_id:
        return token_id, token_id, span_id
    return span_id, token_id, span_id
