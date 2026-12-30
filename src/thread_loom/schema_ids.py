"""Schema identifier compatibility for the THREAD contract migration.

Readers accept both the current and legacy identifier for each Guardloom
contract. New output uses the canonical identifier. Signed records keep the
identifier they were issued with.
"""

from __future__ import annotations

from typing import Any

LOOM_LEGACY_PREFIX = "https://github.com/joeldwaugh/Guardloom/schemas/"
LOOM_CANONICAL_PREFIX = "https://joelwaugh.pages.dev/schemas/thread/v1/loom/"
LOOM_NAMES = (
    "engagement-manifest",
    "host-network-event",
    "otel-span",
    "bypass-finding",
    "decoy-event",
)

GATEWAY_AUDIT_EVENT_ID = (
    "https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json"
)
GATEWAY_AUDIT_EVENT_LEGACY_ID = (
    "https://github.com/joeldwaugh/Guardloom/schemas/gateway-audit-event.schema.json"
)

# Current and legacy identifiers mapped to the canonical value.
_CANONICAL: dict[str, str] = {
    GATEWAY_AUDIT_EVENT_ID: GATEWAY_AUDIT_EVENT_ID,
    GATEWAY_AUDIT_EVENT_LEGACY_ID: GATEWAY_AUDIT_EVENT_ID,
}
for _name in LOOM_NAMES:
    _legacy = f"{LOOM_LEGACY_PREFIX}{_name}.schema.json"
    _canonical = f"{LOOM_CANONICAL_PREFIX}{_name}.schema.json"
    _CANONICAL[_legacy] = _canonical
    _CANONICAL[_canonical] = _canonical


class SchemaIdError(ValueError):
    """Raised when a schema identifier is missing or not accepted."""


def canonical_schema_id(identifier: str) -> str:
    """Return the canonical identifier for a current or legacy value."""
    if identifier in _CANONICAL:
        return _CANONICAL[identifier]
    raise SchemaIdError(f"unrecognised schema identifier: {identifier}")


def accepted_schema_ids(canonical: str) -> frozenset[str]:
    """Return every identifier a reader must accept for one canonical id."""
    accepted = {key for key, value in _CANONICAL.items() if value == canonical}
    accepted.add(canonical)
    return frozenset(accepted)


def schema_id_accepted(identifier: str | None, canonical: str) -> bool:
    if not identifier:
        return False
    try:
        return canonical_schema_id(identifier) == canonical_schema_id(canonical)
    except SchemaIdError:
        return False


def output_schema_id(name: str) -> str:
    """Identifier written on new output for a named contract."""
    if name == "gateway-audit-event":
        return GATEWAY_AUDIT_EVENT_ID
    if name in LOOM_NAMES:
        return f"{LOOM_CANONICAL_PREFIX}{name}.schema.json"
    raise SchemaIdError(f"unknown contract name: {name}")


def schema_document_accepted(schema: dict[str, Any], canonical: str) -> bool:
    """True when a schema document's $id is the canonical or legacy value."""
    return schema_id_accepted(schema.get("$id"), canonical)


def record_schema_id(record: dict[str, Any]) -> str | None:
    """Return a record's schema identifier when one is present."""
    for key in ("schema", "$id", "schema_id"):
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def record_schema_accepted(record: dict[str, Any], canonical: str) -> bool:
    """Accept records with no identifier, or with the old or new value."""
    identifier = record_schema_id(record)
    if identifier is None:
        return True
    return schema_id_accepted(identifier, canonical)


def require_schema_document(schema: dict[str, Any], name: str) -> dict[str, Any]:
    """Return schema when its $id is accepted for the named contract."""
    canonical = output_schema_id(name)
    if not schema_document_accepted(schema, canonical):
        raise SchemaIdError(
            f"{name} schema $id {schema.get('$id')!r} is not accepted; "
            f"expected {canonical} or its legacy identifier"
        )
    return schema


def require_record_schema(record: dict[str, Any], name: str) -> dict[str, Any]:
    """Return record when an optional schema identifier is accepted."""
    canonical = output_schema_id(name)
    if not record_schema_accepted(record, canonical):
        raise SchemaIdError(
            f"{name} record schema identifier {record_schema_id(record)!r} is not accepted"
        )
    return record
