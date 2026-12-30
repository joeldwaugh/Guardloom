"""Verify Wardthread signed `gateway_audit_ref` objects.

The field list and canonical payload follow the published Chartthread contract
in joeldwaugh/Agentic-AI-Control-Plane (`chartthread-audit-ref-contract.md`,
THREAD Draft 0.1). Guardloom does not vendor Wardthread code. A bare string
or an unsigned object is untrusted.

Chartthread live actions also reject expired references. Guardloom correlates
historical SOC records, so expiry is recorded and is not treated as a bypass
by itself. Signature, structure, and workflow ID still have to hold.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from thread_loom.bypass.fields import RUN_ID_ATTR, valid_workflow_id

REQUIRED_FIELDS = (
    "audit_id",
    RUN_ID_ATTR,
    "decision",
    "issued_at",
    "expires_at",
    "issuer",
    "signature",
)
ALLOWED_DECISIONS = {"allow", "deny", "needs_approval", "escalate"}


class AuditRefError(ValueError):
    """Raised when a gateway audit reference is missing, malformed, or unsigned."""


def canonical_payload(ref: dict[str, Any]) -> bytes:
    payload = {
        "audit_id": ref["audit_id"],
        RUN_ID_ATTR: ref[RUN_ID_ATTR],
        "decision": ref["decision"],
        "rule_id": ref.get("rule_id", ""),
        "approver": ref.get("approver", ""),
        "action": ref.get("action", ""),
        "arguments_sha256": ref.get("arguments_sha256", ""),
        "issued_at": ref["issued_at"],
        "expires_at": ref["expires_at"],
        "issuer": ref["issuer"],
    }
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def structured_audit_ref(record: dict[str, Any]) -> dict[str, Any] | None:
    ref = record.get("gateway_audit_ref")
    if isinstance(ref, dict):
        return ref
    return None


def verify_audit_ref(
    ref: dict[str, Any] | None,
    public_pem: bytes | str | None = None,
) -> dict[str, Any]:
    """Return the verified reference, or raise AuditRefError."""
    if not isinstance(ref, dict):
        raise AuditRefError("gateway_audit_ref must be a structured object")
    for field in REQUIRED_FIELDS:
        if field not in ref or ref[field] in (None, ""):
            raise AuditRefError(f"gateway_audit_ref missing {field}")
    if not valid_workflow_id(ref[RUN_ID_ATTR]):
        raise AuditRefError("gateway_audit_ref gen_ai.run.id is not a 128-bit hex value")
    if ref.get("decision") not in ALLOWED_DECISIONS:
        raise AuditRefError("gateway_audit_ref decision is not recognised")
    if public_pem:
        try:
            signature = base64.b64decode(str(ref["signature"]), validate=True)
            key = load_pem_public_key(
                public_pem.encode() if isinstance(public_pem, str) else public_pem
            )
            key.verify(signature, canonical_payload(ref))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AuditRefError("gateway_audit_ref signature verification failed") from exc
    return ref
