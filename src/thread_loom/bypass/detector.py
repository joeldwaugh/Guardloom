"""Correlate gateway audit records with OTel spans and host/network telemetry.

A governed agent action is expected to leave a Wardthread gateway record whose
signed `gateway_audit_ref` carries `gen_ai.run.id`. The trusted workflow ID is
the token claim `thread.run_id`. Agent or LLM-API activity with no matching
gateway record, a missing workflow ID, or a mismatched one is a control-plane
bypass.

Registered SaaS-hosted paths never cross the Wardthread gateway. Those paths
are checked against the platform audit record. THREAD marks correlation as
`bound`, `shared_id`, or `inferred`. `inferred` is lower confidence.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from thread_loom.bypass.audit_ref import AuditRefError, structured_audit_ref, verify_audit_ref
from thread_loom.bypass.fields import (
    RUN_ID_ATTR,
    TOKEN_RUN_ID_CLAIM,
    activity_run_id,
    correlation_quality,
    gateway_run_id,
    lookup,
    valid_workflow_id,
)
from thread_loom.schema_ids import output_schema_id, require_record_schema
from thread_loom.timeutil import parse_timestamp, within_window

ALLOW_DECISIONS = {"allow", "approved"}
DENY_DECISIONS = {"deny", "denied", "needs_approval", "escalate"}
AGENT_SPAN_NAMES = {"execute_tool", "invoke_agent", "chat", "embeddings"}
AGENT_OPERATIONS = {"execute_tool", "invoke_agent", "chat", "embeddings", "generate_content"}
LLM_API_HOSTS = {
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.cohere.com",
    "openrouter.ai",
    "api.together.xyz",
}
AGENT_HOST_KINDS = {"llm_api", "mcp_tool", "agent_runtime", "tool_call", "model_egress"}
DEFAULT_WINDOW_SECONDS = 5.0


def _norm_host(value: Any) -> str:
    if not value:
        return ""
    return str(value).strip().lower().rstrip(".")


def is_agent_span(span: dict[str, Any]) -> bool:
    name = str(span.get("name") or span.get("span_name") or "").strip().lower()
    operation = str(lookup(span, "gen_ai.operation.name") or "").strip().lower()
    if name in AGENT_SPAN_NAMES or operation in AGENT_OPERATIONS:
        return True
    if lookup(span, "gen_ai.tool.name", "gen_ai.agent.id", "mcp.server"):
        return True
    return False


def is_agent_or_llm_activity(event: dict[str, Any]) -> bool:
    kind = str(event.get("kind") or "").strip().lower()
    if kind in AGENT_HOST_KINDS:
        return True
    dest = _norm_host(event.get("dst_host") or event.get("destination"))
    if dest in LLM_API_HOSTS:
        return True
    process = str(event.get("src_process") or "").lower()
    if any(token in process for token in ("agent", "llm", "mcp")):
        return True
    return False


def _record_time(record: dict[str, Any]) -> datetime | None:
    raw = lookup(record, "timestamp", "start_time", "time")
    if raw:
        return parse_timestamp(str(raw))
    issued = lookup(record, "issued_at")
    if isinstance(issued, int):
        return datetime.fromtimestamp(issued, tz=UTC)
    return None


def _destination(record: dict[str, Any]) -> str:
    return _norm_host(
        lookup(
            record,
            "destination",
            "dst_host",
            "gen_ai.tool.name",
            "tool_name",
            "server.address",
            "action",
        )
    )


def _trusted_gateway_record(
    event: dict[str, Any],
    public_pem: bytes | str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    ref = structured_audit_ref(event)
    if ref is None:
        return None, "untrusted_gateway_audit_ref"
    try:
        verify_audit_ref(ref, public_pem)
    except AuditRefError:
        return None, "untrusted_gateway_audit_ref"
    return event, None


def _index_gateway(
    events: list[dict[str, Any]],
    public_pem: bytes | str | None,
) -> dict[str, Any]:
    by_audit: dict[str, dict[str, Any]] = {}
    by_call: dict[str, dict[str, Any]] = {}
    by_span: dict[tuple[str, str], dict[str, Any]] = {}
    by_workflow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_host_dest: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    trusted: list[dict[str, Any]] = []
    for event in events:
        verified, _reason = _trusted_gateway_record(event, public_pem)
        if verified is None:
            continue
        trusted.append(event)
        ref = structured_audit_ref(event) or {}
        audit_id = ref.get("audit_id")
        if audit_id:
            by_audit[str(audit_id)] = event
        call_id = lookup(event, "tool_call_id", "gen_ai.tool.call.id")
        if call_id:
            by_call[str(call_id)] = event
        trace_id = lookup(event, "trace_id")
        span_id = lookup(event, "span_id")
        if trace_id and span_id:
            by_span[(str(trace_id), str(span_id))] = event
        workflow_id = gateway_run_id(event)
        if workflow_id:
            by_workflow[str(workflow_id)].append(event)
        src = _norm_host(lookup(event, "src_host", "source_host"))
        dest = _destination(event)
        if src and dest:
            by_host_dest[(src, dest)].append(event)
    return {
        "by_audit": by_audit,
        "by_call": by_call,
        "by_span": by_span,
        "by_workflow": by_workflow,
        "by_host_dest": by_host_dest,
        "events": trusted,
    }


def _match_gateway(
    record: dict[str, Any],
    index: dict[str, Any],
    window_seconds: float,
) -> dict[str, Any] | None:
    audit_id = lookup(record, "audit_id", "gateway_audit_id")
    if audit_id and str(audit_id) in index["by_audit"]:
        return index["by_audit"][str(audit_id)]

    call_id = lookup(record, "tool_call_id", "gen_ai.tool.call.id")
    if call_id and str(call_id) in index["by_call"]:
        return index["by_call"][str(call_id)]

    trace_id = lookup(record, "trace_id")
    span_id = lookup(record, "span_id")
    if trace_id and span_id:
        match = index["by_span"].get((str(trace_id), str(span_id)))
        if match:
            return match

    workflow_id, _token, _span = activity_run_id(record)
    dest = _destination(record)
    record_time = _record_time(record)
    if workflow_id:
        for candidate in index["by_workflow"].get(str(workflow_id), []):
            candidate_dest = _destination(candidate)
            dest_ok = not dest or not candidate_dest or dest == candidate_dest
            time_ok = record_time is None or within_window(
                record_time, _record_time(candidate), window_seconds
            )
            if dest_ok and time_ok:
                return candidate

    src = _norm_host(lookup(record, "src_host", "source_host", "host.name"))
    if src and dest:
        for candidate in index["by_host_dest"].get((src, dest), []):
            if record_time is None or within_window(
                record_time, _record_time(candidate), window_seconds
            ):
                return candidate
    return None


def _saas_path(
    record: dict[str, Any],
    saas_registry: list[dict[str, Any]] | None,
) -> dict[str, Any] | None:
    if not saas_registry:
        return None
    platform = str(lookup(record, "saas_platform", "platform") or "")
    connector = str(lookup(record, "saas_connector", "connector") or "")
    dest = _norm_host(lookup(record, "destination", "dst_host", "mcp.server"))
    for entry in saas_registry:
        if platform and platform == entry.get("platform"):
            return entry
        if connector and connector == entry.get("connector"):
            return entry
        hosts = {_norm_host(host) for host in entry.get("hosts") or []}
        if dest and dest in hosts:
            return entry
    return None


def _confidence(quality: str | None, reasons: list[str]) -> str:
    if quality == "inferred" or "inferred_correlation" in reasons:
        return "low"
    if quality == "shared_id":
        return "medium"
    return "high"


def _severity(reasons: list[str], confidence: str) -> str:
    if reasons == ["inferred_correlation"] or (
        confidence == "low" and set(reasons) <= {"inferred_correlation"}
    ):
        return "medium"
    return "high"


def _finding(
    *,
    source: str,
    record: dict[str, Any],
    reasons: list[str],
    gateway: dict[str, Any] | None,
    quality: str | None,
) -> dict[str, Any]:
    run_id, token_id, span_id_attr = activity_run_id(record)
    confidence = _confidence(quality, reasons)
    gateway_ref = structured_audit_ref(gateway) if gateway else None
    finding_key = lookup(record, "event_id", "span_id", "id") or "unknown"
    return {
        "schema": output_schema_id("bypass-finding"),
        "finding_id": f"bypass-{source}-{finding_key}",
        "family": "control_bypass",
        "severity": _severity(reasons, confidence),
        "confidence": confidence,
        "source": source,
        "reasons": reasons,
        "workflow_id": run_id,
        RUN_ID_ATTR: span_id_attr or run_id,
        TOKEN_RUN_ID_CLAIM: token_id,
        "thread.correlation.quality": quality,
        "trace_id": lookup(record, "trace_id"),
        "span_id": lookup(record, "span_id"),
        "tool_call_id": lookup(record, "tool_call_id", "gen_ai.tool.call.id"),
        "agent_id": lookup(record, "agent_id", "gen_ai.agent.id"),
        "src_host": lookup(record, "src_host", "host.name"),
        "destination": lookup(
            record, "destination", "dst_host", "gen_ai.tool.name", "tool_name", "server.address"
        ),
        "matched_gateway_event_id": None if gateway_ref is None else gateway_ref.get("audit_id"),
        "matched_gateway_run_id": None if gateway is None else gateway_run_id(gateway),
        "summary": _summary(source, reasons, confidence),
    }


def _summary(source: str, reasons: list[str], confidence: str) -> str:
    joined = ", ".join(reasons)
    return f"{source} agent or LLM-API activity flagged: {joined} (confidence {confidence})"


def _evaluate_activity(
    *,
    source: str,
    record: dict[str, Any],
    index: dict[str, Any],
    saas_registry: list[dict[str, Any]] | None,
    window_seconds: float,
) -> dict[str, Any] | None:
    saas = _saas_path(record, saas_registry)
    run_id, token_id, span_copy = activity_run_id(record)
    quality = correlation_quality(record)
    reasons: list[str] = []

    if token_id and span_copy and token_id != span_copy:
        reasons.append("workflow_id_mismatch")
    if run_id and not valid_workflow_id(run_id):
        reasons.append("missing_thread_workflow_id")
        run_id = None

    if saas:
        if not lookup(record, "platform_audit_id", "saas_audit_id"):
            reasons.append("saas_path_missing_platform_audit")
        if not run_id:
            reasons.append("missing_thread_workflow_id")
        if quality == "inferred":
            reasons.append("inferred_correlation")
        if reasons:
            return _finding(
                source=source, record=record, reasons=reasons, gateway=None, quality=quality
            )
        return None

    gateway = _match_gateway(record, index, window_seconds)
    decision = ""
    if gateway is not None:
        ref = structured_audit_ref(gateway) or {}
        decision = str(ref.get("decision") or lookup(gateway, "decision") or "").lower()
    if gateway is None:
        reasons.append("no_matching_gateway_record")
    elif decision in DENY_DECISIONS:
        reasons.append("gateway_denied_or_unapproved")
    elif decision not in ALLOW_DECISIONS:
        reasons.append("no_matching_gateway_record")
    if not run_id:
        reasons.append("missing_thread_workflow_id")
    elif gateway:
        gateway_id = gateway_run_id(gateway)
        if not gateway_id or not valid_workflow_id(gateway_id):
            reasons.append("missing_thread_workflow_id")
        elif gateway_id != run_id:
            reasons.append("workflow_id_mismatch")
    if quality == "inferred":
        reasons.append("inferred_correlation")
    if reasons:
        # Keep reason order stable and unique.
        ordered: list[str] = []
        for reason in reasons:
            if reason not in ordered:
                ordered.append(reason)
        return _finding(
            source=source, record=record, reasons=ordered, gateway=gateway, quality=quality
        )
    return None


def load_public_key(path: str | Path | None) -> bytes | None:
    if not path:
        return None
    return Path(path).read_bytes()


def detect_bypasses(
    gateway_events: list[dict[str, Any]],
    otel_spans: list[dict[str, Any]],
    host_events: list[dict[str, Any]],
    saas_registry: list[dict[str, Any]] | None = None,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    gateway_public_key: bytes | str | None = None,
) -> list[dict[str, Any]]:
    """Return bypass findings for unmatched or unidentified agent activity."""
    for event in gateway_events:
        require_record_schema(event, "gateway-audit-event")
    for span in otel_spans:
        require_record_schema(span, "otel-span")
    for event in host_events:
        require_record_schema(event, "host-network-event")

    index = _index_gateway(gateway_events, gateway_public_key)
    findings: list[dict[str, Any]] = []

    for span in otel_spans:
        if not is_agent_span(span):
            continue
        finding = _evaluate_activity(
            source="otel",
            record=span,
            index=index,
            saas_registry=saas_registry,
            window_seconds=window_seconds,
        )
        if finding:
            findings.append(finding)

    for event in host_events:
        if not is_agent_or_llm_activity(event):
            continue
        finding = _evaluate_activity(
            source="hostnet",
            record=event,
            index=index,
            saas_registry=saas_registry,
            window_seconds=window_seconds,
        )
        if finding:
            findings.append(finding)

    findings.sort(key=lambda item: item["finding_id"])
    return findings
