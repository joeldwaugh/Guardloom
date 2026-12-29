"""Correlate gateway audit records with OTel spans and host/network telemetry.

A governed agent action is expected to leave a Wardthread gateway record that
carries a THREAD workflow_id. Agent or LLM-API activity with no matching
gateway record, or with no THREAD workflow ID, is a control-plane bypass.

Registered SaaS-hosted paths never cross the Wardthread gateway. Those paths
are checked against the platform audit record instead (Holdthread section 4.7).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from guardloom.timeutil import parse_timestamp, within_window

ALLOW_DECISIONS = {"allow", "approved"}
DENY_DECISIONS = {"deny", "denied", "needs_approval"}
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


def _attr(record: dict[str, Any], *keys: str) -> Any:
    attributes = record.get("attributes") or {}
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
        if key in attributes and attributes[key] not in (None, ""):
            return attributes[key]
    return None


def _norm_host(value: Any) -> str:
    if not value:
        return ""
    return str(value).strip().lower().rstrip(".")


def is_agent_span(span: dict[str, Any]) -> bool:
    name = str(span.get("name") or "").strip().lower()
    operation = str(_attr(span, "gen_ai.operation.name") or "").strip().lower()
    if name in AGENT_SPAN_NAMES or operation in AGENT_OPERATIONS:
        return True
    if _attr(span, "gen_ai.tool.name", "gen_ai.agent.id", "mcp.server"):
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


def _index_gateway(events: list[dict[str, Any]]) -> dict[str, Any]:
    by_call: dict[str, dict[str, Any]] = {}
    by_span: dict[tuple[str, str], dict[str, Any]] = {}
    by_workflow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_host_dest: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        call_id = _attr(event, "tool_call_id", "gen_ai.tool.call.id")
        if call_id:
            by_call[str(call_id)] = event
        trace_id = _attr(event, "trace_id")
        span_id = _attr(event, "span_id")
        if trace_id and span_id:
            by_span[(str(trace_id), str(span_id))] = event
        workflow_id = _attr(event, "workflow_id")
        if workflow_id:
            by_workflow[str(workflow_id)].append(event)
        src = _norm_host(_attr(event, "src_host", "source_host"))
        dest = _norm_host(_attr(event, "destination", "dst_host", "tool_name"))
        if src and dest:
            by_host_dest[(src, dest)].append(event)
    return {
        "by_call": by_call,
        "by_span": by_span,
        "by_workflow": by_workflow,
        "by_host_dest": by_host_dest,
        "events": events,
    }


def _match_gateway(
    record: dict[str, Any],
    index: dict[str, Any],
    window_seconds: float,
) -> dict[str, Any] | None:
    call_id = _attr(record, "tool_call_id", "gen_ai.tool.call.id")
    if call_id and str(call_id) in index["by_call"]:
        return index["by_call"][str(call_id)]

    trace_id = _attr(record, "trace_id")
    span_id = _attr(record, "span_id")
    if trace_id and span_id:
        match = index["by_span"].get((str(trace_id), str(span_id)))
        if match:
            return match

    workflow_id = _attr(record, "workflow_id")
    dest = _norm_host(
        _attr(record, "destination", "dst_host", "gen_ai.tool.name", "tool_name", "server.address")
    )
    record_time = parse_timestamp(
        str(_attr(record, "timestamp", "start_time", "time") or "") or None
    )
    if workflow_id:
        for candidate in index["by_workflow"].get(str(workflow_id), []):
            candidate_dest = _norm_host(_attr(candidate, "destination", "dst_host", "tool_name"))
            candidate_time = parse_timestamp(str(_attr(candidate, "timestamp") or "") or None)
            dest_ok = not dest or not candidate_dest or dest == candidate_dest
            time_ok = record_time is None or within_window(
                record_time, candidate_time, window_seconds
            )
            if dest_ok and time_ok:
                return candidate

    src = _norm_host(_attr(record, "src_host", "source_host", "host.name"))
    if src and dest:
        for candidate in index["by_host_dest"].get((src, dest), []):
            candidate_time = parse_timestamp(str(_attr(candidate, "timestamp") or "") or None)
            if record_time is None or within_window(record_time, candidate_time, window_seconds):
                return candidate
    return None


def _saas_path(
    record: dict[str, Any],
    saas_registry: list[dict[str, Any]] | None,
) -> dict[str, Any] | None:
    if not saas_registry:
        return None
    platform = str(_attr(record, "saas_platform", "platform") or "")
    connector = str(_attr(record, "saas_connector", "connector") or "")
    dest = _norm_host(_attr(record, "destination", "dst_host", "mcp.server"))
    for entry in saas_registry:
        if platform and platform == entry.get("platform"):
            return entry
        if connector and connector == entry.get("connector"):
            return entry
        hosts = {_norm_host(host) for host in entry.get("hosts") or []}
        if dest and dest in hosts:
            return entry
    return None


def _finding(
    *,
    source: str,
    record: dict[str, Any],
    reasons: list[str],
    gateway: dict[str, Any] | None,
    severity: str = "high",
) -> dict[str, Any]:
    return {
        "finding_id": f"bypass-{source}-{_attr(record, 'event_id', 'span_id', 'id') or 'unknown'}",
        "family": "control_bypass",
        "severity": severity,
        "source": source,
        "reasons": reasons,
        "workflow_id": _attr(record, "workflow_id"),
        "trace_id": _attr(record, "trace_id"),
        "span_id": _attr(record, "span_id"),
        "tool_call_id": _attr(record, "tool_call_id", "gen_ai.tool.call.id"),
        "agent_id": _attr(record, "agent_id", "gen_ai.agent.id"),
        "src_host": _attr(record, "src_host", "host.name"),
        "destination": _attr(
            record, "destination", "dst_host", "gen_ai.tool.name", "tool_name", "server.address"
        ),
        "matched_gateway_event_id": None if gateway is None else gateway.get("event_id"),
        "summary": _summary(source, reasons),
    }


def _summary(source: str, reasons: list[str]) -> str:
    joined = ", ".join(reasons)
    return f"{source} agent or LLM-API activity flagged: {joined}"


def detect_bypasses(
    gateway_events: list[dict[str, Any]],
    otel_spans: list[dict[str, Any]],
    host_events: list[dict[str, Any]],
    saas_registry: list[dict[str, Any]] | None = None,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Return bypass findings for unmatched or unidentified agent activity."""
    index = _index_gateway(gateway_events)
    findings: list[dict[str, Any]] = []

    for span in otel_spans:
        if not is_agent_span(span):
            continue
        saas = _saas_path(span, saas_registry)
        workflow_id = _attr(span, "workflow_id")
        if saas:
            reasons = []
            if not _attr(span, "platform_audit_id", "saas_audit_id"):
                reasons.append("saas_path_missing_platform_audit")
            if not workflow_id:
                reasons.append("missing_thread_workflow_id")
            if reasons:
                findings.append(_finding(source="otel", record=span, reasons=reasons, gateway=None))
            continue

        gateway = _match_gateway(span, index, window_seconds)
        reasons: list[str] = []
        decision = str((gateway or {}).get("decision") or "").lower()
        if gateway is None:
            reasons.append("no_matching_gateway_record")
        elif decision in DENY_DECISIONS:
            reasons.append("gateway_denied_or_unapproved")
        elif decision not in ALLOW_DECISIONS:
            reasons.append("no_matching_gateway_record")
        if not workflow_id:
            reasons.append("missing_thread_workflow_id")
        elif gateway and gateway.get("workflow_id") and gateway.get("workflow_id") != workflow_id:
            reasons.append("workflow_id_mismatch")
        if reasons:
            findings.append(_finding(source="otel", record=span, reasons=reasons, gateway=gateway))

    for event in host_events:
        if not is_agent_or_llm_activity(event):
            continue
        saas = _saas_path(event, saas_registry)
        workflow_id = _attr(event, "workflow_id")
        if saas:
            reasons = []
            if not _attr(event, "platform_audit_id", "saas_audit_id"):
                reasons.append("saas_path_missing_platform_audit")
            if not workflow_id:
                reasons.append("missing_thread_workflow_id")
            if reasons:
                findings.append(
                    _finding(source="hostnet", record=event, reasons=reasons, gateway=None)
                )
            continue

        gateway = _match_gateway(event, index, window_seconds)
        reasons = []
        decision = str((gateway or {}).get("decision") or "").lower()
        if gateway is None:
            reasons.append("no_matching_gateway_record")
        elif decision in DENY_DECISIONS:
            reasons.append("gateway_denied_or_unapproved")
        elif decision not in ALLOW_DECISIONS:
            reasons.append("no_matching_gateway_record")
        if not workflow_id:
            reasons.append("missing_thread_workflow_id")
        elif gateway and gateway.get("workflow_id") and gateway.get("workflow_id") != workflow_id:
            reasons.append("workflow_id_mismatch")
        if reasons:
            findings.append(
                _finding(source="hostnet", record=event, reasons=reasons, gateway=gateway)
            )

    findings.sort(key=lambda item: item["finding_id"])
    return findings
