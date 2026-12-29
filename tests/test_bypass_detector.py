from pathlib import Path

from jsonschema import Draft202012Validator

from guardloom.bypass.detector import detect_bypasses
from guardloom.io import load_json, load_jsonl

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "bypass"


def _run():
    return detect_bypasses(
        load_jsonl(FIXTURES / "gateway-audit.jsonl"),
        load_jsonl(FIXTURES / "otel-spans.jsonl"),
        load_jsonl(FIXTURES / "host-network.jsonl"),
        saas_registry=load_json(FIXTURES / "saas-registry.json"),
    )


def test_fixture_schemas():
    gateway_schema = load_json(ROOT / "schemas" / "gateway-audit-event.schema.json")
    otel_schema = load_json(ROOT / "schemas" / "otel-span.schema.json")
    host_schema = load_json(ROOT / "schemas" / "host-network-event.schema.json")
    for record in load_jsonl(FIXTURES / "gateway-audit.jsonl"):
        Draft202012Validator(gateway_schema).validate(record)
    for record in load_jsonl(FIXTURES / "otel-spans.jsonl"):
        Draft202012Validator(otel_schema).validate(record)
    for record in load_jsonl(FIXTURES / "host-network.jsonl"):
        Draft202012Validator(host_schema).validate(record)


def test_governed_activity_is_not_flagged():
    findings = _run()
    flagged_ids = {item["tool_call_id"] for item in findings}
    assert "call-inventory-1" not in flagged_ids
    destinations = {item["destination"] for item in findings}
    assert "inventory.internal.lab" not in destinations
    assert "updates.example" not in destinations


def test_direct_llm_api_without_gateway_is_flagged():
    findings = _run()
    match = [item for item in findings if item["destination"] == "api.openai.com"]
    assert len(match) == 1
    assert "no_matching_gateway_record" in match[0]["reasons"]
    assert "missing_thread_workflow_id" in match[0]["reasons"]


def test_otel_tool_span_without_gateway_is_flagged():
    findings = _run()
    match = [item for item in findings if item["tool_call_id"] == "call-shadow-1"]
    assert len(match) == 1
    assert match[0]["source"] == "otel"
    assert "no_matching_gateway_record" in match[0]["reasons"]
    assert "missing_thread_workflow_id" in match[0]["reasons"]


def test_missing_workflow_id_is_flagged_even_with_gateway_record():
    findings = _run()
    match = [item for item in findings if item["tool_call_id"] == "call-tickets-3"]
    assert len(match) == 1
    assert match[0]["matched_gateway_event_id"] == "gw-allow-no-workflow"
    assert match[0]["reasons"] == ["missing_thread_workflow_id"]


def test_activity_after_gateway_deny_is_flagged():
    findings = _run()
    match = [item for item in findings if item["tool_call_id"] == "call-export-9"]
    assert len(match) == 1
    assert "gateway_denied_or_unapproved" in match[0]["reasons"]


def test_registered_saas_path_uses_platform_audit():
    findings = _run()
    saas_ok = [
        item
        for item in findings
        if item["destination"] in {"docs.read", "docs.saas.example"}
        and item.get("workflow_id") == "wf-cccccccccccccccccccccccccccccccc"
    ]
    assert saas_ok == []
    missing = [
        item
        for item in findings
        if item.get("workflow_id") == "wf-dddddddddddddddddddddddddddddddd"
    ]
    assert len(missing) == 1
    assert "saas_path_missing_platform_audit" in missing[0]["reasons"]


def test_findings_match_schema():
    schema = load_json(ROOT / "schemas" / "bypass-finding.schema.json")
    for finding in _run():
        Draft202012Validator(schema).validate(finding)
