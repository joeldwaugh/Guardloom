from pathlib import Path

from jsonschema import Draft202012Validator

from guardloom.bypass.detector import detect_bypasses, load_public_key
from guardloom.io import load_json, load_jsonl

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "bypass"
GATEWAY_KEY = load_public_key(FIXTURES / "gateway-public.pem")

INV = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SAAS_BOUND = "dddddddddddddddddddddddddddddddd"
SAAS_MISSING = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
SAAS_INFERRED = "ffffffffffffffffffffffffffffffff"
MISMATCH_SPAN = "11111111111111111111111111111111"


def _run(gateway=None, spans=None, hosts=None, saas=None, key=GATEWAY_KEY):
    return detect_bypasses(
        gateway if gateway is not None else load_jsonl(FIXTURES / "gateway-audit.jsonl"),
        spans if spans is not None else load_jsonl(FIXTURES / "otel-spans.jsonl"),
        hosts if hosts is not None else load_jsonl(FIXTURES / "host-network.jsonl"),
        saas_registry=saas if saas is not None else load_json(FIXTURES / "saas-registry.json"),
        gateway_public_key=key,
    )


def test_fixture_schemas():
    gateway_schema = load_json(ROOT / "schemas" / "gateway-audit-event.schema.json")
    otel_schema = load_json(ROOT / "schemas" / "otel-span.schema.json")
    host_schema = load_json(ROOT / "schemas" / "host-network-event.schema.json")
    for record in load_jsonl(FIXTURES / "gateway-audit.jsonl"):
        Draft202012Validator(gateway_schema).validate(record)
        assert record["kind"] == "authorization"
        assert record["source"] == "gateway"
        assert "gen_ai.run.id" in record["otel"]
        assert "signature" in record["gateway_audit_ref"]
        assert record["gateway_audit_ref"]["gen_ai.run.id"] == record["otel"]["gen_ai.run.id"]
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
    assert all(item.get("thread.run_id") != INV for item in findings)


def test_direct_llm_api_without_gateway_is_flagged():
    findings = _run()
    match = [item for item in findings if item["destination"] == "api.openai.com"]
    assert len(match) == 1
    assert "no_matching_gateway_record" in match[0]["reasons"]
    assert "missing_thread_workflow_id" in match[0]["reasons"]
    assert match[0]["confidence"] == "high"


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
    assert match[0]["matched_gateway_event_id"] == "aud-allow-tickets"
    assert match[0]["reasons"] == ["missing_thread_workflow_id"]


def test_mismatched_workflow_id_is_flagged():
    findings = _run()
    match = [item for item in findings if item["tool_call_id"] == "call-mismatch-4"]
    assert len(match) == 1
    assert match[0]["thread.run_id"] == MISMATCH_SPAN
    assert "workflow_id_mismatch" in match[0]["reasons"]
    assert match[0]["matched_gateway_run_id"] == "22222222222222222222222222222222"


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
        and item.get("workflow_id") == SAAS_BOUND
    ]
    assert saas_ok == []
    missing = [item for item in findings if item.get("workflow_id") == SAAS_MISSING]
    assert len(missing) == 1
    assert "saas_path_missing_platform_audit" in missing[0]["reasons"]
    assert missing[0]["thread.correlation.quality"] == "shared_id"
    assert missing[0]["confidence"] == "medium"


def test_inferred_saas_correlation_is_lower_confidence():
    findings = _run()
    match = [
        item
        for item in findings
        if item.get("workflow_id") == SAAS_INFERRED or item.get("gen_ai.run.id") == SAAS_INFERRED
    ]
    assert match
    for item in match:
        assert "inferred_correlation" in item["reasons"]
        assert item["confidence"] == "low"
        assert item["severity"] == "medium"
        assert item["thread.correlation.quality"] == "inferred"


def test_unsigned_or_tampered_gateway_ref_is_not_a_match():
    gateway = load_jsonl(FIXTURES / "gateway-audit.jsonl")
    tampered = []
    for record in gateway:
        copy = dict(record)
        ref = dict(record["gateway_audit_ref"])
        ref["signature"] = "AAAA"
        copy["gateway_audit_ref"] = ref
        tampered.append(copy)
    findings = _run(gateway=tampered)
    inventory = [item for item in findings if item["tool_call_id"] == "call-inventory-1"]
    assert inventory
    assert all("no_matching_gateway_record" in item["reasons"] for item in inventory)


def test_token_copy_disagrees_with_span_copy():
    spans = load_jsonl(FIXTURES / "otel-spans.jsonl")
    hosts = load_jsonl(FIXTURES / "host-network.jsonl")
    mutated = []
    for span in spans:
        item = dict(span)
        if item.get("span_id") == "bbbbbbbbbbbbbbbb":
            item["thread.run_id"] = INV
            attrs = dict(item["attributes"])
            attrs["gen_ai.run.id"] = "99999999999999999999999999999999"
            item["attributes"] = attrs
        mutated.append(item)
    findings = _run(spans=mutated, hosts=hosts)
    match = [
        item
        for item in findings
        if item["source"] == "otel" and item["span_id"] == "bbbbbbbbbbbbbbbb"
    ]
    assert len(match) == 1
    assert "workflow_id_mismatch" in match[0]["reasons"]
    assert match[0]["thread.run_id"] == INV


def test_findings_match_schema():
    schema = load_json(ROOT / "schemas" / "bypass-finding.schema.json")
    for finding in _run():
        Draft202012Validator(schema).validate(finding)
