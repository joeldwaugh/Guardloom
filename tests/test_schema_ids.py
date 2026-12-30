"""Schema identifier compatibility and pinned contract copies."""

from __future__ import annotations

import copy
import importlib.util
import json
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from guardloom.bypass.detector import detect_bypasses, load_public_key
from guardloom.io import load_json, load_jsonl
from guardloom.lurethread.grader import grade_decoy_events
from guardloom.pentest.manifest import load_manifest, validate_manifest
from guardloom.schema_ids import (
    GATEWAY_AUDIT_EVENT_ID,
    GATEWAY_AUDIT_EVENT_LEGACY_ID,
    LOOM_NAMES,
    canonical_schema_id,
    output_schema_id,
    schema_document_accepted,
    schema_id_accepted,
)

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / ".github" / "scripts" / "check-contract-copies.py"
FIXTURES = ROOT / "fixtures" / "bypass"
GATEWAY_KEY = load_public_key(FIXTURES / "gateway-public.pem")

LOOM_LEGACY = {
    name: f"https://github.com/joeldwaugh/Guardloom/schemas/{name}.schema.json"
    for name in LOOM_NAMES
}


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_contract_copies", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_owned_schema_ids_use_canonical_loom_namespace():
    for name in LOOM_NAMES:
        schema = load_json(ROOT / "schemas" / f"{name}.schema.json")
        assert schema["$id"] == output_schema_id(name)
        assert schema_document_accepted(schema, output_schema_id(name))


def test_gateway_schema_is_pinned_copy_with_common_id():
    schema = load_json(ROOT / "schemas" / "gateway-audit-event.schema.json")
    assert schema["$id"] == GATEWAY_AUDIT_EVENT_ID
    lock = load_json(ROOT / "contracts.lock.json")
    entry = lock["copies"][0]
    assert entry["source_repo"] == "joeldwaugh/Agentic-AI-Control-Plane"
    assert entry["source_path"] == "contracts/schemas/gateway-audit-event.schema.json"
    assert entry["source_commit"] == "a7828740d8b32e95ccb8f9b6e5b9b854d7746fd9"


@pytest.mark.parametrize(
    "identifier,canonical",
    [
        (GATEWAY_AUDIT_EVENT_LEGACY_ID, GATEWAY_AUDIT_EVENT_ID),
        (GATEWAY_AUDIT_EVENT_ID, GATEWAY_AUDIT_EVENT_ID),
        *[(LOOM_LEGACY[name], output_schema_id(name)) for name in LOOM_NAMES],
        *[(output_schema_id(name), output_schema_id(name)) for name in LOOM_NAMES],
    ],
)
def test_old_and_new_identifiers_resolve(identifier, canonical):
    assert canonical_schema_id(identifier) == canonical
    assert schema_id_accepted(identifier, canonical)


def test_old_id_schema_documents_still_validate_fixtures():
    cases = [
        (
            "gateway-audit-event",
            GATEWAY_AUDIT_EVENT_LEGACY_ID,
            load_jsonl(FIXTURES / "gateway-audit.jsonl"),
        ),
        (
            "otel-span",
            LOOM_LEGACY["otel-span"],
            load_jsonl(FIXTURES / "otel-spans.jsonl"),
        ),
        (
            "host-network-event",
            LOOM_LEGACY["host-network-event"],
            load_jsonl(FIXTURES / "host-network.jsonl"),
        ),
        (
            "decoy-event",
            LOOM_LEGACY["decoy-event"],
            load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl"),
        ),
    ]
    for name, legacy_id, records in cases:
        schema = load_json(ROOT / "schemas" / f"{name}.schema.json")
        legacy = copy.deepcopy(schema)
        legacy["$id"] = legacy_id
        assert schema_document_accepted(legacy, output_schema_id(name))
        for record in records:
            Draft202012Validator(legacy).validate(record)
            Draft202012Validator(schema).validate(record)

    finding_schema = load_json(ROOT / "schemas" / "bypass-finding.schema.json")
    legacy_finding = copy.deepcopy(finding_schema)
    legacy_finding["$id"] = LOOM_LEGACY["bypass-finding"]
    findings = detect_bypasses(
        load_jsonl(FIXTURES / "gateway-audit.jsonl"),
        load_jsonl(FIXTURES / "otel-spans.jsonl"),
        load_jsonl(FIXTURES / "host-network.jsonl"),
        saas_registry=load_json(FIXTURES / "saas-registry.json"),
        gateway_public_key=GATEWAY_KEY,
    )
    assert findings
    for finding in findings:
        Draft202012Validator(legacy_finding).validate(finding)
        Draft202012Validator(finding_schema).validate(finding)

    manifest_schema = load_json(ROOT / "schemas" / "engagement-manifest.schema.json")
    legacy_manifest = copy.deepcopy(manifest_schema)
    legacy_manifest["$id"] = LOOM_LEGACY["engagement-manifest"]
    manifest = load_manifest(ROOT / "pentest" / "sample-manifest.yaml")
    Draft202012Validator(legacy_manifest).validate(manifest)
    Draft202012Validator(manifest_schema).validate(manifest)


def test_old_id_input_records_still_validate():
    gateway = load_jsonl(FIXTURES / "gateway-audit.jsonl")
    spans = load_jsonl(FIXTURES / "otel-spans.jsonl")
    hosts = load_jsonl(FIXTURES / "host-network.jsonl")
    for record in gateway:
        record["schema"] = GATEWAY_AUDIT_EVENT_LEGACY_ID
    for record in spans:
        record["schema"] = LOOM_LEGACY["otel-span"]
    for record in hosts:
        record["schema"] = LOOM_LEGACY["host-network-event"]
    findings = detect_bypasses(
        gateway,
        spans,
        hosts,
        saas_registry=load_json(FIXTURES / "saas-registry.json"),
        gateway_public_key=GATEWAY_KEY,
    )
    assert findings

    events = load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl")
    for event in events:
        event["schema"] = LOOM_LEGACY["decoy-event"]
    graded = grade_decoy_events(events)
    assert graded

    manifest = load_manifest(ROOT / "pentest" / "sample-manifest.yaml")
    manifest["schema"] = LOOM_LEGACY["engagement-manifest"]
    result = validate_manifest(manifest)
    assert result["decision"] == "allow"


def test_new_output_carries_canonical_ids():
    findings = detect_bypasses(
        load_jsonl(FIXTURES / "gateway-audit.jsonl"),
        load_jsonl(FIXTURES / "otel-spans.jsonl"),
        load_jsonl(FIXTURES / "host-network.jsonl"),
        saas_registry=load_json(FIXTURES / "saas-registry.json"),
        gateway_public_key=GATEWAY_KEY,
    )
    assert findings
    for finding in findings:
        assert finding["schema"] == output_schema_id("bypass-finding")

    graded = grade_decoy_events(load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl"))
    assert graded
    for item in graded:
        assert item["schema"] == output_schema_id("decoy-event")

    result = validate_manifest(load_manifest(ROOT / "pentest" / "sample-manifest.yaml"))
    assert result["schema"] == output_schema_id("engagement-manifest")


def test_signed_gateway_fixtures_are_not_rewritten():
    path = FIXTURES / "gateway-audit.jsonl"
    before = path.read_bytes()
    detect_bypasses(
        load_jsonl(path),
        load_jsonl(FIXTURES / "otel-spans.jsonl"),
        load_jsonl(FIXTURES / "host-network.jsonl"),
        saas_registry=load_json(FIXTURES / "saas-registry.json"),
        gateway_public_key=GATEWAY_KEY,
    )
    assert path.read_bytes() == before
    for record in load_jsonl(path):
        assert "schema" not in record
        assert "signature" in record["gateway_audit_ref"]


def test_pinned_copies_match_lock():
    checker = _load_checker()
    assert checker.mismatches(ROOT) == []
    assert checker.main(["--root", str(ROOT)]) == 0


def test_checker_catches_deliberate_mismatch(tmp_path):
    checker = _load_checker()
    root = tmp_path / "repo"
    (root / "schemas").mkdir(parents=True)
    shutil.copyfile(ROOT / "contracts.lock.json", root / "contracts.lock.json")
    shutil.copyfile(
        ROOT / "schemas" / "gateway-audit-event.schema.json",
        root / "schemas" / "gateway-audit-event.schema.json",
    )
    assert checker.mismatches(root) == []

    drifted = root / "schemas" / "gateway-audit-event.schema.json"
    payload = json.loads(drifted.read_text())
    payload["title"] = "drifted gateway audit event"
    drifted.write_text(json.dumps(payload) + "\n")

    problems = checker.mismatches(root)
    assert problems
    assert any("gateway-audit-event.schema.json" in item for item in problems)
    assert checker.main(["--root", str(root)]) == 1
