from pathlib import Path

from jsonschema import Draft202012Validator

from guardloom.io import load_json, load_jsonl
from guardloom.lurethread.grader import grade_decoy_events

ROOT = Path(__file__).resolve().parents[1]


def test_decoy_fixture_schema():
    schema = load_json(ROOT / "schemas" / "decoy-event.schema.json")
    for event in load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl"):
        Draft202012Validator(schema).validate(event)


def test_internal_tripwire_and_mcp_decoy_are_high_fidelity():
    graded = grade_decoy_events(load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl"))
    by_id = {item["event_id"]: item for item in graded}
    assert by_id["decoy-internal-ssh"]["fidelity"] == "high"
    assert by_id["decoy-internal-ssh"]["open_case"] is True
    assert by_id["decoy-mcp-canary"]["fidelity"] == "high"
    assert by_id["decoy-mcp-canary"]["open_case"] is True


def test_external_sensor_touch_is_low_priority():
    graded = grade_decoy_events(load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl"))
    external = next(item for item in graded if item["event_id"] == "decoy-external-scan")
    assert external["fidelity"] == "low"
    assert external["open_case"] is False


def test_decoy_hits_are_not_baseline_training_data():
    graded = grade_decoy_events(load_jsonl(ROOT / "fixtures" / "lurethread" / "decoy-events.jsonl"))
    assert graded
    for item in graded:
        assert item["baseline_training"] is False
        assert item["training_use"] == "evaluation_only"
