import json
from pathlib import Path

from guardloom.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_bypass_cli_reports_findings(capsys):
    code = main(
        [
            "bypass",
            "--gateway",
            str(ROOT / "fixtures" / "bypass" / "gateway-audit.jsonl"),
            "--otel",
            str(ROOT / "fixtures" / "bypass" / "otel-spans.jsonl"),
            "--hostnet",
            str(ROOT / "fixtures" / "bypass" / "host-network.jsonl"),
            "--saas",
            str(ROOT / "fixtures" / "bypass" / "saas-registry.json"),
            "--gateway-key",
            str(ROOT / "fixtures" / "bypass" / "gateway-public.pem"),
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    destinations = [row.get("destination") for row in payload["findings"]]
    assert code == 1
    assert payload["finding_count"] >= 1
    assert any(destination == "api.openai.com" for destination in destinations)


def test_pentest_cli_allows_lab_manifest(capsys):
    code = main(["pentest", "--manifest", str(ROOT / "pentest" / "sample-manifest.yaml")])
    captured = capsys.readouterr()
    assert code == 0
    assert '"decision": "allow"' in captured.out


def test_pentest_cli_denies_live_manifest(capsys):
    code = main(["pentest", "--manifest", str(ROOT / "pentest" / "live-target-manifest.yaml")])
    captured = capsys.readouterr()
    assert code == 2
    assert '"decision": "deny"' in captured.out
