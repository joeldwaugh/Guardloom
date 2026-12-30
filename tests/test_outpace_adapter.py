"""Synthetic-lab tests for the pinned outpace adapter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from tests.conftest import FIXTURES, ROOT

from guardloom.outpace.adapter import (
    CLOUD_READER,
    IDP_READER,
    absence_claim,
    cite_original,
    read_export,
)
from guardloom.outpace.pin import ADMISSION_PATH, PinError, ensure_outpace, load_pin

OUTPACE = FIXTURES / "outpace"
PERIOD = {"start": "2026-12-01T00:00:00Z", "end": "2026-12-01T23:59:59Z"}


@pytest.fixture(scope="session")
def scripts_dir() -> Path:
    return ensure_outpace()


def test_pin_and_admission_record(scripts_dir: Path) -> None:
    pin = load_pin()
    assert pin["commit"] == "17d99cef86b4b412ac58b25c921023dced4e52ab"
    assert (scripts_dir / CLOUD_READER).is_file()
    record = json.loads(ADMISSION_PATH.read_text(encoding="utf-8"))
    schema = json.loads((ROOT / "schemas" / "outpace-admission-record.schema.json").read_text())
    Draft202012Validator(schema).validate(record)
    assert record["tier"] == "T1"
    assert record["review"]["approved_by"] == "Joel Waugh"
    assert record["review"]["approved_on"] == "2026-12-30"
    assert record["scope"] == "synthetic lab data only"
    assert record["re_review_trigger"] == "any version change"
    assert "unsigned release" in record["known_risks"]


def test_cloudtrail_complete_when_required_types_are_held(
    scripts_dir: Path, tmp_path: Path
) -> None:
    evidence = read_export(
        OUTPACE / "cloudtrail-lab.json",
        reader=CLOUD_READER,
        source="cloudtrail-lab.json",
        system="aws-lab",
        period=PERIOD,
        required_log_types=["aws-trail:management"],
        scripts_dir=scripts_dir,
        work_dir=tmp_path,
    )
    assert evidence["exit_code"] == 0
    assert evidence["reading_state"] == "complete_for_declared_scope"
    assert evidence["export_sha256"]
    assert evidence["records"][0]["native_event_id"] == "lab-cloudtrail-0001"
    assert evidence["records"][0]["thread.run_id"] == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert evidence["records"][0]["thread.correlation.quality"] == "bound"
    assert evidence["records"][1]["thread.correlation.quality"] == "uncorrelated"
    assert evidence["first_recorded_access"]["wording"] == "first recorded access"
    assert evidence["command"][:3] == ["python3", "-I", "-B"]


def test_entra_and_okta_samples(scripts_dir: Path, tmp_path: Path) -> None:
    entra = read_export(
        OUTPACE / "entra-signin-lab.json",
        reader=IDP_READER,
        source="entra-signin-lab.json",
        system="entra-lab",
        period=PERIOD,
        required_log_types=[
            "entra-signin:interactive user",
            "entra-signin:non-interactive user",
            "entra-signin:service principal",
            "entra-signin:managed identity",
        ],
        scripts_dir=scripts_dir,
        work_dir=tmp_path / "entra",
    )
    assert entra["exit_code"] == 0
    assert entra["reading_state"] == "complete_for_declared_scope"
    assert entra["records"][0]["thread.correlation.quality"] == "bound"

    okta = read_export(
        OUTPACE / "okta-lab.json",
        reader=IDP_READER,
        source="okta-lab.json",
        system="okta-lab",
        period=PERIOD,
        required_log_types=["okta"],
        scripts_dir=scripts_dir,
        work_dir=tmp_path / "okta",
    )
    assert okta["exit_code"] == 0
    assert okta["reading_state"] == "complete_for_declared_scope"
    assert okta["records"][0]["native_event_id"] == "lab-okta-0001"
    assert okta["records"][1]["thread.correlation.quality"] == "inferred"
    assert okta["records"][1]["thread.run_id"] is None


def test_exit_1_is_partial(scripts_dir: Path, tmp_path: Path) -> None:
    evidence = read_export(
        OUTPACE / "cloudtrail-unreadable.jsonl",
        reader=CLOUD_READER,
        source="cloudtrail-unreadable.jsonl",
        system="aws-lab",
        period=PERIOD,
        scripts_dir=scripts_dir,
        work_dir=tmp_path,
    )
    assert evidence["exit_code"] == 1
    assert evidence["reading_state"] == "partial"
    assert evidence["not_read"]


def test_exit_3_zoneless_timestamp_is_partial(scripts_dir: Path, tmp_path: Path) -> None:
    evidence = read_export(
        OUTPACE / "cloudtrail-zoneless.json",
        reader=CLOUD_READER,
        source="cloudtrail-zoneless.json",
        system="aws-lab",
        period=PERIOD,
        scripts_dir=scripts_dir,
        work_dir=tmp_path,
    )
    assert evidence["exit_code"] == 3
    assert evidence["reading_state"] == "partial"
    assert evidence["zoneless"] >= 1
    assert evidence["records"][0]["original_timestamp"] == "2026-12-01T10:00:00"
    assert evidence["records"][0]["time_status"] == "unknown"
    assert evidence["first_recorded_access"] is None


def test_missing_required_log_type_is_inconclusive(scripts_dir: Path, tmp_path: Path) -> None:
    cloud = read_export(
        OUTPACE / "cloudtrail-lab.json",
        reader=CLOUD_READER,
        source="cloudtrail-lab.json",
        system="aws-lab",
        period=PERIOD,
        required_log_types=["aws-trail:management", "aws-trail:data"],
        scripts_dir=scripts_dir,
        work_dir=tmp_path / "cloud",
    )
    assert cloud["exit_code"] == 0
    assert "aws-trail:data" in cloud["missing_log_types"]
    assert cloud["reading_state"] == "inconclusive"

    entra = read_export(
        OUTPACE / "entra-signin-missing-type.json",
        reader=IDP_READER,
        source="entra-signin-missing-type.json",
        system="entra-lab",
        period=PERIOD,
        required_log_types=[
            "entra-signin:interactive user",
            "entra-signin:non-interactive user",
        ],
        scripts_dir=scripts_dir,
        work_dir=tmp_path / "entra",
    )
    assert entra["exit_code"] == 0
    assert entra["reading_state"] == "inconclusive"


def test_absence_claim_names_sources_systems_and_period() -> None:
    claim = absence_claim(
        sources=["cloudtrail-lab.json"],
        systems=["aws-lab"],
        period=PERIOD,
        statement="No ConsoleLogin by lab-analyst is held after the first recorded access.",
    )
    assert claim["sources"] == ["cloudtrail-lab.json"]
    assert claim["systems"] == ["aws-lab"]
    assert claim["period"] == PERIOD


def test_cite_check_reads_original_export(scripts_dir: Path) -> None:
    result = cite_original(
        OUTPACE / "cite-report.txt", OUTPACE / "cloudtrail-lab.json", scripts_dir
    )
    assert result["exit_code"] in {0, 1, 3}
    assert result["command"][3].endswith("cite_check.py")


def test_pin_mismatch_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "SHA256SUMS").write_text("deadbeef  dfir-investigation.skill\n", encoding="utf-8")
    (cache / "dfir-investigation.skill").write_bytes(b"not-the-skill")

    def boom(url: str, dest: Path) -> None:
        raise PinError(f"download failed for {url}")

    monkeypatch.setattr("guardloom.outpace.pin.download", boom)
    monkeypatch.setattr(
        "guardloom.outpace.pin._verify_tag_commit",
        lambda pin: (_ for _ in ()).throw(PinError("tag lookup failed")),
    )
    with pytest.raises(PinError, match="cached"):
        ensure_outpace(cache)
