"""Map pinned outpace reader output into Guardloom lab evidence records."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from thread_loom.bypass.fields import TOKEN_RUN_ID_CLAIM, valid_workflow_id
from thread_loom.outpace.pin import PinError, ensure_outpace

READER_TIMEOUT = 30
CLOUD_READER = "cloud_log_read.py"
IDP_READER = "idp_log_read.py"
CITE_READER = "cite_check.py"
COMPLETE = "complete_for_declared_scope"
PARTIAL = "partial"
INCONCLUSIVE = "inconclusive"
ZONE_RE = re.compile(r"(Z|UTC|GMT|[+-]\d\d:?\d\d)$")
NOT_READ_RE = re.compile(r"^\s+(.+): (.+) \((\d+)\)$")
UNRECOGNIZED_RE = re.compile(r"(\d+) records? recognized, (\d+) not recognized")
ZONELESS_RE = re.compile(r"(\d+) records carry no time zone")
MISSING_CLOUD = {
    "aws-trail:data": re.compile(r"No data events"),
    "gcp-audit:data access": re.compile(r"data access\s+none held"),
}
MISSING_ENTRA = re.compile(
    r"(interactive user|non-interactive user|service principal|managed identity)\s+none held"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _clean_env() -> dict[str, str]:
    keep = {"PATH", "LANG", "LC_ALL", "TZ", "HOME", "TMPDIR"}
    env = {key: value for key, value in os.environ.items() if key in keep}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_cli(script: Path, args: list[str], timeout: int = READER_TIMEOUT) -> dict[str, Any]:
    command = ["python3", "-I", "-B", str(script), *args]
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_clean_env(),
            cwd=str(script.parent),
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "exit_code": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "timed_out": True,
            "crashed": False,
        }
    except OSError as exc:
        return {
            "command": command,
            "exit_code": None,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "crashed": True,
        }
    return {
        "command": command,
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "timed_out": False,
        "crashed": False,
    }


def _load_records(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    records: list[dict[str, Any]] = []
    stripped = text.strip()
    if not stripped:
        return records
    if stripped[0] in "[{":
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        if isinstance(payload, dict):
            for key in ("Records", "records", "value", "entries", "items"):
                rows = payload.get(key)
                if isinstance(rows, list):
                    return [row for row in rows if isinstance(row, dict)]
            return [payload]
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            records.append(row)
    return records


def _stamp_text(record: dict[str, Any]) -> str:
    keys = ("eventTime", "time", "createdDateTime", "activityDateTime", "published", "timestamp")
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
        props = record.get("properties")
        if isinstance(props, dict):
            nested = props.get(key)
            if isinstance(nested, str) and nested:
                return nested
    ident = record.get("id")
    if isinstance(ident, dict) and isinstance(ident.get("time"), str):
        return ident["time"]
    return ""


def _native_id(record: dict[str, Any]) -> str | None:
    for key in ("eventID", "id", "uuid"):
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
    props = record.get("properties")
    if isinstance(props, dict):
        value = props.get("id")
        if isinstance(value, str) and value:
            return value
    return None


def _trusted_run_id(record: dict[str, Any]) -> str | None:
    value = record.get(TOKEN_RUN_ID_CLAIM)
    if valid_workflow_id(value):
        return str(value)
    props = record.get("properties")
    if isinstance(props, dict) and valid_workflow_id(props.get(TOKEN_RUN_ID_CLAIM)):
        return str(props[TOKEN_RUN_ID_CLAIM])
    return None


def _weaker_run_id(record: dict[str, Any]) -> str | None:
    value = record.get("gen_ai.run.id")
    if valid_workflow_id(value):
        return str(value)
    return None


def _time_status(original: str) -> str:
    if not original:
        return "unknown"
    return "zoned" if ZONE_RE.search(original.strip()) else "unknown"


def _parse_profile(stdout: str) -> dict[str, Any]:
    not_read = []
    unrecognized = 0
    recognized = 0
    zoneless = 0
    missing_types: list[str] = []
    in_not_read = False
    match = UNRECOGNIZED_RE.search(stdout)
    if match:
        recognized = int(match.group(1))
        unrecognized = int(match.group(2))
    zone_match = ZONELESS_RE.search(stdout)
    if zone_match:
        zoneless = int(zone_match.group(1))
    for line in stdout.splitlines():
        if line.strip() == "NOT READ":
            in_not_read = True
            continue
        if in_not_read:
            row = NOT_READ_RE.match(line)
            if row:
                not_read.append(
                    {"name": row.group(1), "reason": row.group(2), "count": int(row.group(3))}
                )
        for label, pattern in MISSING_CLOUD.items():
            if pattern.search(line):
                missing_types.append(label)
        entra = MISSING_ENTRA.search(line)
        if entra:
            missing_types.append(f"entra-signin:{entra.group(1)}")
    return {
        "recognized": recognized,
        "unrecognized": unrecognized,
        "zoneless": zoneless,
        "not_read": not_read,
        "missing_log_types": missing_types,
    }


def _reading_state(
    run: dict[str, Any],
    profile: dict[str, Any],
    required_log_types: list[str],
) -> str:
    if run["timed_out"] or run["crashed"] or run["exit_code"] not in {0, 1, 2, 3}:
        return INCONCLUSIVE
    if run["exit_code"] == 2:
        return INCONCLUSIVE
    missing_required = [item for item in required_log_types if item in profile["missing_log_types"]]
    if missing_required:
        return INCONCLUSIVE
    if run["exit_code"] in {1, 3}:
        return PARTIAL
    if run["exit_code"] == 0 and not missing_required:
        return COMPLETE
    return INCONCLUSIVE


def _csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _interim_lookup(
    export_path: Path,
    csv_rows: list[dict[str, str]],
) -> list[dict[str, Any]]:
    originals = [row for row in _load_records(export_path) if _stamp_text(row) or _native_id(row)]
    recovered = []
    for index, row in enumerate(csv_rows):
        original = originals[index] if index < len(originals) else {}
        stamp = _stamp_text(original)
        trusted = _trusted_run_id(original)
        weaker = _weaker_run_id(original)
        if trusted:
            correlation = {"thread.run_id": trusted, "thread.correlation.quality": "bound"}
        elif weaker:
            correlation = {"thread.run_id": None, "thread.correlation.quality": "inferred"}
        else:
            correlation = {"thread.run_id": None, "thread.correlation.quality": "uncorrelated"}
        recovered.append(
            {
                "csv_index": index,
                "source_file": export_path.name,
                "source_line": index + 1,
                "native_event_id": _native_id(original),
                "original_timestamp": stamp,
                "time_status": _time_status(stamp),
                "csv_time_utc": row.get("time_utc") or "",
                "kind": row.get("kind") or "",
                "record_type": row.get("record_type") or row.get("type") or "",
                **correlation,
            }
        )
    return recovered


def first_recorded_access(records: list[dict[str, Any]]) -> dict[str, Any] | None:
    zoned = [
        row
        for row in records
        if row.get("time_status") == "zoned" and row.get("original_timestamp")
    ]
    if not zoned:
        return None
    first = min(zoned, key=lambda row: row["original_timestamp"])
    return {
        "wording": "first recorded access",
        "timestamp": first["original_timestamp"],
        "native_event_id": first.get("native_event_id"),
    }


def absence_claim(
    *,
    sources: list[str],
    systems: list[str],
    period: dict[str, str | None],
    statement: str,
) -> dict[str, Any]:
    return {
        "kind": "absence",
        "sources": sources,
        "systems": systems,
        "period": period,
        "statement": statement,
        "note": "Incomplete logs cannot prove an earlier access did not happen.",
    }


def read_export(
    export_path: Path,
    *,
    reader: str,
    source: str,
    system: str,
    period: dict[str, str | None],
    required_log_types: list[str] | None = None,
    scripts_dir: Path | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    export_path = Path(export_path)
    scripts = Path(scripts_dir) if scripts_dir else ensure_outpace()
    script = scripts / reader
    if not script.is_file():
        raise PinError(f"pinned reader missing: {reader}")
    required = list(required_log_types or [])
    own_tmp = work_dir is None
    tmp = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="guardloom-outpace-"))
    tmp.mkdir(parents=True, exist_ok=True)
    table = tmp / "table.csv"
    run = run_cli(script, [str(export_path), "--out", str(table)])
    profile = _parse_profile(run["stdout"])
    csv_rows = _csv_rows(table)
    records = _interim_lookup(export_path, csv_rows)
    state = _reading_state(run, profile, required)
    evidence = {
        "source": source,
        "system": system,
        "period": period,
        "reading_state": state,
        "exit_code": run["exit_code"],
        "timed_out": run["timed_out"],
        "crashed": run["crashed"],
        "export_path": str(export_path),
        "export_sha256": sha256_file(export_path),
        "csv_path": str(table),
        "not_read": profile["not_read"],
        "unrecognized": profile["unrecognized"],
        "recognized": profile["recognized"],
        "zoneless": profile["zoneless"],
        "missing_log_types": profile["missing_log_types"],
        "required_log_types": required,
        "records": records,
        "first_recorded_access": first_recorded_access(records),
        "stdout": run["stdout"],
        "reader": reader,
        "command": run["command"],
    }
    if own_tmp:
        evidence["work_dir"] = str(tmp)
    return evidence


def cite_original(
    report_path: Path, export_path: Path, scripts_dir: Path | None = None
) -> dict[str, Any]:
    scripts = Path(scripts_dir) if scripts_dir else ensure_outpace()
    run = run_cli(scripts / CITE_READER, [str(report_path), str(export_path)])
    return {
        "exit_code": run["exit_code"],
        "stdout": run["stdout"],
        "timed_out": run["timed_out"],
        "crashed": run["crashed"],
        "command": run["command"],
    }
