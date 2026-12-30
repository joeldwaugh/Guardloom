#!/usr/bin/env python3
"""Fail when a pinned contract copy differs from contracts.lock.json.

Guardloom keeps a byte-identical copy of the Control Plane
gateway-audit-event schema. This checker hashes the local copy and compares
it with the lock. It does not fetch the source repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

GATEWAY_AUDIT_EVENT_ID = (
    "https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json"
)
EXPECTED_SOURCE_REPO = "joeldwaugh/Agentic-AI-Control-Plane"
EXPECTED_SOURCE_PATH = "contracts/schemas/gateway-audit-event.schema.json"
EXPECTED_SOURCE_COMMIT = "a7828740d8b32e95ccb8f9b6e5b9b854d7746fd9"


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def mismatches(root: Path) -> list[str]:
    problems: list[str] = []
    lock_path = root / "contracts.lock.json"
    if not lock_path.is_file():
        return [f"missing {lock_path.relative_to(root)}"]

    lock = load_json(lock_path)
    copies = lock.get("copies")
    if not isinstance(copies, list) or not copies:
        return ["contracts.lock.json copies must be a non-empty list"]

    for entry in copies:
        rel = entry.get("path")
        expected = entry.get("sha256")
        source_repo = entry.get("source_repo")
        source_path = entry.get("source_path")
        source_commit = entry.get("source_commit")
        if not rel or not expected or not source_repo or not source_path or not source_commit:
            problems.append(
                "copy entry missing path, source_repo, source_path, source_commit, "
                f"or sha256: {entry}"
            )
            continue
        copy_path = root / rel
        if not copy_path.is_file():
            problems.append(f"missing pinned copy {rel}")
            continue
        actual = sha256_file(copy_path)
        if actual != expected:
            problems.append(f"{rel} sha256 {actual} differs from lock {expected}")
        if rel == "schemas/gateway-audit-event.schema.json":
            if source_repo != EXPECTED_SOURCE_REPO:
                problems.append(
                    f"{rel} source_repo {source_repo!r} differs from {EXPECTED_SOURCE_REPO}"
                )
            if source_path != EXPECTED_SOURCE_PATH:
                problems.append(
                    f"{rel} source_path {source_path!r} differs from {EXPECTED_SOURCE_PATH}"
                )
            if source_commit != EXPECTED_SOURCE_COMMIT:
                problems.append(
                    f"{rel} source_commit {source_commit!r} differs from "
                    f"{EXPECTED_SOURCE_COMMIT}"
                )
            found_id = load_json(copy_path).get("$id")
            if found_id != GATEWAY_AUDIT_EVENT_ID:
                problems.append(
                    f"{rel} $id is {found_id!r}, expected {GATEWAY_AUDIT_EVENT_ID}"
                )

    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="repository root (defaults to the checkout that contains this script)",
    )
    args = parser.parse_args(argv)
    root = (args.root or repo_root()).resolve()
    problems = mismatches(root)
    if problems:
        print("contract copy drift detected:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print("pinned contract copies match contracts.lock.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
