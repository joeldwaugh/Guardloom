#!/usr/bin/env python3
"""Write a GitHub job summary and a machine-readable counts file for one suite."""
from __future__ import annotations

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path


def pytest_counts(path: Path) -> dict:
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if root.tag == "testsuites" and not suites:
        suites = [root]
    tests = failures = errors = skipped = 0
    per_suite: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    )
    for suite in suites:
        tests += int(suite.attrib.get("tests", 0))
        failures += int(suite.attrib.get("failures", 0))
        errors += int(suite.attrib.get("errors", 0))
        skipped += int(suite.attrib.get("skipped", 0))
        for case in suite.findall("testcase"):
            classname = case.attrib.get("classname") or case.attrib.get("file") or "pytest"
            name = classname.split(".")[-1] if classname else "pytest"
            bucket = per_suite[name]
            bucket["total"] += 1
            if case.find("failure") is not None:
                bucket["failed"] += 1
            elif case.find("error") is not None:
                bucket["errors"] += 1
            elif case.find("skipped") is not None:
                bucket["skipped"] += 1
            else:
                bucket["passed"] += 1
    passed = tests - failures - errors - skipped
    return {
        "total": tests,
        "passed": passed,
        "failed": failures,
        "skipped": skipped,
        "errors": errors,
        "suites": dict(per_suite),
    }


def checks_counts(path: Path) -> dict:
    data = json.loads(path.read_text())
    checks = data["checks"]
    failed = sum(1 for c in checks if c.get("status") != "pass")
    total = len(checks)
    return {
        "total": total,
        "passed": total - failed,
        "failed": failed,
        "skipped": 0,
        "errors": 0,
        "checks": checks,
    }


def markdown_table(suite: str, commit: str, counts: dict, outcome: str) -> str:
    lines = [
        f"## {suite}",
        "",
        f"- Commit: `{commit}`",
        f"- Outcome: **{outcome}**",
        f"- Passed: **{counts['passed']}**",
        f"- Failed: **{counts['failed']}**",
        f"- Errors: **{counts['errors']}**",
        f"- Skipped: **{counts['skipped']}**",
        f"- Total: **{counts['total']}**",
        "",
        "| Suite | Passed | Failed | Errors | Skipped | Total |",
        "|---|---:|---:|---:|---:|---:|",
        (
            f"| {suite} | {counts['passed']} | {counts['failed']} | "
            f"{counts['errors']} | {counts['skipped']} | {counts['total']} |"
        ),
        "",
    ]
    per_suite = counts.get("suites") or {}
    if per_suite:
        lines.extend(
            [
                "| Test suite | Passed | Failed | Errors | Skipped | Total |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for name in sorted(per_suite):
            row = per_suite[name]
            lines.append(
                f"| {name} | {row['passed']} | {row['failed']} | "
                f"{row['errors']} | {row['skipped']} | {row['total']} |"
            )
        lines.append("")
    checks = counts.get("checks")
    if checks:
        lines.extend(["| Check | Status |", "|---|---|"])
        for check in checks:
            lines.append(f"| {check['name']} | {check['status']} |")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--outcome", required=True, choices=["pass", "fail"])
    parser.add_argument("--junitxml")
    parser.add_argument("--checks-json")
    parser.add_argument("--counts-out", required=True)
    args = parser.parse_args()

    if args.junitxml:
        counts = pytest_counts(Path(args.junitxml))
    elif args.checks_json:
        counts = checks_counts(Path(args.checks_json))
    else:
        raise SystemExit("one of --junitxml or --checks-json is required")

    payload = {
        "suite": args.suite,
        "commit": args.commit,
        "outcome": args.outcome,
        **{k: counts[k] for k in ("total", "passed", "failed", "skipped", "errors")},
    }
    if "suites" in counts:
        payload["suites"] = counts["suites"]
    if "checks" in counts:
        payload["checks"] = counts["checks"]

    out = Path(args.counts_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n")

    summary = markdown_table(args.suite, args.commit, counts, args.outcome)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(summary)
            if not summary.endswith("\n"):
                fh.write("\n")
    else:
        sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
