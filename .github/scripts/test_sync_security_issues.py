#!/usr/bin/env python3
"""Unit tests for root-cause issue grouping and migration."""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "sync_security_issues",
    Path(__file__).resolve().parent / "sync-security-issues.py",
)
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)

FIXTURE = Path(__file__).resolve().parents[2] / "security/fixtures/issue-sync"
CODE_GROUP = "code|overly-permissive-file|src/thread_loom/example.py|10-12"


def load_findings() -> list[dict]:
    return json.loads((FIXTURE / "findings.json").read_text(encoding="utf-8"))


def load_issues() -> list[dict]:
    return json.loads((FIXTURE / "issues.json").read_text(encoding="utf-8"))


class GroupingTests(unittest.TestCase):
    def test_dependency_aliases_collapse_to_one_issue_per_advisory(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        dep = [key for key in groups if key.startswith("dep|examplepkg@1.0.0|")]
        self.assertEqual(len(dep), 2)
        self.assertIn("dep|examplepkg@1.0.0|CVE-2026-1001", groups)
        self.assertEqual(groups["dep|examplepkg@1.0.0|CVE-2026-1001"]["severity"], "critical")

    def test_chmod_lines_and_tools_become_one_issue(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        self.assertIn(CODE_GROUP, groups)
        self.assertEqual(len(groups[CODE_GROUP]["members"]), 5)
        self.assertEqual(groups[CODE_GROUP]["tools"], ["bandit", "codeql"])

    def test_medium_semgrep_and_false_positives_are_not_issues(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        joined = " ".join(groups)
        self.assertNotIn("gateway-public.pem", joined)
        self.assertNotIn("use-defused-xml-parse", joined)

    def test_gate_severity_beats_alert_severity(self):
        rows = load_findings()
        for row in rows:
            if row.get("id") == "py/incomplete-url-substring-sanitization":
                row["severity"] = "medium"
        groups = sync.group_findings(rows, fetch_osv=False)
        joined = " ".join(groups)
        self.assertNotIn("incomplete-url-substring-sanitization", joined)

    def test_scorecard_checks_stay_separate(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        self.assertIn("posture|scorecard|Branch-Protection", groups)
        self.assertIn("posture|scorecard|Code-Review", groups)
        self.assertIn("posture|scorecard|Maintained", groups)
        self.assertEqual(sync.scorecard_check_name("BranchProtectionID"), "Branch-Protection")
        self.assertEqual(
            sync.normalize_fingerprint("posture|scorecard|BranchProtectionID"),
            "posture|scorecard|Branch-Protection",
        )

    def test_dockerfile_root_is_one_issue(self):
        groups = sync.group_findings(load_findings(), fetch_osv=False)
        keys = [key for key in groups if "Dockerfile.example" in key]
        self.assertEqual(len(keys), 1)


class MigrationTests(unittest.TestCase):
    def test_mapping_keeps_canonical_and_closes_duplicates_and_false_positives(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        plan = sync.migration_plan(load_issues(), groups, rows)
        by_issue = {row["issue"]: row for row in plan["mapping"]}
        self.assertEqual(plan["expected_canonical_count"], len(groups))
        self.assertEqual(by_issue[10]["action"], "keep-canonical")
        self.assertEqual(by_issue[11]["action"], "close-duplicate")
        self.assertEqual(by_issue[11]["canonical"], 10)
        self.assertEqual(by_issue[12]["action"], "close-false-positive")
        absent = [row for row in rows if row.get("tool") != "gitleaks"]
        absent.append(
            {
                "tool": "gitleaks",
                "id": "generic-api-key",
                "path": "fixtures/bypass/gateway-public.pem",
                "line": 1,
                "severity": "high",
                "justification": "False positive: gateway-public.pem is a public verification key, not a private key or live secret.",
            }
        )
        plan_absent = sync.migration_plan(load_issues(), sync.group_findings(absent, fetch_osv=False), absent)
        absent_row = next(item for item in plan_absent["mapping"] if item["issue"] == 12)
        self.assertEqual(absent_row["action"], "close-false-positive")
        self.assertEqual(by_issue[15]["action"], "close-not-gate-high")
        self.assertEqual(by_issue[14]["action"], "close-duplicate")
        self.assertEqual(by_issue[13]["canonical"], by_issue[14]["canonical"])

    def test_false_positive_label_is_not_reopened(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = load_issues()
        issues.append(
            {
                "number": 99,
                "state": "closed",
                "labels": [{"name": "false-positive"}],
                "body": f"security-finding-fingerprint: {CODE_GROUP}\n",
            }
        )
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 99)
        self.assertEqual(row["action"], "keep-closed-false-positive")

    def test_rerun_keeps_canonical_issues_and_is_idempotent(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 10,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": f"security-finding-fingerprint: {CODE_GROUP}\n",
            },
            {
                "number": 11,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": f"security-finding-fingerprint: {CODE_GROUP}\n",
            },
            {
                "number": 13,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: dep|examplepkg@1.0.0|CVE-2026-1001\n",
            },
            {
                "number": 14,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: osv-scanner|GHSA-aaaa-bbbb-cccc|examplepkg==1.0.0|0\n",
            },
            {
                "number": 20,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: posture|scorecard|BranchProtectionID\n",
            },
            {
                "number": 21,
                "state": "closed",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "body": "security-finding-fingerprint: posture|scorecard|Branch-Protection\n",
            },
        ]
        first = sync.migration_plan(issues, groups, rows)
        second = sync.migration_plan(issues, groups, rows)
        self.assertEqual(first["mapping"], second["mapping"])
        by_issue = {row["issue"]: row for row in first["mapping"]}
        self.assertEqual(by_issue[10]["action"], "keep-canonical")
        self.assertEqual(by_issue[11]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[11]["canonical"], 10)
        self.assertEqual(by_issue[13]["action"], "keep-canonical")
        self.assertEqual(by_issue[14]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[14]["canonical"], 13)
        self.assertEqual(by_issue[20]["action"], "keep-canonical")
        self.assertEqual(by_issue[21]["action"], "keep-closed-duplicate")
        self.assertEqual(by_issue[21]["canonical"], 20)
        mutating = {"close-duplicate", "close-not-gate-high", "close-false-positive"}
        self.assertFalse(any(row["action"] in mutating for row in first["mapping"]))
        self.assertEqual(first["canonical_for_group"][CODE_GROUP], 10)

    def test_rewritten_fingerprint_is_not_closed_as_not_gate_high(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 10,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": f"security-finding-fingerprint: {CODE_GROUP}\n",
            }
        ]
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 10)
        self.assertEqual(row["action"], "keep-canonical")
        self.assertNotEqual(row["action"], "close-not-gate-high")

    def test_path_migration_keeps_moved_example_issue(self):
        rows = load_findings()
        groups = sync.group_findings(rows, fetch_osv=False)
        issues = [
            {
                "number": 10,
                "state": "open",
                "labels": [{"name": "security"}],
                "body": "security-finding-fingerprint: code|overly-permissive-file|src/guardloom/example.py|10-12\n",
            }
        ]
        plan = sync.migration_plan(issues, groups, rows)
        row = next(item for item in plan["mapping"] if item["issue"] == 10)
        self.assertEqual(row["action"], "keep-canonical")
        self.assertEqual(
            plan["canonical_for_group"]["code|overly-permissive-file|src/thread_loom/example.py|10-12"],
            10,
        )
        summary = sync.dry_run_summary(issues, groups, plan)
        self.assertEqual(summary["created"], len(groups) - 1)
        self.assertEqual(summary["updated"], 1)
        self.assertEqual(summary["closed"], 0)
        self.assertEqual(summary["reopened"], 0)

    def test_close_reason_reports_medium_finding_still_present(self):
        rows = load_findings()
        fp = "semgrep|python.lang.security.use-defused-xml-parse.use-defused-xml-parse|.github/scripts/write-summary.py|15"
        self.assertEqual(
            sync.close_reason(fp, rows),
            "the repository gate does not rate this finding high or critical",
        )

    def test_close_reason_reports_missing_path(self):
        reason = sync.close_reason("bandit|B103|src/thread_loom/does-not-exist.py|10", [])
        self.assertEqual(reason, "the path no longer exists: src/thread_loom/does-not-exist.py")

    def test_close_reason_reports_moved_package_path(self):
        reason = sync.close_reason("bandit|B103|src/guardloom/example.py|10", [])
        self.assertIn("moved from src/guardloom/example.py", reason)
        self.assertIn("src/thread_loom/example.py", reason)

    def test_close_reason_reports_disappeared_root_cause(self):
        reason = sync.close_reason("bandit|B103|.github/scripts/write-summary.py|999", [])
        self.assertEqual(reason, "the root cause disappeared from the main-branch scan")


if __name__ == "__main__":
    unittest.main()
