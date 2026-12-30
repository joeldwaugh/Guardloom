"""Command-line entry points for the Guardloom scaffold."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from thread_loom.bypass.detector import detect_bypasses, load_public_key
from thread_loom.io import dump_json, load_json, load_jsonl
from thread_loom.lurethread.grader import grade_decoy_events
from thread_loom.outpace.adapter import CLOUD_READER, IDP_READER, read_export
from thread_loom.outpace.pin import PinError, ensure_outpace
from thread_loom.pentest.manifest import ManifestError, validate_manifest_file
from thread_loom.schema_ids import SchemaIdError, output_schema_id


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardloom",
        description="Guardloom Agentic SOC scaffold: bypass detection, Lurethread, Project 8B.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    bypass = sub.add_parser("bypass", help="Run the control-plane bypass detector")
    bypass.add_argument("--gateway", required=True, help="Wardthread gateway audit JSONL")
    bypass.add_argument("--otel", required=True, help="OTel span JSONL")
    bypass.add_argument("--hostnet", required=True, help="Host/network telemetry JSONL")
    bypass.add_argument("--saas", help="Optional registered SaaS path JSON")
    bypass.add_argument(
        "--gateway-key",
        help="Ed25519 public key PEM used to verify signed gateway_audit_ref objects",
    )
    bypass.add_argument("--window", type=float, default=5.0, help="Correlation window in seconds")

    lure = sub.add_parser("lurethread", help="Grade Lurethread decoy events")
    lure.add_argument("--events", required=True, help="Decoy event JSONL")

    pentest = sub.add_parser("pentest", help="Validate a Project 8B engagement manifest")
    pentest.add_argument("--manifest", required=True, help="Engagement manifest YAML or JSON")

    outpace = sub.add_parser("outpace", help="Read a synthetic lab export with pinned outpace CLIs")
    outpace.add_argument("--export", required=True, help="CloudTrail, Entra, or Okta JSON export")
    outpace.add_argument("--reader", choices=["cloud", "idp"], required=True)
    outpace.add_argument("--source", required=True, help="Declared source name")
    outpace.add_argument("--system", required=True, help="Declared system name")
    outpace.add_argument("--period-start", required=True)
    outpace.add_argument("--period-end", required=True)
    outpace.add_argument("--require", action="append", default=[], help="Required log type")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "bypass":
        saas = load_json(args.saas) if args.saas else None
        try:
            findings = detect_bypasses(
                load_jsonl(args.gateway),
                load_jsonl(args.otel),
                load_jsonl(args.hostnet),
                saas_registry=saas,
                window_seconds=args.window,
                gateway_public_key=load_public_key(args.gateway_key),
            )
        except SchemaIdError as exc:
            sys.stdout.write(dump_json({"error": str(exc)}))
            return 2
        sys.stdout.write(
            dump_json(
                {
                    "schema": output_schema_id("bypass-finding"),
                    "finding_count": len(findings),
                    "findings": findings,
                }
            )
        )
        return 1 if findings else 0

    if args.command == "lurethread":
        try:
            graded = grade_decoy_events(load_jsonl(args.events))
        except SchemaIdError as exc:
            sys.stdout.write(dump_json({"error": str(exc)}))
            return 2
        sys.stdout.write(
            dump_json(
                {
                    "schema": output_schema_id("decoy-event"),
                    "event_count": len(graded),
                    "events": graded,
                }
            )
        )
        return 0

    if args.command == "pentest":
        try:
            result = validate_manifest_file(Path(args.manifest))
        except ManifestError as exc:
            sys.stdout.write(dump_json({"decision": "deny", "error": str(exc)}))
            return 2
        sys.stdout.write(dump_json(result))
        return 0

    if args.command == "outpace":
        try:
            ensure_outpace()
            evidence = read_export(
                Path(args.export),
                reader=CLOUD_READER if args.reader == "cloud" else IDP_READER,
                source=args.source,
                system=args.system,
                period={"start": args.period_start, "end": args.period_end},
                required_log_types=args.require,
            )
        except PinError as exc:
            sys.stdout.write(dump_json({"reading_state": "inconclusive", "error": str(exc)}))
            return 2
        sys.stdout.write(dump_json(evidence))
        return 0 if evidence["reading_state"] == "complete_for_declared_scope" else 1

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
