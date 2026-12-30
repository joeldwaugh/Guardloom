"""Command-line entry points for the Guardloom scaffold."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from guardloom.bypass.detector import detect_bypasses, load_public_key
from guardloom.io import dump_json, load_json, load_jsonl
from guardloom.lurethread.grader import grade_decoy_events
from guardloom.pentest.manifest import ManifestError, validate_manifest_file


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

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "bypass":
        saas = load_json(args.saas) if args.saas else None
        findings = detect_bypasses(
            load_jsonl(args.gateway),
            load_jsonl(args.otel),
            load_jsonl(args.hostnet),
            saas_registry=saas,
            window_seconds=args.window,
            gateway_public_key=load_public_key(args.gateway_key),
        )
        sys.stdout.write(dump_json({"finding_count": len(findings), "findings": findings}))
        return 1 if findings else 0

    if args.command == "lurethread":
        graded = grade_decoy_events(load_jsonl(args.events))
        sys.stdout.write(dump_json({"event_count": len(graded), "events": graded}))
        return 0

    if args.command == "pentest":
        try:
            result = validate_manifest_file(Path(args.manifest))
        except ManifestError as exc:
            sys.stdout.write(dump_json({"decision": "deny", "error": str(exc)}))
            return 2
        sys.stdout.write(dump_json(result))
        return 0

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
