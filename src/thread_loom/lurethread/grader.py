"""Grade Lurethread decoy events.

Internal tripwires and decoy MCP tools are high-fidelity: any touch opens a
case, after a check for a misconfigured scanner. Decoy hits grade detections
and are not baseline training data.
"""

from __future__ import annotations

from typing import Any

from thread_loom.schema_ids import output_schema_id, require_record_schema

HIGH_FIDELITY_CLASSES = {"internal", "mcp_tool"}
MEDIUM_CLASSES = {"edge"}
LOW_CLASSES = {"external"}


def _decoy_class(event: dict[str, Any]) -> str:
    decoy = event.get("decoy") or {}
    value = decoy.get("class") or event.get("decoy_class") or event.get("class")
    return str(value or "").strip().lower()


def grade_decoy_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    graded: list[dict[str, Any]] = []
    for event in events:
        require_record_schema(event, "decoy-event")
        decoy_class = _decoy_class(event)
        if decoy_class in HIGH_FIDELITY_CLASSES:
            fidelity = "high"
            open_case = True
            note = (
                "Internal tripwire or decoy MCP tool. Any touch is high-fidelity "
                "after a misconfigured-scanner check."
            )
        elif decoy_class in MEDIUM_CLASSES:
            fidelity = "medium"
            open_case = True
            note = "Edge decoy on an unused path. Medium to high priority."
        elif decoy_class in LOW_CLASSES:
            fidelity = "low"
            open_case = False
            note = (
                "External sensor. Single touches stay low priority; campaigns "
                "or novel techniques reach an analyst."
            )
        else:
            fidelity = "unknown"
            open_case = True
            note = "Unknown decoy class. Treat as needing review."

        graded.append(
            {
                "schema": output_schema_id("decoy-event"),
                "event_id": event.get("event_id") or event.get("id"),
                "decoy_id": (event.get("decoy") or {}).get("id") or event.get("decoy_id"),
                "decoy_class": decoy_class or "unknown",
                "fidelity": fidelity,
                "open_case": open_case,
                "training_use": "evaluation_only",
                "baseline_training": False,
                "provenance": "observed",
                "note": note,
                "workflow_id": event.get("workflow_id"),
            }
        )
    return graded
