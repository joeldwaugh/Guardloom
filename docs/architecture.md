# Guardloom architecture

Guardloom is the Defend component of THREAD Architecture. It is a correlation, detection, and prioritization layer over telemetry and Chartthread queries. It is not a new SIEM or SOAR.

## In plain terms

Approved agents check in at Wardthread. Guardloom compares what the estate actually did with what the checkpoint recorded. A tool call or LLM-API request that skipped the checkpoint, or that has no THREAD Run ID, is a bypass. Decoys sit on doors nobody should open. Testing stays inside a sealed range.

## Going deeper

```text
People and agents
    -> Wardthread gateway (allow / deny / needs_approval) + THREAD Run ID (`gen_ai.run.id`)
        -> tools and enterprise systems

Wardthread audit + OTel/OCSF  ----+
Host and network telemetry   ----+--> Guardloom bypass detector
SaaS platform audit          ----+
Lurethread decoy events      ----+--> Guardloom queue
Chartthread coverage         ----+

Guardloom
    -> bypass findings
    -> later: containment proposals to Wardthread (C3 human-approved)
    -> later: role queues for SOC, NetOps, sysadmins, developers
```

### Trust notes

- Gateway records are authoritative. Agent self-reports are not.
- A missing verdict is not an allow.
- Registered SaaS-hosted paths never cross the Wardthread gateway. They are checked against the platform audit record and still need a THREAD Run ID. Correlation quality is `bound`, `shared_id`, or `inferred` (THREAD Run ID section 8 / THREAD Architecture section 4.7). `inferred` is lower confidence.
- The trusted workflow ID is the token claim `thread.run_id`. Spans and audit records carry `gen_ai.run.id`. Gateway decisions carry a signed `gateway_audit_ref`.
- Chartthread stays at maturity M0 in this scaffold: reference graph, synthetic estate, no live telemetry layer. Chartthread currently runs against Azure Cosmos DB for NoSQL, including the emulator for local work. Guardloom does not write to the graph.

### Bypass detector (this scaffold)

Inputs:

1. Wardthread gateway audit events
2. OpenTelemetry spans, especially `execute_tool` and `invoke_agent`
3. Host and network telemetry for LLM-API, MCP, and agent-runtime activity
4. Optional registered SaaS path list

Match order: signed audit ID, then `gen_ai.tool.call.id`, then `trace_id`+`span_id`, then `gen_ai.run.id` with destination and time window, then source host and destination.

A finding is raised when agent or LLM-API activity has:

- no matching signed gateway allow record, or
- a matching deny or unapproved record, or
- no THREAD Run ID (`thread.run_id` or `gen_ai.run.id`), or
- a workflow ID that disagrees with the token copy or the gateway record, or
- a registered SaaS path with no platform audit ID, or
- SaaS correlation quality `inferred` (lower confidence)

See [thread-bypass.md](thread-bypass.md) for the field map and the scaffold question answers.

Benign non-agent traffic is ignored.

### Experience versus exploration

THREAD Architecture rules that Guardloom must keep:

1. Known indicators run in a separate rules lane. They are not training labels for a behavioral baseline.
2. Indicators grade detection. They do not teach the baseline.
3. Every assertion carries provenance: `asserted-by-feed`, `observed`, or `inferred`.
4. Reserve triage capacity for novel anomalies.
5. New detectors run in shadow until Proofthread promotion with signed approval.
6. Authorized tests supply labels through the THREAD Run ID. Keep those labels out of baseline training.

Lurethread hits follow the same rule: they grade detections and are not baseline training data.

### Chartthread maturity

| Level | Meaning | Guardloom use now |
|---|---|---|
| M0 | Reference graph | Read coverage and blast radius when a query surface exists. No live baseline. |
| M1 | Live telemetry graph | Needed before graph scoring of bypass and perimeter events. |
| M2 | Baselined behavioral graph | Signatureless detection. |
| M3 | Operational ontology | Permitted actions bound to Tool Cards, identity, and C×L. |

Signatureless graph detection is designed, not built. This scaffold does not invent a second graph.

### Out of scope for this scaffold

- Live SIEM connectors
- External agentic-attack detection rules
- Role-based "vulnerabilities that matter" queues
- Running OpenCanary, Strix, or any testing engine
- Containment actions
