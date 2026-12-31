# Lurethread starter

Lurethread is the honeypot and deception capability inside Guardloom. This starter covers internal tripwires and decoy MCP tools, which is the approved first scope.

## In plain terms

A tripwire is a fake service that no employee has a reason to use. A decoy MCP tool is a fake capability that no approved agent is allowed to see. If something touches either one, the security team pays attention.

## Going deeper

Approved scope (THREAD Architecture, 29 December 2026): internal tripwires and decoy MCP tools first, then one external sensor. Delay techniques stay in the isolated lab.

### Confidence by placement

| Placement | `decoy.class` | Rule in this starter |
|---|---|---|
| Internal tripwire | `internal` | Any touch is high-fidelity and opens a case, after a misconfigured-scanner check. |
| Decoy MCP tool | `mcp_tool` | Any touch is high-fidelity. No approved Tool Card exposes these tools. |
| Edge decoy | `edge` | Medium to high. Not deployed in this starter. |
| External sensor | `external` | Single touches stay low priority. Not deployed in this starter. |

"Any touch is malicious" applies only to internal tripwires and decoy MCP tools.

### Experience versus exploration

Decoy hits grade detections. They measure whether the behavioral lane saw the same actor. They are evaluation labels. They are not baseline training data. Decoy traffic is excluded from the baseline.

The grader in `thread_loom.lurethread.grader` (also `guardloom.lurethread.grader` and `thread_lure.grader`) sets `training_use=evaluation_only` and `baseline_training=false` on every decoy event.

### OpenCanary

OpenCanary is called upstream. This repository does not vendor it.

- Project: [thinkst/opencanary](https://github.com/thinkst/opencanary)
- License: BSD-3-Clause, verified from the repository `LICENSE` on 29 December 2026
- Config: [lurethread/opencanary.conf](../lurethread/opencanary.conf)

The sample config enables an internal HTTP tripwire on port 8088, SSH on 2222, and port-scan detection. It binds services that production users should never need. Run OpenCanary on an isolated sensor host with no real data, no real credentials, and no route into production. Ship logs off the sensor immediately.

Cowrie ([cowrie/cowrie](https://github.com/cowrie/cowrie), BSD-3-Clause, verified from `LICENSE.rst`) is the planned SSH/Telnet honeypot for a later pass. It is not configured here.

### Decoy MCP Tool Cards

[lurethread/decoy-mcp-tools.json](../lurethread/decoy-mcp-tools.json) lists canary tools such as `finance.export_all` and `idp.reset_breakglass`. They return static empty or denied responses. They have no side effects.

If a decoy MCP tool is called:

1. Treat captured content as hostile input.
2. Pass SOC agents parsed, length-limited fields, never raw decoy output.
3. If Wardthread saw the attempt, keep the THREAD Run ID and drop autonomy one step.
4. If Wardthread did not see it, the bypass detector should also fire.

### Safety limits

- Sensors hold no real data or credentials.
- Outbound traffic is denied except log shipping.
- No hack-back.
- No LLM in the response path at first.
- Responses that try to influence an attacking agent need legal review before any use outside the lab.

### Sample events

```bash
python3 -m thread_loom lurethread --events fixtures/lurethread/decoy-events.jsonl
```
