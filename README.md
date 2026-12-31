# Guardloom

[![CI](https://github.com/joeldwaugh/Guardloom/actions/workflows/ci.yml/badge.svg)](https://github.com/joeldwaugh/Guardloom/actions/workflows/ci.yml)
[![security-scan](https://github.com/joeldwaugh/Guardloom/actions/workflows/security-scan.yml/badge.svg)](https://github.com/joeldwaugh/Guardloom/actions/workflows/security-scan.yml)
[![scorecard](https://github.com/joeldwaugh/Guardloom/actions/workflows/scorecard.yml/badge.svg)](https://github.com/joeldwaugh/Guardloom/actions/workflows/scorecard.yml)

Guardloom is the Agentic SOC for [Holdthread: Secure Agentic Architecture](https://github.com/joeldwaugh/Agentic-AI-Control-Plane). It watches for agents that skip the control plane, for rogue or hijacked agents, and for outside agentic attacks, and it keeps defenders and builders focused on the vulnerabilities that matter.

**THREAD Architecture names.** Public names are Wardthread, Proofthread, Chartthread, Guardloom, and Lurethread. Code names are `thread_ward`, `thread_proof`, `thread_chart`, `thread_loom`, and `thread_lure`. This repository keeps the public name Guardloom. The Python distribution is `thread-loom`. The import package is `thread_loom`. The previous import package `guardloom` remains as a compatibility alias: `guardloom.x` and `thread_loom.x` resolve to the same module object. `thread_lure` aliases `thread_loom.lurethread`. The `guardloom` CLI remains, and `thread-loom` is the new CLI. Guardloom-owned schema `$id` values use `https://joelwaugh.pages.dev/schemas/thread/v1/loom/`. Readers still accept the previous GitHub `$id` values. `schemas/gateway-audit-event.schema.json` is a pinned copy of the Control Plane shared contract.

Existing virtualenvs must uninstall `guardloom` before installing `thread-loom`.

**Author:** Joel D. Waugh  
**Status:** Days 31–60 scaffold. Runnable start, not a production SOC.  
**Licence:** Dual-licensed. Prose and documentation are CC BY-NC 4.0. Code, policies, schemas, scripts, fixtures, and tests are Apache-2.0. See [LICENSE](LICENSE).

This repository follows Joel's rule: **do not build what already exists.** Sensors, honeypots, testing engines, and finding stores are called upstream. Guardloom builds the joins those projects do not provide: control-plane bypass correlation, deception grading rules, and the pentest engagement controls.

## In plain terms

Think of Wardthread as the checkpoint every approved agent must pass. Guardloom is the security team that notices when someone walks around that checkpoint, when a fake door is touched, and when a test of the locks was supposed to stay inside a sealed lab.

- If an agent calls a tool or an LLM API and there is no matching checkpoint record, no THREAD workflow ID, or a workflow ID that does not match the gateway, Guardloom raises a bypass alert.
- If something touches an internal tripwire or a decoy MCP tool, that is a high-fidelity case. Those hits grade detections. They do not train the baseline.
- Penetration testing, when it is allowed at all, runs only against a temporary isolated cloud range. There are no live targets in this scaffold.

## Practitioner section

Guardloom sits in the Defend path of Holdthread. It consumes Wardthread decisions and telemetry, Chartthread coverage and blast-radius context, and Lurethread decoy events. It emits bypass findings and, later, containment proposals and role-based remediation queues.

This scaffold includes:

| Piece | What it does now |
|---|---|
| Bypass detector | Ingests Wardthread gateway audit events, OTel spans, and host/network telemetry. Flags agent or LLM-API activity with no matching signed gateway record, a missing THREAD workflow ID, or a mismatched one. `inferred` SaaS correlation is lower confidence. |
| Lurethread starter | OpenCanary config for internal tripwires, decoy MCP Tool Cards, and a grader. Internal touches are high-fidelity. Decoy hits are evaluation-only. |
| Project 8B stub | Signed engagement-manifest schema bound to a THREAD workflow ID, labs-only policy, and a validator. Exploitation is not implemented and is not run. |
| outpace lab lane | Pinned v1.1.1 readers for synthetic CloudTrail, Entra, and Okta lab exports. Lab design work, not deployed. |
| Docs | Architecture, codename map, upstream integration plan, Lurethread notes, pentest notes, isolated-range requirements, and the outpace lab lane. |

Related repositories:

- Holdthread architecture and shared contracts: [joeldwaugh/Agentic-AI-Control-Plane](https://github.com/joeldwaugh/Agentic-AI-Control-Plane)
- Wardthread: [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Current gateway and THREAD helpers live at [`thread-ward/src/thread_ward/`](https://github.com/joeldwaugh/thread-ward/tree/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward) (`eedbd849e79b7b66c2f9121b83ad69d814d4053c`).
- Chartthread (Cyber Knowledge Graph): [joeldwaugh/Cyber-Knowledge-Graph](https://github.com/joeldwaugh/Cyber-Knowledge-Graph). Local graph work uses the Azure Cosmos DB for NoSQL emulator.
- Proofthread: [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof). Current Proofthread code lives at `proofing-testbed/src/thread_proof/`, with `proofing` aliases.
- `schemas/gateway-audit-event.schema.json` remains a pinned copy of the Control Plane shared contract. Its description still cites Control Plane `bdb4739` as provenance; the rewritten equivalent in thread-ward is `674e32121b8e5add327be75464ae45707d456bdc`. The copy is left byte-identical.

THREAD Draft 0.1 has landed in Wardthread. Guardloom reads `gen_ai.run.id` on spans and audit records, the trusted token claim `thread.run_id`, the signed `gateway_audit_ref`, and the SaaS correlation marks `bound`, `shared_id`, and `inferred`. See [docs/thread-bypass.md](docs/thread-bypass.md).

## Quick start

```bash
# Existing virtualenvs must uninstall guardloom first:
# python3 -m pip uninstall guardloom
python3 -m pip install -e '.[dev]'
python3 -m pytest
python3 -m ruff check src tests
python3 -m thread_loom bypass \
  --gateway fixtures/bypass/gateway-audit.jsonl \
  --otel fixtures/bypass/otel-spans.jsonl \
  --hostnet fixtures/bypass/host-network.jsonl \
  --saas fixtures/bypass/saas-registry.json \
  --gateway-key fixtures/bypass/gateway-public.pem
python3 -m thread_loom lurethread --events fixtures/lurethread/decoy-events.jsonl
python3 -m thread_loom pentest --manifest pentest/sample-manifest.yaml
```

`python3 -m guardloom` and the `guardloom` CLI remain as compatibility aliases.

The bypass command exits 1 when findings exist. That is expected on the sample fixtures, which include governed traffic and planted bypasses.

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Guardloom architecture, telemetry joins, and maturity notes |
| [docs/thread-bypass.md](docs/thread-bypass.md) | THREAD field wiring, gateway audit shape, and scaffold questions 1–3 |
| [TESTING.md](TESTING.md) | How to verify published test counts against a CI run |
| [docs/security-scanning.md](docs/security-scanning.md) | Security-scan workflow, gate policy, language coverage, and triage |
| [docs/outpace-lab.md](docs/outpace-lab.md) | Pinned outpace v1.1.1 lab adapter, admission record, and reading states |
| [docs/codename-map.md](docs/codename-map.md) | Holdthread, Wardthread, Proofthread, Chartthread, Guardloom, Lurethread, THREAD |
| [docs/upstream-integration-plan.md](docs/upstream-integration-plan.md) | Call-upstream plan with licenses verified from each repository |
| [docs/lurethread.md](docs/lurethread.md) | Internal tripwires, decoy MCP tools, grading rules |
| [docs/pentest-8b.md](docs/pentest-8b.md) | Project 8B stub, labs-only policy, no live targets |
| [docs/isolated-range.md](docs/isolated-range.md) | Isolation requirements for the temporary cloud range |
| [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | Upstream projects, licenses, and attribution |

## What is built here versus called upstream

**Built in this repository**

- Control-plane bypass correlation keyed on signed gateway records, `gen_ai.run.id`, and `thread.run_id`
- Lurethread grading rules for decoy class and training use
- Engagement-manifest schema and labs-only validator

**Called or planned upstream, not vendored**

- OpenCanary and Cowrie for deception sensors
- outpace v1.1.1 lab readers for synthetic CloudTrail, Entra, and Okta exports; perimeter indicators and report lint remain planned
- Strix, pentest-ai, and RedAmon as testing engines
- DefectDojo for finding import and tracking
- Chartthread for coverage and blast radius
- Wardthread for gateway audit and THREAD IDs

AGPL projects such as Tracecat and Shuffle are reference-only. Unlicensed repositories are avoided.

## Licence and attribution

© 2026 Joel D. Waugh.

- **CC BY-NC 4.0** for prose, specifications, and documentation, including `README.md` and `docs/`. Full text: [LICENSE-CC-BY-NC-4.0](LICENSE-CC-BY-NC-4.0).
- **Apache License 2.0** for code, policies, schemas, scripts, fixtures, and tests. Full text: [LICENSE-APACHE](LICENSE-APACHE).

See [LICENSE](LICENSE) for the file map, and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for upstream attribution.

Holdthread umbrella paper: Draft 0.2, locked 29 December 2026. Project 8B design: *Tightly Scoped Agentic Penetration Testing*, 29 December 2026.
