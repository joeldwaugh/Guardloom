# THREAD Run ID wiring for the bypass detector

Guardloom now reads the THREAD Run ID fields that landed in Wardthread. The source documents are [thread-spec.md](https://github.com/joeldwaugh/thread-architecture/blob/bdb4739c27899177d844937711bcefc0fa280547/thread-spec.md), the gateway emitter in `proofing-testbed/src/proofing/gateway.py`, the THREAD Run ID helpers in `proofing-testbed/src/proofing/thread.py`, and the signed-audit contract in [chartthread-audit-ref-contract.md](https://github.com/joeldwaugh/thread-architecture/blob/bdb4739c27899177d844937711bcefc0fa280547/chartthread-audit-ref-contract.md), all at Control Plane commit `bdb4739` in Agentic-AI-Control-Plane (now thread-architecture). That commit is provenance. Its rewritten equivalent in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward) is `674e32121b8e5add327be75464ae45707d456bdc`. Current Wardthread code lives in thread-ward at [`thread-ward/src/thread_ward/gateway.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/gateway.py) and [`thread-ward/src/thread_ward/thread.py`](https://github.com/joeldwaugh/thread-ward/blob/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward/thread.py). Proofthread lives in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof).

THREAD Run ID prose is CC BY-NC 4.0. The testbed reference implementation is Apache-2.0. Guardloom does not vendor that code. It consumes the published field names and record shape.

## Fields Guardloom trusts

| Field | Where it appears | Guardloom use |
|---|---|---|
| `thread.run_id` | Signed delegation token claim. Provisional name. | Trusted workflow ID when present. |
| `gen_ai.run.id` | Spans, gateway `otel` attributes, OCSF `unmapped`, and the signed audit ref. | Correlation copy on spans. Authoritative when the gateway holds it. |
| `gateway_audit_ref` | Structured object on every gateway decision. | Must be present, signed, and carry a 128-bit `gen_ai.run.id`. A bare string is untrusted. |
| `thread.correlation.quality` | `bound`, `shared_id`, or `inferred`. | SaaS correlation mark. `inferred` is lower confidence. |

The Control Plane mints `workflow_id` as 32 lowercase hex characters. Guardloom treats any other value as missing.

Baggage and MCP `params._meta` may carry `gen_ai.run.id` for correlation. They are not authorization inputs. If the token copy and the span copy disagree, Guardloom flags `workflow_id_mismatch`. The token copy remains the activity's workflow ID.

## Gateway audit record shape

The ingest schema is a pinned copy of Control Plane `contracts/schemas/gateway-audit-event.schema.json`. Readers accept both the previous Guardloom `$id` and `https://joelwaugh.pages.dev/schemas/thread/v1/common/gateway-audit-event.schema.json`. Signed fixture records are not rewritten.

Fixtures follow the Wardthread gateway event:

- `kind`: `authorization`
- `source`: `gateway`
- `trace_id`, `span_id`, `span_name`
- `otel` attributes, including `gen_ai.run.id` and `gen_ai.operation.name`
- `ocsf.unmapped.gen_ai.run.id`
- `thread_profile`, `baggage_mismatch`
- `gateway_audit_ref` with `audit_id`, `gen_ai.run.id`, `decision`, `issued_at`, `expires_at`, `issuer`, and Ed25519 `signature`

Guardloom verifies the signature when a gateway public key is supplied (`--gateway-key`). Chartthread live actions also reject expired references. Guardloom correlates historical SOC records, so expiry alone is not treated as a bypass.

A gateway record with a missing, unsigned, or unverifiable `gateway_audit_ref` is not a match.

## What the detector flags

Agent or LLM-API activity is flagged when it has:

- no matching gateway record, or
- a matching deny, `needs_approval`, or `escalate` record, or
- no THREAD Run ID on the token or span, or
- a workflow ID that disagrees with the token copy or the gateway record, or
- a registered SaaS path with no platform audit ID, or
- SaaS correlation quality `inferred`

`inferred` findings use confidence `low` and severity `medium` when that is the only reason. `shared_id` uses confidence `medium` when a finding is otherwise raised. `bound` stays high confidence.

Match order: audit ID, then `gen_ai.tool.call.id`, then `trace_id`+`span_id`, then `gen_ai.run.id` with destination and time window, then source host and destination.

## Answers to the scaffold pull request questions 1–3

These answers replace the open questions on [the scaffold pull request](https://github.com/joeldwaugh/thread-loom/pull/1).

1. **Should Guardloom freeze on the Draft 0.2 `workflow_id` field until THREAD Run ID lands?**  
   No. THREAD Run ID Draft 0.1 has landed on Control Plane `main` at `bdb4739`. That commit is provenance; its rewritten equivalent in thread-ward is `674e32121b8e5add327be75464ae45707d456bdc`. Current Wardthread code lives in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward) at [`thread-ward/src/thread_ward/`](https://github.com/joeldwaugh/thread-ward/tree/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward). Guardloom now keys on `gen_ai.run.id` and the trusted token claim `thread.run_id`. The older placeholder `workflow_id` is accepted only as a gateway-held copy of the same value.

2. **What is the real Wardthread gateway audit export shape?**  
   The real record is the gateway authorization event described above, not the earlier proposed flat fixture. The decision is bound into a signed `gateway_audit_ref`. Fixtures in `fixtures/bypass/gateway-audit.jsonl` follow that shape.

3. **For registered SaaS paths, is a platform audit ID plus workflow ID enough, or should Guardloom wait for inferred-correlation quality marks?**  
   Guardloom uses the quality marks now. A platform audit ID plus a workflow ID is enough only when correlation is `bound`, or when it is `shared_id` and the other SaaS checks pass. `inferred` correlation is accepted as a join, and it is reported at lower confidence so it is not treated as a token-bound workflow.
