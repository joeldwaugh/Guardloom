# Codename map

Names locked on 29 December 2026 in Holdthread Draft 0.2. Pair each name with its function on first use.

| Name | Function | Where it lives |
|---|---|---|
| **Holdthread** | Umbrella architecture. Formal title: *Secure Agentic Architecture*. | Umbrella paper. Public home defaults to the Control Plane repository and joelwaugh.pages.dev. |
| **Wardthread** | Agentic AI Control Plane. Runtime trust boundary and gateway. | [github.com/joeldwaugh/Agentic-AI-Control-Plane](https://github.com/joeldwaugh/Agentic-AI-Control-Plane) |
| **Proofthread** | Proofing Framework and Testbed. Release gate before an agent bundle runs. | `Agentic-AI-Control-Plane/proofing-framework` and `proofing-testbed` |
| **Chartthread** | Cyber Knowledge Graph. Switchboard and structured memory, not a data lake. | [github.com/joeldwaugh/Cyber-Knowledge-Graph](https://github.com/joeldwaugh/Cyber-Knowledge-Graph) |
| **Guardloom** | Agentic SOC. Bypass and rogue-agent detection, external agentic-attack defense, role queues. | This repository, [github.com/joeldwaugh/Guardloom](https://github.com/joeldwaugh/Guardloom) |
| **Lurethread** | Honeypot and deception capability inside Guardloom. | `lurethread/` data in this repository. Import package `thread_lure`, aliasing `thread_loom.lurethread`. |
| **THREAD** | Workflow ID and delegation-chain specification. | [thread-spec.md](https://github.com/joeldwaugh/Agentic-AI-Control-Plane/blob/main/thread-spec.md) in the Control Plane repository |

Existing repository names stay unchanged. The table is the mapping.

THREAD Architecture code names: `thread_ward`, `thread_proof`, `thread_chart`, `thread_loom`, `thread_lure`. Guardloom keeps its public name and the `guardloom` CLI. Guardloom-owned schema `$id` values use the THREAD loom namespace. Readers accept both the previous GitHub `$id` values and the new ones. Proofthread code now lives at `proofing-testbed/src/thread_proof/`, with `proofing` aliases.

THREAD is a specification name, not a conversation thread. `gen_ai.conversation.id` identifies a chat session. The workflow ID identifies one unit of work across agents, tools, approvals, and SOC records. Spans and audit records carry it as `gen_ai.run.id`. The trusted token copy is `thread.run_id`.
