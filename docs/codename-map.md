# Codename map

Names locked on 29 December 2026 in Holdthread Draft 0.2. Pair each name with its function on first use.

| Name | Function | Where it lives |
|---|---|---|
| **Holdthread** | Umbrella architecture. Formal title: *Secure Agentic Architecture*. | Umbrella paper. Public home defaults to the Control Plane repository and joelwaugh.pages.dev. |
| **Wardthread** | Runtime trust boundary and gateway. | [github.com/joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Current code: [`thread-ward/src/thread_ward/`](https://github.com/joeldwaugh/thread-ward/tree/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward). Holdthread architecture paper stays in the Control Plane. |
| **Proofthread** | Proofing Framework and Testbed. Release gate before an agent bundle runs. | [github.com/joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof) |
| **Chartthread** | Cyber Knowledge Graph. Switchboard and structured memory, not a data lake. | [github.com/joeldwaugh/Cyber-Knowledge-Graph](https://github.com/joeldwaugh/Cyber-Knowledge-Graph) |
| **Guardloom** | Agentic SOC. Bypass and rogue-agent detection, external agentic-attack defense, role queues. | This repository, [github.com/joeldwaugh/Guardloom](https://github.com/joeldwaugh/Guardloom) |
| **Lurethread** | Honeypot and deception capability inside Guardloom. | `lurethread/` data in this repository. Import package `thread_lure`, aliasing `thread_loom.lurethread`. |
| **THREAD** | Workflow ID and delegation-chain specification. | [thread-spec.md](https://github.com/joeldwaugh/thread-architecture/blob/main/thread-spec.md) in the thread-architecture repository |

Existing repository names stay unchanged. The table is the mapping.

THREAD Architecture code names: `thread_ward`, `thread_proof`, `thread_chart`, `thread_loom`, `thread_lure`. Guardloom keeps its public name and the `guardloom` CLI. Guardloom-owned schema `$id` values use the THREAD loom namespace. Readers accept both the previous GitHub `$id` values and the new ones. Wardthread code now lives at `thread-ward/src/thread_ward/` in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward). Proofthread code now lives at `proofing-testbed/src/thread_proof/` in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof), with `proofing` aliases.

THREAD is a specification name, not a conversation thread. `gen_ai.conversation.id` identifies a chat session. The workflow ID identifies one unit of work across agents, tools, approvals, and SOC records. Spans and audit records carry it as `gen_ai.run.id`. The trusted token copy is `thread.run_id`.
