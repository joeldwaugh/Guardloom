# Codename map

Names locked on 29 December 2026 in Holdthread Draft 0.2. Pair each name with its function on first use.

| Name | Function | Where it lives |
|---|---|---|
| **Holdthread** | Umbrella architecture. Formal title: *Secure Agentic Architecture*. | Umbrella paper. Public home defaults to the Control Plane repository and joelwaugh.pages.dev. |
| **Wardthread** | Agentic AI Control Plane. Runtime trust boundary and gateway. | [github.com/joeldwaugh/Agentic-AI-Control-Plane](https://github.com/joeldwaugh/Agentic-AI-Control-Plane) |
| **Proofthread** | Proofing Framework and Testbed. Release gate before an agent bundle runs. | `Agentic-AI-Control-Plane/proofing-framework` and `proofing-testbed` |
| **Chartthread** | Cyber Knowledge Graph. Switchboard and structured memory, not a data lake. | [github.com/joeldwaugh/Cyber-Knowledge-Graph](https://github.com/joeldwaugh/Cyber-Knowledge-Graph) |
| **Guardloom** | Agentic SOC. Bypass and rogue-agent detection, external agentic-attack defense, role queues. | This repository, [github.com/joeldwaugh/Guardloom](https://github.com/joeldwaugh/Guardloom) |
| **Lurethread** | Honeypot and deception capability inside Guardloom. | `lurethread/` in this repository |
| **THREAD** | Workflow ID and delegation-chain specification. | Planned in Project 7; Wardthread is adding workflow IDs and delegation chains |

Existing repository names stay unchanged. The table is the mapping.

THREAD is a specification name, not a conversation thread. `gen_ai.conversation.id` identifies a chat session. `workflow_id` identifies one unit of work across agents, tools, approvals, and SOC records.
