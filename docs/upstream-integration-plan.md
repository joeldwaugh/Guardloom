# Upstream integration plan

Joel's rule: do not build what already exists. Call upstream, contribute fixes upstream, and vendor code only when a project needs substantial retooling, with attribution.

Licenses below were read from each project's repository on 29 December 2026. This is a working engineering note, not legal advice. Re-check before redistributing.

Nothing in this plan is vendored in Guardloom.

## Decision tree

1. Reuse as a dependency or called service when the project already solves the problem.
2. Extend upstream when the project is close but missing a needed hook.
3. Fork or vendor only after recording why upstream was not workable.
4. Unlicensed repositories: reference only, or avoid.
5. AGPL code is not copied into this Apache-2.0 repository. Reference only, or a separate unmodified service.
6. Avoid unmaintained or unsafe prototypes.

Any upstream issue or pull request needs Joel's approval before it is sent.

## Projects verified for this scaffold

| Project | Repository | License verified 29 Dec 2026 | Path |
|---|---|---|---|
| outpace | [kkmookhey/outpace](https://github.com/kkmookhey/outpace) | `LICENSE` is Apache-2.0. README: "Apache-2.0 code, CC BY 4.0 indicators". Indicator folder states CC BY 4.0. | Call pinned v1.1.1 lab readers for synthetic data. `hunt.py` and report lint stay planned. Do not vendor. Offer generic exports upstream later. |
| OpenCanary | [thinkst/opencanary](https://github.com/thinkst/opencanary) | `LICENSE` is BSD 3-Clause, copyright Thinkst Applied Research. GitHub SPDX: BSD-3-Clause. | First-choice tripwire. This repo ships config only. |
| Cowrie | [cowrie/cowrie](https://github.com/cowrie/cowrie) | GitHub SPDX is `NOASSERTION` because the license file is `LICENSE.rst`. That file is BSD-3-Clause (copyright Upi Tamminen, Michel Oosterhof). `REUSE.toml` marks package files BSD-3-Clause. | SSH/Telnet honeypot for later Lurethread work. Not started in this scaffold. |
| Strix | [usestrix/strix](https://github.com/usestrix/strix) | `LICENSE` is Apache-2.0, copyright OmniSecure Inc. | Primary Project 8B engine, called upstream, isolated range only. |
| pentest-ai | [0xSteph/pentest-ai](https://github.com/0xSteph/pentest-ai) | `LICENSE` is MIT, copyright 0xSteph. | Compare with Strix on the same lab. Call upstream. |
| RedAmon | [samugit83/redamon](https://github.com/samugit83/redamon) | `LICENSE` is MIT, copyright Samuele Giampieri. | Secondary engine for broader enterprise ranges, after review. Call upstream. |
| DefectDojo | [DefectDojo/django-DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | License file is `LICENSE.md`, BSD 3-Clause, copyright DefectDojo, Inc. GitHub SPDX: BSD-3-Clause. | Finding import, deduplication, and tracking. Call as a separate service. |

## Reference-only and avoided

| Project | Repository | License verified 29 Dec 2026 | Path |
|---|---|---|---|
| Tracecat | [TracecatHQ/tracecat](https://github.com/TracecatHQ/tracecat) | AGPL-3.0 | Reference only. Do not copy into Guardloom. |
| Shuffle | [Shuffle/Shuffle](https://github.com/Shuffle/Shuffle) | AGPL-3.0 | Reference only. Do not copy into Guardloom. |

Unlicensed repositories are avoided. Guardloom does not vendor them, fork them, or treat them as dependencies.

## Related THREAD Architecture repositories

| Component | Repository | Notes |
|---|---|---|
| Wardthread | [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward) | Dual license matches this repo. THREAD Run ID Draft 0.1 landed on Control Plane `main` at `bdb4739`; that commit is provenance. Its rewritten equivalent in thread-ward is `674e32121b8e5add327be75464ae45707d456bdc`. Current Wardthread code lives at [`thread-ward/src/thread_ward/`](https://github.com/joeldwaugh/thread-ward/tree/eedbd849e79b7b66c2f9121b83ad69d814d4053c/thread-ward/src/thread_ward). Guardloom consumes `gen_ai.run.id`, `thread.run_id`, and signed `gateway_audit_ref` records. THREAD Architecture and contracts stay in the Control Plane. |
| Chartthread | [joeldwaugh/thread-chart](https://github.com/joeldwaugh/thread-chart) | Graph queries for coverage and blast radius. Local runs use the Azure Cosmos DB for NoSQL emulator. |
| Proofthread | [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof) | Promotion gate for detections and graph changes. Current Proofthread code lives at `proofing-testbed/src/thread_proof/`, with `proofing` aliases. |

## What Guardloom builds

These joins were not found as a ready-made open-source product in the THREAD Architecture review:

- Bypass correlation of host/network and OTel activity against Wardthread gateway records and THREAD Run IDs
- Lurethread grading rules that keep decoy hits out of baseline training
- Signed engagement manifests bound to THREAD Run ID, with a labs-only exploitation rule

## Planned call sequence

1. Keep this scaffold on fixtures.
2. Point the bypass detector at real Wardthread audit export. THREAD Run IDs and signed `gateway_audit_ref` objects now exist on Control Plane `bdb4739` (provenance; rewritten equivalent `674e32121b8e5add327be75464ae45707d456bdc` in thread-ward). Current export code lives in [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward).
3. Run OpenCanary from upstream packages with `lurethread/opencanary.conf`. Do not copy OpenCanary source.
4. Start outpace in alert-only mode on retained perimeter logs. Attribute CC BY 4.0 indicators.
5. Import existing findings into DefectDojo. Do not start live testing.
6. When an isolated range and a live gateway exist, compare Strix and pentest-ai under a signed manifest.

## Attribution duties

- Keep upstream copyright and license notices if any upstream file is later copied.
- Credit KK Mookhey / Network Intelligence for outpace, including CC BY 4.0 on indicator data.
- Credit Thinkst for OpenCanary, and the Cowrie authors for Cowrie.
- Credit OmniSecure Inc. for Strix, 0xSteph for pentest-ai, Samuele Giampieri for RedAmon, and DefectDojo, Inc. for DefectDojo.
