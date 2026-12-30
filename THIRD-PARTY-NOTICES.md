# Third-party notices

Guardloom does not vendor the projects below. This file records licenses read from each repository on 29 December 2026, so later call-or-vendor decisions stay explicit. This is a working note, not legal advice. Re-check the publisher's current terms before redistributing.

Guardloom's own code is Apache-2.0. Guardloom's prose and documentation are CC BY-NC 4.0. See [LICENSE](LICENSE).

## Called or planned upstream

| Project | Publisher | License read from the repository | Use in Guardloom |
|---|---|---|---|
| [outpace](https://github.com/kkmookhey/outpace) | KK Mookhey / Network Intelligence | Apache-2.0 for code and skills (`LICENSE`). README and indicator folder: indicator data CC BY 4.0. | Perimeter indicators, `hunt.py`, report lint. Not vendored. CC BY 4.0 indicator data needs attribution if copied into docs. |
| [OpenCanary](https://github.com/thinkst/opencanary) | Thinkst Applied Research | BSD-3-Clause (`LICENSE`) | Internal tripwires. Config only in this repo. |
| [Cowrie](https://github.com/cowrie/cowrie) | Upi Tamminen, Michel Oosterhof | BSD-3-Clause (`LICENSE.rst`; GitHub SPDX is NOASSERTION because the file is reStructuredText). `REUSE.toml` marks files BSD-3-Clause. | Planned SSH/Telnet honeypot. Not vendored. |
| [Strix](https://github.com/usestrix/strix) | OmniSecure Inc. | Apache-2.0 (`LICENSE`) | Planned Project 8B engine. Not vendored. |
| [pentest-ai](https://github.com/0xSteph/pentest-ai) | 0xSteph | MIT (`LICENSE`) | Planned comparison engine. Not vendored. |
| [RedAmon](https://github.com/samugit83/redamon) | Samuele Giampieri | MIT (`LICENSE`) | Planned secondary engine. Not vendored. |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | DefectDojo, Inc. | BSD-3-Clause (`LICENSE.md`) | Planned finding store, called as a separate service. Not vendored. |

## Reference only

| Project | License read from the repository | Rule |
|---|---|---|
| [Tracecat](https://github.com/TracecatHQ/tracecat) | AGPL-3.0 | Reference only. Do not copy AGPL code into this Apache-2.0 repository. |
| [Shuffle](https://github.com/Shuffle/Shuffle) | AGPL-3.0 | Reference only. Do not copy AGPL code into this Apache-2.0 repository. |

Unlicensed repositories are avoided.

## Related Holdthread repositories

| Project | Repository | Notes |
|---|---|---|
| Wardthread, Proofthread | [joeldwaugh/Agentic-AI-Control-Plane](https://github.com/joeldwaugh/Agentic-AI-Control-Plane) | Same dual license. THREAD Draft 0.1 (`thread-spec.md`, CC BY-NC 4.0) and the proofing-testbed gateway, span, and audit-ref code (Apache-2.0) at commit `bdb4739`. Guardloom consumes those field names and the published audit-ref contract. It does not vendor the testbed. |
| Chartthread | [joeldwaugh/Cyber-Knowledge-Graph](https://github.com/joeldwaugh/Cyber-Knowledge-Graph) | Coverage and blast radius. Azure Cosmos DB for NoSQL emulator for local graph work. |

## Python packages

`cryptography`, `jsonschema`, `PyYAML`, `pytest`, and `ruff` keep their own licenses. Check them before distributing a build.

zizmor 1.34.0 is used in CI to audit workflow files. It is installed from the published release with a verified checksum. It is not vendored.

## Marks

OpenCanary and Thinkst names belong to Thinkst Applied Research. Cowrie, Strix, pentest-ai, RedAmon, DefectDojo, outpace, Tracecat, and Shuffle names belong to their owners. This project is not affiliated with or endorsed by any of them.

## Holdthread sources

Design constraints in this repository follow:

- Joel D. Waugh, *Holdthread: Secure Agentic Architecture*, Draft 0.2, locked 29 December 2026
- Joel D. Waugh, *THREAD: Trusted Human-Reviewed Enforcement for Agentic Defense*, Draft 0.1, 29 December 2026, design answers 30 December 2026
- Joel D. Waugh, *Tightly Scoped Agentic Penetration Testing* (Project 8B), 29 December 2026
