# Third-party notices

Guardloom does not vendor the projects below. This file records licenses read from each repository on 29 December 2026, so later call-or-vendor decisions stay explicit. This is a working note, not legal advice. Re-check the publisher's current terms before redistributing.

Guardloom's own code is Apache-2.0. Guardloom's prose and documentation are CC BY-NC 4.0. See [LICENSE](LICENSE).

## Called or planned upstream

| Project | Publisher | License read from the repository | Use in Guardloom |
|---|---|---|---|
| [outpace](https://github.com/kkmookhey/outpace) | KK Mookhey / Network Intelligence | Apache-2.0 for code and skills (`LICENSE`). README and indicator folder: indicator data CC BY 4.0. | Pinned v1.1.1 lab CLIs (`cloud_log_read.py`, `idp_log_read.py`, `cite_check.py`) for synthetic lab data only. Not vendored. CC BY 4.0 indicator data needs attribution if copied into docs. |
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

## Related THREAD Architecture repositories

| Project | Repository | Notes |
|---|---|---|
| Wardthread | [joeldwaugh/thread-ward](https://github.com/joeldwaugh/thread-ward) | Same dual license. THREAD Run ID Draft 0.1 (`thread-spec.md`, CC BY-NC 4.0) remains in the Control Plane. Gateway, span, and audit-ref code (Apache-2.0) was first recorded at Control Plane commit `bdb4739`; that commit is provenance, and its rewritten equivalent in thread-ward is `674e32121b8e5add327be75464ae45707d456bdc`. Current Wardthread code lives at `thread-ward/src/thread_ward/`. Guardloom consumes those field names and the published audit-ref contract. It does not vendor Wardthread. Guardloom's own implementation lives at `src/thread_loom/`, with `src/guardloom/` aliases. The pinned outpace adapter lives at `src/thread_loom/outpace/`. |
| Proofthread | [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof) | Same dual license. Current Proofthread code lives at `proofing-testbed/src/thread_proof/`, with `proofing` aliases. |
| Chartthread | [joeldwaugh/thread-chart](https://github.com/joeldwaugh/thread-chart) | Coverage and blast radius. Azure Cosmos DB for NoSQL emulator for local graph work. |

## Python packages

`cryptography`, `jsonschema`, `PyYAML`, `pytest`, and `ruff` keep their own licenses. Check them before distributing a build.

## Security scanning tools

These tools are called in CI. They are not vendored. Licenses were read from the publishers' repositories on 30 December 2026.

| Component | Role | License | Attribution |
|---|---|---|---|
| [zizmor](https://github.com/zizmorcore/zizmor) | Offline lint of GitHub Actions workflows in CI (`v1.34.0`) | MIT | zizmor contributors |
| [CodeQL Action](https://github.com/github/codeql-action) | SAST for Python and GitHub Actions (`v4.39.7`) | MIT | GitHub |
| [Semgrep CE](https://github.com/semgrep/semgrep) | Pattern SAST in CI (`1.190.0`) with public registry rulesets | LGPL-2.1 | Semgrep contributors. Registry rules keep their publisher terms. |
| [Bandit](https://github.com/PyCQA/bandit) | Python SAST in CI (`1.9.4`) | Apache-2.0 | PyCQA |
| [OSV-Scanner](https://github.com/google/osv-scanner) and [osv-scanner-action](https://github.com/google/osv-scanner-action) | Dependency vulnerability scan (`v2.8.1`) | Apache-2.0 | Google LLC |
| [pip-audit](https://github.com/pypa/pip-audit) | PyPI advisory scan of resolved extras (`2.10.1`) | Apache-2.0 | PyPA |
| [dependency-review-action](https://github.com/actions/dependency-review-action) | Pull-request dependency review (`v5.0.1`) | MIT | GitHub |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Secret scan of diffs and weekly full history (`v8.30.1`) | MIT | Gitleaks contributors |
| [Trivy](https://github.com/aquasecurity/trivy) and [trivy-action](https://github.com/aquasecurity/trivy-action) | Filesystem and config scan (`trivy-action v0.36.0`, Trivy `v0.77.0`) | Apache-2.0 | Aqua Security |
| [hadolint](https://github.com/hadolint/hadolint) | Dockerfile lint (`v2.19.0`) | GPL-3.0 | Hadolint contributors. Called as an external program; not vendored. |
| [OpenSSF Scorecard Action](https://github.com/ossf/scorecard-action) | Supply-chain posture scan (`v2.6.0`) | Apache-2.0 | OpenSSF |
| [PyYAML](https://github.com/yaml/pyyaml) | Reads `security/language-coverage.yml` in the language-coverage job (`6.0.3`) | MIT | PyYAML contributors |
| [Dependabot](https://docs.github.com/en/code-security/dependabot) | Weekly version updates for pip and GitHub Actions | GitHub service | GitHub |
| [actions/checkout](https://github.com/actions/checkout) | Workflow checkout (`v7.0.1`) | MIT | GitHub |
| [actions/setup-python](https://github.com/actions/setup-python) | Workflow Python setup (`v7.1.0`) | MIT | GitHub |
| [actions/upload-artifact](https://github.com/actions/upload-artifact) | 90-day CI artifacts (`v7.0.2`) | MIT | GitHub |
| [actions/download-artifact](https://github.com/actions/download-artifact) | Combined summaries (`v8.0.2`) | MIT | GitHub |
| [actions/cache](https://github.com/actions/cache) | Cache the verified outpace v1.1.1 archive in CI (`v6.1.0`) | MIT | GitHub |

## Marks

OpenCanary and Thinkst names belong to Thinkst Applied Research. Cowrie, Strix, pentest-ai, RedAmon, DefectDojo, outpace, Tracecat, and Shuffle names belong to their owners. This project is not affiliated with or endorsed by any of them.

## THREAD Architecture sources

Design constraints in this repository follow:

- Joel D. Waugh, *THREAD Architecture: Secure Agentic Architecture*, Public Draft 0.4, 30 December 2026
- Joel D. Waugh, *THREAD Run ID: Trusted Human-Reviewed Enforcement for Agentic Defense*, Draft 0.1, 29 December 2026, design answers 30 December 2026
- Joel D. Waugh, *Tightly Scoped Agentic Penetration Testing* (Project 8B), 29 December 2026
