# Security scanning

This repository scans every pull request and every push to `main`. A weekly
schedule repeats the same ingest scans and adds a full-history secret scan.
OpenSSF Scorecard runs in its own `scorecard` workflow on pull requests,
pushes to `main`, the weekly schedule, and `workflow_dispatch`. Publishing
to the Scorecard webapp requires that workflow to have no global `env` or
`defaults`, workflow-level permissions of `read-all` or none, and a
Scorecard job whose steps are only approved `uses:` actions: checkout,
`ossf/scorecard-action`, `upload-artifact`, and code scanning SARIF upload.
`id-token: write` and `security-events: write` are set only on that job.
The `mkdir` and counts script run in a separate `scorecard-counts` job
that downloads the SARIF artifact.

The aggregating check is **security-scan summary**. It is not a required
check yet.

Published finding counts are valid only when they cite a GitHub Actions run
URL for that commit. See [TESTING.md](../TESTING.md).

The existing CI workflow, including the zizmor job, stays in place. This
document covers the security-scan workflow ported from
Agentic-AI-Control-Plane (now [thread-architecture](https://github.com/joeldwaugh/thread-architecture))
at commit `a03c03b`.

## What blocks and what is advisory

The gate fails only on:

- a **new** high or critical finding that is not in [`security/baseline.json`](../security/baseline.json)
- any secret finding that is not a documented fixture exclusion or a triaged baseline entry

Everything else is advisory and is uploaded to GitHub code scanning as SARIF
when the tool can emit SARIF. Each tool also stores its raw report as a
90-day workflow artifact.

A baseline entry is allowed only after triage, and each entry has a one-line
justification. Rules are never disabled globally.

GitHub code scanning ignores SARIF `suppressions`, so a baselined Trivy
result left in the uploaded SARIF can still fail the GitHub Advanced
Security check. The Trivy job therefore uploads a filtered SARIF copy with
baseline matches removed. The unfiltered SARIF stays in the `trivy-results`
artifact. The same baseline file remains the source of truth for both gates.

## Path exclusions

Guardloom has no intentionally malicious skill-detonation fixtures. Benign
fixtures stay in scope.

| Path | Why it is excluded |
|---|---|
| `fixtures/bypass/gateway-public.pem` | Public Ed25519 verification key for the bypass detector sample. Allow-listed in gitleaks because it is a public key, not a private key or live secret. |

## Tools

| Tool | License | What it catches | Blocks | Advisory |
|---|---|---|---|---|
| [CodeQL](https://github.com/github/codeql-action) `security-extended` | MIT (action); CodeQL CLI terms apply | Python and GitHub Actions bugs: injection, path issues, workflow injection | New high/critical | Medium and low |
| [Semgrep CE](https://github.com/semgrep/semgrep) with `p/python`, `p/secrets`, `p/owasp-top-ten`, `p/dockerfile`, `p/github-actions` | LGPL-2.1 | Python, secrets, OWASP Top 10, Dockerfile, and Actions patterns | New high/critical and secret-rule hits | Warnings and info |
| [Bandit](https://github.com/PyCQA/bandit) | Apache-2.0 | Python AST issues such as `chmod 777`, shell use, and unverified TLS | New high | Medium and low, including test `assert` noise |
| [OSV-Scanner](https://github.com/google/osv-scanner) via `google/osv-scanner-action` | Apache-2.0 | Known vulns in the resolved Python extras | New high/critical | Medium and low |
| [pip-audit](https://github.com/pypa/pip-audit) | Apache-2.0 | PyPI advisories in the same resolved extras | New high/critical | Medium and low |
| [dependency-review-action](https://github.com/actions/dependency-review-action) | MIT | New vulnerable dependencies introduced by a pull request | High or critical (`fail-on-severity: high`) | Lower severities |
| [gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Secrets in the PR diff or current tree; weekly full history | Any remaining secret hit | None |
| [Trivy](https://github.com/aquasecurity/trivy) via `aquasecurity/trivy-action` | Apache-2.0 | Filesystem vulns/secrets and Dockerfile/compose/IaC misconfig | New high/critical and secrets | Medium and low |
| [hadolint](https://github.com/hadolint/hadolint) | GPL-3.0 | Dockerfile best-practice issues | New high/critical | Warnings and info |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard-action) | Apache-2.0 | Supply-chain posture: pinning, token permissions, SAST, Dependabot | Never; SARIF only | All Scorecard findings |
| [Dependabot](https://docs.github.com/en/code-security/dependabot) | GitHub service | Weekly version updates for pip and GitHub Actions | Not a CI gate | Update PRs |

Python dependencies are version ranges in `pyproject.toml`.
`requirements.txt` is the hashed lockfile for all supported extras. CI
installs it with `pip --require-hashes`. OSV-Scanner reads the lockfile.
pip-audit reads pins exported from the lockfile.

GitHub dependency review needs the repository dependency graph. If that
setting is off, the workflow records the API failure and falls back to a
base-versus-head pip-audit of the resolved extras. Enable Dependency Graph
under the repository Advanced Security settings so the official action can
run.

This repository currently has no Dockerfiles. The hadolint job still runs
and records an empty report until a Dockerfile is added.

## GitHub Issues for high and critical findings

The repository owner tracks work in GitHub Issues. The `findings-to-issues`
job reads the security-scan artifacts, the Scorecard workflow artifact, and,
when the API allows it, open code-scanning alerts. Severity comes from the
repository gate and `security/baseline.json`, not from GitHub code-scanning
alert severity.

This job ships in **dry-run mode only**. It logs the root-cause mapping it
would apply and does not create, update, close, or reopen Issues on `main`,
the weekly schedule, `workflow_dispatch`, or pull requests. Writes stay off
until the repository variable `SECURITY_ISSUES_ENABLED` is set to `true`.
Leave the variable unset until that dry-run mapping has been reviewed.

When `SECURITY_ISSUES_ENABLED=true`, pull requests still dry-run the
root-cause mapping. Pushes to `main`, the weekly schedule, and
`workflow_dispatch` then create, update, close, or reopen issues.

- One issue per root cause, including baseline HIGH or CRITICAL items.
- Dependency advisories are grouped by `package@version` plus one advisory.
  CVE, GHSA, and PYSEC aliases are normalized with the OSV aliases API.
- Code findings are grouped by rule family and file. Nearby lines, within
  five lines, are merged. Bandit `B103` and CodeQL
  `py/overly-permissive-file` are the same family.
- Scorecard posture checks stay one issue per check. They have different
  remediations, so they are not collapsed into one repo-settings issue.
- Labels: `security`, `severity:high` or `severity:critical`, and
  `tool:<name>`.
- Deduped by the root-cause `security-finding-fingerprint:` stored in the
  issue body. The canonical issue is the lowest-numbered match that is open
  or was closed by the sync. A later run does not close an issue whose
  fingerprint is still in the current high or critical set.
- Scorecard findings are keyed by check name, such as `Branch-Protection`,
  so a `main` run and a pull-request run use the same fingerprint.
- If the finding disappears from a main-branch scan, the job comments and
  closes the issue.
- If the finding returns, the job reopens the issue.
- Medium and low findings stay in Code Scanning only. A finding whose gate
  severity is medium does not get an issue, even if a code-scanning alert
  labels it high.

### Dismissing a false positive

To dismiss a finding:

1. Add the `false-positive` label to the issue.
2. Close the issue with a comment that states the reason.

The sync job will not reopen an issue that is closed and labeled
`false-positive`. Do not disable the scanner rule.

## Language coverage guard

The `language-coverage` job detects languages and package manifests from
file extensions, well-known manifest names, and the GitHub linguist
`repos/languages` API. It compares that set to
[`security/language-coverage.yml`](../security/language-coverage.yml).

If a new language or manifest appears without an entry, the job fails and
says which scanners to add. It also opens or updates one
`security-coverage` issue.

Today the map covers Python, GitHub Actions, Open Policy Agent (Rego),
Shell, and Makefile. Guardloom's languages are Python and Rego. The
labs-only pentest policy is package `guardloom.pentest`. The Python implementation lives under `src/thread_loom/`. **Rego is outside
CodeQL's coverage.** A fixture under
`security/fixtures/language-coverage/uncovered-rust/` proves that adding a
`Cargo.toml` and `.rs` file trips the guard. That fixture is ignored by the
live repository scan. `.gitattributes` marks `security/fixtures/**` as
linguist-vendored and linguist-generated so GitHub does not report Rust
from the fixture. The check also drops a linguist language when every
matching file is under an ignored fixture path.

## How to triage

1. Open the **security-scan summary** job for the commit and download the
   90-day artifacts.
2. Read the tool job summary. It lists severity, rule id, path, and line.
3. If the finding is a true positive in production code, fix it.
4. If it is a false positive or an accepted fixture/harness constraint, add
   one baseline row with a one-line justification. Do not disable the rule.
5. If it is an unfixed dependency advisory, record whether a fixed version
   exists and whether this repository's code path uses the vulnerable API.
6. Re-run the workflow and cite the new run URL.

## Repo-specific notes for copying this pattern

- Languages in this repo are Python and Rego, plus GitHub Actions YAML,
  Shell helpers, and Makefile. CodeQL covers Python and Actions only. The
  coverage map records the rest, including that Rego is outside CodeQL.
- `requirements.txt` is the hashed lockfile. CI installs it with
  `pip --require-hashes`.
- zizmor already requires SHA-pinned actions and offline workflow lint with
  zero findings. Action SHAs match the Control Plane pins.
- Guardloom and Lurethread names are unchanged. A naming decision is still
  pending.

## Local commands

```sh
# After installing the pinned tools:
.github/scripts/install-gitleaks.sh .tools
.tools/gitleaks detect --source . --config .gitleaks.toml --redact
python3 -m pip install 'bandit[sarif]==1.9.4' 'semgrep==1.190.0' 'pip-audit==2.10.1' 'pyyaml==6.0.3'
python3 .github/scripts/check-language-coverage.py --root . --map security/language-coverage.yml
python3 .github/scripts/test-language-coverage.py
```

Local runs help you debug. They do not replace a CI run when you publish a
count.
