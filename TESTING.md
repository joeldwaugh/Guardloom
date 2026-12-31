# Testing

If we claim a test result, we need to be able to back it up.

A published pass count, fail count, or "all tests passed" statement is valid only when it cites a GitHub Actions run URL for the commit in question. Text in a pull request description is not evidence by itself.

## How to verify a claimed result

1. Find the commit SHA named in the claim.
2. Open the [CI workflow runs](https://github.com/joeldwaugh/thread-loom/actions/workflows/ci.yml) and select the run for that commit. You can also open the commit on GitHub and follow its checks.
3. Read the **CI summary** job summary. It lists the commit SHA and the exact pass, fail, error, skip, and total counts for each suite, including the pytest suites.
4. Download that run's artifacts. Keep them with the claim if you need the raw files.

Each suite also writes its own job summary with the same commit SHA and counts.

## What CI runs

The CI workflow runs on every pull request, on every push to `main`, on pushes to `cursor/**` branches, and when started by hand with **Run workflow**.

The **security-scan** workflow runs on every pull request, on every push to `main`, weekly, and when started by hand. The **scorecard** workflow runs on the same events and publishes results only from `main`. Neither is a required check yet. Read [docs/security-scanning.md](docs/security-scanning.md) before citing a finding count.

It lints the workflow files with zizmor, then runs Ruff, pytest, a clean wheel install, and the pinned contract-copy check.

| Job | What it runs | Artifact |
|---|---|---|
| zizmor | offline zizmor 1.34.0 audit of `.github/workflows` | `zizmor-results` |
| lint | `ruff check` and `ruff format --check` | `lint-results` |
| pytest | fetches and verifies the pinned outpace archive, then runs the pytest suite, with JUnit XML | `pytest-results` |
| package | builds the `thread-loom` wheel and sdist, installs the wheel in a clean virtualenv, and runs old and new imports plus both CLIs | `package-results` |
| contract copies | hashes `schemas/gateway-audit-event.schema.json` against `contracts.lock.json` | `contract-copies-results` |
| CI summary | combined counts for the commit | `ci-summary` |

The security-scan workflow writes these 90-day artifacts: `codeql-results`, `semgrep-results`, `bandit-results`, `osv-scanner-results`, `pip-audit-results`, `dependency-review-results`, `gitleaks-results`, `gitleaks-history-results`, `trivy-results`, `hadolint-results`, `language-coverage-results`, `issue-sync-results`, and `security-scan-summary`. The scorecard workflow writes `scorecard-results`. The `language-coverage` job fails when a new language or package manifest has no entry in `security/language-coverage.yml`. The `findings-to-issues` job runs the issue-sync unit tests on every security-scan, dry-runs the root-cause mapping, and writes Issues only when the repository variable `SECURITY_ISSUES_ENABLED` is `true`.

CI uses Python 3.12 and zizmor 1.34.0. The zizmor job runs with online audits off. Artifacts are kept for 90 days.

The zizmor job and the CI summary job call the shared composite actions in [thread-architecture](https://github.com/joeldwaugh/thread-architecture), pinned to a full commit SHA. The job names stay `zizmor` and `CI summary`.

Machine-readable files in the artifacts:

- pytest: `pytest.xml` (JUnit XML)
- lint: `checks.json`
- zizmor: `zizmor.json` and `zizmor.sarif`
- every suite: `counts.json`

## How to run the same checks locally

```sh
# Existing virtualenvs must uninstall guardloom first:
# python3 -m pip uninstall guardloom
python3 -m pip install -e '.[dev]'
python3 -c "from thread_loom.outpace.pin import ensure_outpace; ensure_outpace()"
python3 -m ruff check src tests
python3 -m ruff format --check src tests
python3 -m pytest --junitxml=pytest.xml
python3 .github/scripts/check-contract-copies.py
```

Local runs help you debug. They do not replace a CI run when you publish a result.

## Licence

This file is documentation and is licensed under CC BY-NC 4.0. The workflow files and scripts under `.github/` are licensed under Apache-2.0. See [LICENSE](LICENSE).
