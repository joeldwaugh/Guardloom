# outpace lab lane

This lane is lab design work. It is not deployed, and it does not read live cloud logs.

Joel Waugh approved a manual T1 admission of [outpace](https://github.com/kkmookhey/outpace) v1.1.1 on 30 December 2026, for **synthetic lab data only**. The pin is tag `v1.1.1`, commit `17d99cef86b4b412ac58b25c921023dced4e52ab`. Guardloom does not vendor, import, or commit outpace code.

## What this lane does

Setup and tests fetch the published `dfir-investigation.skill` archive, check it against the release `SHA256SUMS` and the tag commit, and fail closed on a mismatch. GitHub API calls send `GITHUB_TOKEN` or `GH_TOKEN` when one is set, and retry rate-limit and 5xx responses. CI caches the verified archive with a key built from the pinned SHA256SUMS and skill digests. A cache hit still re-checks the checksums and script hashes. The tag commit is re-checked when a token is available; otherwise the cached tag-commit record must match the pin.

The adapter then calls three pinned CLIs as a subprocess:

```text
python3 -I -B <dir>/cloud_log_read.py <file> --out <private>/table.csv
python3 -I -B <dir>/idp_log_read.py <file> --out <private>/table.csv
python3 -I -B <dir>/cite_check.py <report> <source>
```

The subprocess has a timeout and is given no cloud credentials. The readers themselves make no network calls.

Confirmed against the v1.1.1 reader source:

| Exit | Meaning |
|---|---|
| 0 | Every file and line read and every record recognized |
| 1 | A file, folder or line could not be read, or no record was recognized. 1 takes precedence over 3. |
| 2 | Usage |
| 3 | Everything was read, but some records were of an unknown kind or carried no time zone |

Crashes, timeouts, and other codes are inconclusive.

Each source and period gets a reading state:

- `complete_for_declared_scope`: exit 0 **and** every declared required log type is present. Exit 0 alone is not complete.
- `partial`: exit 1 or exit 3
- `inconclusive`: missing required log types, usage errors, crashes, timeouts, or other codes

Timestamps without a proven zone keep their original text and an unknown time status. They are not used for precise cross-source ordering.

The reader CSV drops source locations and native event IDs. The original export stays the record. Guardloom stores its SHA-256 and recovers locations with an interim lookup.

A THREAD Run ID join is made only when a trusted `thread.run_id` is present. A weaker `gen_ai.run.id` match is `inferred`. Otherwise the record stays uncorrelated. The adapter does not invent a correlation.

Absence claims name their sources, systems, and period. Access wording is **first recorded access**. Security-tool alerts stay leads.

## Admission record

[`admission/outpace-v1.1.1.json`](../admission/outpace-v1.1.1.json) records the T1 manual review, the lab-only scope, the commit, the checksums, the known risks (unsigned release, single maintainer, fast release cadence), and a re-review trigger on any version change.

The Proofthread `admission-record.schema.json` in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof/blob/d436570ad9fb469045e6c484fcff0adc9945eccb/proofing-testbed/schemas/admission-record.schema.json) is for bundle artifacts. This lane uses [`schemas/outpace-admission-record.schema.json`](../schemas/outpace-admission-record.schema.json).

## Licence

This file is documentation and is licensed under CC BY-NC 4.0. See [LICENSE](../LICENSE). outpace code is Apache-2.0. Indicator data is CC BY 4.0. Credit KK Mookhey / Network Intelligence.
