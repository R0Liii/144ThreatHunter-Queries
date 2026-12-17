# 144 Cybersecurity · Reproduce the hunt tests

Use Python 3.12 or 3.14 and Node.js 22 or 24 from the repository root. Download the dependencies once. Tests use synthetic rows on the local machine, with no Azure credentials or customer logs.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r tests/kql/requirements.txt
npm ci --prefix tests/kql --ignore-scripts
python -m pipeline.validate
python -m unittest discover -s tests
python tests/kql/replay.py --require-all
```

Run `python tests/kql/map_examples.py` separately to check six frozen Cyber Threat Map templates. The [coverage report](../../research/2026-12-17-map-coverage.md) separates the saved map audit from ongoing checks. CQL patterns and guards are checked in isolation.

## What the checks mean

- **Tables and types.** [check.cjs](check.cjs) uses [Microsoft's Kusto language service](https://www.npmjs.com/package/@kusto/language-service-next) to parse each original query using only its declared tables and a [field subset](schemas.json). A broken statement and an unknown column must both fail. The subset contains the fields needed by the tests. Check the linked Microsoft table references in each hunt before extending it.
- **KQL results.** [replay.py](replay.py) creates empty in-memory tables for each hunt with external file access disabled. It resets data before each case and uses [duckdb-kql](https://pypi.org/project/duckdb-kql/) to translate the query for local execution. Each test checks the exact row count and the specified output fields. Expected sets are compared without regard to order. This engine can differ from Microsoft Kusto in tokenization, regex, approximate aggregation, null handling or joins.
- **Exchange exception.** The local translator lacks `mv-apply`. Only for TH-2026-0006, the replay assigns an ordinal to each input record, expands its parameters and groups the same expressions by that ordinal and event fields. This prevents values from separate rules from combining. The original query goes to the Microsoft parser unchanged. Run the original in a lab to confirm the operator on native Kusto.
- **Sigma.** [sigma_cases.py](sigma_cases.py) evaluates the parsed [pySigma](https://github.com/SigmaHQ/pySigma) conditions on mapped test events. It handles the boolean, string, regex, null, distinct-count and ordered-pair cases used here. It checks expected matches, including two correlations. It does not emulate a specific SIEM. A stale event tests the KQL time filter separately because the Sigma backend controls its search window.
- **Limitations.** Local results give no estimate of production detection rate, expense or noise. Keep tenant status at `syntax` until you have evidence of an actual tenant run. Review time semantics, connectors, data gaps and expected administrative activity first.

## Write examples for a new hunt

Put `examples.json` beside `hunt.yml`. Follow the [short process example](../../hunts/2026/2026-12-16-iis-worker-starting-msbuild/examples.json) or the [correlation example](../../hunts/2026/2026-12-12-quick-assist-followed-by-msi-from-downloads/examples.json).

| Key | Meaning |
| --- | --- |
| `id`, `question`, `interpretation` | Exact hunt ID, the investigator's question and how to read a result. These appear in the generated README. |
| `window_days` | Total history required, including any baseline. Document extra overlap in the interpretation. |
| `cases` | Give each test a unique `case` name, an `events` list and an `expect` list. Include a match, a near miss, a boundary case and stale data. |
| `events` | Fields must exist in the schema. The first declared table is the default. Override with `table` for joins. Use `age_seconds` relative to 2026-01-31 12:00 UTC. Missing times default to 60 seconds ago, strings to empty and numbers to zero. |
| `expect` | Use `[]` for no rows. For a match, list the expected output rows in query order and include at least one meaningful projected value per row. |
| `sigma` | Defaults to whether a KQL row is expected. Override with a boolean for documented differences or `"skip"` where an assertion is inapplicable. Every Sigma file needs positive and negative checks. |

Use invented names, reserved test addresses and inert command-line placeholders. Never paste real events or secrets into an example. To extend the supported subset, propose a separate reviewed change backed by the table documentation. An unsupported operator or mapping needs review before a hunt can pass.

After editing examples, run the checks and `python -m pipeline.render`. Cloud drafts leave rendering to the release job. See the [study](../../research/2026-12-17-hunt-validation.md) for the previous revision and the expected baseline failures.
