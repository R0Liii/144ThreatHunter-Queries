# Eight differences a syntax check missed

**144 Cybersecurity** · December 17, 2026 · [Hunt library](https://144company.com/threat-hunting#library) · [Cyber Threat Map](https://144company.com/cyber-map)

A synthetic file write to `Startup-Archive` matched a query intended to watch `Startup`. Both folders share the same first seven letters. A substring filter accepted both. The query parsed correctly and returned the wrong row.

We tested a narrow question. When we write a KQL hunt and a Sigma rule for the same observation, which examples do they classify differently from what the hunt describes?

## Results

We replayed the same 90 KQL cases and 64 Sigma assertions against the [December 16 revision](https://github.com/R0Liii/144ThreatHunter-Queries/tree/5ae7b7b4c0c66b2f1c21dc4fc601999bde45130d) and the corrections published with this report. All events were invented. We deliberately included cases close to the filter boundaries.

| Check | Before | After |
| --- | ---: | ---: |
| KQL examples across 13 hunts | 89 of 90 | 90 of 90 |
| Sigma examples across 11 files | 57 of 64 | 64 of 64 |
| Unmet expectations | 8 | 0 |

These counts measure agreement with the published examples. They cannot estimate the percentage of real attacks a rule will catch. The test set contains 29 expected KQL matches and 61 expected nonmatches. The Sigma checks expect 27 matches and 37 nonmatches. Some use the same input as KQL.

### The folder and filename both matter

[TH-2026-0020](../hunts/2026/2026-12-15-deutz-updater-writing-startup-scripts) follows a file creation by a particular updater. We changed one field at a time. The original KQL accepted a similarly named directory. Its companion Sigma condition looked for the prefix anywhere in the path and omitted the file extension check.

| Invented path below the Programs directory | Expected | Observed before correction |
| --- | --- | --- |
| `Startup\zz9911-test.vbs` | Match | Both matched |
| `Startup-Archive\zz9911-test.vbs` | No match | KQL matched |
| `Startup\zz9911-readme.txt` | No match | Sigma matched |
| `Startup\zz9911-folder\unrelated.exe` | No match | Sigma matched |

The KQL now requires a complete directory name. The Sigma rule checks the prefix on the final filename and restricts the extension. A valid script and a policy Startup shortcut still match. [Inspect the nine cases](../hunts/2026/2026-12-15-deutz-updater-writing-startup-scripts/examples.json).

### Separate lists drifted

[TH-2026-0001](../hunts/2026/2026-11-26-web-server-spawning-shells) uses a list of child process names under web workers. The original Sigma list omitted five entries present in KQL. The missing names were `ipconfig.exe`, `quser.exe`, `tasklist.exe`, `wget.exe` and `reg.exe`. Each now has a [separate regression case](../hunts/2026/2026-11-26-web-server-spawning-shells/examples.json). A compiler child and an unrelated parent still produce no match.

A remaining difference is intentional. The KQL example contains a placeholder for local app-pool exclusions. The Sigma rule leaves that choice to the operator. The test records both expectations.

## How to reproduce this comparison

The [test guide](../tests/kql/README.md) describes the pinned tools, data types and event mappings. Use a full clone with the December 16 commit available. After setup, run these commands separately.

```sh
python tests/kql/replay.py --baseline
python tests/kql/replay.py --require-all
```

The first command intentionally reports the eight failed expectations against the original queries and exits with an error. The second tests the current files. Use the revision containing this study to reproduce these exact counts as more hunts are added.

Microsoft's parser checked the original KQL. A local translator ran the cases in DuckDB. The Exchange query used an explicit per-event expansion to emulate `mv-apply`. We evaluated parsed Sigma conditions against synthetic fields, including distinct-user and time-ordered correlations. We did not run the suite against a live tenant or a production Sigma backend.

## A check worth adding to your review

Take a known matching event. Change only the directory boundary, the grouping key or the event time. Write down the expected result before running the query. A second useful check is to run that same event through the companion rule. The two tests found different problems here.

[Submit a synthetic reproduction or a correction](https://github.com/R0Liii/144ThreatHunter-Queries/issues/new?template=hunt-review.yml). Include the revision, engine and expected result. Keep customer logs and identifying information private.
