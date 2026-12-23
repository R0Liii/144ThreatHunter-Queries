[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0042) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0042 · ClickFix PDFViewer maintenance and AI-runner execution

2026-12-22 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft documented a ClickFix campaign that installed a malicious browser extension and an OpenCode AI task runner under the PDFViewer directory. Its hourly PDFViewerMaintenance task refreshed the components. This hunt identifies process command lines referencing the published maintenance-task name or AI-runner paths. A result is an investigation lead: validate the command line, path, parent process, account, browser changes, and approved automation before attribution.

## Investigation question

Did a process execute the ClickFix PDFViewer maintenance task or documented AI-runner paths?

A match is an investigation lead, not proof of compromise. Validate task registration, script provenance, parent process, account, browser changes, and nearby network activity. All fixtures are synthetic.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Maintenance task command line | 1 | Match |
| AI runner path | 1 | Match |
| Unrelated PDF viewer script | 0 | No match |
| Case boundary maintenance task | 1 | Match |
| Stale AI runner path | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0042 ClickFix PDFViewer maintenance and AI-runner execution
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1053.005, T1059.001
let Lookback = 30d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ProcessCommandLine contains "PDFViewerMaintenance"
    or ProcessCommandLine contains @"\\PDFViewer\\run-ai.ps1"
    or ProcessCommandLine contains @"\\PDFViewer\\maintenance\\maintenance.ps1"
| project Timestamp, DeviceId, DeviceName, ReportId, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName,
    InitiatingProcessCommandLine
| top 100 by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Review the full process command line, file path, parent process, account, device role, and available hash or signing data.
2. Inspect nearby scheduled-task registration and execution evidence, browser-extension or preference changes, PowerShell activity, and file creation under the PDFViewer directory.
3. For unexplained activity, assess connections to the published campaign infrastructure and investigate possible browser-session exposure under incident-response procedures.

## Known false positives

- Approved PDF-viewer automation, endpoint management, or developer tooling that happens to use the same task name or PDFViewer directory structure.
- Legitimate OpenCode or PowerShell automation using a locally administered PDFViewer directory; validate the signed binaries, task registration, script provenance, and business owner.

## Tuning

Requires Microsoft Defender for Endpoint process-creation telemetry. Retain the PDFViewerMaintenance or PDFViewer runner-path predicates together. Baseline any approved local automation matching these exact strings by signed parent, script path, device group, and account before suppressing. Use the Sentinel variant only where DeviceProcessEvents is ingested.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1053/005/>
- <https://attack.mitre.org/techniques/T1059/001/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
