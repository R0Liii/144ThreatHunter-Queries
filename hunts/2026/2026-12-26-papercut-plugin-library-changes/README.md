[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0046) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0046 · PaperCut plugin library file changes

2026-12-26 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1505](https://attack.mitre.org/techniques/T1505/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

PaperCut advised customers facing targeted exploitation to review plugin files they did not install in the application server's server/lib-ext directory. This hunt identifies file creations or modifications in that directory using Defender endpoint file telemetry. A match is an investigation lead: confirm the PaperCut server role, the installed plugin inventory, the responsible account and process, related service changes, and the approved change record before attributing it to compromise.

## Investigation question

Did a PaperCut Application Server plugin library receive a file creation or modification?

Confirm the host is a PaperCut Application Server, validate the affected file against the approved plugin inventory, and review the initiating process, account, change record, nearby service activity, PaperCut account changes, and outbound connections. Approved plugin deployment and maintenance can match.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| New PaperCut plugin library file | 1 | Match |
| Modified PaperCut plugin library file | 1 | Match |
| Non-plugin PaperCut library file | 0 | No match |
| Mixed case plugin directory | 1 | Match |
| Stale plugin library change | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0046 PaperCut plugin library file changes
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1505
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "FileCreated" or ActionType == "FileModified"
| where FolderPath contains "server" and FolderPath contains "lib-ext"
| project Timestamp, DeviceId, DeviceName, ReportId, ActionType, FileName, FolderPath, SHA1, SHA256,
    InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessAccountDomain, InitiatingProcessAccountName
| order by Timestamp desc
| take 100
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Validate that the device hosts the PaperCut Application Server and determine whether the affected file is part of the approved plugin inventory.
2. Review the initiating account and process, file hash, adjacent file events, service restarts, and configuration changes for the same host.
3. Correlate with PaperCut account and administrator changes, application logs, and unusual outbound connections; preserve relevant evidence under the incident process.

## Known false positives

- Approved PaperCut plugin installation, update, or removal activity.
- Administrative maintenance that modifies an existing PaperCut plugin library.

## Tuning

Scope to PaperCut application servers and maintain an approved plugin inventory. Retain the server/lib-ext directory predicate, then allowlist only reviewed plugin deployments after confirming the signer or hash, initiating process, service account, maintenance window, and change record.

## Sources

- <https://www.papercut.com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table>
- <https://attack.mitre.org/techniques/T1505/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
