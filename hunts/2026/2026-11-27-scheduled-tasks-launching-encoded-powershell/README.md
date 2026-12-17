[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0003) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0003 · Scheduled tasks launching encoded PowerShell

2026-11-27 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

eSentire observed Vinci RAT persist through a scheduled task that ran obfuscated PowerShell. The hunt looks for a related behavior: Windows Task Scheduler directly launching PowerShell with an encoded-command switch. A match is a lead for investigating the task and its origin. The query covers a subset of scheduled PowerShell activity and has no campaign-specific indicators.

## Investigation question

Which PowerShell starts use an encoded argument under the scheduled-task engine or Schedule service?

Inspect the task definition, owner and parent service for each process start. A switch in a command line cannot establish what the script did.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Task engine and a mixed-case switch | 1 | Match |
| An unrelated service | 0 | No match |
| Schedule service and long switch | 1 | Match |
| Plain text task | 0 | No match |
| Child other than PowerShell | 0 | No match |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0003 Scheduled tasks launching encoded PowerShell
// Platform: Microsoft Defender XDR
// For Microsoft Sentinel, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1053.005, T1059.001
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName =~ "taskeng.exe"
    or (InitiatingProcessFileName =~ "svchost.exe"
        and InitiatingProcessCommandLine matches regex @"(?i)(^|[ \t])-s[ \t]+schedule($|[ \t])")
| where ProcessCommandLine matches regex @"(?i)(^|[ \t])-(encodedcommand|enc|e)[ \t]+"
| project Timestamp, DeviceId, DeviceName, ReportId, AccountDomain, AccountName,
    FileName, FolderPath, ProcessId, ProcessCommandLine, InitiatingProcessFileName,
    InitiatingProcessId, InitiatingProcessCommandLine
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Match the time and process on the device to the Task Scheduler Operational log. Review the task name, action, principal and trigger.
2. If Security event auditing is enabled, inspect 4698 and 4702 to establish when the task was created or changed and by which account.
3. Inspect the captured command as text in an approved analysis environment. Compare the action with approved deployment records and review related Defender activity around the launch.

## Known false positives

- Backup, update, or endpoint-management tasks that encode PowerShell commands to handle nested quoting.
- Internal maintenance tasks registered by approved configuration-management accounts.

## Tuning

Requires Defender for Endpoint process creation telemetry. Use the Sentinel version only where DeviceProcessEvents is ingested. The Sigma backend needs image paths, child and parent command lines, and support for case-insensitive regex modifiers. Start at seven days or narrow to one day on large fleets. Confirm normal Task Scheduler parent processes on representative Windows builds. Exclude approved tasks only after linking their task definitions to a documented account and action. The query can miss indirect launches through wrapper processes, incomplete parent telemetry, and obfuscation without a matched encoded-command switch.

## Sources

- <https://www.esentire.com/blog/vinci-rat-lives-in-the-microsoft-store>
- <https://attack.mitre.org/detectionstrategies/DET0441/>
- <https://attack.mitre.org/techniques/T1059/001/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
