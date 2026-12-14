# TH-2026-0019: SQL Server spawning encoded PowerShell

**Date:** 2026-12-14 · **Severity:** high · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR, Microsoft Sentinel · **Tables:** `DeviceProcessEvents`

**MITRE ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/)

## Why hunt for this

Huntress observed ARTEX-linked activity in which the Microsoft SQL Server process spawned Command Prompt and encoded PowerShell as SYSTEM. This hunt finds the directly observable portion of that behavior: encoded PowerShell launched by sqlservr.exe. Treat a match as an investigation lead; validate SQL Agent jobs, database maintenance, and approved automation before attributing it to malicious activity.

## Query (KQL)

```kql
// TH-2026-0019 SQL Server spawning encoded PowerShell
// Platform: Microsoft Defender XDR advanced hunting.
// For Microsoft Sentinel, replace Timestamp with TimeGenerated if the ingested table uses it.
// MITRE ATT&CK: T1059.001
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName =~ "sqlservr.exe"
| where ProcessCommandLine matches regex @"(?i)(^|[ \t])-(encodedcommand|enc|e)[ \t]+"
| project Timestamp, DeviceId, DeviceName, ReportId, AccountDomain, AccountName,
    FileName, FolderPath, ProcessId, ProcessCommandLine, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountDomain,
    InitiatingProcessAccountName, InitiatingProcessId
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Verify whether the SQL Server instance, service account, and timestamp align with an approved SQL Agent job or DBA maintenance record.
2. Review the complete parent and child command lines, the child account, and nearby process activity on the host. Preserve unexplained commands for incident response.
3. Check for other post-execution signals on the same device, including unusual outbound connections, new scheduled jobs, credential-access alerts, and changes to database or application accounts.

## Known false positives

- Approved SQL Server Agent jobs or database-maintenance workflows that invoke PowerShell through sqlservr.exe.
- DBA troubleshooting or application integrations that use encoded PowerShell to pass complex arguments.

## Tuning

Requires Microsoft Defender for Endpoint process creation telemetry. Use the Sentinel variant only where DeviceProcessEvents is ingested. Begin with a seven-day lookback and compare each result against SQL Agent job history, database-maintenance records, and the SQL Server service account. Do not exclude an image name alone; only allowlist a documented parent, child command pattern, and maintenance window. The query is intentionally limited to direct sqlservr.exe parentage and encoded-command switches, so it can miss indirect child-process chains and unencoded PowerShell.

## Sources

- <https://www.huntress.com/blog/detecting-artex-intrusions>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents>
- <https://attack.mitre.org/techniques/T1059/001/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
