# TH-2026-0015: PowerShell launches OpenCode from PDFViewer

**Date:** 2026-12-10 · **Severity:** high · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `DeviceProcessEvents`

**MITRE ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/)

## Why hunt for this

Microsoft Threat Intelligence documented a ClickFix campaign in which a PowerShell runner started a legitimate OpenCode binary staged under a PDFViewer directory in a Windows user profile. This hunt looks for the matching executable, directory, and immediate PowerShell parent in Defender for Endpoint process creation telemetry. The Sigma rule needs Windows process-creation events that include full child and parent image paths. A hit is a lead for reviewing the parent script and deployment context.

## Query (KQL)

```kql
// TH-2026-0015 PowerShell launches OpenCode from PDFViewer
// Platform: Microsoft Defender XDR
// For Microsoft Sentinel, replace Timestamp with TimeGenerated if your connected table uses it.
// MITRE ATT&CK: T1059.001
let lookback = 7d;
let runtimeDirectory = @"\AppData\Local\PDFViewer\opencode";
let runtimeSubdirectory = strcat(runtimeDirectory, @"\");
DeviceProcessEvents
| where Timestamp >= ago(lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "opencode.exe"
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe")
| where FolderPath endswith runtimeDirectory or FolderPath contains runtimeSubdirectory
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, ProcessId, FolderPath,
          SHA1, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessUniqueId, ReportId
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Open the device timeline around the event. Review the parent command line, account, and OpenCode path against the endpoint's approved deployment record.
2. If the launch is unauthorized, look for related PDFViewer files, browser extension changes, and scheduled-task activity on the same device. Scope related matches by device and account.
3. Preserve relevant script and browser artifacts through the incident response workflow. Review possible browser session exposure with the identity team.

## Known false positives

- Authorized security exercises or a developer test fixture that deliberately places OpenCode in the same PDFViewer directory.
- An approved internal wrapper using the same name, location, and PowerShell lineage.

## Tuning

Start with the default seven days on onboarded Windows endpoints and group repeated matches by device, parent command line, and path.

Exclude a confirmed lab only by the combination of known device group, runner path, and testing window. Keep the directory and immediate parent conditions together.

The hunt depends on the reported directory convention and visible PowerShell parent. If the parent is missing or a different process launched the runtime, investigate the associated file and task events separately.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/azure/sentinel/isv/ingest-sample-data>
- <https://attack.mitre.org/techniques/T1059/001/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
