# TH-2026-0011: GeoVision startup service spawning shells

**Date:** 2026-12-05 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `DeviceProcessEvents`

**MITRE ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/)

## Why hunt for this

Huntress observed the GeoVision startup service spawn a command shell in a November 2026 cryptomining campaign affecting 13 organizations. This hunt surfaces direct launches of the Windows command shell or PowerShell from that service so responders can compare the process tree and execution account with documented maintenance.

## Query (KQL)

```kql
// TH-2026-0011 GeoVision startup service spawning shells
// Platform: Microsoft Defender XDR advanced hunting.
// For Microsoft Sentinel, replace Timestamp with TimeGenerated if your connector uses that column.
// MITRE ATT&CK: T1059.001, T1059.003
let lookback = 30d;
DeviceProcessEvents
| where Timestamp >= ago(lookback)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName =~ "GeoStartupAgentService.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| order by Timestamp desc
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath,
          ProcessCommandLine, ProcessUniqueId, AccountDomain, AccountName,
          InitiatingProcessFileName, InitiatingProcessFolderPath,
          InitiatingProcessCommandLine, InitiatingProcessUniqueId,
          InitiatingProcessAccountDomain, InitiatingProcessAccountName
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Confirm that the affected device runs GeoVision. Review the parent executable path, command line, and account with the team that owns the camera system. Check for an approved change at the recorded time.
2. Inspect the device timeline for follow-on PowerShell, new scheduled tasks, Defender health changes, or unusual outbound connections associated with the same process tree.
3. If the activity is unauthorized, follow the incident response process to contain the host, preserve evidence, and check managed GeoVision hosts for the same behavior.

## Known false positives

- An approved GeoVision repair or upgrade that starts a shell from the startup service.
- A vendor support diagnostic or locally customized maintenance job that uses the service to start an interpreter.

## Tuning

Requires Windows process-creation telemetry from Defender for Endpoint. Search up to 30 days where retained, or shorten the lookback when reviewing current activity. For Sigma, use Sysmon Event ID 1 or equivalent Windows process-creation telemetry with Image and ParentImage populated.

Review sanctioned upgrades and support activity. If an exclusion is needed, scope it to the verified parent path, managed host group, expected child command line, and approved time window.

The hunt looks at direct parent-child events. Review the full process tree for descendants and check other product versions for different service names. Matches indicate an interpreter launch that warrants investigation.

## Sources

- <https://www.huntress.com/blog/geovision-camera-software-xmrig-cryptominer>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events>
- <https://attack.mitre.org/techniques/T1059/001/>
- <https://attack.mitre.org/techniques/T1059/003/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
