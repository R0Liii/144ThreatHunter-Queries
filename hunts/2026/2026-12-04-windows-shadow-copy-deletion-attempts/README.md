# TH-2026-0010: Windows shadow copy deletion attempts

**Date:** 2026-12-04 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `DeviceProcessEvents`

**MITRE ATT&CK:** [T1490](https://attack.mitre.org/techniques/T1490/)

## Why hunt for this

Microsoft documented VSSAdmin and WMIC shadow copy deletion in The Gentlemen ransomware, and a November advisory highlighted the same recovery-inhibition behavior. This Defender XDR hunt surfaces matching process launches on Windows with account, parent process, and device context so responders can check the backup window and scope related activity.

## Threat

- **Name:** Windows recovery inhibition
- **Actors:** The Gentlemen

## Query (KQL)

```kql
// TH-2026-0010 Windows shadow copy deletion attempts
// Platform: Microsoft Defender XDR advanced hunting, Windows devices.
// For Microsoft Sentinel with streamed Defender XDR data, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1490 Inhibit System Recovery
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("vssadmin.exe", "wmic.exe")
    or ProcessVersionInfoOriginalFileName in~ ("vssadmin.exe", "wmic.exe")
| extend VssAdminDeletion = (FileName =~ "vssadmin.exe" or ProcessVersionInfoOriginalFileName =~ "vssadmin.exe")
        and ProcessCommandLine matches regex @"(?i)(^|\s)delete\s+shadows(\s|$)",
    WmicDeletion = (FileName =~ "wmic.exe" or ProcessVersionInfoOriginalFileName =~ "wmic.exe")
        and ProcessCommandLine matches regex @"(?i)(^|\s)shadowcopy\s+delete(\s|$)"
| where VssAdminDeletion or WmicDeletion
| extend Utility = iff(VssAdminDeletion, "VSSAdmin", "WMIC")
| project Timestamp, DeviceId, DeviceName, ReportId, Utility, FileName, FolderPath,
          ImageOriginalName = ProcessVersionInfoOriginalFileName, SHA1, ProcessCommandLine,
          AccountDomain, AccountName, InitiatingProcessFileName, InitiatingProcessFolderPath,
          InitiatingProcessCommandLine, InitiatingProcessUniqueId
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Open the device timeline at the match and inspect the parent executable, account, and command line. Check the change record and confirm the activity with the backup owner.
2. Check the affected volumes and recovery logs for actual snapshot loss. A process creation event records the request, while the outcome needs corroboration.
3. Review the same parent process and account for similar launches on other devices. Look for alerts, unusual file renames, or backup failures nearby. Escalate confirmed unauthorized activity through the incident response process.

## Known false positives

- An approved storage migration, restore exercise, or decommission that explicitly retires snapshots.
- A scheduled backup or storage maintenance job that starts VSSAdmin or WMIC for retention cleanup.

## Tuning

Requires Windows endpoints onboarded to Microsoft Defender for Endpoint and individual process-creation events with command lines. The hunt starts with seven days of data. For Sigma, map process image, original file name when available, and command line to the SIEM fields.

Confirm the parent executable path and service identity on the designated backup hosts, then narrow any exclusion to that combination and its approved maintenance window. Keep the same tools visible on other hosts and outside that window.

The query covers the direct VSSAdmin and WMIC argument patterns with available process telemetry. Coverage omits script-based, API-based, and other command forms. Original file names help identify renamed utilities when version metadata is present. Verify unexpected images independently.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/>
- <https://www.csk.gov.in/alerts/The-Gentlemen-Ransomware.html>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-delete-shadows>
- <https://attack.mitre.org/techniques/T1490/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
