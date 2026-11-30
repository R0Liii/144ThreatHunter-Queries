# TH-2026-0005: Rogue ScreenConnect client services on Windows

**Date:** 2026-11-29 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR, Microsoft Sentinel · **Tables:** `DeviceProcessEvents`

**MITRE ATT&CK:** [T1219.002](https://attack.mitre.org/techniques/T1219/002/)

## Why hunt for this

Huntress documented a rogue ScreenConnect client installed as a service that posed as a Windows update component. This hunt surfaces the observed executable name, or a client-service executable running from a Windows Update Agent lookalike directory. Check matches against your approved remote support inventory.

## Query (KQL)

```kql
// TH-2026-0005 Rogue ScreenConnect client services on Windows
// Platform: Microsoft Defender XDR
// For Microsoft Sentinel, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1219.002
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ActionType == "ProcessCreated"
| where FileName =~ "UpdateConnect.ClientService.exe"
    or (FileName endswith ".ClientService.exe"
        and (FolderPath endswith @"\ProgramData\Windows Update Agent"
             or FolderPath contains "\\ProgramData\\Windows Update Agent\\"
             or FolderPath contains @"\ProgramData\Windows Update Agent ("))
| project Timestamp, DeviceId, DeviceName, ReportId, AccountName, FileName, FolderPath,
    SHA1, InitiatingProcessFileName, ProcessVersionInfoCompanyName
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Review strong identity signals such as the executable hash, package provenance, and signing information. Compare them with the approved remote support package for that device.
2. Find the associated Windows service in the device timeline and compare its configured executable and account with the device’s expected configuration.
3. Review related support installation and connection events. Escalate unapproved clients through your incident response process.

## Known false positives

- Authorized detection exercises or remote support packaging tests using the same names.
- A custom support utility that uses the same ProgramData directory and executable suffix.

## Tuning

Requires Windows process creation data. Use DeviceProcessEvents in Microsoft Defender XDR, or a Sentinel workspace ingesting that table. The Sigma rule expects a full process path in Image. Begin with seven days and compare hits with approved support software before making exceptions. Confirm sanctioned exceptions by device and package. This hunt covers the documented image and folder pattern.

## Sources

- <https://www.huntress.com/blog/sckit-worm-rogue-screenconnect>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents>
- <https://attack.mitre.org/techniques/T1219/002/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
