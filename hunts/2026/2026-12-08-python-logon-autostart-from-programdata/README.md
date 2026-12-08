# TH-2026-0014: Python logon autostart from ProgramData

**Date:** 2026-12-08 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `DeviceRegistryEvents`

**MITRE ATT&CK:** [T1547.001](https://attack.mitre.org/techniques/T1547/001/)

## Why hunt for this

Microsoft observed tampered Q-Dir and DesktopOK packages install a bundled Python interpreter under ProgramData and use Windows logon persistence. This hunt finds Windows Run and RunOnce registry writes that directly reference python.exe or pythonw.exe under ProgramData. It returns the stored value and writing process so responders can check whether the startup entry came from an approved deployment.

## Query (KQL)

```kql
// TH-2026-0014 Python logon autostart from ProgramData
// Platform: Microsoft Defender XDR advanced hunting with Defender for Endpoint.
// For Sentinel workspaces using TimeGenerated with this schema, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1547.001
let RunKey = @"(?i)^(hklm|hkey_local_machine|hkcu|hkey_current_user|\\registry\\machine|(hku|hkey_users|\\registry\\user)\\[^\\]+)\\software\\(wow6432node\\)?microsoft\\windows\\currentversion\\run(once)?$";
let ProgramDataPython = @"(?i)^\s*(""([a-z]:\\programdata|%programdata%)\\([^""\\\r\n]+\\)*pythonw?\.exe""|([a-z]:\\programdata|%programdata%)\\([^""\s\\]+\\)*pythonw?\.exe)($|\s)";
DeviceRegistryEvents
| where Timestamp >= ago(7d)
| where ActionType == "RegistryValueSet"
| where RegistryKey matches regex RunKey and RegistryValueData matches regex ProgramDataPython
| project Timestamp, DeviceId, DeviceName, ReportId, RegistryKey, RegistryValueName,
    RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessParentFileName, InitiatingProcessSHA1, InitiatingProcessAccountName
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Inspect the registry value, writing process, writer parent, and account. Compare the writer and interpreter with the expected package hash and approved deployment record.
2. Use the device timeline to check whether the stored interpreter path was executed near sign-in. Review nearby software installs and process-attributed network activity.
3. If the startup entry is unauthorized, preserve the value and supporting package evidence and check other endpoints for the same deployment artifact.

## Known false positives

- An approved vendor application packages Python under ProgramData and registers a logon helper.
- Internal desktop automation uses a bundled interpreter and an explicitly documented Run entry.

## Tuning

Requires Defender for Endpoint registry telemetry on Windows and value data in DeviceRegistryEvents. The Sigma rule requires a registry value-set source with the full value path in TargetObject and the string value data in Details. Start with seven days. Suppress confirmed deployment combinations of package, writer path and expected Run value. Confirm that the audit event captures the value text. The hunt covers direct interpreter paths and expand-string ProgramData paths.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table>
- <https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys>
- <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>
- <https://github.com/SigmaHQ/pySigma-pipeline-sysmon>
- <https://attack.mitre.org/techniques/T1547/001/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
