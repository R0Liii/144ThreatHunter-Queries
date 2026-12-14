# TH-2026-0016: SystemKiller driver service registry writes

**Date:** 2026-12-11 · **Severity:** high · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `DeviceRegistryEvents`

**MITRE ATT&CK:** [T1543.003](https://attack.mitre.org/techniques/T1543/003/)

## Why hunt for this

Symantec reported that Emperador ransomware operators registered a driver named KSLDriver.sys under the SystemKiller service in multiple intrusions. Windows stores a driver service's binary path in its ImagePath value. This hunt checks for that service and file pairing in registry value writes from Windows devices onboarded to Defender for Endpoint. It returns the stored path and writing process so responders can investigate whether the driver was loaded and endpoint protection was affected.

## Threat

- **Name:** Emperador ransomware
- **Actors:** Imperialis (Symantec)

## Query (KQL)

```kql
// TH-2026-0016 SystemKiller driver service registry writes
// Platform: Microsoft Defender XDR
// For Microsoft Sentinel, replace Timestamp with TimeGenerated if your connected table uses it.
// MITRE ATT&CK: T1543.003
let lookback = 7d;
let serviceKeyPattern = @"^(?:hklm|hkey_local_machine|\\registry\\machine)\\system\\(?:currentcontrolset|controlset[0-9]{3})\\services\\systemkiller$";
let driverPathPattern = @"(?:^\s*""?|\\)ksldriver\.sys""?\s*$";
DeviceRegistryEvents
| where Timestamp >= ago(lookback)
| where ActionType == "RegistryValueSet" and RegistryValueName =~ "ImagePath"
| where tolower(RegistryKey) matches regex serviceKeyPattern
| where tolower(RegistryValueData) matches regex driverPathPattern
| project Timestamp, DeviceId, DeviceName, RegistryKey, RegistryValueName, RegistryValueData,
          PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessAccountName, InitiatingProcessSHA1, ReportId
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Review the initiating process, account, device timeline, and full stored driver path. Check for an approved change on the host.
2. Use driver-load and service-installation telemetry, if collected, to confirm whether the configuration was used. Compare the observed driver hash and signer with the vendor report and the approved software inventory.
3. Review sensor health and tamper alerts around the event. Scope the same pairing on related devices and follow the ransomware response playbook if corroborated.

## Known false positives

- Authorized incident-response exercises or detection fixtures that use the same service and driver names.
- An internal test driver that uses the same pair. Compare the full path, provenance, and device assignment with the approved test record.

## Tuning

Start with seven days of DeviceRegistryEvents on onboarded Windows endpoints. The Sigma backend must expose the complete registry path and the string value written as TargetObject and Details. Scope any validated lab exclusion to its devices and the exercise window. Coverage follows the reported service and driver names and requires the value contents to be recorded. Align the Sigma search window to the KQL lookback for a comparison.

## Sources

- <https://www.security.com/blog-post/emperador-ransomware-pivots-affiliate>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table>
- <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree>
- <https://attack.mitre.org/techniques/T1543/003/>
- <https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
