# TH-2026-0022: IIS worker starting MSBuild

**Date:** 2026-12-16 · **Severity:** high · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR, Microsoft Sentinel · **Tables:** `DeviceProcessEvents`

**MITRE ATT&CK:** [T1127](https://attack.mitre.org/techniques/T1127/)

## Why hunt for this

Unit 42 observed NemesIIS exploitation that used an IIS worker process to start MSBuild on vulnerable IIS or Exchange servers. This hunt detects that parent-child relationship in Defender endpoint process telemetry. Treat matches as high-priority investigation leads and validate approved application build or deployment activity before attributing them to exploitation.

## Threat

- **Name:** NemesIIS exploitation
- **CVEs:** CVE-2026-142748

## Query (KQL)

```kql
// TH-2026-0022 IIS worker starting MSBuild
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1127
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "MSBuild.exe"
| where InitiatingProcessFileName =~ "w3wp.exe"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## When it fires

1. Confirm the device is an IIS or Exchange server, its patch state, exposed application inventory, and the legitimacy of the IIS application pool involved.
2. Review the MSBuild command line, project path, created child processes, network activity, and nearby web-server or endpoint alerts for unauthorized execution.
3. If suspicious, preserve relevant IIS and endpoint telemetry, investigate configuration and machine-key exposure, contain the server under the incident-response process, and rotate affected secrets as appropriate.

## Known false positives

- Approved application build, deployment, or troubleshooting tooling that intentionally invokes MSBuild from an IIS worker process.
- Custom web applications that compile project artifacts through IIS; validate the application owner, change record, and command line.

## Tuning

Scope to known IIS or Exchange servers, retain the direct w3wp.exe parent predicate, and suppress only documented application workflows after validating command line, path, account, and deployment history.

## Sources

- <https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1127/>

---
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
