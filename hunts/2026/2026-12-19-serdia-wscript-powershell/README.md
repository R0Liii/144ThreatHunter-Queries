[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0032) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0032 · Windows Script Host launching SerDia credential-recovery PowerShell

2026-12-19 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1059.005](https://attack.mitre.org/techniques/T1059/005/), [T1555](https://attack.mitre.org/techniques/T1555/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed the SerDia updater supply-chain attack use Windows Script Host to launch a hidden PowerShell credential-recovery helper with ExecutionPolicy Bypass. This hunt identifies PowerShell launched by wscript.exe with the reported zz9911.ps1 script name and bypass arguments. A match is an investigation lead: validate the command line, script path, updater history, and nearby Startup activity before attribution.

## Investigation question

Did Windows Script Host launch PowerShell with the reported zz9911.ps1 helper and ExecutionPolicy Bypass arguments?

A match is a targeted lead, not proof of compromise. Verify the script path and hash, parent process, updater history, and related Startup activity before attribution.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Reported PowerShell helper | 1 | Match |
| Reported helper mixed case | 1 | Match |
| Different script name | 0 | No match |
| Boundary without bypass | 0 | No match |
| Stale reported helper | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0032 Windows Script Host launching SerDia credential-recovery PowerShell
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1059.001, T1059.005, T1555
let Lookback = 30d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName =~ "wscript.exe"
| where ProcessCommandLine has "zz9911.ps1"
| where ProcessCommandLine has "-executionpolicy"
| where ProcessCommandLine has "bypass"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the PowerShell command line, script path, file hash, signer, account, and wscript.exe parent process; preserve the endpoint timeline.
2. Review whether the device received the affected Deutz update or an internal mirror, then examine the all-users Startup folder, Group Policy Startup scripts, related zz9911 artifacts, and nearby file, registry, and network events.
3. Assess browser and Windows credential exposure on confirmed affected devices, contain according to incident procedures, and validate approved software-distribution activity with the owner.

## Known false positives

- Authorized Windows Script Host automation that deliberately launches a PowerShell script named zz9911.ps1 with an execution-policy bypass.
- Forensic or incident-response work that intentionally recreates the reported script name and command-line arguments in a controlled evidence set.

## Tuning

Requires Microsoft Defender for Endpoint process creation telemetry. Use the Sentinel variant only where DeviceProcessEvents is ingested. Keep the Windows Script Host parent, zz9911.ps1 script name, and ExecutionPolicy Bypass constraints together; do not generalize this to all PowerShell launched by scripts. Start with a 30-day lookback because payloads may execute at a later sign-in. Validate the script path, signer, file hash, software-distribution records, and related Startup events before allowlisting. This hunt does not detect renamed scripts or execution without process telemetry.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1059/001/>
- <https://attack.mitre.org/techniques/T1059/005/>
- <https://attack.mitre.org/techniques/T1555/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
