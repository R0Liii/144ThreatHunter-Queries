[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0023) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0023 · Startup VBScript with zz9911 campaign naming

2026-12-17 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1059.005](https://attack.mitre.org/techniques/T1059/005/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed the SerDia supply-chain attack use Windows Script Host to launch zz9911-named VBScript payloads from the all-users Startup folder at sign-in. This hunt identifies that specific execution pattern in endpoint process telemetry. A match is an investigation lead: validate the script path, updater history, and approved startup automation before attributing it to the campaign.

## Investigation question

Did Windows Script Host launch a zz9911-named script from the all-users Startup folder?

A match is the campaign-specific Startup execution pattern reported by Microsoft. Validate the exact script, updater release history, and approved startup automation; the fixtures exercise direct script-host execution only.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Matching Windows Script Host startup execution | 1 | Match |
| Startup script without campaign name | 0 | No match |
| Case-insensitive cscript boundary | 1 | Match |
| Campaign name outside Startup | 0 | No match |
| Stale matching event | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0023 Startup VBScript with zz9911 campaign naming
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1059.005, T1547.001
let Lookback = 30d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("wscript.exe", "cscript.exe")
| where ProcessCommandLine contains @"\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\"
| where ProcessCommandLine contains "zz9911"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the process command line and script path, preserve the script and endpoint timeline, and determine whether the device received the affected Deutz update or an internal mirror.
2. Review the Startup folder, Group Policy Startup scripts, and nearby wscript.exe, cscript.exe, PowerShell, rundll32, file, and network events for related activity.
3. Assess credentials and sessions available on the device, follow the incident-response process to contain confirmed malicious execution, and validate approved startup automation with the system owner.

## Known false positives

- Authorized Windows Script Host automation that intentionally runs a zz9911-named script from the all-users Startup folder.
- Forensic or incident-response activity that recreates the reported startup-script path for evidence preservation or testing.

## Tuning

Requires Microsoft Defender for Endpoint process creation telemetry. Use the Sentinel variant only where DeviceProcessEvents is ingested. Retain the Windows Script Host image, all-users Startup-path, and zz9911-name constraints together. Start with a 30-day lookback because the reported payloads can execute at a later sign-in. Validate the script contents, software-distribution history, and approved automation before allowlisting. This hunt does not detect renamed payloads or execution when process telemetry is unavailable.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1059/005/>
- <https://attack.mitre.org/techniques/T1547/001/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
