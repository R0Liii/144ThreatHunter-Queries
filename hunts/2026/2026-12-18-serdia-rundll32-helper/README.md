[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0027) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0027 · Rundll32 loading SerDia campaign helper DLL

2026-12-18 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1218.011](https://attack.mitre.org/techniques/T1218/011/), [T1555](https://attack.mitre.org/techniques/T1555/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed the SerDia updater supply-chain attack use rundll32.exe to load the named zzd32.dll or zzd64.dll helper DLLs after payload delivery. This hunt identifies that narrow execution pattern in endpoint process telemetry. A match is an investigation lead: validate the command line, file path, updater history, and surrounding startup activity before attribution.

## Investigation question

Did rundll32.exe execute with either named SerDia campaign helper DLL in its command line?

A match is a targeted lead, not proof of compromise. Verify the DLL path and hash, parent process, updater history, and related Startup activity before attribution.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Reported 32-bit helper | 1 | Match |
| Reported 64-bit helper mixed case | 1 | Match |
| Different helper name | 0 | No match |
| Boundary helper spelling | 0 | No match |
| Stale reported helper | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0027 Rundll32 loading SerDia campaign helper DLL
// MITRE ATT&CK: T1218.011, T1555
let Lookback = 30d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_any ("zzd32.dll", "zzd64.dll")
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm rundll32.exe command line, loaded DLL path, file hash, signer, account, and parent process; preserve the related endpoint timeline.
2. Review whether the device received the affected Deutz update or an internal mirror, then examine Startup folders and nearby wscript.exe, cscript.exe, PowerShell, file, registry, and network events.
3. Assess browser and Windows credential exposure on confirmed affected devices, contain according to incident procedures, and validate approved software-distribution activity with the owner.

## Known false positives

- Authorized software that uses rundll32.exe to load a DLL coincidentally named zzd32.dll or zzd64.dll.
- Forensic or incident-response work that intentionally reproduces the reported DLL names in a controlled evidence set.

## Tuning

Requires Microsoft Defender for Endpoint process creation telemetry. Use the Sentinel variant only where DeviceProcessEvents is ingested. Keep the rundll32.exe image and the exact reported DLL-name constraints together; do not generalize this to all rundll32 activity. Start with a 30-day lookback because delivered payloads may execute later. Validate file hashes, signing, path, software-distribution records, and related startup-script events before allowlisting. This hunt does not detect renamed helpers or execution without process telemetry.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1218/011/>
- <https://attack.mitre.org/techniques/T1555/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
