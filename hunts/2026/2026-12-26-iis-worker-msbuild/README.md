[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0045) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0045 · IIS worker spawning MSBuild

2026-12-26 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1127](https://attack.mitre.org/techniques/T1127/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 observed NemesIIS exploitation use an IIS worker process to start MSBuild while loading ransomware in memory. This hunt identifies MSBuild launched directly by w3wp.exe in Defender endpoint process telemetry. A match is an investigation lead: validate the IIS or Exchange role, application pool, command line, build inputs, nearby processes, and web activity before attributing it to exploitation.

## Threat

- NemesIIS exploitation
- **CVEs** · CVE-2026-142748

## Investigation question

Did an IIS worker directly launch MSBuild?

Review the application pool, MSBuild command line and inputs, server role, surrounding web requests, and related process activity. Approved IIS-hosted build or deployment workflows can create matches, so validate ownership and change history before attributing a result to exploitation.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| IIS worker MSBuild launch | 1 | Match |
| Command shell MSBuild launch | 0 | No match |
| IIS worker Visual Basic compiler launch | 0 | No match |
| Mixed case IIS MSBuild launch | 1 | Match |
| Stale IIS MSBuild launch | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0045 IIS worker spawning MSBuild
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1190, T1127
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "MSBuild.exe"
| where InitiatingProcessFileName =~ "w3wp.exe"
| project Timestamp, DeviceId, DeviceName, ReportId, AccountDomain, AccountName,
    FileName, FolderPath, SHA1, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
| take 100
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the device is an IIS or Exchange server, identify the w3wp.exe application pool, and review patch status and internet exposure.
2. Review the MSBuild command line, path, hash, project or response-file inputs, child processes, and nearby process events.
3. Correlate with IIS, WAF, and proxy logs for unusual requests or errors; if suspicious, preserve telemetry and contain the server through the incident-response process.

## Known false positives

- Approved IIS-hosted applications or deployment workflows that directly invoke MSBuild.
- Custom build automation running under an IIS application-pool identity.

## Tuning

Scope to IIS and Exchange servers where MSBuild is not an approved child process. Retain the direct w3wp.exe parent predicate, baseline sanctioned deployment behavior, and suppress only reviewed applications after validating the pool identity, command line, build inputs, and change record.

## Sources

- <https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1190/>
- <https://attack.mitre.org/techniques/T1127/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
